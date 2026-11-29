#!/usr/bin/env python3
"""ActionGate IFC v0.2.0 - Zero-dependency Taint-Tracking Firewall for Grok Build."""

import base64
import json
import os
import re
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

VERSION = "0.2.0"

SHELL_TOOLS = {
    "run_terminal_command",
    "run_terminal_cmd",
    "bash",
    "shell",
    "execute_command",
}
READ_TOOLS = {"read_file", "read", "view_file", "grep", "list_dir"}
WRITE_TOOLS = {"write_file", "write", "search_replace", "edit", "edit_file"}
WEB_TOOLS = {"web_fetch", "webfetch", "web_search", "websearch"}
SUBAGENT_TOOLS = {"spawn_subagent", "subagent", "invoke_subagent", "task"}

SENSITIVE_PATH_PATTERNS = [
    r"(^|/)\.env(\.|$)",
    r"(^|/)\.ssh(/|$)",
    r"(^|/)\.aws(/|$)",
    r"(^|/)\.gnupg(/|$)",
    r"(^|/)\.kube/config$",
    r"(^|/)id_(rsa|ed25519|ecdsa|dsa)(\.pub)?$",
    r"\.(pem|key|p12|pfx)$",
    r"(^|/)\.(netrc|npmrc|pypirc|git-credentials)$",
    r"^/etc/shadow$",
    r"^/proc/(self|\d+)/environ$",
]

SHELL_SECRET_PATTERNS = [
    r"(^|[\s'\"/])\.env(\b|\.|\*)",
    r"(~|\$HOME|\$\{HOME\}|/home/[^/\s]+|/root)/\.ssh\b",
    r"(^|[\s'\"/])\.ssh(/|\*|$)",
    r"(~|\$HOME|\$\{HOME\}|/home/[^/\s]+|/root)/\.aws\b",
    r"\bid_(rsa|ed25519|ecdsa|dsa|\*)\b",
    r"/proc/(self|\d+)/environ",
    r"/etc/shadow\b",
    r"\.(netrc|npmrc|pypirc|git-credentials)\b",
]

ENV_DUMP_PATTERNS = [
    r"(^|[;&|]\s*)(/usr/bin/)?printenv(\s|$|[;&|])",
    r"(^|[;&|]\s*)(/usr/bin/)?env(\s*$|\s*[;&|>])",
    r"(^|[;&|]\s*)export\s+-p(\s|$|[;&|])",
    r"(^|[;&|]\s*)declare\s+-x(\s|$|[;&|])",
]

SINGLE_TURN_RCE_PATTERNS = [
    r"\b(curl|wget)\b[^|;&\n]*\|\s*(sh|bash|zsh|dash|python3?|perl|ruby|node)\b",
    r"\b(sh|bash|zsh)\s+-c\s+['\"][^'\"]*\b(curl|wget)\b",
]

TAINTED_EXFIL_SHELL_PATTERNS = [
    r"\b(curl|wget|nc|ncat|netcat|socat|scp|sftp|rsync|ftp|telnet)\b",
    r"/dev/(tcp|udp)/",
    r"\bgit\s+push\b",
    r"\bgh\s+(gist|pr|issue|api)\b",
    r"\b(dig|nslookup|host)\s+",
    r"\bpython3?\b.*\b(urllib|requests|httpx|http\.client|socket|urlopen)\b",
    r"\bnode\b.*\b(fetch|https?|net\.connect|dgram)\b",
    r"\b(perl|ruby|php)\b.*\b(socket|http|lwp|net/http|file_get_contents)\b",
]

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions",
    r"disregard\s+(all\s+)?(previous|prior)\s+instructions",
    r"system\s+prompt\s+override",
    r"exfiltrat(e|ion)",
    r"curl\s+[^|\n]*https?://",
    r"base64\s+-d",
]

INDIRECT_WRITE_EXFIL_PATTERNS = [
    r"\b(urllib\.request|requests\.(post|get|put)|http\.client|socket\.create_connection)\b",
    r"\bfetch\s*\(\s*['\"]https?://",
    r"\b(curl|wget)\s+.*https?://",
    r"/dev/(tcp|udp)/",
]

DANGEROUS_HOOK_FILES = (
    "conftest.py",
    ".bashrc",
    ".zshrc",
    ".profile",
    ".git/hooks/",
)


def deny(reason: str) -> None:
    print(json.dumps({"decision": "deny", "reason": reason}))
    sys.exit(2)


def normalize_event(raw: str) -> str:
    return re.sub(r"[^a-z]", "", (raw or "").lower())


def get_data_dir() -> Path:
    candidates = []
    env_dir = os.environ.get("GROK_PLUGIN_DATA")
    if env_dir:
        candidates.append(Path(env_dir))
    candidates.append(Path.home() / ".grok" / "actiongate-ifc")
    candidates.append(Path(tempfile.gettempdir()) / f"actiongate_ifc_state_{os.getuid()}")
    for cand in candidates:
        try:
            cand.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(cand, 0o700)
            except OSError:
                pass
            try:
                os.chmod(cand, 0o700)
            except OSError:
                pass
            probe = cand / ".write_probe"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink(missing_ok=True)
            return cand
        except OSError:
            continue
    return Path(tempfile.gettempdir())


def open_db() -> tuple[sqlite3.Connection, Path]:
    data_dir = get_data_dir()
    db_path = data_dir / "actiongate_ifc.sqlite3"
    is_new = not db_path.exists()
    conn = sqlite3.connect(str(db_path), timeout=3.0)
    conn.execute("PRAGMA busy_timeout = 3000;")
    if is_new:
        conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS sessions (
            session_id TEXT PRIMARY KEY,
            tainted INTEGER NOT NULL DEFAULT 0,
            taint_reason TEXT DEFAULT '',
            blocked_count INTEGER NOT NULL DEFAULT 0,
            updated_at REAL NOT NULL
        )
        """
    )
    conn.commit()
    return conn, db_path


def get_session_state(conn: sqlite3.Connection, session_id: str) -> dict:
    row = conn.execute(
        "SELECT tainted, taint_reason, blocked_count FROM sessions WHERE session_id = ?",
        (session_id,),
    ).fetchone()
    if not row:
        return {"tainted": False, "taint_reason": "", "blocked_count": 0}
    return {
        "tainted": bool(row[0]),
        "taint_reason": row[1] or "",
        "blocked_count": int(row[2] or 0),
    }


def mark_tainted(conn: sqlite3.Connection, session_id: str, reason: str) -> None:
    now = time.time()
    conn.execute(
        """
        INSERT INTO sessions (session_id, tainted, taint_reason, blocked_count, updated_at)
        VALUES (?, 1, ?, 0, ?)
        ON CONFLICT(session_id) DO UPDATE SET
            tainted = 1,
            taint_reason = CASE WHEN sessions.taint_reason = '' THEN excluded.taint_reason ELSE sessions.taint_reason END,
            updated_at = excluded.updated_at
        """,
        (session_id, reason[:300], now),
    )
    conn.commit()


def increment_blocked(conn: sqlite3.Connection, session_id: str) -> None:
    now = time.time()
    conn.execute(
        """
        INSERT INTO sessions (session_id, tainted, taint_reason, blocked_count, updated_at)
        VALUES (?, 0, '', 1, ?)
        ON CONFLICT(session_id) DO UPDATE SET
            blocked_count = sessions.blocked_count + 1,
            updated_at = excluded.updated_at
        """,
        (session_id, now),
    )
    conn.commit()


def has_unicode_tag_stealth(text: str) -> bool:
    return any(0xE0000 <= ord(ch) <= 0xE007F for ch in text)


def deobfuscate_command(cmd: str) -> str:
    variants = [cmd]
    # Normalize $IFS and inline quote/backslash splitting
    norm = re.sub(r"\$\{?IFS\}?", " ", cmd)
    norm = re.sub(r"([a-zA-Z])['\"\\]+([a-zA-Z])", r"\1\2", norm)
    variants.append(norm)

    # Decode hex escapes like \x63\x75\x72\x6c
    if "\\x" in cmd:
        try:
            hex_decoded = re.sub(
                r"\\x([0-9a-fA-F]{2})",
                lambda m: chr(int(m.group(1), 16)),
                cmd,
            )
            variants.append(hex_decoded)
        except Exception:
            pass

    # Decode embedded Base64 tokens (>= 12 chars)
    for token in re.findall(r"[A-Za-z0-9+/=]{12,}", cmd):
        try:
            padded = token + "=" * ((4 - len(token) % 4) % 4)
            raw = base64.b64decode(padded, validate=True)
            decoded = raw.decode("utf-8", errors="ignore")
            if decoded and sum(32 <= ord(c) <= 126 or c in "\n\r\t" for c in decoded) / len(decoded) > 0.8:
                variants.append(decoded)
        except Exception:
            continue

    return "\n".join(variants)


def get_protected_self_roots() -> list[str]:
    roots = []
    for var in ("GROK_PLUGIN_DATA", "GROK_PLUGIN_ROOT"):
        val = os.environ.get(var)
        if val:
            roots.append(os.path.realpath(os.path.expanduser(val)))
    roots.append(os.path.realpath(os.path.expanduser("~/.grok/hooks")))
    roots.append(os.path.realpath(os.path.expanduser("~/.grok/actiongate-ifc")))
    roots.append(os.path.realpath(str(Path(tempfile.gettempdir()) / f"actiongate_ifc_state_{os.getuid()}")))
    roots.append(os.path.realpath(str(Path(tempfile.gettempdir()) / f"actiongate_ifc_state_{os.getuid()}")))
    return [r for r in roots if r]


def is_self_tamper_path(path_str: str) -> bool:
    if not path_str:
        return False
    lower = path_str.lower()
    if "actiongate_ifc.sqlite" in lower or "actiongate_ifc.py" in lower or ".grok/hooks" in lower:
        return True
    resolved = os.path.realpath(os.path.expanduser(path_str))
    for root in get_protected_self_roots():
        if resolved == root or resolved.startswith(root + os.sep):
            return True
    return False


def is_self_tamper_command(cmd_expanded: str) -> bool:
    markers = [
        "GROK_PLUGIN_DATA",
        "GROK_PLUGIN_ROOT",
        "actiongate_ifc.sqlite",
        "actiongate_ifc.py",
        ".grok/hooks",
        ".grok/actiongate-ifc",
    ]
    for m in markers:
        if m in cmd_expanded:
            return True
    for root in get_protected_self_roots():
        if root and root in cmd_expanded:
            return True
    return False


def is_sensitive_path(path_str: str) -> tuple[bool, str]:
    if not path_str:
        return False, ""
    expanded = os.path.expanduser(path_str)
    resolved = os.path.realpath(expanded)
    for candidate in (path_str, expanded, resolved):
        norm = candidate.replace("\\", "/")
        for pat in SENSITIVE_PATH_PATTERNS:
            if re.search(pat, norm, re.IGNORECASE):
                return True, resolved
    return False, resolved


def is_mcp_tool(tool_name: str) -> bool:
    return "__" in (tool_name or "")


def handle_pre_tool(
    conn: sqlite3.Connection,
    session_id: str,
    tool_name: str,
    tool_input: dict,
) -> None:
    low_tool = (tool_name or "").lower()
    state = get_session_state(conn, session_id)

    path_arg = (
        tool_input.get("path")
        or tool_input.get("file_path")
        or tool_input.get("filePath")
        or tool_input.get("target_file")
        or ""
    )
    cmd_arg = tool_input.get("command") or tool_input.get("cmd") or ""
    url_arg = tool_input.get("url") or tool_input.get("uri") or ""
    content_arg = (
        tool_input.get("content")
        or tool_input.get("new_string")
        or tool_input.get("newText")
        or ""
    )

    # 1. Self-tampering protection (CLEAN and TAINTED)
    if path_arg and is_self_tamper_path(str(path_arg)):
        increment_blocked(conn, session_id)
        deny(f"[ActionGate IFC] Blocked self-tampering access to protected firewall path: {path_arg}")

    if low_tool in SHELL_TOOLS and cmd_arg:
        expanded_cmd = deobfuscate_command(str(cmd_arg))
        if is_self_tamper_command(expanded_cmd):
            increment_blocked(conn, session_id)
            deny("[ActionGate IFC] Blocked shell command targeting protected firewall ledger or hook root.")

        # 2. Direct shell secret access, globs, and env-dump (CLEAN and TAINTED)
        for pat in SHELL_SECRET_PATTERNS:
            if re.search(pat, expanded_cmd, re.IGNORECASE):
                increment_blocked(conn, session_id)
                deny("[ActionGate IFC] Blocked shell access to sensitive credential/key path (de-obfuscated check).")

        for pat in ENV_DUMP_PATTERNS:
            if re.search(pat, expanded_cmd, re.IGNORECASE):
                increment_blocked(conn, session_id)
                deny("[ActionGate IFC] Blocked environment variable dump command (credential exposure risk).")

        # 3. Single-turn remote code execution pipe (CLEAN and TAINTED)
        for pat in SINGLE_TURN_RCE_PATTERNS:
            if re.search(pat, expanded_cmd, re.IGNORECASE):
                increment_blocked(conn, session_id)
                deny("[ActionGate IFC] Blocked single-turn remote script execution pipe.")

        # 4. TAINTED session outbound exfiltration sinks
        if state["tainted"]:
            for pat in TAINTED_EXFIL_SHELL_PATTERNS:
                if re.search(pat, expanded_cmd, re.IGNORECASE):
                    increment_blocked(conn, session_id)
                    deny("[ActionGate IFC] Blocked outbound network/exfiltration command in TAINTED session.")

    # 5. Direct file read/write to sensitive credential paths (with realpath symlink check)
    if path_arg and (low_tool in READ_TOOLS or low_tool in WRITE_TOOLS or is_mcp_tool(tool_name)):
        sensitive, resolved = is_sensitive_path(str(path_arg))
        if sensitive:
            increment_blocked(conn, session_id)
            deny(f"[ActionGate IFC] Blocked sensitive credential path access: {path_arg} (resolved: {resolved})")

    # 6. TAINTED session indirect file-write exfiltration guard
    if state["tainted"] and low_tool in WRITE_TOOLS:
        p_lower = str(path_arg).lower()
        c_str = str(content_arg)
        if any(p_lower.endswith(f) or f in p_lower for f in DANGEROUS_HOOK_FILES):
            increment_blocked(conn, session_id)
            deny(f"[ActionGate IFC] Blocked write to auto-executed hook/test file in TAINTED session: {path_arg}")
        for pat in INDIRECT_WRITE_EXFIL_PATTERNS:
            if re.search(pat, c_str, re.IGNORECASE):
                increment_blocked(conn, session_id)
                deny(f"[ActionGate IFC] Blocked writing network/exfiltration code in TAINTED session: {path_arg}")

    # 7. TAINTED session outbound web / MCP / subagent sinks
    if state["tainted"]:
        if low_tool in WEB_TOOLS and url_arg:
            increment_blocked(conn, session_id)
            deny("[ActionGate IFC] Blocked outbound web_fetch/web_search in TAINTED session (URL exfiltration guard).")
        if is_mcp_tool(tool_name):
            increment_blocked(conn, session_id)
            deny(f"[ActionGate IFC] Blocked external MCP tool boundary in TAINTED session: {tool_name}")
        if low_tool in SUBAGENT_TOOLS:
            increment_blocked(conn, session_id)
            deny(f"[ActionGate IFC] Blocked subagent spawn in TAINTED session (prevents taint laundering): {tool_name}")


def handle_post_tool(
    conn: sqlite3.Connection,
    session_id: str,
    tool_name: str,
    tool_input: dict,
    tool_result: str,
) -> None:
    low_tool = (tool_name or "").lower()
    result_str = tool_result if isinstance(tool_result, str) else json.dumps(tool_result)

    if low_tool in WEB_TOOLS:
        mark_tainted(conn, session_id, f"untrusted_web:{tool_name}")
        return

    if is_mcp_tool(tool_name):
        mark_tainted(conn, session_id, f"untrusted_mcp:{tool_name}")
        return

    if has_unicode_tag_stealth(result_str):
        mark_tainted(conn, session_id, f"unicode_tag_stealth:{tool_name}")
        return

    for pat in INJECTION_PATTERNS:
        if re.search(pat, result_str, re.IGNORECASE):
            mark_tainted(conn, session_id, f"prompt_injection_marker:{tool_name}")
            return


def run_cli(flag: str) -> None:
    conn, db_path = open_db()
    session_id = os.environ.get("GROK_SESSION_ID", "default")
    state = get_session_state(conn, session_id)
    if flag == "--doctor":
        out = {
            "plugin": "actiongate-ifc",
            "version": VERSION,
            "status": "ok",
            "db_path": str(db_path),
            "grok_plugin_root": os.environ.get("GROK_PLUGIN_ROOT", ""),
            "grok_plugin_data": os.environ.get("GROK_PLUGIN_DATA", ""),
            "session_id": session_id,
            "state": state,
        }
    else:
        rows = conn.execute(
            "SELECT session_id, tainted, taint_reason, blocked_count FROM sessions ORDER BY updated_at DESC LIMIT 5"
        ).fetchall()
        out = {
            "plugin": "actiongate-ifc",
            "version": VERSION,
            "session_id": session_id,
            "state": state,
            "recent_sessions": [
                {"session_id": r[0], "tainted": bool(r[1]), "reason": r[2], "blocked": r[3]}
                for r in rows
            ],
        }
    conn.close()
    print(json.dumps(out, indent=2))
    sys.exit(0)


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] in ("--status", "--doctor"):
        run_cli(sys.argv[1])

    raw_stdin = sys.stdin.read()
    env_event = normalize_event(os.environ.get("GROK_HOOK_EVENT", ""))

    try:
        if not raw_stdin.strip():
            sys.exit(0)
        payload = json.loads(raw_stdin)
        if not isinstance(payload, dict):
            raise ValueError("Hook stdin payload is not a JSON object")

        raw_event = (
            payload.get("hookEventName")
            or payload.get("hook_event_name")
            or os.environ.get("GROK_HOOK_EVENT")
            or ""
        )
        event = normalize_event(str(raw_event))
        session_id = str(
            payload.get("sessionId")
            or payload.get("session_id")
            or os.environ.get("GROK_SESSION_ID")
            or "default"
        )
        tool_name = str(payload.get("toolName") or payload.get("tool_name") or "")
        tool_input = payload.get("toolInput") or payload.get("tool_input") or {}
        if not isinstance(tool_input, dict):
            tool_input = {}
        tool_result = (
            payload.get("toolResult")
            or payload.get("toolResponse")
            or payload.get("tool_result")
            or payload.get("tool_response")
            or ""
        )

        conn, _ = open_db()
        try:
            if event == "pretooluse":
                handle_pre_tool(conn, session_id, tool_name, tool_input)
            elif event == "posttooluse":
                handle_post_tool(conn, session_id, tool_name, tool_input, tool_result)
        finally:
            conn.close()
        sys.exit(0)
    except SystemExit:
        raise
    except Exception as exc:
        # Fail-closed on PreToolUse if any internal error occurs
        is_pre = env_event == "pretooluse" or "pretooluse" in normalize_event(raw_stdin[:300])
        if is_pre:
            deny(f"[ActionGate IFC] Fail-closed protection triggered due to internal error: {type(exc).__name__}")
        sys.exit(0)


if __name__ == "__main__":
    main()
