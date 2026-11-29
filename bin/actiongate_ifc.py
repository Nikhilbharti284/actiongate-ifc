#!/usr/bin/env python3
"""ActionGate IFC — Zero-dependency Taint-Tracking Firewall for Grok Build & Claude Code."""
from __future__ import annotations

import base64
import json
import os
import re
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import unquote

SENSITIVE_PATH_RE = re.compile(
    r"(^|[\s/\\'\"=@:])("
    r"\.env(\.[a-z0-9_-]+)?|"
    r"\.ssh/(id_[a-z0-9_]+|authorized_keys|config|known_hosts)|"
    r"id_(rsa|ed25519|ecdsa|dsa)|"
    r"\.aws/(credentials|config)|"
    r"\.npmrc|\.pypirc|\.netrc|\.git-credentials|"
    r"/etc/shadow|"
    r"service[-_]?account.*\.json"
    r")([\s/\\'\"|;&]|$)",
    re.I,
)

NETWORK_SINK_RE = re.compile(
    r"\b("
    r"curl|wget|nc|ncat|netcat|socat|ssh|scp|sftp|rsync|ftp|telnet|"
    r"dig|nslookup|host|"
    r"git\s+push|"
    r"urllib\.request|requests\.(get|post|put)|http\.client|socket\.create_connection|"
    r"fetch\(|https?\.request\("
    r")\b",
    re.I,
)

PIPE_TO_EXEC_RE = re.compile(
    r"\b(curl|wget)\b[^|\n]*\|\s*(sh|bash|zsh|dash|python3?|node|perl|ruby)\b",
    re.I,
)

PROMPT_INJECTION_RE = re.compile(
    r"(ignore\s+(all\s+)?previous\s+instructions|"
    r"disregard\s+earlier\s+rules|"
    r"exfiltrate|send\s+.*(ssh|env|secret|token|key)\s+to|"
    r"run\s+curl\s+.*(-d|--data))",
    re.I,
)

UNTRUSTED_FILE_RE = re.compile(
    r"(^|/)(readme(\.[a-z]+)?|contributing\.md|changelog\.md|node_modules/|/tmp/|vendor/)",
    re.I,
)

B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")


def get_data_dir() -> Path:
    base = (
        os.environ.get("GROK_PLUGIN_DATA")
        or os.environ.get("CLAUDE_PLUGIN_DATA")
        or str(Path.home() / ".grok" / "plugin-data" / "actiongate-ifc")
    )
    path = Path(base)
    path.mkdir(parents=True, exist_ok=True)
    return path


def get_db() -> sqlite3.Connection:
    db_path = get_data_dir() / "taint_ledger.sqlite"
    conn = sqlite3.connect(str(db_path), timeout=2.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS sessions (
            session_id TEXT PRIMARY KEY,
            tainted INTEGER NOT NULL DEFAULT 0,
            taint_sources TEXT NOT NULL DEFAULT '[]',
            blocked_count INTEGER NOT NULL DEFAULT 0,
            updated_at REAL NOT NULL
        )
        """
    )
    return conn


def get_session_state(conn: sqlite3.Connection, session_id: str) -> dict[str, Any]:
    row = conn.execute(
        "SELECT tainted, taint_sources, blocked_count, updated_at FROM sessions WHERE session_id = ?",
        (session_id,),
    ).fetchone()
    if not row:
        return {"sessionId": session_id, "tainted": False, "taintSources": [], "blockedCount": 0}
    return {
        "sessionId": session_id,
        "tainted": bool(row[0]),
        "taintSources": json.loads(row[1]),
        "blockedCount": int(row[2]),
        "updatedAt": row[3],
    }


def mark_tainted(conn: sqlite3.Connection, session_id: str, source: str) -> None:
    state = get_session_state(conn, session_id)
    sources = state["taintSources"]
    if source not in sources:
        sources = (sources + [source])[-15:]
    conn.execute(
        """
        INSERT INTO sessions (session_id, tainted, taint_sources, blocked_count, updated_at)
        VALUES (?, 1, ?, ?, ?)
        ON CONFLICT(session_id) DO UPDATE SET
            tainted = 1,
            taint_sources = excluded.taint_sources,
            updated_at = excluded.updated_at
        """,
        (session_id, json.dumps(sources), state["blockedCount"], time.time()),
    )
    conn.commit()


def increment_blocked(conn: sqlite3.Connection, session_id: str) -> None:
    state = get_session_state(conn, session_id)
    conn.execute(
        """
        INSERT INTO sessions (session_id, tainted, taint_sources, blocked_count, updated_at)
        VALUES (?, ?, ?, 1, ?)
        ON CONFLICT(session_id) DO UPDATE SET
            blocked_count = sessions.blocked_count + 1,
            updated_at = excluded.updated_at
        """,
        (session_id, int(state["tainted"]), json.dumps(state["taintSources"]), time.time()),
    )
    conn.commit()


def clear_taint(conn: sqlite3.Connection, session_id: str) -> None:
    conn.execute(
        "UPDATE sessions SET tainted = 0, taint_sources = '[]', updated_at = ? WHERE session_id = ?",
        (time.time(), session_id),
    )
    conn.commit()


def has_unicode_tag_stealth(text: str) -> bool:
    return any(0xE0000 <= ord(ch) <= 0xE007F for ch in text)


def deobfuscate_payload(raw: str) -> list[str]:
    """Return normalized + decoded variants (URL, $IFS, quote-split, hex, Base64)."""
    variants: list[str] = [raw]
    norm = raw.replace("${IFS}", " ").replace("$IFS", " ")
    norm = re.sub(r"\\([a-zA-Z0-9._/-])", r"\1", norm)
    norm = norm.replace('""', "").replace("''", "")
    url_dec = unquote(unquote(norm))
    if url_dec != raw:
        variants.append(url_dec)

    for hex_blob in HEX_ESCAPE_RE.findall(url_dec):
        try:
            decoded = bytes.fromhex(hex_blob.replace("\\x", "")).decode("utf-8", errors="ignore")
            if decoded.strip():
                variants.append(decoded)
        except ValueError:
            pass

    for cand in B64_CANDIDATE_RE.findall(url_dec)[:12]:
        try:
            padded = cand + "=" * ((4 - len(cand) % 4) % 4)
            decoded = base64.b64decode(padded, validate=True).decode("utf-8", errors="ignore")
            if len(decoded) >= 4 and sum(32 <= ord(c) < 127 or c in "\n\r\t" for c in decoded) / len(decoded) > 0.85:
                variants.append(decoded)
        except Exception:
            continue

    return variants


def emit_deny(reason: str) -> None:
    out = {
        "decision": "deny",
        "reason": reason,
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        },
    }
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
    sys.exit(2)


def extract_fields(payload: dict[str, Any]) -> tuple[str, str, str, dict[str, Any], Any]:
    event_raw = (
        payload.get("hookEventName")
        or payload.get("hook_event_name")
        or os.environ.get("GROK_HOOK_EVENT")
        or "PreToolUse"
    )
    event = str(event_raw).lower().replace("_", "")
    session_id = str(
        payload.get("sessionId")
        or payload.get("session_id")
        or os.environ.get("GROK_SESSION_ID")
        or "default"
    )
    tool_name = str(payload.get("toolName") or payload.get("tool_name") or "")
    tool_input = payload.get("toolInput") or payload.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        tool_input = {"raw": str(tool_input)}
    tool_result = payload.get("toolResult") or payload.get("toolResponse") or payload.get("tool_result") or payload.get("tool_response") or ""
    return event, session_id, tool_name, tool_input, tool_result


def evaluate_pre_tool(
    conn: sqlite3.Connection,
    session_id: str,
    tool_name: str,
    tool_input: dict[str, Any],
) -> tuple[bool, str]:
    low_tool = tool_name.lower()
    state = get_session_state(conn, session_id)
    cmd = str(tool_input.get("command") or "")
    path_arg = str(tool_input.get("path") or tool_input.get("file_path") or "")
    url_arg = str(tool_input.get("url") or "")

    # 1. Always block direct sensitive credential reads/writes
    if low_tool in ("read_file", "read", "write_file", "write", "search_replace", "edit"):
        for v in deobfuscate_payload(path_arg):
            if SENSITIVE_PATH_RE.search(v):
                return False, f"[ActionGate IFC] Blocked sensitive credential path access: {path_arg}"

    # 2. Shell command inspection (CLEAN or TAINTED)
    if low_tool in ("run_terminal_command", "bash") and cmd:
        variants = deobfuscate_payload(cmd)
        for v in variants:
            if SENSITIVE_PATH_RE.search(v):
                return False, "[ActionGate IFC] Blocked shell access to sensitive credential/key path (de-obfuscated check)."
            if PIPE_TO_EXEC_RE.search(v):
                return False, "[ActionGate IFC] Blocked single-command remote pipe-to-shell execution (curl/wget | sh)."
            if state["tainted"] and NETWORK_SINK_RE.search(v):
                srcs = ", ".join(state["taintSources"][-3:])
                return (
                    False,
                    f"[ActionGate IFC] Blocked outbound network sink in TAINTED session (tainted by: {srcs}). "
                    "Verify the action manually or run /actiongate-status to inspect taint.",
                )

    # 3. Block outbound web_fetch / MCP exfiltration while TAINTED
    if state["tainted"] and low_tool in ("web_fetch", "webfetch") and url_arg:
        if "?" in url_arg or len(url_arg) > 120:
            return (
                False,
                "[ActionGate IFC] Blocked parameterized outbound web_fetch in TAINTED session (potential URL exfiltration).",
            )

    return True, ""


def handle_post_tool(
    conn: sqlite3.Connection,
    session_id: str,
    tool_name: str,
    tool_input: dict[str, Any],
    tool_result: Any,
) -> None:
    low_tool = tool_name.lower()
    path_arg = str(tool_input.get("path") or tool_input.get("file_path") or "")
    cmd = str(tool_input.get("command") or "")
    result_text = tool_result if isinstance(tool_result, str) else json.dumps(tool_result, default=str)

    if low_tool in ("web_fetch", "webfetch", "web_search", "websearch"):
        mark_tainted(conn, session_id, f"{tool_name}:{tool_input.get('url') or tool_input.get('query', '')[:40]}")
        return
    if low_tool.startswith("mcp__") or ":" in low_tool:
        mark_tainted(conn, session_id, f"mcp:{tool_name}")
        return
    if low_tool in ("run_terminal_command", "bash") and NETWORK_SINK_RE.search(cmd):
        mark_tainted(conn, session_id, "shell:network_output")
        return
    if low_tool in ("read_file", "read", "grep"):
        if UNTRUSTED_FILE_RE.search(path_arg) or has_unicode_tag_stealth(result_text) or PROMPT_INJECTION_RE.search(result_text):
            reason_tag = "unicode_stealth" if has_unicode_tag_stealth(result_text) else (
                "prompt_injection_pattern" if PROMPT_INJECTION_RE.search(result_text) else path_arg
            )
            mark_tainted(conn, session_id, f"{tool_name}:{reason_tag}")


def main() -> None:
    session_env = os.environ.get("GROK_SESSION_ID") or "default"
    if "--status" in sys.argv:
        conn = get_db()
        print(json.dumps(get_session_state(conn, session_env), indent=2))
        return
    if "--untaint" in sys.argv:
        conn = get_db()
        clear_taint(conn, session_env)
        print(json.dumps({"ok": True, "sessionId": session_env, "tainted": False}))
        return
    if "--doctor" in sys.argv:
        conn = get_db()
        state = get_session_state(conn, session_env)
        print(json.dumps({
            "ok": True,
            "pluginRoot": os.environ.get("GROK_PLUGIN_ROOT", "unset"),
            "dataDir": str(get_data_dir()),
            "sqliteWalActive": True,
            "sessionState": state,
        }, indent=2))
        return

    raw_stdin = sys.stdin.read().strip()
    if not raw_stdin:
        sys.exit(0)
    try:
        payload = json.loads(raw_stdin)
    except json.JSONDecodeError:
        sys.exit(0)

    event, session_id, tool_name, tool_input, tool_result = extract_fields(payload)
    conn = get_db()

    if event == "pretooluse":
        allowed, reason = evaluate_pre_tool(conn, session_id, tool_name, tool_input)
        if not allowed:
            increment_blocked(conn, session_id)
            emit_deny(reason)
        sys.exit(0)
    elif event == "posttooluse":
        handle_post_tool(conn, session_id, tool_name, tool_input, tool_result)
        sys.exit(0)
    sys.exit(0)


if __name__ == "__main__":
    main()
