# ActionGate IFC

Deterministic Information-Flow Control (IFC) and taint-tracking security firewall plugin for `xai-org/grok-build`.

## Why ActionGate IFC

Terminal coding agents regularly read untrusted files, web pages, and MCP tool outputs while holding access to local credentials (`~/.ssh`, `.env`, cloud keys) and outbound network commands. ActionGate IFC enforces session-level taint tracking locally in Python's standard library with zero external dependencies and zero LLM API calls.

## Key Capabilities

- **Session Taint Ledger (SQLite WAL):** Marks a session as `TAINTED` in `PostToolUse` when untrusted external content, prompt-injection markers, or invisible Unicode TAG characters (`U+E0000..U+E007F`) enter context.
- **PreToolUse Exfiltration Gate:** Blocks outbound network sinks (`curl`, `wget`, `nc`, `scp`, `git push`, `web_fetch`, external MCP sinks) once a session is tainted.
- **Payload De-obfuscation:** Inspects Base64, hex, `$IFS`, and shell-encoded payloads before evaluating commands.
- **Direct Secret Protection:** Blocks reads and writes targeting sensitive credential paths (`.env`, `~/.ssh/*`, `~/.aws/*`, private keys) even in clean sessions.
- **Native Grok Build Hook Contract:** Handles camelCase (`toolName`, `toolInput`, `sessionId`, `hookEventName`) and Claude-compatible snake_case payloads, returning top-level `{"decision": "deny", "reason": "..."}` with exit code `2` to fail closed.

## Commands

- `/actiongate-status` — Inspect current session taint state, recent taint sources, and blocked exfiltration count.
- `/actiongate-doctor` — Verify plugin environment variables, SQLite WAL ledger access, and hook wiring.

## Local Testing and Demo

Run the test suite:

    pytest -v

Run the interactive 15-second terminal demo:

    python3 demo/run_demo.py

## License

Apache-2.0

## Design Note: Intentional Matcher Omission

`hooks/hooks.json` intentionally omits tool regex matchers for zero-alias-drift IFC enforcement across native shell/file aliases (`run_terminal_command`, `run_terminal_cmd`, `write`, `write_file`) and dynamic `<server>__<tool>` MCP boundaries. Runtime overhead stays under 65 ms per hook call with zero network I/O and zero external dependencies.

## Design Note: Intentional Matcher Omission

`hooks/hooks.json` intentionally omits tool regex matchers for zero-alias-drift IFC enforcement across native shell/file aliases (`run_terminal_command`, `run_terminal_cmd`, `write`, `write_file`) and dynamic `<server>__<tool>` MCP boundaries. Runtime overhead stays under 65 ms per hook call with zero network I/O and zero external dependencies.
