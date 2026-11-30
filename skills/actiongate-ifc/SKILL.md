---
name: actiongate-ifc
description: Inspect ActionGate IFC session taint status and diagnose blocked exfiltration attempts in Grok Build.
---
# ActionGate IFC Firewall Skill

ActionGate IFC enforces Information-Flow Control (IFC) across tool calls:
1. CLEAN sessions allow normal development commands while blocking direct sensitive credential reads (`.env`, `~/.ssh/*`, `~/.aws/credentials`) and single-command source-to-sink pipelines (`curl ... | sh`).
2. TAINTED sessions are triggered automatically in `PostToolUse` when untrusted external content (`web_fetch`, `web_search`, `<server>__*` MCP boundaries, or prompt-injection/Unicode TAG payloads) enters context.
3. Once TAINTED, `PreToolUse` blocks outbound network sinks (`curl`, `wget`, `nc`, `scp`, `git push`, Python `urllib`/socket, Node `fetch`, `dig`), `spawn_subagent`, and indirect script writes even when obfuscated with Base64, hex, or `$IFS`.

Commands:
- Status: `python3 "${GROK_PLUGIN_ROOT}/bin/actiongate_ifc.py" --status`
- Health check: `python3 "${GROK_PLUGIN_ROOT}/bin/actiongate_ifc.py" --doctor`
