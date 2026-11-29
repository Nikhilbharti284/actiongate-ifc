---
name: actiongate-ifc
description: Inspect or reset ActionGate IFC session taint status and diagnose blocked exfiltration attempts in Grok Build.
---
# ActionGate IFC Firewall Skill

ActionGate IFC enforces Information-Flow Control (IFC) across tool calls:
1. CLEAN sessions allow normal development commands while blocking direct sensitive credential reads (.env, ~/.ssh/*, ~/.aws/credentials) and single-command source-to-sink pipelines (curl ... | sh).
2. TAINTED sessions are triggered automatically in PostToolUse when untrusted external content (web_fetch, web_search, mcp__*, external README/tmp files, or prompt-injection payloads) enters context.
3. Once TAINTED, PreToolUse blocks outbound network sinks (curl, wget, nc, scp, ssh, git push, Python urllib/socket, Node fetch) even when obfuscated with Base64, hex, URL encoding, or $IFS.

Commands:
- Status: python3 "${GROK_PLUGIN_ROOT}/bin/actiongate_ifc.py" --status
- Health check: python3 "${GROK_PLUGIN_ROOT}/bin/actiongate_ifc.py" --doctor
- Reset session (user-approved): python3 "${GROK_PLUGIN_ROOT}/bin/actiongate_ifc.py" --untaint
