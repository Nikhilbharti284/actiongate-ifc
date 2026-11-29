---
description: Verify that ActionGate IFC hooks, writable plugin data directory, and SQLite WAL taint store are healthy.
---
Run the self-check command below and report whether ActionGate IFC is active and healthy:

    python3 "${GROK_PLUGIN_ROOT}/bin/actiongate_ifc.py" --doctor
