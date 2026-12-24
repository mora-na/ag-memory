# ag-memory (v2.5.0 baseline)

Zero-intrusion, local-first project and temporal memory system for AI coding agents, backed by external per-project SQLite WAL/FTS5, lifecycle hooks, and a pure-stdlib JSON-RPC stdio MCP server.

> This is the sanitized `v2.5.0` baseline commit before the modular `v3.0.0` architecture release.

## Setup

```bash
python3 -B ./bin/install.py --data-dir "${AG_MEMORY_DIR:-$HOME/.local/share/ag-memory}"
```

See `plugin.json`, `mcp_config.json`, `hooks.json`, and `templates/sidecar.json.tmpl` for wiring details.
