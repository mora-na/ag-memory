#!/bin/sh
# run_hook.sh — portable Python >= 3.10 resolver wrapper for ag-memory lifecycle hooks
PATH="/opt/homebrew/opt/python@3.12/libexec/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:${HOME:-}/.local/bin:${PATH:-}"
export PATH

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)

PY="${AG_MEMORY_PYTHON:-}"
if [ -z "$PY" ] || [ ! -x "$PY" ]; then
	PY=$(command -v python3 2>/dev/null || true)
fi
if [ -z "$PY" ] || [ ! -x "$PY" ]; then
	for cand in /opt/homebrew/opt/python@3.12/libexec/bin/python3 /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do
		if [ -x "$cand" ]; then
			PY="$cand"
			break
		fi
	done
fi

if [ -z "$PY" ] || [ ! -x "$PY" ]; then
	if [ "${1:-}" = "stop" ]; then
		printf '{"decision":"allow"}\n'
	else
		printf '{}\n'
	fi
	exit 0
fi

exec "$PY" -B "$SCRIPT_DIR/ag_memory_hook.py" "$@"
