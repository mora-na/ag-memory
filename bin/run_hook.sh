#!/bin/sh
# run_hook.sh — portable Python >= 3.10 resolver wrapper for ag-memory lifecycle hooks
PATH="/opt/homebrew/opt/python@3.12/libexec/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:${HOME:-}/.local/bin:${PATH:-}"
export PATH

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
MODE="${1:-}"

fail_open() {
	if [ "$MODE" = "stop" ]; then
		printf '{"decision":"allow"}\n'
	else
		printf '{}\n'
	fi
	exit 0
}

if [ -t 0 ]; then
	printf 'run_hook.sh: stdin is a TTY; pipe hook JSON or redirect < /dev/null\n' >&2
	fail_open
fi

if [ -x /usr/bin/timeout ]; then
	input=$(/usr/bin/timeout 2 cat 2>/dev/null) || fail_open
elif command -v timeout >/dev/null 2>&1; then
	input=$(timeout 2 cat 2>/dev/null) || fail_open
elif command -v gtimeout >/dev/null 2>&1; then
	input=$(gtimeout 2 cat 2>/dev/null) || fail_open
else
	input=$(cat 2>/dev/null) || fail_open
fi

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
	fail_open
fi

printf '%s' "$input" | "$PY" -B "$SCRIPT_DIR/ag_memory_hook.py" "$@" 2>/dev/null || fail_open
exit 0
