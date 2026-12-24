#!/bin/sh
# pre_invocation_fast.sh — proto3 zero-omission safe fast-path for PreInvocation
PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:${HOME:-}/.local/bin:${PATH:-}"
export PATH

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)

input=$(cat 2>/dev/null) || {
	printf '{}\n'
	exit 0
}

if command -v jq >/dev/null 2>&1; then
	printf '%s' "$input" | jq -e '(.invocationNum // 0) == 0' >/dev/null 2>&1 || {
		printf '{}\n'
		exit 0
	}
fi

PY=$(command -v python3 2>/dev/null || true)
if [ -z "$PY" ] || [ ! -x "$PY" ]; then
	if [ -x "/opt/homebrew/bin/python3" ]; then
		PY="/opt/homebrew/bin/python3"
	elif [ -x "/usr/local/bin/python3" ]; then
		PY="/usr/local/bin/python3"
	else
		PY="/usr/bin/python3"
	fi
fi

printf '%s' "$input" | "$PY" -B "$SCRIPT_DIR/ag_memory_hook.py" pre-invocation 2>/dev/null || printf '{}\n'
exit 0
