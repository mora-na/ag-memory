#!/bin/sh
# pre_invocation_fast.sh — proto3 zero-omission safe fast-path for PreInvocation
PATH="/opt/homebrew/opt/python@3.12/libexec/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:${HOME:-}/.local/bin:${PATH:-}"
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

printf '%s' "$input" | "$PY" -B "$SCRIPT_DIR/ag_memory_hook.py" pre-invocation 2>/dev/null || printf '{}\n'
exit 0
