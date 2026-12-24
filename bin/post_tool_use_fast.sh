#!/bin/sh
# post_tool_use_fast.sh — strict read-only run_command whitelist short-circuit for PostToolUse.
# Any error, stderr, shell metacharacter, unknown verb, or mutating command falls through to Python.
PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:${HOME:-}/.local/bin:${PATH:-}"
export PATH

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)

input=$(cat 2>/dev/null) || {
	printf '{}\n'
	exit 0
}

if command -v jq >/dev/null 2>&1; then
	if printf '%s' "$input" | jq -e '
		(.error // "") == ""
		and (.stderr // "") == ""
		and (.toolCall.name // "") == "run_command"
		and ((.toolCall.args.CommandLine // "") | type == "string")
		and (
			(
				((.toolCall.args.CommandLine) | test("^[[:space:]]*(ls|pwd|cat|head|tail|rg|fd|wc)([[:space:]]+[^|&;<>`$\n()]+)?[[:space:]]*$"))
				and ((.toolCall.args.CommandLine) | test("(^|[[:space:]])(--pre|--pre-glob|--exec|--exec-batch|-x|-X)([=[:space:]]|$)") | not)
			)
			or (
				((.toolCall.args.CommandLine) | test("^[[:space:]]*git[[:space:]]+(status|diff|log|show|rev-parse)([[:space:]]+[^|&;<>`$\n()]+)?[[:space:]]*$"))
				and ((.toolCall.args.CommandLine) | test("(^|[[:space:]])(--output|--ext-diff)([=[:space:]]|$)") | not)
			)
		)
	' >/dev/null 2>&1; then
		printf '{}\n'
		exit 0
	fi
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

printf '%s' "$input" | "$PY" -B "$SCRIPT_DIR/ag_memory_hook.py" post-tool-use 2>/dev/null || printf '{}\n'
exit 0
