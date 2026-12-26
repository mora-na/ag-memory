#!/bin/sh
# post_tool_use_fast.sh — strict read-only run_command whitelist short-circuit for PostToolUse (rtk-aware).
# Any error, shell metacharacter, find/mutating verb, or dangerous flag falls through to Python.
PATH="/opt/homebrew/opt/python@3.12/libexec/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:${HOME:-}/.local/bin:${PATH:-}"
export PATH

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)

fail_open() {
	printf '{}\n'
	exit 0
}

if [ -t 0 ]; then
	printf 'post_tool_use_fast.sh: stdin is a TTY; pipe hook JSON or redirect < /dev/null\n' >&2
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

if command -v jq >/dev/null 2>&1; then
	if printf '%s' "$input" | jq -e '
		(
			((.trajectorySource // "") | endswith("AGENT_API"))
			or (((.lastUserInput // "") | sub("^[[:space:]]+"; "")) | startswith("[AG-MEMORY-GC]"))
		)
		or (
			(.error // "") == ""
			and (.stderr // "") == ""
			and ((if (.toolResult | type) == "object" then (.toolResult.stderr // "") else "" end) == "")
			and (.toolCall.name // "") == "run_command"
			and ((.toolCall.args.CommandLine // "") | type == "string")
			and (
				(.toolCall.args.CommandLine) as $raw
				| (($raw | test("\\|\\||[&;<>`$\n()]")) | not)
				and (
					($raw | split("|")) as $stages
					| ($stages | length >= 1)
					and (
						$stages | all(
							(sub("^[[:space:]]*(/opt/homebrew/bin/)?rtk[[:space:]]+((bypass|proxy)[[:space:]]+)?"; "") | sub("^[[:space:]]+"; "") | sub("[[:space:]]+$"; "")) as $cmd
							| ($cmd | length > 0)
							and (
								(
									($cmd | test("^(ls|pwd|cat|head|tail|wc|grep|read|diff|json|uniq|cut|tr|jq)([[:space:]]+[^|&;<>`$\n()]+)?$"))
								)
								or (
									($cmd | test("^(rg|fd)([[:space:]]+[^|&;<>`$\n()]+)?$"))
									and ($cmd | test("(^|[[:space:]])(--pre|--pre-glob|--exec|--exec-batch|-[A-Za-z]*[xX])") | not)
								)
								or (
									($cmd | test("^sort([[:space:]]+[^|&;<>`$\n()]+)?$"))
									and ($cmd | test("(^|[[:space:]])(--output|--compress-program|-[A-Za-z]*o)") | not)
								)
								or (
									($cmd | test("^git([[:space:]]+-C[[:space:]]+[^[:space:]|&;<>`$\n()]+)?[[:space:]]+(status|diff|log|show|rev-parse|ls-files)([[:space:]]+[^|&;<>`$\n()]+)?$"))
									and ($cmd | test("(^|[[:space:]])(--output|--ext-diff)([=[:space:]]|$)") | not)
								)
							)
						)
					)
				)
			)
		)
	' >/dev/null 2>&1; then
		printf '{}\n'
		exit 0
	fi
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

printf '%s' "$input" | "$PY" -B "$SCRIPT_DIR/ag_memory_hook.py" post-tool-use 2>/dev/null || fail_open
exit 0
