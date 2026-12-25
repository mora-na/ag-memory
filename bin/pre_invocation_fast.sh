#!/bin/sh
# pre_invocation_fast.sh — proto3 zero-omission safe fast-path for PreInvocation (multi-turn topic-shift aware)
PATH="/opt/homebrew/opt/python@3.12/libexec/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:${HOME:-}/.local/bin:${PATH:-}"
export PATH

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)

input=$(cat 2>/dev/null) || {
	printf '{}\n'
	exit 0
}

if command -v jq >/dev/null 2>&1; then
	is_first=$(printf '%s' "$input" | jq -r 'if (.invocationNum // 0) == 0 then "1" else "0" end' 2>/dev/null || printf '1')
	if [ "$is_first" != "1" ]; then
		# Short-circuit empty input, GC sidecar, or AGENT_API calls immediately
		should_skip=$(printf '%s' "$input" | jq -r '
			if (((.trajectorySource // "") | endswith("AGENT_API"))
				or (((.lastUserInput // "") | sub("^[[:space:]]+"; "")) | startswith("[AG-MEMORY-GC]"))
				or (((.lastUserInput // "") | gsub("^[[:space:]]+|[[:space:]]+$"; "")) | length == 0))
			then "1" else "0" end
		' 2>/dev/null || printf '0')
		if [ "$should_skip" = "1" ]; then
			printf '{}\n'
			exit 0
		fi
		# Short-circuit unchanged user prompt on follow-up invocations via qhash cache file
		DATA_DIR="${AG_MEMORY_DIR:-${HOME:-}/.local/share/ag-memory}"
		if [ -d "$DATA_DIR/locks" ] && command -v shasum >/dev/null 2>&1; then
			conv_id=$(printf '%s' "$input" | jq -r '.conversationId // "unknown"' 2>/dev/null || printf 'unknown')
			chash=$(printf '%s' "$conv_id" | shasum -a 256 | cut -c1-16)
			qfile="$DATA_DIR/locks/qhash_${chash}"
			if [ -f "$qfile" ]; then
				trimmed_q=$(printf '%s' "$input" | jq -r '(.lastUserInput // "") | gsub("^[[:space:]]+|[[:space:]]+$"; "")' 2>/dev/null || printf '')
				cur_qh=$(printf '%s' "$trimmed_q" | shasum -a 256 | cut -c1-24)
				prev_qh=$(cat "$qfile" 2>/dev/null || printf '')
				if [ -n "$cur_qh" ] && [ "$cur_qh" = "$prev_qh" ]; then
					printf '{}\n'
					exit 0
				fi
			fi
		fi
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

printf '%s' "$input" | "$PY" -B "$SCRIPT_DIR/ag_memory_hook.py" pre-invocation 2>/dev/null || printf '{}\n'
exit 0
