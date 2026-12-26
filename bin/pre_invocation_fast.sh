#!/bin/sh
# pre_invocation_fast.sh — proto3 zero-omission safe fast-path for PreInvocation (multi-turn topic-shift aware)
PATH="/opt/homebrew/opt/python@3.12/libexec/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:${HOME:-}/.local/bin:${PATH:-}"
export PATH

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)

fail_open() {
	printf '{}\n'
	exit 0
}

if [ -t 0 ]; then
	printf 'pre_invocation_fast.sh: stdin is a TTY; pipe hook JSON or redirect < /dev/null\n' >&2
	fail_open
fi

if [ -x /usr/bin/timeout ]; then
	input=$(/usr/bin/timeout 1 cat 2>/dev/null) || fail_open
elif command -v timeout >/dev/null 2>&1; then
	input=$(timeout 1 cat 2>/dev/null) || fail_open
elif command -v gtimeout >/dev/null 2>&1; then
	input=$(gtimeout 1 cat 2>/dev/null) || fail_open
else
	input=$(cat 2>/dev/null) || fail_open
fi

if command -v jq >/dev/null 2>&1; then
	# Single jq invocation using @base64 so multiline/tabbed lastUserInput is safe in POSIX /bin/sh
	parsed_b64=$(printf '%s' "$input" | jq -r '
		[
			(if (.invocationNum // 0) == 0 then "1" else "0" end),
			(if (((.trajectorySource // "") | endswith("AGENT_API"))
				or (((.lastUserInput // "") | sub("^[[:space:]]+"; "")) | startswith("[AG-MEMORY-GC]"))
				or (((.lastUserInput // "") | gsub("^[[:space:]]+|[[:space:]]+$"; "")) | length == 0))
			then "1" else "0" end),
			(.conversationId // "unknown" | tostring),
			((.lastUserInput // "") | gsub("^[[:space:]]+|[[:space:]]+$"; ""))
		] | map(@base64) | join(" ")
	' 2>/dev/null || printf '')
	if [ -n "$parsed_b64" ]; then
		IFS=' ' read -r f_first f_skip f_conv f_query <<EOF
$parsed_b64
EOF
		if [ -n "$f_first" ] && [ -n "$f_skip" ] && [ -n "$f_conv" ] && [ -n "$f_query" ]; then
			is_first=$(printf '%s' "$f_first" | base64 -d 2>/dev/null || printf '1')
			should_skip=$(printf '%s' "$f_skip" | base64 -d 2>/dev/null || printf '0')
			if [ "$is_first" != "1" ]; then
				if [ "$should_skip" = "1" ]; then
					printf '{}\n'
					exit 0
				fi
				# Mirror lib/ag_memory/config.py resolve_data_dir() verbatim (ignoring unexpanded ${...})
				_is_valid_dir() {
					# shellcheck disable=SC2016
					[ -n "$1" ] && case "$1" in *'${'*) return 1 ;; esac
				}
				DATA_DIR=""
				if _is_valid_dir "${AG_MEMORY_DIR:-}"; then
					DATA_DIR="$AG_MEMORY_DIR"
				else
					_xdg_dir=""
					if _is_valid_dir "${XDG_DATA_HOME:-}"; then
						_xdg_dir="${XDG_DATA_HOME}/ag-memory"
					fi
					_legacy_dir="${HOME:-}/.local/share/ag-memory"
					if [ -n "$_xdg_dir" ] && [ -f "$_xdg_dir/registry.db" ]; then
						DATA_DIR="$_xdg_dir"
					elif [ -f "$_legacy_dir/registry.db" ]; then
						DATA_DIR="$_legacy_dir"
					elif _is_valid_dir "${PLUGIN_DATA:-}"; then
						DATA_DIR="$PLUGIN_DATA"
					elif [ -n "$_xdg_dir" ]; then
						DATA_DIR="$_xdg_dir"
					else
						DATA_DIR="$_legacy_dir"
					fi
				fi
				if [ -d "$DATA_DIR/locks" ] && command -v shasum >/dev/null 2>&1; then
					conv_id=$(printf '%s' "$f_conv" | base64 -d 2>/dev/null || printf 'unknown')
					trimmed_q=$(printf '%s' "$f_query" | base64 -d 2>/dev/null || printf '')
					chash=$(printf '%s' "$conv_id" | shasum -a 256 | cut -c1-16)
					qfile="$DATA_DIR/locks/qhash_${chash}"
					if [ -f "$qfile" ]; then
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

printf '%s' "$input" | "$PY" -B "$SCRIPT_DIR/ag_memory_hook.py" pre-invocation 2>/dev/null || fail_open
exit 0
