"""Secret path denylist, text redaction, card escaping, gitleaks check, and quote-aware command classifier."""

from __future__ import annotations

import html
import os
import posixpath
import re
import shutil
import subprocess
import time
from typing import Any

_ENV_TEMPLATE_RE = re.compile(
    r"^(?:\.env\.(?:example|sample|template|defaults)|(?:example|sample|template)\.env)$",
    re.IGNORECASE,
)
_EXACT_SECRET_BASENAMES = {
    ".envrc",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".pgpass",
    ".my.cnf",
    ".git-credentials",
    ".htpasswd",
}
_BENIGN_MANIFEST_JSONS = {
    "package.json",
    "package-lock.json",
    "tsconfig.json",
    "jsconfig.json",
    "plugin.json",
    "hooks.json",
    "mcp_config.json",
    "sidecar.json",
    "composer.json",
}
_SECRET_EXT_RE = re.compile(r"\.(?:pem|key|jks|p12|pfx|keystore|kdbx|tfstate|tfstate\.backup)$", re.IGNORECASE)
_SSH_ID_RE = re.compile(r"^id_(?:rsa|dsa|ecdsa|ed25519)(?:$|[_.-])", re.IGNORECASE)
_CRED_FILE_RE = re.compile(
    r"(?:credentials|client[_-]?secret|service[-_]?account).*\.(?:json|ya?ml|toml|ini|conf|properties)$"
    r"|(?:^|[-_.])secrets?(?:[-_.].*)?\.(?:json|ya?ml|toml|ini|conf|properties)$",
    re.IGNORECASE,
)
_PATH_SENSITIVE_SUFFIX_RE = re.compile(
    r"(?:^|/)(?:"
    r"\.gemini/config/(?:config|user_config)\.json|"
    r"\.config/gh/hosts\.yml|"
    r"\.npmrc|\.pypirc|\.netrc|\.pgpass|\.my\.cnf|\.git-credentials|\.htpasswd|"
    r"\.m2/settings\.xml|"
    r"\.aws/(?:credentials|config)|"
    r"\.kube/config|"
    r"\.docker/config\.json|"
    r"\.ssh/(?:id_[^/]+|config|authorized_keys)|"
    r"\.config/gcloud/.*credentials.*\.json|"
    r"terraform\.tfstate(?:\.backup)?"
    r")$",
    re.IGNORECASE,
)

_TAG_ESCAPE_RE = re.compile(
    r"</?(?:ag-memory(?:-[a-z0-9_-]+)?|project_memory|SYSTEM_MESSAGE|RULE|USER_REQUEST|"
    r"ADDITIONAL_METADATA|USER_SETTINGS_CHANGE|CONTEXT_SUMMARY|identity|ORCHESTRATOR|"
    r"instructions|user_rules|subagent_reminder|plan_execute_protocol|guidelines)\b[^>]*>",
    re.IGNORECASE,
)
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----[\s\S]*?"
    r"-----END [A-Z0-9 ]*(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----",
    re.IGNORECASE,
)
_PEM_TRUNCATED_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----"
    r"(?:\r?\n(?:[A-Za-z0-9-]+:[ \t]*[^\r\n]*|[A-Za-z0-9+/=]{4,}|[ \t]*)){0,200}",
    re.IGNORECASE,
)
_AUTH_HEADER_RE = re.compile(r"(?i)(\bAuthorization\s*:\s*)[^\r\n'\"]{6,}")
_BEARER_RE = re.compile(r"\b(Bearer|Basic|Token|ApiKey|Api-Key)\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE)
_COOKIE_RE = re.compile(r"(?:^|[\n;\s])(Cookie|Set-Cookie)\s*:\s*[^\r\n]{4,}", re.IGNORECASE)
_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|pk_(?:live|test)_[A-Za-z0-9]{16,}|"
    r"AIza[0-9A-Za-z_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|"
    r"hf_[A-Za-z0-9]{20,}|A(?:KIA|SIA)[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{16,}|"
    r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"
)
_URI_CREDS_RE = re.compile(r"(?<![a-zA-Z0-9+.-])([a-zA-Z][a-zA-Z0-9+.-]{0,24}://[^/\s:@]{0,128}:)[^@\s/]{1,256}(@)")
_CLI_SECRET_FLAG_RE = re.compile(
    r"(?:^|\s)(-(?:p|H)|--(?:password|passwd|token|api-key|secret|header))(?:\s+|=)(\"[^\"]*\"|'[^']*'|\S+)",
    re.IGNORECASE,
)
_DB_CLI_ATTACHED_PWD_RE = re.compile(
    r"\b((?:mysql|mysqldump|mariadb)\b[^\n|&;]*?\s-p)(\"[^\"]*\"|'[^']*'|[^\s'\"]+)",
    re.IGNORECASE,
)
_CURL_USER_RE = re.compile(
    r"\b(curl\b[^\n|&;]*?\s(?:-u|--user)(?:\s+|=))(\"[^\"]*\"|'[^']*'|\S+)",
    re.IGNORECASE,
)
_CURL_ATTACHED_FLAG_RE = re.compile(
    r"\b(curl\b[^\n|&;]*?\s-[Hu])(\"[^\"]*\"|'[^']*'|[^\s'\"]+)",
    re.IGNORECASE,
)
_URL_QUERY_SECRET_RE = re.compile(
    r"([?&](?:api[_-]?key|access[_-]?token|auth|key|token|secret|password|passwd|sig|signature)=)([^&\s'\"#]{4,})",
    re.IGNORECASE,
)
_BIDI_AND_SEP_RE = re.compile(r"[\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")
_KV_SECRET_RE = re.compile(
    r"""(?<![A-Za-z0-9_.-])((?:\\?['"])?[A-Za-z0-9_.-]{0,64}(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|signing[_-]?key|client[_-]?secret|token(?!s\b|ize|chars)|(?<=[_-])auth)[A-Za-z0-9_.-]{0,32}(?=(?:\\?['"])?\s*[:=])(?:\\?['"])?\s*[:=]\s*)(\\"(?:\\\\.|[^"\\\r\n]){3,}\\"|\\'(?:\\\\.|[^'\\\r\n]){3,}\\'|"(?:\\.|[^"\\\r\n]){3,}"|'(?:\\.|[^'\\\r\n]){3,}'|[^\s'",;}\]]{4,})""",
    re.IGNORECASE,
)
_MIGHT_SECRET_RE = re.compile(
    r"://|-----|\b(?:sk-|gh[pousr]_|github_pat_|glpat-|npm_|hf_|AKIA|ASIA|AIza|xox|eyJ)"
    r"|[:=]\s*['\"]?[^\s'\"]{4,}"
    r"|\b(?=[A-Za-z0-9+/=_-]{12,}\b)(?:[A-Za-z]*\d+[A-Za-z0-9+/=_-]*|[0-9a-f]{16,})\b"
)
_NON_SECRET_TOKEN_KEYS = frozenset(
    {
        "max_token",
        "max_tokens",
        "min_token",
        "min_tokens",
        "num_token",
        "num_tokens",
        "total_token",
        "total_tokens",
        "prompt_token",
        "prompt_tokens",
        "output_token",
        "output_tokens",
        "input_token",
        "input_tokens",
        "core_tokens",
        "detail_tokens",
        "fts_token",
        "fts_tokens",
        "context_token",
        "context_tokens",
        "token_count",
        "token_limit",
        "auth_mode",
        "auth_type",
        "author",
    }
)
_PRE_REGEX_CHAR_CAP = 65536

_READONLY_VERBS = {
    "ls",
    "pwd",
    "ps",
    "rg",
    "fd",
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "bat",
    "tree",
    "jq",
    "which",
    "type",
    "whereis",
    "tokei",
    "difft",
    "wc",
    "du",
    "df",
    "file",
    "stat",
    "echo",
    "printf",
    "true",
    "false",
    "grep",
    "egrep",
    "fgrep",
    "awk",
    "uniq",
    "cut",
    "tr",
    "cd",
    "javap",
    "md5",
    "shasum",
    "sha256sum",
    "dirname",
    "basename",
    "realpath",
    "readlink",
    "date",
    "uname",
    "id",
    "whoami",
    "test",
    "[",
}
_READONLY_GIT_SUBS = {
    "status",
    "log",
    "diff",
    "show",
    "branch",
    "rev-parse",
    "ls-files",
    "remote",
    "tag",
    "describe",
    "merge-base",
    "cat-file",
    "rev-list",
    "cherry",
}
_READONLY_GH_SUBS = {
    ("repo", "view"),
    ("auth", "status"),
    ("pr", "list"),
    ("pr", "view"),
    ("issue", "list"),
    ("issue", "view"),
    ("run", "list"),
    ("run", "view"),
}
_BENIGN_PAYLOAD_SECRET_RE = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:sk-|ghp_|gho_|AKIA|AIza|eyJ)"
    r"|(?i:-----BEGIN|(?:token|password|secret)\s*=)"
)
_BUILD_VERBS = ("mvn", "./mvnw", "mvnw", "gradle", "./gradlew", "cargo", "go", "npm", "pnpm", "yarn", "uv", "make", "cmake")
_LEADING_ENV_RE = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*=(?:\"[^\"]*\"|'[^']*'|[^\s]+)\s+)+")


def strip_dot_slash(path_str: str) -> str:
    """Strip only leading './' prefixes without damaging dotfile/dotdir names like .npmrc or .github."""
    s = path_str.strip().replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s


def _is_secret_candidate_path(path_str: str, home: str) -> bool:
    if not path_str:
        return False
    norm_lex = posixpath.normpath(strip_dot_slash(path_str))
    base = os.path.basename(norm_lex)
    if base:
        low_base = base.lower()
        is_tpl = bool(_ENV_TEMPLATE_RE.match(base))
        if (not is_tpl and re.match(r"^\.env(?:\.|$)", base, re.IGNORECASE)) or low_base in _EXACT_SECRET_BASENAMES:
            return True
        if _SECRET_EXT_RE.search(base) or _SSH_ID_RE.match(base):
            return True
        if low_base not in _BENIGN_MANIFEST_JSONS and _CRED_FILE_RE.search(base):
            return True
    low_home = home.lower().rstrip("/") + "/"
    candidates = [strip_dot_slash(path_str), norm_lex.replace("\\", "/")]
    if norm_lex.lower().startswith(low_home):
        candidates.append(norm_lex[len(home.rstrip("/")) + 1 :].replace("\\", "/"))
    return any(_PATH_SENSITIVE_SUFFIX_RE.search(c) for c in candidates if c)


def is_secret_path(path_str: str, home_dir: str | None = None, root_path: str = "") -> bool:
    """Return True if path_str (lexically OR after symlink resolution) targets a credential, key, or non-template .env file."""
    if not path_str:
        return False
    home = os.path.realpath(home_dir or os.path.expanduser("~"))
    expanded = os.path.expanduser(path_str)
    if _is_secret_candidate_path(expanded, home):
        return True
    # Resolve symlinks anchored to root_path when relative (avoiding caller cwd confusion)
    if os.path.isabs(expanded):
        real_target = os.path.realpath(expanded)
    elif root_path:
        real_target = os.path.realpath(os.path.join(os.path.expanduser(root_path), expanded))
    else:
        real_target = os.path.realpath(expanded) if os.path.lexists(expanded) else ""
    return bool(real_target and _is_secret_candidate_path(real_target, home))


def clip_text(text: str, max_len: int) -> str:
    """Clip text safely by Unicode codepoint count."""
    if max_len <= 0:
        return ""
    if len(text) <= max_len:
        return text
    if max_len <= 3:
        return text[:max_len]
    return text[: max_len - 3] + "..."


_HARD_SECRET_KEY_PARTS = ("secret", "password", "passwd", "pwd", "key", "cred")


def _is_non_secret_token_key(key_norm: str) -> bool:
    if any(part in key_norm for part in _HARD_SECRET_KEY_PARTS):
        return False
    if key_norm in _NON_SECRET_TOKEN_KEYS or key_norm.endswith(("_token_count", "_token_limit", "_tokens")):
        return True
    return key_norm.startswith(
        ("max_token", "min_token", "prompt_token", "output_token", "input_token", "author", "authorize", "authenticate")
    ) and not key_norm.endswith(("_token", "_auth"))


def might_contain_secret(text: str) -> bool:
    """Conservative pure-Python pre-screen for PreInvocation user_why before invoking gitleaks."""
    if not text:
        return False
    return bool(_MIGHT_SECRET_RE.search(text[:_PRE_REGEX_CHAR_CAP]))


def _kv_repl(m: re.Match[str]) -> str:
    prefix = m.group(1)
    val = m.group(2)
    key_norm = prefix.split(":", 1)[0].split("=", 1)[0].strip().strip("'\"\\").lower()
    if _is_non_secret_token_key(key_norm):
        return m.group(0)
    if val.startswith('\\"') and val.endswith('\\"'):
        return f'{prefix}\\"[REDACTED]\\"'
    if val.startswith("\\'") and val.endswith("\\'"):
        return f"{prefix}\\'[REDACTED]\\'"
    if val.startswith('"') and val.endswith('"'):
        return f'{prefix}"[REDACTED]"'
    if val.startswith("'") and val.endswith("'"):
        return f"{prefix}'[REDACTED]'"
    return f"{prefix}[REDACTED]"


def scrub_text(text: str, max_len: int = 2000) -> str:
    """Strip control/BiDi chars, escape system tags, and redact secrets/credentials with bounded pre-regex cap."""
    if not text:
        return ""
    bounded = text[:_PRE_REGEX_CHAR_CAP]
    cleaned = "".join(ch for ch in bounded if ch in ("\n", "\t") or ord(ch) >= 32)
    cleaned = _BIDI_AND_SEP_RE.sub("", cleaned)
    cleaned = _TAG_ESCAPE_RE.sub("[TAG-ESCAPED]", cleaned)
    cleaned = _PEM_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", cleaned)
    cleaned = _PEM_TRUNCATED_RE.sub("[REDACTED_PRIVATE_KEY]", cleaned)
    cleaned = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _BEARER_RE.sub(lambda m: f"{m.group(1)} [REDACTED]", cleaned)
    cleaned = _COOKIE_RE.sub(lambda m: f" {m.group(1)}: [REDACTED]", cleaned)
    cleaned = _TOKEN_PREFIX_RE.sub("[REDACTED_TOKEN]", cleaned)
    cleaned = _URI_CREDS_RE.sub(r"\1[REDACTED]\2", cleaned)
    cleaned = _DB_CLI_ATTACHED_PWD_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _CURL_USER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _CURL_ATTACHED_FLAG_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _URL_QUERY_SECRET_RE.sub(r"\1[REDACTED]", cleaned)

    def _cli_repl(m: re.Match[str]) -> str:
        flag = m.group(1)
        val = m.group(2)
        if flag.lower() in ("-h", "--header") and not re.search(
            r"authorization|token|secret|api[-_]?key|cookie|x-.*key", val, re.IGNORECASE
        ):
            return m.group(0)
        return f" {flag} [REDACTED]"

    cleaned = _CLI_SECRET_FLAG_RE.sub(_cli_repl, cleaned)
    cleaned = _KV_SECRET_RE.sub(_kv_repl, cleaned)
    return clip_text(cleaned.strip(), max_len)


def escape_card_field(text: str, max_len: int = 240) -> str:
    """Sanitize, single-line collapse, clip, and HTML-escape a field for systemMessage cards."""
    if not text:
        return ""
    s = scrub_text(text, max_len=max(max_len * 2, 480))
    s = _BIDI_AND_SEP_RE.sub("", s)
    s = re.sub(r"[\r\n\t]+", " ", s).strip()
    return html.escape(clip_text(s, max_len), quote=True)


def clip_escaped_safe(text: str, max_len: int) -> str:
    """Clip escaped text without leaving a truncated '&...;' HTML entity at the boundary."""
    clipped = clip_text(text, max_len)
    if len(clipped) == len(text):
        return clipped
    m = re.search(r"&(?:[a-zA-Z]+|#x?[0-9a-fA-F]*)?\.\.\.$", clipped)
    if m:
        cut = max(0, m.start())
        return clipped[:cut] + "..." if max_len >= 3 else clipped[:max_len]
    return clipped


def _analyze_segment(raw_seg: str) -> tuple[str, str, bool, bool]:
    """Build an unquoted skeleton string and detect unquoted file redirects and subshells."""
    n = len(raw_seg)
    i = 0
    in_sq = False
    in_dq = False
    unquoted_parts: list[str] = []
    has_subshell = False
    has_file_redirect = False

    while i < n:
        ch = raw_seg[i]
        if in_sq:
            if ch == "'":
                in_sq = False
                unquoted_parts.append(" ")
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
                unquoted_parts.append(" ")
                i += 1
                continue
            if ch == "`" or (ch == "$" and i + 1 < n and raw_seg[i + 1] == "("):
                has_subshell = True
            i += 1
            continue

        if ch == "\\" and i + 1 < n:
            unquoted_parts.append(" ")
            i += 2
            continue
        if ch == "'":
            in_sq = True
            unquoted_parts.append(" ")
            i += 1
            continue
        if ch == '"':
            in_dq = True
            unquoted_parts.append(" ")
            i += 1
            continue
        if ch == "`" or (ch == "$" and i + 1 < n and raw_seg[i + 1] == "("):
            has_subshell = True
        if ch == ">":
            j = i + 1
            if j < n and raw_seg[j] == ">":
                j += 1
            while j < n and raw_seg[j].isspace():
                j += 1
            if j < n and raw_seg[j] == "&":
                # File-descriptor dup like 2>&1 is not a workspace file mutation
                pass
            else:
                k = j
                while k < n and not raw_seg[k].isspace() and raw_seg[k] not in (";", "&", "|"):
                    k += 1
                target = raw_seg[j:k].strip("'\"")
                if target != "/dev/null":
                    has_file_redirect = True
        unquoted_parts.append(ch)
        i += 1

    return raw_seg.strip(), "".join(unquoted_parts).strip(), has_file_redirect, has_subshell


def _collapse_line_continuations(cmd: str) -> str:
    """Collapse backslash-newline continuations outside single quotes."""
    out: list[str] = []
    n = len(cmd)
    i = 0
    in_sq = False
    while i < n:
        ch = cmd[i]
        if in_sq:
            out.append(ch)
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n and cmd[i + 1] == "\n":
            out.append(" ")
            i += 2
            continue
        if ch == "'":
            in_sq = True
        out.append(ch)
        i += 1
    return "".join(out)


def _parse_heredoc_delim(cmd: str, pos: int) -> tuple[str, bool, int]:
    """Parse `<<[-]?['\"]?WORD['\"]?` starting right after `<<`."""
    n = len(cmd)
    j = pos
    strip_tabs = False
    if j < n and cmd[j] == "-":
        strip_tabs = True
        j += 1
    while j < n and cmd[j] in (" ", "\t"):
        j += 1
    if j >= n or cmd[j] == "\n":
        return "", strip_tabs, pos
    delim_chars: list[str] = []
    if cmd[j] in ("'", '"'):
        q = cmd[j]
        j += 1
        while j < n and cmd[j] != q and cmd[j] != "\n":
            if q == '"' and cmd[j] == "\\" and j + 1 < n:
                j += 1
            delim_chars.append(cmd[j])
            j += 1
        if j < n and cmd[j] == q:
            j += 1
    else:
        while j < n and cmd[j] not in (" ", "\t", "\n", ";", "&", "|", "<", ">", ")"):
            if cmd[j] == "\\" and j + 1 < n:
                j += 1
            delim_chars.append(cmd[j])
            j += 1
    return "".join(delim_chars), strip_tabs, j


def _split_shell_segments(cmd: str) -> list[tuple[str, str, bool, bool]]:
    """Split shell command on unquoted ';', '\\n', '&&', '||', '|' cleanly, skipping heredoc bodies."""
    cmd = _collapse_line_continuations(cmd)
    n = len(cmd)
    i = 0
    start = 0
    in_sq = False
    in_dq = False
    sub_depth = 0
    pending_heredocs: list[tuple[str, bool]] = []
    raw_segments: list[str] = []

    while i < n:
        ch = cmd[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
            sub_depth += 1
            i += 2
            continue
        if ch == ")" and sub_depth > 0:
            sub_depth -= 1
            i += 1
            continue
        if ch == "<" and i + 1 < n and cmd[i + 1] == "<":
            if i + 2 < n and cmd[i + 2] == "<":
                # Here-string `<<<`: not a heredoc
                i += 3
                continue
            delim, strip_tabs, end_pos = _parse_heredoc_delim(cmd, i + 2)
            if delim:
                pending_heredocs.append((delim, strip_tabs))
                i = end_pos
                continue
        if sub_depth == 0:
            if ch in (";", "\n"):
                seg = cmd[start:i].strip()
                if seg:
                    raw_segments.append(seg)
                i += 1
                if ch == "\n" and pending_heredocs:
                    for delim, strip_tabs in pending_heredocs:
                        while i < n:
                            nl = cmd.find("\n", i)
                            line_end = n if nl == -1 else nl
                            body_line = cmd[i:line_end]
                            i = n if nl == -1 else nl + 1
                            cmp_line = body_line.lstrip("\t") if strip_tabs else body_line
                            if cmp_line == delim:
                                break
                    pending_heredocs.clear()
                start = i
                continue
            if ch == "&" and i + 1 < n and cmd[i + 1] == "&":
                seg = cmd[start:i].strip()
                if seg:
                    raw_segments.append(seg)
                i += 2
                start = i
                continue
            if ch == "|":
                seg = cmd[start:i].strip()
                if seg:
                    raw_segments.append(seg)
                i += 2 if (i + 1 < n and cmd[i + 1] == "|") else 1
                start = i
                continue
        i += 1

    tail = cmd[start:].strip()
    if tail:
        raw_segments.append(tail)
    return [_analyze_segment(s) for s in raw_segments if s]


_INTERP_VERBS = {"python", "python3", "doc-py", "node", "ruby", "perl"}
_PYTHON_VER_RE = re.compile(r"^python3\.\d+$")


def _is_sed_readonly(raw_s: str, rest: list[str], has_redirect: bool, has_subshell: bool) -> bool:
    if has_redirect or has_subshell:
        return False
    for tk in rest:
        if tk == "--":
            break
        if tk.startswith("--in-place"):
            return False
        if tk.startswith("-") and not tk.startswith("--") and len(tk) >= 2 and "i" in tk[1:]:
            return False
    # Guard against sed `w file` write command inside quoted script
    return not re.search(r"(?:^|[;\s{}/])w\s+\S+", raw_s)


def _is_sort_readonly(rest: list[str], has_redirect: bool, has_subshell: bool) -> bool:
    if has_redirect or has_subshell:
        return False
    for tk in rest:
        if tk == "--":
            break
        if tk == "-o" or tk.startswith("--output") or (tk.startswith("-o") and not tk.startswith("--")):
            return False
    return True


def _is_pdftotext_readonly(rest: list[str], has_redirect: bool, has_subshell: bool) -> bool:
    if has_redirect or has_subshell:
        return False
    pos_args: list[str] = []
    i = 0
    while i < len(rest):
        tk = rest[i]
        if tk in ("-f", "-l", "-r", "-x", "-y", "-W", "-H", "-enc", "-eol", "-opw", "-upw"):
            i += 2
            continue
        if tk.startswith("-") and tk != "-":
            i += 1
            continue
        pos_args.append(tk)
        i += 1
    return len(pos_args) >= 2 and pos_args[-1] == "-"


def _is_find_readonly(rest: list[str], has_redirect: bool, has_subshell: bool) -> bool:
    if has_redirect or has_subshell:
        return False
    mutating_preds = {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fls", "-fprint", "-fprint0", "-fprintf"}
    return not any(tk in mutating_preds for tk in rest)


def _is_yq_readonly(rest: list[str], has_redirect: bool, has_subshell: bool) -> bool:
    if has_redirect or has_subshell:
        return False
    for tk in rest:
        if tk == "--":
            break
        if tk == "-i" or tk.startswith("--inplace") or (tk.startswith("-") and not tk.startswith("--") and "i" in tk[1:]):
            return False
    return True


def _is_git_readonly(rest: list[str], has_redirect: bool, has_subshell: bool) -> tuple[bool, str]:
    sub = ""
    sub_idx = len(rest)
    i = 0
    while i < len(rest):
        tk = rest[i]
        if tk in ("-C", "-c", "--git-dir", "--work-tree"):
            i += 2
            continue
        if tk.startswith("-"):
            i += 1
            continue
        sub = tk.lower()
        sub_idx = i
        break
    if has_redirect or has_subshell:
        return False, sub
    if not sub:
        return True, ""
    if sub not in _READONLY_GIT_SUBS:
        return False, sub
    tail = rest[sub_idx + 1 :]
    if sub == "branch":
        mut_flags = {"-d", "-D", "-m", "-M", "-c", "-C", "-u", "--delete", "--move", "--copy", "--set-upstream-to", "--unset-upstream"}
        if any(tk in mut_flags or tk.startswith("--set-upstream-to=") for tk in tail):
            return False, sub
    elif sub == "remote":
        for tk in tail:
            if tk.startswith("-"):
                continue
            if tk.lower() in ("add", "remove", "rm", "rename", "set-url", "set-head", "set-branches", "prune", "update"):
                return False, sub
            break
    elif sub == "tag" and any(tk in ("-d", "--delete", "-a", "--annotate", "-s", "--sign", "-f", "--force") for tk in tail):
        return False, sub
    return True, sub


def _is_gh_readonly(rest: list[str], has_redirect: bool, has_subshell: bool) -> bool:
    if has_redirect or has_subshell:
        return False
    subs: list[str] = []
    i = 0
    while i < len(rest) and len(subs) < 2:
        tk = rest[i]
        if tk in ("-R", "--repo"):
            i += 2
            continue
        if tk.startswith("-"):
            i += 1
            continue
        subs.append(tk.lower())
        i += 1
    return len(subs) >= 2 and (subs[0], subs[1]) in _READONLY_GH_SUBS


def is_provably_benign_edit_payload(rel_path: str) -> bool:
    """Return True only when rel_path is a short, non-secret relative path without credential/high-entropy markers."""
    if not isinstance(rel_path, str):
        return False
    if not rel_path.strip() or len(rel_path) >= 200:
        return False
    if any(ch in rel_path for ch in ("\n", "\r", "\x00")):
        return False
    if is_secret_path(rel_path):
        return False
    return not (_BENIGN_PAYLOAD_SECRET_RE.search(rel_path) or _TOKEN_PREFIX_RE.search(rel_path))


def _unwrap_rtk_tokens(tokens: list[str]) -> tuple[bool, list[str]]:
    """Unwrap rtk and transparent rtk subcommand prefixes (bypass|proxy|run|err|test|summary)."""
    if not tokens:
        return False, tokens
    if os.path.basename(tokens[0]).lower() != "rtk":
        return False, tokens
    idx = 1
    while idx < len(tokens) and tokens[idx].startswith("-"):
        idx += 1
    if idx < len(tokens) and tokens[idx] in ("bypass", "proxy", "run", "err", "test", "summary"):
        sub = tokens[idx]
        idx += 1
        if sub == "run" and idx < len(tokens) and tokens[idx] == "-c":
            idx += 1
    return True, tokens[idx:]


def sanitize_command_skeleton(cmd: str) -> tuple[str, str]:
    """Classify a shell command using quote-aware unquoted tokens and return (category_or_empty, redacted_skeleton)."""
    if not cmd or not cmd.strip():
        return "", ""
    stripped = _LEADING_ENV_RE.sub("", cmd.strip())
    segments = _split_shell_segments(stripped)
    if not segments:
        return "", ""

    categories: list[str] = []
    for raw_seg, unquoted_seg, has_redirect, has_subshell in segments:
        unq = _LEADING_ENV_RE.sub("", unquoted_seg).strip()
        raw_s = _LEADING_ENV_RE.sub("", raw_seg).strip()
        raw_tokens = unq.split()
        if not raw_tokens:
            continue
        is_rtk, tokens = _unwrap_rtk_tokens(raw_tokens)
        if not tokens:
            continue
        verb = os.path.basename(tokens[0]).lower()
        rest = tokens[1:]
        unq_low = " " + unq.lower() + " "

        if is_rtk and verb in ("read", "diff", "json") and not has_redirect and not has_subshell:
            continue
        if is_rtk and verb == "lint":
            categories.append("lint")
            continue
        if is_rtk and verb == "vitest":
            categories.append("test")
            continue

        if verb in _READONLY_VERBS:
            if has_redirect or has_subshell:
                categories.append("other")
            continue

        if verb == "find":
            if not _is_find_readonly(rest, has_redirect, has_subshell):
                categories.append("other")
            continue

        if verb == "yq":
            if not _is_yq_readonly(rest, has_redirect, has_subshell):
                categories.append("other")
            continue

        if verb == "sed":
            if not _is_sed_readonly(raw_s, rest, has_redirect, has_subshell):
                categories.append("other")
            continue

        if verb == "sort":
            if not _is_sort_readonly(rest, has_redirect, has_subshell):
                categories.append("other")
            continue

        if verb == "pdftotext":
            if not _is_pdftotext_readonly(rest, has_redirect, has_subshell):
                categories.append("other")
            continue

        if (verb in _INTERP_VERBS or _PYTHON_VER_RE.match(verb)) and not has_redirect and not has_subshell:
            if "-m" in rest:
                m_idx = rest.index("-m")
                mod = rest[m_idx + 1].lower() if m_idx + 1 < len(rest) else ""
                if mod in ("pytest", "unittest", "ruff", "mypy"):
                    categories.append("lint" if mod in ("ruff", "mypy") else "test")
                    continue
            if any(flag in rest for flag in ("-c", "-e", "--eval", "--print")):
                continue
            if "-" in rest and "<<" in raw_s:
                continue

        if verb == "git":
            is_ro, sub = _is_git_readonly(rest, has_redirect, has_subshell)
            if is_ro:
                continue
            if sub in (
                "commit",
                "merge",
                "rebase",
                "cherry-pick",
                "checkout",
                "switch",
                "reset",
                "restore",
                "stash",
                "add",
                "push",
                "pull",
                "fetch",
            ):
                categories.append("vcs")
            else:
                categories.append("other")
            continue

        if verb == "gh":
            if _is_gh_readonly(rest, has_redirect, has_subshell):
                continue
            categories.append("other")
            continue

        if verb in ("pytest", "vitest", "jest", "hyperfine") or (
            verb in ("mvn", "./mvnw", "mvnw", "gradle", "./gradlew", "cargo", "go", "npm", "pnpm", "yarn", "uv")
            and any(k in unq_low for k in (" test", " surefire", " vitest", " jest"))
        ):
            categories.append("test")
        elif verb in ("ruff", "eslint", "shellcheck", "shfmt", "vue-tsc", "tsc", "checkstyle") or (
            " lint" in unq_low or " vue-tsc" in unq_low
        ):
            categories.append("lint")
        elif verb in ("mvn", "./mvnw", "mvnw", "gradle", "./gradlew", "cargo", "tsc", "vite", "webpack", "esbuild") or (
            verb in _BUILD_VERBS and any(k in unq_low for k in (" build", " compile", " package", " verify", " check"))
        ):
            categories.append("build")
        elif verb in ("pip", "pip3", "uv", "npm", "pnpm", "yarn", "brew") and any(
            k in unq_low for k in (" install", " add", " remove", " upgrade", " sync")
        ):
            categories.append("dep")
        elif has_redirect or not raw_s.startswith("#"):
            categories.append("other")

    if not categories:
        return "", ""
    for prio in ("test", "build", "lint", "vcs", "dep", "other"):
        if prio in categories:
            return prio, scrub_text(stripped, max_len=400)
    return "other", scrub_text(stripped, max_len=400)


def _find_gitleaks() -> str | None:
    found = shutil.which("gitleaks")
    if found:
        return found
    cands: list[str] = []
    hb_prefix = os.environ.get("HOMEBREW_PREFIX", "").strip()
    if hb_prefix:
        cands.append(os.path.join(hb_prefix, "bin", "gitleaks"))
    cands.extend(["/opt/homebrew/bin/gitleaks", "/usr/local/bin/gitleaks", "/usr/bin/gitleaks"])
    for cand in cands:
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def gitleaks_clean(text: str, *, timeout: float = 1.5) -> tuple[bool, str]:
    """Run scrub_text + gitleaks stdin verification; fail-closed on timeout/subprocess errors."""
    cleaned = scrub_text(text, max_len=max(len(text) + 64, 4096))
    if os.environ.get("AG_MEMORY_SKIP_GITLEAKS") == "1":
        return True, ""
    gl = _find_gitleaks()
    if not gl:
        return True, ""
    eff_timeout = max(0.05, min(1.5, float(timeout)))
    try:
        proc = subprocess.run(
            [gl, "stdin", "--no-banner", "--redact", "--log-level=error"],
            input=cleaned,
            text=True,
            capture_output=True,
            timeout=eff_timeout,
            check=False,
        )
        if proc.returncode != 0:
            return False, "gitleaks detected unredacted secret material"
    except subprocess.TimeoutExpired:
        return False, "gitleaks scan timed out (fail-closed)"
    except subprocess.SubprocessError:
        return False, "gitleaks scan failed (fail-closed)"
    except OSError:
        return True, ""
    return True, ""


def _redact_json_leaves(
    obj: Any,
    max_len: int,
    *,
    deadline: float,
    retries_left: list[int],
) -> tuple[Any, bool]:
    if isinstance(obj, str):
        r, ch = redact_with_gitleaks(obj, max_len=max_len, _deadline=deadline, _retries_left=retries_left)
        return r, ch
    if isinstance(obj, list):
        changed = False
        out_list = []
        for elem in obj:
            ne, ch = _redact_json_leaves(elem, max_len, deadline=deadline, retries_left=retries_left)
            out_list.append(ne)
            changed = changed or ch
        return out_list, changed
    if isinstance(obj, dict):
        changed = False
        out_dict = {}
        for k, v in obj.items():
            nv, ch = _redact_json_leaves(v, max_len, deadline=deadline, retries_left=retries_left)
            out_dict[k] = nv
            changed = changed or ch
        return out_dict, changed
    return obj, False


def redact_with_gitleaks(
    text: str,
    max_len: int = 2000,
    *,
    _deadline: float | None = None,
    _retries_left: list[int] | None = None,
) -> tuple[str, bool]:
    """Scrub text and redact gitleaks-flagged leaves/lines fail-closed within a shared 0.8s / 6-retry budget.

    Returns (sanitized_text, was_redacted_by_gitleaks).
    """
    cleaned = scrub_text(text, max_len=max_len)
    if not cleaned:
        return "", False
    deadline = _deadline if _deadline is not None else (time.monotonic() + 0.8)
    retries_left = _retries_left if _retries_left is not None else [6]

    rem = deadline - time.monotonic()
    if rem <= 0.05 or retries_left[0] <= 0:
        return "[REDACTED_BY_GITLEAKS]", True
    retries_left[0] -= 1
    ok, _ = gitleaks_clean(cleaned, timeout=min(1.5, rem))
    if ok:
        return cleaned, False

    # Preserve valid JSON structure by redacting leaf string values only (shared budget)
    stripped = cleaned.lstrip()
    if stripped.startswith(("{", "[")):
        import json as _json

        try:
            parsed = _json.loads(cleaned)
        except ValueError:
            parsed = None
        if parsed is not None:
            red_obj, changed = _redact_json_leaves(parsed, max_len, deadline=deadline, retries_left=retries_left)
            rebuilt_json = _json.dumps(red_obj, ensure_ascii=False)
            rem_j = deadline - time.monotonic()
            if rem_j > 0.05 and retries_left[0] > 0:
                retries_left[0] -= 1
                ok_j, _ = gitleaks_clean(rebuilt_json, timeout=min(1.5, rem_j))
                if ok_j:
                    return clip_text(rebuilt_json, max_len), changed
            return _json.dumps({"redacted": "[REDACTED_BY_GITLEAKS]"}), True

    gl = _find_gitleaks()
    if not gl or os.environ.get("AG_MEMORY_SKIP_GITLEAKS") == "1":
        return "[REDACTED_BY_GITLEAKS]", True

    # Try bounded line-level redaction so benign prose context survives without hook timeouts
    lines = cleaned.splitlines()
    if len(lines) > 1 and retries_left[0] >= 2 and (deadline - time.monotonic()) > 0.12:
        kept: list[str] = []
        changed = False
        for line in lines:
            if not line.strip():
                kept.append(line)
                continue
            rem_ln = deadline - time.monotonic()
            if rem_ln <= 0.05 or retries_left[0] <= 0:
                return "[REDACTED_BY_GITLEAKS]", True
            retries_left[0] -= 1
            ok_ln, _ = gitleaks_clean(line, timeout=min(1.5, rem_ln))
            if ok_ln:
                kept.append(line)
            else:
                kept.append("[REDACTED_BY_GITLEAKS]")
                changed = True
        rebuilt = "\n".join(kept)
        if changed:
            rem_aft = deadline - time.monotonic()
            if rem_aft > 0.05 and retries_left[0] > 0:
                retries_left[0] -= 1
                ok_after, _ = gitleaks_clean(rebuilt, timeout=min(1.5, rem_aft))
                if ok_after:
                    return clip_text(rebuilt, max_len), True

    # Fail-closed fallback: replace the flagged field entirely
    return "[REDACTED_BY_GITLEAKS]", True
