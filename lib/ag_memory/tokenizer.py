"""Dual-granularity mixed Chinese + code + version tokenizer for ag-memory recall."""

from __future__ import annotations

import re

_VERSION_RE = re.compile(r"\b\d+(?:\.\d+){1,3}\b")
_TECH_VER_RE = re.compile(r"\b([A-Za-z]{2,})[- ]?(\d{1,4})\b")
_COMPOUND_CODE_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:[.:/#-][A-Za-z0-9_]+)+")
_IDENT_OR_NUM_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[0-9]{2,}")
_CAMEL_PART_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]+")

_GENERIC_CJK_BIGRAMS = {
    "请先",
    "帮我",
    "看看",
    "一下",
    "这个",
    "那个",
    "这里",
    "那里",
    "怎么",
    "什么",
    "为什么",
    "需要",
    "当前",
    "进行",
    "升级",
    "版本",
    "报错",
    "插件",
    "提交",
    "修改",
    "代码",
    "文件",
    "系统",
    "问题",
    "配置",
    "项目",
    "最新",
    "如何",
    "是否",
    "可以",
    "已经",
    "一个",
    "相关",
    "处理",
    "使用",
    "目前",
    "还是",
    "现在",
    "刚刚",
    "之后",
    "之前",
    "开始",
    "结束",
    "运行",
    "执行",
}
_CJK_STOP_CHARS = set("是在和与或把被给从到这那个")
_CJK_UNIGRAM_STOP_CHARS = _CJK_STOP_CHARS | set("里用对向也都很太更最中上下前后内外让并及于由以就还再又")
_CJK_PARTICLE_SPLIT_RE = re.compile(r"[的了吗呢吧啊么]+")

# Domain/tech identifiers moved out of hard stop-word drop into low-weight searchable tier (0.60)
_GENERIC_IDENT = frozenset(
    {
        "error",
        "config",
        "project",
        "plugin",
        "version",
        "update",
        "latest",
        "issue",
        "file",
        "code",
        "java",
    }
)

_STOP_IDENT = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "from",
        "this",
        "that",
        "into",
        "when",
        "where",
        "what",
        "how",
        "is",
        "in",
        "to",
        "of",
        "on",
        "not",
        "are",
        "was",
        "has",
        "have",
        "can",
        "will",
        "you",
        "your",
        "my",
        "me",
        "it",
        "its",
        "an",
        "be",
        "by",
        "at",
        "as",
        "or",
        "if",
        "do",
        "no",
        "so",
    }
)

GENERIC_CJK_WEIGHT = 0.55
GENERIC_IDENT_WEIGHT = 0.60
SPECIFIC_CJK_WEIGHT = 1.80


def project_token(project_id: str) -> str:
    return "p_" + re.sub(r"[^a-z0-9_]", "_", project_id.lower())


def add_weight(weights: dict[str, float], tok: str, w: float) -> None:
    if not tok:
        return
    prev = weights.get(tok, 0.0)
    if w > prev:
        weights[tok] = w


def tokenize_dual(
    text: str,
    for_index: bool = False,
    extra_stop_words: list[str] | None = None,
) -> dict[str, float]:
    """Tokenize mixed Chinese + code + version identifiers into weighted FTS5-safe tokens."""
    weights: dict[str, float] = {}
    if not text:
        return weights

    extra_set = {str(w).strip().lower() for w in (extra_stop_words or []) if str(w).strip()}
    stop_ident = _STOP_IDENT | extra_set if extra_set else _STOP_IDENT
    generic_cjk = _GENERIC_CJK_BIGRAMS | extra_set if extra_set else _GENERIC_CJK_BIGRAMS

    for m in _VERSION_RE.finditer(text):
        raw = m.group(0)
        norm = raw.replace(".", "_")
        add_weight(weights, norm, 2.2)
        add_weight(weights, f"v_{norm}", 2.2)

    for m in _TECH_VER_RE.finditer(text):
        alpha = m.group(1).lower()
        digits = m.group(2)
        if alpha not in stop_ident:
            base_w = GENERIC_IDENT_WEIGHT if alpha in _GENERIC_IDENT else 1.6
            add_weight(weights, f"{alpha}_{digits}", 2.2)
            add_weight(weights, alpha, base_w)
        if len(digits) >= 2:
            add_weight(weights, digits, 1.8)

    for m in _COMPOUND_CODE_RE.finditer(text):
        raw = m.group(0)
        norm = re.sub(r"[^a-z0-9_]+", "_", raw.lower()).strip("_")
        if len(norm) >= 2 and norm not in stop_ident:
            add_weight(weights, norm, GENERIC_IDENT_WEIGHT if norm in _GENERIC_IDENT else 2.4)
        for part in re.split(r"[.:/#-]+", raw):
            low = part.lower()
            if len(low) >= 2 and low not in stop_ident:
                add_weight(weights, low, GENERIC_IDENT_WEIGHT if low in _GENERIC_IDENT else 2.0)
                for sub in _CAMEL_PART_RE.findall(part):
                    sl = sub.lower()
                    if len(sl) >= 2 and sl not in stop_ident:
                        add_weight(weights, sl, GENERIC_IDENT_WEIGHT if sl in _GENERIC_IDENT else 1.4)

    for m in _IDENT_OR_NUM_RE.finditer(text):
        raw = m.group(0)
        low = raw.lower()
        if len(low) >= 2 and low not in stop_ident:
            if low in _GENERIC_IDENT:
                add_weight(weights, low, GENERIC_IDENT_WEIGHT)
            else:
                is_code = ("_" in raw) or any(c.isdigit() for c in raw) or (not raw.islower() and not raw.isupper())
                add_weight(weights, low, 2.0 if is_code else 1.5)
            for sub in _CAMEL_PART_RE.findall(raw):
                sl = sub.lower()
                if len(sl) >= 2 and sl not in stop_ident and sl != low:
                    add_weight(weights, sl, GENERIC_IDENT_WEIGHT if sl in _GENERIC_IDENT else 1.4)

    for m in _CJK_RUN_RE.finditer(text):
        run = m.group(0)
        for seg in _CJK_PARTICLE_SPLIT_RE.split(run):
            if not seg:
                continue
            if len(seg) == 1:
                if not for_index and (seg in _CJK_UNIGRAM_STOP_CHARS or seg in extra_set):
                    continue
                w1 = 0.8 if for_index else 1.1
                add_weight(weights, f"u_{seg}", w1)
                continue
            for i in range(len(seg) - 1):
                bg = seg[i : i + 2]
                if bg in generic_cjk:
                    w = GENERIC_CJK_WEIGHT
                elif bg[0] in _CJK_STOP_CHARS or bg[1] in _CJK_STOP_CHARS:
                    w = 0.30
                else:
                    w = SPECIFIC_CJK_WEIGHT
                add_weight(weights, bg, w)
            if for_index:
                for ch in set(seg):
                    add_weight(weights, f"u_{ch}", 0.8)

    if not for_index and not weights:
        for m in _CJK_RUN_RE.finditer(text):
            run = m.group(0)
            if len(run) <= 4:
                for ch in set(run):
                    if ch not in extra_set:
                        add_weight(weights, f"u_{ch}", 0.5)

    return weights


def build_split_fts_tokens(
    project_id: str,
    title: str,
    summary: str,
    paths: list[str],
    symbols: list[str],
    tags: list[str],
    body: str = "",
    why_context: str = "",
    mem_id: str = "",
    search_aliases: str = "",
) -> tuple[str, str, str]:
    """Build (core_tokens, detail_tokens, fts_tokens) for 4-column FTS5 and rollback safety."""
    pt = project_token(project_id)
    core_text = " ".join([mem_id, title, search_aliases, *paths, *symbols, *tags])
    detail_text = " ".join([summary, why_context, body[:4000]])
    core_toks = tokenize_dual(core_text, for_index=True)
    detail_toks = tokenize_dual(detail_text, for_index=True)

    core_str = " ".join([pt] + sorted(k for k in core_toks if k != pt))
    detail_str = " ".join(sorted(detail_toks.keys()))
    union_keys = set(core_toks.keys()) | set(detail_toks.keys())
    fts_str = " ".join([pt] + sorted(k for k in union_keys if k != pt))
    return core_str, detail_str, fts_str


def build_fts_tokens(
    project_id: str,
    title: str,
    summary: str,
    paths: list[str],
    symbols: list[str],
    tags: list[str],
    body: str = "",
    why_context: str = "",
    mem_id: str = "",
) -> str:
    """Build combined FTS5 token string (backward-compatible wrapper)."""
    _, _, fts_str = build_split_fts_tokens(
        project_id,
        title,
        summary,
        paths,
        symbols,
        tags,
        body=body,
        why_context=why_context,
        mem_id=mem_id,
    )
    return fts_str
