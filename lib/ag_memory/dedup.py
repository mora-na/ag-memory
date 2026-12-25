"""Storage-level bilingual near-duplicate detection and audit helpers for ag-memory."""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

_CANON_STRIP_RE = re.compile(r"[\s\-_/.,:;!?()\[\]{}'\"`~|\\/，。！？、；：（）【】《》“”‘’]+")
_ASCII_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")
_CAMEL_SPLIT_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]+")
_HEX_ID_STRIP_RE = re.compile(r"\b(?:M-[0-9a-f]{8,}|[0-9a-f]{12,64})\b", re.IGNORECASE)
_NUM_VER_RE = re.compile(r"(?<![0-9.])\d+(?:\.\d+)*(?![0-9.])")

_DEDUP_STOP_WORDS = frozenset(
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


def canonical_text(text: str) -> str:
    """Collapse whitespace and punctuation for deterministic canonical equivalence checks."""
    return _CANON_STRIP_RE.sub("", (text or "").strip().lower())


def numeric_signature(text: str) -> set[str]:
    """Extract normalized version and numeric literals (including CJK/unit-attached forms) so distinct versions/codes never auto-merge."""
    cleaned = _HEX_ID_STRIP_RE.sub(" ", text or "")
    out: set[str] = set()
    for m in _NUM_VER_RE.finditer(cleaned):
        raw = m.group(0).strip()
        if raw:
            out.add(raw)
    return out


def dedup_tokens(text: str) -> set[str]:
    """Extract bilingual (CJK bigrams + ASCII/camelCase/digits) tokens for near-duplicate Jaccard scoring."""
    tokens: set[str] = set()
    if not text:
        return tokens
    for m in _ASCII_TOKEN_RE.finditer(text):
        raw = m.group(0)
        low = raw.lower()
        if low in _DEDUP_STOP_WORDS:
            continue
        if len(low) >= 2 or low.isdigit():
            tokens.add(low)
        for sub in _CAMEL_SPLIT_RE.findall(raw):
            sl = sub.lower()
            if sl not in _DEDUP_STOP_WORDS and (len(sl) >= 2 or sl.isdigit()):
                tokens.add(sl)
    for m in _CJK_RUN_RE.finditer(text):
        run = m.group(0)
        if len(run) == 1:
            tokens.add(run)
        else:
            for i in range(len(run) - 1):
                tokens.add(run[i : i + 2])
    return tokens


def jaccard_similarity(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    if inter == 0:
        return 0.0
    union = len(a | b)
    return inter / union if union > 0 else 0.0


def text_similarity(a: str, b: str) -> float:
    """Compute normalized similarity in [0.0, 1.0] between two memory strings."""
    ca = canonical_text(a)
    cb = canonical_text(b)
    if ca and cb and ca == cb:
        return 1.0
    return jaccard_similarity(dedup_tokens(a), dedup_tokens(b))


def _safe_json_str_list(raw: Any) -> list[str]:
    if not raw:
        return []
    try:
        arr = json.loads(str(raw))
        return [str(x).strip() for x in arr if str(x).strip()] if isinstance(arr, list) else []
    except (ValueError, TypeError):
        return []


def _pair_similarity(
    title_a: str,
    summary_a: str,
    symbols_a: list[str],
    title_b: str,
    summary_b: str,
    symbols_b: list[str],
    *,
    similarity_threshold: float,
    title_threshold: float,
    enforce_numeric_guard: bool = True,
) -> tuple[bool, float, float]:
    """Return (is_match, combined_sim, title_sim) with numeric/version and symbol safety guards."""
    ca_t, cb_t = canonical_text(title_a), canonical_text(title_b)
    ca_s, cb_s = canonical_text(summary_a), canonical_text(summary_b)
    if ca_t and ca_t == cb_t and ca_s and ca_s == cb_s:
        return True, 1.0, 1.0

    comb_a = f"{title_a} {summary_a}"
    comb_b = f"{title_b} {summary_b}"
    toks_a = dedup_tokens(comb_a)
    toks_b = dedup_tokens(comb_b)
    if min(len(toks_a), len(toks_b)) < 4:
        return False, 0.0, 0.0

    if enforce_numeric_guard:
        nums_a = numeric_signature(comb_a)
        nums_b = numeric_signature(comb_b)
        if nums_a != nums_b and (nums_a or nums_b):
            return False, 0.0, 0.0

    title_sim = text_similarity(title_a, title_b)
    comb_sim = jaccard_similarity(toks_a, toks_b)
    if comb_sim < 0.55 and title_sim < title_threshold:
        return False, comb_sim, title_sim

    # Prevent merging distinct symbol gotchas sharing a templated title/summary
    if symbols_a and symbols_b:
        sa = {s.lower() for s in symbols_a}
        sb = {s.lower() for s in symbols_b}
        if not (sa & sb) and comb_sim < 0.88:
            return False, comb_sim, title_sim

    matched = comb_sim >= similarity_threshold or (title_sim >= title_threshold and comb_sim >= 0.62)
    return matched, comb_sim, title_sim


def find_best_near_duplicate(
    con: sqlite3.Connection,
    project_id: str,
    scope_branch: str,
    kind: str,
    title: str,
    summary: str,
    symbols: list[str] | None = None,
    *,
    similarity_threshold: float = 0.78,
    title_threshold: float = 0.85,
) -> dict[str, Any] | None:
    """Find the strongest active non-pinned near-duplicate candidate in the same (project, scope_branch, kind)."""
    rows = con.execute(
        """
        SELECT id, layer, kind, status, pinned, drift_status, drifted_since, importance, confidence,
               title, summary, why_context, body, paths_json, symbols_json, tags_json, content_hash
        FROM memories
        WHERE project_id = ? AND scope_branch = ? AND kind = ? AND status = 'active' AND pinned = 0
        ORDER BY updated_at DESC
        LIMIT 80
        """,
        (project_id, scope_branch, kind),
    ).fetchall()
    if not rows:
        return None

    in_syms = [str(s).strip() for s in (symbols or []) if str(s).strip()]
    best: dict[str, Any] | None = None
    best_score = -1.0
    for r in rows:
        old_syms = _safe_json_str_list(r["symbols_json"])
        is_match, comb_sim, title_sim = _pair_similarity(
            title,
            summary,
            in_syms,
            str(r["title"]),
            str(r["summary"]),
            old_syms,
            similarity_threshold=similarity_threshold,
            title_threshold=title_threshold,
            enforce_numeric_guard=True,
        )
        if is_match and comb_sim > best_score:
            best_score = comb_sim
            best = {
                "row": r,
                "id": str(r["id"]),
                "similarity": round(comb_sim, 4),
                "title_similarity": round(title_sim, 4),
            }
    return best


def find_near_duplicates_in_project(
    con: sqlite3.Connection,
    project_id: str,
    *,
    similarity_threshold: float = 0.68,
    title_threshold: float = 0.80,
    limit: int = 20,
) -> list[dict[str, Any]]:
    """Scan active memories in a project to surface near-duplicate pairs for Tier-2 audit."""
    rows = list(
        con.execute(
            """
            SELECT id, scope_branch, layer, kind, pinned, title, summary, symbols_json, updated_at
            FROM memories
            WHERE project_id = ? AND status = 'active'
            ORDER BY updated_at DESC
            LIMIT 200
            """,
            (project_id,),
        ).fetchall()
    )
    pairs: list[dict[str, Any]] = []
    n = len(rows)
    for i in range(n):
        ra = rows[i]
        syms_a = _safe_json_str_list(ra["symbols_json"])
        for j in range(i + 1, n):
            rb = rows[j]
            if str(ra["scope_branch"]) != str(rb["scope_branch"]):
                continue
            if str(ra["kind"]) != str(rb["kind"]):
                continue
            syms_b = _safe_json_str_list(rb["symbols_json"])
            is_match, comb_sim, title_sim = _pair_similarity(
                str(ra["title"]),
                str(ra["summary"]),
                syms_a,
                str(rb["title"]),
                str(rb["summary"]),
                syms_b,
                similarity_threshold=similarity_threshold,
                title_threshold=title_threshold,
                enforce_numeric_guard=False,
            )
            if is_match:
                nums_a = numeric_signature(f"{ra['title']} {ra['summary']}")
                nums_b = numeric_signature(f"{rb['title']} {rb['summary']}")
                pairs.append(
                    {
                        "id_a": str(ra["id"]),
                        "id_b": str(rb["id"]),
                        "kind": str(ra["kind"]),
                        "scope_branch": str(ra["scope_branch"]),
                        "title_a": str(ra["title"]),
                        "title_b": str(rb["title"]),
                        "similarity": round(comb_sim, 4),
                        "title_similarity": round(title_sim, 4),
                        "numeric_diff": nums_a != nums_b,
                    }
                )
    pairs.sort(key=lambda x: x["similarity"], reverse=True)
    return pairs[: max(1, int(limit or 20))]
