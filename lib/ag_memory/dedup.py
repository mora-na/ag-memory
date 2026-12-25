"""Storage-level bilingual near-duplicate detection and audit helpers for ag-memory."""

from __future__ import annotations

import collections
import json
import re
import sqlite3
from typing import Any, NamedTuple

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


class _DedupFeatures(NamedTuple):
    canon_title: str
    canon_summary: str
    title_toks: frozenset[str]
    comb_toks: frozenset[str]
    nums: frozenset[str]
    syms_lower: frozenset[str]


def _extract_features(title: str, summary: str, symbols: list[str]) -> _DedupFeatures:
    ct = canonical_text(title)
    cs = canonical_text(summary)
    comb = f"{title} {summary}"
    return _DedupFeatures(
        canon_title=ct,
        canon_summary=cs,
        title_toks=frozenset(dedup_tokens(title)),
        comb_toks=frozenset(dedup_tokens(comb)),
        nums=frozenset(numeric_signature(comb)),
        syms_lower=frozenset(s.lower() for s in symbols if s),
    )


def _jaccard_frozensets(a: frozenset[str], b: frozenset[str]) -> float:
    if not a or not b:
        return 0.0
    if len(a) > len(b):
        a, b = b, a
    inter = len(a & b)
    if inter == 0:
        return 0.0
    union = len(a) + len(b) - inter
    return inter / union if union > 0 else 0.0


def _pair_similarity_features(
    fa: _DedupFeatures,
    fb: _DedupFeatures,
    *,
    similarity_threshold: float,
    title_threshold: float,
    enforce_numeric_guard: bool = True,
) -> tuple[bool, float, float]:
    """Compare pre-extracted dedup features with numeric/version and symbol safety guards."""
    if fa.canon_title and fa.canon_title == fb.canon_title and fa.canon_summary and fa.canon_summary == fb.canon_summary:
        return True, 1.0, 1.0

    len_a = len(fa.comb_toks)
    len_b = len(fb.comb_toks)
    if min(len_a, len_b) < 4:
        return False, 0.0, 0.0

    if enforce_numeric_guard and fa.nums != fb.nums and (fa.nums or fb.nums):
        return False, 0.0, 0.0

    # Upper-bound length pruning: max possible Jaccard is min(|A|,|B|)/max(|A|,|B|)
    max_possible_comb = min(len_a, len_b) / max(len_a, len_b)
    if max_possible_comb < 0.55 and fa.canon_title != fb.canon_title:
        t_len_a = len(fa.title_toks)
        t_len_b = len(fb.title_toks)
        if not t_len_a or not t_len_b or (min(t_len_a, t_len_b) / max(t_len_a, t_len_b)) < title_threshold:
            return False, 0.0, 0.0

    comb_sim = _jaccard_frozensets(fa.comb_toks, fb.comb_toks)
    if fa.canon_title and fa.canon_title == fb.canon_title:
        title_sim = 1.0
    else:
        title_sim = _jaccard_frozensets(fa.title_toks, fb.title_toks)

    if comb_sim < 0.55 and title_sim < title_threshold:
        return False, comb_sim, title_sim

    # Prevent merging distinct symbol gotchas sharing a templated title/summary
    if fa.syms_lower and fb.syms_lower and not (fa.syms_lower & fb.syms_lower) and comb_sim < 0.88:
        return False, comb_sim, title_sim

    matched = comb_sim >= similarity_threshold or (title_sim >= title_threshold and comb_sim >= 0.62)
    return matched, comb_sim, title_sim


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
    return _pair_similarity_features(
        _extract_features(title_a, summary_a, symbols_a),
        _extract_features(title_b, summary_b, symbols_b),
        similarity_threshold=similarity_threshold,
        title_threshold=title_threshold,
        enforce_numeric_guard=enforce_numeric_guard,
    )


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
    """Find the strongest active near-duplicate candidate (including pinned=1) in (project, scope_branch, kind)."""
    rows = con.execute(
        """
        SELECT id, layer, kind, status, pinned, drift_status, drifted_since, importance, confidence,
               title, summary, why_context, body, paths_json, symbols_json, tags_json, content_hash
        FROM memories
        WHERE project_id = ? AND scope_branch = ? AND kind = ? AND status = 'active'
        ORDER BY pinned DESC, updated_at DESC
        LIMIT 1000
        """,
        (project_id, scope_branch, kind),
    ).fetchall()
    if not rows:
        return None

    in_syms = [str(s).strip() for s in (symbols or []) if str(s).strip()]
    feat_in = _extract_features(title, summary, in_syms)
    best: dict[str, Any] | None = None
    best_rank: tuple[int, float] = (-1, -1.0)
    for r in rows:
        old_syms = _safe_json_str_list(r["symbols_json"])
        feat_old = _extract_features(str(r["title"]), str(r["summary"]), old_syms)
        is_match, comb_sim, title_sim = _pair_similarity_features(
            feat_in,
            feat_old,
            similarity_threshold=similarity_threshold,
            title_threshold=title_threshold,
            enforce_numeric_guard=True,
        )
        if is_match:
            # Prefer pinned redline match so duplicate non-pinned copies are never inserted alongside pinned rules
            rank = (1 if int(r["pinned"]) == 1 else 0, comb_sim)
            if rank > best_rank:
                best_rank = rank
                best = {
                    "row": r,
                    "id": str(r["id"]),
                    "pinned": int(r["pinned"]),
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
    """Scan active memories in a project using O(N) feature precomputation + inverted token index."""
    rows = list(
        con.execute(
            """
            SELECT id, scope_branch, layer, kind, pinned, title, summary, symbols_json, updated_at
            FROM memories
            WHERE project_id = ? AND status = 'active'
            ORDER BY updated_at DESC
            LIMIT 400
            """,
            (project_id,),
        ).fetchall()
    )
    if len(rows) < 2:
        return []

    groups: dict[tuple[str, str], list[tuple[sqlite3.Row, _DedupFeatures]]] = collections.defaultdict(list)
    for r in rows:
        feat = _extract_features(str(r["title"]), str(r["summary"]), _safe_json_str_list(r["symbols_json"]))
        groups[(str(r["scope_branch"]), str(r["kind"]))].append((r, feat))

    pairs: list[dict[str, Any]] = []
    for (scope_branch, kind), items in groups.items():
        if len(items) < 2:
            continue
        # Build token & canonical-title inverted index so disjoint pairs are never compared
        postings: dict[str, list[int]] = collections.defaultdict(list)
        canon_buckets: dict[str, list[int]] = collections.defaultdict(list)
        for idx, (_r, feat) in enumerate(items):
            if feat.canon_title:
                canon_buckets[feat.canon_title].append(idx)
            for tok in feat.comb_toks:
                postings[tok].append(idx)

        # Count shared tokens per candidate pair; require >= 2 shared tokens (or identical canonical title)
        seen_pairs: set[tuple[int, int]] = set()
        for bucket in canon_buckets.values():
            if len(bucket) >= 2:
                for p in range(len(bucket)):
                    for q in range(p + 1, len(bucket)):
                        i, j = bucket[p], bucket[q]
                        seen_pairs.add((i, j) if i < j else (j, i))

        overlap_counts: dict[tuple[int, int], int] = collections.defaultdict(int)
        n_items = len(items)
        # In large groups (>80 items), ultra-common boilerplate tokens (>60% df) create O(N^2) pair noise.
        # Skip those boilerplate postings while preserving full accuracy via remaining distinctive tokens + canon_buckets.
        freq_cap = max(80, int(n_items * 0.6)) if n_items > 80 else n_items
        for idxs in postings.values():
            m = len(idxs)
            if m < 2 or m > freq_cap:
                continue
            for p in range(m):
                i = idxs[p]
                for q in range(p + 1, m):
                    j = idxs[q]
                    key = (i, j) if i < j else (j, i)
                    overlap_counts[key] += 1

        for key, shared in overlap_counts.items():
            if shared >= 2:
                seen_pairs.add(key)

        for i, j in seen_pairs:
            ra, fa = items[i]
            rb, fb = items[j]
            is_match, comb_sim, title_sim = _pair_similarity_features(
                fa,
                fb,
                similarity_threshold=similarity_threshold,
                title_threshold=title_threshold,
                enforce_numeric_guard=False,
            )
            if is_match:
                pairs.append(
                    {
                        "id_a": str(ra["id"]),
                        "id_b": str(rb["id"]),
                        "kind": kind,
                        "scope_branch": scope_branch,
                        "title_a": str(ra["title"]),
                        "title_b": str(rb["title"]),
                        "similarity": round(comb_sim, 4),
                        "title_similarity": round(title_sim, 4),
                        "numeric_diff": fa.nums != fb.nums,
                    }
                )
    pairs.sort(key=lambda x: x["similarity"], reverse=True)
    return pairs[: max(1, int(limit or 20))]
