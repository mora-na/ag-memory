"""Dual-granularity CJK/code tokenizer, asymmetric coverage reranker, and temporal hybrid search."""

from __future__ import annotations

import json
import math
import re
import sqlite3
import time
from typing import Any

from .git_ctx import normalize_rel_path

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
_CJK_STOP_CHARS = set("的了是在和与或把被对给从向到着过吗呢吧啊个这那怎么")
_STOP_IDENT = {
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


def project_token(project_id: str) -> str:
    return "p_" + re.sub(r"[^a-z0-9_]", "_", project_id.lower())


def _add_weight(weights: dict[str, float], tok: str, w: float) -> None:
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
        _add_weight(weights, norm, 2.2)
        _add_weight(weights, f"v_{norm}", 2.2)

    for m in _TECH_VER_RE.finditer(text):
        alpha = m.group(1).lower()
        digits = m.group(2)
        if alpha not in stop_ident:
            _add_weight(weights, f"{alpha}_{digits}", 2.2)
            _add_weight(weights, alpha, 1.6)
        if len(digits) >= 2:
            _add_weight(weights, digits, 1.8)

    for m in _COMPOUND_CODE_RE.finditer(text):
        raw = m.group(0)
        norm = re.sub(r"[^a-z0-9_]+", "_", raw.lower()).strip("_")
        if len(norm) >= 2 and norm not in stop_ident:
            _add_weight(weights, norm, 2.4)
        for part in re.split(r"[.:/#-]+", raw):
            low = part.lower()
            if len(low) >= 2 and low not in stop_ident:
                _add_weight(weights, low, 2.0)
                for sub in _CAMEL_PART_RE.findall(part):
                    sl = sub.lower()
                    if len(sl) >= 2 and sl not in stop_ident:
                        _add_weight(weights, sl, 1.4)

    for m in _IDENT_OR_NUM_RE.finditer(text):
        raw = m.group(0)
        low = raw.lower()
        if len(low) >= 2 and low not in stop_ident:
            is_code = ("_" in raw) or any(c.isdigit() for c in raw) or (not raw.islower() and not raw.isupper())
            _add_weight(weights, low, 2.0 if is_code else 1.5)
            for sub in _CAMEL_PART_RE.findall(raw):
                sl = sub.lower()
                if len(sl) >= 2 and sl not in stop_ident and sl != low:
                    _add_weight(weights, sl, 1.4)

    deferred_multi_runs: list[str] = []
    for m in _CJK_RUN_RE.finditer(text):
        run = m.group(0)
        if len(run) == 1:
            w1 = 0.8 if for_index else (0.25 if run in _CJK_STOP_CHARS or run in extra_set else 1.2)
            _add_weight(weights, f"u_{run}", w1)
            continue
        for i in range(len(run) - 1):
            bg = run[i : i + 2]
            if bg in generic_cjk:
                w = 0.35
            elif bg[0] in _CJK_STOP_CHARS or bg[1] in _CJK_STOP_CHARS:
                w = 0.30
            else:
                w = 2.0
            _add_weight(weights, bg, w)
        if for_index:
            for ch in set(run):
                _add_weight(weights, f"u_{ch}", 0.8)
        else:
            deferred_multi_runs.append(run)

    if not for_index and deferred_multi_runs and not any(not tok.startswith("u_") for tok in weights):
        for run in deferred_multi_runs:
            short_run = len(run) <= 4
            for ch in set(run):
                w_u = 1.0 if (short_run and ch not in _CJK_STOP_CHARS and ch not in extra_set) else 0.25
                _add_weight(weights, f"u_{ch}", w_u)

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
) -> tuple[str, str, str]:
    """Build (core_tokens, detail_tokens, fts_tokens) for 4-column FTS5 and rollback safety."""
    pt = project_token(project_id)
    core_text = " ".join([mem_id, title, *paths, *symbols, *tags])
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
    """Build FTS5 token field keeping p_<project_id> for rollback safety and full why_context/body/id coverage."""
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


def _core_tokens_of_row(row: sqlite3.Row, extra_stop_words: list[str] | None = None) -> dict[str, float]:
    parts = [str(row["id"]), str(row["title"])]
    for col in ("paths_json", "symbols_json", "tags_json"):
        try:
            vals = json.loads(row[col] or "[]")
            if isinstance(vals, list):
                parts.extend(str(v) for v in vals)
        except (ValueError, TypeError):
            pass
    return tokenize_dual(" ".join(parts), for_index=True, extra_stop_words=extra_stop_words)


def _time_decay(layer: str, pinned: int, age_days: float, hit_count: int) -> float:
    if pinned == 1:
        base = 1.0
    else:
        half_life = 90.0 if layer == "L2_SEMANTIC" else 21.0
        floor = 0.45 if layer == "L2_SEMANTIC" else 0.25
        base = floor + (1.0 - floor) * math.exp(-math.log(2.0) * max(0.0, age_days) / half_life)
    hit_boost = min(1.15, 1.0 + 0.03 * math.log1p(max(0, hit_count)))
    return base * hit_boost


def _load_query_idf(
    con: sqlite3.Connection,
    project_id: str,
    q_weights: dict[str, float],
) -> dict[str, float]:
    """O(|query|) IDF lookup via memories_fts_vocab; returns empty map (default 1.0) on missing vocab or N < 3."""
    if not q_weights:
        return {}
    try:
        n_row = con.execute(
            "SELECT COUNT(*) FROM memories WHERE project_id = ? AND status = 'active'",
            (project_id,),
        ).fetchone()
        n_docs = int(n_row[0]) if n_row else 0
        if n_docs < 8:
            return {}
        terms = list(q_weights.keys())
        df_map: dict[str, int] = {}
        for idx in range(0, len(terms), 400):
            chunk = terms[idx : idx + 400]
            placeholders = ",".join("?" for _ in chunk)
            rows = con.execute(
                f"SELECT term, doc FROM memories_fts_vocab WHERE term IN ({placeholders})",
                chunk,
            ).fetchall()
            for r in rows:
                df_map[str(r["term"])] = int(r["doc"] or 0)
        denom_log = math.log(n_docs + 2.0)
        idf_map: dict[str, float] = {}
        for t in terms:
            df = max(0, df_map.get(t, 0))
            val = math.log((n_docs + 1.5) / (df + 0.5)) / denom_log + 0.55
            idf_map[t] = max(0.55, min(2.0, val))
        return idf_map
    except sqlite3.Error:
        return {}


def _compute_cov_star(
    q_weights: dict[str, float],
    m_core: dict[str, float],
    m_all: dict[str, float],
    idf_map: dict[str, float] | None = None,
) -> float:
    if not q_weights:
        return 0.0
    idf = idf_map or {}
    eff_q = {t: w * idf.get(t, 1.0) for t, w in q_weights.items()}
    eff_core = {t: w * idf.get(t, 1.0) for t, w in m_core.items()}
    eff_all = {t: w * idf.get(t, 1.0) for t, w in m_all.items()}

    w_q_total = sum(eff_q.values())
    w_core_total = min(sum(eff_core.values()), 22.0)
    core_overlap = sum(min(w, eff_core[t]) for t, w in eff_q.items() if t in eff_core)
    all_overlap = sum(min(w, eff_all[t]) for t, w in eff_q.items() if t in eff_all)

    core_denom = max(w_core_total, 8.0 if len(eff_q) <= 2 else (10.0 if len(eff_q) == 3 else 14.0))
    cov_core = min(1.0, core_overlap / core_denom)
    if len(eff_q) == 1:
        q_denom = max(w_q_total, 1.0)
    elif len(eff_q) == 2:
        q_denom = max(w_q_total, 2.5)
    elif w_q_total <= 40.0:
        q_denom = max(w_q_total, 3.5)
    else:
        q_denom = 40.0 + 0.35 * (w_q_total - 40.0)
    cov_q_cap = min(1.0, all_overlap / q_denom)
    return 0.60 * cov_core + 0.40 * cov_q_cap


def _path_matches(mp: str, fp: str) -> bool:
    mp_n = normalize_rel_path(mp)
    if not mp_n or not fp:
        return False
    if mp_n == "." or fp == ".":
        return True
    return mp_n == fp or mp_n.startswith(fp + "/") or fp.startswith(mp_n + "/")


def _escape_like(val: str) -> str:
    return val.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _build_path_sql_filter(filter_paths: list[str]) -> tuple[str, list[str]]:
    if not filter_paths or "." in filter_paths:
        return "", []
    clauses: list[str] = ["m.paths_json LIKE '%\".\"%'"]
    params: list[str] = []
    seen_pats: set[str] = set()
    for fp in filter_paths[:8]:
        candidates = [fp]
        parts = fp.split("/")
        for idx in range(1, len(parts)):
            candidates.append("/".join(parts[:idx]))
        for cand in candidates:
            esc = _escape_like(cand)
            exact_pat = f'%"{esc}"%'
            if exact_pat not in seen_pats:
                seen_pats.add(exact_pat)
                clauses.append("m.paths_json LIKE ? ESCAPE '\\'")
                params.append(exact_pat)
        esc_fp = _escape_like(fp)
        desc_pat = f'%"{esc_fp}/%'
        if desc_pat not in seen_pats:
            seen_pats.add(desc_pat)
            clauses.append("m.paths_json LIKE ? ESCAPE '\\'")
            params.append(desc_pat)
    return f"AND ({' OR '.join(clauses)})", params


def search_memories(
    con: sqlite3.Connection,
    project_id: str,
    cur_branch: str,
    default_branch: str,
    query: str = "",
    paths: list[str] | None = None,
    kinds: list[str] | None = None,
    layer: str | None = None,
    since_days: int | None = None,
    since_ts: int | None = None,
    before_ts: int | None = None,
    sort_by: str = "relevance",
    include_cross_branch: bool = False,
    limit: int = 8,
    strict_paths: bool = True,
    dampen_min_surfaced: int = 8,
    dampen_factor: float = 0.90,
    extra_stop_words: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Hybrid FTS5 + IDF asymmetric coverage + temporal & path/branch search."""
    now = int(time.time())
    lim = max(1, min(int(limit or 8), 20))
    filter_paths = [normalize_rel_path(p) for p in (paths or []) if p and normalize_rel_path(p)]
    filter_kinds = [k.strip() for k in (kinds or []) if k and k.strip()]

    min_ts = 0
    if since_days is not None and int(since_days) > 0:
        min_ts = max(min_ts, now - int(since_days) * 86400)
    if since_ts is not None and int(since_ts) > 0:
        min_ts = max(min_ts, int(since_ts))
    max_ts = int(before_ts) if (before_ts is not None and int(before_ts) > 0) else 0

    branch_clause = "" if include_cross_branch else "AND m.scope_branch IN ('*', ?, ?)"
    branch_params: list[Any] = [] if include_cross_branch else [cur_branch, default_branch]

    extra_clauses: list[str] = []
    extra_params: list[Any] = []
    if filter_kinds:
        placeholders = ",".join("?" for _ in filter_kinds)
        extra_clauses.append(f"AND m.kind IN ({placeholders})")
        extra_params.extend(filter_kinds)
    if layer in ("L1_EPISODIC", "L2_SEMANTIC"):
        extra_clauses.append("AND m.layer = ?")
        extra_params.append(layer)
    if min_ts > 0:
        extra_clauses.append("AND m.updated_at >= ?")
        extra_params.append(min_ts)
    if max_ts > 0:
        extra_clauses.append("AND m.updated_at <= ?")
        extra_params.append(max_ts)
    extra_sql = "\n        ".join(extra_clauses)

    path_sql = ""
    path_params: list[Any] = []
    if filter_paths and (strict_paths or not (query or "").strip()):
        path_sql, path_params = _build_path_sql_filter(filter_paths)

    q_clean = (query or "").strip()
    q_weights = tokenize_dual(q_clean, for_index=False, extra_stop_words=extra_stop_words) if q_clean else {}
    if q_clean and not q_weights:
        return []

    idf_map = _load_query_idf(con, project_id, q_weights) if q_weights else {}

    rows_with_bm25: list[tuple[sqlite3.Row, float]] = []
    if q_weights:
        strong_toks = [t for t, w in q_weights.items() if w >= 0.50]
        cand_toks = strong_toks if strong_toks else list(q_weights.keys())
        ranked_toks = sorted(cand_toks, key=lambda t: -(q_weights[t] * idf_map.get(t, 1.0)))[:300]
        match_expr = " OR ".join('"' + t.replace('"', '""') + '"' for t in ranked_toks)
        sql = f"""
        SELECT m.*, coalesce(h.hit_count, 0) AS hit_count,
               coalesce(h.surfaced_count, 0) AS surfaced_count,
               bm25(memories_fts, 3.0, 1.0, 2.5, 1.5) AS raw_bm25
        FROM memories_fts
        JOIN memories m ON m.seq = memories_fts.rowid
        LEFT JOIN memory_hits h ON h.memory_id = m.id
        WHERE memories_fts MATCH ?
          AND m.project_id = ?
          AND m.status = 'active'
          {branch_clause}
          {path_sql}
          {extra_sql}
        ORDER BY raw_bm25 ASC
        LIMIT 60
        """
        params: list[Any] = [match_expr, project_id, *branch_params, *path_params, *extra_params]
        for r in con.execute(sql, params).fetchall():
            rows_with_bm25.append((r, float(r["raw_bm25"] or 0.0)))
    else:
        sql = f"""
        SELECT m.*, coalesce(h.hit_count, 0) AS hit_count,
               coalesce(h.surfaced_count, 0) AS surfaced_count,
               0.0 AS raw_bm25
        FROM memories m
        LEFT JOIN memory_hits h ON h.memory_id = m.id
        WHERE m.project_id = ?
          AND m.status = 'active'
          {branch_clause}
          {path_sql}
          {extra_sql}
        ORDER BY m.pinned DESC, m.updated_at DESC
        LIMIT 60
        """
        params = [project_id, *branch_params, *path_params, *extra_params]
        for r in con.execute(sql, params).fetchall():
            rows_with_bm25.append((r, 0.0))

    scored: list[dict[str, Any]] = []
    for row, raw_bm25 in rows_with_bm25:
        try:
            mem_paths = json.loads(row["paths_json"] or "[]")
        except (ValueError, TypeError):
            mem_paths = []
        path_hit = False
        if filter_paths:
            path_hit = any(_path_matches(str(mp), fp) for fp in filter_paths for mp in mem_paths if mp)
            if (strict_paths or not q_weights) and not path_hit:
                continue

        if q_weights:
            m_core = _core_tokens_of_row(row, extra_stop_words=extra_stop_words)
            m_all = dict(m_core)
            body_text = f"{row['summary']} {row['why_context']} {row['body'][:4000]}"
            for t, w in tokenize_dual(body_text, for_index=True, extra_stop_words=extra_stop_words).items():
                _add_weight(m_all, t, w)
            cov_star = _compute_cov_star(q_weights, m_core, m_all, idf_map=idf_map)
            pos_bm25 = max(0.0, -raw_bm25)
            s_bm25 = pos_bm25 / (1.0 + pos_bm25)
        else:
            cov_star = 1.0 if path_hit else 0.75
            s_bm25 = 0.0

        pinned = int(row["pinned"])
        hit_count = int(row["hit_count"])
        surfaced_count = int(row["surfaced_count"])
        b_bonus = (0.12 if path_hit else 0.0) + (0.05 if row["scope_branch"] == cur_branch else 0.0)
        age_days = max(0.0, (now - int(row["updated_at"])) / 86400.0)
        d_time = _time_decay(str(row["layer"]), pinned, age_days, hit_count)
        p_drift = 0.65 if row["drift_status"] in ("symbol_missing", "path_missing") else 1.0
        conf = float(row["confidence"])
        imp = int(row["importance"])

        base_rel = 0.72 * cov_star + 0.28 * s_bm25 + b_bonus
        q_mod = (0.82 + 0.18 * conf) * (0.88 + 0.03 * imp) * (0.80 + 0.20 * d_time) * p_drift
        score = base_rel * q_mod
        if pinned == 0 and surfaced_count >= int(dampen_min_surfaced) and hit_count == 0:
            score *= float(dampen_factor)

        scored.append(
            {
                "id": str(row["id"]),
                "project_id": str(row["project_id"]),
                "scope_branch": str(row["scope_branch"]),
                "layer": str(row["layer"]),
                "kind": str(row["kind"]),
                "pinned": pinned,
                "drift_status": str(row["drift_status"]),
                "importance": imp,
                "confidence": conf,
                "title": str(row["title"]),
                "summary": str(row["summary"]),
                "paths": mem_paths,
                "created_at": int(row["created_at"]),
                "updated_at": int(row["updated_at"]),
                "hit_count": hit_count,
                "surfaced_count": surfaced_count,
                "cov_star": round(cov_star, 4),
                "score": round(score, 4),
            }
        )

    if sort_by == "recent":
        scored.sort(key=lambda x: (x["updated_at"], x["score"]), reverse=True)
    else:
        scored.sort(key=lambda x: (x["score"], x["updated_at"]), reverse=True)
    return scored[:lim]


def search_recent_staging(
    con: sqlite3.Connection,
    project_id: str,
    cur_branch: str,
    query: str = "",
    paths: list[str] | None = None,
    hours: int = 72,
    limit: int = 2,
    extra_stop_words: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Query pre-aggregated wal_episodes via wal_staging_fts with cov* + path_hit threshold."""
    cutoff = int(time.time()) - max(1, int(hours)) * 3600
    f_paths = [normalize_rel_path(p) for p in (paths or []) if p and normalize_rel_path(p)]

    q_clean = (query or "").strip()
    q_weights = tokenize_dual(q_clean, for_index=False, extra_stop_words=extra_stop_words) if q_clean else {}
    if q_clean and not q_weights:
        return []

    idf_map = _load_query_idf(con, project_id, q_weights) if q_weights else {}

    cand_rows: dict[int, tuple[sqlite3.Row, float]] = {}
    if q_weights:
        strong_toks = [t for t, w in q_weights.items() if w >= 0.50]
        cand_toks = strong_toks if strong_toks else list(q_weights.keys())
        ranked_toks = sorted(cand_toks, key=lambda t: -(q_weights[t] * idf_map.get(t, 1.0)))[:300]
        match_expr = " OR ".join('"' + t.replace('"', '""') + '"' for t in ranked_toks)
        rows = con.execute(
            """
            SELECT e.ep_seq, e.project_id, e.conversation_id, e.scope_branch,
                   e.summary_text, e.paths_json, e.fts_tokens,
                   e.first_wal_id, e.last_wal_id, e.event_count, e.updated_at,
                   bm25(wal_staging_fts, 1.5, 2.0) AS raw_bm25
            FROM wal_staging_fts
            JOIN wal_episodes e ON e.ep_seq = wal_staging_fts.rowid
            WHERE wal_staging_fts MATCH ?
              AND e.project_id = ?
              AND e.scope_branch IN (?, '*')
              AND e.has_meaningful = 1
              AND e.updated_at >= ?
            ORDER BY raw_bm25 ASC, e.updated_at DESC
            LIMIT 30
            """,
            (match_expr, project_id, cur_branch, cutoff),
        ).fetchall()
        for r in rows:
            cand_rows[int(r["ep_seq"])] = (r, float(r["raw_bm25"] or 0.0))

    if not q_weights or f_paths:
        rows = con.execute(
            """
            SELECT ep_seq, project_id, conversation_id, scope_branch,
                   summary_text, paths_json, fts_tokens,
                   first_wal_id, last_wal_id, event_count, updated_at,
                   0.0 AS raw_bm25
            FROM wal_episodes
            WHERE project_id = ?
              AND scope_branch IN (?, '*')
              AND has_meaningful = 1
              AND updated_at >= ?
            ORDER BY updated_at DESC
            LIMIT 30
            """,
            (project_id, cur_branch, cutoff),
        ).fetchall()
        for r in rows:
            ep_seq = int(r["ep_seq"])
            if ep_seq not in cand_rows:
                cand_rows[ep_seq] = (r, 0.0)

    if not cand_rows:
        return []

    pt = project_token(project_id)
    hits: list[dict[str, Any]] = []
    for row, raw_bm25 in cand_rows.values():
        try:
            raw_paths = json.loads(row["paths_json"] or "[]")
            ep_paths = [normalize_rel_path(str(tp)) for tp in raw_paths if tp and normalize_rel_path(str(tp))]
        except (ValueError, TypeError):
            ep_paths = []

        path_hit = bool(f_paths and any(_path_matches(tp, fp) for fp in f_paths for tp in ep_paths))
        if not q_weights and f_paths and not path_hit:
            continue

        if q_weights:
            ep_core = tokenize_dual(
                f"{row['summary_text']} {' '.join(ep_paths)}",
                for_index=True,
                extra_stop_words=extra_stop_words,
            )
            ep_all = dict(ep_core)
            for tok in str(row["fts_tokens"] or "").split():
                if tok and tok != pt:
                    _add_weight(ep_all, tok, 1.5)
            cov_star = _compute_cov_star(q_weights, ep_core, ep_all, idf_map=idf_map)
            if not (cov_star >= 0.25 or path_hit):
                continue
            pos_bm25 = max(0.0, -raw_bm25)
            s_bm25 = pos_bm25 / (1.0 + pos_bm25)
            score = 0.72 * cov_star + 0.28 * s_bm25 + (0.15 if path_hit else 0.0)
        else:
            cov_star = 1.0 if path_hit else 0.75
            score = cov_star + (0.15 if path_hit else 0.0)

        hits.append(
            {
                "wal_id": int(row["last_wal_id"]),
                "first_wal_id": int(row["first_wal_id"]),
                "conversation_id": str(row["conversation_id"]),
                "scope_branch": str(row["scope_branch"]),
                "event_count": int(row["event_count"]),
                "summary": str(row["summary_text"]),
                "paths": ep_paths,
                "created_at": int(row["updated_at"]),
                "cov_star": round(cov_star, 4),
                "score": round(score, 4),
            }
        )

    hits.sort(key=lambda x: (x["score"], x["created_at"]), reverse=True)
    return hits[: max(1, int(limit or 2))]
