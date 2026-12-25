"""Hybrid FTS5 + IDF asymmetric coverage reranker, staging search, and optional semantic blend."""

from __future__ import annotations

import json
import math
import sqlite3
import time
from typing import Any

from .git_ctx import normalize_rel_path
from .semantic import cosine_similarity, fetch_embedding, load_candidate_vectors
from .tokenizer import (
    _CJK_STOP_CHARS,
    _GENERIC_CJK_BIGRAMS,
    _GENERIC_IDENT,
    _STOP_IDENT,
    GENERIC_CJK_WEIGHT,
    GENERIC_IDENT_WEIGHT,
    SPECIFIC_CJK_WEIGHT,
    add_weight,
    build_fts_tokens,
    build_split_fts_tokens,
    project_token,
    tokenize_dual,
)

__all__ = [
    "build_fts_tokens",
    "build_split_fts_tokens",
    "project_token",
    "search_global_memories",
    "search_memories",
    "search_recent_staging",
    "tokenize_dual",
]


def _weights_from_stored_tokens(
    tok_str: str,
    extra_stop_words: list[str] | None = None,
) -> dict[str, float]:
    """Reconstruct token weights directly from pre-indexed core_tokens/detail_tokens without regex re-tokenization."""
    weights: dict[str, float] = {}
    if not tok_str:
        return weights
    extra_set = {str(w).strip().lower() for w in (extra_stop_words or []) if str(w).strip()} if extra_stop_words else None
    for tok in tok_str.split():
        if not tok or tok.startswith("p_"):
            continue
        if tok.startswith("u_"):
            weights[tok] = 0.8
            continue
        c0 = tok[0]
        if "\u4e00" <= c0 <= "\u9fff":
            if tok in _GENERIC_CJK_BIGRAMS or (extra_set is not None and tok in extra_set):
                w = GENERIC_CJK_WEIGHT
            elif len(tok) >= 2 and (tok[0] in _CJK_STOP_CHARS or tok[1] in _CJK_STOP_CHARS):
                w = 0.30
            else:
                w = SPECIFIC_CJK_WEIGHT
            weights[tok] = w
        else:
            if tok in _STOP_IDENT or (extra_set is not None and tok in extra_set):
                continue
            if tok in _GENERIC_IDENT:
                weights[tok] = GENERIC_IDENT_WEIGHT
            elif tok.startswith("v_") or "_" in tok or any(ch.isdigit() for ch in tok):
                weights[tok] = 2.0
            else:
                weights[tok] = 1.5
    return weights


def _core_tokens_of_row(row: sqlite3.Row, extra_stop_words: list[str] | None = None) -> tuple[dict[str, float], dict[str, float]]:
    core_parts = [str(row["id"]), str(row["title"])]
    for col in ("symbols_json", "tags_json"):
        try:
            vals = json.loads(row[col] or "[]")
            if isinstance(vals, list):
                core_parts.extend(str(v) for v in vals)
        except (ValueError, TypeError):
            pass
    path_parts: list[str] = []
    try:
        pvals = json.loads(row["paths_json"] or "[]")
        if isinstance(pvals, list):
            path_parts.extend(str(v) for v in pvals)
    except (ValueError, TypeError):
        pass
    m_core = tokenize_dual(" ".join(core_parts), for_index=True, extra_stop_words=extra_stop_words)
    # Index search_aliases (bilingual synonyms kept out of visible recall cards) with weight boost 1.6
    aliases = str(row["search_aliases"]) if "search_aliases" in set(row.keys()) and row["search_aliases"] else ""
    if aliases:
        alias_toks = tokenize_dual(aliases, for_index=True, extra_stop_words=extra_stop_words)
        for t, w in alias_toks.items():
            add_weight(m_core, t, max(w, 1.6 if not t.startswith("u_") else w))
    m_paths = tokenize_dual(" ".join(path_parts), for_index=True, extra_stop_words=extra_stop_words) if path_parts else {}
    return m_core, m_paths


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
    """O(|query|) IDF lookup via memories_fts_vocab; returns empty map (default 1.0) on missing vocab or N < 8."""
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


def _build_fts_match_expr(q_weights: dict[str, float], idf_map: dict[str, float]) -> str:
    """Keep all weighted query tokens eligible in FTS5 MATCH; drop u_* unigrams when stronger tokens exist."""
    non_u = [t for t in q_weights if not t.startswith("u_")]
    eligible = non_u if non_u else list(q_weights.keys())
    ranked_toks = sorted(eligible, key=lambda t: -(q_weights[t] * idf_map.get(t, 1.0)))[:300]
    return " OR ".join('"' + t.replace('"', '""') + '"' for t in ranked_toks)


def _compute_cov_star(
    q_weights: dict[str, float],
    m_core: dict[str, float],
    m_all: dict[str, float],
    idf_map: dict[str, float] | None = None,
    m_paths: dict[str, float] | None = None,
) -> float:
    if not q_weights:
        return 0.0
    idf = idf_map or {}
    query_only_unigrams = all(t.startswith("u_") for t in q_weights)

    eff_q = {t: w * idf.get(t, 1.0) for t, w in q_weights.items()}
    # Exclude index u_* unigrams from denominator unless the query contains only unigrams (or matches that exact u_*)
    eff_core = {
        t: w * idf.get(t, 1.0)
        for t, w in m_core.items()
        if query_only_unigrams or not t.startswith("u_") or t in eff_q
    }
    eff_core_hit = dict(eff_core)
    if m_paths:
        for t, w in m_paths.items():
            if query_only_unigrams or not t.startswith("u_") or t in eff_q:
                add_weight(eff_core_hit, t, w * idf.get(t, 1.0))
    eff_all = {
        t: w * idf.get(t, 1.0)
        for t, w in m_all.items()
        if query_only_unigrams or not t.startswith("u_") or t in eff_q
    }

    w_q_total = sum(eff_q.values())
    w_core_total = min(sum(eff_core.values()), 12.0)
    core_overlap = sum(min(w, eff_core_hit[t]) for t, w in eff_q.items() if t in eff_core_hit)
    all_overlap = sum(min(w, eff_all[t]) for t, w in eff_q.items() if t in eff_all)
    spec_overlap = sum(min(w, eff_all[t]) for t, w in eff_q.items() if t in eff_all and q_weights[t] >= 1.0)

    core_denom = max(w_core_total, 6.0 if len(eff_q) <= 2 else 8.0)
    cov_core = min(1.0, core_overlap / core_denom)
    if len(eff_q) == 1:
        q_denom = max(w_q_total, 1.0)
    elif len(eff_q) == 2:
        q_denom = max(w_q_total, 2.5)
    elif w_q_total <= 16.0:
        q_denom = max(w_q_total, 3.5)
    else:
        q_denom = 16.0 + 3.5 * math.log1p((w_q_total - 16.0) / 6.0)
    cov_q_cap = min(1.0, all_overlap / q_denom)
    cov = 0.60 * cov_core + 0.40 * cov_q_cap
    if spec_overlap == 0.0 and all_overlap < 2.2:
        cov = min(cov, 0.22)
    return cov


def _norm_bm25(raw_bm25: float) -> float:
    pos_bm25 = max(0.0, -raw_bm25)
    return pos_bm25 / (1.0 + pos_bm25)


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


def _apply_semantic_rerank(
    con: sqlite3.Connection,
    project_id: str,
    q_clean: str,
    cur_branch: str,
    default_branch: str,
    include_cross_branch: bool,
    scored: list[dict[str, Any]],
    sem_cfg: dict[str, Any],
    lim: int,
    *,
    filter_paths: list[str] | None = None,
    strict_paths: bool = True,
    path_sql: str = "",
    path_params: list[Any] | None = None,
    extra_sql: str = "",
    extra_params: list[Any] | None = None,
    dampen_min_surfaced: int = 15,
    decay_base: float = 0.90,
    now: int = 0,
    data_dir: str = "",
    query_cache: dict[tuple[str, str], list[float] | None] | None = None,
) -> list[dict[str, Any]]:
    q_vec = fetch_embedding(q_clean, sem_cfg, data_dir=data_dir, query_cache=query_cache)
    if not q_vec:
        return scored
    eff_now = now or int(time.time())
    model_id = str(sem_cfg.get("model") or "")
    blend_w = max(0.0, min(0.90, float(sem_cfg.get("blend_weight") or 0.35)))
    seen_ids = {item["id"] for item in scored}
    vec_map = load_candidate_vectors(con, list(seen_ids), model_id=model_id)

    for item in scored:
        mvec = vec_map.get(item["id"])
        if mvec:
            cos_sim = max(0.0, cosine_similarity(q_vec, mvec))
            item["semantic_score"] = round(cos_sim, 4)
            item["score"] = round((1.0 - blend_w) * float(item["score"]) + blend_w * cos_sim, 4)

    high_cov_count = sum(1 for item in scored if float(item.get("cov_star") or 0.0) >= 0.20)
    # Low-hit fallback: scan stored vectors for semantic matches FTS missed, respecting ALL filters
    if high_cov_count < lim:
        try:
            branch_clause = "" if include_cross_branch else "AND m.scope_branch IN ('*', ?, ?)"
            b_params: list[Any] = [] if include_cross_branch else [cur_branch, default_branch]
            m_clause = "AND v.model_id = ?" if model_id else ""
            m_params: list[Any] = [model_id] if model_id else []
            extra_rows = con.execute(
                f"""
                SELECT m.*, v.vector_blob, coalesce(h.hit_count, 0) AS hit_count,
                       coalesce(h.surfaced_count, 0) AS surfaced_count
                FROM memory_vectors v
                JOIN memories m ON m.id = v.memory_id
                LEFT JOIN memory_hits h ON h.memory_id = m.id
                WHERE m.project_id = ? AND m.status = 'active'
                  {branch_clause}
                  {path_sql}
                  {extra_sql}
                  {m_clause}
                ORDER BY m.updated_at DESC
                LIMIT 200
                """,
                [project_id, *b_params, *(path_params or []), *(extra_params or []), *m_params],
            ).fetchall()
            from .semantic import unpack_vector

            for row in extra_rows:
                mid = str(row["id"])
                if mid in seen_ids:
                    continue
                try:
                    mem_paths = json.loads(row["paths_json"] or "[]")
                except (ValueError, TypeError):
                    mem_paths = []
                if filter_paths:
                    path_hit = any(_path_matches(str(mp), fp) for fp in filter_paths for mp in mem_paths if mp)
                    if strict_paths and not path_hit:
                        continue
                mvec = unpack_vector(bytes(row["vector_blob"]))
                if not mvec:
                    continue
                cos_sim = max(0.0, cosine_similarity(q_vec, mvec))
                if cos_sim < 0.35:
                    continue
                pinned = int(row["pinned"])
                hit_count = int(row["hit_count"])
                surfaced_count = int(row["surfaced_count"])
                age_days = max(0.0, (eff_now - int(row["updated_at"])) / 86400.0)
                d_time = _time_decay(str(row["layer"]), pinned, age_days, hit_count)
                p_drift = 0.65 if row["drift_status"] in ("symbol_missing", "path_missing") else 1.0
                conf = float(row["confidence"])
                imp = int(row["importance"])
                q_mod = (0.82 + 0.18 * conf) * (0.88 + 0.03 * imp) * (0.80 + 0.20 * d_time) * p_drift
                dampen_mult = 1.0
                if pinned == 0 and surfaced_count >= int(dampen_min_surfaced) and hit_count == 0:
                    excess = max(1, surfaced_count - int(dampen_min_surfaced) + 1)
                    dampen_mult = max(0.75, decay_base**excess)
                scored.append(
                    {
                        "id": mid,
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
                        "has_body": bool(str(row["body"] or "").strip()),
                        "paths": mem_paths,
                        "created_at": int(row["created_at"]),
                        "updated_at": int(row["updated_at"]),
                        "hit_count": hit_count,
                        "surfaced_count": surfaced_count,
                        "cov_star": 0.0,
                        "semantic_score": round(cos_sim, 4),
                        "score": round(cos_sim * q_mod * dampen_mult, 4),
                    }
                )
        except sqlite3.Error:
            pass
    return scored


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
    dampen_min_surfaced: int = 15,
    dampen_factor: float = 0.90,
    dampen_decay_base: float | None = None,
    extra_stop_words: list[str] | None = None,
    semantic_config: dict[str, Any] | None = None,
    data_dir: str = "",
    query_cache: dict[tuple[str, str], list[float] | None] | None = None,
) -> list[dict[str, Any]]:
    """Hybrid FTS5 + IDF asymmetric coverage + temporal/path/branch + optional semantic rerank."""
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
    if q_clean and not q_weights and not (semantic_config and semantic_config.get("enabled")):
        return []

    idf_map = _load_query_idf(con, project_id, q_weights) if q_weights else {}

    rows_with_bm25: list[tuple[sqlite3.Row, float]] = []
    has_feedback_tbl = (
        con.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'memory_feedback'").fetchone()
        is not None
    )
    fb_select = (
        "coalesce(fb.useful_count, 0) AS useful_count, coalesce(fb.dismissed_count, 0) AS dismissed_count, coalesce(fb.implicit_adopt_count, 0) AS implicit_adopt_count"
        if has_feedback_tbl
        else "0 AS useful_count, 0 AS dismissed_count, 0 AS implicit_adopt_count"
    )
    fb_join = "LEFT JOIN memory_feedback fb ON fb.memory_id = m.id" if has_feedback_tbl else ""

    if q_weights:
        match_expr = _build_fts_match_expr(q_weights, idf_map)
        sql = f"""
        SELECT m.*, coalesce(h.hit_count, 0) AS hit_count,
               coalesce(h.surfaced_count, 0) AS surfaced_count,
               {fb_select},
               bm25(memories_fts, 3.0, 1.2, 1.0, 0.5) AS raw_bm25
        FROM memories_fts
        JOIN memories m ON m.seq = memories_fts.rowid
        LEFT JOIN memory_hits h ON h.memory_id = m.id
        {fb_join}
        WHERE memories_fts MATCH ?
          AND m.project_id = ?
          AND m.status = 'active'
          {branch_clause}
          {path_sql}
          {extra_sql}
        ORDER BY raw_bm25 ASC
        LIMIT 100
        """
        params: list[Any] = [match_expr, project_id, *branch_params, *path_params, *extra_params]
        for r in con.execute(sql, params).fetchall():
            rows_with_bm25.append((r, float(r["raw_bm25"] or 0.0)))
    elif not q_clean:
        sql = f"""
        SELECT m.*, coalesce(h.hit_count, 0) AS hit_count,
               coalesce(h.surfaced_count, 0) AS surfaced_count,
               {fb_select},
               0.0 AS raw_bm25
        FROM memories m
        LEFT JOIN memory_hits h ON h.memory_id = m.id
        {fb_join}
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

    decay_base = float(dampen_decay_base if dampen_decay_base is not None else dampen_factor)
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
            m_core, m_paths = _core_tokens_of_row(row, extra_stop_words=extra_stop_words)
            m_all = dict(m_core)
            for t, w in m_paths.items():
                add_weight(m_all, t, w)
            stored_detail = str(row["detail_tokens"] or "")
            if stored_detail:
                detail_weights = _weights_from_stored_tokens(stored_detail, extra_stop_words=extra_stop_words)
            else:
                body_text = f"{row['summary']} {row['why_context']} {row['body'][:4000]}"
                detail_weights = tokenize_dual(body_text, for_index=True, extra_stop_words=extra_stop_words)
            for t, w in detail_weights.items():
                add_weight(m_all, t, w)
            cov_star = _compute_cov_star(q_weights, m_core, m_all, idf_map=idf_map, m_paths=m_paths)
            s_bm25 = _norm_bm25(raw_bm25)
        else:
            cov_star = 1.0 if path_hit else 0.75
            s_bm25 = 0.0

        pinned = int(row["pinned"])
        hit_count = int(row["hit_count"])
        surfaced_count = int(row["surfaced_count"])
        r_keys = set(row.keys())
        useful_count = int(row["useful_count"]) if "useful_count" in r_keys else 0
        dismissed_count = int(row["dismissed_count"]) if "dismissed_count" in r_keys else 0
        implicit_adopt_count = int(row["implicit_adopt_count"]) if "implicit_adopt_count" in r_keys else 0
        pos_fb = useful_count + implicit_adopt_count

        b_bonus = (0.12 if path_hit else 0.0) + (0.05 if row["scope_branch"] == cur_branch else 0.0)
        age_days = max(0.0, (now - int(row["updated_at"])) / 86400.0)
        d_time = _time_decay(str(row["layer"]), pinned, age_days, hit_count + pos_fb)
        p_drift = 0.65 if row["drift_status"] in ("symbol_missing", "path_missing") else 1.0
        conf = float(row["confidence"])
        imp = int(row["importance"])

        base_rel = 0.72 * cov_star + 0.28 * s_bm25 + b_bonus
        q_mod = (0.82 + 0.18 * conf) * (0.88 + 0.03 * imp) * (0.80 + 0.20 * d_time) * p_drift
        score = base_rel * q_mod
        if pinned == 0 and dismissed_count > 0:
            score *= max(0.35, 0.60**dismissed_count)
        if pos_fb > 0:
            score *= min(1.15, 1.0 + 0.04 * pos_fb)
        elif pinned == 0 and surfaced_count >= int(dampen_min_surfaced) and hit_count == 0:
            excess = max(1, surfaced_count - int(dampen_min_surfaced) + 1)
            score *= max(0.75, decay_base**excess)

        scored.append(
            {
                "id": str(row["id"]),
                "project_id": str(row["project_id"]),
                "scope": "global" if str(row["project_id"]) == "__global__" else "project",
                "scope_branch": str(row["scope_branch"]),
                "layer": str(row["layer"]),
                "kind": str(row["kind"]),
                "pinned": pinned,
                "drift_status": str(row["drift_status"]),
                "importance": imp,
                "confidence": conf,
                "title": str(row["title"]),
                "summary": str(row["summary"]),
                "has_body": bool(str(row["body"] or "").strip()),
                "paths": mem_paths,
                "created_at": int(row["created_at"]),
                "updated_at": int(row["updated_at"]),
                "hit_count": hit_count,
                "surfaced_count": surfaced_count,
                "useful_count": useful_count,
                "dismissed_count": dismissed_count,
                "implicit_adopt_count": implicit_adopt_count,
                "cov_star": round(cov_star, 4),
                "score": round(score, 4),
            }
        )

    if q_clean and semantic_config and bool(semantic_config.get("enabled", False)):
        scored = _apply_semantic_rerank(
            con,
            project_id,
            q_clean,
            cur_branch,
            default_branch,
            include_cross_branch,
            scored,
            semantic_config,
            lim,
            filter_paths=filter_paths,
            strict_paths=strict_paths,
            path_sql=path_sql,
            path_params=path_params,
            extra_sql=extra_sql,
            extra_params=extra_params,
            dampen_min_surfaced=dampen_min_surfaced,
            decay_base=decay_base,
            now=now,
            data_dir=data_dir,
            query_cache=query_cache,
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
    default_branch: str = "main",
    exclude_conversation_id: str = "",
    workspace_scope_prefix: str = "",
) -> list[dict[str, Any]]:
    """Query pre-aggregated wal_episodes via wal_staging_fts across cur_branch, default_branch, and '*'."""
    cutoff = int(time.time()) - max(1, int(hours)) * 3600
    f_paths = [normalize_rel_path(p) for p in (paths or []) if p and normalize_rel_path(p)]
    ws_prefix = normalize_rel_path(workspace_scope_prefix) if workspace_scope_prefix else ""

    q_clean = (query or "").strip()
    q_weights = tokenize_dual(q_clean, for_index=False, extra_stop_words=extra_stop_words) if q_clean else {}
    if q_clean and not q_weights:
        return []

    idf_map = _load_query_idf(con, project_id, q_weights) if q_weights else {}
    excl_sql = "AND e.conversation_id != ?" if exclude_conversation_id else ""
    excl_params: list[Any] = [exclude_conversation_id] if exclude_conversation_id else []
    excl_sql_plain = "AND conversation_id != ?" if exclude_conversation_id else ""

    cand_rows: dict[int, tuple[sqlite3.Row, float]] = {}
    if q_weights:
        match_expr = _build_fts_match_expr(q_weights, idf_map)
        rows = con.execute(
            f"""
            SELECT e.ep_seq, e.project_id, e.conversation_id, e.scope_branch,
                   e.summary_text, e.paths_json, e.fts_tokens,
                   e.first_wal_id, e.last_wal_id, e.event_count, e.updated_at,
                   bm25(wal_staging_fts, 1.5, 2.0) AS raw_bm25
            FROM wal_staging_fts
            JOIN wal_episodes e ON e.ep_seq = wal_staging_fts.rowid
            WHERE wal_staging_fts MATCH ?
              AND e.project_id = ?
              AND e.scope_branch IN (?, ?, '*')
              AND e.has_meaningful = 1
              AND e.updated_at >= ?
              {excl_sql}
            ORDER BY raw_bm25 ASC, e.updated_at DESC
            LIMIT 30
            """,
            (match_expr, project_id, cur_branch, default_branch, cutoff, *excl_params),
        ).fetchall()
        for r in rows:
            cand_rows[int(r["ep_seq"])] = (r, float(r["raw_bm25"] or 0.0))

    if not q_weights or f_paths:
        rows = con.execute(
            f"""
            SELECT ep_seq, project_id, conversation_id, scope_branch,
                   summary_text, paths_json, fts_tokens,
                   first_wal_id, last_wal_id, event_count, updated_at,
                   0.0 AS raw_bm25
            FROM wal_episodes
            WHERE project_id = ?
              AND scope_branch IN (?, ?, '*')
              AND has_meaningful = 1
              AND updated_at >= ?
              {excl_sql_plain}
            ORDER BY updated_at DESC
            LIMIT 30
            """,
            (project_id, cur_branch, default_branch, cutoff, *excl_params),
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
        scope_hit = bool(ws_prefix and any(_path_matches(tp, ws_prefix) for tp in ep_paths))
        if not q_weights and f_paths and not path_hit:
            continue

        if q_weights:
            ep_core = tokenize_dual(
                str(row["summary_text"] or ""),
                for_index=True,
                extra_stop_words=extra_stop_words,
            )
            ep_paths_toks = tokenize_dual(" ".join(ep_paths), for_index=True, extra_stop_words=extra_stop_words) if ep_paths else {}
            ep_all = dict(ep_core)
            for tok, wt in ep_paths_toks.items():
                add_weight(ep_all, tok, wt)
            for tok in str(row["fts_tokens"] or "").split():
                if tok and tok != pt and tok not in ep_all:
                    add_weight(ep_all, tok, 0.9)
            cov_star = _compute_cov_star(q_weights, ep_core, ep_all, idf_map=idf_map, m_paths=ep_paths_toks)
            if not (cov_star >= 0.35 or path_hit):
                continue
            s_bm25 = _norm_bm25(raw_bm25)
            raw_score = 0.72 * cov_star + 0.28 * s_bm25 + (0.15 if path_hit else 0.0) + (0.08 if scope_hit else 0.0)
            score = 0.85 * raw_score
        else:
            cov_star = 1.0 if path_hit else 0.75
            score = 0.85 * (cov_star + (0.15 if path_hit else 0.0) + (0.08 if scope_hit else 0.0))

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


def search_global_memories(
    data_dir: str,
    *,
    query: str = "",
    kinds: list[str] | None = None,
    layer: str | None = None,
    since_days: int | None = None,
    since_ts: int | None = None,
    before_ts: int | None = None,
    sort_by: str = "relevance",
    limit: int = 3,
    dampen_min_surfaced: int = 15,
    dampen_factor: float = 0.90,
    dampen_decay_base: float | None = None,
    extra_stop_words: list[str] | None = None,
    semantic_config: dict[str, Any] | None = None,
    raise_on_busy: bool = False,
    query_cache: dict[tuple[str, str], list[float] | None] | None = None,
) -> list[dict[str, Any]]:
    """Search global toolchain memories in ${DATA_DIR}/global.db (never touches project DBs)."""
    from .db import GLOBAL_PROJECT_ID, open_global_ro

    con = open_global_ro(data_dir, raise_on_busy=raise_on_busy)
    if con is None:
        return []
    try:
        hits = search_memories(
            con,
            GLOBAL_PROJECT_ID,
            cur_branch="*",
            default_branch="*",
            query=query,
            paths=None,
            kinds=kinds,
            layer=layer,
            since_days=since_days,
            since_ts=since_ts,
            before_ts=before_ts,
            sort_by=sort_by,
            include_cross_branch=True,
            limit=limit,
            strict_paths=False,
            dampen_min_surfaced=dampen_min_surfaced,
            dampen_factor=dampen_factor,
            dampen_decay_base=dampen_decay_base,
            extra_stop_words=extra_stop_words,
            semantic_config=semantic_config,
            data_dir=data_dir,
            query_cache=query_cache,
        )
        for h in hits:
            h["scope"] = "global"
        return hits
    finally:
        con.close()
