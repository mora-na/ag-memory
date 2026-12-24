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
    "怎么",
    "为什么",
    "需要",
    "当前",
    "进行",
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
}


def project_token(project_id: str) -> str:
    return "p_" + re.sub(r"[^a-z0-9_]", "_", project_id.lower())


def _add_weight(weights: dict[str, float], tok: str, w: float) -> None:
    if not tok:
        return
    prev = weights.get(tok, 0.0)
    if w > prev:
        weights[tok] = w


def tokenize_dual(text: str, for_index: bool = False) -> dict[str, float]:
    """Tokenize mixed Chinese + code + version identifiers into weighted FTS5-safe tokens."""
    weights: dict[str, float] = {}
    if not text:
        return weights

    for m in _VERSION_RE.finditer(text):
        raw = m.group(0)
        norm = raw.replace(".", "_")
        _add_weight(weights, norm, 2.2)
        _add_weight(weights, f"v_{norm}", 2.2)

    for m in _TECH_VER_RE.finditer(text):
        alpha = m.group(1).lower()
        digits = m.group(2)
        if alpha not in _STOP_IDENT:
            _add_weight(weights, f"{alpha}_{digits}", 2.2)
            _add_weight(weights, alpha, 1.6)
        if len(digits) >= 2:
            _add_weight(weights, digits, 1.8)

    for m in _COMPOUND_CODE_RE.finditer(text):
        raw = m.group(0)
        norm = re.sub(r"[^a-z0-9_]+", "_", raw.lower()).strip("_")
        if len(norm) >= 2:
            _add_weight(weights, norm, 2.4)
        for part in re.split(r"[.:/#-]+", raw):
            low = part.lower()
            if len(low) >= 2 and low not in _STOP_IDENT:
                _add_weight(weights, low, 2.0)
                for sub in _CAMEL_PART_RE.findall(part):
                    sl = sub.lower()
                    if len(sl) >= 2 and sl not in _STOP_IDENT:
                        _add_weight(weights, sl, 1.4)

    for m in _IDENT_OR_NUM_RE.finditer(text):
        raw = m.group(0)
        low = raw.lower()
        if len(low) >= 2 and low not in _STOP_IDENT:
            is_code = ("_" in raw) or any(c.isdigit() for c in raw) or (not raw.islower() and not raw.isupper())
            _add_weight(weights, low, 2.0 if is_code else 1.5)
            for sub in _CAMEL_PART_RE.findall(raw):
                sl = sub.lower()
                if len(sl) >= 2 and sl not in _STOP_IDENT and sl != low:
                    _add_weight(weights, sl, 1.4)

    for m in _CJK_RUN_RE.finditer(text):
        run = m.group(0)
        if len(run) == 1:
            w1 = 0.8 if for_index else (0.25 if run in _CJK_STOP_CHARS else 1.2)
            _add_weight(weights, f"u_{run}", w1)
            continue
        for i in range(len(run) - 1):
            bg = run[i : i + 2]
            if bg in _GENERIC_CJK_BIGRAMS:
                w = 0.35
            elif bg[0] in _CJK_STOP_CHARS or bg[1] in _CJK_STOP_CHARS:
                w = 0.30
            else:
                w = 2.0
            _add_weight(weights, bg, w)
        short_run = len(run) <= 4
        for ch in set(run):
            if for_index:
                w_u = 0.8
            elif short_run and ch not in _CJK_STOP_CHARS:
                w_u = 1.0
            else:
                w_u = 0.25
            _add_weight(weights, f"u_{ch}", w_u)

    return weights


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
    core_text = " ".join([mem_id, title, *paths, *symbols, *tags])
    all_text = " ".join([core_text, summary, why_context, body[:4000]])
    toks = tokenize_dual(all_text, for_index=True)
    pt = project_token(project_id)
    ordered = [pt] + sorted(k for k in toks if k != pt)
    return " ".join(ordered)


def _core_tokens_of_row(row: sqlite3.Row) -> dict[str, float]:
    parts = [str(row["id"]), str(row["title"])]
    for col in ("paths_json", "symbols_json", "tags_json"):
        try:
            vals = json.loads(row[col] or "[]")
            if isinstance(vals, list):
                parts.extend(str(v) for v in vals)
        except (ValueError, TypeError):
            pass
    return tokenize_dual(" ".join(parts), for_index=True)


def _time_decay(layer: str, pinned: int, age_days: float, hit_count: int) -> float:
    if pinned == 1:
        base = 1.0
    else:
        half_life = 90.0 if layer == "L2_SEMANTIC" else 21.0
        floor = 0.45 if layer == "L2_SEMANTIC" else 0.25
        base = floor + (1.0 - floor) * math.exp(-math.log(2.0) * max(0.0, age_days) / half_life)
    hit_boost = min(1.15, 1.0 + 0.03 * math.log1p(max(0, hit_count)))
    return base * hit_boost


def _compute_cov_star(
    q_weights: dict[str, float],
    m_core: dict[str, float],
    m_all: dict[str, float],
) -> float:
    if not q_weights:
        return 0.0
    w_q_total = sum(q_weights.values())
    w_core_total = min(sum(m_core.values()), 22.0)
    core_overlap = sum(min(w, m_core[t]) for t, w in q_weights.items() if t in m_core)
    all_overlap = sum(min(w, m_all[t]) for t, w in q_weights.items() if t in m_all)

    core_denom = max(w_core_total, 10.0 if len(q_weights) <= 3 else 14.0)
    cov_core = min(1.0, core_overlap / core_denom)
    q_denom = max(min(w_q_total, 24.0), 1.0 if len(q_weights) == 1 else 4.0)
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
) -> list[dict[str, Any]]:
    """Hybrid FTS5 + asymmetric coverage + temporal & path/branch search."""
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
    q_weights = tokenize_dual(q_clean, for_index=False) if q_clean else {}
    if q_clean and not q_weights:
        return []

    rows_with_bm25: list[tuple[sqlite3.Row, float]] = []
    if q_weights:
        strong_toks = [t for t, w in q_weights.items() if w >= 0.30]
        cand_toks = strong_toks if strong_toks else list(q_weights.keys())
        ranked_toks = sorted(cand_toks, key=lambda t: -q_weights[t])[:300]
        match_expr = " OR ".join('"' + t.replace('"', '""') + '"' for t in ranked_toks)
        sql = f"""
        SELECT m.*, coalesce(h.hit_count, 0) AS hit_count,
               bm25(memories_fts, 1.5, 1.8, 1.2) AS raw_bm25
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
        SELECT m.*, coalesce(h.hit_count, 0) AS hit_count, 0.0 AS raw_bm25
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
            m_core = _core_tokens_of_row(row)
            m_all = dict(m_core)
            body_text = f"{row['summary']} {row['why_context']} {row['body'][:4000]}"
            for t, w in tokenize_dual(body_text, for_index=True).items():
                _add_weight(m_all, t, w)
            cov_star = _compute_cov_star(q_weights, m_core, m_all)
            pos_bm25 = max(0.0, -raw_bm25)
            s_bm25 = pos_bm25 / (1.0 + pos_bm25)
        else:
            cov_star = 1.0 if path_hit else 0.75
            s_bm25 = 0.0

        b_bonus = (0.12 if path_hit else 0.0) + (0.05 if row["scope_branch"] == cur_branch else 0.0)
        age_days = max(0.0, (now - int(row["updated_at"])) / 86400.0)
        d_time = _time_decay(str(row["layer"]), int(row["pinned"]), age_days, int(row["hit_count"]))
        p_drift = 0.65 if row["drift_status"] in ("symbol_missing", "path_missing") else 1.0
        conf = float(row["confidence"])
        imp = int(row["importance"])

        base_rel = 0.72 * cov_star + 0.28 * s_bm25 + b_bonus
        q_mod = (0.82 + 0.18 * conf) * (0.88 + 0.03 * imp) * (0.80 + 0.20 * d_time) * p_drift
        score = base_rel * q_mod
        scored.append(
            {
                "id": str(row["id"]),
                "project_id": str(row["project_id"]),
                "scope_branch": str(row["scope_branch"]),
                "layer": str(row["layer"]),
                "kind": str(row["kind"]),
                "pinned": int(row["pinned"]),
                "drift_status": str(row["drift_status"]),
                "importance": imp,
                "confidence": conf,
                "title": str(row["title"]),
                "summary": str(row["summary"]),
                "paths": mem_paths,
                "created_at": int(row["created_at"]),
                "updated_at": int(row["updated_at"]),
                "hit_count": int(row["hit_count"]),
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
) -> list[dict[str, Any]]:
    """Aggregate recent pending/leased WAL episodes with semantic cov* threshold (noise-free)."""
    cutoff = int(time.time()) - hours * 3600
    rows = con.execute(
        """
        SELECT id, conversation_id, scope_branch, event_type, target_paths, payload_json, created_at
        FROM wal_events
        WHERE project_id = ?
          AND processed_state IN ('pending', 'leased')
          AND scope_branch IN (?, '*')
          AND event_type IN ('user_why', 'plan_why', 'file_edit', 'cmd_fail', 'cmd_fix', 'turn_stop')
          AND created_at >= ?
        ORDER BY id DESC
        LIMIT 60
        """,
        (project_id, cur_branch, cutoff),
    ).fetchall()
    if not rows:
        return []

    episodes: dict[str, dict[str, Any]] = {}
    conv_order: list[str] = []
    for r in rows:
        cid = str(r["conversation_id"])
        if cid not in episodes:
            episodes[cid] = {
                "wal_id": int(r["id"]),
                "event_type": str(r["event_type"]),
                "paths": [],
                "sem_parts": [],
                "whys": [],
                "cmds": [],
                "has_meaningful": False,
                "created_at": int(r["created_at"]),
            }
            conv_order.append(cid)
        ep = episodes[cid]
        try:
            t_paths = [normalize_rel_path(str(tp)) for tp in json.loads(r["target_paths"] or "[]")]
            t_paths = [tp for tp in t_paths if tp]
        except (ValueError, TypeError):
            t_paths = []
        for tp in t_paths:
            if tp not in ep["paths"]:
                ep["paths"].append(tp)

        try:
            pdata = json.loads(str(r["payload_json"] or "{}"))
        except (ValueError, TypeError):
            pdata = {}

        etype = str(r["event_type"])
        if etype in ("user_why", "plan_why", "file_edit", "cmd_fail", "cmd_fix"):
            ep["has_meaningful"] = True
            ep["wal_id"] = int(r["id"]) if etype in ("user_why", "plan_why") else ep["wal_id"]
            ep["event_type"] = etype if etype in ("user_why", "plan_why") else ep["event_type"]

        for key in ("why", "file", "cmd", "err"):
            val = str(pdata.get(key) or "").strip()
            if val:
                ep["sem_parts"].append(val)
                if key == "why" and val not in ep["whys"]:
                    ep["whys"].append(val)
                if key in ("cmd", "err") and val not in ep["cmds"]:
                    ep["cmds"].append(val)
        summ_val = str(pdata.get("summary") or "").strip()
        if summ_val and not (summ_val.startswith("Session checkpoint on ") and "0 file(s) touched" in summ_val):
            ep["has_meaningful"] = True
            ep["sem_parts"].append(summ_val)
            if summ_val not in ep["whys"]:
                ep["whys"].append(summ_val)
        ep["sem_parts"].extend(t_paths)

    q_clean = (query or "").strip()
    q_weights_raw = tokenize_dual(q_clean, for_index=False) if q_clean else {}
    q_eff = {t: w for t, w in q_weights_raw.items() if w >= 0.30} or q_weights_raw
    if q_clean and not q_eff:
        return []
    f_paths = [normalize_rel_path(p) for p in (paths or []) if p and normalize_rel_path(p)]

    hits: list[dict[str, Any]] = []
    for cid in conv_order:
        ep = episodes[cid]
        if not ep["has_meaningful"]:
            continue
        ep_paths: list[str] = ep["paths"]
        if f_paths and not any(_path_matches(tp, fp) for fp in f_paths for tp in ep_paths):
            continue
        cov_star = 0.75
        if q_eff:
            sem_toks = tokenize_dual(" ".join(ep["sem_parts"]), for_index=True)
            cov_star = _compute_cov_star(q_eff, sem_toks, sem_toks)
            if cov_star < 0.30:
                continue
        summary_bits: list[str] = []
        if ep["whys"]:
            summary_bits.append(ep["whys"][0])
        elif ep["cmds"]:
            summary_bits.append(ep["cmds"][0])
        if ep_paths:
            summary_bits.append(f"files: {', '.join(ep_paths[:3])}")
        summary = (" | ".join(summary_bits) or "Recent uncompacted session change")[:140]
        hits.append(
            {
                "wal_id": ep["wal_id"],
                "event_type": ep["event_type"],
                "paths": ep_paths[:4],
                "summary": summary,
                "cov_star": round(cov_star, 4),
                "created_at": ep["created_at"],
            }
        )

    hits.sort(key=lambda x: (x["cov_star"], x["created_at"]), reverse=True)
    return hits[: max(1, int(limit or 2))]
