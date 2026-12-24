"""Optional pure-stdlib pluggable semantic embedding reranker (disabled by default, fail-open)."""

from __future__ import annotations

import json
import math
import sqlite3
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def validate_semantic_endpoint(endpoint: str, *, allow_remote: bool = False) -> tuple[bool, str]:
    """Enforce http(s)-only scheme and localhost-only default to prevent SSRF / data exfiltration."""
    raw = (endpoint or "").strip()
    if not raw:
        return False, "empty_endpoint"
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        return False, f"disallowed_scheme:{parsed.scheme}"
    host = (parsed.hostname or "").lower()
    if not host:
        return False, "missing_host"
    if not allow_remote and host not in _LOCAL_HOSTS:
        return False, f"remote_host_blocked:{host}"
    return True, ""


def pack_vector(vec: list[float]) -> bytes:
    norm = math.sqrt(sum(float(x) * float(x) for x in vec))
    if norm <= 0.0 or not math.isfinite(norm):
        return b""
    unit = [float(x) / norm for x in vec]
    return struct.pack(f"<{len(unit)}f", *unit)


def unpack_vector(blob: bytes) -> list[float]:
    if not blob or len(blob) % 4 != 0:
        return []
    n = len(blob) // 4
    return list(struct.unpack(f"<{n}f", blob))


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=False))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na <= 0.0 or nb <= 0.0:
        return 0.0
    return max(-1.0, min(1.0, dot / (na * nb)))


def fetch_embedding(
    text: str,
    sem_cfg: dict[str, Any] | None,
) -> list[float] | None:
    """Fetch a single embedding vector over stdlib urllib with strict timeout & SSRF guard; fail-open to None."""
    if not sem_cfg or not bool(sem_cfg.get("enabled", False)):
        return None
    provider = str(sem_cfg.get("provider") or "none").strip().lower()
    if provider == "none":
        return None
    endpoint = str(sem_cfg.get("endpoint") or "").strip()
    model = str(sem_cfg.get("model") or "").strip()
    allow_remote = bool(sem_cfg.get("allow_remote", False))
    ok, _reason = validate_semantic_endpoint(endpoint, allow_remote=allow_remote)
    if not ok:
        return None

    timeout_sec = max(0.05, min(5.0, float(sem_cfg.get("timeout_ms") or 400) / 1000.0))
    if provider == "ollama":
        payload = {"model": model, "prompt": text[:4000]}
    elif provider == "openai_compat":
        payload = {"model": model, "input": text[:4000]}
    else:
        return None

    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        host = (urllib.parse.urlparse(endpoint).hostname or "").lower()
        opener = (
            urllib.request.build_opener(urllib.request.ProxyHandler({}))
            if host in _LOCAL_HOSTS
            else urllib.request.build_opener()
        )
        with opener.open(req, timeout=timeout_sec) as resp:
            raw = resp.read(2 * 1024 * 1024)
        obj = json.loads(raw.decode("utf-8", errors="replace"))
        if provider == "ollama":
            emb = obj.get("embedding")
        else:
            data_arr = obj.get("data") or []
            emb = data_arr[0].get("embedding") if (isinstance(data_arr, list) and data_arr and isinstance(data_arr[0], dict)) else None
        if isinstance(emb, list) and emb and all(isinstance(v, (int, float)) for v in emb):
            return [float(v) for v in emb]
        return None
    except (OSError, ValueError, TypeError, urllib.error.URLError, TimeoutError):
        return None


def upsert_memory_vector(
    con: sqlite3.Connection,
    memory_id: str,
    model_id: str,
    content_hash: str,
    vec: list[float],
) -> bool:
    blob = pack_vector(vec)
    if not blob:
        return False
    con.execute(
        """
        INSERT INTO memory_vectors(memory_id, model_id, dims, content_hash, vector_blob, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(memory_id) DO UPDATE SET
            model_id = excluded.model_id,
            dims = excluded.dims,
            content_hash = excluded.content_hash,
            vector_blob = excluded.vector_blob,
            updated_at = excluded.updated_at
        """,
        (memory_id, model_id, len(vec), content_hash, blob, int(time.time())),
    )
    return True


def load_candidate_vectors(
    con: sqlite3.Connection,
    memory_ids: list[str],
    model_id: str = "",
) -> dict[str, list[float]]:
    if not memory_ids:
        return {}
    try:
        ph = ",".join("?" for _ in memory_ids)
        params: list[Any] = list(memory_ids)
        model_clause = ""
        if model_id:
            model_clause = "AND model_id = ?"
            params.append(model_id)
        rows = con.execute(
            f"SELECT memory_id, vector_blob FROM memory_vectors WHERE memory_id IN ({ph}) {model_clause}",
            params,
        ).fetchall()
        out: dict[str, list[float]] = {}
        for r in rows:
            vec = unpack_vector(bytes(r["vector_blob"]))
            if vec:
                out[str(r["memory_id"])] = vec
        return out
    except sqlite3.Error:
        return {}
