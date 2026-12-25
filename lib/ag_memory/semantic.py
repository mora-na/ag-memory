"""Optional pure-stdlib pluggable semantic embedding reranker (disabled by default, fail-open)."""

from __future__ import annotations

import contextlib
import ipaddress
import json
import math
import os
import re
import socket
import sqlite3
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_ENV_VAR_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_CB_LOCK = threading.Lock()
_CB_STATE: dict[tuple[str, str, str], tuple[int, float]] = {}
_CB_FAIL_THRESHOLD = 3
_CB_COOLDOWN_SEC = 120.0
_CB_FILE_NAME = "semantic_cb.json"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise urllib.error.URLError(f"redirect_blocked:{code}")


def _cb_file_path(data_dir: str) -> str:
    return os.path.join(data_dir, _CB_FILE_NAME) if data_dir else ""


def _cb_key_str(cb_key: tuple[str, str, str]) -> str:
    return "|".join(cb_key)


def _read_cb_disk(data_dir: str) -> dict[str, dict[str, Any]]:
    path = _cb_file_path(data_dir)
    if not path or not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            obj = json.load(fh)
        return obj if isinstance(obj, dict) else {}
    except (OSError, ValueError, TypeError):
        return {}


def _write_cb_disk(data_dir: str, cb_key: tuple[str, str, str], fails: int, open_until_epoch: float) -> None:
    path = _cb_file_path(data_dir)
    if not path:
        return
    with contextlib.suppress(OSError, ValueError, TypeError):
        from .config import write_file_atomic_secure

        data = _read_cb_disk(data_dir)
        kstr = _cb_key_str(cb_key)
        now_e = time.time()
        # Prune stale expired entries to keep file tiny
        cleaned = {
            k: v
            for k, v in data.items()
            if isinstance(v, dict)
            and (float(v.get("open_until_epoch") or 0.0) > now_e or (now_e - float(v.get("updated_at") or 0.0)) < 600.0)
        }
        if fails <= 0 and open_until_epoch <= 0.0:
            cleaned.pop(kstr, None)
        else:
            cleaned[kstr] = {
                "fails": int(fails),
                "open_until_epoch": float(open_until_epoch),
                "updated_at": now_e,
            }
        write_file_atomic_secure(path, json.dumps(cleaned, ensure_ascii=False) + "\n", 0o600)


def reset_circuit_breaker(data_dir: str = "") -> None:
    """Clear semantic embedding circuit-breaker state (in-memory and optional disk cache)."""
    with _CB_LOCK:
        _CB_STATE.clear()
    path = _cb_file_path(data_dir)
    if path and os.path.isfile(path):
        with contextlib.suppress(OSError):
            from .config import write_file_atomic_secure

            write_file_atomic_secure(path, "{}\n", 0o600)


def _unwrap_ip(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    ip = ipaddress.ip_address(raw_ip)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _check_resolved_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, allow_remote: bool) -> tuple[bool, str]:
    if not allow_remote:
        if not ip.is_loopback:
            return False, f"remote_ip_blocked:{ip}"
        return True, ""
    if ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        return False, f"disallowed_ip:{ip}"
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return False, f"disallowed_cgnat_ip:{ip}"
    return True, ""


def _resolve_and_check_host(host: str, port: int | None, allow_remote: bool) -> tuple[bool, str, bool]:
    """Validate host IPs via DNS; return (ok, reason, all_loopback)."""
    low_host = host.lower().strip("[]")
    try:
        ip = _unwrap_ip(low_host)
        ok, reason = _check_resolved_ip(ip, allow_remote)
        return ok, reason, ip.is_loopback
    except ValueError:
        pass

    eff_port = int(port) if port else 443
    try:
        infos = socket.getaddrinfo(low_host, eff_port, type=socket.SOCK_STREAM)
    except OSError as exc:
        if low_host in _LOCAL_HOSTS:
            return True, "", True
        return False, f"dns_resolution_failed:{exc}", False
    if not infos:
        return False, "dns_empty", False

    all_loopback = True
    for info in infos:
        sockaddr = info[4]
        raw_addr = str(sockaddr[0])
        try:
            ip = _unwrap_ip(raw_addr)
        except ValueError:
            return False, f"invalid_resolved_ip:{raw_addr}", False
        ok, reason = _check_resolved_ip(ip, allow_remote)
        if not ok:
            return False, reason, False
        if not ip.is_loopback:
            all_loopback = False
    return True, "", all_loopback


def validate_semantic_endpoint(
    endpoint: str,
    *,
    allow_remote: bool = False,
    resolve_dns: bool = True,
) -> tuple[bool, str]:
    """Enforce http(s)-only scheme, loopback-only default, and DNS IP SSRF protection."""
    raw = (endpoint or "").strip()
    if not raw:
        return False, "empty_endpoint"
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        return False, f"disallowed_scheme:{parsed.scheme}"
    host = (parsed.hostname or "").lower()
    if not host:
        return False, "missing_host"
    try:
        ip = _unwrap_ip(host.strip("[]"))
    except ValueError:
        if not allow_remote and host not in _LOCAL_HOSTS:
            return False, f"remote_host_blocked:{host}"
    else:
        ok_ip, reason_ip = _check_resolved_ip(ip, allow_remote)
        if not ok_ip:
            return False, reason_ip
        return True, ""
    if resolve_dns:
        ok, reason, _all_lo = _resolve_and_check_host(host, parsed.port, allow_remote)
        if not ok:
            return False, reason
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


def _log_semantic_warn(data_dir: str, outcome: str, error: str, provider: str, model: str) -> None:
    if not data_dir:
        return
    with contextlib.suppress(Exception):  # telemetry fail-open
        from .telemetry import log_event

        log_event(
            data_dir,
            "semantic",
            "fetch_embedding",
            level="warn",
            outcome=outcome,
            error=error,
            details={"provider": provider, "model": model},
        )


def fetch_embedding(
    text: str,
    sem_cfg: dict[str, Any] | None,
    *,
    data_dir: str = "",
    query_cache: dict[tuple[str, str], list[float] | None] | None = None,
) -> list[float] | None:
    """Fetch a single embedding vector over stdlib urllib with strict timeout, no-redirect SSRF guard & circuit breaker."""
    if not sem_cfg or not bool(sem_cfg.get("enabled", False)):
        return None
    provider = str(sem_cfg.get("provider") or "none").strip().lower()
    if provider == "none":
        return None
    endpoint = str(sem_cfg.get("endpoint") or "").strip()
    model = str(sem_cfg.get("model") or "").strip()
    allow_remote = bool(sem_cfg.get("allow_remote", False))
    cache_key = (model, text[:4000])
    if query_cache is not None and cache_key in query_cache:
        return query_cache[cache_key]

    cb_key = (provider, endpoint, model)
    now_m = time.monotonic()
    now_e = time.time()
    with _CB_LOCK:
        fails, open_until = _CB_STATE.get(cb_key, (0, 0.0))
        if open_until <= now_m and data_dir:
            disk_entry = _read_cb_disk(data_dir).get(_cb_key_str(cb_key))
            if isinstance(disk_entry, dict):
                disk_fails = int(disk_entry.get("fails") or 0)
                disk_open_e = float(disk_entry.get("open_until_epoch") or 0.0)
                rem = disk_open_e - now_e
                if rem > 0.0:
                    fails = max(fails, disk_fails)
                    open_until = now_m + rem
                    _CB_STATE[cb_key] = (fails, open_until)
                elif disk_fails > fails and (now_e - float(disk_entry.get("updated_at") or 0.0)) < _CB_COOLDOWN_SEC:
                    fails = disk_fails
                    _CB_STATE[cb_key] = (fails, open_until)
        if open_until > now_m:
            return None

    parsed = urllib.parse.urlparse(endpoint)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        _log_semantic_warn(data_dir, "blocked", "invalid_endpoint", provider, model)
        return None
    if not allow_remote and host not in _LOCAL_HOSTS:
        try:
            if not _unwrap_ip(host.strip("[]")).is_loopback:
                _log_semantic_warn(data_dir, "blocked", f"remote_host_blocked:{host}", provider, model)
                return None
        except ValueError:
            _log_semantic_warn(data_dir, "blocked", f"remote_host_blocked:{host}", provider, model)
            return None

    ok_dns, dns_reason, all_loopback = _resolve_and_check_host(host, parsed.port, allow_remote)
    if not ok_dns:
        _log_semantic_warn(data_dir, "blocked", dns_reason, provider, model)
        return None

    headers: dict[str, str] = {"Content-Type": "application/json"}
    api_key_env = str(sem_cfg.get("api_key_env") or "").strip()
    if api_key_env:
        if not _ENV_VAR_RE.match(api_key_env):
            _log_semantic_warn(data_dir, "blocked", "invalid_api_key_env", provider, model)
            return None
        if scheme == "http" and not all_loopback:
            _log_semantic_warn(data_dir, "blocked", "refused_plaintext_api_key", provider, model)
            return None
        key_val = os.environ.get(api_key_env) or ""
        if key_val:
            headers["Authorization"] = f"Bearer {key_val}"

    timeout_sec = max(0.05, min(5.0, float(sem_cfg.get("timeout_ms") or 400) / 1000.0))
    is_ollama_embed = provider == "ollama" and parsed.path.rstrip("/").endswith("/embed")
    if provider == "ollama":
        payload = {"model": model, "input": text[:4000]} if is_ollama_embed else {"model": model, "prompt": text[:4000]}
    elif provider == "openai_compat":
        payload = {"model": model, "input": text[:4000]}
    else:
        return None

    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
    try:
        if not allow_remote or all_loopback:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
        else:
            opener = urllib.request.build_opener(_NoRedirectHandler())
        with opener.open(req, timeout=timeout_sec) as resp:
            raw = resp.read(2 * 1024 * 1024)
        obj = json.loads(raw.decode("utf-8", errors="replace"))
        if provider == "ollama":
            if is_ollama_embed:
                embs = obj.get("embeddings") or []
                emb = embs[0] if (isinstance(embs, list) and embs and isinstance(embs[0], list)) else None
            else:
                emb = obj.get("embedding")
        else:
            data_arr = obj.get("data") or []
            emb = data_arr[0].get("embedding") if (isinstance(data_arr, list) and data_arr and isinstance(data_arr[0], dict)) else None
        if isinstance(emb, list) and emb and all(isinstance(v, (int, float)) for v in emb):
            with _CB_LOCK:
                _CB_STATE.pop(cb_key, None)
                if data_dir:
                    _write_cb_disk(data_dir, cb_key, 0, 0.0)
            vec = [float(v) for v in emb]
            if query_cache is not None:
                query_cache[cache_key] = vec
            return vec
        with _CB_LOCK:
            cur_fails = _CB_STATE.get(cb_key, (0, 0.0))[0]
            new_fails = max(fails, cur_fails) + 1
            new_open = (time.monotonic() + _CB_COOLDOWN_SEC) if new_fails >= _CB_FAIL_THRESHOLD else 0.0
            _CB_STATE[cb_key] = (new_fails, new_open)
            if data_dir:
                open_epoch = (time.time() + _CB_COOLDOWN_SEC) if new_fails >= _CB_FAIL_THRESHOLD else 0.0
                _write_cb_disk(data_dir, cb_key, new_fails, open_epoch)
        _log_semantic_warn(data_dir, "invalid_response", "missing_embedding_vector", provider, model)
        if query_cache is not None:
            query_cache[cache_key] = None
        return None
    except (OSError, ValueError, TypeError, urllib.error.URLError, TimeoutError) as exc:
        with _CB_LOCK:
            cur_fails = _CB_STATE.get(cb_key, (0, 0.0))[0]
            new_fails = max(fails, cur_fails) + 1
            new_open = (time.monotonic() + _CB_COOLDOWN_SEC) if new_fails >= _CB_FAIL_THRESHOLD else 0.0
            _CB_STATE[cb_key] = (new_fails, new_open)
            if data_dir:
                open_epoch = (time.time() + _CB_COOLDOWN_SEC) if new_fails >= _CB_FAIL_THRESHOLD else 0.0
                _write_cb_disk(data_dir, cb_key, new_fails, open_epoch)
        _log_semantic_warn(data_dir, "error", f"{type(exc).__name__}: {exc}", provider, model)
        if query_cache is not None:
            query_cache[cache_key] = None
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
