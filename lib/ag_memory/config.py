"""Externalized JSON configuration loader, bounds validator, and XDG path resolver."""

from __future__ import annotations

import copy
import json
import math
import os
from typing import Any

_IMMUTABLE_SECURITY_KEYS = frozenset({"security.scrubbing_enabled", "security.pinned_immutable"})

DEFAULT_CONFIG: dict[str, Any] = {
    "plugin_lib_dir": "",
    "gc": {
        "cron": "0 */2 * * *",
        "watermark_count": 25,
        "watermark_age_hours": 6,
        "max_batches_per_run": 4,
        "batch_limit": 40,
        "lease_ttl_sec": 600,
        "spawn_guard_sec": 300,
        "spawn_timeout_sec": 600,
        "backoff_minutes": [30, 120, 360],
        "backup_interval_hours": 72,
        "backup_retain_count": 5,
        "backup_hard_cap": 8,
    },
    "recall": {
        "min_cov_star": 0.30,
        "min_score": 0.28,
        "max_cards": 3,
        "max_recall_chars": 880,
        "max_pin_chars": 700,
        "reserve_staging_slot": True,
        "dampen_min_surfaced": 8,
        "dampen_factor": 0.90,
        "extra_stop_words": [],
    },
    "retention": {
        "l1_archive_days": 30,
        "wal_prune_days": 90,
        "log_prune_days": 90,
        "session_seen_days": 7,
    },
    "security": {
        "scrubbing_enabled": True,
        "pinned_immutable": True,
    },
}

_INT_BOUNDS: dict[str, tuple[int, int]] = {
    "gc.watermark_count": (1, 500),
    "gc.watermark_age_hours": (1, 168),
    "gc.max_batches_per_run": (1, 20),
    "gc.batch_limit": (10, 80),
    "gc.lease_ttl_sec": (120, 3600),
    "gc.spawn_guard_sec": (60, 3600),
    "gc.spawn_timeout_sec": (30, 1800),
    "gc.backup_interval_hours": (1, 720),
    "gc.backup_retain_count": (1, 30),
    "gc.backup_hard_cap": (2, 50),
    "recall.max_cards": (1, 6),
    "recall.max_recall_chars": (320, 2400),
    "recall.max_pin_chars": (240, 2000),
    "recall.dampen_min_surfaced": (2, 100),
    "retention.l1_archive_days": (7, 365),
    "retention.wal_prune_days": (7, 730),
    "retention.log_prune_days": (7, 730),
    "retention.session_seen_days": (1, 90),
}

_FLOAT_BOUNDS: dict[str, tuple[float, float]] = {
    "recall.min_cov_star": (0.05, 0.95),
    "recall.min_score": (0.05, 0.95),
    "recall.dampen_factor": (0.50, 1.00),
}

_BOOL_KEYS = frozenset({"recall.reserve_staging_slot"})
_STR_KEYS = frozenset({"plugin_lib_dir", "gc.cron"})
_STR_LIST_KEYS = frozenset({"recall.extra_stop_words"})
_INT_LIST_KEYS = frozenset({"gc.backoff_minutes"})


def resolve_data_dir(override: str | None = None) -> str:
    """Resolve persistent external data dir (override -> AG_MEMORY_DIR -> XDG_DATA_HOME -> ~/.local/share/ag-memory)."""
    cand = override or os.environ.get("AG_MEMORY_DIR") or ""
    if not cand or "${" in cand:
        xdg = os.environ.get("XDG_DATA_HOME") or ""
        if xdg and "${" not in xdg and os.path.isabs(xdg):
            cand = os.path.join(xdg, "ag-memory")
        else:
            cand = os.path.expanduser("~/.local/share/ag-memory")
    return os.path.realpath(os.path.expanduser(cand))


def config_path(data_dir: str) -> str:
    return os.path.join(data_dir, "config.json")


def _clamp_int(val: Any, lo: int, hi: int, default: int) -> int:
    if isinstance(val, bool):
        return default
    try:
        iv = int(val)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, iv))


def _clamp_float(val: Any, lo: float, hi: float, default: float) -> float:
    if isinstance(val, bool):
        return default
    try:
        fv = float(val)
    except (TypeError, ValueError):
        return default
    if math.isnan(fv) or math.isinf(fv):
        return default
    return max(lo, min(hi, fv))


def _normalize_config(raw: Any) -> dict[str, Any]:
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    if not isinstance(raw, dict):
        return cfg

    if isinstance(raw.get("plugin_lib_dir"), str):
        cfg["plugin_lib_dir"] = raw["plugin_lib_dir"].strip()

    for section in ("gc", "recall", "retention"):
        src = raw.get(section)
        if not isinstance(src, dict):
            continue
        dst = cfg[section]
        for key, def_val in list(dst.items()):
            if key not in src:
                continue
            dotted = f"{section}.{key}"
            val = src[key]
            if dotted in _INT_BOUNDS:
                lo, hi = _INT_BOUNDS[dotted]
                dst[key] = _clamp_int(val, lo, hi, int(def_val))
            elif dotted in _FLOAT_BOUNDS:
                lo_f, hi_f = _FLOAT_BOUNDS[dotted]
                dst[key] = _clamp_float(val, lo_f, hi_f, float(def_val))
            elif dotted in _BOOL_KEYS:
                dst[key] = bool(val) if isinstance(val, bool) else bool(def_val)
            elif dotted == "gc.cron" and isinstance(val, str) and len(val.strip().split()) == 5:
                dst[key] = val.strip()
            elif dotted == "gc.backoff_minutes":
                if isinstance(val, list) and val:
                    cleaned = [_clamp_int(x, 1, 1440, 30) for x in val[:6]]
                    if cleaned:
                        dst[key] = cleaned
            elif dotted == "recall.extra_stop_words" and isinstance(val, list):
                words = [str(w).strip().lower() for w in val[:100] if str(w).strip()]
                dst[key] = list(dict.fromkeys(words))

    if cfg["gc"]["backup_hard_cap"] <= cfg["gc"]["backup_retain_count"]:
        cfg["gc"]["backup_hard_cap"] = cfg["gc"]["backup_retain_count"] + 1

    # Immutable security invariants cannot be disabled via config.json
    cfg["security"]["scrubbing_enabled"] = True
    cfg["security"]["pinned_immutable"] = True
    return cfg


def load_config(data_dir: str | None = None) -> dict[str, Any]:
    """Load config.json with strict bounds validation; fail-open to DEFAULT_CONFIG on error."""
    root = resolve_data_dir(data_dir)
    path = config_path(root)
    if not os.path.isfile(path):
        return copy.deepcopy(DEFAULT_CONFIG)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError, TypeError):
        return copy.deepcopy(DEFAULT_CONFIG)
    return _normalize_config(raw)


def save_config(data_dir: str, cfg: dict[str, Any]) -> str:
    """Atomically persist validated config.json with 0600 permissions."""
    root = resolve_data_dir(data_dir)
    old_umask = os.umask(0o077)
    try:
        os.makedirs(root, mode=0o700, exist_ok=True)
        norm = _normalize_config(cfg)
        dst = config_path(root)
        tmp = f"{dst}.tmp.{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(norm, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, dst)
        return dst
    finally:
        os.umask(old_umask)


def get_config_value(cfg: dict[str, Any], dotted_key: str) -> Any:
    parts = [p for p in dotted_key.strip().split(".") if p]
    cur: Any = cfg
    for p in parts:
        if not isinstance(cur, dict) or p not in cur:
            raise KeyError(f"Unknown config key: {dotted_key}")
        cur = cur[p]
    return cur


def _parse_typed_value(dotted_key: str, raw_val: str) -> Any:
    if dotted_key in _INT_BOUNDS:
        lo, hi = _INT_BOUNDS[dotted_key]
        iv = int(raw_val)
        if iv < lo or iv > hi:
            raise ValueError(f"{dotted_key} must be between {lo} and {hi}")
        return iv
    if dotted_key in _FLOAT_BOUNDS:
        lo_f, hi_f = _FLOAT_BOUNDS[dotted_key]
        fv = float(raw_val)
        if fv < lo_f or fv > hi_f:
            raise ValueError(f"{dotted_key} must be between {lo_f} and {hi_f}")
        return fv
    if dotted_key in _BOOL_KEYS:
        low = raw_val.strip().lower()
        if low in ("true", "1", "yes", "on"):
            return True
        if low in ("false", "0", "no", "off"):
            return False
        raise ValueError(f"{dotted_key} must be a boolean")
    if dotted_key in _STR_KEYS:
        val = raw_val.strip()
        if dotted_key == "gc.cron" and len(val.split()) != 5:
            raise ValueError("gc.cron must be a 5-field cron expression")
        return val
    if dotted_key in _INT_LIST_KEYS:
        if raw_val.strip().startswith("["):
            arr = json.loads(raw_val)
            if not isinstance(arr, list) or not arr:
                raise ValueError(f"{dotted_key} must be a non-empty JSON integer list")
            return [max(1, min(1440, int(x))) for x in arr[:6]]
        return [max(1, min(1440, int(x.strip()))) for x in raw_val.split(",") if x.strip()][:6]
    if dotted_key in _STR_LIST_KEYS:
        if raw_val.strip().startswith("["):
            arr = json.loads(raw_val)
            if not isinstance(arr, list):
                raise ValueError(f"{dotted_key} must be a JSON string list")
            return [str(x).strip().lower() for x in arr[:100] if str(x).strip()]
        return [x.strip().lower() for x in raw_val.split(",") if x.strip()][:100]
    raise KeyError(f"Unknown config key: {dotted_key}")


def set_config_value(data_dir: str, dotted_key: str, raw_val: str) -> dict[str, Any]:
    key = dotted_key.strip()
    if key in _IMMUTABLE_SECURITY_KEYS:
        raise ValueError(f"{key} is an immutable security invariant and cannot be changed")
    cfg = load_config(data_dir)
    parsed = _parse_typed_value(key, raw_val)
    parts = key.split(".")
    if len(parts) == 1:
        cfg[parts[0]] = parsed
    elif len(parts) == 2 and isinstance(cfg.get(parts[0]), dict):
        cfg[parts[0]][parts[1]] = parsed
    else:
        raise KeyError(f"Unknown config key: {key}")
    save_config(data_dir, cfg)
    return load_config(data_dir)


def reset_config(data_dir: str, *, preserve_plugin_lib_dir: bool = True) -> dict[str, Any]:
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    if preserve_plugin_lib_dir:
        cur = load_config(data_dir)
        cfg["plugin_lib_dir"] = cur.get("plugin_lib_dir", "")
    save_config(data_dir, cfg)
    return load_config(data_dir)
