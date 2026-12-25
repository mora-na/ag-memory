"""Externalized JSON configuration loader, bounds validator, PATH helper, and XDG/PLUGIN_DATA resolver."""

from __future__ import annotations

import copy
import json
import math
import os
import re
import threading
import uuid
from typing import Any

CONFIG_VERSION = 3
_IMMUTABLE_SECURITY_KEYS = frozenset({"security.scrubbing_enabled", "security.pinned_immutable"})
_MCP_FORBIDDEN_CONFIG_KEYS = frozenset({"recall.semantic.allow_remote", "recall.semantic.api_key_env"})
_ENV_VAR_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
_IANA_TZ_RE = re.compile(r"^[A-Za-z0-9_./+-]+$")

DEFAULT_CONFIG: dict[str, Any] = {
    "config_version": CONFIG_VERSION,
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
        "reserve_staging_slot": False,
        "dampen_min_surfaced": 15,
        "dampen_factor": 0.90,
        "dampen_decay_base": 0.90,
        "multi_turn_enabled": True,
        "multi_turn_jaccard_max": 0.25,
        "multi_turn_cooldown_turns": 2,
        "multi_turn_max_injections": 6,
        "extra_stop_words": [],
        "semantic": {
            "enabled": False,
            "provider": "none",
            "endpoint": "http://127.0.0.1:11434/api/embed",
            "model": "",
            "api_key_env": "",
            "timeout_ms": 400,
            "blend_weight": 0.35,
            "allow_remote": False,
        },
    },
    "drift": {
        "auto_archive_days": 30,
        "session_sweep_interval_sec": 3600,
        "session_sweep_deadline_ms": 800,
        "session_sweep_mode": "async",
        "gc_sweep_deadline_sec": 15,
        "pathless_review_days": 30,
    },
    "dedup": {
        "enabled": True,
        "similarity_threshold": 0.78,
        "title_threshold": 0.85,
    },
    "telemetry": {
        "max_file_bytes": 5242880,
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
    "recall.multi_turn_cooldown_turns": (1, 20),
    "recall.multi_turn_max_injections": (1, 20),
    "recall.semantic.timeout_ms": (50, 5000),
    "drift.auto_archive_days": (7, 365),
    "drift.session_sweep_interval_sec": (0, 86400),
    "drift.session_sweep_deadline_ms": (200, 5000),
    "drift.gc_sweep_deadline_sec": (2, 120),
    "drift.pathless_review_days": (7, 365),
    "telemetry.max_file_bytes": (131072, 104857600),
    "retention.l1_archive_days": (7, 365),
    "retention.wal_prune_days": (7, 730),
    "retention.log_prune_days": (7, 730),
    "retention.session_seen_days": (1, 90),
}

_FLOAT_BOUNDS: dict[str, tuple[float, float]] = {
    "recall.min_cov_star": (0.05, 0.95),
    "recall.min_score": (0.05, 0.95),
    "recall.dampen_factor": (0.50, 1.00),
    "recall.dampen_decay_base": (0.55, 1.00),
    "recall.multi_turn_jaccard_max": (0.05, 0.90),
    "recall.semantic.blend_weight": (0.0, 0.90),
    "dedup.similarity_threshold": (0.50, 0.99),
    "dedup.title_threshold": (0.50, 0.99),
}

_BOOL_KEYS = frozenset(
    {
        "recall.reserve_staging_slot",
        "recall.multi_turn_enabled",
        "recall.semantic.enabled",
        "recall.semantic.allow_remote",
        "dedup.enabled",
    }
)
_STR_KEYS = frozenset(
    {
        "plugin_lib_dir",
        "gc.cron",
        "drift.session_sweep_mode",
        "recall.semantic.provider",
        "recall.semantic.endpoint",
        "recall.semantic.model",
        "recall.semantic.api_key_env",
    }
)
_STR_LIST_KEYS = frozenset({"recall.extra_stop_words"})
_INT_LIST_KEYS = frozenset({"gc.backoff_minutes"})
_VALID_SEMANTIC_PROVIDERS = frozenset({"none", "ollama", "openai_compat"})
_VALID_SWEEP_MODES = frozenset({"sync", "async"})


def ensure_fallback_path() -> None:
    """Ensure Homebrew, standard Unix bins, and ~/.local/bin are present in PATH."""
    cur = os.environ.get("PATH", "")
    parts = [p for p in cur.split(os.pathsep) if p]
    preferred = (
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        os.path.expanduser("~/.local/bin"),
    )
    for fb in preferred:
        if fb and fb not in parts:
            if fb == "/opt/homebrew/bin":
                parts.insert(0, fb)
            else:
                parts.append(fb)
    os.environ["PATH"] = os.pathsep.join(parts)


def ensure_dir_secure(path: str, mode: int = 0o700) -> str:
    """Create directory with explicit mode without mutating process-global os.umask."""
    os.makedirs(path, mode=mode, exist_ok=True)
    try:
        os.chmod(path, mode)
    except OSError:
        pass
    return path


def open_file_secure(path: str, flags: int = os.O_CREAT | os.O_RDWR, mode: int = 0o600) -> int:
    """Open a file descriptor with explicit mode and O_NOFOLLOW when supported."""
    eff_flags = flags | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, eff_flags, mode)
    try:
        os.fchmod(fd, mode)
    except (AttributeError, OSError):
        try:
            os.chmod(path, mode)
        except OSError:
            pass
    return fd


def write_file_atomic_secure(dst: str, content: str, mode: int = 0o600) -> str:
    """Atomically write text file with explicit mode without modifying process-global os.umask."""
    parent = os.path.dirname(dst)
    if parent:
        ensure_dir_secure(parent, 0o700)
    tmp = f"{dst}.tmp.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:8]}"
    fd = open_file_secure(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)
        fh.flush()
    os.replace(tmp, dst)
    return dst


def resolve_data_dir(override: str | None = None) -> str:
    """Resolve persistent external data dir without splitting legacy installs.

    Precedence:
      1. explicit override (--data-dir)
      2. AG_MEMORY_DIR env var
      3. existing XDG_DATA_HOME/ag-memory (if registry.db exists)
      4. existing ~/.local/share/ag-memory (if registry.db exists)
      5. PLUGIN_DATA env var (fresh plugin installs)
      6. XDG_DATA_HOME/ag-memory
      7. ~/.local/share/ag-memory
    """
    if override and "${" not in override:
        return os.path.realpath(os.path.expanduser(override))

    env_dir = os.environ.get("AG_MEMORY_DIR") or ""
    if env_dir and "${" not in env_dir:
        return os.path.realpath(os.path.expanduser(env_dir))

    xdg = os.environ.get("XDG_DATA_HOME") or ""
    xdg_cand = ""
    if xdg and "${" not in xdg and os.path.isabs(xdg):
        xdg_cand = os.path.join(xdg, "ag-memory")
    legacy_cand = os.path.expanduser("~/.local/share/ag-memory")

    for existing in (xdg_cand, legacy_cand):
        if existing and os.path.isfile(os.path.join(existing, "registry.db")):
            return os.path.realpath(existing)

    plugin_data = os.environ.get("PLUGIN_DATA") or ""
    if plugin_data and "${" not in plugin_data and os.path.isabs(plugin_data):
        return os.path.realpath(os.path.expanduser(plugin_data))

    return os.path.realpath(xdg_cand or legacy_cand)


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


def _is_valid_cron(val: str) -> bool:
    parts = val.strip().split()
    if len(parts) == 5:
        return True
    if len(parts) == 6 and parts[0].startswith("CRON_TZ="):
        tz = parts[0][len("CRON_TZ=") :].strip()
        if not tz or not _IANA_TZ_RE.match(tz):
            return False
        import contextlib
        from zoneinfo import ZoneInfo

        with contextlib.suppress(Exception):  # fallback to safe regex when tzdata absent
            ZoneInfo(tz)
        return True
    return False


def detect_local_timezone() -> str:
    """Detect local IANA timezone name (macOS/Linux /etc/localtime -> TZ env -> UTC)."""
    try:
        real = os.path.realpath("/etc/localtime")
        if "/zoneinfo/" in real:
            tz = real.split("/zoneinfo/", 1)[1].strip()
            if tz and _IANA_TZ_RE.match(tz):
                return tz
    except OSError:
        pass
    env_tz = (os.environ.get("TZ") or "").strip().lstrip(":")
    if env_tz and _IANA_TZ_RE.match(env_tz) and "/" in env_tz:
        return env_tz
    return "UTC"


def _normalize_section(prefix: str, src: dict[str, Any], dst: dict[str, Any]) -> None:
    # Preserve unknown keys for forward compatibility
    for k, v in src.items():
        if k not in dst:
            dst[k] = copy.deepcopy(v)
    for key, def_val in list(dst.items()):
        if key not in src:
            continue
        dotted = f"{prefix}.{key}"
        val = src[key]
        if isinstance(def_val, dict):
            if isinstance(val, dict):
                _normalize_section(dotted, val, def_val)
            continue
        if dotted in _INT_BOUNDS:
            lo, hi = _INT_BOUNDS[dotted]
            dst[key] = _clamp_int(val, lo, hi, int(def_val))
        elif dotted in _FLOAT_BOUNDS:
            lo_f, hi_f = _FLOAT_BOUNDS[dotted]
            dst[key] = _clamp_float(val, lo_f, hi_f, float(def_val))
        elif dotted in _BOOL_KEYS:
            dst[key] = bool(val) if isinstance(val, bool) else bool(def_val)
        elif dotted == "gc.cron" and isinstance(val, str) and _is_valid_cron(val):
            dst[key] = " ".join(val.strip().split())
        elif dotted == "recall.semantic.provider" and isinstance(val, str):
            pv = val.strip().lower()
            dst[key] = pv if pv in _VALID_SEMANTIC_PROVIDERS else str(def_val)
        elif dotted == "drift.session_sweep_mode" and isinstance(val, str):
            sm = val.strip().lower()
            dst[key] = sm if sm in _VALID_SWEEP_MODES else str(def_val)
        elif dotted in ("recall.semantic.endpoint", "recall.semantic.model") and isinstance(val, str):
            dst[key] = val.strip()
        elif dotted == "recall.semantic.api_key_env" and isinstance(val, str):
            ev = val.strip()
            dst[key] = ev if (ev == "" or _ENV_VAR_NAME_RE.match(ev)) else str(def_val)
        elif dotted == "gc.backoff_minutes":
            if isinstance(val, list) and val:
                cleaned = [_clamp_int(x, 1, 1440, 30) for x in val[:6]]
                if cleaned:
                    dst[key] = cleaned
        elif dotted == "recall.extra_stop_words" and isinstance(val, list):
            words = [str(w).strip().lower() for w in val[:100] if str(w).strip()]
            dst[key] = list(dict.fromkeys(words))


def _migrate_raw_config(raw: dict[str, Any]) -> dict[str, Any]:
    """Upgrade legacy default values across config_version bumps without clobbering user customizations."""
    cur_ver_raw = raw.get("config_version", 0)
    try:
        cur_ver = int(cur_ver_raw) if not isinstance(cur_ver_raw, bool) else 0
    except (TypeError, ValueError):
        cur_ver = 0
    if cur_ver >= CONFIG_VERSION:
        return raw

    migrated = copy.deepcopy(raw)
    if cur_ver < 2:
        recall = migrated.get("recall")
        if isinstance(recall, dict):
            # v5.0 shipped default dampen_min_surfaced=8; v5.1+ raised default to 15
            if recall.get("dampen_min_surfaced") == 8:
                recall["dampen_min_surfaced"] = 15
            sem = recall.get("semantic")
            if isinstance(sem, dict):
                ep = str(sem.get("endpoint") or "").strip()
                if ep.endswith("/api/embeddings"):
                    sem["endpoint"] = ep[: -len("/api/embeddings")] + "/api/embed"
    if cur_ver < 3:
        recall = migrated.setdefault("recall", {})
        if isinstance(recall, dict):
            recall.setdefault("multi_turn_enabled", True)
            recall.setdefault("multi_turn_jaccard_max", 0.25)
            recall.setdefault("multi_turn_cooldown_turns", 2)
            recall.setdefault("multi_turn_max_injections", 6)
        drift = migrated.setdefault("drift", {})
        if isinstance(drift, dict):
            drift.setdefault("session_sweep_mode", "async")
    migrated["config_version"] = CONFIG_VERSION
    return migrated


def _normalize_config(raw: Any) -> dict[str, Any]:
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    if not isinstance(raw, dict):
        return cfg

    raw = _migrate_raw_config(raw)

    # Preserve unknown top-level keys
    for k, v in raw.items():
        if k not in cfg:
            cfg[k] = copy.deepcopy(v)

    cfg["config_version"] = CONFIG_VERSION
    if isinstance(raw.get("plugin_lib_dir"), str):
        cfg["plugin_lib_dir"] = raw["plugin_lib_dir"].strip()

    for section in ("gc", "recall", "drift", "dedup", "telemetry", "retention"):
        src = raw.get(section)
        if isinstance(src, dict):
            _normalize_section(section, src, cfg[section])

    if isinstance(raw.get("security"), dict):
        for k, v in raw["security"].items():
            if k not in ("scrubbing_enabled", "pinned_immutable"):
                cfg["security"][k] = copy.deepcopy(v)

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
    """Atomically persist validated config.json with 0600 permissions while preserving unknown keys."""
    root = resolve_data_dir(data_dir)
    ensure_dir_secure(root, 0o700)
    norm = _normalize_config(cfg)
    dst = config_path(root)
    return write_file_atomic_secure(dst, json.dumps(norm, ensure_ascii=False, indent=2) + "\n", 0o600)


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
        if dotted_key == "gc.cron":
            if not _is_valid_cron(val):
                raise ValueError("gc.cron must be a 5-field cron expression or 'CRON_TZ=<IANA> <5-field>'")
            return " ".join(val.split())
        if dotted_key == "recall.semantic.api_key_env" and val and not _ENV_VAR_NAME_RE.match(val):
            raise ValueError("recall.semantic.api_key_env must match ^[A-Z_][A-Z0-9_]*$ or be empty")
        if dotted_key == "recall.semantic.provider" and val.lower() not in _VALID_SEMANTIC_PROVIDERS:
            raise ValueError(f"recall.semantic.provider must be one of {sorted(_VALID_SEMANTIC_PROVIDERS)}")
        if dotted_key == "drift.session_sweep_mode" and val.lower() not in _VALID_SWEEP_MODES:
            raise ValueError(f"drift.session_sweep_mode must be one of {sorted(_VALID_SWEEP_MODES)}")
        return val.lower() if dotted_key in ("recall.semantic.provider", "drift.session_sweep_mode") else val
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


def set_config_value(data_dir: str, dotted_key: str, raw_val: str, *, from_mcp: bool = False) -> dict[str, Any]:
    key = dotted_key.strip()
    if key in _IMMUTABLE_SECURITY_KEYS:
        raise ValueError(f"{key} is an immutable security invariant and cannot be changed")
    if from_mcp and key in _MCP_FORBIDDEN_CONFIG_KEYS:
        raise ValueError(f"{key} cannot be modified via MCP")
    cfg = load_config(data_dir)
    parsed = _parse_typed_value(key, raw_val)
    parts = key.split(".")
    cur: Any = cfg
    for p in parts[:-1]:
        if not isinstance(cur, dict) or p not in cur or not isinstance(cur[p], dict):
            raise KeyError(f"Unknown config key: {key}")
        cur = cur[p]
    if not isinstance(cur, dict) or parts[-1] not in cur:
        raise KeyError(f"Unknown config key: {key}")
    cur[parts[-1]] = parsed
    save_config(data_dir, cfg)
    return load_config(data_dir)


def reset_config(data_dir: str, *, preserve_plugin_lib_dir: bool = True) -> dict[str, Any]:
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    if preserve_plugin_lib_dir:
        cur = load_config(data_dir)
        cfg["plugin_lib_dir"] = cur.get("plugin_lib_dir", "")
    save_config(data_dir, cfg)
    return load_config(data_dir)
