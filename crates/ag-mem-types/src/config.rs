use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const CONFIG_VERSION: u32 = 1;
pub const SCHEMA_VERSION: u32 = 7;
pub const GLOBAL_PROJECT_ID: &str = "__global__";
pub const GLOBAL_SLUG: &str = "__global__";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub config_version: u32,
    pub gc: GcConfig,
    pub recall: RecallConfig,
    pub drift: DriftConfig,
    pub dedup: DedupConfig,
    pub retention: RetentionConfig,
    pub security: SecurityConfig,
    pub telemetry: TelemetryConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            config_version: CONFIG_VERSION,
            gc: GcConfig::default(),
            recall: RecallConfig::default(),
            drift: DriftConfig::default(),
            dedup: DedupConfig::default(),
            retention: RetentionConfig::default(),
            security: SecurityConfig::default(),
            telemetry: TelemetryConfig::default(),
        }
    }
}

impl Config {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if self.config_version != CONFIG_VERSION {
            errs.push(format!(
                "config_version must be {CONFIG_VERSION}, got {}",
                self.config_version
            ));
        }
        if self.gc.cron.trim().is_empty() {
            errs.push("gc.cron must be non-empty".to_string());
        }
        if !(1..=1000).contains(&self.gc.watermark_count) {
            errs.push(format!(
                "gc.watermark_count must be in 1..=1000, got {}",
                self.gc.watermark_count
            ));
        }
        if !(1..=720).contains(&self.gc.watermark_age_hours) {
            errs.push(format!(
                "gc.watermark_age_hours must be in 1..=720, got {}",
                self.gc.watermark_age_hours
            ));
        }
        if !(1..=20).contains(&self.gc.max_batches_per_run) {
            errs.push(format!(
                "gc.max_batches_per_run must be in 1..=20, got {}",
                self.gc.max_batches_per_run
            ));
        }
        if !(1..=500).contains(&self.gc.batch_limit) {
            errs.push(format!(
                "gc.batch_limit must be in 1..=500, got {}",
                self.gc.batch_limit
            ));
        }
        if !(60..=7200).contains(&self.gc.dispatch_timeout_sec) {
            errs.push(format!(
                "gc.dispatch_timeout_sec must be in 60..=7200, got {}",
                self.gc.dispatch_timeout_sec
            ));
        }
        if !(0..=7200).contains(&self.gc.quiescence_sec) {
            errs.push(format!(
                "gc.quiescence_sec must be in 0..=7200, got {}",
                self.gc.quiescence_sec
            ));
        }
        if !(20..=1000).contains(&self.gc.max_raw_events_per_lease) {
            errs.push(format!(
                "gc.max_raw_events_per_lease must be in 20..=1000, got {}",
                self.gc.max_raw_events_per_lease
            ));
        }
        if !(60..=3600).contains(&self.gc.lease_ttl_sec) {
            errs.push(format!(
                "gc.lease_ttl_sec must be in 60..=3600, got {}",
                self.gc.lease_ttl_sec
            ));
        }
        if !(30..=3600).contains(&self.gc.spawn_guard_sec) {
            errs.push(format!(
                "gc.spawn_guard_sec must be in 30..=3600, got {}",
                self.gc.spawn_guard_sec
            ));
        }
        if !(60..=3600).contains(&self.gc.spawn_timeout_sec) {
            errs.push(format!(
                "gc.spawn_timeout_sec must be in 60..=3600, got {}",
                self.gc.spawn_timeout_sec
            ));
        }
        if !(1..=720).contains(&self.gc.backup_interval_hours) {
            errs.push(format!(
                "gc.backup_interval_hours must be in 1..=720, got {}",
                self.gc.backup_interval_hours
            ));
        }
        if !(1..=50).contains(&self.gc.backup_retain_count) {
            errs.push(format!(
                "gc.backup_retain_count must be in 1..=50, got {}",
                self.gc.backup_retain_count
            ));
        }
        if !(self.gc.backup_retain_count..=100).contains(&self.gc.backup_hard_cap) {
            errs.push(format!(
                "gc.backup_hard_cap must be in backup_retain_count({})..=100, got {}",
                self.gc.backup_retain_count, self.gc.backup_hard_cap
            ));
        }
        if self.gc.backoff_minutes.is_empty()
            || self
                .gc
                .backoff_minutes
                .iter()
                .any(|&m| !(1..=10_080).contains(&m))
        {
            errs.push("gc.backoff_minutes must be non-empty with values in 1..=10080".to_string());
        }
        if let Some(ref tz) = self.gc.cron_tz {
            if tz.trim().is_empty()
                || !tz
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '+' | '-'))
            {
                errs.push(format!("gc.cron_tz is invalid IANA timezone: {tz}"));
            }
        }
        if !self.recall.min_cov_star.is_finite() || !(0.0..=1.0).contains(&self.recall.min_cov_star)
        {
            errs.push(format!(
                "recall.min_cov_star must be finite in 0.0..=1.0, got {}",
                self.recall.min_cov_star
            ));
        }
        if !self.recall.min_score.is_finite() || !(0.0..=1.0).contains(&self.recall.min_score) {
            errs.push(format!(
                "recall.min_score must be finite in 0.0..=1.0, got {}",
                self.recall.min_score
            ));
        }
        if !self.recall.min_domain_weight.is_finite()
            || !(0.0..=10.0).contains(&self.recall.min_domain_weight)
        {
            errs.push(format!(
                "recall.min_domain_weight must be finite in 0.0..=10.0, got {}",
                self.recall.min_domain_weight
            ));
        }
        if !self.recall.orthogonal_jaccard_max.is_finite()
            || !(0.0..=0.50).contains(&self.recall.orthogonal_jaccard_max)
        {
            errs.push(format!(
                "recall.orthogonal_jaccard_max must be finite in 0.0..=0.50, got {}",
                self.recall.orthogonal_jaccard_max
            ));
        }
        if !(1..=20).contains(&self.recall.max_cards) {
            errs.push(format!(
                "recall.max_cards must be in 1..=20, got {}",
                self.recall.max_cards
            ));
        }
        if !(200..=16_000).contains(&self.recall.max_recall_chars) {
            errs.push(format!(
                "recall.max_recall_chars must be in 200..=16000, got {}",
                self.recall.max_recall_chars
            ));
        }
        if !(200..=16_000).contains(&self.recall.max_pin_chars) {
            errs.push(format!(
                "recall.max_pin_chars must be in 200..=16000, got {}",
                self.recall.max_pin_chars
            ));
        }
        if !self.recall.dampen_factor.is_finite()
            || !(0.1..=1.0).contains(&self.recall.dampen_factor)
        {
            errs.push(format!(
                "recall.dampen_factor must be finite in 0.1..=1.0, got {}",
                self.recall.dampen_factor
            ));
        }
        if !self.recall.dampen_decay_base.is_finite()
            || !(0.1..=1.0).contains(&self.recall.dampen_decay_base)
        {
            errs.push(format!(
                "recall.dampen_decay_base must be finite in 0.1..=1.0, got {}",
                self.recall.dampen_decay_base
            ));
        }
        if !self.recall.multi_turn_jaccard_max.is_finite()
            || !(0.05..=0.95).contains(&self.recall.multi_turn_jaccard_max)
        {
            errs.push(format!(
                "recall.multi_turn_jaccard_max must be finite in 0.05..=0.95, got {}",
                self.recall.multi_turn_jaccard_max
            ));
        }
        if self.recall.multi_turn_cooldown_turns < 0 {
            errs.push("recall.multi_turn_cooldown_turns must be >= 0".to_string());
        }
        if self.recall.multi_turn_max_injections < 1 {
            errs.push("recall.multi_turn_max_injections must be >= 1".to_string());
        }
        if self.recall.implicit_adopt_window_sec < 0 {
            errs.push("recall.implicit_adopt_window_sec must be >= 0".to_string());
        }
        if self.drift.auto_archive_days < 1
            || self.drift.stale_l2_auto_archive_days < 1
            || self.drift.bg_sweep_interval_sec < 1
            || self.drift.gc_sweep_deadline_sec < 1
            || self.drift.pathless_review_days < 1
        {
            errs.push("drift.* thresholds must all be >= 1".to_string());
        }
        if !self.dedup.similarity_threshold.is_finite()
            || !(0.1..=1.0).contains(&self.dedup.similarity_threshold)
        {
            errs.push(format!(
                "dedup.similarity_threshold must be finite in 0.1..=1.0, got {}",
                self.dedup.similarity_threshold
            ));
        }
        if !self.dedup.title_threshold.is_finite()
            || !(0.1..=1.0).contains(&self.dedup.title_threshold)
        {
            errs.push(format!(
                "dedup.title_threshold must be finite in 0.1..=1.0, got {}",
                self.dedup.title_threshold
            ));
        }
        if self.retention.l1_archive_days < 1
            || self.retention.wal_prune_days < 1
            || self.retention.wal_idempotency_days < 1
            || self.retention.session_seen_days < 1
            || self.retention.telemetry_days < 1
            || self.retention.telemetry_max_rows < 1
        {
            errs.push("retention.* limits must all be >= 1".to_string());
        }
        if !(10..=500).contains(&self.telemetry.busy_timeout_ms) {
            errs.push(format!(
                "telemetry.busy_timeout_ms must be in 10..=500, got {}",
                self.telemetry.busy_timeout_ms
            ));
        }
        if !self.security.pinned_immutable {
            errs.push("security.pinned_immutable must be true (non-negotiable red line)".to_string());
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GcConfig {
    pub cron: String,
    pub cron_tz: Option<String>,
    pub sidecar_read_only_paths: Vec<String>,
    pub watermark_count: usize,
    pub watermark_age_hours: i64,
    pub max_batches_per_run: usize,
    pub batch_limit: usize,
    pub lease_ttl_sec: i64,
    pub spawn_guard_sec: i64,
    pub spawn_timeout_sec: i64,
    pub dispatch_timeout_sec: i64,
    pub quiescence_sec: i64,
    pub max_raw_events_per_lease: usize,
    pub backoff_minutes: Vec<i64>,
    pub backup_interval_hours: i64,
    pub backup_retain_count: usize,
    pub backup_hard_cap: usize,
}

impl Default for GcConfig {
    fn default() -> Self {
        Self {
            cron: "0 */2 * * *".to_string(),
            cron_tz: None,
            sidecar_read_only_paths: Vec::new(),
            watermark_count: 25,
            watermark_age_hours: 6,
            max_batches_per_run: 4,
            batch_limit: 200,
            lease_ttl_sec: 600,
            spawn_guard_sec: 300,
            spawn_timeout_sec: 600,
            dispatch_timeout_sec: 900,
            quiescence_sec: 900,
            max_raw_events_per_lease: 250,
            backoff_minutes: vec![30, 120, 360],
            backup_interval_hours: 72,
            backup_retain_count: 5,
            backup_hard_cap: 8,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RecallConfig {
    pub min_cov_star: f64,
    pub min_score: f64,
    pub min_domain_weight: f64,
    pub orthogonal_jaccard_max: f64,
    pub max_cards: usize,
    pub max_recall_chars: usize,
    pub max_pin_chars: usize,
    pub reserve_staging_slot: bool,
    pub dampen_min_surfaced: i64,
    pub dampen_factor: f64,
    pub dampen_decay_base: f64,
    pub multi_turn_enabled: bool,
    pub multi_turn_jaccard_max: f64,
    pub multi_turn_cooldown_turns: i64,
    pub multi_turn_max_injections: i64,
    pub implicit_adopt_window_sec: i64,
    pub extra_stop_words: Vec<String>,
}

impl Default for RecallConfig {
    fn default() -> Self {
        Self {
            min_cov_star: 0.30,
            min_score: 0.42,
            min_domain_weight: 0.80,
            orthogonal_jaccard_max: 0.05,
            max_cards: 3,
            max_recall_chars: 1100,
            max_pin_chars: 700,
            reserve_staging_slot: false,
            dampen_min_surfaced: 15,
            dampen_factor: 0.9,
            dampen_decay_base: 0.9,
            multi_turn_enabled: true,
            multi_turn_jaccard_max: 0.25,
            multi_turn_cooldown_turns: 2,
            multi_turn_max_injections: 6,
            implicit_adopt_window_sec: 600,
            extra_stop_words: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DriftConfig {
    pub auto_archive_days: i64,
    pub stale_l2_auto_archive_days: i64,
    pub bg_sweep_interval_sec: i64,
    pub gc_sweep_deadline_sec: u64,
    pub pathless_review_days: i64,
}

impl Default for DriftConfig {
    fn default() -> Self {
        Self {
            auto_archive_days: 30,
            stale_l2_auto_archive_days: 60,
            bg_sweep_interval_sec: 21_600,
            gc_sweep_deadline_sec: 15,
            pathless_review_days: 30,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DedupConfig {
    pub enabled: bool,
    pub similarity_threshold: f64,
    pub title_threshold: f64,
}

impl Default for DedupConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            similarity_threshold: 0.78,
            title_threshold: 0.85,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionConfig {
    pub l1_archive_days: i64,
    pub wal_prune_days: i64,
    pub wal_idempotency_days: i64,
    pub session_seen_days: i64,
    pub telemetry_days: i64,
    pub telemetry_max_rows: i64,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            l1_archive_days: 14,
            wal_prune_days: 90,
            wal_idempotency_days: 14,
            session_seen_days: 7,
            telemetry_days: 90,
            telemetry_max_rows: 200_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
    pub scrubbing_enabled: bool,
    pub pinned_immutable: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            scrubbing_enabled: true,
            pinned_immutable: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TelemetryConfig {
    pub busy_timeout_ms: u64,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            busy_timeout_ms: 50,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DataLayout {
    pub root: PathBuf,
}

impl DataLayout {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn resolve(cli_override: Option<PathBuf>) -> Self {
        if let Some(p) = cli_override {
            let s = p.to_string_lossy();
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Self::new(expand_tilde(trimmed));
            }
        }
        if let Ok(val) = std::env::var("AG_MEMORY_DIR") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Self::new(expand_tilde(trimmed));
            }
        }
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            let trimmed = xdg.trim();
            if !trimmed.is_empty() {
                return Self::new(expand_tilde(trimmed).join("ag-memory"));
            }
        }
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        Self::new(home.join(".local/share/ag-memory"))
    }

    pub fn from_env() -> Self {
        Self::resolve(None)
    }

    pub fn vaults_dir(&self) -> PathBuf {
        self.root.join("vaults")
    }

    pub fn backups_dir(&self) -> PathBuf {
        self.root.join("backups")
    }

    pub fn runtime_db(&self) -> PathBuf {
        self.root.join("runtime.db")
    }

    pub fn telemetry_db(&self) -> PathBuf {
        self.root.join("telemetry.db")
    }

    pub fn global_vault_db(&self) -> PathBuf {
        self.vaults_dir().join("__global__.db")
    }

    pub fn project_vault_filename(slug: &str, project_id: &str) -> String {
        let slug_part = sanitize_slug(slug);
        let pid8: String = project_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(8)
            .collect();
        let pid_part = if pid8.is_empty() { "00000000" } else { &pid8 };
        format!("{slug_part}-{pid_part}.db")
    }

    pub fn project_vault_db(&self, slug: &str, project_id: &str) -> PathBuf {
        self.vaults_dir()
            .join(Self::project_vault_filename(slug, project_id))
    }

    pub fn config_path(&self) -> PathBuf {
        self.root.join("config.toml")
    }

    pub fn synonyms_path(&self) -> PathBuf {
        self.root.join("synonyms.toml")
    }

    pub fn load_config_checked(&self) -> (Config, Option<String>) {
        let path = self.config_path();
        if !path.exists() {
            return (Config::default(), None);
        }
        let raw = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                return (
                    Config::default(),
                    Some(format!("failed to read {}: {e}", path.display())),
                );
            }
        };
        let cfg = match toml::from_str::<Config>(&raw) {
            Ok(c) => c,
            Err(e) => {
                return (
                    Config::default(),
                    Some(format!("invalid config.toml syntax: {e}")),
                );
            }
        };
        if let Err(errs) = cfg.validate() {
            return (
                Config::default(),
                Some(format!("invalid config.toml values: {}", errs.join("; "))),
            );
        }
        (cfg, None)
    }

    pub fn load_config_strict(&self) -> crate::AppResult<Config> {
        let path = self.config_path();
        if !path.exists() {
            return Ok(Config::default());
        }
        let raw = std::fs::read_to_string(&path).map_err(|e| {
            crate::AppError::coded(
                crate::ErrorCode::InvalidArgument,
                format!("failed to read {}: {e}", path.display()),
            )
        })?;
        let cfg = toml::from_str::<Config>(&raw).map_err(|e| {
            crate::AppError::coded(
                crate::ErrorCode::InvalidArgument,
                format!("invalid config.toml syntax: {e}"),
            )
        })?;
        if let Err(errs) = cfg.validate() {
            return Err(crate::AppError::coded(
                crate::ErrorCode::InvalidArgument,
                format!("invalid config.toml values: {}", errs.join("; ")),
            ));
        }
        Ok(cfg)
    }

    pub fn load_config(&self) -> Config {
        self.load_config_checked().0
    }

    pub fn render_default_config_toml() -> String {
        toml::to_string_pretty(&Config::default()).unwrap_or_else(|_| {
            format!("config_version = {CONFIG_VERSION}\n")
        })
    }
}

pub fn sanitize_slug(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(40)
        .collect();
    let trimmed = clean.trim_matches('-');
    if trimmed.is_empty() {
        "project".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn path_matches_prefix(candidate: &str, prefix: &str) -> bool {
    fn normalize(s: &str) -> &str {
        let mut t = s.trim();
        while let Some(rest) = t.strip_prefix("./") {
            t = rest;
        }
        t.trim_end_matches('/')
    }
    let p = normalize(prefix);
    if p.is_empty() || p == "." {
        return true;
    }
    let c = normalize(candidate);
    c == p || c.starts_with(&format!("{p}/"))
}

pub fn expand_tilde(path: &str) -> PathBuf {
    if path == "~" {
        if let Some(home) = dirs::home_dir() {
            return home;
        }
    }
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    }
    Path::new(path).to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid_toml_v1() {
        let cfg = Config::default();
        assert_eq!(cfg.config_version, CONFIG_VERSION);
        assert_eq!(CONFIG_VERSION, 1);
        assert!(cfg.validate().is_ok());

        let toml_str = DataLayout::render_default_config_toml();
        let parsed: Config = toml::from_str(&toml_str).expect("valid default config.toml");
        assert!(parsed.validate().is_ok());
    }

    #[test]
    fn config_validate_rejects_bad_bounds_and_unpinned() {
        let mut cfg = Config {
            config_version: 5,
            ..Config::default()
        };
        cfg.gc.backup_hard_cap = 2; // < backup_retain_count (5)
        cfg.telemetry.busy_timeout_ms = 5;
        cfg.security.pinned_immutable = false;
        let errs = cfg.validate().expect_err("must reject invalid config");
        assert!(errs.iter().any(|e| e.contains("config_version")));
        assert!(errs.iter().any(|e| e.contains("backup_hard_cap")));
        assert!(errs.iter().any(|e| e.contains("busy_timeout_ms")));
        assert!(errs.iter().any(|e| e.contains("pinned_immutable")));
    }

    #[test]
    fn data_layout_resolve_priority_cli_wins() {
        let layout = DataLayout::resolve(Some(PathBuf::from("/tmp/explicit-ag-mem")));
        assert_eq!(layout.root, PathBuf::from("/tmp/explicit-ag-mem"));
        assert_eq!(
            layout.config_path(),
            PathBuf::from("/tmp/explicit-ag-mem/config.toml")
        );
        assert_eq!(expand_tilde("~"), dirs::home_dir().unwrap());
    }

    #[test]
    fn data_layout_ignores_plugin_data_env() {
        std::env::set_var("PLUGIN_DATA", "/tmp/should-be-ignored-plugin-data");
        std::env::remove_var("AG_MEMORY_DIR");
        let layout = DataLayout::resolve(None);
        std::env::remove_var("PLUGIN_DATA");
        assert_ne!(
            layout.root,
            PathBuf::from("/tmp/should-be-ignored-plugin-data")
        );
    }

    #[test]
    fn config_rejects_unknown_keys_and_non_finite() {
        let bad_key = "config_version = 1\n[recall]\ntypo_key = 1\n";
        assert!(toml::from_str::<Config>(bad_key).is_err());

        let mut cfg = Config::default();
        cfg.dedup.similarity_threshold = f64::NAN;
        cfg.recall.max_cards = 0;
        let errs = cfg.validate().expect_err("must reject NaN and 0");
        assert!(errs.iter().any(|e| e.contains("similarity_threshold")));
        assert!(errs.iter().any(|e| e.contains("max_cards")));
    }

    #[test]
    fn error_code_strings_match_frozen_spec() {
        use crate::{AppError, ErrorCode};
        assert_eq!(ErrorCode::DbBusy.as_str(), "DB_BUSY");
        assert_eq!(ErrorCode::ForbiddenWorkspace.as_str(), "FORBIDDEN_WORKSPACE");
        assert_eq!(ErrorCode::PinnedImmutable.as_str(), "PINNED_IMMUTABLE");
        assert_eq!(ErrorCode::InvalidArchiveId.as_str(), "INVALID_ARCHIVE_ID");
        assert_eq!(ErrorCode::ConflictNotFound.as_str(), "CONFLICT_NOT_FOUND");
        assert_eq!(ErrorCode::InvalidLease.as_str(), "INVALID_LEASE");
        assert_eq!(ErrorCode::InvalidArgument.as_str(), "INVALID_ARGUMENT");
        assert_eq!(ErrorCode::MissingScope.as_str(), "MISSING_SCOPE");
        assert_eq!(ErrorCode::SecretBlocked.as_str(), "SECRET_BLOCKED");
        assert_eq!(ErrorCode::SchemaMismatch.as_str(), "SCHEMA_MISMATCH");
        assert_eq!(
            ErrorCode::IndexIntegrityError.as_str(),
            "INDEX_INTEGRITY_ERROR"
        );
        assert_eq!(ErrorCode::StorageIo.as_str(), "STORAGE_IO");
        assert!(!ErrorCode::StorageIo.retryable());
        let io_err = AppError::Io(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied"));
        assert_eq!(io_err.code(), ErrorCode::StorageIo);
    }
}
