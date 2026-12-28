use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const CONFIG_VERSION: u32 = 4;
pub const SCHEMA_VERSION: u32 = 12;
pub const GLOBAL_PROJECT_ID: &str = "__global__";
pub const GLOBAL_SLUG: &str = "__global__";

const FLOAT_EPS: f64 = 1e-9;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub config_version: u32,
    pub gc: GcConfig,
    pub recall: RecallConfig,
    pub index_map: IndexMapConfig,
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
            index_map: IndexMapConfig::default(),
            drift: DriftConfig::default(),
            dedup: DedupConfig::default(),
            retention: RetentionConfig::default(),
            security: SecurityConfig::default(),
            telemetry: TelemetryConfig::default(),
        }
    }
}

/// Result of loading `config.toml` with sparse-override lock tracking and v1/v2 dual-read support.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: Config,
    pub config_version: u32,
    pub explicit_keys: BTreeSet<String>,
    pub content_hash: String,
    pub issue: Option<String>,
}

impl Default for LoadedConfig {
    fn default() -> Self {
        Self {
            config: Config::default(),
            config_version: CONFIG_VERSION,
            explicit_keys: BTreeSet::new(),
            content_hash: String::new(),
            issue: None,
        }
    }
}

impl Config {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if !matches!(self.config_version, 1 | 2 | 3 | CONFIG_VERSION) {
            errs.push(format!(
                "config_version must be {CONFIG_VERSION} (or legacy 1/2/3), got {}",
                self.config_version
            ));
        }
        if !self.gc.watermark_signal_score.is_finite()
            || !(2.0..=200.0).contains(&self.gc.watermark_signal_score)
        {
            errs.push(format!(
                "gc.watermark_signal_score must be finite in 2.0..=200.0, got {}",
                self.gc.watermark_signal_score
            ));
        }
        if !(0..=7200).contains(&self.gc.completed_session_age_sec) {
            errs.push(format!(
                "gc.completed_session_age_sec must be in 0..=7200, got {}",
                self.gc.completed_session_age_sec
            ));
        }
        if self.gc.cron.trim().is_empty() {
            errs.push("gc.cron must be non-empty".to_string());
        }
        if !is_valid_gc_model(&self.gc.model) {
            errs.push(format!(
                "gc.model must be 1..=64 ASCII chars [A-Za-z0-9._-] starting with alphanumeric, got '{}'",
                self.gc.model
            ));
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
        if !(15..=1800).contains(&self.gc.inter_batch_grace_sec) {
            errs.push(format!(
                "gc.inter_batch_grace_sec must be in 15..=1800, got {}",
                self.gc.inter_batch_grace_sec
            ));
        }
        if !(1..=16).contains(&self.gc.max_gov_tasks_per_batch) {
            errs.push(format!(
                "gc.max_gov_tasks_per_batch must be in 1..=16, got {}",
                self.gc.max_gov_tasks_per_batch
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
        if !(1..=720).contains(&self.gc.governance_cooldown_hours) {
            errs.push(format!(
                "gc.governance_cooldown_hours must be in 1..=720, got {}",
                self.gc.governance_cooldown_hours
            ));
        }
        if !(1..=100).contains(&self.gc.symbol_modified_trigger_count) {
            errs.push(format!(
                "gc.symbol_modified_trigger_count must be in 1..=100, got {}",
                self.gc.symbol_modified_trigger_count
            ));
        }
        if !(1..=365).contains(&self.gc.periodic_audit_interval_days) {
            errs.push(format!(
                "gc.periodic_audit_interval_days must be in 1..=365, got {}",
                self.gc.periodic_audit_interval_days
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
        if !(400..=16_000).contains(&self.index_map.max_index_chars) {
            errs.push(format!(
                "index_map.max_index_chars must be in 400..=16000, got {}",
                self.index_map.max_index_chars
            ));
        }
        if self.drift.stale_drift_task_days < 1
            || self.drift.stale_drift_auto_archive_days < 1
            || self.drift.review_ttl_days < 7
            || self.drift.bg_sweep_interval_sec < 1
            || self.drift.gc_sweep_deadline_sec < 1
        {
            errs.push("drift.* thresholds must all be valid (>= 1; review_ttl_days >= 7)".to_string());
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
        if self.retention.cold_archive_days < 7
            || self.retention.cold_archive_high_imp_days < self.retention.cold_archive_days
            || self.retention.wal_prune_days < 1
            || self.retention.wal_idempotency_days < 1
            || self.retention.session_seen_days < 1
            || self.retention.telemetry_days < 1
            || self.retention.telemetry_max_rows < 1
        {
            errs.push("retention.* limits invalid (cold_archive_days >= 7, high_imp >= cold_archive_days)".to_string());
        }
        if self.retention.wal_idempotency_days < self.retention.session_seen_days {
            errs.push(format!(
                "retention.wal_idempotency_days ({}) must be >= retention.session_seen_days ({})",
                self.retention.wal_idempotency_days, self.retention.session_seen_days
            ));
        }
        if self.retention.gc_runs_days < 7 {
            errs.push(format!(
                "retention.gc_runs_days must be >= 7, got {}",
                self.retention.gc_runs_days
            ));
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

pub const DEFAULT_GC_MODEL: &str = "gemini-helium-low";

pub fn is_valid_gc_model(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GcConfig {
    pub cron: String,
    pub cron_tz: Option<String>,
    pub model: String,
    pub sidecar_read_only_paths: Vec<String>,
    pub watermark_count: usize,
    pub watermark_age_hours: i64,
    pub watermark_signal_score: f64,
    pub completed_session_age_sec: i64,
    pub max_batches_per_run: usize,
    pub batch_limit: usize,
    pub lease_ttl_sec: i64,
    pub spawn_timeout_sec: i64,
    pub dispatch_timeout_sec: i64,
    pub inter_batch_grace_sec: i64,
    pub max_gov_tasks_per_batch: usize,
    pub quiescence_sec: i64,
    pub max_raw_events_per_lease: usize,
    pub backoff_minutes: Vec<i64>,
    pub governance_cooldown_hours: i64,
    pub symbol_modified_trigger_count: usize,
    pub periodic_audit_interval_days: i64,
    pub backup_interval_hours: i64,
    pub backup_retain_count: usize,
    pub backup_hard_cap: usize,
}

impl Default for GcConfig {
    fn default() -> Self {
        Self {
            cron: "0 */2 * * *".to_string(),
            cron_tz: None,
            model: DEFAULT_GC_MODEL.to_string(),
            sidecar_read_only_paths: Vec::new(),
            watermark_count: 25,
            watermark_age_hours: 6,
            watermark_signal_score: 12.0,
            completed_session_age_sec: 300,
            max_batches_per_run: 4,
            batch_limit: 200,
            lease_ttl_sec: 600,
            spawn_timeout_sec: 600,
            dispatch_timeout_sec: 900,
            inter_batch_grace_sec: 120,
            max_gov_tasks_per_batch: 8,
            quiescence_sec: 900,
            max_raw_events_per_lease: 250,
            backoff_minutes: vec![30, 120, 360],
            governance_cooldown_hours: 24,
            symbol_modified_trigger_count: 3,
            periodic_audit_interval_days: 7,
            backup_interval_hours: 72,
            backup_retain_count: 5,
            backup_hard_cap: 8,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RecallConfig {
    pub extra_stop_words: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IndexMapConfig {
    pub max_index_chars: usize,
}

impl Default for IndexMapConfig {
    fn default() -> Self {
        Self {
            max_index_chars: 2400,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DriftConfig {
    pub stale_drift_task_days: i64,
    pub stale_drift_auto_archive_days: i64,
    pub review_ttl_days: i64,
    pub bg_sweep_interval_sec: i64,
    pub gc_sweep_deadline_sec: u64,
}

impl Default for DriftConfig {
    fn default() -> Self {
        Self {
            stale_drift_task_days: 30,
            stale_drift_auto_archive_days: 60,
            review_ttl_days: 90,
            bg_sweep_interval_sec: 21_600,
            gc_sweep_deadline_sec: 15,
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
    pub cold_archive_days: i64,
    pub cold_archive_high_imp_days: i64,
    pub wal_prune_days: i64,
    pub wal_idempotency_days: i64,
    pub session_seen_days: i64,
    pub telemetry_days: i64,
    pub telemetry_max_rows: i64,
    pub gc_runs_days: i64,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            cold_archive_days: 120,
            cold_archive_high_imp_days: 180,
            wal_prune_days: 90,
            wal_idempotency_days: 14,
            session_seen_days: 7,
            telemetry_days: 90,
            telemetry_max_rows: 200_000,
            gc_runs_days: 90,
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

    pub fn load_config_full(&self) -> LoadedConfig {
        let path = self.config_path();
        if !path.exists() {
            return LoadedConfig::default();
        }
        let raw = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                return LoadedConfig {
                    issue: Some(format!("failed to read {}: {e}", path.display())),
                    ..LoadedConfig::default()
                };
            }
        };
        match parse_config_with_meta(&raw) {
            Ok(loaded) => loaded,
            Err(msg) => LoadedConfig {
                issue: Some(msg),
                ..LoadedConfig::default()
            },
        }
    }

    pub fn load_config_checked(&self) -> (Config, Option<String>) {
        let loaded = self.load_config_full();
        (loaded.config, loaded.issue)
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
        let loaded = parse_config_with_meta(&raw)
            .map_err(|msg| crate::AppError::coded(crate::ErrorCode::InvalidArgument, msg))?;
        Ok(loaded.config)
    }

    pub fn load_config(&self) -> Config {
        self.load_config_checked().0
    }

    pub fn render_default_config_toml() -> String {
        format!("config_version = {CONFIG_VERSION}\n")
    }

    /// Compact a legacy v1/v2/v3 (or bloated v4) `config.toml` into minimal sparse v4,
    /// dropping legacy removed keys (`[optimizer]`, `[vocab]`, legacy `[recall]` gate knobs,
    /// `gc.spawn_guard_sec`, `drift.pathless_review_days`, `retention.l1_archive_days`,
    /// `retention.recall_traces_*`) and migrating renamed keys (`drift.auto_archive_days` ->
    /// `drift.stale_drift_task_days`, `drift.stale_l2_auto_archive_days` ->
    /// `drift.stale_drift_auto_archive_days`) while preserving user locks.
    pub fn compact_to_v4_toml(raw: &str) -> crate::AppResult<(String, Vec<String>)> {
        let mut tbl: toml::Table = toml::from_str(raw).map_err(|e| {
            crate::AppError::coded(
                crate::ErrorCode::InvalidArgument,
                format!("invalid config.toml syntax: {e}"),
            )
        })?;
        let mut pruned = Vec::new();
        strip_legacy_config_keys(&mut tbl, &mut pruned);
        let stripped_raw = toml::to_string(&tbl).map_err(|e| {
            crate::AppError::coded(
                crate::ErrorCode::InvalidArgument,
                format!("TOML serialize failed: {e}"),
            )
        })?;
        let loaded = parse_config_with_meta(&stripped_raw)
            .map_err(|e| crate::AppError::coded(crate::ErrorCode::InvalidArgument, e))?;

        let mut all_leaves = BTreeMap::new();
        collect_toml_leaves(&tbl, "", &mut all_leaves);
        all_leaves.remove("config_version");

        let mut out_tbl = toml::Table::new();
        out_tbl.insert(
            "config_version".to_string(),
            toml::Value::Integer(CONFIG_VERSION as i64),
        );
        for (k, v) in all_leaves {
            if loaded.explicit_keys.contains(&k) {
                insert_toml_dotted(&mut out_tbl, &k, v);
            } else {
                pruned.push(k);
            }
        }
        let serialized = toml::to_string_pretty(&out_tbl).map_err(|e| {
            crate::AppError::coded(
                crate::ErrorCode::InvalidArgument,
                format!("TOML serialize failed: {e}"),
            )
        })?;
        Ok((serialized, pruned))
    }
}

fn strip_legacy_config_keys(tbl: &mut toml::Table, pruned: &mut Vec<String>) {
    for section in ["optimizer", "vocab"] {
        if tbl.remove(section).is_some() {
            pruned.push(section.to_string());
        }
    }
    if let Some(toml::Value::Table(gc)) = tbl.get_mut("gc") {
        if gc.remove("spawn_guard_sec").is_some() {
            pruned.push("gc.spawn_guard_sec".to_string());
        }
        if gc.is_empty() {
            tbl.remove("gc");
        }
    }
    if let Some(toml::Value::Table(recall)) = tbl.get_mut("recall") {
        let keep = ["extra_stop_words"];
        let drop_keys: Vec<String> = recall
            .keys()
            .filter(|k| !keep.contains(&k.as_str()))
            .cloned()
            .collect();
        for k in drop_keys {
            recall.remove(&k);
            pruned.push(format!("recall.{k}"));
        }
        if recall.is_empty() {
            tbl.remove("recall");
        }
    }
    if let Some(toml::Value::Table(drift)) = tbl.get_mut("drift") {
        if let Some(val) = drift.remove("stale_l2_auto_archive_days") {
            pruned.push("drift.stale_l2_auto_archive_days".to_string());
            drift
                .entry("stale_drift_auto_archive_days".to_string())
                .or_insert(val);
        }
        if let Some(val) = drift.remove("auto_archive_days") {
            pruned.push("drift.auto_archive_days".to_string());
            drift
                .entry("stale_drift_task_days".to_string())
                .or_insert(val);
        }
        if drift.remove("pathless_review_days").is_some() {
            pruned.push("drift.pathless_review_days".to_string());
        }
        if drift.is_empty() {
            tbl.remove("drift");
        }
    }
    if let Some(toml::Value::Table(ret)) = tbl.get_mut("retention") {
        for legacy in [
            "l1_archive_days",
            "recall_traces_days",
            "recall_traces_max_rows",
        ] {
            if ret.remove(legacy).is_some() {
                pruned.push(format!("retention.{legacy}"));
            }
        }
        if ret.is_empty() {
            tbl.remove("retention");
        }
    }
}

fn sha256_str(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

fn collect_toml_leaves(tbl: &toml::Table, prefix: &str, out: &mut BTreeMap<String, toml::Value>) {
    for (k, v) in tbl {
        let full = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}.{k}")
        };
        if let toml::Value::Table(sub) = v {
            collect_toml_leaves(sub, &full, out);
        } else {
            out.insert(full, v.clone());
        }
    }
}

fn insert_toml_dotted(tbl: &mut toml::Table, dotted: &str, val: toml::Value) {
    let parts: Vec<&str> = dotted.split('.').collect();
    let mut cur = tbl;
    for seg in &parts[..parts.len() - 1] {
        let entry = cur
            .entry((*seg).to_string())
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        if let Some(sub) = entry.as_table_mut() {
            cur = sub;
        } else {
            return;
        }
    }
    cur.insert(parts[parts.len() - 1].to_string(), val);
}

fn toml_values_equal_eps(a: &toml::Value, b: &toml::Value) -> bool {
    match (a, b) {
        (toml::Value::Float(x), toml::Value::Float(y)) => (x - y).abs() <= FLOAT_EPS,
        (toml::Value::Integer(x), toml::Value::Float(y)) => (*x as f64 - y).abs() <= FLOAT_EPS,
        (toml::Value::Float(x), toml::Value::Integer(y)) => (x - *y as f64).abs() <= FLOAT_EPS,
        (toml::Value::Array(xa), toml::Value::Array(yb)) => {
            xa.len() == yb.len()
                && xa
                    .iter()
                    .zip(yb.iter())
                    .all(|(p, q)| toml_values_equal_eps(p, q))
        }
        _ => a == b,
    }
}

fn parse_config_with_meta(raw: &str) -> Result<LoadedConfig, String> {
    let mut tbl: toml::Table =
        toml::from_str(raw).map_err(|e| format!("invalid config.toml syntax: {e}"))?;
    let version = tbl
        .get("config_version")
        .and_then(|v| v.as_integer())
        .map(|i| i as u32)
        .unwrap_or(CONFIG_VERSION);

    if version < CONFIG_VERSION {
        let mut ignored = Vec::new();
        strip_legacy_config_keys(&mut tbl, &mut ignored);
    }

    let cfg: Config = tbl
        .clone()
        .try_into()
        .map_err(|e: toml::de::Error| format!("invalid config.toml syntax: {e}"))?;
    if let Err(errs) = cfg.validate() {
        return Err(format!("invalid config.toml values: {}", errs.join("; ")));
    }

    let mut leaves = BTreeMap::new();
    collect_toml_leaves(&tbl, "", &mut leaves);
    leaves.remove("config_version");

    let mut explicit_keys = BTreeSet::new();
    let issue = if version < CONFIG_VERSION {
        let def_cfg = Config {
            config_version: version,
            ..Config::default()
        };
        let def_tbl = toml::Value::try_from(&def_cfg)
            .ok()
            .and_then(|v| v.as_table().cloned())
            .unwrap_or_default();
        let mut def_leaves = BTreeMap::new();
        collect_toml_leaves(&def_tbl, "", &mut def_leaves);
        def_leaves.remove("config_version");

        for (k, v) in &leaves {
            let is_default = def_leaves
                .get(k)
                .is_some_and(|dv| toml_values_equal_eps(v, dv));
            if !is_default {
                explicit_keys.insert(k.clone());
            }
        }
        Some(format!("config_v{version}_upgrade_recommended"))
    } else {
        for k in leaves.keys() {
            explicit_keys.insert(k.clone());
        }
        None
    };

    Ok(LoadedConfig {
        config: cfg,
        config_version: version,
        explicit_keys,
        content_hash: sha256_str(raw),
        issue,
    })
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
    fn default_config_is_sparse_toml_v4() {
        let cfg = Config::default();
        assert_eq!(cfg.config_version, CONFIG_VERSION);
        assert_eq!(CONFIG_VERSION, 4);
        assert_eq!(SCHEMA_VERSION, 12);
        assert_eq!(cfg.gc.governance_cooldown_hours, 24);
        assert_eq!(cfg.gc.symbol_modified_trigger_count, 3);
        assert_eq!(cfg.gc.periodic_audit_interval_days, 7);
        assert_eq!(cfg.drift.stale_drift_task_days, 30);
        assert!(cfg.validate().is_ok());

        let toml_str = DataLayout::render_default_config_toml();
        assert_eq!(toml_str, "config_version = 4\n");
        let parsed = parse_config_with_meta(&toml_str).expect("valid sparse config.toml");
        assert!(parsed.explicit_keys.is_empty());
        assert!(parsed.issue.is_none());
    }

    #[test]
    fn config_v2_and_v3_dual_read_and_compact_strips_legacy() {
        let raw_v2 = r#"
config_version = 2
[gc]
sidecar_read_only_paths = ["/Users/panpan/work/projects"]
spawn_guard_sec = 300
[optimizer]
enabled = true
mode = "auto"
[recall]
min_score = 0.40
extra_stop_words = ["foo"]
[drift]
auto_archive_days = 45
pathless_review_days = 20
[retention]
l1_archive_days = 14
cold_archive_days = 150
"#;
        let loaded = parse_config_with_meta(raw_v2).expect("v2 dual read");
        assert_eq!(loaded.config_version, 2);
        assert_eq!(loaded.issue.as_deref(), Some("config_v2_upgrade_recommended"));
        assert_eq!(loaded.config.retention.cold_archive_days, 150);
        assert_eq!(loaded.config.drift.stale_drift_task_days, 45);
        assert_eq!(loaded.config.recall.extra_stop_words, vec!["foo".to_string()]);

        let (compacted, pruned) = DataLayout::compact_to_v4_toml(raw_v2).expect("compact v2->v4");
        assert!(compacted.contains("config_version = 4"));
        assert!(compacted.contains("sidecar_read_only_paths"));
        assert!(compacted.contains("cold_archive_days = 150"));
        assert!(compacted.contains("stale_drift_task_days = 45"));
        assert!(!compacted.contains("[optimizer]"));
        assert!(!compacted.contains("min_score"));
        assert!(!compacted.contains("spawn_guard_sec"));
        assert!(!compacted.contains("pathless_review_days"));
        assert!(!compacted.contains("auto_archive_days"));
        assert!(pruned.contains(&"optimizer".to_string()));
        assert!(pruned.contains(&"gc.spawn_guard_sec".to_string()));
        assert!(pruned.contains(&"drift.pathless_review_days".to_string()));
        assert!(pruned.contains(&"drift.auto_archive_days".to_string()));
        assert!(pruned.contains(&"recall.min_score".to_string()));
        assert!(pruned.contains(&"retention.l1_archive_days".to_string()));

        // v3 -> v4 compaction strips removed keys and migrates auto_archive_days
        let raw_v3 = "config_version = 3\n[gc]\nspawn_guard_sec = 400\nmodel = \"gemini-helium-medium\"\n[drift]\nauto_archive_days = 30\npathless_review_days = 15\n";
        let loaded_v3 = parse_config_with_meta(raw_v3).expect("v3 dual read");
        assert_eq!(loaded_v3.issue.as_deref(), Some("config_v3_upgrade_recommended"));
        let (compacted_v3, pruned_v3) = DataLayout::compact_to_v4_toml(raw_v3).expect("compact v3->v4");
        assert!(compacted_v3.contains("config_version = 4"));
        assert!(compacted_v3.contains("model = \"gemini-helium-medium\""));
        assert!(!compacted_v3.contains("spawn_guard_sec"));
        assert!(!compacted_v3.contains("pathless_review_days"));
        assert!(!compacted_v3.contains("stale_drift_task_days"));
        assert!(pruned_v3.contains(&"gc.spawn_guard_sec".to_string()));
        assert!(pruned_v3.contains(&"drift.pathless_review_days".to_string()));
    }

    #[test]
    fn config_validate_rejects_bad_bounds_and_unpinned() {
        let mut cfg = Config {
            config_version: 5,
            ..Config::default()
        };
        cfg.gc.backup_hard_cap = 2;
        cfg.telemetry.busy_timeout_ms = 5;
        cfg.security.pinned_immutable = false;
        cfg.drift.review_ttl_days = 3;
        cfg.retention.cold_archive_high_imp_days = 60;
        let errs = cfg.validate().expect_err("must reject invalid config");
        assert!(errs.iter().any(|e| e.contains("config_version")));
        assert!(errs.iter().any(|e| e.contains("backup_hard_cap")));
        assert!(errs.iter().any(|e| e.contains("busy_timeout_ms")));
        assert!(errs.iter().any(|e| e.contains("pinned_immutable")));
        assert!(errs.iter().any(|e| e.contains("drift.*")));
        assert!(errs.iter().any(|e| e.contains("retention.*")));
    }

    #[test]
    fn gc_model_default_validation_and_sparse_compaction() {
        let cfg = Config::default();
        assert_eq!(cfg.gc.model, "gemini-helium-low");
        assert!(is_valid_gc_model("gemini-helium-low"));
        assert!(is_valid_gc_model("flash_lite"));
        assert!(is_valid_gc_model("flash"));
        assert!(is_valid_gc_model("pro"));
        assert!(is_valid_gc_model("gemini-3.8-flash-high"));

        for bad in [
            "",
            " gemini-helium-low",
            "gemini-helium-low ",
            "--model=flash",
            "-leading-dash",
            "has space",
            "{{GC_MODEL}}",
            "bad/slash",
            &"a".repeat(65),
        ] {
            assert!(
                !is_valid_gc_model(bad),
                "expected invalid gc.model: {bad:?}"
            );
            let mut c = Config::default();
            c.gc.model = bad.to_string();
            assert!(
                c.validate()
                    .expect_err("must reject invalid gc.model")
                    .iter()
                    .any(|e| e.contains("gc.model")),
                "missing gc.model error for {bad:?}"
            );
        }

        // v2->v4 compaction strips unchanged default gc.model; v4 preserves explicit override
        let raw_v2_default = "config_version = 2\n[gc]\nmodel = \"gemini-helium-low\"\n";
        let (compact_def, pruned) =
            DataLayout::compact_to_v4_toml(raw_v2_default).expect("compact v2 default");
        assert!(!compact_def.contains("gemini-helium-low"));
        assert!(pruned.contains(&"gc.model".to_string()));

        let raw_custom = "config_version = 4\n[gc]\nmodel = \"gemini-helium-medium\"\n";
        let (compact_custom, _) =
            DataLayout::compact_to_v4_toml(raw_custom).expect("compact v4 custom");
        assert!(compact_custom.contains("model = \"gemini-helium-medium\""));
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
    fn error_code_strings_match_v9_spec() {
        use crate::{AppError, ErrorCode};
        assert_eq!(ErrorCode::NonProjectWorkspace.as_str(), "NON_PROJECT_WORKSPACE");
        assert_eq!(ErrorCode::ConflictRevisionMismatch.as_str(), "CONFLICT_REVISION_MISMATCH");
        assert_eq!(ErrorCode::DbBusy.as_str(), "DB_BUSY");
        assert_eq!(ErrorCode::PinnedImmutable.as_str(), "PINNED_IMMUTABLE");
        assert_eq!(ErrorCode::SchemaMismatch.as_str(), "SCHEMA_MISMATCH");
        assert!(!ErrorCode::NonProjectWorkspace.retryable());
        let io_err = AppError::Io(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied"));
        assert_eq!(io_err.code(), ErrorCode::StorageIo);
    }
}
