use crate::optimizer::percentile_f64;
use ag_mem_store::{RuntimeStore, TelemetryStore, VaultStore, WorkspacePolicy};
use ag_mem_types::{now_ts, AppResult, Config, DataLayout, GLOBAL_PROJECT_ID};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

/// Lightweight `<2ms` pure-FS workspace profile (stack, monorepo/worktree/non-git, corpus maturity).
pub fn detect_workspace_profile(root_path: &str, active_count: i64) -> Value {
    let root = Path::new(root_path);
    let mut stacks: Vec<&'static str> = Vec::new();
    let checks: &[(&str, &str)] = &[
        ("Cargo.toml", "rust"),
        ("pom.xml", "java-maven"),
        ("build.gradle", "java-gradle"),
        ("build.gradle.kts", "java-gradle"),
        ("package.json", "node"),
        ("go.mod", "go"),
        ("pyproject.toml", "python"),
        ("CMakeLists.txt", "cpp"),
        ("mix.exs", "elixir"),
        ("Dockerfile", "docker"),
    ];
    let mut is_monorepo = false;
    if root.is_dir() {
        for (file, stack) in checks {
            if root.join(file).exists() && !stacks.contains(stack) {
                stacks.push(stack);
            }
        }
        let mut sub_manifest_hits = 0usize;
        for container in ["crates", "packages", "apps", "services", "modules"] {
            let dir = root.join(container);
            if dir.is_dir() {
                if let Ok(rd) = std::fs::read_dir(&dir) {
                    for ent in rd.flatten().take(32) {
                        let p = ent.path();
                        if p.is_dir()
                            && (p.join("Cargo.toml").exists()
                                || p.join("package.json").exists()
                                || p.join("pom.xml").exists()
                                || p.join("go.mod").exists()
                                || p.join("pyproject.toml").exists())
                        {
                            sub_manifest_hits += 1;
                        }
                    }
                }
            }
        }
        is_monorepo = sub_manifest_hits >= 2;
    }

    let maturity = match active_count {
        0..=7 => "cold_start",
        8..=49 => "growing",
        50..=299 => "mature",
        _ => "large",
    };

    json!({
        "stacks": stacks,
        "is_monorepo": is_monorepo,
        "is_git": root.join(".git").exists(),
        "corpus_maturity": maturity,
        "active_memories": active_count,
    })
}

pub fn op_metrics(
    layout: &DataLayout,
    _cfg: &Config,
    project_id: Option<&str>,
    days: i64,
) -> AppResult<Value> {
    let now = now_ts();
    let since = now - days.max(1) * 86_400;
    let tel = TelemetryStore::open_ro(&layout.telemetry_db())?;
    let (traces, outcomes) = match tel {
        Some(t) => (
            t.query_recall_traces_window(project_id, since, 10_000)?,
            t.query_recall_outcomes_window(project_id, since, 10_000)?,
        ),
        None => (Vec::new(), Vec::new()),
    };

    let mut hook_total = 0usize;
    let mut recalled = 0usize;
    let mut mcp_search_total = 0usize;
    let mut by_gate: BTreeMap<String, usize> = BTreeMap::new();
    let mut latencies = Vec::new();
    let mut bigram_sum = 0.0f64;
    let mut near_miss_count = 0usize;

    for t in &traces {
        if t.source == "hook_pre_invocation" {
            hook_total += 1;
            if t.gate_outcome == "recalled" {
                recalled += 1;
            }
            if t.gate_outcome == "no_match" && t.top_score >= 0.30 {
                near_miss_count += 1;
            }
            *by_gate.entry(t.gate_outcome.clone()).or_default() += 1;
            latencies.push(t.latency_ms);
            bigram_sum += t.unmatched_bigram_ratio;
        } else {
            mcp_search_total += 1;
        }
    }

    let mut by_outcome: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_root_cause: BTreeMap<String, usize> = BTreeMap::new();
    let mut ambiguous_excluded = 0usize;
    for o in &outcomes {
        *by_outcome.entry(o.outcome_type.clone()).or_default() += 1;
        if o.root_cause != "none" {
            *by_root_cause.entry(o.root_cause.clone()).or_default() += 1;
        }
        if o.trace_id.is_empty() && o.details_json.contains("ambiguous_concurrent_sessions") {
            ambiguous_excluded += 1;
        }
    }

    let p50 = percentile_f64(&mut latencies, 0.50);
    let p95 = percentile_f64(&mut latencies, 0.95);
    let p99 = percentile_f64(&mut latencies, 0.99);

    let trigger_rate = if hook_total > 0 {
        ((recalled as f64 / hook_total as f64) * 10_000.0).round() / 10_000.0
    } else {
        0.0
    };
    let avg_unmatched_bigram = if hook_total > 0 {
        ((bigram_sum / hook_total as f64) * 10_000.0).round() / 10_000.0
    } else {
        0.0
    };

    Ok(json!({
        "trust": "data-only",
        "action": "metrics",
        "days": days,
        "hook_invocations": hook_total,
        "recalled": recalled,
        "trigger_rate": trigger_rate,
        "near_miss_count": near_miss_count,
        "mcp_searches": mcp_search_total,
        "avg_unmatched_bigram_ratio": avg_unmatched_bigram,
        "by_gate_outcome": by_gate,
        "by_outcome_type": by_outcome,
        "by_root_cause": by_root_cause,
        "ambiguous_excluded": ambiguous_excluded,
        "latency_ms": {
            "p50": (p50 * 100.0).round() / 100.0,
            "p95": (p95 * 100.0).round() / 100.0,
            "p99": (p99 * 100.0).round() / 100.0,
        },
    }))
}

pub fn op_gc_runs(
    layout: &DataLayout,
    project_id: Option<&str>,
    days: i64,
    limit: usize,
) -> AppResult<Value> {
    let since = now_ts() - days.max(1) * 86_400;
    let runs = match TelemetryStore::open_ro(&layout.telemetry_db())? {
        Some(t) => t.query_gc_runs(project_id, since, limit)?,
        None => Vec::new(),
    };
    Ok(json!({
        "trust": "data-only",
        "action": "gc_runs",
        "count": runs.len(),
        "runs": runs,
    }))
}

pub fn op_tuning(layout: &DataLayout, project_id: Option<&str>) -> AppResult<Value> {
    let rt = RuntimeStore::open_ro(&layout.runtime_db())?;
    let policies = match rt {
        Some(r) => {
            if let Some(pid) = project_id {
                r.get_tuning_policy(pid)?.into_iter().collect()
            } else {
                r.list_tuning_policies()?
            }
        }
        None => Vec::new(),
    };
    Ok(json!({
        "trust": "data-only",
        "action": "tuning",
        "policies": policies,
    }))
}

pub fn op_diagnose(
    layout: &DataLayout,
    cfg: &Config,
    project_id: Option<&str>,
    policy: &WorkspacePolicy,
    days: i64,
) -> AppResult<Value> {
    let metrics = op_metrics(layout, cfg, project_id, days)?;
    let gc_runs = op_gc_runs(layout, project_id, days.max(7), 10)?;
    let tuning = op_tuning(layout, project_id)?;

    let mut pending_surfaced_backlog = 0usize;
    let mut vault_summaries = Vec::new();
    let rt = RuntimeStore::open_ro(&layout.runtime_db())?;
    if let Some(ref r) = rt {
        pending_surfaced_backlog = r.count_pending_surfaced_total().unwrap_or(0);
        for p in r.list_projects()? {
            if !policy.allows_path(&p.root_path) {
                continue;
            }
            if let Some(tpid) = project_id {
                if p.project_id != tpid {
                    continue;
                }
            }
            let vp = layout.vaults_dir().join(&p.vault_file);
            if let Ok(Some(v)) = VaultStore::open_ro(&vp) {
                let agg = v.aggregate_memory_state_stats(&p.project_id).unwrap_or_else(|_| json!({}));
                let active_n = agg.get("active_total").and_then(Value::as_i64).unwrap_or(0);
                let (v_act, v_cand, v_dem) = v.counts_learned_vocab().unwrap_or((0, 0, 0));
                let gc_st = r.get_gc_state(&p.project_id).ok();
                vault_summaries.push(json!({
                    "project_id": p.project_id,
                    "slug": p.slug,
                    "root_path": p.root_path,
                    "pending_wal_count": p.pending_wal_count,
                    "profile": detect_workspace_profile(&p.root_path, active_n),
                    "memory_state": agg,
                    "learned_vocab": {
                        "active": v_act,
                        "candidate": v_cand,
                        "demoted": v_dem,
                    },
                    "gc_state": gc_st,
                }));
            }
        }
    }
    if project_id.is_none() || project_id == Some(GLOBAL_PROJECT_ID) {
        if let Ok(Some(gv)) = VaultStore::open_ro(&layout.global_vault_db()) {
            let agg = gv
                .aggregate_memory_state_stats(GLOBAL_PROJECT_ID)
                .unwrap_or_else(|_| json!({}));
            let (v_act, v_cand, v_dem) = gv.counts_learned_vocab().unwrap_or((0, 0, 0));
            vault_summaries.push(json!({
                "project_id": GLOBAL_PROJECT_ID,
                "slug": "__global__",
                "memory_state": agg,
                "learned_vocab": { "active": v_act, "candidate": v_cand, "demoted": v_dem },
            }));
        }
    }

    let loaded = layout.load_config_full();
    Ok(json!({
        "trust": "data-only",
        "action": "diagnose",
        "schema_version": ag_mem_types::SCHEMA_VERSION,
        "config_version": loaded.config_version,
        "config_issue": loaded.issue,
        "locked_keys": loaded.explicit_keys,
        "pending_surfaced_backlog": pending_surfaced_backlog,
        "metrics": metrics,
        "recent_gc_runs": gc_runs["runs"],
        "tuning_policies": tuning["policies"],
        "vaults": vault_summaries,
    }))
}
