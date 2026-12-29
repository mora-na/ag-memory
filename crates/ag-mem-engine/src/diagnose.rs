use ag_mem_store::{RuntimeStore, TelemetryStore, VaultStore, WorkspacePolicy};
use ag_mem_types::{now_ts, AppResult, Config, DataLayout, GLOBAL_PROJECT_ID};
use serde_json::{json, Value};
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
    let since = now_ts() - days.max(1) * 86_400;
    let counts = match TelemetryStore::open_ro(&layout.telemetry_db())? {
        Some(t) => t.summarize_tool_metrics(project_id, since)?,
        None => std::collections::BTreeMap::new(),
    };

    let blind_edits = counts.get("zone3_blind_edit").copied().unwrap_or(0);
    let prefetched_edits = counts.get("zone3_prefetched_edit").copied().unwrap_or(0);
    let zone3_total = blind_edits + prefetched_edits;
    let zone3_blind_edit_rate = if zone3_total > 0 {
        ((blind_edits as f64 / zone3_total as f64) * 10_000.0).round() / 10_000.0
    } else {
        0.0
    };
    let quality_gate_rejects = counts.get("quality_gate_reject").copied().unwrap_or(0);
    let scope_mismatches = counts.get("scope_mismatch").copied().unwrap_or(0);
    let cross_project_redirects = counts.get("cross_project_redirect").copied().unwrap_or(0);
    let cross_project_rejects = counts.get("cross_project_reject").copied().unwrap_or(0);
    let cross_project_rehomed_wal = counts.get("wal_rehomed").copied().unwrap_or(0);
    let cross_project_transfers = counts.get("memory_transferred").copied().unwrap_or(0);
    let mcp_searches = counts.get("mcp_search").copied().unwrap_or(0);
    let mcp_gets = counts.get("mcp_get").copied().unwrap_or(0);
    let cold_hits = counts.get("cold_hit").copied().unwrap_or(0);
    let secret_blocked = counts.get("secret_blocked").copied().unwrap_or(0);
    let verification_evidence_rejected = counts
        .get("verification_evidence_rejected")
        .copied()
        .unwrap_or(0);

    Ok(json!({
        "trust": "data-only",
        "action": "metrics",
        "days": days,
        "mcp_searches": mcp_searches,
        "mcp_gets": mcp_gets,
        "cold_hits": cold_hits,
        "zone3_blind_edits": blind_edits,
        "zone3_prefetched_edits": prefetched_edits,
        "zone3_blind_edit_rate": zone3_blind_edit_rate,
        "quality_gate_rejects": quality_gate_rejects,
        "secret_blocked": secret_blocked,
        "verification_evidence_rejected": verification_evidence_rejected,
        "scope_mismatches": scope_mismatches,
        "cross_project_redirects": cross_project_redirects,
        "cross_project_rejects": cross_project_rejects,
        "cross_project_rehomed_wal": cross_project_rehomed_wal,
        "cross_project_transfers": cross_project_transfers,
        "by_metric_type": counts,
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

pub fn op_diagnose(
    layout: &DataLayout,
    cfg: &Config,
    project_id: Option<&str>,
    policy: &WorkspacePolicy,
    days: i64,
) -> AppResult<Value> {
    let metrics = op_metrics(layout, cfg, project_id, days)?;
    let gc_runs = op_gc_runs(layout, project_id, days.max(7), 10)?;

    let mut vault_summaries = Vec::new();
    let mut cold_archived_total = 0i64;
    let mut unverified_ttl_total = 0i64;
    let mut coarse_class_anchors_total = 0i64;
    let mut unqualified_project_vaults = Vec::new();

    let rt = RuntimeStore::open_ro(&layout.runtime_db())?;
    if let Some(ref r) = rt {
        for p in r.list_projects()? {
            if !policy.allows_path(&p.root_path) {
                continue;
            }
            if let Some(tpid) = project_id {
                if p.project_id != tpid {
                    continue;
                }
            }
            let rp = Path::new(&p.root_path);
            let qualified = ag_mem_store::is_qualified_project_dir(rp);
            if !qualified {
                unqualified_project_vaults.push(json!({
                    "project_id": p.project_id,
                    "slug": p.slug,
                    "root_path": p.root_path,
                }));
            }
            let vp = layout.vaults_dir().join(&p.vault_file);
            if let Ok(Some(v)) = VaultStore::open_ro(&vp) {
                let agg = v
                    .aggregate_memory_state_stats(&p.project_id)
                    .unwrap_or_else(|_| json!({}));
                let active_n = agg.get("active_total").and_then(Value::as_i64).unwrap_or(0);
                cold_archived_total += agg
                    .get("cold_archived_total")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let unverified_ttl = agg
                    .get("unverified_ttl_total")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                unverified_ttl_total += unverified_ttl;
                let coarse_class_anchors: i64 = v
                    .conn()
                    .query_row(
                        "SELECT COUNT(DISTINCT m.id)
                         FROM memories m
                         JOIN memory_anchors a ON a.memory_id = m.id
                         WHERE m.project_id = ?1 AND m.status = 'active'
                           AND m.kind IN ('gotcha', 'decision')
                           AND a.anchor_kind = 'type_signature'
                           AND NOT EXISTS (
                               SELECT 1 FROM memory_anchors a2
                               WHERE a2.memory_id = m.id
                                 AND a2.anchor_kind IN ('symbol_block', 'config_key')
                           )",
                        [&p.project_id],
                        |row| row.get(0),
                    )
                    .unwrap_or(0);
                coarse_class_anchors_total += coarse_class_anchors;
                let gc_st = r.get_gc_state(&p.project_id).ok();
                vault_summaries.push(json!({
                    "project_id": p.project_id,
                    "slug": p.slug,
                    "root_path": p.root_path,
                    "qualified": qualified,
                    "pending_wal_count": p.pending_wal_count,
                    "coarse_class_anchors": coarse_class_anchors,
                    "profile": detect_workspace_profile(&p.root_path, active_n),
                    "memory_state": agg,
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
            cold_archived_total += agg
                .get("cold_archived_total")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            unverified_ttl_total += agg
                .get("unverified_ttl_total")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            vault_summaries.push(json!({
                "project_id": GLOBAL_PROJECT_ID,
                "slug": "__global__",
                "qualified": true,
                "memory_state": agg,
            }));
        }
    }

    let loaded = layout.load_config_full();
    let split_wal_conversations = rt
        .as_ref()
        .and_then(|r| crate::gc::detect_split_wal_plans(layout, r, policy, None, None).ok())
        .map(|plans| {
            plans
                .into_iter()
                .filter(|p| {
                    project_id.map_or(true, |t| p.src_project_id == t || p.dst_project_id == t)
                })
                .count()
        })
        .unwrap_or(0);
    let cross_project_memory_candidates = rt
        .as_ref()
        .map(|r| crate::drift::scan_cross_project_memory_candidates(layout, r, policy, project_id).len())
        .unwrap_or(0);
    Ok(json!({
        "trust": "data-only",
        "action": "diagnose",
        "schema_version": ag_mem_types::SCHEMA_VERSION,
        "config_version": loaded.config_version,
        "config_issue": loaded.issue,
        "locked_keys": loaded.explicit_keys,
        "zone3_blind_edit_rate": metrics["zone3_blind_edit_rate"],
        "quality_gate_rejects": metrics["quality_gate_rejects"],
        "cold_archived_count": cold_archived_total,
        "unverified_ttl_count": unverified_ttl_total,
        "coarse_class_anchors": coarse_class_anchors_total,
        "split_wal_conversations": split_wal_conversations,
        "cross_project_memory_candidates": cross_project_memory_candidates,
        "cross_project_redirects": metrics["cross_project_redirects"],
        "cross_project_rehomed_wal": metrics["cross_project_rehomed_wal"],
        "unqualified_project_vaults": unqualified_project_vaults,
        "metrics": metrics,
        "recent_gc_runs": gc_runs["runs"],
        "vaults": vault_summaries,
    }))
}
