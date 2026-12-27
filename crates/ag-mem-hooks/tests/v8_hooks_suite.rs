use ag_mem_engine::{op_record, RecordRequest};
use ag_mem_hooks::capture_hooks::flush_pending_surfaced_for_project;
use ag_mem_hooks::recall_hooks::handle_pre_invocation;
use ag_mem_store::{
    ensure_data_layout, resolve_workspace, OpenProfile, RuntimeStore, TelemetryStore, VaultStore,
};
use ag_mem_types::{
    conv_hash, now_ts, Config, DataLayout, HookPayload, MemoryKind, MemoryLayer, MemoryOrigin,
    MemoryStatus, Scope,
};
use std::time::Instant;

fn setup_repo_and_layout() -> (tempfile::TempDir, DataLayout, std::path::PathBuf) {
    // Ensure hermetic root-conversation behavior even when invoked inside an Antigravity subagent shell
    static CLEAR_AGENT_ENV: std::sync::Once = std::sync::Once::new();
    CLEAR_AGENT_ENV.call_once(|| {
        std::env::remove_var("ANTIGRAVITY_CONVERSATION_ID");
        std::env::remove_var("ANTIGRAVITY_ROOT_CONVERSATION_ID");
        std::env::remove_var("ANTIGRAVITY_PARENT_CONVERSATION_ID");
    });
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let repo = dir.path().join("bench_repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("src/main.rs"), "fn main() {}\n").unwrap();
    (dir, layout, repo)
}

#[test]
fn pre_invocation_zero_vault_rw_and_80_turn_pending_surfaced_truncation() {
    let (_dir, layout, repo) = setup_repo_and_layout();
    let ctx = resolve_workspace(repo.to_str().unwrap(), None).unwrap();
    let rt = RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::HookRw).unwrap();
    let proj = rt.upsert_project(&ctx, now_ts()).unwrap();
    let vp = layout.vaults_dir().join(&proj.vault_file);
    let vault = VaultStore::open_with_profile_rw(&vp, OpenProfile::HookRw).unwrap();

    let mut cfg = Config::default();
    cfg.recall.multi_turn_max_injections = 200;
    cfg.recall.multi_turn_cooldown_turns = 0;
    cfg.recall.max_cards = 1;
    cfg.recall.min_score = 0.20;
    cfg.recall.min_domain_weight = 0.1;

    fn alpha_tag(mut n: usize) -> String {
        let mut s = String::from("qword");
        for _ in 0..4 {
            let c = (b'a' + (n % 26) as u8) as char;
            s.push(c);
            n /= 26;
        }
        s
    }

    let mut mem_ids = std::collections::HashSet::new();
    for i in 0..140 {
        let kw = alpha_tag(i);
        let rec = op_record(
            &vault,
            &ctx.project_id,
            &ctx.root_path,
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Gotcha,
                layer: MemoryLayer::L2Semantic,
                status: MemoryStatus::Active,
                pinned: false,
                origin: MemoryOrigin::CliHuman,
                title: format!("Topic {kw} guideline"),
                summary: format!("Specific guideline for {kw} behavior"),
                why_context: format!("Guard for {kw}"),
                body: format!("Unique contract covering {kw} behavior."),
                search_aliases: format!("{kw} {}", alpha_tag(1000 + i)),
                paths: vec![format!("src/mod_{i:03}.rs")],
                symbols: vec![format!("fn_{kw}")],
                tags: vec![],
                importance: 4,
                confidence: 0.9,
                supersedes_id: None,
                scope_branch: Some("*".to_string()),
            },
            &cfg,
        )
        .unwrap();
        mem_ids.insert(rec.memory_id);
    }
    assert_eq!(
        mem_ids.len(),
        140,
        "all 140 test memories must have distinct IDs (not deduplicated)"
    );

    // Run 140 PreInvocation turns in ONE conversation (exercises DEDUP_RING_CAP=60 & PENDING_QUEUE_CAP=128)
    let conv_id = "conv-140-turns-trunc";
    let chash = conv_hash(conv_id);
    let mut injected_count = 0usize;
    let mut outcomes = std::collections::BTreeMap::<String, usize>::new();
    for i in 0..140 {
        let kw = alpha_tag(i);
        let kw2 = alpha_tag(1000 + i);
        let payload = HookPayload {
            conversation_id: Some(conv_id.to_string()),
            workspace_paths: Some(vec![repo.to_string_lossy().into_owned()]),
            last_user_input: Some(format!("{kw} {kw2}")),
            invocation_num: Some(i as i64),
            ..HookPayload::default()
        };
        let meta = handle_pre_invocation(&payload, &layout, &cfg).unwrap();
        *outcomes.entry(meta.outcome.clone()).or_default() += 1;
        if meta.outcome == "recalled" || meta.outcome == "injected" {
            injected_count += 1;
        }
    }
    assert!(
        injected_count >= 130,
        "expected >=130 injections across 140 distinct keywords, got {injected_count}; outcomes={outcomes:?}"
    );

    // 1. PreInvocation must perform ZERO Vault RW writes: surfaced_count remains 0 for ALL 140 memories
    let total_surf_before: i64 = vault
        .conn()
        .query_row("SELECT COALESCE(SUM(surfaced_count), 0) FROM memory_state", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(
        total_surf_before, 0,
        "PreInvocation MUST NOT mutate Vault memory_state.surfaced_count directly"
    );

    // 2. FIFO queue in runtime.db must be bounded at PENDING_QUEUE_CAP = 128
    let srow = rt.get_session_seen(&chash).unwrap().unwrap();
    assert_eq!(
        srow.pending_surfaced.len(),
        128,
        "pending_surfaced must truncate to FIFO cap 128 after >=130 injections, got {}",
        srow.pending_surfaced.len()
    );
    let queued_batch = srow.pending_surfaced.clone();

    // 3. Simulate Phase B crash double-flush: call flush_surfaced_idempotent twice BEFORE ack
    let now = now_ts();
    let f1 = vault
        .flush_surfaced_idempotent(&chash, &queued_batch, 86_400 * 30, now)
        .unwrap();
    let f2 = vault
        .flush_surfaced_idempotent(&chash, &queued_batch, 86_400 * 30, now)
        .unwrap();
    assert_eq!(f1.len(), queued_batch.len());
    assert_eq!(f2.len(), queued_batch.len());

    let max_surf: i64 = vault
        .conn()
        .query_row("SELECT COALESCE(MAX(surfaced_count), 0) FROM memory_state", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(
        max_surf, 1,
        "double-flush before runtime ack must remain strictly Exactly-Once"
    );

    // Now drain via flush_pending_surfaced_for_project (acks runtime queue)
    let _ = flush_pending_surfaced_for_project(&rt, &vault, &chash, &ctx.project_id, &cfg, now)
        .unwrap();
    let srow_after = rt.get_session_seen(&chash).unwrap().unwrap();
    assert!(
        srow_after.pending_surfaced.is_empty(),
        "pending_surfaced queue should be empty after ack"
    );
    let max_surf_after: i64 = vault
        .conn()
        .query_row("SELECT COALESCE(MAX(surfaced_count), 0) FROM memory_state", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(
        max_surf_after, 1,
        "ack drain after crash flush must not double-increment surfaced_count"
    );
}

#[test]
fn bench_hook_latency() {
    let (_dir, layout, repo) = setup_repo_and_layout();
    let ctx = resolve_workspace(repo.to_str().unwrap(), None).unwrap();
    let rt = RuntimeStore::open_with_profile_rw(&layout.runtime_db(), OpenProfile::HookRw).unwrap();
    let proj = rt.upsert_project(&ctx, now_ts()).unwrap();
    let vp = layout.vaults_dir().join(&proj.vault_file);
    let vault = VaultStore::open_with_profile_rw(&vp, OpenProfile::HookRw).unwrap();
    let cfg = Config::default();

    for i in 0..20 {
        op_record(
            &vault,
            &ctx.project_id,
            &ctx.root_path,
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Gotcha,
                layer: MemoryLayer::L2Semantic,
                status: MemoryStatus::Active,
                pinned: false,
                origin: MemoryOrigin::CliHuman,
                title: format!("SQLite WAL tuning item {i}"),
                summary: "Use BEGIN IMMEDIATE and busy_timeout for concurrent hook writes".to_string(),
                why_context: "Latency stability under concurrent hooks".to_string(),
                body: format!("Benchmark record #{i} describing WAL checkpoint behavior."),
                search_aliases: "sqlite wal busy_timeout deadlock latency".to_string(),
                paths: vec!["src/main.rs".to_string()],
                symbols: vec![],
                tags: vec![],
                importance: 4,
                confidence: 0.9,
                supersedes_id: None,
                scope_branch: Some("*".to_string()),
            },
            &cfg,
        )
        .unwrap();
    }

    // Warm-up (creates telemetry.db schema once outside hot loop)
    for i in 0..5 {
        let payload = HookPayload {
            conversation_id: Some(format!("warmup-{i}")),
            workspace_paths: Some(vec![repo.to_string_lossy().into_owned()]),
            last_user_input: Some("How does sqlite wal busy_timeout avoid lock errors?".to_string()),
            invocation_num: Some(0),
            ..HookPayload::default()
        };
        let _ = handle_pre_invocation(&payload, &layout, &cfg).unwrap();
    }

    // 500 consecutive PreInvocation calls crossing the old 256th-row prune boundary
    let mut samples_ms = Vec::with_capacity(500);
    for i in 0..500 {
        let payload = HookPayload {
            conversation_id: Some(format!("bench-conv-{i}")),
            workspace_paths: Some(vec![repo.to_string_lossy().into_owned()]),
            last_user_input: Some("Check sqlite wal busy_timeout lock handling in src/main.rs".to_string()),
            invocation_num: Some(0),
            ..HookPayload::default()
        };
        let t0 = Instant::now();
        let _ = handle_pre_invocation(&payload, &layout, &cfg).unwrap();
        samples_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    samples_ms.sort_by(|a, b| a.total_cmp(b));
    let p50 = samples_ms[250];
    let p95 = samples_ms[475];
    let p99 = samples_ms[495];
    let max = samples_ms[499];
    eprintln!(
        "bench_hook_latency (500 calls, crossing 256th row): P50={p50:.2}ms P95={p95:.2}ms P99={p99:.2}ms MAX={max:.2}ms"
    );

    let tel = TelemetryStore::open_ro(&layout.telemetry_db()).unwrap().unwrap();
    let trace_count: i64 = tel
        .conn()
        .query_row("SELECT COUNT(*) FROM recall_traces", [], |r| r.get(0))
        .unwrap();
    assert!(
        trace_count >= 500,
        "expected >=500 recall_traces persisted, got {trace_count}"
    );

    #[cfg(not(debug_assertions))]
    {
        assert!(p95 < 15.0, "release P95 {p95:.2}ms exceeded 15.0ms budget");
        assert!(p99 < 30.0, "release P99 {p99:.2}ms exceeded 30.0ms budget");
    }
}
