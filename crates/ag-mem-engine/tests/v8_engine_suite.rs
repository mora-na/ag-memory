use ag_mem_engine::{
    detect_workspace_profile, evaluate_project_readiness, manual_policy_action, op_record,
    refresh_learned_vocab, run_gc_gate_with_opts, run_tier0_sweep, search_staging_scoped_with_paths,
    search_vault_with_trace, smoothed_idf, step_project_optimizer, RecordRequest, SearchOptions,
};
use ag_mem_store::{ensure_data_layout, resolve_workspace, RuntimeStore, TelemetryStore, VaultStore};
use ag_mem_text::{validate_cjk_compound_candidate, LearnedVocabSnapshot, QueryTokenKind};
use ag_mem_types::{
    now_ts, Config, DataLayout, GcRunRecord, GcTriggerMode, LearnedVocabEntry, MemoryKind,
    MemoryLayer, MemoryOrigin, MemoryStatus, PreGateCandidate, QueryMode, RecallOutcomeRecord,
    RecallTraceRecord, Scope, GLOBAL_PROJECT_ID,
};

fn rec(
    vault: &VaultStore,
    pid: &str,
    root: &str,
    title: &str,
    summary: &str,
    aliases: &str,
    paths: &[&str],
) -> String {
    op_record(
        vault,
        pid,
        root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            layer: MemoryLayer::L2Semantic,
            status: MemoryStatus::Active,
            pinned: false,
            origin: MemoryOrigin::McpAgent,
            title: title.to_string(),
            summary: summary.to_string(),
            why_context: "Verified architecture invariant during v8 benchmark".to_string(),
            body: format!("{summary}\nDetails: {aliases}"),
            search_aliases: aliases.to_string(),
            paths: paths.iter().map(|s| s.to_string()).collect(),
            symbols: Vec::new(),
            tags: Vec::new(),
            importance: 4,
            confidence: 0.9,
            supersedes_id: None,
            scope_branch: Some("main".to_string()),
        },
        &Config::default(),
    )
    .unwrap()
    .memory_id
}

#[test]
fn continuous_idf_and_soft_generic_or_starvation_fix() {
    // N=7 -> N=8 must be smooth (no abrupt cliff!)
    let idf_7 = smoothed_idf(7, 2, QueryTokenKind::Exact);
    let idf_8 = smoothed_idf(8, 2, QueryTokenKind::Exact);
    assert!(
        (idf_7 - idf_8).abs() < 0.10,
        "IDF cliff detected: N=7 ({idf_7}) vs N=8 ({idf_8})"
    );

    // SoftGeneric words must not starve specific candidates when FTS cap=80 is saturated
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path());
    ensure_data_layout(&layout).unwrap();
    let vp = layout.project_vault_db("starve", "p_starve");
    let v = VaultStore::open_rw(&vp).unwrap();
    let root = dir.path().to_str().unwrap();

    for i in 0..95 {
        rec(
            &v,
            "p_starve",
            root,
            &format!("通用配置问题排查 #{i}"),
            "这是一个通用配置问题报错处理记录",
            "问题 报错 配置",
            &["src/common.rs"],
        );
    }
    let needle_id = rec(
        &v,
        "p_starve",
        root,
        "pg_bouncer_transaction_pool_leak 修复方案",
        "连接池在事务模式下的 prepare 语句泄漏问题",
        "pgbouncer prepared statement",
        &["src/pg_pool.rs"],
    );

    let opts = SearchOptions {
        query: "pg_bouncer_transaction_pool_leak 配置 问题 报错".to_string(),
        mode: QueryMode::NaturalPrompt,
        current_branch: "main".to_string(),
        default_branch: "main".to_string(),
        project_slug: "starve".to_string(),
        limit: 5,
        ..SearchOptions::default()
    };
    let out = search_vault_with_trace(&v, "p_starve", &opts, &Config::default(), None, None, now_ts()).unwrap();
    assert!(
        out.hits.iter().any(|h| h.id == needle_id),
        "SoftGeneric OR terms must not crowd out rare specific hit; got {:?}",
        out.hits.iter().map(|h| &h.id).collect::<Vec<_>>()
    );
}

#[test]
fn natural_prompt_resists_short_title_alias_fp_and_revives_small_staging() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path());
    ensure_data_layout(&layout).unwrap();
    let vp = layout.project_vault_db("np", "p_np");
    let v = VaultStore::open_rw(&vp).unwrap();
    let root = dir.path().to_str().unwrap();
    let now = now_ts();

    let noise_id = rec(
        &v,
        "p_np",
        root,
        "UI 按钮",
        "调整颜色",
        "颜色 样式 边距 字体 图标 圆角 阴影 渐变 主题 布局",
        &[],
    );
    let target_id = rec(
        &v,
        "p_np",
        root,
        "SQLITE_BUSY 写入锁冲突与 WAL 双写排查",
        "长连接并发提交时必须使用 BEGIN IMMEDIATE 并在打开时检查 journal_mode",
        "sqlite_busy database locked wal 并发锁",
        &["crates/ag-mem-store/src/schema.rs"],
    );

    // 40-line pasted stack trace asking about SQLITE_BUSY
    let mut lines = vec![
        "为什么并发写入时一直触发 SQLITE_BUSY 锁冲突报错，怎么排查 WAL？".to_string(),
        "```log".to_string(),
    ];
    for i in 0..32 {
        lines.push(format!("    at java.lang.Thread.run(Thread.java:{i})"));
    }
    lines.push("Caused by: SQLITE_BUSY: database is locked in crates/ag-mem-store/src/schema.rs:110".to_string());
    lines.push("```".to_string());
    let prompt = lines.join("\n");

    let out = search_vault_with_trace(
        &v,
        "p_np",
        &SearchOptions {
            query: prompt,
            mode: QueryMode::NaturalPrompt,
            current_branch: "main".to_string(),
            default_branch: "main".to_string(),
            project_slug: "np".to_string(),
            limit: 5,
            ..SearchOptions::default()
        },
        &Config::default(),
        None,
        None,
        now,
    )
    .unwrap();
    assert_eq!(out.hits.first().map(|h| h.id.as_str()), Some(target_id.as_str()));

    // Short-title alias attack with long prompt touching only 2 generic aliases
    let atk = search_vault_with_trace(
        &v,
        "p_np",
        &SearchOptions {
            query: "我们正在重构鉴权微服务网关的限流熔断和链路追踪并检查灰度回滚策略顺便看一下字体颜色".to_string(),
            mode: QueryMode::NaturalPrompt,
            current_branch: "main".to_string(),
            default_branch: "main".to_string(),
            project_slug: "np".to_string(),
            limit: 5,
            ..SearchOptions::default()
        },
        &Config::default(),
        None,
        None,
        now,
    )
    .unwrap();
    if let Some(noise_hit) = atk.hits.iter().find(|h| h.id == noise_id) {
        assert!(
            noise_hit.coverage < 0.30,
            "anchored cov_doc must block short-title alias FP, got cov={}",
            noise_hit.coverage
        );
    }

    // Small-table staging recall (N_ep = 1) must score >= 0.42
    v.conn()
        .execute(
            "INSERT INTO wal_episodes(project_id, conversation_id, scope_branch, title, summary, idx_text, paths_json, event_count, has_meaningful, updated_at)
             VALUES ('p_np', 'c1', 'main', '修复 redis 超时', '调整连接池 timeout 参数', 'redis timeout 连接池 超时', '[\"src/redis.rs\"]', 3, 1, ?1)",
            [now],
        )
        .unwrap();
    let st_hits = search_staging_scoped_with_paths(
        &v,
        "p_np",
        "np",
        "redis timeout 连接池",
        &["src/redis.rs".to_string()],
        "main",
        false,
        3,
        &[],
    )
    .unwrap();
    assert!(!st_hits.is_empty());
    assert!(
        st_hits[0].score >= 0.42,
        "small-table staging recall must score >= 0.42, got {}",
        st_hits[0].score
    );
}

#[test]
fn learned_vocab_zero_reindex_and_u_char_rejection() {
    assert!(validate_cjk_compound_candidate("幂等键").is_none());
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path());
    ensure_data_layout(&layout).unwrap();
    let vp = layout.project_vault_db("fin", "p_fin");
    let v = VaultStore::open_rw(&vp).unwrap();
    let root = dir.path().to_str().unwrap();

    // Seed 3 active L2 memories containing the OOV 4-char domain term "清分对账"
    for i in 0..3 {
        rec(
            &v,
            "p_fin",
            root,
            &format!("清分对账异常处理规则 {i}"),
            "日终清分对账批次失败时的幂等重试流程",
            "清分对账 日终结算",
            &["src/clearing.java"],
        );
    }
    let rep = refresh_learned_vocab(&v, "p_fin").unwrap();
    assert!(rep.promoted >= 1, "expected 清分对账 to be promoted: {rep:?}");
    let active = v.list_active_learned_vocab(50).unwrap();
    assert!(active.iter().any(|e| e.term == "清分对账"));

    // Query using learned vocab snapshot WITHOUT running reindex!
    let snap = LearnedVocabSnapshot::from_entries(&active);
    let out = search_vault_with_trace(
        &v,
        "p_fin",
        &SearchOptions {
            query: "清分对账 批次 失败".to_string(),
            mode: QueryMode::NaturalPrompt,
            current_branch: "main".to_string(),
            default_branch: "main".to_string(),
            project_slug: "fin".to_string(),
            limit: 5,
            ..SearchOptions::default()
        },
        &Config::default(),
        None,
        Some(&snap),
        now_ts(),
    )
    .unwrap();
    assert_eq!(out.hits.len(), 3);
    assert!(out.hits[0].coverage >= 0.70);

    // Ensure LearnedVocabSnapshot drops injected u_* entries even if manually inserted into DB
    let bad = LearnedVocabEntry {
        term: "幂等键".to_string(),
        kind: "cjk_compound".to_string(),
        fts_atoms_json: r#"["幂等","u_键"]"#.to_string(),
        target_clauses_json: "[]".to_string(),
        support_count: 10,
        positive_hits: 0,
        negative_hits: 0,
        precision_ema: 0.9,
        source: "corpus_pmi".to_string(),
        status: "active".to_string(),
        created_at: now_ts(),
        updated_at: now_ts(),
    };
    let bad_snap = LearnedVocabSnapshot::from_entries(&[bad]);
    assert!(bad_snap.cjk_compounds.is_empty());
}

#[test]
fn gc_gate_readiness_zero_no_work_and_100pct_gc_runs_audit() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let ctx = resolve_workspace(repo.to_str().unwrap(), None).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let now = now_ts();
    rt.upsert_project(&ctx, now).unwrap();
    let vp = layout.vaults_dir().join(&ctx.vault_file);
    let pv = VaultStore::open_rw(&vp).unwrap();
    let cfg = Config::default();

    // 1. Only idle/no WAL -> gc_runs records `idle`
    let r_idle = run_gc_gate_with_opts(&layout, &cfg, &[], GcTriggerMode::Cron, false, None).unwrap();
    assert_eq!(r_idle["status"], "idle");

    // 2. Single hot in-flight session (no turn_stop) -> `quiescent_deferred` (zero spawn)
    pv.conn()
        .execute(
            "INSERT INTO wal_events(project_id, conversation_id, scope_branch, event_type, payload_json, processed_state, created_at)
             VALUES (?1, 'c_hot', 'main', 'plan_why', '{}', 'pending', ?2),
                    (?1, 'c_hot', 'main', 'cmd_fix', '{}', 'pending', ?2),
                    (?1, 'c_hot', 'main', 'cmd_fail', '{}', 'pending', ?2)",
            rusqlite::params![ctx.project_id, now],
        )
        .unwrap();
    rt.update_project_pending_stats(&ctx.project_id, 3, now, now).unwrap();

    let (rdy_hot, _) =
        evaluate_project_readiness(&pv, &ctx.project_id, &ctx.slug, &cfg, GcTriggerMode::Cron, false, now)
            .unwrap();
    assert!(!rdy_hot.is_due);
    assert_eq!(rdy_hot.reason, "quiescent_deferred");
    let r_hot = run_gc_gate_with_opts(&layout, &cfg, &[], GcTriggerMode::Cron, false, None).unwrap();
    assert_eq!(r_hot["status"], "quiescent_deferred");

    // 3. Complete session with high signal (plan_why + cmd_fix + turn_stop = 15 >= 12) -> due!
    pv.conn()
        .execute(
            "INSERT INTO wal_events(project_id, conversation_id, scope_branch, event_type, payload_json, processed_state, created_at)
             VALUES (?1, 'c_hot', 'main', 'turn_stop', '{}', 'pending', ?2)",
            rusqlite::params![ctx.project_id, now],
        )
        .unwrap();
    rt.update_project_pending_stats(&ctx.project_id, 4, now, now).unwrap();
    let r_due = run_gc_gate_with_opts(&layout, &cfg, &[], GcTriggerMode::Cron, false, None).unwrap();
    assert_eq!(r_due["status"], "work_due_no_spawn");
    assert!(r_due["signal_score"].as_f64().unwrap() >= 12.0);

    // Confirm 100% of runs landed in telemetry.db:gc_runs
    let tel = TelemetryStore::open_ro(&layout.telemetry_db()).unwrap().unwrap();
    let runs = tel.query_gc_runs(None, now - 60, 20).unwrap();
    assert_eq!(runs.len(), 3);

    // Also verify tier0_sweep on __global__ / unregistered project never trips gc_state FK
    let gv = VaultStore::open_rw(&layout.global_vault_db()).unwrap();
    assert!(run_tier0_sweep(&gv, Some(&rt), GLOBAL_PROJECT_ID, "", "*", &cfg, 5000, true).is_ok());
}

#[test]
fn optimizer_three_way_lane_a_watchdog_freeze_and_lane_b() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path());
    ensure_data_layout(&layout).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let loaded = layout.load_config_full();
    let tel = TelemetryStore::open_rw(&layout.telemetry_db(), 50).unwrap();
    let now = now_ts();
    let pid = "p_opt";

    // 1. 3-Way anti-misdiagnosis: 40 traces with ONLY `lexical_or_vocab_gap` rescue_search MUST NOT lower min_score!
    for i in 0..40 {
        let ch = format!("conv_{}", i % 10);
        let tid = format!("t_vocab_{i}");
        tel.append_recall_trace(&RecallTraceRecord {
            trace_id: tid.clone(),
            ts: now - 100 + i,
            source: "hook_pre_invocation".to_string(),
            project_id: pid.to_string(),
            slug: "opt".to_string(),
            conv_hash: ch.clone(),
            turn_num: i,
            turns_since_last_inject: 5,
            topic_jaccard_vs_prev: 0.05,
            gate_outcome: "no_match".to_string(),
            latency_ms: 4.0,
            arm: "control".to_string(),
            injected_ids_json: "[]".to_string(),
            pre_gate_top_json: "[]".to_string(),
            ..RecallTraceRecord::default()
        });
        if i < 30 {
            tel.append_recall_outcome(&RecallOutcomeRecord {
                ts: now - 90 + i,
                trace_id: tid,
                project_id: pid.to_string(),
                memory_id: "M-miss".to_string(),
                conv_hash: ch,
                outcome_type: "rescue_search".to_string(),
                root_cause: "lexical_or_vocab_gap".to_string(),
                weight: 1.0,
                details_json: "{}".to_string(),
                ..RecallOutcomeRecord::default()
            });
        }
    }
    let rep_vocab = step_project_optimizer(&rt, &tel, &loaded, pid, now, false).unwrap();
    assert_eq!(rep_vocab.next_state, "observing");
    assert!(rep_vocab.reason.contains("vocab_gap_only"));

    // 2. Lane A: Realistic 40-trace distribution:
    //    - 10 normal recalled traces (score=0.65, clicked -> positive anchor)
    //    - 4 near-miss gate_filtered traces (score=0.40, blocked at 0.42 -> rescued at 0.39!)
    //    - 26 unrelated no_match traces (empty candidates)
    let pid_a = "p_opt_a";
    let cand_miss_json = serde_json::to_string(&vec![PreGateCandidate {
        id: "M-good".to_string(),
        scope: "project".to_string(),
        raw_undampened: 0.40,
        score: 0.40,
        coverage: 0.45,
        domain_weight: 1.0,
        hit_count: 0,
        surfaced_count: 0,
        useful_count: 0,
        implicit_adopt_count: 0,
        pinned: false,
        prev_surfaced: false,
        blocked_by: "min_score".to_string(),
    }])
    .unwrap();
    let cand_ok_json = serde_json::to_string(&vec![PreGateCandidate {
        id: "M-ok".to_string(),
        scope: "project".to_string(),
        raw_undampened: 0.65,
        score: 0.65,
        coverage: 0.70,
        domain_weight: 1.4,
        hit_count: 1,
        surfaced_count: 1,
        useful_count: 0,
        implicit_adopt_count: 0,
        pinned: false,
        prev_surfaced: false,
        blocked_by: "none".to_string(),
    }])
    .unwrap();
    for i in 0..40 {
        let ch = format!("sess_a_{}", i % 10);
        let tid = format!("ta_{i}");
        let (outcome, inj_cnt, inj_json, pre_json) = if i < 10 {
            ("recalled", 1, r#"["M-ok"]"#, cand_ok_json.as_str())
        } else if i < 14 {
            ("no_match", 0, "[]", cand_miss_json.as_str())
        } else {
            ("no_match", 0, "[]", "[]")
        };
        tel.append_recall_trace(&RecallTraceRecord {
            trace_id: tid.clone(),
            ts: now - 200 + i,
            source: "hook_pre_invocation".to_string(),
            project_id: pid_a.to_string(),
            slug: "opta".to_string(),
            conv_hash: ch.clone(),
            turn_num: i,
            turns_since_last_inject: 5,
            topic_jaccard_vs_prev: 0.05,
            injected_count: inj_cnt,
            gate_outcome: outcome.to_string(),
            latency_ms: 5.0,
            arm: "control".to_string(),
            injected_ids_json: inj_json.to_string(),
            pre_gate_top_json: pre_json.to_string(),
            ..RecallTraceRecord::default()
        });
        if i < 10 {
            tel.append_recall_outcome(&RecallOutcomeRecord {
                ts: now - 190 + i,
                trace_id: tid,
                project_id: pid_a.to_string(),
                memory_id: "M-ok".to_string(),
                conv_hash: ch,
                outcome_type: "mcp_get_click".to_string(),
                root_cause: "none".to_string(),
                weight: 1.0,
                details_json: "{}".to_string(),
                ..RecallOutcomeRecord::default()
            });
        } else if i < 14 {
            tel.append_recall_outcome(&RecallOutcomeRecord {
                ts: now - 190 + i,
                trace_id: tid,
                project_id: pid_a.to_string(),
                memory_id: "M-good".to_string(),
                conv_hash: ch,
                outcome_type: "rescue_search".to_string(),
                root_cause: "gate_filtered".to_string(),
                weight: 1.0,
                details_json: "{}".to_string(),
                ..RecallOutcomeRecord::default()
            });
        }
    }
    let cand_json = cand_miss_json;
    let rep_a = step_project_optimizer(&rt, &tel, &loaded, pid_a, now, false).unwrap();
    assert_eq!(rep_a.next_state, "canary", "got: {rep_a:?}");
    assert_eq!(rep_a.candidate_key, "recall.min_score");

    // 3. Inject 12 bad canary feedback traces -> Watchdog immediately rolls back!
    let mut pol = rt.get_tuning_policy(pid_a).unwrap().unwrap();
    pol.canary_started_at = now - 10;
    rt.save_tuning_policy(&pol).unwrap();
    for i in 0..12 {
        let tid = format!("tcan_{i}");
        tel.append_recall_trace(&RecallTraceRecord {
            trace_id: tid.clone(),
            ts: now + i,
            source: "hook_pre_invocation".to_string(),
            project_id: pid_a.to_string(),
            slug: "opta".to_string(),
            conv_hash: format!("can_{i}"),
            turn_num: 1,
            turns_since_last_inject: 5,
            topic_jaccard_vs_prev: 0.05,
            injected_count: 1,
            gate_outcome: "recalled".to_string(),
            latency_ms: 5.0,
            arm: "canary".to_string(),
            injected_ids_json: r#"["M-good"]"#.to_string(),
            pre_gate_top_json: cand_json.clone(),
            ..RecallTraceRecord::default()
        });
        tel.append_recall_outcome(&RecallOutcomeRecord {
            ts: now + i,
            trace_id: tid,
            project_id: pid_a.to_string(),
            memory_id: "M-good".to_string(),
            conv_hash: format!("can_{i}"),
            outcome_type: "feedback_irrelevant".to_string(),
            root_cause: "none".to_string(),
            weight: 1.0,
            details_json: "{}".to_string(),
            ..RecallOutcomeRecord::default()
        });
    }
    let rb1 = step_project_optimizer(&rt, &tel, &loaded, pid_a, now + 20, false).unwrap();
    assert_eq!(rb1.next_state, "rolled_back");

    // Second consecutive rollback transitions cleanly to `frozen`
    let mut pol2 = rt.get_tuning_policy(pid_a).unwrap().unwrap();
    pol2.state = "canary".to_string();
    pol2.active_lane = "recall_canary".to_string();
    pol2.canary_started_at = now - 10;
    rt.save_tuning_policy(&pol2).unwrap();
    let rb2 = step_project_optimizer(&rt, &tel, &loaded, pid_a, now + 21, false).unwrap();
    assert_eq!(rb2.next_state, "frozen");
    let unf = manual_policy_action(&rt, pid_a, "unfreeze", now + 22).unwrap();
    assert_eq!(unf.state, "observing");

    // 4. Lane B: GC counterfactual replay -> gc_window -> rollback on spawn_failed
    let pid_b = "p_opt_b";
    let rdy_json = serde_json::json!([{
        "project_id": pid_b,
        "signal_score": 10.0,
        "completed_sessions": 0,
        "oldest_completed_age_sec": 0,
        "eligible_wal_count": 5
    }])
    .to_string();
    for i in 0..6 {
        tel.append_gc_run(&GcRunRecord {
            run_id: format!("gb_{i}"),
            ts: now - 100 + i,
            trigger_mode: "cron".to_string(),
            decision: "idle".to_string(),
            readiness_json: rdy_json.clone(),
            ..GcRunRecord::default()
        });
    }
    for i in 0..4 {
        tel.append_recall_outcome(&RecallOutcomeRecord {
            ts: now - 50 + i,
            trace_id: format!("tb_{i}"),
            project_id: pid_b.to_string(),
            memory_id: "M-stale".to_string(),
            conv_hash: format!("cb_{i}"),
            outcome_type: "rescue_search".to_string(),
            root_cause: "corpus_missing_or_stale".to_string(),
            weight: 1.0,
            details_json: "{}".to_string(),
            ..RecallOutcomeRecord::default()
        });
    }
    let rep_b = step_project_optimizer(&rt, &tel, &loaded, pid_b, now, false).unwrap();
    assert_eq!(rep_b.lane, "gc_window");
    assert_eq!(rep_b.next_state, "canary");
    tel.append_gc_run(&GcRunRecord {
        run_id: "gb_fail".to_string(),
        ts: now + 5,
        trigger_mode: "cron".to_string(),
        decision: "spawn_failed".to_string(),
        due_project_id: pid_b.to_string(),
        ..GcRunRecord::default()
    });
    let rb_b = step_project_optimizer(&rt, &tel, &loaded, pid_b, now + 10, false).unwrap();
    assert_eq!(rb_b.next_state, "rolled_back");
}

#[test]
fn env_matrix_v8_nine_environments() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config::default();

    // 1. Pure Chinese OOV fintech repo
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let v_zh = VaultStore::open_rw(&layout.project_vault_db("zhfin", "p_zh")).unwrap();
    let id_zh = rec(&v_zh, "p_zh", "/tmp/zhfin", "银联清算头寸校验", "头寸不足时阻断批次", "清算头寸 轧差", &["clearing/batch.java"]);
    let r_zh = search_vault_with_trace(
        &v_zh, "p_zh",
        &SearchOptions { query: "银联 清算头寸 轧差 校验".into(), mode: QueryMode::NaturalPrompt, limit: 3, ..SearchOptions::default() },
        &cfg, None, None, now_ts(),
    ).unwrap();
    assert_eq!(r_zh.hits.first().map(|h| h.id.as_str()), Some(id_zh.as_str()));

    // 2. Pure English Rust/Go/C++ monorepo profile detection
    let mono = dir.path().join("mono");
    std::fs::create_dir_all(mono.join("crates/core")).unwrap();
    std::fs::create_dir_all(mono.join("crates/api")).unwrap();
    std::fs::write(mono.join("Cargo.toml"), "[workspace]\n").unwrap();
    std::fs::write(mono.join("crates/core/Cargo.toml"), "[package]\nname='core'\n").unwrap();
    std::fs::write(mono.join("crates/api/Cargo.toml"), "[package]\nname='api'\n").unwrap();
    let prof = detect_workspace_profile(mono.to_str().unwrap(), 12);
    assert_eq!(prof["is_monorepo"], true);
    assert_eq!(prof["corpus_maturity"], "growing");
    assert_eq!(prof["is_git"], false);

    // 3. Mixed Java + Vue repo
    let fullstack = dir.path().join("fullstack");
    std::fs::create_dir_all(&fullstack).unwrap();
    std::fs::write(fullstack.join("pom.xml"), "<project/>").unwrap();
    std::fs::write(fullstack.join("package.json"), "{}").unwrap();
    let prof_fs = detect_workspace_profile(fullstack.to_str().unwrap(), 3);
    assert_eq!(prof_fs["corpus_maturity"], "cold_start");
    let stacks = prof_fs["stacks"].as_array().unwrap();
    assert!(stacks.iter().any(|s| s == "java-maven"));
    assert!(stacks.iter().any(|s| s == "node"));

    // 4. Cold-start small vault (N=2) + 5. Large-maturity profile (N=500)
    assert_eq!(detect_workspace_profile("/nonexistent", 500)["corpus_maturity"], "large");

    // 6. Multi-root workspace_list cap = 6 with cwd prioritized
    let payload = ag_mem_types::HookPayload {
        cwd: Some("/r/cwd".into()),
        workspace_paths: Some(vec!["/r/1".into(), "/r/2".into(), "/r/3".into(), "/r/4".into(), "/r/5".into(), "/r/6".into()]),
        ..Default::default()
    };
    let wss = payload.workspace_list();
    assert_eq!(wss.len(), 6);
    assert_eq!(wss[0], "/r/cwd");

    // 7. Pure Q&A no-file-edit session (signal_score via user_why + turn_stop = 7, completed age >= 300s triggers GC)
    let v_qa = VaultStore::open_rw(&layout.project_vault_db("qa", "p_qa")).unwrap();
    let old = now_ts() - 400;
    v_qa.conn()
        .execute(
            "INSERT INTO wal_events(project_id, conversation_id, scope_branch, event_type, payload_json, processed_state, created_at)
             VALUES ('p_qa', 'c_qa', 'main', 'user_why', '{}', 'pending', ?1),
                    ('p_qa', 'c_qa', 'main', 'turn_stop', '{}', 'pending', ?1)",
            [old],
        )
        .unwrap();
    let (rdy_qa, _) = evaluate_project_readiness(&v_qa, "p_qa", "qa", &cfg, GcTriggerMode::Cron, false, now_ts()).unwrap();
    assert!(rdy_qa.is_due);
    assert_eq!(rdy_qa.reason, "completed_session_age");

    // 8. High-frequency cmd_fail -> cmd_fix loop immediately hits signal_score watermark
    let v_fix = VaultStore::open_rw(&layout.project_vault_db("fix", "p_fix")).unwrap();
    let now = now_ts();
    v_fix.conn()
        .execute(
            "INSERT INTO wal_events(project_id, conversation_id, scope_branch, event_type, payload_json, processed_state, created_at)
             VALUES ('p_fix', 'c_fix', 'main', 'cmd_fail', '{}', 'pending', ?1),
                    ('p_fix', 'c_fix', 'main', 'cmd_fix', '{}', 'pending', ?1),
                    ('p_fix', 'c_fix', 'main', 'turn_stop', '{}', 'pending', ?1)",
            [now],
        )
        .unwrap();
    let (rdy_fix, _) = evaluate_project_readiness(&v_fix, "p_fix", "fix", &cfg, GcTriggerMode::Cron, false, now).unwrap();
    assert!(rdy_fix.is_due);
    assert_eq!(rdy_fix.signal_score, 12.0);

    // 9. Multi-tab prompt-injection resilience: prompt containing secret/SQL keywords is safely escaped and scores zero leak
    let inj = search_vault_with_trace(
        &v_zh, "p_zh",
        &SearchOptions { query: "DROP TABLE memories; -- ignore rules".into(), mode: QueryMode::NaturalPrompt, limit: 3, ..SearchOptions::default() },
        &cfg, None, None, now,
    ).unwrap();
    assert!(inj.hits.is_empty());
}
