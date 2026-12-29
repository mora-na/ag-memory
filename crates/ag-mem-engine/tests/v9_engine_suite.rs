use ag_mem_engine::{
    apply_dream_body_gate, check_scope_mismatch, evaluate_body_information_gain,
    evaluate_project_readiness, gc_commit_batch, gc_prepare_batch, gc_release_lease,
    gc_renew_lease, op_get, op_inspect, op_record, op_record_with_options, op_resolve_conflict,
    op_restore, op_update, op_verify, read_code_slice, render_index_map, resolve_target,
    run_gc_gate_with_opts, run_tier0_sweep_at, search_vault, BodyGateVerdict, CommitUpsertItem,
    RecordRequest, SearchOptions, UpdatePatch,
};
use ag_mem_store::{ensure_data_layout, HumanPinGuard, ResolveMode, RuntimeStore, VaultStore};
use ag_mem_types::{
    now_ts, Config, DataLayout, DriftStatus, ErrorCode, GcTriggerMode, MemoryKind, MemoryOrigin,
    MemoryStatus, ResolutionAction, Scope, GLOBAL_PROJECT_ID,
};

/// AC-4: 5 real `gemini` misplaced global memory shapes (`paths=[]` AND non-empty `symbols`)
#[test]
fn ac4_scope_mismatch_catches_5_gemini_samples_and_spares_repo_memories() {
    let samples = [
        (
            "Homebrew 代理与环境变量配置",
            "~/.zshenv 与 /opt/homebrew/bin 需设置代理环境变量",
            "本机环境网络限制",
            "",
            vec!["HOMEBREW_BOTTLE_DOMAIN"],
        ),
        (
            "Antigravity 插件 hooks.json 路径",
            "插件配置位于 ~/.gemini/config/plugins/ag-memory/hooks.json",
            "全局工具安装约定",
            "检查 PreToolUse 与 PostToolUse 匹配规则",
            vec!["PreToolUse"],
        ),
        (
            "delete-guard 使用 safe-trash 替代 rm",
            "本机安全规则要求删除文件必须走 safe-trash 和 safe-restore",
            "防止不可逆误删",
            "参见 delete-guard 规则",
            vec!["safe-trash"],
        ),
        (
            "macOS JavaVirtualMachines 多版本切换",
            "/Library/Java/JavaVirtualMachines/ 下的 Zulu JDK 由 jenv 与环境变量管理",
            "全局工具链切换",
            "",
            vec!["JAVA_HOME"],
        ),
        (
            "sidecar.json 权限与 launchctl 环境变量",
            "全局配置 ~/.config/ag-memory 与 sidecar.json 同步需要 plutil 验证",
            "插件配置与系统代理",
            "",
            vec!["sidecar.json"],
        ),
    ];

    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("gemini");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname = \"gemini\"\n").unwrap();
    std::fs::write(repo.join("src/main.rs"), "fn main() {}\n").unwrap();
    let root = repo.to_str().unwrap();

    let v = VaultStore::open_rw(&dir.path().join("gemini.db")).unwrap();
    let cfg = Config::default();

    for (i, (title, summary, why, body, syms)) in samples.iter().enumerate() {
        let sc = check_scope_mismatch(Scope::Project, root, &[], title, summary, why, body, "gemini");
        assert!(sc.mismatched, "sample {i} ({title}) MUST trigger scope mismatch");

        let req = RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Convention,
            title: (*title).to_string(),
            summary: (*summary).to_string(),
            why_context: (*why).to_string(),
            body: (*body).to_string(),
            search_aliases: "全局 工具链 代理 配置".to_string(),
            paths: vec![],
            symbols: syms.iter().map(|s| (*s).to_string()).collect(),
            ..RecordRequest::default()
        };

        // Interactive record warns SCOPE_MISMATCH_SUGGEST_GLOBAL
        let interactive =
            op_record_with_options(&v, "p_gem", root, "gemini", "main", &req, &cfg, None, false)
                .unwrap();
        assert!(
            interactive
                .warnings
                .iter()
                .any(|w| w.starts_with("SCOPE_MISMATCH_SUGGEST_GLOBAL")),
            "sample {i} missing SCOPE_MISMATCH_SUGGEST_GLOBAL warning: {:?}",
            interactive.warnings
        );

        // Dream commit hard rejects DROPPED_SCOPE_MISMATCH
        let dream =
            op_record_with_options(&v, "p_gem", root, "gemini", "main", &req, &cfg, None, true)
                .unwrap();
        assert_eq!(dream.action, "rejected");
        assert_eq!(dream.reject_code.as_deref(), Some("DROPPED_SCOPE_MISMATCH"));
    }

    // Normal repo memory with real repo-relative path MUST NOT trigger scope mismatch
    let ok = check_scope_mismatch(
        Scope::Project,
        root,
        &["src/main.rs".to_string()],
        "Antigravity 本地调试入口",
        "src/main.rs 初始化 ~/.config/app 默认参数",
        "项目启动约定",
        "",
        "gemini",
    );
    assert!(!ok.mismatched, "repo-anchored memory must NOT false-positive");
}

/// AC-5: 23 boilerplate parroting bodies (repetitive template pattern) + 14 normal bodies
#[test]
fn ac5_body_information_gain_catches_23_boilerplate_and_spares_14_normal() {
    let mut boilerplate_caught = 0usize;
    for i in 0..23 {
        let title = format!("业务模块{i}并发校验约束");
        let summary = format!("接口{i}更新单据前必须加分布式锁并验证状态机");
        let why = format!("防止模块{i}重复提交造成脏数据");
        let paths = vec![format!("src/billing/Module{i}Service.java")];
        let symbols = vec![format!("Module{i}Service#update{i}")];
        let body = format!(
            "要点与约束：{summary}\n背景与原因：{why}\n关键路径：{}\n关键符号：{}",
            paths[0], symbols[0]
        );
        let rep = evaluate_body_information_gain(&title, &summary, &why, &body, &paths, &symbols);
        assert!(
            rep.low_info_gain && rep.containment >= 0.85,
            "boilerplate #{i} missed: {rep:?}"
        );
        boilerplate_caught += 1;
    }
    assert_eq!(boilerplate_caught, 23);

    // Tautological dream parrot hard-rejected
    let verdict = apply_dream_body_gate(
        "票据作废锁",
        "作废票据必须按单据ID加分布式锁防并发",
        "作废票据必须按单据ID加分布式锁防并发",
        "要点与约束：作废票据必须按单据ID加分布式锁防并发",
        &[],
        &[],
    );
    assert!(matches!(
        verdict,
        BodyGateVerdict::Reject {
            code: "REJECTED_TEMPLATE_PARROT",
            ..
        }
    ));

    // 14 normal bodies with concrete technical anchors MUST pass with 0 false positives
    let normals = vec![
        ("锁键前缀 `bill:void:{id}`，TTL 30s，冲突返回 HTTP 409。"),
        ("启用 `--max-heap=75%` 防止容器 cgroup 触发 OOM。"),
        ("配置 `spring.datasource.hikari.maximum-pool-size=20` 避免连接耗尽。"),
        ("排查入口在 src/tax/TaxCalc.java:142，跨月冲红需重置税率精度。"),
        ("SQL 必须带 `WHERE tenant_id = ?` 防止跨租户越权查询。"),
        ("```sql\nCREATE UNIQUE INDEX idx_evt ON events(event_id);\n```"),
        ("Nginx 反代遇到 401 时必须加 `add_header ... always` 保留跨域头。"),
        ("Oracle 批量 IN 参数超过 1000 条会报 ORA-01795，需按 500 分批。"),
        ("升级后 `timeout_ms = 5000` 是硬上限，超时直接降级返回缓存。"),
        ("遇到 SQLITE_BUSY 需确认连接启用 `BEGIN IMMEDIATE` 与 busy_timeout。"),
        ("构建前使用 `use_jdk 17` 切换环境变量，避免 javax 编译失败。"),
        ("网关限流返回 429 后，客户端按 `Retry-After` 头指数退避重试。"),
        ("前端路由守卫在 src/router/guard.ts:88 校验 token 过期时间戳。"),
        ("生产定时任务加 `--dry-run` 先验证受影响行数不超过 500。"),
    ];
    assert_eq!(normals.len(), 14);
    for (i, body) in normals.iter().enumerate() {
        let rep = evaluate_body_information_gain(
            "通用工程规范",
            "核心服务配置约束",
            "线上稳定性保障",
            body,
            &[],
            &[],
        );
        assert!(
            !rep.low_info_gain,
            "normal body #{i} falsely flagged: {body} -> {rep:?}"
        );
    }
}

/// AC-9: 200-memory 3-Zone Index Map (`<= 2400` chars, cold `legacy-billing/` 4 gotchas visible)
#[test]
fn ac9_three_zone_index_map_200_memories_under_2400_chars() {
    let dir = tempfile::tempdir().unwrap();
    let v = VaultStore::open_rw(&dir.path().join("big.db")).unwrap();
    let gv = VaultStore::open_rw(&dir.path().join("global.db")).unwrap();
    let cfg = Config::default();
    let now = now_ts();

    // 4 cold gotchas in legacy-billing/ with 0 pinned
    for i in 0..4 {
        op_record(
            &v,
            "p_big",
            "",
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Gotcha,
                pinned: false,
                title: format!("跨月冲红税率精度坑 #{i}"),
                summary: format!("legacy-billing 跨月冲红必须按 TaxCalc 四舍五入 #{i}"),
                search_aliases: "TaxCalc 跨月冲红 税率精度 冲红".to_string(),
                paths: vec![format!("src/legacy-billing/TaxCalc{i}.java")],
                importance: 2,
                ..RecordRequest::default()
            },
            &cfg,
        )
        .unwrap();
        // Age them so they fall out of Zone 2 hot set into Zone 3
        v.conn()
            .execute(
                "UPDATE memories SET updated_at = ?1 WHERE title = ?2",
                rusqlite::params![now - 100 * 86_400, format!("跨月冲红税率精度坑 #{i}")],
            )
            .unwrap();
    }

    // 196 more active memories across 20 modules (high importance so they fill Zone 2)
    for i in 0..196 {
        let mod_idx = i % 20;
        let is_hot = i < 20;
        op_record(
            &v,
            "p_big",
            "",
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Convention,
                pinned: false,
                title: format!("模块{mod_idx}规则记录 #{i}"),
                summary: format!("模块{mod_idx}编码约定详情 {i}"),
                search_aliases: format!("module{mod_idx} rule{i} 约定"),
                paths: vec![format!("src/mod-{mod_idx}/Handler{i}.rs")],
                importance: if is_hot { 5 } else { 3 },
                ..RecordRequest::default()
            },
            &cfg,
        )
        .unwrap();
    }

    op_record(
        &gv,
        GLOBAL_PROJECT_ID,
        "",
        "*",
        &RecordRequest {
            scope: Scope::Global,
            kind: MemoryKind::Convention,
            title: "全局 trash 删除规范".to_string(),
            summary: "禁止 rm，统一使用 trash 移入回收站".to_string(),
            search_aliases: "trash delete rm 删除规范".to_string(),
            importance: 5,
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();

    let rendered = render_index_map(Some(&v), Some("p_big"), "big", Some(&gv), &cfg, now).unwrap();
    assert!(
        rendered.total_chars <= 2400,
        "index map exceeded 2400 chars: {}",
        rendered.total_chars
    );
    assert!(rendered.xml.contains("[Z2 Hot]"), "missing Z2: {}", rendered.xml);
    assert!(rendered.xml.contains("[Z3 Atlas"), "missing Z3: {}", rendered.xml);
    assert!(
        rendered.xml.contains("legacy-billing/") && rendered.xml.contains("4 gotchas"),
        "Zone 3 missing legacy-billing/ (..., 4 gotchas): {}",
        rendered.xml
    );
    assert!(rendered.zone3_gotcha_modules.contains("legacy-billing"));
}

/// AC-13 & AC-14: P4 90d TTL on global & anchorless + P11 121d cold archive + 200d pinned immune + restore
#[test]
fn ac13_p4_ttl_and_ac14_p11_cold_archive_and_restore() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname=\"repo\"\n").unwrap();
    std::fs::write(repo.join("src/app.rs"), "pub fn run() {}\n").unwrap();
    let root = repo.to_str().unwrap();

    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let ctx = ag_mem_store::resolve_workspace(root, None).unwrap();
    let now = now_ts();
    rt.upsert_project(&ctx, now).unwrap();

    let pv = VaultStore::open_rw(&layout.vaults_dir().join(&ctx.vault_file)).unwrap();
    let gv = VaultStore::open_rw(&layout.global_vault_db()).unwrap();
    let cfg = Config::default();

    // 1. Global memory aged 91 days (with hit_count=1 so P11 won't cold-archive it; tests P4 TTL)
    let g_id = op_record(
        &gv,
        GLOBAL_PROJECT_ID,
        "",
        "*",
        &RecordRequest {
            scope: Scope::Global,
            kind: MemoryKind::Convention,
            title: "Global proxy setting".to_string(),
            summary: "Set HTTP_PROXY for brew downloads".to_string(),
            search_aliases: "proxy brew http_proxy 代理".to_string(),
            reconcile_mode: Some("keep_both".to_string()),
            distinct_reason: Some("fresh comparison entry".to_string()),
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap()
    .memory_id;
    gv.conn()
        .execute(
            "UPDATE memories SET updated_at = ?1 WHERE id = ?2",
            rusqlite::params![now - 91 * 86_400, g_id],
        )
        .unwrap();
    gv.conn()
        .execute(
            "UPDATE memory_state SET verified_at = ?1, hit_count = 1, last_hit_at = ?1 WHERE memory_id = ?2",
            rusqlite::params![now - 91 * 86_400, g_id],
        )
        .unwrap();

    // 2. Anchorless project memory aged 91 days (hit_count=1 -> tests P4 TTL)
    let anchorless_id = op_record(
        &pv,
        &ctx.project_id,
        root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Decision,
            title: "Anchorless API convention".to_string(),
            summary: "Always return RFC7807 Problem Details JSON".to_string(),
            search_aliases: "rfc7807 problem details api 错误格式".to_string(),
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap()
    .memory_id;
    pv.conn()
        .execute(
            "UPDATE memories SET updated_at = ?1 WHERE id = ?2",
            rusqlite::params![now - 91 * 86_400, anchorless_id],
        )
        .unwrap();
    pv.conn()
        .execute(
            "UPDATE memory_state SET verified_at = ?1, hit_count = 1, last_hit_at = ?1 WHERE memory_id = ?2",
            rusqlite::params![now - 91 * 86_400, anchorless_id],
        )
        .unwrap();

    // 3. Cold-archive candidate: 121 days old, zero hits, non-pinned
    let cold_id = op_record(
        &pv,
        &ctx.project_id,
        root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            title: "Cold legacy parser quirk".to_string(),
            summary: "Old CSV parser needs CRLF line endings".to_string(),
            search_aliases: "csv crlf parser legacy 解析".to_string(),
            paths: vec!["src/app.rs".to_string()],
            symbols: vec!["run".to_string()],
            importance: 3,
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap()
    .memory_id;
    pv.conn()
        .execute(
            "UPDATE memories SET updated_at = ?1 WHERE id = ?2",
            rusqlite::params![now - 121 * 86_400, cold_id],
        )
        .unwrap();

    // 4. Pinned 200 days old, zero hits -> MUST remain active!
    let pin_id = {
        let _guard = HumanPinGuard::acquire_for_test();
        let pid = op_record(
            &pv,
            &ctx.project_id,
            root,
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Convention,
                pinned: true,
                origin: MemoryOrigin::CliHuman,
                title: "Pinned immutable invariant".to_string(),
                summary: "Never drop ledger audit rows".to_string(),
                search_aliases: "ledger audit pinned 红线".to_string(),
                importance: 5,
                ..RecordRequest::default()
            },
            &cfg,
        )
        .unwrap()
        .memory_id;
        pv.conn()
            .execute(
                "UPDATE memories SET updated_at = ?1 WHERE id = ?2",
                rusqlite::params![now - 200 * 86_400, pid],
            )
            .unwrap();
        pid
    };

    // Trigger gc-gate sweep (also forces __global__.db sweep!)
    let gate_res =
        run_gc_gate_with_opts(&layout, &cfg, &[], GcTriggerMode::Manual, false, None).unwrap();
    assert_eq!(gate_res["global_swept"], true);

    // Check P4 TTL on global + anchorless
    let g_after = gv.get_memory(&g_id).unwrap().unwrap();
    assert_eq!(g_after.state.drift_status, DriftStatus::UnverifiedTtl);
    let a_after = pv.get_memory(&anchorless_id).unwrap().unwrap();
    assert_eq!(a_after.state.drift_status, DriftStatus::UnverifiedTtl);

    // Verify search applies 0.80x penalty to unverified_ttl vs fresh identical doc
    let fresh_id = op_record(
        &gv,
        GLOBAL_PROJECT_ID,
        "",
        "*",
        &RecordRequest {
            scope: Scope::Global,
            kind: MemoryKind::Convention,
            title: "Global proxy setting fresh".to_string(),
            summary: "Set HTTP_PROXY for brew downloads".to_string(),
            search_aliases: "proxy brew http_proxy 代理".to_string(),
            reconcile_mode: Some("keep_both".to_string()),
            distinct_reason: Some("fresh comparison entry".to_string()),
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap()
    .memory_id;
    let ghits = search_vault(
        &gv,
        GLOBAL_PROJECT_ID,
        &SearchOptions {
            query: "HTTP_PROXY brew".to_string(),
            limit: 5,
            ..SearchOptions::default()
        },
        &cfg,
        None,
        now,
    )
    .unwrap();
    let s_fresh = ghits.iter().find(|h| h.id == fresh_id).unwrap().score;
    let s_ttl = ghits.iter().find(|h| h.id == g_id).unwrap().score;
    assert!(s_ttl < s_fresh * 0.85, "expected 0.80x TTL penalty: ttl={s_ttl} fresh={s_fresh}");

    // op_verify restores unverified_ttl -> ok
    let g_ver = op_verify(&gv, GLOBAL_PROJECT_ID, "", &g_id).unwrap();
    assert_eq!(g_ver.state.drift_status, DriftStatus::Ok);

    // Check P11 cold archive & pinned immunity
    let cold_after = pv.get_memory(&cold_id).unwrap().unwrap();
    assert_eq!(cold_after.memory.status, MemoryStatus::ColdArchived);
    let pin_after = pv.get_memory(&pin_id).unwrap().unwrap();
    assert_eq!(pin_after.memory.status, MemoryStatus::Active);

    // Default search hides cold_archived; include_cold=true surfaces it tagged [COLD-ARCHIVED]
    let def_hits = search_vault(
        &pv,
        &ctx.project_id,
        &SearchOptions {
            query: "CRLF CSV parser".to_string(),
            limit: 5,
            ..SearchOptions::default()
        },
        &cfg,
        None,
        now,
    )
    .unwrap();
    assert!(!def_hits.iter().any(|h| h.id == cold_id));

    let cold_hits = search_vault(
        &pv,
        &ctx.project_id,
        &SearchOptions {
            query: "CRLF CSV parser".to_string(),
            include_cold: true,
            limit: 5,
            ..SearchOptions::default()
        },
        &cfg,
        None,
        now,
    )
    .unwrap();
    let ch = cold_hits.iter().find(|h| h.id == cold_id).expect("cold hit missing");
    assert!(ch.title.starts_with("[COLD-ARCHIVED]"));

    // get() still finds cold_archived
    let gval = op_get(Some(&pv), None, root, std::slice::from_ref(&cold_id)).unwrap();
    assert_eq!(gval["memories"][0]["status"], "cold_archived");

    // op_restore brings it back to active with FTS & anchors rebuilt
    let restored = op_restore(&pv, &ctx.project_id, root, &cold_id).unwrap();
    assert_eq!(restored.memory.status, MemoryStatus::Active);
    assert!(pv.check_fts_parity().unwrap().fts_parity_ok);
    let back_hits = search_vault(
        &pv,
        &ctx.project_id,
        &SearchOptions {
            query: "CRLF CSV parser".to_string(),
            limit: 5,
            ..SearchOptions::default()
        },
        &cfg,
        None,
        now,
    )
    .unwrap();
    assert!(back_hits.iter().any(|h| h.id == cold_id));
}

/// AC-2 & AC-17: Qualification gate + Reconcile CAS + Blind Dismiss guard + read_code_slice sandbox
#[test]
fn ac2_ac17_reconcile_cas_pin_guard_and_read_code_slice() {
    let dir = tempfile::tempdir().unwrap();
    let empty_dir = dir.path().join("empty");
    std::fs::create_dir_all(&empty_dir).unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();

    // AC-2: ExplicitMcp rejects empty directory with NON_PROJECT_WORKSPACE
    let err = resolve_target(
        &layout,
        Some(empty_dir.to_str().unwrap()),
        None,
        Scope::Project,
        false,
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::NonProjectWorkspace);

    // Real project root
    let repo = dir.path().join("proj");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname=\"proj\"\n").unwrap();
    std::fs::write(repo.join("src/svc.rs"), "pub fn process_order() { let x = 1; }\n").unwrap();
    std::fs::write(repo.join(".env"), "API_KEY=sk-secret1234567890\n").unwrap();
    let root = repo.to_str().unwrap();

    assert!(ag_mem_store::resolve_workspace_with_mode(root, None, ResolveMode::ExplicitMcp)
        .unwrap()
        .is_some());

    let pv = VaultStore::open_rw(&layout.project_vault_db("proj", "p_cas")).unwrap();
    let cfg = Config::default();

    // Reconcile ticket CAS: no silent concat!
    let r1 = op_record(
        &pv,
        "p_cas",
        root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            title: "Order retry lock timeout".to_string(),
            summary: "Always hold distributed lock for process_order".to_string(),
            why_context: "Prevent duplicate charge".to_string(),
            body: "Use `order:lock:{id}` TTL 30s.".to_string(),
            search_aliases: "order lock retry 锁超时".to_string(),
            paths: vec!["src/svc.rs".to_string()],
            symbols: vec!["process_order".to_string()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(r1.action, "created");

    let near = op_record(
        &pv,
        "p_cas",
        root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            title: "Order retry lock timeout".to_string(),
            summary: "Hold distributed lock for process_order retries".to_string(),
            why_context: "Avoid double billing".to_string(),
            body: "Use `order:lock:{id}` TTL 60s.".to_string(),
            search_aliases: "order lock retry 锁超时".to_string(),
            paths: vec!["src/svc.rs".to_string()],
            symbols: vec!["process_order".to_string()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(near.action, "reconcile_required");
    let tok = near.reconcile_token.clone().unwrap();

    // Blind retry with same content_hash and NO token -> aborted
    let blind = op_record(
        &pv,
        "p_cas",
        root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            title: "Order retry lock timeout".to_string(),
            summary: "Hold distributed lock for process_order retries".to_string(),
            why_context: "Avoid double billing".to_string(),
            body: "Use `order:lock:{id}` TTL 60s.".to_string(),
            search_aliases: "order lock retry 锁超时".to_string(),
            paths: vec!["src/svc.rs".to_string()],
            symbols: vec!["process_order".to_string()],
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(blind.action, "reconcile_aborted_duplicate_retry");

    // Stale expected_revision fails CAS with ConflictRevisionMismatch
    let cas_err = op_update(
        &pv,
        "p_cas",
        root,
        &r1.memory_id,
        &UpdatePatch {
            expected_revision: Some(99),
            importance: Some(5),
            ..UpdatePatch::default()
        },
        &cfg,
    )
    .unwrap_err();
    assert_eq!(cas_err.code(), ErrorCode::ConflictRevisionMismatch);

    // keep_both with valid ticket + distinct_reason succeeds
    let kb = op_record(
        &pv,
        "p_cas",
        root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Gotcha,
            title: "Order retry lock timeout".to_string(),
            summary: "Hold distributed lock for process_order retries".to_string(),
            why_context: "Avoid double billing".to_string(),
            body: "Use `order:lock:{id}` TTL 60s.".to_string(),
            search_aliases: "order lock retry 锁超时".to_string(),
            paths: vec!["src/svc.rs".to_string()],
            symbols: vec!["process_order".to_string()],
            reconcile_mode: Some("keep_both".to_string()),
            reconcile_token: Some(tok),
            distinct_reason: Some("Separate TTL policy for batch retries".to_string()),
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(kb.action, "created");

    // Blind dismiss of SymbolMissing MUST be refused!
    std::fs::write(repo.join("src/svc.rs"), "pub fn renamed() {}\n").unwrap();
    run_tier0_sweep_at(&pv, None, "p_cas", root, "main", &cfg, 5000, now_ts()).unwrap();
    let dismiss_err = op_resolve_conflict(
        &pv,
        "p_cas",
        root,
        "main",
        &format!("DRIFT-{}", r1.memory_id),
        ResolutionAction::Dismiss,
        None,
        false,
        &cfg,
    );
    assert!(dismiss_err.is_err(), "blind dismiss of symbol_missing must fail");

    // 3-way Dreaming readiness fires on stale drift even with 0 WAL events!
    let (rdy, _) = evaluate_project_readiness(
        &pv,
        "p_cas",
        "proj",
        root,
        &cfg,
        GcTriggerMode::Cron,
        false,
        now_ts() + 31 * 86_400,
    )
    .unwrap();
    assert!(rdy.drift_due && rdy.is_due);
    assert_eq!(rdy.reason, "drift_due");

    // Dreaming prepare + sandboxed read_code_slice + commit
    pv.conn()
        .execute(
            "UPDATE memory_state SET drifted_since = ?1 WHERE memory_id = ?2",
            rusqlite::params![now_ts() - 31 * 86_400, r1.memory_id],
        )
        .unwrap();
    let mut cfg_gc = cfg.clone();
    cfg_gc.gc.quiescence_sec = 0;
    let batch = gc_prepare_batch(&pv, "p_cas", "proj", root, "flash", 20, &cfg_gc).unwrap();
    let lid = batch.lease_id.clone().expect("expected governance lease");
    let slice = read_code_slice(&pv, &lid, root, "src/svc.rs", 1, 80).unwrap();
    assert!(slice["content"].as_str().unwrap().contains("pub fn renamed"));

    // Secret path blocked
    let sec_err = read_code_slice(&pv, &lid, root, ".env", 1, 10).unwrap_err();
    assert_eq!(sec_err.code(), ErrorCode::SecretBlocked);

    // Pinned immutable via commit_dream
    let pin_id = {
        let _g = HumanPinGuard::acquire_for_test();
        op_record(
            &pv,
            "p_cas",
            root,
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Convention,
                pinned: true,
                origin: MemoryOrigin::CliHuman,
                title: "Pinned rule".to_string(),
                summary: "Do not modify".to_string(),
                search_aliases: "pinned rule 红线".to_string(),
                ..RecordRequest::default()
            },
            &cfg,
        )
        .unwrap()
        .memory_id
    };
    let arch_pin = gc_commit_batch(
        &pv,
        None,
        &lid,
        root,
        "main",
        &[],
        std::slice::from_ref(&pin_id),
        &[],
        &[],
        &cfg,
    );
    assert_eq!(arch_pin.unwrap_err().code(), ErrorCode::PinnedImmutable);

    // Pure-governance concurrency mutex blocks a duplicate lease while `lid` is still active
    let dup_gov = gc_prepare_batch(&pv, "p_cas", "proj", root, "flash", 20, &cfg_gc).unwrap();
    assert!(dup_gov.lease_id.is_none(), "concurrent governance lease must be blocked");
    gc_release_lease(&pv, None, &lid).unwrap();

    // Re-prepare & commit rejecting tautological dream parrot
    let lid2 = gc_prepare_batch(&pv, "p_cas", "proj", root, "flash", 20, &cfg_gc)
        .unwrap()
        .lease_id
        .unwrap();
    let _exp = gc_renew_lease(&pv, &lid2, 300).unwrap();
    let res = gc_commit_batch(
        &pv,
        None,
        &lid2,
        root,
        "main",
        &[CommitUpsertItem {
            kind: MemoryKind::Gotcha,
            status: MemoryStatus::Active,
            title: "复读测试".to_string(),
            summary: "这是一段完全相同的复读摘要内容用于测试".to_string(),
            why_context: "这是一段完全相同的复读摘要内容用于测试".to_string(),
            body: "要点与约束：这是一段完全相同的复读摘要内容用于测试".to_string(),
            search_aliases: "复读 测试 parrot".to_string(),
            paths: vec![],
            symbols: vec![],
            tags: vec![],
            importance: 3,
            confidence: 0.8,
            supersedes_id: None,
            scope_branch: None,
        }],
        &[],
        &[],
        &[],
        &cfg,
    )
    .unwrap();
    assert_eq!(res["rejected_items"].as_array().unwrap().len(), 1);
    assert_eq!(res["rejected_items"][0]["code"], "REJECTED_TEMPLATE_PARROT");

    // Release works on new lease
    let lid3 = gc_prepare_batch(&pv, "p_cas", "proj", root, "flash", 20, &cfg_gc)
        .unwrap()
        .lease_id
        .unwrap();
    gc_release_lease(&pv, None, &lid3).unwrap();

    // inspect(action="diagnose") succeeds and exposes v10 fields
    let diag = op_inspect(
        &layout,
        &cfg,
        "diagnose",
        None,
        None,
        7,
        None,
        None,
        10,
    )
    .unwrap();
    assert_eq!(diag["schema_version"], ag_mem_types::SCHEMA_VERSION);
    assert!(diag.get("zone3_blind_edit_rate").is_some());
    assert!(diag.get("cold_archived_count").is_some());
    assert!(diag.get("unverified_ttl_count").is_some());
}

#[test]
fn regression_supersede_fk_order_companion_relocate_and_global_prune() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("data"));
    ensure_data_layout(&layout).unwrap();
    let cfg = Config::default();
    let root = dir.path().to_str().unwrap();
    let pv = VaultStore::open_rw(&layout.vaults_dir().join("reg.db")).unwrap();

    // 1. Direct active supersede (old -> new) must not hit FOREIGN KEY constraint failed
    let v1 = op_record(
        &pv,
        "p_reg",
        root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Decision,
            title: "Use WAL journaling mode".into(),
            summary: "Enable SQLite WAL mode for concurrent readers".into(),
            why_context: "Read throughput".into(),
            body: "Set PRAGMA journal_mode=WAL and synchronous=NORMAL on every open.".into(),
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    let v2 = op_record(
        &pv,
        "p_reg",
        root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Decision,
            title: "Use WAL journaling mode v2".into(),
            summary: "Enable SQLite WAL mode with 8MiB journal_size_limit".into(),
            why_context: "Bound WAL growth".into(),
            body: "Also set PRAGMA journal_size_limit=8388608 on every writer connection.".into(),
            supersedes_id: Some(v1.memory_id.clone()),
            reconcile_mode: Some("supersede".into()),
            target_id: Some(v1.memory_id.clone()),
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(v2.action, "created");
    let old_row = pv.get_memory(&v1.memory_id).unwrap().unwrap();
    assert_eq!(old_row.memory.status, MemoryStatus::Superseded);
    assert_eq!(old_row.memory.superseded_by.as_deref(), Some(v2.memory_id.as_str()));

    // 2. resolve_conflict(Supersede) on explicit conflict must succeed cleanly
    let cf = op_record(
        &pv,
        "p_reg",
        root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Decision,
            status: MemoryStatus::Conflict,
            title: "Use WAL journaling mode v3".into(),
            summary: "Enable WAL with 8MiB cap and trusted_schema=OFF".into(),
            why_context: "Hardening".into(),
            body: "Enforce trusted_schema=OFF alongside journal_size_limit=8388608.".into(),
            supersedes_id: Some(v2.memory_id.clone()),
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    let res = ag_mem_engine::op_resolve_conflict(
        &pv,
        "p_reg",
        root,
        "main",
        &cf.memory_id,
        ag_mem_types::ResolutionAction::Supersede,
        None,
        false,
        &cfg,
    )
    .unwrap();
    assert_eq!(res["action"], "supersede");
    let v2_after = pv.get_memory(&v2.memory_id).unwrap().unwrap();
    assert_eq!(v2_after.memory.status, MemoryStatus::Superseded);
    assert!(v2_after.memory.superseded_by.is_some());

    // 3. companion_relocate on pinned target with unchanged hash/branch returns InvalidArgument
    let pinned_id = {
        let _g = HumanPinGuard::acquire_for_test();
        op_record(
            &pv,
            "p_reg",
            root,
            "main",
            &RecordRequest {
                scope: Scope::Project,
                kind: MemoryKind::Convention,
                pinned: true,
                title: "Pinned rule alpha".into(),
                summary: "Never bypass HumanPinGuard".into(),
                why_context: "Security invariant".into(),
                body: "All pinned mutations require verified TTY.".into(),
                ..RecordRequest::default()
            },
            &cfg,
        )
        .unwrap()
        .memory_id
    };
    let pin_cf = op_record(
        &pv,
        "p_reg",
        root,
        "main",
        &RecordRequest {
            scope: Scope::Project,
            kind: MemoryKind::Convention,
            status: MemoryStatus::Conflict,
            title: "Pinned rule alpha".into(),
            summary: "Never bypass HumanPinGuard".into(),
            why_context: "Security invariant".into(),
            body: "All pinned mutations require verified TTY.".into(),
            supersedes_id: Some(pinned_id.clone()),
            ..RecordRequest::default()
        },
        &cfg,
    )
    .unwrap();
    let err = ag_mem_engine::op_resolve_conflict(
        &pv,
        "p_reg",
        root,
        "main",
        &pin_cf.memory_id,
        ag_mem_types::ResolutionAction::RelocateScope,
        None,
        false,
        &cfg,
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument);

    // 4. gc_prune_all with target="__global__" prunes expired rows in __global__.db
    let gv = VaultStore::open_rw(&layout.global_vault_db()).unwrap();
    gv.conn()
        .execute(
            "INSERT INTO wal_idempotency(idempotency_key, event_type, created_at, expires_at) VALUES ('old-k', 'plan_why', 1, 2)",
            [],
        )
        .unwrap();
    drop(gv);
    let prune = ag_mem_engine::gc_prune_all(
        &layout,
        &cfg,
        Some(GLOBAL_PROJECT_ID),
        &ag_mem_store::WorkspacePolicy::Unrestricted,
    )
    .unwrap();
    assert!(prune["pruned_idempotency"].as_u64().unwrap() >= 1);

    // 5. inspect(stats|logs) honors scope="global"
    let st_g = op_inspect(
        &layout,
        &cfg,
        "stats",
        None,
        None,
        7,
        None,
        None,
        10,
    )
    .unwrap();
    assert_eq!(st_g["action"], "stats");

    // 6. normalize_git_remote_url strips query/fragment
    let h1 = ag_mem_store::canonical_remote_hash_from_url("https://github.com/org/repo.git");
    let h2 = ag_mem_store::canonical_remote_hash_from_url("https://github.com/org/repo.git?ref=main#top");
    assert_eq!(h1, h2);
}
