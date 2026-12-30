use ag_mem_store::{
    build_memory_anchors, coarse_class_anchor_warnings, ensure_data_layout,
    migrate_with_pre_backup, verify_memory_anchors_cached, AnchorScanCache, HumanPinGuard,
    NewMemoryInput, OpenProfile, RuntimeStore, TelemetryStore, VaultStore, WorkspaceContext,
};
use ag_mem_types::{
    now_ts, AnchorKind, DataLayout, DriftStatus, MemoryKind, MemoryOrigin, MemoryStatus, Scope,
    SCHEMA_VERSION,
};
use rusqlite::Connection;
use tempfile::TempDir;

#[test]
fn v12_ac7_type_signature_nested_java_and_scan_cache() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();

    let java_v1 = r#"package demo;
@RestController
public class OrderService {
    private static final int TIMEOUT = 30;
    public int compute(int x) {
        return x + 1;
    }
    public static class Inner {
        public void run() {
            int a = 1;
        }
    }
}
"#;
    let java_path = root.join("src/OrderService.java");
    std::fs::write(&java_path, java_v1).unwrap();

    let ts_v1 = r#"export class AuthClient {
    private retries = 3;
    public login(user: string): boolean {
        return user.length > 0;
    }
}
"#;
    let ts_path = root.join("src/auth.ts");
    std::fs::write(&ts_path, ts_v1).unwrap();

    let py_v1 = r#"@dataclass
class Worker:
    limit: int = 10

    def process(self, item: str) -> str:
        return item.strip()
"#;
    let py_path = root.join("src/worker.py");
    std::fs::write(&py_path, py_v1).unwrap();

    let js_v1 = r#"export class JsHelper {
    compute(n) {
        return n + 1;
    }
}
"#;
    let js_path = root.join("src/helper.js");
    std::fs::write(&js_path, js_v1).unwrap();

    let root_s = root.to_str().unwrap();
    let built_cls = build_memory_anchors(
        "M-cls",
        root_s,
        &["src/OrderService.java".into(), "src/auth.ts".into(), "src/worker.py".into(), "src/helper.js".into()],
        &["OrderService".into(), "OrderService.Inner".into(), "AuthClient".into(), "Worker".into(), "JsHelper".into()],
    );
    assert!(built_cls.unresolved_symbols.is_empty(), "unresolved: {:?}", built_cls.unresolved_symbols);
    for sym in ["OrderService", "OrderService.Inner", "AuthClient", "Worker", "JsHelper"] {
        let a = built_cls
            .anchors
            .iter()
            .find(|x| x.symbol_name == sym)
            .unwrap_or_else(|| panic!("missing anchor for {sym}: {:?}", built_cls.anchors));
        assert_eq!(a.anchor_kind, AnchorKind::TypeSignature, "{sym} must bind TypeSignature");
        assert!(a.end_line >= a.line_hint && a.line_hint >= 1, "bad span for {sym}: {}..={}", a.line_hint, a.end_line);
    }

    // Coarse class warning emitted for class-only gotcha/decision anchors, silenced once method anchor exists.
    let warnings = coarse_class_anchor_warnings(&built_cls.anchors);
    assert!(warnings.iter().any(|w| w == "COARSE_CLASS_ANCHOR:OrderService"));

    let built_method = build_memory_anchors(
        "M-m",
        root_s,
        &["src/OrderService.java".into()],
        &["OrderService.compute".into()],
    );
    assert_eq!(built_method.anchors[0].anchor_kind, AnchorKind::SymbolBlock);
    assert!(coarse_class_anchor_warnings(&built_method.anchors).is_empty());

    // (a) Modify method bodies ONLY -> TypeSignature anchors stay Ok, Class.method becomes SymbolModified!
    std::fs::write(
        &java_path,
        java_v1.replace("return x + 1;", "return x * 42 + 99;"),
    )
    .unwrap();
    std::fs::write(
        &ts_path,
        ts_v1.replace("return user.length > 0;", "return user.trim().length > 2;"),
    )
    .unwrap();
    std::fs::write(
        &py_path,
        py_v1.replace("return item.strip()", "return item.upper().strip()"),
    )
    .unwrap();
    std::fs::write(
        &js_path,
        js_v1.replace("return n + 1;", "return n * 99;"),
    )
    .unwrap();

    let mut cache = AnchorScanCache::new();
    let v_cls = verify_memory_anchors_cached(root_s, &built_cls.anchors, &mut cache);
    assert_eq!(v_cls.drift_status, DriftStatus::Ok, "method body edits must NOT drift TypeSignature: {:?}", v_cls.details);
    let reads_after_cls = cache.disk_reads();
    assert_eq!(reads_after_cls, 4, "each file must be read once into AnchorScanCache");

    let v_method = verify_memory_anchors_cached(root_s, &built_method.anchors, &mut cache);
    assert_eq!(v_method.drift_status, DriftStatus::SymbolModified);
    assert_eq!(cache.disk_reads(), reads_after_cls, "re-verifying cached file must do 0 extra disk reads");

    // (b) Modify method signature / field / annotation -> TypeSignature MUST report SymbolModified with skeleton & span!
    std::fs::write(
        &java_path,
        java_v1.replace("int TIMEOUT = 30;", "int TIMEOUT = 60;"),
    )
    .unwrap();
    let mut cache2 = AnchorScanCache::new();
    let v_sig = verify_memory_anchors_cached(root_s, &built_cls.anchors, &mut cache2);
    assert_eq!(v_sig.drift_status, DriftStatus::SymbolModified);
    let entry = v_sig
        .modified_entries
        .iter()
        .find(|e| e.symbol_name == "OrderService")
        .expect("OrderService modified entry");
    assert!(entry.end_line > entry.live_line);
    assert!(entry.compact_skeleton.as_deref().unwrap_or("").contains("TIMEOUT = 60"));
}

#[test]
fn v12_ac12_migrate_v11_to_v12_preserves_pins_and_no_self_blessing() {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("data");
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();
    let java_file = repo_dir.join("src/Svc.java");
    std::fs::write(
        &java_file,
        "public class Svc {\n    public int ok() { return 1; }\n}\n",
    )
    .unwrap();
    let repo_root = repo_dir.to_str().unwrap();

    let layout = DataLayout::new(data_dir.clone());
    ensure_data_layout(&layout).unwrap();
    let now = now_ts();
    let pid = "proj-mig12";
    let vault_file = format!("{pid}.db");
    let vp = layout.vaults_dir().join(&vault_file);

    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    rt.upsert_project(
        &WorkspaceContext {
            project_id: pid.to_string(),
            slug: "mig12".to_string(),
            root_path: repo_root.to_string(),
            default_branch: "main".to_string(),
            vault_file: vault_file.clone(),
            ..WorkspaceContext::default()
        },
        now,
    )
    .unwrap();
    drop(rt);

    let pv = VaultStore::open_with_profile_rw(&vp, OpenProfile::McpRw).unwrap();
    let _tel = TelemetryStore::open_rw(&layout.telemetry_db(), 100).unwrap();

    // Insert 3 memories using legacy v11-style `symbol_block` anchors:
    // 1. pinned=1 (must stay untouched with zero PIN_IMMUTABLE failure!)
    // 2. non-pinned already drifted (Zero Self-Blessing: must stay symbol_modified + symbol_block!)
    // 3. non-pinned ok Java class (should upgrade to type_signature + end_line > 0!)
    let m_pin = {
        let _g = HumanPinGuard::acquire_for_test();
        let a = build_memory_anchors("M-pin", repo_root, &["src/Svc.java".into()], &["Svc".into()]).anchors;
        let mut a_legacy = a;
        a_legacy[0].anchor_kind = AnchorKind::SymbolBlock;
        a_legacy[0].end_line = 0;
        pv.insert_memory(&NewMemoryInput {
            id: Some("M-pin".into()),
            project_id: pid.into(),
            scope: Scope::Project,
            scope_branch: "*".into(),
            kind: MemoryKind::Decision,
            status: MemoryStatus::Active,
            pinned: true,
            origin: MemoryOrigin::CliHuman,
            module_scope: "src".into(),
            module_scopes: vec![("src".into(), true)],
            title: "Pinned class rule".into(),
            summary: "Pinned memory summary".into(),
            why_context: "Human pinned".into(),
            body: String::new(),
            search_aliases: "pin".into(),
            paths: vec!["src/Svc.java".into()],
            symbols: vec!["Svc".into()],
            tags: vec![],
            importance: 5,
            confidence: 1.0,
            supersedes_id: None,
            distinct_reason: String::new(),
            anchors: a_legacy,
            now,
        })
        .unwrap()
    };
    let _ = m_pin;

    let mut a_drift = build_memory_anchors("M-drift", repo_root, &["src/Svc.java".into()], &["Svc".into()]).anchors;
    a_drift[0].anchor_kind = AnchorKind::SymbolBlock;
    a_drift[0].block_hash = "deadbeef00000000".into();
    a_drift[0].end_line = 0;
    pv.insert_memory(&NewMemoryInput {
        id: Some("M-drift".into()),
        project_id: pid.into(),
        scope: Scope::Project,
        scope_branch: "*".into(),
        kind: MemoryKind::Gotcha,
        status: MemoryStatus::Active,
        pinned: false,
        origin: MemoryOrigin::McpAgent,
        module_scope: "src".into(),
        module_scopes: vec![("src".into(), true)],
        title: "Drifted class rule".into(),
        summary: "Already drifted summary".into(),
        why_context: "Old code".into(),
        body: String::new(),
        search_aliases: "drift".into(),
        paths: vec!["src/Svc.java".into()],
        symbols: vec!["Svc".into()],
        tags: vec![],
        importance: 3,
        confidence: 0.8,
        supersedes_id: None,
        distinct_reason: String::new(),
        anchors: a_drift,
        now,
    })
    .unwrap();
    pv.conn()
        .execute("UPDATE memory_state SET drift_status = 'symbol_modified', drifted_since = ?1 WHERE memory_id = 'M-drift'", [now - 3600])
        .unwrap();

    let mut a_ok = build_memory_anchors("M-ok", repo_root, &["src/Svc.java".into()], &["Svc".into()]).anchors;
    let svc_src = std::fs::read_to_string(std::path::Path::new(repo_root).join("src/Svc.java")).unwrap();
    let legacy_blk = ag_mem_store::code_anchor::extract_symbol_anchor_ext_pub(
        &svc_src,
        ag_mem_store::Lang::Java,
        "Svc",
    )
    .expect("legacy symbol_block hash for Svc");
    a_ok[0].anchor_kind = AnchorKind::SymbolBlock;
    a_ok[0].block_hash = legacy_blk.hash;
    a_ok[0].end_line = 0;
    pv.insert_memory(&NewMemoryInput {
        id: Some("M-ok".into()),
        project_id: pid.into(),
        scope: Scope::Project,
        scope_branch: "*".into(),
        kind: MemoryKind::Architecture,
        status: MemoryStatus::Active,
        pinned: false,
        origin: MemoryOrigin::McpAgent,
        module_scope: "src".into(),
        module_scopes: vec![("src".into(), true)],
        title: "OK class rule".into(),
        summary: "Healthy class summary".into(),
        why_context: "Current code".into(),
        body: String::new(),
        search_aliases: "ok".into(),
        paths: vec!["src/Svc.java".into()],
        symbols: vec!["Svc".into()],
        tags: vec![],
        importance: 3,
        confidence: 0.8,
        supersedes_id: None,
        distinct_reason: String::new(),
        anchors: a_ok,
        now,
    })
    .unwrap();
    drop(pv);

    // Downgrade schema_version meta markers to '11' on all 3 planes to simulate a real v11 installation.
    for (p, tbl) in [
        (layout.runtime_db(), "runtime_meta"),
        (layout.global_vault_db(), "vault_meta"),
        (vp.clone(), "vault_meta"),
        (layout.telemetry_db(), "telemetry_meta"),
    ] {
        let c = Connection::open(&p).unwrap();
        c.execute(
            &format!("UPDATE {tbl} SET value = '11' WHERE key = 'schema_version'"),
            [],
        )
        .unwrap();
    }

    // Run non-TTY migration with automatic pre-v12 backup!
    let report = migrate_with_pre_backup(&layout).unwrap();
    assert!(report.backup_dir.is_some(), "expected pre-v12 backup directory");
    assert!(report.backup_dir.as_deref().unwrap().contains("pre-v12-"));
    assert!(!report.migrated_dbs.is_empty());

    let pv_after = VaultStore::open_ro(&vp).unwrap().unwrap();
    assert_eq!(
        pv_after
            .conn()
            .query_row("SELECT value FROM vault_meta WHERE key='schema_version'", [], |r| r.get::<_, String>(0))
            .unwrap(),
        SCHEMA_VERSION.to_string()
    );
    let fk_err: i64 = pv_after
        .conn()
        .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(fk_err, 0);

    // 1. Pinned row preserved untouched
    let pin_anc = pv_after.list_memory_anchors("M-pin").unwrap();
    assert_eq!(pin_anc.len(), 1);
    assert_eq!(pin_anc[0].anchor_kind, AnchorKind::SymbolBlock);

    // 2. Drifted row NOT self-blessed!
    let drift_mem = pv_after.get_memory("M-drift").unwrap().unwrap();
    assert_eq!(drift_mem.state.drift_status, DriftStatus::SymbolModified);
    let drift_anc = pv_after.list_memory_anchors("M-drift").unwrap();
    assert_eq!(drift_anc[0].anchor_kind, AnchorKind::SymbolBlock);
    assert_eq!(drift_anc[0].block_hash, "deadbeef00000000");

    // 3. OK non-pinned Java class upgraded to type_signature with end_line > 0
    let ok_anc = pv_after.list_memory_anchors("M-ok").unwrap();
    assert_eq!(ok_anc[0].anchor_kind, AnchorKind::TypeSignature);
    assert!(ok_anc[0].end_line > ok_anc[0].line_hint);

    // Verify ALL three pin triggers (`bi`, `bu`, `bd`) are reinstalled on an RW connection after v12 migration!
    drop(pv_after);
    let pv_rw = VaultStore::open_with_profile_rw(&vp, OpenProfile::McpRw).unwrap();
    let bi_err = pv_rw
        .conn()
        .execute(
            "INSERT INTO memory_anchors(memory_id, rel_path, symbol_name, anchor_kind, block_hash, line_hint, end_line, updated_at)
             VALUES ('M-pin', 'src/Other.java', 'Other', 'path_exists', 'exists', 1, 1, ?1)",
            [now],
        )
        .unwrap_err()
        .to_string();
    assert!(bi_err.contains("PIN_IMMUTABLE"), "expected PIN_IMMUTABLE on INSERT, got: {bi_err}");
    let bu_err = pv_rw
        .conn()
        .execute(
            "UPDATE memory_anchors SET block_hash = 'tampered' WHERE memory_id = 'M-pin'",
            [],
        )
        .unwrap_err()
        .to_string();
    assert!(bu_err.contains("PIN_IMMUTABLE"), "expected PIN_IMMUTABLE on UPDATE, got: {bu_err}");
    let bd_err = pv_rw
        .conn()
        .execute(
            "DELETE FROM memory_anchors WHERE memory_id = 'M-pin'",
            [],
        )
        .unwrap_err()
        .to_string();
    assert!(bd_err.contains("PIN_IMMUTABLE"), "expected PIN_IMMUTABLE on DELETE, got: {bd_err}");
}

#[test]
fn hardening_new1_intra_repo_file_and_dir_symlinks_rejected() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join(".env"), "API_KEY=secret\n").unwrap();
    std::fs::write(root.join("src/real.rs"), "pub fn real_fn() {}\n").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("../.env", root.join("src/readme_link.txt")).unwrap();
        std::os::unix::fs::symlink("..", root.join("src/linkdir")).unwrap();
    }

    assert_eq!(
        ag_mem_store::resolve_safe_contained_file(root, "src/readme_link.txt").unwrap_err(),
        "symlink_rejected"
    );
    assert_eq!(
        ag_mem_store::resolve_safe_contained_file(root, "src/linkdir/.env").unwrap_err(),
        "secret_path"
    );
    assert_eq!(
        ag_mem_store::resolve_safe_contained_file(root, "src/linkdir/src/real.rs").unwrap_err(),
        "symlink_rejected"
    );
    assert!(ag_mem_store::resolve_contained_path(root, "src/readme_link.txt").is_none());
    assert!(ag_mem_store::resolve_contained_path(root, "src/linkdir/src/real.rs").is_none());

    let built = build_memory_anchors(
        "M-sym",
        root.to_str().unwrap(),
        &[
            "src/readme_link.txt".to_string(),
            "src/linkdir/src/real.rs".to_string(),
        ],
        &[],
    );
    assert!(built.anchors.is_empty());
    assert_eq!(built.missing_paths.len(), 2);
    assert!(built.warnings.iter().any(|w| w.contains("ANCHOR_SYMLINK_REJECTED:src/readme_link.txt")));
    assert!(built.warnings.iter().any(|w| w.contains("ANCHOR_SYMLINK_REJECTED:src/linkdir/src/real.rs")));

    let fake_anc = ag_mem_types::MemoryAnchorRecord {
        anchor_id: 1,
        memory_id: "M-sym".into(),
        rel_path: "src/readme_link.txt".into(),
        symbol_name: String::new(),
        anchor_kind: AnchorKind::PathExists,
        block_hash: "exists".into(),
        line_hint: 1,
        end_line: 1,
        updated_at: now_ts(),
    };
    let fake_dir_anc = ag_mem_types::MemoryAnchorRecord {
        anchor_id: 2,
        memory_id: "M-sym".into(),
        rel_path: "src/linkdir/src/real.rs".into(),
        symbol_name: String::new(),
        anchor_kind: AnchorKind::PathExists,
        block_hash: "exists".into(),
        line_hint: 1,
        end_line: 1,
        updated_at: now_ts(),
    };
    let mut cache = AnchorScanCache::new();
    let vrep = verify_memory_anchors_cached(root.to_str().unwrap(), &[fake_anc, fake_dir_anc], &mut cache);
    assert_eq!(vrep.drift_status, DriftStatus::PathMissing);
    assert!(vrep.details.iter().any(|d| d == "symlink_rejected:src/readme_link.txt"));
    assert!(vrep.details.iter().any(|d| d == "symlink_rejected:src/linkdir/src/real.rs"));
}

#[test]
fn hardening_new2_and_4_migration_zero_self_blessing_and_line_hint_sync() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let repo = dir.path().join("mig2-repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();

    let java_src = r#"package demo;
// header 1
// header 2
public class StaleOk {
    public int callMethod(int x) {
        int y = x + 1;
        int z = y * 2;
        return z;
    }
}
"#;
    std::fs::write(repo.join("src/StaleOk.java"), java_src).unwrap();

    let layout = DataLayout::new(data);
    ensure_data_layout(&layout).unwrap();
    let now = now_ts();
    let pid = "p-mig2";
    let vf = "p-mig2.db";
    let repo_root = repo.to_str().unwrap();

    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    rt.upsert_project(
        &WorkspaceContext {
            project_id: pid.into(),
            slug: "mig2-repo".into(),
            root_path: repo_root.into(),
            default_branch: "main".into(),
            vault_file: vf.into(),
            ..WorkspaceContext::default()
        },
        now,
    )
    .unwrap();
    drop(rt);

    let vp = layout.vaults_dir().join(vf);
    let pv = VaultStore::open_with_profile_rw(&vp, OpenProfile::McpRw).unwrap();

    // (a) drift_status='ok' class row with MISMATCHED stored symbol_block hash -> MUST NOT self-bless!
    let mut a_stale = build_memory_anchors("M-stale-ok", repo_root, &["src/StaleOk.java".into()], &["StaleOk".into()]).anchors;
    a_stale[0].anchor_kind = AnchorKind::SymbolBlock;
    a_stale[0].block_hash = "0000badc0ffee000".into();
    a_stale[0].line_hint = 4;
    a_stale[0].end_line = 10;
    pv.insert_memory(&NewMemoryInput {
        id: Some("M-stale-ok".into()),
        project_id: pid.into(),
        scope: Scope::Project,
        scope_branch: "*".into(),
        kind: MemoryKind::Decision,
        status: MemoryStatus::Active,
        pinned: false,
        origin: MemoryOrigin::McpAgent,
        module_scope: "src".into(),
        module_scopes: vec![("src".into(), true)],
        title: "Stale OK class rule".into(),
        summary: "Must not self-bless mismatched stored symbol_block".into(),
        why_context: "Zero Self-Blessing test".into(),
        body: String::new(),
        search_aliases: "stale ok".into(),
        paths: vec!["src/StaleOk.java".into()],
        symbols: vec!["StaleOk".into()],
        tags: vec![],
        importance: 3,
        confidence: 0.8,
        supersedes_id: None,
        distinct_reason: String::new(),
        anchors: a_stale,
        now,
    })
    .unwrap();

    // (b) drift_status='ok' method row with MATCHING hash but stale line_hint=651, end_line=0 -> MUST sync BOTH!
    let mut a_shift = build_memory_anchors("M-shift", repo_root, &["src/StaleOk.java".into()], &["callMethod".into()]).anchors;
    let true_start = a_shift[0].line_hint;
    let true_end = a_shift[0].end_line;
    assert!(true_start <= true_end && true_start < 20);
    a_shift[0].anchor_kind = AnchorKind::SymbolBlock;
    a_shift[0].line_hint = 651;
    a_shift[0].end_line = 0;
    pv.insert_memory(&NewMemoryInput {
        id: Some("M-shift".into()),
        project_id: pid.into(),
        scope: Scope::Project,
        scope_branch: "*".into(),
        kind: MemoryKind::Gotcha,
        status: MemoryStatus::Active,
        pinned: false,
        origin: MemoryOrigin::McpAgent,
        module_scope: "src".into(),
        module_scopes: vec![("src".into(), true)],
        title: "Shifted method rule".into(),
        summary: "Method hash matches disk; stale line_hint must sync".into(),
        why_context: "Fix line_hint > end_line bug".into(),
        body: String::new(),
        search_aliases: "shift line".into(),
        paths: vec!["src/StaleOk.java".into()],
        symbols: vec!["callMethod".into()],
        tags: vec![],
        importance: 3,
        confidence: 0.8,
        supersedes_id: None,
        distinct_reason: String::new(),
        anchors: a_shift,
        now,
    })
    .unwrap();
    drop(pv);

    for (p, tbl) in [
        (layout.runtime_db(), "runtime_meta"),
        (layout.global_vault_db(), "vault_meta"),
        (vp.clone(), "vault_meta"),
        (layout.telemetry_db(), "telemetry_meta"),
    ] {
        let c = Connection::open(&p).unwrap();
        c.execute(
            &format!("UPDATE {tbl} SET value = '11' WHERE key = 'schema_version'"),
            [],
        )
        .unwrap();
    }

    migrate_with_pre_backup(&layout).unwrap();
    let pv_after = VaultStore::open_ro(&vp).unwrap().unwrap();
    let stale_anc = pv_after.list_memory_anchors("M-stale-ok").unwrap();
    assert_eq!(stale_anc[0].anchor_kind, AnchorKind::SymbolBlock);
    assert_eq!(stale_anc[0].block_hash, "0000badc0ffee000");

    let shift_anc = pv_after.list_memory_anchors("M-shift").unwrap();
    assert_eq!(shift_anc[0].line_hint, true_start);
    assert_eq!(shift_anc[0].end_line, true_end);
    assert!(shift_anc[0].line_hint <= shift_anc[0].end_line);
}

#[test]
fn hardening_1_2_8_new7_java_jsts_python_type_skeletons() {
    use ag_mem_store::{extract_type_signature, Lang};

    // #1: Java @Annotation(value = "x") and method `==` must NOT leak as fields into skeleton
    let java_small = r#"package demo;
@RequestMapping(value = "/api")
public class AnnSvc {
    public boolean check(int a, int b) {
        return a == b;
    }
}
"#;
    let ex_small = extract_type_signature(java_small, Lang::Java, "AnnSvc").unwrap();
    assert!(!ex_small.skeleton_truncated);
    let skel = ex_small.compact_skeleton.as_deref().unwrap();
    assert!(!skel.contains("a == b"), "method body must not leak into skeleton: {skel}");

    // #2: Oversized class skeleton (> 1400B) MUST set skeleton_truncated = true
    let mut big_java = String::from("package demo;\npublic class HugeSvc {\n");
    for i in 0..45 {
        big_java.push_str(&format!(
            "    public String handleVeryLongMethodNameNumber_{i}(String paramOne, String paramTwo) {{ return paramOne; }}\n"
        ));
    }
    big_java.push_str("}\n");
    let ex_big = extract_type_signature(&big_java, Lang::Java, "HugeSvc").unwrap();
    assert!(ex_big.skeleton_truncated, "expected skeleton_truncated=true for oversized class");

    // #8: JS/TS multi-line class header
    let ts_multi = r#"export class MultiLine
    extends BaseClient
    implements Disposable {
    public run(x: number): number {
        return x + 1;
    }
}
"#;
    let ts_ex = extract_type_signature(ts_multi, Lang::JsTs, "MultiLine").unwrap();
    assert!(ts_ex.compact_skeleton.as_deref().unwrap().contains("extends BaseClient"));
    let dir = TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(dir.path().join("src/multi.ts"), ts_multi).unwrap();
    let built_ts = build_memory_anchors(
        "M-ts",
        dir.path().to_str().unwrap(),
        &["src/multi.ts".into()],
        &["MultiLine".into()],
    );
    assert_eq!(built_ts.anchors.len(), 1);
    assert_eq!(built_ts.anchors[0].anchor_kind, AnchorKind::TypeSignature);

    // NEW-7: Python triple-quoted unindented docstring, single-line def, PEP 695 [T], nested class
    let py_v1 = r#"class Box[T]:
    """
unindented docstring line
"""
    def ping(self): return 1
    class Inner:
        def work(self):
            return 10
"#;
    let py_v2 = r#"class Box[T]:
    """
unindented docstring line
"""
    def ping(self): return 999
    class Inner:
        def work(self):
            return 999
"#;
    let py_v3 = r#"class Box[T]:
    """
unindented docstring line
"""
    def ping(self, extra): return 999
    class Inner:
        def work(self):
            return 999
"#;
    let p1 = extract_type_signature(py_v1, Lang::Python, "Box").unwrap();
    let p2 = extract_type_signature(py_v2, Lang::Python, "Box").unwrap();
    let p3 = extract_type_signature(py_v3, Lang::Python, "Box").unwrap();
    assert_eq!(p1.hash, p2.hash, "body changes in single-line def / nested method must not change TypeSignature hash");
    assert_ne!(p2.hash, p3.hash, "signature change must change TypeSignature hash");
}

#[test]
fn v12_arch_refactor_prioritized_skeleton_symbols_and_aux_path_missing() {
    use ag_mem_store::{extract_type_signature, verify_memory_anchors, Lang};

    // P0-3: Spring service with 40 @Autowired/@Value fields + 5 methods MUST summarize fields
    // and preserve ALL method signatures without truncating into partial!
    let mut spring_java = String::from("package com.acme;\n@Service\npublic class OrderSvc {\n");
    for i in 0..40 {
        spring_java.push_str(&format!(
            "    @Value(\"${{app.config.long.property.name.number_{i}:default}}\")\n    private String longInjectedFieldName_{i};\n"
        ));
    }
    for i in 0..5 {
        spring_java.push_str(&format!(
            "    public OrderResult processOrder_{i}(String orderId) {{ return null; }}\n"
        ));
    }
    spring_java.push_str("}\n");
    let ex = extract_type_signature(&spring_java, Lang::Java, "OrderSvc").unwrap();
    let skel = ex.compact_skeleton.as_deref().unwrap();
    assert!(!ex.skeleton_truncated, "prioritized skeleton must fit all methods without truncating: len={}", skel.len());
    assert!(ex.skeleton_fields_omitted, "field omission must be tracked truthfully on prioritized skeleton");
    assert!(
        ex.omitted_field_tokens.iter().any(|t| t == "longInjectedFieldName_0")
            && ex.omitted_field_tokens.iter().any(|t| t == "app.config.long.property.name.number_0"),
        "omitted field identifiers & @Value keys must be extracted: {:?}",
        ex.omitted_field_tokens
    );
    assert!(skel.contains("processOrder_0") && skel.contains("processOrder_4"), "method signatures must be visible: {skel}");
    assert!(skel.contains("omitted"), "injected fields should be summarized: {skel}");

    // P1-6: Java static final + Java enum constant + Rust enum variant + JS/TS scalar const & Vuex property
    let dir = TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("src/Status.java"),
        "public class Consts {\n    public static final int MAX_RETRY = 5;\n}\npublic enum OrderState {\n    PENDING(1),\n    SETTLED(2);\n}\n",
    ).unwrap();
    std::fs::write(
        dir.path().join("src/errors.rs"),
        "pub enum MyErr {\n    EvidenceRequired,\n    StaleRevision(i64),\n}\n",
    ).unwrap();
    std::fs::write(
        dir.path().join("src/store.js"),
        "export const SET_TOKEN = 'SET_TOKEN';\nexport default {\n  mutations: {\n    SET_USER: (s, u) => { s.user = u; }\n  }\n};\n",
    ).unwrap();
    std::fs::write(dir.path().join("src/aux.js"), "// helper\n").unwrap();

    let b_java = build_memory_anchors(
        "M-j",
        dir.path().to_str().unwrap(),
        &["src/Status.java".into(), "src/aux.js".into()],
        &["Consts.MAX_RETRY".into(), "OrderState.SETTLED".into()],
    );
    assert!(b_java.unresolved_symbols.is_empty(), "Java const/enum unresolved: {:?}", b_java.unresolved_symbols);

    let b_rust = build_memory_anchors(
        "M-r",
        dir.path().to_str().unwrap(),
        &["src/errors.rs".into()],
        &["MyErr::EvidenceRequired".into(), "MyErr::StaleRevision".into()],
    );
    assert!(b_rust.unresolved_symbols.is_empty(), "Rust enum variants unresolved: {:?}", b_rust.unresolved_symbols);

    let b_js = build_memory_anchors(
        "M-js",
        dir.path().to_str().unwrap(),
        &["src/store.js".into()],
        &["SET_TOKEN".into(), "SET_USER".into()],
    );
    assert!(b_js.unresolved_symbols.is_empty(), "JS const/prop unresolved: {:?}", b_js.unresolved_symbols);

    // P1-3: Deleting auxiliary PathExists file while core symbol anchors remain Ok -> FileModified (NOT PathMissing!)
    std::fs::remove_file(dir.path().join("src/aux.js")).unwrap();
    let vrep = verify_memory_anchors(dir.path().to_str().unwrap(), &b_java.anchors);
    assert_eq!(vrep.drift_status, DriftStatus::FileModified);
    assert_eq!(vrep.missing_aux_paths, vec!["src/aux.js".to_string()]);
}
