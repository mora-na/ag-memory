use ag_mem_store::{
    assert_not_symlink, current_proc_identity, ensure_data_layout, HumanPinGuard, NewMemoryInput,
    RuntimeStore, TelemetryStore, VaultStore,
};
use ag_mem_types::{
    now_ts, DataLayout, ErrorCode, MemoryKind, MemoryLayer, MemoryOrigin, MemoryStatus, Scope,
};
use rusqlite::params;
use std::os::unix::fs::symlink;

fn sample_mem(id: &str, pinned: bool, title: &str) -> NewMemoryInput {
    NewMemoryInput {
        id: Some(id.to_string()),
        project_id: "proj1234".to_string(),
        scope: Scope::Project,
        scope_branch: "main".to_string(),
        kind: MemoryKind::Gotcha,
        layer: MemoryLayer::L2Semantic,
        status: MemoryStatus::Active,
        pinned,
        origin: MemoryOrigin::McpAgent,
        title: title.to_string(),
        summary: "Summary for SQLite row 锁 testing".to_string(),
        why_context: "Found during stress test".to_string(),
        body: "Always use BEGIN IMMEDIATE for write transactions".to_string(),
        search_aliases: "死锁 busy_timeout sqlite_busy".to_string(),
        paths: vec!["src/db.rs".to_string()],
        symbols: vec!["VaultStore".to_string()],
        tags: vec!["sqlite".to_string()],
        importance: 4,
        confidence: 0.9,
        supersedes_id: None,
        verified_binding: String::new(),
        now: now_ts(),
    }
}

#[test]
fn strict_tables_pragmas_and_zero_drop_trigger_pin_immutability() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path());
    ensure_data_layout(&layout).unwrap();

    let vp = layout.project_vault_db("demo", "proj1234");
    let vault = VaultStore::open_rw(&vp).unwrap();

    // Verify PRAGMAs
    let jm: String = vault
        .conn()
        .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
        .unwrap();
    let fk: i64 = vault
        .conn()
        .query_row("PRAGMA foreign_keys;", [], |r| r.get(0))
        .unwrap();
    let rt: i64 = vault
        .conn()
        .query_row("PRAGMA recursive_triggers;", [], |r| r.get(0))
        .unwrap();
    let ts: i64 = vault
        .conn()
        .query_row("PRAGMA trusted_schema;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(jm.to_ascii_lowercase(), "wal");
    assert_eq!(fk, 1);
    assert_eq!(rt, 1);
    assert_eq!(ts, 0);

    // STRICT table rejects wrong column type (TEXT into INTEGER column; non-STRICT SQLite would allow this!)
    let bad_strict = vault.conn().execute(
        "INSERT INTO wal_idempotency(idempotency_key, event_type, created_at, expires_at) VALUES ('k', 't', 'not_an_int', 1)",
        [],
    );
    assert!(
        bad_strict.is_err(),
        "STRICT table must reject TEXT into INTEGER column"
    );

    // Inserting pinned=1 WITHOUT HumanPinGuard MUST FAIL with PinImmutable
    let err = vault
        .insert_memory(&sample_mem("M-pinfail1", true, "Pinned redline"))
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::PinnedImmutable);

    // Inserting pinned=1 INSIDE HumanPinGuard MUST SUCCEED (zero DROP TRIGGER!)
    {
        let _guard = HumanPinGuard::acquire_for_test();
        let m = vault
            .insert_memory(&sample_mem("M-pinok001", true, "Pinned redline"))
            .unwrap();
        assert!(m.memory.pinned);
    }

    // After guard drops, updating or deleting pinned memory MUST FAIL (proves UDF is NOT DETERMINISTIC!)
    let upd_err = vault.conn().execute(
        "UPDATE memories SET title = 'tampered' WHERE id = 'M-pinok001'",
        [],
    );
    assert!(upd_err.is_err());
    assert!(upd_err.unwrap_err().to_string().contains("PIN_IMMUTABLE"));

    let del_err = vault
        .conn()
        .execute("DELETE FROM memories WHERE id = 'M-pinok001'", []);
    assert!(del_err.is_err());
    assert!(del_err.unwrap_err().to_string().contains("PIN_IMMUTABLE"));

    // Updating memory_state (drift/hits/feedback) on pinned memory MUST SUCCEED without HumanPinGuard!
    let st_ok = vault.conn().execute(
        "UPDATE memory_state SET drift_status = 'file_modified', hit_count = hit_count + 1 WHERE memory_id = 'M-pinok001'",
        [],
    );
    assert!(
        st_ok.is_ok(),
        "memory_state update must not trip pin trigger"
    );
}

#[test]
fn fts5_search_index_vocab_and_archive_cleanup_triggers() {
    let dir = tempfile::tempdir().unwrap();
    let vp = dir.path().join("vault.db");
    let vault = VaultStore::open_rw(&vp).unwrap();

    let m = vault
        .insert_memory(&sample_mem("M-fts00001", false, "SQLite row 锁 冲突"))
        .unwrap();

    // Isolated u_锁 must be queryable directly in memories_fts!
    let hit_cnt: i64 = vault
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memories_fts WHERE memories_fts MATCH '\"u_锁\"'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(hit_cnt, 1, "u_锁 should match in memories_fts");

    // fts5vocab works under trusted_schema = OFF
    let vocab_cnt: i64 = vault
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memories_fts_vocab WHERE doc > 0",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        vocab_cnt > 0,
        "memories_fts_vocab must expose indexed terms"
    );

    // Archiving memory automatically removes it from memory_search_index AND memories_fts via recursive triggers!
    vault
        .conn()
        .execute(
            "UPDATE memories SET status = 'archived' WHERE id = ?1",
            [&m.memory.id],
        )
        .unwrap();

    let idx_left: i64 = vault
        .conn()
        .query_row("SELECT COUNT(*) FROM memory_search_index", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        idx_left, 0,
        "archived memory must be purged from memory_search_index"
    );

    let fts_left: i64 = vault
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memories_fts WHERE memories_fts MATCH '\"u_锁\"'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        fts_left, 0,
        "archived memory must be purged from memories_fts"
    );
}

#[test]
fn coord_leases_zero_ms_dead_process_takeover_and_pid_reuse_safety() {
    let dir = tempfile::tempdir().unwrap();
    let rt = RuntimeStore::open_rw(&dir.path().join("runtime.db")).unwrap();
    let now = now_ts();

    // Spawn a short-lived child process and wait for it to exit so we have a guaranteed dead PID
    let child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
    let dead_pid = i64::from(child.id());
    let _ = child.wait_with_output();

    // Seed coord_leases with that dead PID and a far-future expiry (+3600s)
    rt.conn()
        .execute(
            "INSERT INTO coord_leases(lease_name, owner_pid, proc_start_us, acquired_at, expires_at)
             VALUES ('gc_gate', ?1, 123456789, ?2, ?3)",
            params![dead_pid, now, now + 3600],
        )
        .unwrap();

    // 0ms dead-process takeover MUST succeed immediately!
    let t0 = std::time::Instant::now();
    let acquired = rt.try_acquire_coord_lease("gc_gate", 300, now).unwrap();
    assert!(
        acquired,
        "dead-process lease must be taken over immediately"
    );
    assert!(t0.elapsed().as_millis() < 50);

    // Simulate PID-reuse: same PID as current process, but mismatched proc_start_us!
    let (my_pid, my_start) = current_proc_identity();
    assert!(
        my_start > 0,
        "macOS proc_pidinfo must return positive start_us"
    );
    rt.conn()
        .execute(
            "UPDATE coord_leases SET owner_pid = ?1, proc_start_us = ?2, expires_at = ?3 WHERE lease_name = 'gc_gate'",
            params![my_pid, my_start - 999_999, now + 3600],
        )
        .unwrap();
    assert!(
        rt.try_acquire_coord_lease("gc_gate", 300, now).unwrap(),
        "PID-reuse with stale proc_start_us must be taken over immediately"
    );

    // Simulate another live process (PID 1 launchd on macOS has a real start_us, or test own live lock with different bogus start)
    // Verify release cleans up cleanly
    rt.release_coord_lease("gc_gate").unwrap();
}

#[test]
fn symlink_refusal_online_backup_and_telemetry_ring_buffer() {
    let dir = tempfile::tempdir().unwrap();
    let real_db = dir.path().join("real.db");
    let link_db = dir.path().join("link.db");
    let vault = VaultStore::open_rw(&real_db).unwrap();
    vault
        .insert_memory(&sample_mem("M-bak00001", false, "Backup test"))
        .unwrap();

    symlink(&real_db, &link_db).unwrap();
    assert!(
        assert_not_symlink(&link_db).is_err(),
        "symlink DB must be rejected"
    );
    assert!(VaultStore::open_ro(&link_db).is_err());

    // Online backup via rusqlite::backup::Backup
    let bak_path = dir.path().join("backups/snapshot.db");
    vault.backup_to(&bak_path).unwrap();
    let bak_vault = VaultStore::open_ro(&bak_path).unwrap().unwrap();
    assert!(bak_vault.check_integrity().unwrap());
    assert!(bak_vault.get_memory("M-bak00001").unwrap().is_some());

    // Telemetry ring-buffer write & prune
    let tel_path = dir.path().join("telemetry.db");
    for i in 0..10 {
        TelemetryStore::log_best_effort(
            &tel_path,
            "test",
            "op",
            "info",
            "p1",
            "s1",
            "c1",
            1.5,
            "ok",
            "",
            &serde_json::json!({ "i": i }),
        );
    }
    let tel = TelemetryStore::open_rw(&tel_path, 50).unwrap();
    let pruned = tel.prune(90, 5, now_ts()).unwrap();
    assert_eq!(pruned, 5);
    let logs = tel.query_logs(7, None, None, None, None, 20).unwrap();
    assert_eq!(logs.len(), 5);
    let stats = tel.collect_stats(7, None, None).unwrap();
    assert_eq!(stats["total_events"], 5);
}

#[test]
fn fts5_on_conflict_update_integrity_check_and_fk_set_null() {
    let dir = tempfile::tempdir().unwrap();
    let vp = dir.path().join("fts_upd.db");
    let vault = VaultStore::open_rw(&vp).unwrap();

    let m1 = vault
        .insert_memory(&sample_mem("M-upd00001", false, "OldAlphaToken title"))
        .unwrap();

    // Update via ON CONFLICT(doc_id) DO UPDATE (never INSERT OR REPLACE)
    vault
        .upsert_search_index_row(
            m1.memory.doc_id,
            &m1.memory.id,
            "NewBetaToken title",
            "Updated summary",
            "",
            "",
            "betaalias",
            &[],
            &[],
            &[],
        )
        .unwrap();

    let old_hits: i64 = vault
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memories_fts WHERE memories_fts MATCH '\"oldalphatoken\"'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let new_hits: i64 = vault
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memories_fts WHERE memories_fts MATCH '\"newbetatoken\"'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(old_hits, 0, "stale token must be removed from FTS5");
    assert_eq!(new_hits, 1, "updated token must be searchable in FTS5");

    // SQLite FTS5 internal integrity-check MUST pass!
    vault
        .conn()
        .execute(
            "INSERT INTO memories_fts(memories_fts) VALUES('integrity-check')",
            [],
        )
        .expect("FTS5 integrity-check failed");

    // Verify supersedes_id ON DELETE RESTRICT (Schema v6 prevents deleting referenced parent)
    let mut m2_in = sample_mem("M-sup00002", false, "Superseding item");
    m2_in.supersedes_id = Some(m1.memory.id.clone());
    vault.insert_memory(&m2_in).unwrap();

    let del_res = vault
        .conn()
        .execute("DELETE FROM memories WHERE id = ?1", [&m1.memory.id]);
    assert!(del_res.is_err(), "supersedes_id ON DELETE RESTRICT must reject deleting referenced parent");
    let m2_after = vault.get_memory("M-sup00002").unwrap().unwrap();
    assert_eq!(
        m2_after.memory.supersedes_id.as_deref(),
        Some(m1.memory.id.as_str()),
        "supersedes_id must stay intact"
    );

    // Partial unique index idx_mem_conflict_dedup rejects duplicate conflict for same supersedes_id + content_hash
    let mut cf1 = sample_mem("M-cf000001", false, "Conflict rule");
    cf1.status = MemoryStatus::Conflict;
    cf1.supersedes_id = Some("M-sup00002".to_string());
    vault.insert_memory(&cf1).unwrap();

    let mut cf2 = cf1.clone();
    cf2.id = Some("M-cf000002".to_string());
    let dup_err = vault.insert_memory(&cf2).unwrap_err();
    assert_eq!(dup_err.code(), ErrorCode::InvalidArgument);
}

#[test]
fn regression_path_traversal_guard_and_incompatible_schema_no_mutation() {
    let dir = tempfile::tempdir().unwrap();
    let allowed = dir.path().join("allowed_root");
    std::fs::create_dir_all(&allowed).unwrap();
    let allow_list = vec![std::fs::canonicalize(&allowed).unwrap()];

    // Non-existent path traversal via `..` MUST be rejected!
    let escape = format!("{}/../../nonexistent_secret_dir", allowed.display());
    let err = ag_mem_store::is_workspace_allowed(&escape, &allow_list).unwrap_err();
    assert_eq!(err.code(), ErrorCode::ForbiddenWorkspace);

    // Legitimate non-existent child inside allowed root MUST be accepted
    let valid_new = format!("{}/new_subdir/file.rs", allowed.display());
    assert!(ag_mem_store::is_workspace_allowed(&valid_new, &allow_list).is_ok());

    // normalize_rel_path must work for non-existent files under symlinked parent dirs (e.g. /tmp -> /private/tmp)
    let sym_root = dir.path().join("sym_root");
    symlink(&allowed, &sym_root).unwrap();
    let nonexist_under_sym = format!("{}/brand_new_file.rs", sym_root.display());
    let rel =
        ag_mem_store::normalize_rel_path(&nonexist_under_sym, Some(allowed.to_str().unwrap()));
    assert_eq!(rel.as_deref(), Some("brand_new_file.rs"));

    // Incompatible schema_version DB must be rejected WITHOUT mutating its tables!
    let old_db = dir.path().join("legacy_v4.db");
    {
        let conn = rusqlite::Connection::open(&old_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE vault_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO vault_meta(key, value) VALUES ('schema_version', '4');",
        )
        .unwrap();
    }
    let open_err = VaultStore::open_rw(&old_db)
        .err()
        .expect("must reject v4 schema");
    assert_eq!(open_err.code(), ErrorCode::SchemaMismatch);

    // Verify `memories` table was NOT created on the rejected legacy DB!
    let conn = rusqlite::Connection::open(&old_db).unwrap();
    let mem_tbl_cnt: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='memories'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        mem_tbl_cnt, 0,
        "open_rw must NEVER mutate an incompatible-schema database"
    );
}

#[test]
fn git_ctx_fast_path_matches_git_cli_and_verify_schema_retry() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("sample_git_repo");
    std::fs::create_dir_all(repo.join("nested/sub")).unwrap();

    let run = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .args(args)
            .current_dir(&repo)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    };
    run(&["init", "-b", "feat/fast-git"]);
    run(&[
        "remote",
        "add",
        "origin",
        "https://example.com/team/sample-repo.git",
    ]);
    std::fs::create_dir_all(repo.join(".git/refs/remotes/origin")).unwrap();
    std::fs::write(
        repo.join(".git/refs/remotes/origin/HEAD"),
        "ref: refs/remotes/origin/develop\n",
    )
    .unwrap();

    let ctx = ag_mem_store::resolve_workspace(repo.join("nested/sub").to_str().unwrap(), None)
        .expect("resolve git workspace");
    assert_eq!(
        std::fs::canonicalize(&ctx.root_path).unwrap(),
        std::fs::canonicalize(&repo).unwrap()
    );
    assert_eq!(ctx.branch, "feat/fast-git");
    assert_eq!(ctx.default_branch, "develop");
    let expected_rhash: String =
        ag_mem_types::sha256_hex(b"https://example.com/team/sample-repo.git")
            .chars()
            .take(16)
            .collect();
    assert_eq!(ctx.remote_hash, expected_rhash);

    // Concurrent first-time DB init vs open_ro: verify_schema_version bounded retry (2x20ms)
    let race_db = dir.path().join("race_init.db");
    std::fs::File::create(&race_db).unwrap();
    let race_db_writer = race_db.clone();
    let init_thread = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(5));
        VaultStore::open_rw(&race_db_writer).unwrap();
    });
    let ro = VaultStore::open_ro(&race_db)
        .expect("open_ro should wait through transient uninitialized window")
        .expect("vault should be present");
    assert!(ro.check_integrity().unwrap());
    init_thread.join().unwrap();
}

#[test]
fn git_ctx_fast_path_edge_cases_and_concurrent_open_rw() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Section with inline comment (`[remote "upstream"] # comment`) must NOT inherit `in_origin`
    let repo_comment = dir.path().join("repo_comment");
    std::fs::create_dir_all(repo_comment.join("sub")).unwrap();
    let run_in = |cwd: &std::path::Path, args: &[&str]| {
        let st = std::process::Command::new("git")
            .args(args)
            .current_dir(cwd)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} in {} failed", cwd.display());
    };
    run_in(&repo_comment, &["init", "-b", "main"]);
    std::fs::write(
        repo_comment.join(".git/config"),
        "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://example.com/a/origin.git\n[remote \"upstream\"] # comment\n\turl = https://example.com/b/upstream.git\n",
    )
    .unwrap();
    let ctx_c = ag_mem_store::resolve_workspace(repo_comment.to_str().unwrap(), None).unwrap();
    let expected_origin_hash: String =
        ag_mem_types::sha256_hex(b"https://example.com/a/origin.git")
            .chars()
            .take(16)
            .collect();
    assert_eq!(
        ctx_c.remote_hash, expected_origin_hash,
        "upstream section with inline comment must not overwrite origin url"
    );

    // 2. Quoted URL + inline comment + mixed-case `[Remote "origin"]` must match `git config --get`
    let repo_quoted = dir.path().join("repo_quoted");
    std::fs::create_dir_all(&repo_quoted).unwrap();
    run_in(&repo_quoted, &["init", "-b", "main"]);
    std::fs::write(
        repo_quoted.join(".git/config"),
        "[core]\n\trepositoryformatversion = 0\n[Remote \"origin\"] # hdr\n\turl = \"https://example.com/team/quoted.git\" # trailing\n",
    )
    .unwrap();
    let ctx_q = ag_mem_store::resolve_workspace(repo_quoted.to_str().unwrap(), None).unwrap();
    let expected_quoted_hash: String =
        ag_mem_types::sha256_hex(b"https://example.com/team/quoted.git")
            .chars()
            .take(16)
            .collect();
    assert_eq!(
        ctx_q.remote_hash, expected_quoted_hash,
        "quoted URL with inline comments must match git CLI"
    );

    // 3. Empty/fake `.git/` directory inside a subdir must be ignored in favor of real parent git repo
    let fake_sub = repo_comment.join("fixtures/fake_repo");
    std::fs::create_dir_all(fake_sub.join(".git")).unwrap();
    let ctx_fake = ag_mem_store::resolve_workspace(fake_sub.to_str().unwrap(), None).unwrap();
    assert_eq!(
        std::fs::canonicalize(&ctx_fake.root_path).unwrap(),
        std::fs::canonicalize(&repo_comment).unwrap(),
        "empty non-repo .git directory must not hijack root_path"
    );

    // 4. Detached HEAD + git worktree (`.git` file) fallback
    std::fs::write(repo_comment.join("README.md"), "hello\n").unwrap();
    run_in(&repo_comment, &["config", "user.name", "Test"]);
    run_in(&repo_comment, &["config", "user.email", "test@example.com"]);
    run_in(&repo_comment, &["add", "README.md"]);
    run_in(&repo_comment, &["commit", "-m", "init"]);
    let wt_dir = dir.path().join("repo_worktree");
    run_in(
        &repo_comment,
        &[
            "worktree",
            "add",
            "-b",
            "wt-branch",
            wt_dir.to_str().unwrap(),
        ],
    );
    assert!(
        wt_dir.join(".git").is_file(),
        "worktree should have .git file"
    );
    let ctx_wt = ag_mem_store::resolve_workspace(wt_dir.to_str().unwrap(), None).unwrap();
    assert_eq!(ctx_wt.branch, "wt-branch");
    assert_eq!(
        std::fs::canonicalize(&ctx_wt.root_path).unwrap(),
        std::fs::canonicalize(&wt_dir).unwrap()
    );

    run_in(&repo_comment, &["checkout", "--detach", "HEAD"]);
    let ctx_det = ag_mem_store::resolve_workspace(repo_comment.to_str().unwrap(), None).unwrap();
    assert_eq!(ctx_det.branch, "HEAD");

    // 5. Concurrent first-time `VaultStore::open_rw` across 8 threads must not fail with SQLITE_BUSY
    let shared_db = dir.path().join("concurrent_init.db");
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let p = shared_db.clone();
        let b = barrier.clone();
        handles.push(std::thread::spawn(move || {
            b.wait();
            let v = VaultStore::open_rw(&p)?;
            v.check_integrity()
        }));
    }
    for h in handles {
        assert!(
            h.join().unwrap().unwrap(),
            "concurrent first-time open_rw must succeed cleanly"
        );
    }
}

#[test]
fn ro_authorizer_new_triggers_fts_parity_and_ancestor_audit() {
    use ag_mem_store::{audit_ancestor_chain, normalize_scope_branch, AncestorInfo};

    let dir = tempfile::tempdir().unwrap();
    let vp = dir.path().join("iso.db");
    let vault = VaultStore::open_rw(&vp).unwrap();
    let m = vault
        .insert_memory(&sample_mem("M-iso00001", false, "Authorizer test"))
        .unwrap();

    // 1. Self-supersede trigger rejects self-referential insert & update
    let mut self_sup = sample_mem("M-self0001", false, "Self supersede");
    self_sup.supersedes_id = Some("M-self0001".to_string());
    assert!(vault.insert_memory(&self_sup).is_err());

    let upd_self = vault.conn().execute(
        "UPDATE memories SET supersedes_id = id WHERE id = ?1",
        [&m.memory.id],
    );
    assert!(upd_self.is_err());

    // 2. Non-active memory cannot be indexed into memory_search_index
    let mut arch = sample_mem("M-arch0001", false, "Archived item");
    arch.status = MemoryStatus::Archived;
    let arch_m = vault.insert_memory(&arch).unwrap();
    let bad_idx = vault.upsert_search_index_row(
        arch_m.memory.doc_id,
        &arch_m.memory.id,
        "bad",
        "bad",
        "",
        "",
        "",
        &[],
        &[],
        &[],
    );
    assert_eq!(bad_idx.unwrap_err().code(), ErrorCode::IndexIntegrityError);

    // 3. FTS parity check passes
    let parity = vault.check_fts_parity().unwrap();
    assert!(parity.fts_parity_ok, "expected parity ok: {parity:?}");
    assert_eq!(parity.active_count, 1);

    // 4. RO connection triple isolation: authorizer allows SELECT/FTS5, denies writes
    let ro = VaultStore::open_ro(&vp).unwrap().unwrap();
    assert!(ro.get_memory("M-iso00001").unwrap().is_some());
    let fts_cnt: i64 = ro
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM memories_fts WHERE memories_fts MATCH '\"authorizer\"'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(fts_cnt, 1);
    let ro_write = ro
        .conn()
        .execute("UPDATE memory_state SET hit_count = 99 WHERE memory_id = 'M-iso00001'", []);
    assert!(ro_write.is_err(), "RO authorizer must deny UPDATE");

    // 5. normalize_scope_branch
    assert_eq!(normalize_scope_branch(Scope::Global, Some("feat/x"), "feat/x", "main"), "*");
    assert_eq!(normalize_scope_branch(Scope::Project, None, "main", "main"), "*");
    assert_eq!(normalize_scope_branch(Scope::Project, None, "HEAD", "main"), "*");
    assert_eq!(normalize_scope_branch(Scope::Project, None, "feat/pay", "main"), "feat/pay");

    // 6. Ancestor chain audit (anti-PTY-bypass)
    let human_term = vec![
        AncestorInfo { pid: 200, ppid: 100, comm: "-zsh".into(), path: "/bin/zsh".into() },
        AncestorInfo { pid: 100, ppid: 1, comm: "Terminal".into(), path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal".into() },
    ];
    assert!(audit_ancestor_chain(&human_term).is_ok());

    let pty_fork_agent = vec![
        AncestorInfo { pid: 300, ppid: 200, comm: "python3".into(), path: "/opt/homebrew/bin/python3".into() },
        AncestorInfo { pid: 200, ppid: 100, comm: "language_server".into(), path: "/Applications/Antigravity.app/Contents/Resources/bin/language_server".into() },
        AncestorInfo { pid: 100, ppid: 1, comm: "Antigravity".into(), path: "/Applications/Antigravity.app/Contents/MacOS/Antigravity".into() },
    ];
    assert!(audit_ancestor_chain(&pty_fork_agent).is_err());

    let orphan = vec![AncestorInfo { pid: 1, ppid: 0, comm: "launchd".into(), path: "/sbin/launchd".into() }];
    assert!(audit_ancestor_chain(&orphan).is_err());

    let forged_node = vec![
        AncestorInfo { pid: 300, ppid: 200, comm: "node".into(), path: "/opt/homebrew/bin/node".into() },
        AncestorInfo { pid: 200, ppid: 100, comm: "zsh".into(), path: "/bin/zsh".into() },
        AncestorInfo { pid: 100, ppid: 1, comm: "Terminal".into(), path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal".into() },
    ];
    assert!(audit_ancestor_chain(&forged_node).is_err());

    let ide_pty = vec![
        AncestorInfo { pid: 300, ppid: 200, comm: "zsh".into(), path: "/bin/zsh".into() },
        AncestorInfo { pid: 200, ppid: 100, comm: "Antigravity Helper".into(), path: "/Applications/Antigravity.app/Contents/Frameworks/Antigravity Helper.app/Contents/MacOS/Antigravity Helper".into() },
        AncestorInfo { pid: 100, ppid: 1, comm: "Antigravity".into(), path: "/Applications/Antigravity.app/Contents/MacOS/Antigravity".into() },
    ];
    assert!(audit_ancestor_chain(&ide_pty).is_ok());

    // 7. Pure-FS forged gitdir must be rejected (no fake worktree hijack)
    let fake_wt = dir.path().join("forged_wt");
    let target_git = dir.path().join("victim_git");
    std::fs::create_dir_all(&fake_wt).unwrap();
    std::fs::create_dir_all(&target_git).unwrap();
    std::fs::write(target_git.join("HEAD"), "ref: refs/heads/secret\n").unwrap();
    std::fs::write(fake_wt.join(".git"), format!("gitdir: {}\n", target_git.display())).unwrap();
    let ctx = ag_mem_store::resolve_workspace(fake_wt.to_str().unwrap(), None).unwrap();
    assert_eq!(ctx.branch, "*", "forged gitdir without reverse link must be rejected");
}

#[test]
fn language_aware_binding_ignores_comments() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("demo.rs");
    std::fs::write(&f, "fn main() {\n    let x = 1; // comment A\n}\n").unwrap();
    let b1 = ag_mem_store::compute_verified_binding(dir.path().to_str().unwrap(), &["demo.rs".into()]);
    std::fs::write(&f, "fn main() {\n    // header comment B\n    let x = 1;\n}\n").unwrap();
    let b2 = ag_mem_store::compute_verified_binding(dir.path().to_str().unwrap(), &["demo.rs".into()]);
    assert_eq!(b1, b2, "comment-only edit in .rs must not change verified binding");

    // Rust attribute #[cfg(test)] is NOT a comment and MUST change binding!
    std::fs::write(&f, "#[cfg(test)]\nfn main() {\n    let x = 1;\n}\n").unwrap();
    let b3 = ag_mem_store::compute_verified_binding(dir.path().to_str().unwrap(), &["demo.rs".into()]);
    assert_ne!(b1, b3, "Rust attribute #[...] must not be stripped as comment");

    // String-literal URL must NOT be truncated at `//`!
    let url_code = "let u = \"https://example.com/api\"; let y = 1;\n";
    let stripped = ag_mem_store::strip_comments_by_ext("rs", url_code);
    assert!(stripped.contains("https://example.com/api") && stripped.contains("let y = 1;"), "got {stripped:?}");
}

#[test]
fn migrate_v7_to_v8_preserves_data_cleans_gc_state_and_enforces_fk() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path().join("mig_root"));
    std::fs::create_dir_all(layout.vaults_dir()).unwrap();
    let vp = layout.project_vault_db("demo", "p1");
    {
        let conn = rusqlite::Connection::open(&vp).unwrap();
        conn.execute_batch(
            "CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
             INSERT INTO vault_meta VALUES ('schema_version', '7');
             CREATE TABLE memories (
                doc_id INTEGER PRIMARY KEY AUTOINCREMENT,
                id TEXT NOT NULL UNIQUE,
                project_id TEXT NOT NULL,
                scope TEXT NOT NULL CHECK (scope IN ('project', 'global')),
                scope_branch TEXT NOT NULL DEFAULT '*',
                kind TEXT NOT NULL CHECK (kind IN ('decision', 'gotcha', 'architecture', 'convention', 'runbook', 'episode')),
                layer TEXT NOT NULL CHECK (layer IN ('L1_EPISODIC', 'L2_SEMANTIC')),
                status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived', 'superseded', 'conflict')),
                pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                why_context TEXT NOT NULL DEFAULT '',
                body TEXT NOT NULL DEFAULT '',
                search_aliases TEXT NOT NULL DEFAULT '',
                paths_json TEXT NOT NULL DEFAULT '[]',
                symbols_json TEXT NOT NULL DEFAULT '[]',
                tags_json TEXT NOT NULL DEFAULT '[]',
                importance INTEGER NOT NULL DEFAULT 3,
                confidence REAL NOT NULL DEFAULT 0.8,
                supersedes_id TEXT REFERENCES memories(id) ON DELETE RESTRICT,
                content_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
             ) STRICT;
             CREATE TABLE memory_state (
                memory_id TEXT PRIMARY KEY REFERENCES memories(id) ON DELETE CASCADE,
                drift_status TEXT NOT NULL DEFAULT 'ok',
                drifted_since INTEGER NOT NULL DEFAULT 0,
                verified_at INTEGER NOT NULL DEFAULT 0,
                verified_binding TEXT NOT NULL DEFAULT '',
                hit_count INTEGER NOT NULL DEFAULT 0,
                surfaced_count INTEGER NOT NULL DEFAULT 0,
                useful_count INTEGER NOT NULL DEFAULT 0,
                dismissed_count INTEGER NOT NULL DEFAULT 0,
                implicit_adopt_count INTEGER NOT NULL DEFAULT 0,
                last_hit_at INTEGER NOT NULL DEFAULT 0,
                last_surfaced_at INTEGER NOT NULL DEFAULT 0,
                last_feedback_at INTEGER NOT NULL DEFAULT 0,
                pin_proposed_at INTEGER NOT NULL DEFAULT 0,
                pin_proposal_reason TEXT NOT NULL DEFAULT ''
             ) STRICT;
             CREATE TABLE memory_search_index (
                doc_id INTEGER PRIMARY KEY REFERENCES memories(doc_id) ON DELETE CASCADE,
                memory_id TEXT NOT NULL UNIQUE REFERENCES memories(id) ON DELETE CASCADE,
                idx_core TEXT NOT NULL,
                idx_alias TEXT NOT NULL,
                idx_detail TEXT NOT NULL,
                term_sig_blob BLOB NOT NULL,
                dedup_sig_blob BLOB NOT NULL
             ) STRICT;
             CREATE VIRTUAL TABLE memories_fts USING fts5(idx_core, idx_alias, idx_detail, content='memory_search_index', content_rowid='doc_id', tokenize='unicode61 tokenchars ''_''');
             CREATE VIRTUAL TABLE memories_fts_vocab USING fts5vocab(memories_fts, row);
             CREATE TABLE gc_leases (
                lease_id TEXT PRIMARY KEY, project_id TEXT NOT NULL, owner_pid INTEGER NOT NULL,
                proc_start_us INTEGER NOT NULL DEFAULT 0,
                model_tier TEXT NOT NULL DEFAULT 'flash', event_ids_json TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'active', created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
             ) STRICT;
             CREATE TABLE wal_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT NOT NULL, conversation_id TEXT NOT NULL,
                scope_branch TEXT NOT NULL DEFAULT '*', event_type TEXT NOT NULL, tool_name TEXT NOT NULL DEFAULT '',
                target_paths_json TEXT NOT NULL DEFAULT '[]', payload_json TEXT NOT NULL DEFAULT '{}',
                processed_state TEXT NOT NULL DEFAULT 'pending', lease_id TEXT, created_at INTEGER NOT NULL
             ) STRICT;
             INSERT INTO memories(doc_id,id,project_id,scope,scope_branch,kind,layer,status,pinned,title,summary,content_hash,created_at,updated_at)
                VALUES (7,'M-pin0001','p1','project','*','decision','L2_SEMANTIC','active',1,'Pinned rule','Keep invariants','h1',100,100);
             INSERT INTO memory_state(memory_id,hit_count,verified_at) VALUES ('M-pin0001',42,100);",
        )
        .unwrap();
    }
    let rt_path = layout.runtime_db();
    {
        let conn = rusqlite::Connection::open(&rt_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE runtime_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
             INSERT INTO runtime_meta VALUES ('schema_version', '7');
             CREATE TABLE projects (
                project_id TEXT PRIMARY KEY, slug TEXT NOT NULL, root_path TEXT NOT NULL,
                remote_hash TEXT NOT NULL DEFAULT '', default_branch TEXT NOT NULL DEFAULT 'main',
                vault_file TEXT NOT NULL, pending_wal_count INTEGER NOT NULL DEFAULT 0,
                oldest_pending_ts INTEGER NOT NULL DEFAULT 0, last_seen_at INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
             ) STRICT;
             CREATE TABLE project_roots (
                root_path TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
                is_worktree INTEGER NOT NULL DEFAULT 0, last_seen_at INTEGER NOT NULL DEFAULT 0
             ) STRICT;
             CREATE TABLE session_seen (
                conv_hash TEXT PRIMARY KEY, project_id TEXT NOT NULL DEFAULT '',
                is_isolated_gate INTEGER NOT NULL DEFAULT 0, isolation_state TEXT NOT NULL DEFAULT 'unknown',
                pins_injected INTEGER NOT NULL DEFAULT 0, pins_checked INTEGER NOT NULL DEFAULT 0,
                has_file_edits INTEGER NOT NULL DEFAULT 0,
                surfaced_ids_json TEXT NOT NULL DEFAULT '[]', adopted_ids_json TEXT NOT NULL DEFAULT '[]',
                last_surfaced_at INTEGER NOT NULL DEFAULT 0, user_why TEXT NOT NULL DEFAULT '',
                user_why_seq INTEGER NOT NULL DEFAULT 0, flushed_why_seq INTEGER NOT NULL DEFAULT 0,
                last_failed_cats_json TEXT NOT NULL DEFAULT '[]', last_query_hash TEXT NOT NULL DEFAULT '',
                last_topic_tokens TEXT NOT NULL DEFAULT '[]', last_search_inv INTEGER NOT NULL DEFAULT -1,
                last_inject_inv INTEGER NOT NULL DEFAULT -1, recall_inject_count INTEGER NOT NULL DEFAULT 0,
                transcript_inode INTEGER NOT NULL DEFAULT 0, transcript_offset INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL
             ) STRICT;
             CREATE TABLE gc_state (
                project_id TEXT PRIMARY KEY, last_gc_at INTEGER NOT NULL DEFAULT 0,
                last_backup_at INTEGER NOT NULL DEFAULT 0, last_prune_at INTEGER NOT NULL DEFAULT 0,
                fail_count INTEGER NOT NULL DEFAULT 0, next_retry_at INTEGER NOT NULL DEFAULT 0,
                last_outcome TEXT NOT NULL DEFAULT '', dispatch_state TEXT NOT NULL DEFAULT 'idle',
                dispatch_conv_id TEXT NOT NULL DEFAULT '', dispatched_at INTEGER NOT NULL DEFAULT 0,
                dispatch_pending_before INTEGER NOT NULL DEFAULT 0, dispatch_committed_before INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL
             ) STRICT;
             INSERT INTO projects VALUES ('p1','demo','/tmp/demo','','main','demo-p1.db',0,0,100,100);
             INSERT INTO gc_state VALUES ('__global_gate__',0,500,600,0,0,'idle','','',0,0,0,700);
             INSERT INTO gc_state VALUES ('__pending_cmd_expire__',0,0,0,0,0,'ok','','',0,0,0,650);
             INSERT INTO gc_state VALUES ('maint_notice:__global__',0,0,0,0,0,'notified','','',0,0,0,660);
             INSERT INTO gc_state VALUES ('sweep:p1',0,0,0,0,0,'ok','','',0,0,0,680);
             INSERT INTO gc_state VALUES ('orphan_proj',99,0,0,0,0,'ok','','',0,0,0,111);
             INSERT INTO gc_state VALUES ('p1',400,0,0,0,0,'ok','idle','',0,0,0,690);",
        )
        .unwrap();
    }
    let tel_path = layout.telemetry_db();
    {
        let conn = rusqlite::Connection::open(&tel_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE telemetry_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
             INSERT INTO telemetry_meta VALUES ('schema_version', '7');
             CREATE TABLE events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
                component TEXT NOT NULL, action TEXT NOT NULL, level TEXT NOT NULL DEFAULT 'info',
                project_id TEXT NOT NULL DEFAULT '', slug TEXT NOT NULL DEFAULT '',
                conv_hash TEXT NOT NULL DEFAULT '', duration_ms REAL NOT NULL DEFAULT 0.0,
                outcome TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '',
                details_json TEXT NOT NULL DEFAULT '{}'
             ) STRICT;",
        )
        .unwrap();
    }
    std::fs::write(
        layout.config_path(),
        "config_version = 1\n[recall]\nmin_score = 0.37\nmax_cards = 3\n",
    )
    .unwrap();

    let rep = ag_mem_store::migrate_with_pre_backup_v7_to_v8(&layout).unwrap();
    assert!(rep.backup_dir.is_some());
    assert!(std::path::Path::new(rep.backup_dir.as_ref().unwrap())
        .join("telemetry.db")
        .exists());
    assert!(rep.config_compacted);
    assert!(rep.config_pruned_defaults.contains(&"recall.max_cards".to_string()));
    assert!(!rep.config_pruned_defaults.contains(&"recall.min_score".to_string()));

    // Verify runtime.db meta migration, orphan purge, sweep absorption, and FK cascade
    let rt = RuntimeStore::open_rw(&rt_path).unwrap();
    assert_eq!(rt.get_meta_i64("gc_gate.last_backup_at").unwrap(), 500);
    assert_eq!(rt.get_meta_i64("gc_gate.last_prune_at").unwrap(), 600);
    assert_eq!(
        rt.get_meta_i64("maintenance.last_pending_cmd_expire_at").unwrap(),
        650
    );
    assert_eq!(rt.get_meta_i64("notice.last_emitted_at:__global__").unwrap(), 660);
    let st = rt.get_gc_state("p1").unwrap();
    assert_eq!(st.last_gc_at, 400);
    assert_eq!(st.last_sweep_at, 680);
    assert_eq!(st.last_sweep_outcome, "ok");
    let fk_rt: i64 = rt
        .conn()
        .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(fk_rt, 0);
    let orphan_cnt: i64 = rt
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM gc_state WHERE project_id != 'p1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(orphan_cnt, 0);
    // Cascade delete test
    rt.conn().execute("DELETE FROM projects WHERE project_id = 'p1'", []).unwrap();
    let after_del: i64 = rt
        .conn()
        .query_row("SELECT COUNT(*) FROM gc_state WHERE project_id = 'p1'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(after_del, 0);

    // Verify vault kept pinned memory and added origin default + vocab table
    let v = VaultStore::open_ro(&vp).unwrap().unwrap();
    let m = v.get_memory("M-pin0001").unwrap().unwrap();
    assert_eq!(m.memory.doc_id, 7);
    assert!(m.memory.pinned);
    assert_eq!(m.memory.origin, MemoryOrigin::McpAgent);
    assert_eq!(m.state.hit_count, 42);
    assert_eq!(v.counts_learned_vocab().unwrap(), (0, 0, 0));

    // Reject unsupported v6 DB with SCHEMA_MISMATCH
    let vp_v6 = dir.path().join("v6_old.db");
    {
        let conn = rusqlite::Connection::open(&vp_v6).unwrap();
        conn.execute_batch(
            "CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
             INSERT INTO vault_meta VALUES ('schema_version', '6');",
        )
        .unwrap();
    }
    let err = ag_mem_store::migrate_vault_v7_to_v8(&vp_v6).unwrap_err();
    assert_eq!(err.code(), ag_mem_types::ErrorCode::SchemaMismatch);
}

#[test]
fn pending_surfaced_survives_truncation_and_is_exactly_once() {
    let dir = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(dir.path());
    ensure_data_layout(&layout).unwrap();
    let rt = RuntimeStore::open_rw(&layout.runtime_db()).unwrap();
    let vp = layout.project_vault_db("demo", "proj1234");
    let v = VaultStore::open_rw(&vp).unwrap();
    v.insert_memory(&sample_mem("M-surf0001", false, "Truncation test"))
        .unwrap();

    let now = now_ts();
    // Simulate 80 turns forcing the 60-item dedup ring to truncate
    for i in 0..80i64 {
        let mid = if i == 0 || i == 79 {
            "M-surf0001".to_string()
        } else {
            format!("M-dummy{i:04}")
        };
        rt.upsert_session_recall_atomic(
            "conv_trunc",
            "proj1234",
            &[(mid, "proj1234".to_string())],
            &[],
            &format!("tr-{i}"),
            "",
            "",
            &[],
            i,
            true,
            now + i,
        )
        .unwrap();
    }

    let s = rt.get_session_seen("conv_trunc").unwrap().unwrap();
    assert!(s.surfaced_ids.len() <= 60);
    let m1_items: Vec<_> = s
        .pending_surfaced
        .iter()
        .filter(|it| it.memory_id == "M-surf0001")
        .collect();
    assert_eq!(m1_items.len(), 2, "must retain both seq 1 and seq 80 despite ring truncation");

    // Flush twice (simulating crash between Vault commit and Runtime ack)
    let seqs1 = v
        .flush_surfaced_idempotent("conv_trunc", &s.pending_surfaced, 86_400 * 14, now + 100)
        .unwrap();
    let _seqs2 = v
        .flush_surfaced_idempotent("conv_trunc", &s.pending_surfaced, 86_400 * 14, now + 101)
        .unwrap();
    let m = v.get_memory("M-surf0001").unwrap().unwrap();
    assert_eq!(m.state.surfaced_count, 2, "idempotent flush must be strictly exactly-once");

    rt.ack_pending_surfaced_seqs("conv_trunc", &seqs1, now + 102)
        .unwrap();
    assert_eq!(rt.count_pending_surfaced_total().unwrap(), 0);
}

#[test]
fn workspace_policy_fail_closed_and_path_containment() {
    let empty_allow = ag_mem_store::WorkspacePolicy::Allowlist(vec![]);
    assert!(empty_allow.check_path("").is_err());
    assert!(empty_allow.check_path("/Users/example/work").is_err());

    let dir = tempfile::tempdir().unwrap();
    let ok_allow = ag_mem_store::WorkspacePolicy::Allowlist(vec![dir.path().to_path_buf()]);
    assert!(ok_allow.check_path("").is_err());
    assert!(ok_allow.check_path(dir.path().to_str().unwrap()).is_ok());

    assert!(ag_mem_store::resolve_contained_path(dir.path(), "../etc/passwd").is_none());
    assert!(ag_mem_store::resolve_contained_path(dir.path(), "/etc/passwd").is_none());
    assert!(ag_mem_store::resolve_contained_path(dir.path(), "src/lib.rs").is_some());
}

#[test]
fn wal_episode_reverse_window_and_empty_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let vp = dir.path().join("ep_rev.db");
    let v = VaultStore::open_rw(&vp).unwrap();
    for i in 1..=8 {
        v.append_wal_idempotent(
            Some(&format!("w{i}")),
            "p1",
            "conv1",
            "*",
            "user_why",
            "edit_file",
            &[format!("src/f{i}.rs")],
            &serde_json::json!({ "why": format!("reason number {i}") }).to_string(),
            true,
            false,
            100 + i,
            14,
        )
        .unwrap();
    }
    let ep_id: i64 = v
        .conn()
        .query_row("SELECT episode_id FROM wal_episodes WHERE conversation_id='conv1'", [], |r| r.get(0))
        .unwrap();
    let ep = v.get_wal_episode_by_id(ep_id).unwrap().unwrap();
    assert!(ep.title.contains("reason number 8"), "expected newest why, got {:?}", ep.title);

    // Mark all events distilled and recompute -> episode row & FTS deleted
    v.conn()
        .execute("UPDATE wal_events SET processed_state = 'distilled'", [])
        .unwrap();
    v.with_write_tx("cleanup", |vs| {
        vs.recompute_wal_episode_in_tx("p1", "conv1", "*", false, false, 200)
    })
    .unwrap();
    assert!(v.get_wal_episode_by_id(ep_id).unwrap().is_none());
}
