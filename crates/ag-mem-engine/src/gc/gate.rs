use super::fsm::{
    is_in_governance_cooldown, settle_dispatch_run_with_plan, DispatchPriorityTier, SettleOutcome,
    SettleTrigger,
};
use super::work_plan::{plan_project_dream_work_with_options, HumanAttentionSummary, PlanWorkOptions};
use super::{
    compute_session_signal_score, extract_spawn_model, load_pending_wal_events,
    partition_pending_wal_sessions, prune_noise_sessions_in_tx, reclaim_expired_leases,
    PartitionedWal, MAX_SPAWN_CAPTURE_BYTES,
};
use crate::drift::run_tier0_sweep_with_policy;
use ag_mem_store::{
    create_backup_v2, evict_old_backups, RuntimeStore, TelemetryStore, VaultStore, WorkspacePolicy,
};
use ag_mem_text::scrub_text;
use ag_mem_types::{
    now_ts, AppResult, Config, DataLayout, GcRunRecord, GcStateRecord, GcTriggerMode,
    ProjectRecord, GLOBAL_PROJECT_ID, GLOBAL_SLUG,
};
use serde::Serialize;
use std::collections::BTreeSet;
use std::io::Read;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default, Serialize)]
pub struct ProjectReadiness {
    pub project_id: String,
    pub slug: String,
    pub pending_total: usize,
    pub trivial_noise_count: usize,
    pub hot_in_flight_sessions: usize,
    pub eligible_sessions: usize,
    pub eligible_wal_count: usize,
    pub signal_score: f64,
    pub completed_sessions: i64,
    pub oldest_eligible_ts: i64,
    pub oldest_completed_age_sec: i64,
    pub wal_due: bool,
    pub drift_due: bool,
    pub periodic_audit_due: bool,
    pub stale_drift_count: usize,
    pub symbol_modified_count: usize,
    pub unverified_ttl_count: usize,
    pub triggerable_task_count: usize,
    pub human_attention: HumanAttentionSummary,
    pub gov_work_digest: String,
    pub in_governance_cooldown: bool,
    pub gov_cooldown_until: i64,
    pub dispatch_state: String,
    pub next_retry_at: i64,
    pub priority_tier: Option<DispatchPriorityTier>,
    pub is_due: bool,
    pub reason: String,
}

/// Evaluate readiness without prior `gc_state` (defaults to fresh idle state).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_project_readiness(
    vault: &VaultStore,
    project_id: &str,
    slug: &str,
    root_path: &str,
    cfg: &Config,
    trigger_mode: GcTriggerMode,
    force_hot: bool,
    now: i64,
) -> AppResult<(ProjectReadiness, PartitionedWal)> {
    let default_state = GcStateRecord {
        project_id: project_id.to_string(),
        dispatch_state: "idle".to_string(),
        ..GcStateRecord::default()
    };
    evaluate_project_readiness_with_state(
        vault,
        project_id,
        slug,
        root_path,
        cfg,
        trigger_mode,
        force_hot,
        now,
        &default_state,
    )
}

/// Full readiness evaluation backed by Single Source of Truth `plan_project_dream_work`,
/// `gc_state` cooldown/backoff/dispatch state, and `DispatchPriorityTier`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_project_readiness_with_state(
    vault: &VaultStore,
    project_id: &str,
    slug: &str,
    root_path: &str,
    cfg: &Config,
    trigger_mode: GcTriggerMode,
    force_hot: bool,
    now: i64,
    gc_state: &GcStateRecord,
) -> AppResult<(ProjectReadiness, PartitionedWal)> {
    let raw = load_pending_wal_events(vault, project_id, 1000)?;
    let pending_total = raw.len();
    let part = partition_pending_wal_sessions(raw, cfg, now, force_hot);
    let trivial_noise_count: usize = part.trivial_noise.iter().map(|(_, e)| e.len()).sum();
    let eligible_wal_count: usize = part.eligible.iter().map(|(_, _, e)| e.len()).sum();
    let mut signal_score = 0.0f64;
    let mut completed_sessions = 0i64;
    let mut oldest_eligible_ts = 0i64;
    let mut oldest_completed_ts = 0i64;

    for (min_ts, _, evs) in &part.eligible {
        if oldest_eligible_ts == 0 || *min_ts < oldest_eligible_ts {
            oldest_eligible_ts = *min_ts;
        }
        let (sc, is_completed, sess_max_ts) = compute_session_signal_score(evs);
        signal_score += sc;
        if is_completed {
            completed_sessions += 1;
            if oldest_completed_ts == 0 || sess_max_ts < oldest_completed_ts {
                oldest_completed_ts = sess_max_ts;
            }
        }
    }
    let oldest_completed_age_sec = if oldest_completed_ts > 0 {
        (now - oldest_completed_ts).max(0)
    } else {
        0
    };
    let age_cut = now - cfg.gc.watermark_age_hours.max(1) * 3600;

    let mut scan_cache = ag_mem_store::AnchorScanCache::new();
    let plan = plan_project_dream_work_with_options(
        vault,
        project_id,
        root_path,
        cfg,
        gc_state.last_audit_at,
        now,
        PlanWorkOptions {
            include_piggyback: false,
        },
        &mut scan_cache,
    )?;

    let age_watermark_due = oldest_eligible_ts > 0
        && oldest_eligible_ts <= age_cut
        && (signal_score >= 2.0
            || completed_sessions >= 1
            || eligible_wal_count >= 3
            || (now - oldest_eligible_ts) >= cfg.gc.watermark_age_hours.max(1) * 3 * 3600);

    let wal_due = !part.eligible.is_empty()
        && (trigger_mode == GcTriggerMode::Manual
            || signal_score >= cfg.gc.watermark_signal_score
            || (completed_sessions >= 1
                && oldest_completed_age_sec >= cfg.gc.completed_session_age_sec)
            || eligible_wal_count >= cfg.gc.watermark_count
            || age_watermark_due);
    let drift_due = plan.drift_due;
    let periodic_audit_due = plan.periodic_audit_due;
    let gov_due = drift_due || periodic_audit_due;

    let in_governance_cooldown =
        gov_due && is_in_governance_cooldown(gc_state, &plan, wal_due, trigger_mode, now);

    let (is_due, priority_tier, reason) = if gc_state.dispatch_state == "dispatched" {
        (false, None, "already_dispatched".to_string())
    } else if gc_state.next_retry_at > now && trigger_mode == GcTriggerMode::Cron {
        (false, None, "backoff_deferred".to_string())
    } else if wal_due {
        let r = if trigger_mode == GcTriggerMode::Manual {
            "manual_trigger"
        } else if signal_score >= cfg.gc.watermark_signal_score {
            "signal_watermark"
        } else if completed_sessions >= 1
            && oldest_completed_age_sec >= cfg.gc.completed_session_age_sec
        {
            "completed_session_age"
        } else if eligible_wal_count >= cfg.gc.watermark_count {
            "count_watermark"
        } else {
            "age_watermark"
        };
        (true, Some(DispatchPriorityTier::WalDue), r.to_string())
    } else if in_governance_cooldown {
        (false, None, "governance_cooldown".to_string())
    } else if drift_due {
        (
            true,
            Some(DispatchPriorityTier::DriftDue),
            "drift_due".to_string(),
        )
    } else if periodic_audit_due {
        (
            true,
            Some(DispatchPriorityTier::PeriodicAuditDue),
            "periodic_audit".to_string(),
        )
    } else if !part.hot_in_flight.is_empty() {
        (false, None, "quiescent_deferred".to_string())
    } else if trivial_noise_count > 0 {
        (false, None, "trivial_noise_only".to_string())
    } else if part.eligible.is_empty() {
        (false, None, "no_pending_wal".to_string())
    } else {
        (false, None, "below_watermark".to_string())
    };

    let readiness = ProjectReadiness {
        project_id: project_id.to_string(),
        slug: slug.to_string(),
        pending_total,
        trivial_noise_count,
        hot_in_flight_sessions: part.hot_in_flight.len(),
        eligible_sessions: part.eligible.len(),
        eligible_wal_count,
        signal_score: (signal_score * 100.0).round() / 100.0,
        completed_sessions,
        oldest_eligible_ts,
        oldest_completed_age_sec,
        wal_due,
        drift_due,
        periodic_audit_due,
        stale_drift_count: plan.stale_drift_count,
        symbol_modified_count: plan.symbol_modified_count,
        unverified_ttl_count: plan.unverified_ttl_count,
        triggerable_task_count: plan.triggerable_tasks.len(),
        human_attention: plan.human_attention,
        gov_work_digest: plan.gov_work_digest,
        in_governance_cooldown,
        gov_cooldown_until: gc_state.gov_cooldown_until,
        dispatch_state: gc_state.dispatch_state.clone(),
        next_retry_at: gc_state.next_retry_at,
        priority_tier,
        is_due,
        reason,
    };
    Ok((readiness, part))
}

/// Unified auto-pick for MCP `prepare_dream` when neither `workspace_path` nor `project_id` is passed.
/// Reuses `evaluate_project_readiness_with_state` + `DispatchPriorityTier` (zero split logic).
pub fn pick_ready_project_for_dream(
    layout: &DataLayout,
    cfg: &Config,
    now: i64,
    policy: &WorkspacePolicy,
) -> AppResult<Option<ProjectRecord>> {
    let Some(rt) = RuntimeStore::open_ro(&layout.runtime_db())? else {
        return Ok(None);
    };
    let mut candidates: Vec<(DispatchPriorityTier, u8, f64, i64, i64, ProjectRecord)> = Vec::new();
    let urgent_age_sec = cfg.gc.watermark_age_hours.max(1) * 3 * 3600;
    for p in rt.list_projects()? {
        if !policy.allows_path(&p.root_path) {
            continue;
        }
        let vp = layout.vaults_dir().join(&p.vault_file);
        let Ok(Some(pv)) = VaultStore::open_ro(&vp) else {
            continue;
        };
        let pst = rt.get_gc_state(&p.project_id)?;
        let (rdy, _) = evaluate_project_readiness_with_state(
            &pv,
            &p.project_id,
            &p.slug,
            &p.root_path,
            cfg,
            GcTriggerMode::Manual,
            false,
            now,
            &pst,
        )?;
        if rdy.is_due {
            let tier = rdy.priority_tier.unwrap_or(DispatchPriorityTier::DriftDue);
            let oldest_sort = if rdy.oldest_eligible_ts > 0 {
                rdy.oldest_eligible_ts
            } else {
                i64::MAX
            };
            let urgent_bucket: u8 = if rdy.oldest_eligible_ts > 0
                && (now - rdy.oldest_eligible_ts) >= urgent_age_sec
            {
                0
            } else {
                1
            };
            candidates.push((
                tier,
                urgent_bucket,
                -rdy.signal_score,
                oldest_sort,
                pst.last_gc_at,
                p,
            ));
        }
    }
    if layout.global_vault_db().exists() {
        if let Ok(Some(gv)) = VaultStore::open_ro(&layout.global_vault_db()) {
            let gst = rt.get_gc_state(GLOBAL_PROJECT_ID)?;
            let (g_rdy, _) = evaluate_project_readiness_with_state(
                &gv,
                GLOBAL_PROJECT_ID,
                GLOBAL_SLUG,
                "",
                cfg,
                GcTriggerMode::Manual,
                false,
                now,
                &gst,
            )?;
            if g_rdy.is_due && g_rdy.periodic_audit_due {
                candidates.push((
                    DispatchPriorityTier::PeriodicAuditDue,
                    1,
                    0.0,
                    i64::MAX,
                    gst.last_gc_at,
                    ProjectRecord {
                        project_id: GLOBAL_PROJECT_ID.to_string(),
                        slug: GLOBAL_SLUG.to_string(),
                        root_path: String::new(),
                        remote_hash: String::new(),
                        canonical_remote_hash: String::new(),
                        default_branch: "*".to_string(),
                        vault_file: "__global__.db".to_string(),
                        pending_wal_count: 0,
                        oldest_pending_ts: 0,
                        last_seen_at: now,
                        created_at: now,
                    },
                ));
            }
        }
    }
    candidates.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.total_cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
            .then_with(|| a.4.cmp(&b.4))
    });
    Ok(candidates.into_iter().next().map(|(_, _, _, _, _, p)| p))
}

pub fn gc_prune_all(
    layout: &DataLayout,
    cfg: &Config,
    target_project_id: Option<&str>,
    policy: &WorkspacePolicy,
) -> AppResult<serde_json::Value> {
    let now = now_ts();
    let wal_cutoff = now - cfg.retention.wal_prune_days.max(1) * 86_400;
    let lease_cutoff = now - cfg.retention.wal_idempotency_days.max(1) * 86_400;
    let mut pruned_wal = 0usize;
    let mut pruned_episodes = 0usize;
    let mut pruned_leases = 0usize;
    let mut pruned_idem = 0usize;
    let mut reclaimed_leases = 0usize;

    let rt = RuntimeStore::open_rw(&layout.runtime_db())?;
    let expired_cmds = rt.expire_stale_pending_cmds_all(1800, 7200, now)?;
    let pruned_roots = rt.prune_dead_project_roots(7 * 86_400, now)?;
    let (pruned_sessions, pruned_cmds) =
        rt.prune_old_runtime(cfg.retention.session_seen_days, now)?;

    let prune_single_vault = |v: &VaultStore| -> AppResult<(usize, usize, usize, usize, usize)> {
        let rec = reclaim_expired_leases(v, now)?;
        let idem = v.prune_expired_idempotency(now)?;
        let _ = v.prune_expired_reconcile_tickets(now);
        let pw = v
            .conn()
            .execute(
                "DELETE FROM wal_events WHERE processed_state IN ('distilled', 'pruned') AND created_at < ?1",
                [wal_cutoff],
            )
            .unwrap_or(0);
        let pe = v
            .conn()
            .execute(
                "DELETE FROM wal_episodes WHERE event_count = 0 AND updated_at < ?1",
                [lease_cutoff],
            )
            .unwrap_or(0);
        let pl = v
            .conn()
            .execute(
                "DELETE FROM gc_leases WHERE status IN ('committed', 'released', 'expired') AND expires_at < ?1",
                [lease_cutoff],
            )
            .unwrap_or(0);
        let _ = v.conn().execute_batch("PRAGMA incremental_vacuum(200);");
        let _ = v.checkpoint_wal_truncate();
        Ok((rec, idem, pw, pe, pl))
    };

    if (target_project_id.is_none() || target_project_id == Some(GLOBAL_PROJECT_ID))
        && layout.global_vault_db().exists()
    {
        let gv = VaultStore::open_rw(&layout.global_vault_db())?;
        let (rec, idem, pw, pe, pl) = prune_single_vault(&gv)?;
        reclaimed_leases += rec;
        pruned_idem += idem;
        pruned_wal += pw;
        pruned_episodes += pe;
        pruned_leases += pl;
    }

    let projects = rt.list_projects()?;
    let mut seen_vaults: BTreeSet<String> = BTreeSet::new();
    for p in projects {
        if !policy.allows_path(&p.root_path) {
            continue;
        }
        if let Some(tpid) = target_project_id {
            if p.project_id != tpid {
                continue;
            }
        }
        if !seen_vaults.insert(p.vault_file.clone()) {
            continue;
        }
        let vp = layout.vaults_dir().join(&p.vault_file);
        if !vp.exists() {
            continue;
        }
        let v = VaultStore::open_rw(&vp)?;
        let (rec, idem, pw, pe, pl) = prune_single_vault(&v)?;
        reclaimed_leases += rec;
        pruned_idem += idem;
        pruned_wal += pw;
        pruned_episodes += pe;
        pruned_leases += pl;
        let (pend, old) = v.pending_wal_stats(&p.project_id)?;
        let _ = rt.update_project_pending_stats(&p.project_id, pend, old, now);
    }

    let pruned_telemetry = if layout.telemetry_db().exists() {
        let tel = TelemetryStore::open_rw(&layout.telemetry_db(), cfg.telemetry.busy_timeout_ms)?;
        let n = tel.prune_retention(&cfg.retention, now)?;
        let _ = tel.checkpoint_wal_truncate();
        n
    } else {
        0
    };
    let _ = rt.checkpoint_wal_truncate();

    Ok(serde_json::json!({
        "pruned_wal_events": pruned_wal,
        "pruned_empty_episodes": pruned_episodes,
        "pruned_closed_leases": pruned_leases,
        "pruned_idempotency": pruned_idem,
        "reclaimed_leases": reclaimed_leases,
        "expired_pending_cmds": expired_cmds,
        "pruned_project_roots": pruned_roots,
        "pruned_sessions": pruned_sessions,
        "pruned_pending_cmds": pruned_cmds,
        "pruned_telemetry": pruned_telemetry,
    }))
}

struct SpawnOutput {
    ok: bool,
    stdout: String,
    stderr_tail: String,
}

fn opt_conv_hash(cid: &str) -> String {
    let trimmed = cid.trim();
    if trimmed.is_empty() {
        String::new()
    } else {
        ag_mem_types::conv_hash(trimmed)
    }
}

/// Drain a child pipe completely to EOF so verbose children never get killed by `SIGPIPE`,
/// while keeping memory strictly bounded to `MAX_SPAWN_CAPTURE_BYTES`:
/// - `keep_tail == false` (stdout): retains the leading `MAX_SPAWN_CAPTURE_BYTES`.
/// - `keep_tail == true` (stderr): retains the trailing `MAX_SPAWN_CAPTURE_BYTES` so late errors
///   are never truncated away by verbose early output.
fn read_pipe_bounded<R: Read + Send + 'static>(
    pipe: Option<R>,
    keep_tail: bool,
) -> std::sync::mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = pipe {
            let mut chunk = [0u8; 4096];
            loop {
                match r.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if !keep_tail {
                            let rem = MAX_SPAWN_CAPTURE_BYTES.saturating_sub(buf.len());
                            if rem > 0 {
                                buf.extend_from_slice(&chunk[..n.min(rem)]);
                            }
                        } else if n >= MAX_SPAWN_CAPTURE_BYTES {
                            buf.clear();
                            buf.extend_from_slice(&chunk[n - MAX_SPAWN_CAPTURE_BYTES..n]);
                        } else {
                            let total = buf.len() + n;
                            if total > MAX_SPAWN_CAPTURE_BYTES {
                                buf.drain(..total - MAX_SPAWN_CAPTURE_BYTES);
                            }
                            buf.extend_from_slice(&chunk[..n]);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }
        let _ = tx.send(buf);
    });
    rx
}

fn extract_conversation_id(stdout: &str, stderr: &str) -> String {
    fn find_in_json(val: &serde_json::Value) -> Option<String> {
        for ptr in [
            "/response/newConversation/conversationId",
            "/conversationId",
            "/conversation_id",
        ] {
            if let Some(s) = val.pointer(ptr).and_then(serde_json::Value::as_str) {
                if !s.trim().is_empty() {
                    return Some(s.trim().to_string());
                }
            }
        }
        None
    }
    for text in [stdout, stderr] {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(id) = find_in_json(&val) {
                return id;
            }
        }
        if let (Some(start), Some(end)) = (trimmed.find('{'), trimmed.rfind('}')) {
            if end > start {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&trimmed[start..=end]) {
                    if let Some(id) = find_in_json(&val) {
                        return id;
                    }
                }
            }
        }
    }
    String::new()
}

/// Non-destructively poll whether child `pid` has exited WITHOUT reaping it (`WNOWAIT`),
/// keeping the leader's PID & PGID reserved by the kernel until `SIGKILL` finishes clearing
/// any surviving grandchildren in the isolated process group.
#[cfg(unix)]
fn child_exited_without_reaping(pid: u32) -> bool {
    loop {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc == 0 {
            return info.si_signo != 0;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return true;
    }
}

fn run_spawn_with_timeout(prog: &str, args: &[String], timeout_sec: u64) -> SpawnOutput {
    let mut cmd = std::process::Command::new(prog);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Isolate child into its own process group (pgid == child.id()) so timeouts terminate
        // the entire process tree including wrapper grandchildren holding stdout/stderr FDs.
        cmd.process_group(0);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return SpawnOutput {
                ok: false,
                stdout: String::new(),
                stderr_tail: scrub_text(&e.to_string(), 512),
            };
        }
    };
    let out_rx = read_pipe_bounded(child.stdout.take(), false);
    let err_rx = read_pipe_bounded(child.stderr.take(), true);
    let deadline = Instant::now() + Duration::from_secs(timeout_sec.max(1));
    let mut ok = false;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                ok = status.success();
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    #[cfg(unix)]
                    {
                        let raw_pid = child.id();
                        let pgid = -(raw_pid as libc::pid_t);
                        if pgid < 0 {
                            unsafe {
                                libc::kill(pgid, libc::SIGTERM);
                            }
                            let grace = Instant::now() + Duration::from_secs(5);
                            while Instant::now() < grace {
                                if child_exited_without_reaping(raw_pid) {
                                    break;
                                }
                                std::thread::sleep(Duration::from_millis(50));
                            }
                            // Kill any surviving grandchildren in the isolated process group
                            // STRICTLY BEFORE reaping the leader (whose PID/PGID remains reserved
                            // as an unreaped zombie until `child.wait()` below).
                            unsafe {
                                libc::kill(pgid, libc::SIGKILL);
                            }
                        }
                        let _ = child.wait();
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = child.kill();
                        let _ = child.wait();
                    }
                    ok = false;
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => break,
        }
    }
    // Shared bounded pipe drain deadline (<= 2s total across both stdout and stderr): prevents
    // any stray daemonized grandchild holding FDs open from stalling `gc-gate`.
    let drain_deadline = Instant::now() + Duration::from_secs(2);
    let out_bytes = out_rx
        .recv_timeout(drain_deadline.saturating_duration_since(Instant::now()))
        .unwrap_or_default();
    let err_bytes = err_rx
        .recv_timeout(drain_deadline.saturating_duration_since(Instant::now()))
        .unwrap_or_default();
    let stdout = String::from_utf8_lossy(&out_bytes).into_owned();
    let stderr_raw = String::from_utf8_lossy(&err_bytes);
    let tail_slice = if stderr_raw.len() > 512 {
        let mut s = stderr_raw.len() - 512;
        while s < stderr_raw.len() && !stderr_raw.is_char_boundary(s) {
            s += 1;
        }
        &stderr_raw[s..]
    } else {
        &stderr_raw
    };
    SpawnOutput {
        ok,
        stdout,
        stderr_tail: scrub_text(tail_slice.trim(), 512),
    }
}

fn settle_dispatched_projects(
    layout: &DataLayout,
    rt: &RuntimeStore,
    cfg: &Config,
    policy: &WorkspacePolicy,
    target_project_id: Option<&str>,
    now: i64,
) -> usize {
    let mut settled = 0usize;
    let Ok(dispatched) = rt.list_dispatched_gc_states() else {
        return 0;
    };
    for pst in dispatched {
        if let Some(tpid) = target_project_id {
            if pst.project_id != tpid {
                continue;
            }
        }
        let proj = if pst.project_id == GLOBAL_PROJECT_ID {
            ProjectRecord {
                project_id: GLOBAL_PROJECT_ID.to_string(),
                slug: GLOBAL_SLUG.to_string(),
                root_path: String::new(),
                remote_hash: String::new(),
                canonical_remote_hash: String::new(),
                default_branch: "*".to_string(),
                vault_file: "__global__.db".to_string(),
                pending_wal_count: 0,
                oldest_pending_ts: 0,
                last_seen_at: now,
                created_at: now,
            }
        } else {
            let Ok(Some(proj)) = rt.get_project_by_id(&pst.project_id) else {
                let run_id = pst.dispatch_run_id.clone();
                if !run_id.is_empty() {
                    TelemetryStore::record_gc_run_settle_best_effort(
                        &layout.telemetry_db(),
                        &cfg.telemetry,
                        &run_id,
                        now,
                        "deregistered_cleaned",
                        "",
                    );
                }
                let _ = rt.delete_gc_state(&pst.project_id);
                settled += 1;
                continue;
            };
            if !policy.allows_path(&proj.root_path) {
                continue;
            }
            proj
        };
        let vp = if proj.project_id == GLOBAL_PROJECT_ID {
            layout.global_vault_db()
        } else {
            layout.vaults_dir().join(&proj.vault_file)
        };
        let Ok(Some(pv)) = VaultStore::open_ro(&vp) else {
            continue;
        };
        let prev_conv = pst.dispatch_conv_id.clone();
        let prev_dispatched_at = pst.dispatched_at;
        let run_id = pst.dispatch_run_id.clone();
        match settle_dispatch_run_with_plan(
            rt,
            &pv,
            &proj.project_id,
            &proj.root_path,
            &run_id,
            SettleTrigger::GateReconcile,
            cfg,
            now,
            None,
            Some((&layout.telemetry_db(), &cfg.telemetry)),
        ) {
            Ok(SettleOutcome::SettledIdle | SettleOutcome::SettledCooldown) => {
                settled += 1;
            }
            Ok(SettleOutcome::TimeoutReclaimed) => {
                let updated_fail = rt
                    .get_gc_state(&proj.project_id)
                    .map(|s| s.fail_count)
                    .unwrap_or(pst.fail_count + 1);
                let prev_conv_hash = opt_conv_hash(&prev_conv);
                TelemetryStore::log_best_effort(
                    &layout.telemetry_db(),
                    "gc_gate",
                    "settle",
                    "warn",
                    &proj.project_id,
                    &proj.slug,
                    &prev_conv_hash,
                    0.0,
                    "timeout_reclaimed",
                    "dispatched Dreaming session timed out with zero progress",
                    &serde_json::json!({
                        "dispatch_run_id": run_id,
                        "conversation_id": prev_conv,
                        "dispatched_at": prev_dispatched_at,
                        "fail_count": updated_fail,
                    }),
                );
                settled += 1;
            }
            Ok(
                SettleOutcome::StillActive
                | SettleOutcome::StillInFlight
                | SettleOutcome::SkippedCasMismatch,
            )
            | Err(_) => {}
        }
    }
    settled
}

pub fn run_gc_gate(
    layout: &DataLayout,
    cfg: &Config,
    spawn_cmd: &[String],
) -> AppResult<serde_json::Value> {
    run_gc_gate_with_opts(layout, cfg, spawn_cmd, GcTriggerMode::Cron, false, None)
}

/// Unified v10 `gc-gate` execution:
/// - All 4 maintenance loops strictly enforce `target_project_id` + `WorkspacePolicy`.
/// - `__global__.db` sweep interval driven by `cfg.drift.bg_sweep_interval_sec`.
/// - Run-keyed settlement via `gc::fsm::settle_dispatch_run` (`dispatch_run_id`).
/// - Priority dispatch `WalDue > DriftDue > PeriodicAuditDue` + independent governance cooldown.
/// - Replaces `{DUE_PROJECT_ID}` and `{DISPATCH_RUN_ID}` in `spawn_cmd`.
pub fn run_gc_gate_with_opts(
    layout: &DataLayout,
    cfg: &Config,
    spawn_cmd: &[String],
    trigger_mode: GcTriggerMode,
    force_hot: bool,
    target_project_id: Option<&str>,
) -> AppResult<serde_json::Value> {
    let t0 = Instant::now();
    let now = now_ts();
    let run_id = format!("G-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let rt = RuntimeStore::open_rw(&layout.runtime_db())?;

    let Some(_lease_guard) = rt.try_acquire_coord_lease_guard("gc_gate", 60, now)? else {
        let rec = GcRunRecord {
            run_id: run_id.clone(),
            ts: now,
            trigger_mode: trigger_mode.as_str().to_string(),
            decision: "busy_lease_held".to_string(),
            skip_reason_code: "coord_lease_busy".to_string(),
            duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
            ..GcRunRecord::default()
        };
        TelemetryStore::log_gc_run_best_effort(&layout.telemetry_db(), &cfg.telemetry, &rec);
        eprintln!(
            "{}",
            serde_json::json!({"gc_gate": "busy_lease_held", "run_id": run_id, "trigger": trigger_mode.as_str()})
        );
        return Ok(serde_json::json!({ "status": "busy_lease_held", "run_id": run_id }));
    };

    let policy = WorkspacePolicy::from_env();
    let mut rec = GcRunRecord {
        run_id: run_id.clone(),
        ts: now,
        trigger_mode: trigger_mode.as_str().to_string(),
        decision: "idle".to_string(),
        readiness_json: "[]".to_string(),
        ..GcRunRecord::default()
    };

    let outcome = (|| -> AppResult<serde_json::Value> {
        let mut last_prune_at = rt.get_meta_i64("gc_gate.last_prune_at")?;
        let mut last_backup_at = rt.get_meta_i64("gc_gate.last_backup_at")?;
        let last_global_sweep = rt.get_meta_i64("gc_gate.global_last_sweep_at")?;
        let mut did_prune = false;
        let mut did_backup = false;
        let mut backup_failed = false;
        let mut backup_skipped_hard_cap = false;
        let mut evicted_backups = 0usize;
        let mut swept_projects = 0usize;
        let mut global_swept = false;

        // Loop 1: Prune / expired lease reclamation (strictly honors target_project_id + policy)
        if now - last_prune_at >= 86_400 {
            let _ = gc_prune_all(layout, cfg, target_project_id, &policy)?;
            if target_project_id.is_none() {
                last_prune_at = now;
                rt.set_meta_i64("gc_gate.last_prune_at", last_prune_at)?;
            }
            did_prune = true;
        } else {
            if (target_project_id.is_none() || target_project_id == Some(GLOBAL_PROJECT_ID))
                && layout.global_vault_db().exists()
            {
                if let Ok(gv) = VaultStore::open_rw(&layout.global_vault_db()) {
                    let _ = reclaim_expired_leases(&gv, now);
                }
            }
            for p in rt.list_projects()? {
                if !policy.allows_path(&p.root_path) {
                    continue;
                }
                if let Some(tpid) = target_project_id {
                    if p.project_id != tpid {
                        continue;
                    }
                }
                let vp = layout.vaults_dir().join(&p.vault_file);
                if vp.exists() {
                    if let Ok(pv) = VaultStore::open_rw(&vp) {
                        if reclaim_expired_leases(&pv, now).unwrap_or(0) > 0 {
                            if let Ok((pend, old)) = pv.pending_wal_stats(&p.project_id) {
                                let _ =
                                    rt.update_project_pending_stats(&p.project_id, pend, old, now);
                            }
                        }
                    }
                }
            }
        }

        // Loop 2: Run-keyed settlement of in-flight dispatches (honors target_project_id + policy)
        let settled_dispatches =
            settle_dispatched_projects(layout, &rt, cfg, &policy, target_project_id, now);

        // Loop 2.5: Crash-safe split-WAL reconciliation before Tier-0 sweeps & Loop 4 readiness
        // (uses its own non-blocking `coord_leases("wal_rehome")` guard).
        let _ = super::rehome::reconcile_split_wal_sessions(
            layout,
            &rt,
            &policy,
            cfg,
            now,
            false,
            false,
            target_project_id,
            None,
            None,
        );

        // Loop 3: Tier-0 sweeps (honors target_project_id + policy + cfg.drift.bg_sweep_interval_sec)
        let bg_interval = cfg.drift.bg_sweep_interval_sec.max(60);
        let sweep_deadline_ms = cfg.drift.gc_sweep_deadline_sec.max(1) * 1000;

        if (target_project_id.is_none() || target_project_id == Some(GLOBAL_PROJECT_ID))
            && layout.global_vault_db().exists()
            && (last_global_sweep == 0
                || (now - last_global_sweep) >= bg_interval
                || trigger_mode == GcTriggerMode::Manual)
        {
            if let Ok(gv) = VaultStore::open_rw(&layout.global_vault_db()) {
                if run_tier0_sweep_with_policy(
                    &gv,
                    None,
                    GLOBAL_PROJECT_ID,
                    "",
                    "*",
                    cfg,
                    sweep_deadline_ms,
                    &policy,
                )
                .is_ok()
                {
                    let _ = rt.set_meta_i64("gc_gate.global_last_sweep_at", now);
                    global_swept = true;
                    swept_projects += 1;
                }
            }
        }

        for p in rt.list_projects()? {
            if !policy.allows_path(&p.root_path) {
                continue;
            }
            if let Some(tpid) = target_project_id {
                if p.project_id != tpid {
                    continue;
                }
            }
            let mut st = rt.get_gc_state(&p.project_id)?;
            if st.last_sweep_at == 0
                || (now - st.last_sweep_at) >= bg_interval
                || trigger_mode == GcTriggerMode::Manual
            {
                let vp = layout.vaults_dir().join(&p.vault_file);
                let mut sweep_outcome = "ok".to_string();
                if vp.exists() {
                    if let Ok(pv) = VaultStore::open_rw(&vp) {
                        if let Ok(rep) = run_tier0_sweep_with_policy(
                            &pv,
                            Some(&rt),
                            &p.project_id,
                            &p.root_path,
                            &p.default_branch,
                            cfg,
                            sweep_deadline_ms,
                            &policy,
                        ) {
                            swept_projects += 1;
                            if rep.timed_out {
                                sweep_outcome = "partial_timeout".to_string();
                            } else if rep.skipped_unreadable_root {
                                sweep_outcome = "skipped_unreadable_root".to_string();
                                TelemetryStore::log_best_effort(
                                    &layout.telemetry_db(),
                                    "gc_gate",
                                    "sweep",
                                    "warn",
                                    &p.project_id,
                                    &p.slug,
                                    "",
                                    0.0,
                                    "skipped_unreadable_root",
                                    "project root unreadable in sidecar sandbox; run ag-memory doctor --sync-sidecar",
                                    &serde_json::json!({ "root_path": p.root_path }),
                                );
                            }
                        }
                    }
                }
                st.last_sweep_at = now;
                st.last_sweep_outcome = sweep_outcome;
                st.updated_at = now;
                let _ = rt.save_gc_state(&st);
            }
        }

        if target_project_id.is_none()
            && now - last_backup_at >= cfg.gc.backup_interval_hours.max(1) * 3600
        {
            let evict_rep = evict_old_backups(
                &layout.backups_dir(),
                cfg.gc.backup_retain_count,
                cfg.gc.backup_hard_cap,
            )
            .unwrap_or_default();
            evicted_backups = evict_rep.evicted.len();

            if evict_rep.at_hard_cap {
                backup_skipped_hard_cap = true;
                TelemetryStore::log_best_effort(
                    &layout.telemetry_db(),
                    "gc_gate",
                    "backup",
                    "warn",
                    "",
                    "",
                    "",
                    0.0,
                    "skipped_hard_cap",
                    "auto-* backup directory at hard cap after Trash eviction",
                    &serde_json::json!({
                        "remaining": evict_rep.remaining,
                        "hard_cap": cfg.gc.backup_hard_cap,
                    }),
                );
            } else {
                let bdir = layout.backups_dir().join(format!("auto-{now}"));
                match create_backup_v2(layout, &bdir) {
                    Ok(_) => {
                        last_backup_at = now;
                        rt.set_meta_i64("gc_gate.last_backup_at", last_backup_at)?;
                        did_backup = true;
                    }
                    Err(err) => {
                        backup_failed = true;
                        TelemetryStore::log_best_effort(
                            &layout.telemetry_db(),
                            "gc_gate",
                            "backup",
                            "error",
                            "",
                            "",
                            "",
                            0.0,
                            "backup_failed",
                            &err.to_string(),
                            &serde_json::json!({ "backup_dir": bdir.display().to_string() }),
                        );
                    }
                }
            }
        }

        // Loop 4: 3-way Dreaming readiness across allowed projects (WalDue > DriftDue > PeriodicAuditDue)
        let mut readiness_list: Vec<ProjectReadiness> = Vec::new();
        let mut due_candidates: Vec<(
            DispatchPriorityTier,
            u8,
            f64,
            i64,
            i64,
            ProjectRecord,
            ProjectReadiness,
        )> = Vec::new();
        let urgent_age_sec = cfg.gc.watermark_age_hours.max(1) * 3 * 3600;
        let mut any_quiescent = false;
        let mut any_backoff = false;
        let mut any_dispatched = false;
        let mut any_gov_cooldown = false;
        let mut any_noise_pruned = false;

        for p in rt.list_projects()? {
            if !policy.allows_path(&p.root_path) {
                continue;
            }
            if let Some(tpid) = target_project_id {
                if p.project_id != tpid {
                    continue;
                }
            }
            let vp = layout.vaults_dir().join(&p.vault_file);
            let Ok(pv) = VaultStore::open_rw(&vp) else {
                continue;
            };
            let pst = rt.get_gc_state(&p.project_id)?;
            let (readiness, part) = evaluate_project_readiness_with_state(
                &pv,
                &p.project_id,
                &p.slug,
                &p.root_path,
                cfg,
                trigger_mode,
                force_hot,
                now,
                &pst,
            )?;

            if !part.trivial_noise.is_empty() {
                if let Ok(n) = pv.with_write_tx("gc_gate_prune_noise", |v| {
                    prune_noise_sessions_in_tx(v, &p.project_id, &part.trivial_noise, now)
                }) {
                    if n > 0 {
                        any_noise_pruned = true;
                        if let Ok((pend, old)) = pv.pending_wal_stats(&p.project_id) {
                            let _ = rt.update_project_pending_stats(&p.project_id, pend, old, now);
                        }
                    }
                }
            }

            if readiness.reason == "already_dispatched" {
                any_dispatched = true;
                readiness_list.push(readiness);
                continue;
            }
            if readiness.reason == "backoff_deferred" {
                any_backoff = true;
                readiness_list.push(readiness);
                continue;
            }
            if readiness.reason == "governance_cooldown" {
                any_gov_cooldown = true;
                readiness_list.push(readiness);
                continue;
            }
            if readiness.reason == "quiescent_deferred" {
                any_quiescent = true;
            }
            if readiness.is_due {
                let tier = readiness
                    .priority_tier
                    .unwrap_or(DispatchPriorityTier::DriftDue);
                let oldest_sort = if readiness.oldest_eligible_ts > 0 {
                    readiness.oldest_eligible_ts
                } else {
                    i64::MAX
                };
                let urgent_bucket: u8 = if readiness.oldest_eligible_ts > 0
                    && (now - readiness.oldest_eligible_ts) >= urgent_age_sec
                {
                    0
                } else {
                    1
                };
                due_candidates.push((
                    tier,
                    urgent_bucket,
                    -readiness.signal_score,
                    oldest_sort,
                    pst.last_gc_at,
                    p,
                    readiness.clone(),
                ));
            }
            readiness_list.push(readiness);
        }

        // Also evaluate `__global__.db` for periodic TTL audit readiness so expired global memories
        // have a genuine Dreaming governance closure (Tier PeriodicAuditDue, never preempts projects' WalDue/DriftDue).
        if (target_project_id.is_none() || target_project_id == Some(GLOBAL_PROJECT_ID))
            && layout.global_vault_db().exists()
        {
            if let Ok(gv) = VaultStore::open_rw(&layout.global_vault_db()) {
                let gst = rt.get_gc_state(GLOBAL_PROJECT_ID)?;
                let (g_rdy, _) = evaluate_project_readiness_with_state(
                    &gv,
                    GLOBAL_PROJECT_ID,
                    GLOBAL_SLUG,
                    "",
                    cfg,
                    trigger_mode,
                    false,
                    now,
                    &gst,
                )?;
                if g_rdy.reason == "already_dispatched" {
                    any_dispatched = true;
                } else if g_rdy.reason == "backoff_deferred" {
                    any_backoff = true;
                } else if g_rdy.reason == "governance_cooldown" {
                    any_gov_cooldown = true;
                } else if g_rdy.is_due && g_rdy.periodic_audit_due {
                    let g_rec = ProjectRecord {
                        project_id: GLOBAL_PROJECT_ID.to_string(),
                        slug: GLOBAL_SLUG.to_string(),
                        root_path: String::new(),
                        remote_hash: String::new(),
                        canonical_remote_hash: String::new(),
                        default_branch: "*".to_string(),
                        vault_file: "__global__.db".to_string(),
                        pending_wal_count: 0,
                        oldest_pending_ts: 0,
                        last_seen_at: now,
                        created_at: now,
                    };
                    due_candidates.push((
                        DispatchPriorityTier::PeriodicAuditDue,
                        1,
                        0.0,
                        i64::MAX,
                        gst.last_gc_at,
                        g_rec,
                        g_rdy.clone(),
                    ));
                }
                if g_rdy.unverified_ttl_count > 0 || target_project_id == Some(GLOBAL_PROJECT_ID) {
                    readiness_list.push(g_rdy);
                }
            }
        }

        due_candidates.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.total_cmp(&b.2))
                .then_with(|| a.3.cmp(&b.3))
                .then_with(|| a.4.cmp(&b.4))
        });

        let selected = due_candidates.into_iter().next();
        let mut spawned = false;
        let mut conversation_id = String::new();
        let mut spawned_model: Option<String> = None;
        let decision: &str;
        let mut skip_reason_code = String::new();
        let mut due_project_id: Option<String> = None;
        let mut due_slug = String::new();
        let mut pending_before = 0i64;
        let mut signal_score = 0.0f64;
        let mut completed_sessions = 0i64;
        let mut err_msg = String::new();

        if let Some((_, _, _, _, _, dp, rdy)) = selected {
            due_project_id = Some(dp.project_id.clone());
            due_slug = dp.slug.clone();
            pending_before = rdy.pending_total as i64;
            signal_score = rdy.signal_score;
            completed_sessions = rdy.completed_sessions;
            let mut pst = rt.get_gc_state(&dp.project_id)?;

            if let Some((prog, raw_args)) = spawn_cmd.split_first() {
                let spawn_start = now_ts();
                spawned_model = extract_spawn_model(raw_args);
                let args: Vec<String> = raw_args
                    .iter()
                    .map(|a| {
                        a.replace("{DUE_PROJECT_ID}", &dp.project_id)
                            .replace("{DISPATCH_RUN_ID}", &run_id)
                    })
                    .collect();

                // Persist dispatched run state BEFORE spawning so fast/synchronous sidecars
                // immediately observe dispatch_state='dispatched' + dispatch_run_id + pre-digest.
                pst.dispatch_state = "dispatched".to_string();
                pst.dispatch_run_id = run_id.clone();
                pst.dispatch_conv_id.clear();
                pst.dispatched_at = spawn_start;
                pst.dispatch_pending_before = pending_before;
                pst.dispatch_committed_before = 0;
                pst.dispatch_reason = rdy.reason.clone();
                pst.dispatch_pre_gov_digest = rdy.gov_work_digest.clone();
                pst.last_outcome = "dispatched".to_string();
                pst.updated_at = spawn_start;
                let _ = rt.save_gc_state(&pst);

                // Pre-insert `gc_runs` BEFORE spawn so synchronous workers can accumulate
                // batch/slice/settle columns immediately without losing updates!
                let mut pre_rec = rec.clone();
                pre_rec.decision = "dispatched".to_string();
                pre_rec.due_project_id = dp.project_id.clone();
                pre_rec.due_slug = dp.slug.clone();
                pre_rec.pending_before = pending_before;
                pre_rec.signal_score = signal_score;
                pre_rec.completed_sessions = completed_sessions;
                pre_rec.spawned = false;
                TelemetryStore::log_gc_run_best_effort(&layout.telemetry_db(), &cfg.telemetry, &pre_rec);

                let spawn_t0 = Instant::now();
                let out =
                    run_spawn_with_timeout(prog, &args, cfg.gc.spawn_timeout_sec.max(1) as u64);
                let spawn_elapsed_ms = spawn_t0.elapsed().as_secs_f64() * 1000.0;
                conversation_id = extract_conversation_id(&out.stdout, &out.stderr_tail);
                let spawn_conv_hash = opt_conv_hash(&conversation_id);

                if out.ok {
                    spawned = true;
                    decision = "dispatched";
                    let conv_copy = conversation_id.clone();
                    let rid_copy = run_id.clone();
                    let pid_copy = dp.project_id.clone();
                    let _ = rt.with_write_tx("gc_gate_post_spawn_ok", |r| {
                        let mut cur = r.get_gc_state(&pid_copy)?;
                        if cur.dispatch_state == "dispatched" && cur.dispatch_run_id == rid_copy {
                            cur.dispatch_conv_id = conv_copy;
                            cur.updated_at = now_ts();
                            r.save_gc_state(&cur)?;
                        }
                        Ok(())
                    });
                } else {
                    decision = "spawn_failed";
                    err_msg = out.stderr_tail.clone();
                    let rid_copy = run_id.clone();
                    let pid_copy = dp.project_id.clone();
                    let _ = rt.with_write_tx("gc_gate_post_spawn_fail", |r| {
                        let mut cur = r.get_gc_state(&pid_copy)?;
                        if cur.dispatch_state == "dispatched" && cur.dispatch_run_id == rid_copy {
                            cur.dispatch_state = "spawn_failed".to_string();
                            cur.dispatch_run_id.clear();
                            cur.dispatch_conv_id.clear();
                            cur.dispatched_at = 0;
                            cur.dispatch_pending_before = 0;
                            cur.dispatch_committed_before = 0;
                            cur.dispatch_reason.clear();
                            cur.dispatch_pre_gov_digest.clear();
                            cur.fail_count += 1;
                            let idx = ((cur.fail_count - 1) as usize)
                                .min(cfg.gc.backoff_minutes.len().saturating_sub(1));
                            let mins = cfg.gc.backoff_minutes.get(idx).copied().unwrap_or(60);
                            cur.next_retry_at = now_ts() + mins * 60;
                            cur.last_outcome = "spawn_failed".to_string();
                            cur.updated_at = now_ts();
                            r.save_gc_state(&cur)?;
                        }
                        Ok(())
                    });
                }

                TelemetryStore::log_best_effort(
                    &layout.telemetry_db(),
                    "gc_gate",
                    "spawn",
                    if out.ok { "info" } else { "error" },
                    &dp.project_id,
                    &dp.slug,
                    &spawn_conv_hash,
                    spawn_elapsed_ms,
                    if out.ok { "dispatched" } else { "spawn_failed" },
                    if out.ok { "" } else { &out.stderr_tail },
                    &serde_json::json!({
                        "dispatch_run_id": run_id,
                        "conversation_id": conversation_id,
                        "model": spawned_model,
                        "pending_before": pending_before,
                        "signal_score": signal_score,
                        "completed_sessions": completed_sessions,
                        "reason": rdy.reason,
                        "gov_work_digest": rdy.gov_work_digest,
                        "trigger_mode": trigger_mode.as_str(),
                        "stderr_tail": out.stderr_tail,
                    }),
                );
            } else {
                decision = "work_due_no_spawn";
                skip_reason_code = "no_spawn_cmd".to_string();
            }
        } else if any_dispatched {
            decision = "already_dispatched";
            skip_reason_code = "dispatch_in_flight".to_string();
        } else if any_backoff {
            decision = "backoff_deferred";
            skip_reason_code = "retry_backoff_active".to_string();
        } else if any_gov_cooldown {
            decision = "governance_cooldown";
            skip_reason_code = "governance_cooldown_active".to_string();
        } else if any_quiescent {
            decision = "quiescent_deferred";
            skip_reason_code = "hot_sessions_only".to_string();
        } else {
            decision = "idle";
            skip_reason_code = if any_noise_pruned {
                "trivial_noise_pruned".to_string()
            } else if readiness_list.is_empty() {
                "no_pending_wal".to_string()
            } else {
                "below_watermark".to_string()
            };
        }

        rt.set_meta_i64("gc_gate.last_run_at", now_ts())?;
        rt.set_meta("gc_gate.last_outcome", decision)?;

        rec.decision = decision.to_string();
        rec.skip_reason_code = skip_reason_code.clone();
        rec.due_project_id = due_project_id.clone().unwrap_or_default();
        rec.due_slug = due_slug;
        rec.pending_before = pending_before;
        rec.signal_score = signal_score;
        rec.completed_sessions = completed_sessions;
        rec.settled_dispatches = settled_dispatches as i64;
        rec.swept_projects = swept_projects as i64;
        rec.did_prune = did_prune;
        rec.did_backup = did_backup;
        rec.spawned = spawned;
        rec.conversation_id = conversation_id.clone();
        rec.readiness_json =
            serde_json::to_string(&readiness_list).unwrap_or_else(|_| "[]".to_string());
        rec.error = err_msg;

        Ok(serde_json::json!({
            "run_id": run_id,
            "trigger_mode": trigger_mode.as_str(),
            "status": decision,
            "skip_reason_code": skip_reason_code,
            "due_project_id": due_project_id,
            "conversation_id": conversation_id,
            "spawned_model": spawned_model,
            "signal_score": signal_score,
            "completed_sessions": completed_sessions,
            "settled_dispatches": settled_dispatches,
            "did_prune": did_prune,
            "did_backup": did_backup,
            "backup_failed": backup_failed,
            "backup_skipped_hard_cap": backup_skipped_hard_cap,
            "evicted_backups": evicted_backups,
            "swept_projects": swept_projects,
            "global_swept": global_swept,
            "global_slug": GLOBAL_SLUG,
            "spawned": spawned,
            "readiness": readiness_list,
        }))
    })();

    rec.duration_ms = t0.elapsed().as_secs_f64() * 1000.0;
    if let Err(ref e) = outcome {
        rec.error = e.to_string();
    }
    TelemetryStore::log_gc_run_best_effort(&layout.telemetry_db(), &cfg.telemetry, &rec);
    eprintln!(
        "{}",
        serde_json::json!({
            "gc_gate": rec.decision,
            "reason": rec.skip_reason_code,
            "run_id": rec.run_id,
            "trigger": rec.trigger_mode,
            "due_project_id": rec.due_project_id,
            "signal_score": rec.signal_score,
            "spawned": rec.spawned,
            "ms": (rec.duration_ms * 100.0).round() / 100.0,
        })
    );
    outcome
}

#[cfg(test)]
mod pipe_tests {
    use super::*;

    #[test]
    fn run_spawn_with_timeout_drains_verbose_output_and_preserves_stderr_tail() {
        // Emit > MAX_SPAWN_CAPTURE_BYTES (256 KiB) to BOTH stdout and stderr, followed by a
        // sentinel error line on stderr; process must NOT die from SIGPIPE and stderr_tail
        // must preserve the final sentinel error.
        let out = run_spawn_with_timeout(
            "/bin/sh",
            &[
                "-c".to_string(),
                "head -c 300000 /dev/zero | tr '\\0' 'x'; head -c 300000 /dev/zero | tr '\\0' 'e' >&2; echo 'FINAL_ERR_SENTINEL' >&2; exit 0".to_string(),
            ],
            10,
        );
        assert!(out.ok, "verbose child must not be killed by SIGPIPE");
        assert_eq!(out.stdout.len(), MAX_SPAWN_CAPTURE_BYTES);
        assert!(
            out.stderr_tail.contains("FINAL_ERR_SENTINEL"),
            "stderr_tail must retain tail sentinel, got: {}",
            out.stderr_tail
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_spawn_with_timeout_kills_process_group_grandchildren_promptly() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("grandchild.pid");
        let script = format!(
            "sleep 30 & echo $! > '{}'; wait",
            pid_file.display()
        );
        let t0 = Instant::now();
        let out = run_spawn_with_timeout("/bin/sh", &["-c".to_string(), script], 1);
        let elapsed = t0.elapsed();
        assert!(!out.ok, "timed-out spawn must report ok=false");
        assert!(
            elapsed < Duration::from_secs(8),
            "timeout + process-group kill must not hang waiting on grandchild pipe FDs, took {elapsed:?}"
        );
        if let Ok(raw_pid) = std::fs::read_to_string(&pid_file) {
            if let Ok(gpid) = raw_pid.trim().parse::<libc::pid_t>() {
                // Allow kernel brief moment to reap killed grandchild.
                std::thread::sleep(Duration::from_millis(50));
                let alive = unsafe { libc::kill(gpid, 0) == 0 };
                assert!(!alive, "grandchild pid {gpid} must be terminated with process group");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn run_spawn_with_timeout_kills_sigterm_ignoring_grandchild_before_reaping_fast_leader() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("stubborn_grandchild.pid");
        // Grandchild ignores SIGTERM; leader exits immediately on SIGTERM without waiting for it.
        // `waitid(WNOWAIT)` must break out of the 5s grace window promptly while keeping the
        // leader unreaped so `SIGKILL` clears the grandchild with zero PID-reuse window.
        let script = format!(
            "trap 'exit 0' TERM; (/bin/sh -c 'trap \"\" TERM; sleep 30' & echo $! > '{}'); sleep 30",
            pid_file.display()
        );
        let t0 = Instant::now();
        let out = run_spawn_with_timeout("/bin/sh", &["-c".to_string(), script], 1);
        let elapsed = t0.elapsed();
        assert!(!out.ok, "timed-out spawn must report ok=false");
        assert!(
            elapsed < Duration::from_secs(4),
            "fast-exiting leader should break out of 5s grace via waitid(WNOWAIT), took {elapsed:?}"
        );
        let raw_pid = std::fs::read_to_string(&pid_file).expect("grandchild pid recorded");
        let gpid = raw_pid.trim().parse::<libc::pid_t>().expect("valid gpid");
        std::thread::sleep(Duration::from_millis(50));
        let alive = unsafe { libc::kill(gpid, 0) == 0 };
        assert!(
            !alive,
            "SIGTERM-ignoring grandchild pid {gpid} must be SIGKILLed before leader reap"
        );
    }
}
