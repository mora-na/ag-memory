use super::work_plan::{plan_project_dream_work_with_options, DreamWorkPlan, PlanWorkOptions};
use ag_mem_store::{AnchorScanCache, RuntimeStore, TelemetryStore, VaultStore};
use ag_mem_types::{
    AppResult, Config, GcStateRecord, GcTriggerMode, TelemetryConfig, GLOBAL_PROJECT_ID,
};
use rusqlite::params;
use serde::Serialize;
use std::path::Path;

/// Explicit dispatch priority tier fixing `oldest_eligible_ts == 0` starvation:
/// `WalDue < DriftDue < PeriodicAuditDue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DispatchPriorityTier {
    WalDue = 0,
    DriftDue = 1,
    PeriodicAuditDue = 2,
}

#[derive(Debug, Clone)]
pub enum SettleTrigger {
    PrepareNoWork {
        budget_exhausted: bool,
    },
    CommitFinal {
        distilled_events: usize,
        governance_progressed: bool,
        ttl_progressed: bool,
        verification_rejected_count: usize,
    },
    GateReconcile,
}

impl SettleOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SettledIdle => "settled_idle",
            Self::SettledCooldown => "settled_cooldown",
            Self::TimeoutReclaimed => "timeout_reclaimed",
            Self::StillActive => "still_active",
            Self::StillInFlight => "still_in_flight",
            Self::SkippedCasMismatch => "skipped_cas_mismatch",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SettleOutcome {
    SettledIdle,
    SettledCooldown,
    TimeoutReclaimed,
    StillActive,
    StillInFlight,
    SkippedCasMismatch,
}

/// Governance zero-progress exponential backoff: `1x -> 3x -> 7x` `cfg.gc.governance_cooldown_hours`
/// (default `24h -> 72h -> 168h`).
pub fn compute_gov_cooldown_sec(base_hours: i64, no_progress_count: i64) -> i64 {
    let base = base_hours.max(1) * 3600;
    let mult = match no_progress_count {
        0 | 1 => 1,
        2 => 3,
        _ => 7,
    };
    base * mult
}

/// True iff governance dispatch is suppressed by cooldown.
/// Immediately broken by ANY of the 4 conditions:
/// 1. `wal_due`
/// 2. `trigger_mode == Manual`
/// 3. `now >= pst.gov_cooldown_until` (expired or inactive)
/// 4. Live `plan.gov_work_digest != pst.last_gov_digest` (when `root_readable` and both non-empty)
pub fn is_in_governance_cooldown(
    pst: &GcStateRecord,
    plan: &DreamWorkPlan,
    wal_due: bool,
    trigger_mode: GcTriggerMode,
    now: i64,
) -> bool {
    if wal_due || trigger_mode == GcTriggerMode::Manual {
        return false;
    }
    if pst.gov_cooldown_until <= now {
        return false;
    }
    if plan.root_readable
        && !plan.gov_work_digest.is_empty()
        && !pst.last_gov_digest.is_empty()
        && plan.gov_work_digest != pst.last_gov_digest
    {
        return false;
    }
    true
}

fn clear_dispatch_transient_fields(pst: &mut GcStateRecord) {
    pst.dispatch_run_id.clear();
    pst.dispatch_conv_id.clear();
    pst.dispatched_at = 0;
    pst.dispatch_pending_before = 0;
    pst.dispatch_committed_before = 0;
    pst.dispatch_reason.clear();
    pst.dispatch_pre_gov_digest.clear();
}

fn run_lease_stats(vault: &VaultStore, project_id: &str, run_id: &str, now: i64) -> (i64, i64, i64) {
    if !run_id.is_empty() {
        let active: i64 = vault
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM gc_leases
                 WHERE project_id = ?1 AND dispatch_run_id = ?2 AND status = 'active' AND expires_at > ?3",
                params![project_id, run_id, now],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let (committed, last_activity): (i64, i64) = vault
            .conn()
            .query_row(
                "SELECT COUNT(*), COALESCE(MAX(CASE WHEN committed_at > 0 THEN committed_at ELSE created_at END), 0)
                 FROM gc_leases
                 WHERE project_id = ?1 AND dispatch_run_id = ?2 AND status = 'committed'",
                params![project_id, run_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap_or((0, 0));
        (active, committed, last_activity)
    } else {
        let active: i64 = vault
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM gc_leases
                 WHERE project_id = ?1 AND status = 'active' AND expires_at > ?2",
                params![project_id, now],
                |r| r.get(0),
            )
            .unwrap_or(0);
        (active, 0, 0)
    }
}

fn cas_matches(pst: &GcStateRecord, run_id: &str, trigger: &SettleTrigger) -> bool {
    match trigger {
        SettleTrigger::PrepareNoWork { .. } => {
            pst.dispatch_state == "dispatched"
                && !run_id.is_empty()
                && pst.dispatch_run_id == run_id
        }
        SettleTrigger::CommitFinal { .. } => {
            if !run_id.is_empty() {
                pst.dispatch_state == "dispatched" && pst.dispatch_run_id == run_id
            } else {
                !(pst.dispatch_state == "dispatched" && !pst.dispatch_run_id.is_empty())
            }
        }
        SettleTrigger::GateReconcile => {
            pst.dispatch_state == "dispatched" && pst.dispatch_run_id == run_id
        }
    }
}

/// Single CAS convergence settlement function for `gc_state` across all 3 entrypoints.
#[allow(clippy::too_many_arguments)]
pub fn settle_dispatch_run(
    rt: &RuntimeStore,
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
    run_id: &str,
    trigger: SettleTrigger,
    cfg: &Config,
    now: i64,
) -> AppResult<SettleOutcome> {
    settle_dispatch_run_with_plan(
        rt, vault, project_id, root_path, run_id, trigger, cfg, now, None, None,
    )
}

/// Zero-waste settlement variant:
/// - Performs Fail-Fast CAS pre-check BEFORE any disk scan when `precomputed_plan` is `None`.
/// - Reuses caller-supplied `precomputed_plan` (`0` extra disk scans).
/// - Uses `include_piggyback: false` when scanning.
/// - Enforces inter-batch grace window (`min(inter_batch_grace_sec, dispatch_timeout_sec).max(15)`)
///   against `gc_leases.committed_at` on `GateReconcile`.
#[allow(clippy::too_many_arguments)]
pub fn settle_dispatch_run_with_plan(
    rt: &RuntimeStore,
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
    run_id: &str,
    trigger: SettleTrigger,
    cfg: &Config,
    now: i64,
    precomputed_plan: Option<&DreamWorkPlan>,
    telemetry: Option<(&Path, &TelemetryConfig)>,
) -> AppResult<SettleOutcome> {
    let pre_state = rt.get_gc_state(project_id)?;
    // Fail-Fast CAS pre-check BEFORE touching the filesystem!
    if !cas_matches(&pre_state, run_id, &trigger) {
        return Ok(SettleOutcome::SkippedCasMismatch);
    }

    let owned_plan;
    let post_plan = match precomputed_plan {
        Some(p) => p,
        None => {
            let mut cache = AnchorScanCache::new();
            owned_plan = plan_project_dream_work_with_options(
                vault,
                project_id,
                root_path,
                cfg,
                pre_state.last_audit_at,
                now,
                PlanWorkOptions {
                    include_piggyback: false,
                },
                &mut cache,
            )?;
            &owned_plan
        }
    };

    let effective_run_id = if !run_id.is_empty() {
        run_id
    } else {
        pre_state.dispatch_run_id.as_str()
    };
    let (active_run_leases, committed_run_leases, last_lease_activity_at) =
        run_lease_stats(vault, project_id, effective_run_id, now);
    let (pending_now, _) = vault.pending_wal_stats(project_id).unwrap_or((0, 0));

    let outcome = rt.with_write_tx("settle_dispatch_run", |r| {
        if project_id != GLOBAL_PROJECT_ID && r.get_project_by_id(project_id)?.is_none() {
            return Ok(SettleOutcome::SkippedCasMismatch);
        }
        let mut pst = r.get_gc_state(project_id)?;

        // Authoritative CAS guard inside write transaction
        if !cas_matches(&pst, run_id, &trigger) {
            return Ok(SettleOutcome::SkippedCasMismatch);
        }

        let is_periodic_audit = pst.dispatch_reason == "periodic_audit";
        let is_pure_gov_reason =
            matches!(pst.dispatch_reason.as_str(), "drift_due" | "periodic_audit");
        let pre_digest = pst.dispatch_pre_gov_digest.clone();
        let digest_changed = post_plan.root_readable
            && !pre_digest.is_empty()
            && post_plan.gov_work_digest != pre_digest;
        let can_reset_gov_cooldown = post_plan.root_readable || root_path.is_empty();

        match trigger {
            SettleTrigger::PrepareNoWork { budget_exhausted } => {
                pst.last_gc_at = now;
                pst.fail_count = 0;
                pst.next_retry_at = 0;
                if is_periodic_audit {
                    pst.last_audit_at = now;
                }
                if post_plan.triggerable_tasks.is_empty()
                    || (budget_exhausted && (digest_changed || committed_run_leases > 0))
                {
                    if can_reset_gov_cooldown {
                        pst.gov_no_progress_count = 0;
                        pst.gov_cooldown_until = 0;
                        pst.last_gov_digest = post_plan.gov_work_digest.clone();
                        pst.last_gov_settled_at = now;
                    }
                    pst.last_outcome = if budget_exhausted {
                        "dispatched_completed".to_string()
                    } else {
                        "no_work_settled".to_string()
                    };
                    pst.dispatch_state = "idle".to_string();
                    clear_dispatch_transient_fields(&mut pst);
                    pst.updated_at = now;
                    r.save_gc_state(&pst)?;
                    Ok(SettleOutcome::SettledIdle)
                } else {
                    pst.gov_no_progress_count += 1;
                    let cd = compute_gov_cooldown_sec(
                        cfg.gc.governance_cooldown_hours,
                        pst.gov_no_progress_count,
                    );
                    pst.gov_cooldown_until = now + cd;
                    if !post_plan.gov_work_digest.is_empty() {
                        pst.last_gov_digest = post_plan.gov_work_digest.clone();
                    } else if !pre_digest.is_empty() {
                        pst.last_gov_digest = pre_digest;
                    }
                    pst.last_gov_settled_at = now;
                    pst.last_outcome = "governance_no_progress".to_string();
                    pst.dispatch_state = "idle".to_string();
                    clear_dispatch_transient_fields(&mut pst);
                    pst.updated_at = now;
                    r.save_gc_state(&pst)?;
                    Ok(SettleOutcome::SettledCooldown)
                }
            }
            SettleTrigger::CommitFinal {
                distilled_events,
                governance_progressed,
                ttl_progressed,
                verification_rejected_count,
            } => {
                let is_pure_gov = is_pure_gov_reason
                    || (distilled_events == 0 && pst.dispatch_pending_before == 0);
                let made_gov_progress = if verification_rejected_count > 0 && !governance_progressed {
                    false
                } else if !pre_digest.is_empty() && post_plan.root_readable {
                    digest_changed || post_plan.triggerable_tasks.is_empty()
                } else {
                    governance_progressed || digest_changed || post_plan.triggerable_tasks.is_empty()
                };

                pst.last_gc_at = now;
                pst.fail_count = 0;
                pst.next_retry_at = 0;
                if is_periodic_audit || ttl_progressed {
                    pst.last_audit_at = now;
                }

                // Decouple WAL progress from Governance cooldown:
                // 1. If governance tasks remain AND zero governance progress occurred AND
                //    (pure-gov run OR verification rejections occurred) -> increment cooldown!
                // 2. Only reset gov_no_progress_count/gov_cooldown_until when governance itself
                //    actually progressed (or triggerable_tasks became empty with 0 rejections).
                // 3. Pure WAL runs that did not resolve pending governance tasks PRESERVE any
                //    existing governance cooldown instead of unconditionally wiping it to 0.
                let gov_stalled = !post_plan.triggerable_tasks.is_empty()
                    && !made_gov_progress
                    && (is_pure_gov || verification_rejected_count > 0);

                let outcome = if gov_stalled {
                    pst.gov_no_progress_count += 1;
                    let cd = compute_gov_cooldown_sec(
                        cfg.gc.governance_cooldown_hours,
                        pst.gov_no_progress_count,
                    );
                    pst.gov_cooldown_until = now + cd;
                    if !post_plan.gov_work_digest.is_empty() {
                        pst.last_gov_digest = post_plan.gov_work_digest.clone();
                    } else if !pre_digest.is_empty() {
                        pst.last_gov_digest = pre_digest;
                    }
                    pst.last_gov_settled_at = now;
                    pst.last_outcome = "governance_no_progress".to_string();
                    SettleOutcome::SettledCooldown
                } else {
                    if can_reset_gov_cooldown
                        && (made_gov_progress
                            || (post_plan.triggerable_tasks.is_empty()
                                && verification_rejected_count == 0))
                    {
                        pst.gov_no_progress_count = 0;
                        pst.gov_cooldown_until = 0;
                        pst.last_gov_digest = post_plan.gov_work_digest.clone();
                        pst.last_gov_settled_at = now;
                    }
                    pst.last_outcome = "dispatched_completed".to_string();
                    SettleOutcome::SettledIdle
                };

                pst.dispatch_state = "idle".to_string();
                clear_dispatch_transient_fields(&mut pst);
                pst.updated_at = now;
                r.save_gc_state(&pst)?;
                Ok(outcome)
            }
            SettleTrigger::GateReconcile => {
                if active_run_leases > 0 {
                    return Ok(SettleOutcome::StillActive);
                }

                // Inter-batch grace protection: do not prematurely settle between Batch N commit
                // and Batch N+1 prepare while the worker is still in-flight!
                let effective_grace = cfg
                    .gc
                    .inter_batch_grace_sec
                    .min(cfg.gc.dispatch_timeout_sec)
                    .max(15);
                if committed_run_leases > 0 {
                    let last_act = last_lease_activity_at.max(pst.dispatched_at);
                    if (now - last_act) < effective_grace {
                        return Ok(SettleOutcome::StillInFlight);
                    }
                }

                let wal_progressed =
                    pst.dispatch_pending_before > 0 && pending_now < pst.dispatch_pending_before;
                let gov_progressed = is_pure_gov_reason
                    && (digest_changed
                        || (can_reset_gov_cooldown && post_plan.triggerable_tasks.is_empty()));
                let made_any_progress =
                    committed_run_leases > 0 || wal_progressed || gov_progressed;

                if made_any_progress {
                    pst.last_gc_at = now;
                    pst.fail_count = 0;
                    pst.next_retry_at = 0;
                    if is_periodic_audit {
                        pst.last_audit_at = now;
                    }
                    let outcome = if is_pure_gov_reason
                        && !digest_changed
                        && !post_plan.triggerable_tasks.is_empty()
                    {
                        pst.gov_no_progress_count += 1;
                        let cd = compute_gov_cooldown_sec(
                            cfg.gc.governance_cooldown_hours,
                            pst.gov_no_progress_count,
                        );
                        pst.gov_cooldown_until = now + cd;
                        pst.last_gov_digest = post_plan.gov_work_digest.clone();
                        pst.last_gov_settled_at = now;
                        pst.last_outcome = "governance_no_progress".to_string();
                        SettleOutcome::SettledCooldown
                    } else {
                        if can_reset_gov_cooldown
                            && (digest_changed || post_plan.triggerable_tasks.is_empty())
                        {
                            pst.gov_no_progress_count = 0;
                            pst.gov_cooldown_until = 0;
                            pst.last_gov_digest = post_plan.gov_work_digest.clone();
                            pst.last_gov_settled_at = now;
                        }
                        pst.last_outcome = "dispatched_completed".to_string();
                        SettleOutcome::SettledIdle
                    };
                    pst.dispatch_state = "idle".to_string();
                    clear_dispatch_transient_fields(&mut pst);
                    pst.updated_at = now;
                    r.save_gc_state(&pst)?;
                    return Ok(outcome);
                }

                let timeout_sec = cfg.gc.dispatch_timeout_sec.max(60);
                if (now - pst.dispatched_at) < timeout_sec {
                    return Ok(SettleOutcome::StillInFlight);
                }

                pst.dispatch_state = "timeout_reclaimed".to_string();
                clear_dispatch_transient_fields(&mut pst);
                pst.fail_count += 1;
                let idx = ((pst.fail_count - 1) as usize)
                    .min(cfg.gc.backoff_minutes.len().saturating_sub(1));
                let mins = cfg.gc.backoff_minutes.get(idx).copied().unwrap_or(60);
                pst.next_retry_at = now + mins * 60;
                pst.last_outcome = "timeout_reclaimed".to_string();
                pst.updated_at = now;
                r.save_gc_state(&pst)?;
                Ok(SettleOutcome::TimeoutReclaimed)
            }
        }
    })?;

    if let Some((tel_path, tel_cfg)) = telemetry {
        if matches!(
            outcome,
            SettleOutcome::SettledIdle
                | SettleOutcome::SettledCooldown
                | SettleOutcome::TimeoutReclaimed
        ) {
            TelemetryStore::record_gc_run_settle_best_effort(
                tel_path,
                tel_cfg,
                effective_run_id,
                now,
                outcome.as_str(),
                &post_plan.gov_work_digest,
            );
        }
    }

    Ok(outcome)
}
