use super::target::{
    check_alias_warnings, clean_paths, merge_alias_strings, validate_no_secrets,
};
use super::update::op_update_in_tx;
use super::{RecordOutcome, RecordRequest, UpdatePatch};
use crate::dedup::find_write_near_duplicates;
use crate::quality_gate::{
    apply_dream_body_gate, apply_interactive_body_gate, check_scope_mismatch, BodyGateVerdict,
};
use crate::reconcile;
use ag_mem_store::{build_memory_anchors, map_sqlite_err, NewMemoryInput, VaultStore};
use ag_mem_text::{
    assign_module_scopes, clip_utf8_safe, expand_concepts_by_slot, tokenize_query, RuleCorpus,
};
use ag_mem_types::{
    now_ts, AppError, AppResult, Config, ErrorCode, MemoryFull, MemoryOrigin, MemoryStatus, Scope,
};
use rusqlite::{params, OptionalExtension};
use std::path::Path;

/// Deterministically synthesize 3-6 bilingual alias seed tokens when `search_aliases` is sparse.
pub fn seed_aliases_if_sparse(existing: &str, title: &str, symbols: &[String]) -> String {
    if tokenize_query(existing, &[]).len() >= 2 {
        return existing.trim().to_string();
    }
    let mut seeds: Vec<String> = Vec::new();
    fn push_unique(seeds: &mut Vec<String>, tok: &str) {
        let t = tok.trim();
        if t.is_empty() || t.starts_with("u_") || t.len() < 2 {
            return;
        }
        let low = t.to_ascii_lowercase();
        if !seeds.iter().any(|s| s.to_ascii_lowercase() == low) {
            seeds.push(t.to_string());
        }
    }
    for s in symbols.iter().take(3) {
        push_unique(&mut seeds, s);
    }
    let title_toks = tokenize_query(title, &[]);
    for t in &title_toks {
        if seeds.len() >= 4 {
            break;
        }
        push_unique(&mut seeds, t);
    }
    let exps = expand_concepts_by_slot(&title_toks);
    for list in exps.values() {
        for (exp, _) in list {
            if seeds.len() >= 6 {
                break;
            }
            push_unique(&mut seeds, exp);
        }
        if seeds.len() >= 6 {
            break;
        }
    }
    merge_alias_strings(existing, &seeds.join(" "))
}

/// Record a memory using default interactive options and lazy default `RuleCorpus`.
pub fn op_record(
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
    default_branch: &str,
    req: &RecordRequest,
    cfg: &Config,
) -> AppResult<RecordOutcome> {
    let slug = Path::new(root_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let corpus = if !root_path.is_empty() {
        Some(RuleCorpus::load_default(Some(Path::new(root_path))))
    } else {
        Some(RuleCorpus::load_default(None))
    };
    op_record_with_options(
        vault,
        project_id,
        root_path,
        slug,
        default_branch,
        req,
        cfg,
        corpus.as_ref(),
        matches!(req.origin, MemoryOrigin::GcFlash | MemoryOrigin::GcPro),
    )
}

/// Full atomic write path:
/// - Zero silent `merged_near_dup` concatenation.
/// - Quality gate (boilerplate body stripping / dream parrot hard reject).
/// - Scope mismatch gate (interactive warning / dream hard reject).
/// - RuleCorpus shadowing check for `convention` / `runbook`.
/// - Atomic Vault-local `reconcile_tickets` CAS (`reconcile_required`, `keep_both`, `supersede`).
/// - Automatic `module_scope` + `memory_scopes` + pure-Rust lexical `memory_anchors`.
#[allow(clippy::too_many_arguments)]
pub fn op_record_with_options(
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
    project_slug: &str,
    default_branch: &str,
    req: &RecordRequest,
    cfg: &Config,
    rule_corpus: Option<&RuleCorpus>,
    strict_dream: bool,
) -> AppResult<RecordOutcome> {
    if !matches!(req.status, MemoryStatus::Active | MemoryStatus::Conflict) {
        return Err(AppError::invalid(format!(
            "op_record accepts only status='active' or 'conflict', got '{}'",
            req.status.as_str()
        )));
    }
    let eff_sup_id = req
        .target_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| req.supersedes_id.as_deref().filter(|s| !s.trim().is_empty()))
        .map(|s| s.trim().to_string());

    if req.status == MemoryStatus::Conflict && eff_sup_id.is_none() {
        return Err(AppError::invalid(
            "status='conflict' requires supersedes_id pointing to an active memory",
        ));
    }

    let title = req.title.trim();
    let summary = req.summary.trim();
    if title.is_empty() || summary.is_empty() {
        return Err(AppError::invalid("title and summary must be non-empty"));
    }

    validate_no_secrets(
        &[
            ("title", title),
            ("summary", summary),
            ("why_context", &req.why_context),
            ("body", &req.body),
            ("search_aliases", &req.search_aliases),
        ],
        cfg.security.scrubbing_enabled,
    )?;

    let clean_p = clean_paths(&req.paths, Some(root_path), req.scope);
    let clean_syms: Vec<String> = req
        .symbols
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .take(24)
        .collect();
    let clean_tags: Vec<String> = req
        .tags
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .take(16)
        .collect();

    let mut warnings = Vec::new();

    // 1. Body Information Gain Gate
    let body_verdict = if strict_dream {
        apply_dream_body_gate(
            title,
            summary,
            &req.why_context,
            &req.body,
            &clean_p,
            &clean_syms,
        )
    } else {
        apply_interactive_body_gate(
            title,
            summary,
            &req.why_context,
            &req.body,
            &clean_p,
            &clean_syms,
        )
    };
    let effective_body = match body_verdict {
        BodyGateVerdict::Accept { body, warning } => {
            if let Some(w) = warning {
                warnings.push(w);
            }
            body
        }
        BodyGateVerdict::Reject { code, reason } => {
            return Ok(RecordOutcome {
                action: "rejected".to_string(),
                memory_id: String::new(),
                warnings: vec![format!("{code}: {reason}")],
                reconcile_token: None,
                candidates: Vec::new(),
                reject_code: Some(code.to_string()),
                ..RecordOutcome::default()
            });
        }
    };

    // 2. Scope Mismatch Gate
    let scope_check = check_scope_mismatch(
        req.scope,
        root_path,
        &clean_p,
        title,
        summary,
        &req.why_context,
        &effective_body,
        project_slug,
    );
    if scope_check.mismatched {
        if strict_dream {
            return Ok(RecordOutcome {
                action: "rejected".to_string(),
                memory_id: String::new(),
                warnings: vec![format!("DROPPED_SCOPE_MISMATCH: {}", scope_check.reason)],
                reconcile_token: None,
                candidates: Vec::new(),
                reject_code: Some("DROPPED_SCOPE_MISMATCH".to_string()),
                ..RecordOutcome::default()
            });
        } else {
            warnings.push(format!(
                "SCOPE_MISMATCH_SUGGEST_GLOBAL: {}",
                scope_check.reason
            ));
        }
    }

    // 3. Static RuleCorpus shadowing check
    let mut rule_shadowed = false;
    if let Some(corpus) = rule_corpus {
        let sc = corpus.check_shadowed(req.kind, req.pinned, title, summary, &effective_body);
        if sc.shadowed {
            rule_shadowed = true;
            let src = sc.matched_source.unwrap_or_default();
            warnings.push(format!(
                "RULE_SHADOWED: overlaps always-on rule '{src}' (novelty={:.2}, section_overlap={:.2})",
                sc.novelty_ratio, sc.max_section_overlap
            ));
        }
    }

    let scope_branch = ag_mem_store::normalize_scope_branch(
        req.scope,
        req.scope_branch.as_deref(),
        default_branch,
        default_branch,
    );

    let mut effective_aliases = req.search_aliases.trim().to_string();
    let sparse_w = check_alias_warnings(&effective_aliases);
    if !sparse_w.is_empty() {
        let seeded = seed_aliases_if_sparse(&effective_aliases, title, &clean_syms);
        if seeded != effective_aliases && tokenize_query(&seeded, &[]).len() >= 2 {
            effective_aliases = seeded;
            warnings.push("AUTO_SEEDED_ALIASES: synthesized deterministic alias seeds".to_string());
        } else {
            warnings.extend(sparse_w);
        }
    }

    let mod_assign = assign_module_scopes(req.scope == Scope::Global, &clean_p);
    let now = now_ts();
    let content_hash = VaultStore::compute_content_hash(req.kind, title, summary, &effective_body);
    let rec_mode = req
        .reconcile_mode
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    if let Some(ref m) = rec_mode {
        if !matches!(m.as_str(), "create" | "supersede" | "keep_both") {
            return Err(AppError::invalid(format!(
                "invalid reconcile_mode '{m}'; expected 'create', 'supersede', or 'keep_both'"
            )));
        }
    }

    vault.with_write_tx("op_record", |v| {
        // Validate explicit supersede target & CAS revision
        if req.status == MemoryStatus::Active
            && (rec_mode.as_deref() == Some("supersede") || eff_sup_id.is_some())
        {
            let sup_id = eff_sup_id.as_deref().ok_or_else(|| {
                AppError::invalid("reconcile_mode='supersede' requires target_id or supersedes_id")
            })?;
            let target = v.get_memory(sup_id)?.ok_or_else(|| {
                AppError::coded(
                    ErrorCode::ConflictNotFound,
                    format!("supersedes_id not found: {sup_id}"),
                )
            })?;
            if !project_id.is_empty() && target.memory.project_id != project_id {
                return Err(AppError::coded(
                    ErrorCode::ForbiddenWorkspace,
                    format!(
                        "supersedes_id {sup_id} belongs to project '{}', not '{}'",
                        target.memory.project_id, project_id
                    ),
                ));
            }
            if target.memory.pinned && !ag_mem_store::is_pin_admin_active() {
                return Err(AppError::coded(
                    ErrorCode::PinnedImmutable,
                    format!(
                        "cannot supersede pinned memory {sup_id} directly; emit status='conflict' instead"
                    ),
                ));
            }
            if let Some(exp_rev) = req.expected_revision {
                if target.memory.revision != exp_rev {
                    return Err(AppError::coded(
                        ErrorCode::ConflictRevisionMismatch,
                        format!(
                            "revision mismatch for {sup_id}: expected {exp_rev}, actual {}",
                            target.memory.revision
                        ),
                    ));
                }
            }
            if let Some(ref tok) = req.reconcile_token {
                let _ = reconcile::consume_ticket(v, tok, project_id, &content_hash, now)?;
            }
        } else if req.status == MemoryStatus::Conflict {
            let sup_id = eff_sup_id.as_deref().unwrap_or("");
            let target = v.get_memory(sup_id)?.ok_or_else(|| {
                AppError::coded(
                    ErrorCode::ConflictNotFound,
                    format!("supersedes_id not found: {sup_id}"),
                )
            })?;
            if !project_id.is_empty() && target.memory.project_id != project_id {
                return Err(AppError::coded(
                    ErrorCode::ForbiddenWorkspace,
                    format!(
                        "supersedes_id {sup_id} belongs to project '{}', not '{}'",
                        target.memory.project_id, project_id
                    ),
                ));
            }
            if target.memory.status != MemoryStatus::Active {
                return Err(AppError::invalid(format!(
                    "conflict supersedes_id {sup_id} must be active, got '{}'",
                    target.memory.status.as_str()
                )));
            }
        }

        // Exact dedup for active memories when NOT explicitly superseding or forcing keep_both
        if req.status == MemoryStatus::Active
            && eff_sup_id.is_none()
            && rec_mode.as_deref() != Some("keep_both")
        {
            let existing_id: Option<String> = v
                .conn()
                .query_row(
                    "SELECT id FROM memories
                     WHERE project_id = ?1 AND scope_branch = ?2 AND content_hash = ?3 AND status = 'active'",
                    params![project_id, scope_branch, content_hash],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| map_sqlite_err("op_record_exact_dup", e))?;
            if let Some(eid) = existing_id {
                if !req.search_aliases.trim().is_empty() {
                    if let Some(existing) = v.get_memory(&eid)? {
                        if !existing.memory.pinned {
                            let merged_aliases = merge_alias_strings(
                                &existing.memory.search_aliases,
                                &req.search_aliases,
                            );
                            let _ = op_update_in_tx(
                                v,
                                project_id,
                                root_path,
                                &eid,
                                &UpdatePatch {
                                    search_aliases: Some(merged_aliases),
                                    ..UpdatePatch::default()
                                },
                                cfg,
                            )?;
                        }
                    }
                }
                return Ok(RecordOutcome {
                    action: "duplicate_exact".to_string(),
                    memory_id: eid,
                    warnings: warnings.clone(),
                    ..RecordOutcome::default()
                });
            }
        }

        // Exact conflict dedup for idempotent GC/dream retries
        if req.status == MemoryStatus::Conflict {
            if let Some(ref sup_id) = eff_sup_id {
                let existing_cf: Option<String> = v
                    .conn()
                    .query_row(
                        "SELECT id FROM memories
                         WHERE project_id = ?1 AND supersedes_id = ?2 AND content_hash = ?3 AND status = 'conflict'",
                        params![project_id, sup_id, content_hash],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| map_sqlite_err("op_record_conflict_dup", e))?;
                if let Some(cid) = existing_cf {
                    return Ok(RecordOutcome {
                        action: "duplicate_conflict".to_string(),
                        memory_id: cid,
                        warnings: warnings.clone(),
                        ..RecordOutcome::default()
                    });
                }
            }
        }

        // Near-dup & Rule-Shadow Reconciliation Ticket Gate (ZERO silent concatenation!)
        let mut distinct_reason_val = req
            .distinct_reason
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_string();

        if req.status == MemoryStatus::Active && eff_sup_id.is_none() && !req.pinned {
            let near_dups = find_write_near_duplicates(
                v,
                project_id,
                &scope_branch,
                req.kind,
                title,
                summary,
                &effective_body,
                &clean_syms,
                &clean_p,
                cfg,
                3,
            )?;

            let needs_reconcile = !near_dups.is_empty() || rule_shadowed;
            if needs_reconcile && !strict_dream {
                match rec_mode.as_deref() {
                    Some("keep_both") => {
                        if distinct_reason_val.is_empty() {
                            return Err(AppError::invalid(
                                "reconcile_mode='keep_both' requires a non-empty distinct_reason",
                            ));
                        }
                        if let Some(ref tok) = req.reconcile_token {
                            let consumed =
                                reconcile::consume_ticket(v, tok, project_id, &content_hash, now)?;
                            if consumed.is_none() {
                                return Err(AppError::invalid(
                                    "invalid or expired reconcile_token",
                                ));
                            }
                        } else if reconcile::find_recent_ticket(v, project_id, &content_hash, now)?
                            .is_some()
                        {
                            return Err(AppError::invalid(
                                "reconcile_token is required when resolving an active reconcile ticket with keep_both",
                            ));
                        }
                        distinct_reason_val = clip_utf8_safe(&distinct_reason_val, 300);
                    }
                    None | Some("create") => {
                        // Repeat blind retry with same content_hash and no token -> abort
                        if req.reconcile_token.is_none()
                            && reconcile::find_recent_ticket(v, project_id, &content_hash, now)?
                                .is_some()
                        {
                            return Ok(RecordOutcome {
                                action: "reconcile_aborted_duplicate_retry".to_string(),
                                memory_id: String::new(),
                                warnings: warnings.clone(),
                                reject_code: Some("RECONCILE_DUPLICATE_RETRY".to_string()),
                                ..RecordOutcome::default()
                            });
                        }

                        let mut cand_full: Vec<MemoryFull> = Vec::new();
                        for d in &near_dups {
                            if let Some(m) = v.get_memory(&d.memory_id)? {
                                cand_full.push(m);
                            }
                        }
                        let ticket =
                            reconcile::issue_ticket(v, project_id, &content_hash, &cand_full, now)?;
                        return Ok(RecordOutcome {
                            action: "reconcile_required".to_string(),
                            memory_id: String::new(),
                            warnings: warnings.clone(),
                            reconcile_token: Some(ticket.token),
                            candidates: reconcile::snapshot_candidates(&cand_full),
                            reject_code: None,
                            ..RecordOutcome::default()
                        });
                    }
                    Some(_) => {}
                }
            } else if !near_dups.is_empty() && strict_dream {
                for d in &near_dups {
                    let sim = d.all_sim.max(d.title_sim);
                    if sim >= 0.90 {
                        if let Some(target) = v.get_memory(&d.memory_id)? {
                            if target.memory.kind == req.kind && !target.memory.pinned {
                                return Ok(RecordOutcome {
                                    action: "rejected".to_string(),
                                    memory_id: String::new(),
                                    warnings: vec![format!(
                                        "REJECTED_DREAM_NEAR_DUP: target={} (sim={:.2})",
                                        d.memory_id, sim
                                    )],
                                    reconcile_token: None,
                                    candidates: vec![serde_json::json!({
                                        "memory_id": d.memory_id,
                                        "similarity": (sim * 1000.0).round() / 1000.0,
                                    })],
                                    reject_code: Some("REJECTED_DREAM_NEAR_DUP".to_string()),
                                    ..RecordOutcome::default()
                                });
                            }
                        }
                    }
                }
                warnings.push(format!(
                    "DREAM_NEAR_DUP_CANDIDATE:{}",
                    near_dups[0].memory_id
                ));
            }
        }

        let new_id = VaultStore::generate_memory_id();
        let built_anchors = if req.scope == Scope::Project && !clean_p.is_empty() && !root_path.is_empty() {
            let b = build_memory_anchors(&new_id, root_path, &clean_p, &clean_syms);
            warnings.extend(b.warnings);
            if matches!(req.kind, ag_mem_types::MemoryKind::Gotcha | ag_mem_types::MemoryKind::Decision) {
                warnings.extend(ag_mem_store::coarse_class_anchor_warnings(&b.anchors));
            }
            b.anchors
        } else {
            Vec::new()
        };

        let input = NewMemoryInput {
            id: Some(new_id.clone()),
            project_id: project_id.to_string(),
            scope: req.scope,
            scope_branch: scope_branch.clone(),
            kind: req.kind,
            status: req.status,
            pinned: req.pinned,
            origin: req.origin,
            module_scope: mod_assign.primary,
            module_scopes: mod_assign.scopes,
            title: clip_utf8_safe(title, 140),
            summary: clip_utf8_safe(summary, 360),
            why_context: clip_utf8_safe(req.why_context.trim(), 1200),
            body: clip_utf8_safe(&effective_body, 4000),
            search_aliases: clip_utf8_safe(effective_aliases.trim(), 400),
            paths: clean_p.clone(),
            symbols: clean_syms.clone(),
            tags: clean_tags.clone(),
            importance: req.importance.clamp(1, 5),
            confidence: req.confidence.clamp(0.0, 1.0),
            supersedes_id: eff_sup_id.clone(),
            distinct_reason: distinct_reason_val,
            anchors: built_anchors,
            now,
        };

        // Three-step atomic supersede inside write tx:
        // 1) Flip old row to 'superseded' first to release idx_mem_active_hash WITHOUT setting superseded_by yet.
        // 2) Insert new_id row.
        // 3) Backfill superseded_by = new_id on old row (satisfies FOREIGN KEY superseded_by -> memories(id)).
        let supersede_target = if req.status == MemoryStatus::Active {
            eff_sup_id.clone()
        } else {
            None
        };
        if let Some(ref sup_id) = supersede_target {
            let admin_ok = i64::from(ag_mem_store::is_pin_admin_active());
            let updated = if let Some(exp_rev) = req.expected_revision {
                v.conn().execute(
                    "UPDATE memories
                     SET status = 'superseded', valid_until = ?1,
                         revision = revision + 1, updated_at = ?1
                     WHERE id = ?2 AND revision = ?3 AND status = 'active' AND (pinned = 0 OR ?4 = 1)",
                    params![now, sup_id, exp_rev, admin_ok],
                )
            } else {
                v.conn().execute(
                    "UPDATE memories
                     SET status = 'superseded', valid_until = ?1,
                         revision = revision + 1, updated_at = ?1
                     WHERE id = ?2 AND status = 'active' AND (pinned = 0 OR ?3 = 1)",
                    params![now, sup_id, admin_ok],
                )
            }
            .map_err(|e| map_sqlite_err("mark_superseded", e))?;
            if updated == 0 {
                return Err(AppError::coded(
                    ErrorCode::ConflictRevisionMismatch,
                    format!("CAS supersede failed for {sup_id}"),
                ));
            }
        }

        let created = v.insert_memory(&input)?;
        if let Some(ref sup_id) = supersede_target {
            v.conn()
                .execute(
                    "UPDATE memories SET superseded_by = ?1 WHERE id = ?2",
                    params![created.memory.id, sup_id],
                )
                .map_err(|e| map_sqlite_err("backfill_superseded_by", e))?;
        }
        let action = if req.status == MemoryStatus::Conflict {
            "conflict_created"
        } else {
            "created"
        };
        Ok(RecordOutcome {
            action: action.to_string(),
            memory_id: created.memory.id,
            warnings: warnings.clone(),
            ..RecordOutcome::default()
        })
    })
}
