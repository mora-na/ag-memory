use super::target::{
    check_alias_warnings, clean_paths, merge_alias_strings, validate_no_secrets,
};
use super::update::op_update_in_tx;
use super::{RecordOutcome, RecordRequest, UpdatePatch};
use crate::dedup::{evaluate_pair_similarity, find_write_near_duplicate};
use ag_mem_store::{compute_verified_binding, map_sqlite_err, NewMemoryInput, VaultStore};
use ag_mem_text::{
    build_dedup_sig_blob, decode_dedup_sig_blob, expand_concepts_by_slot, tokenize_query,
};
use ag_mem_types::{
    now_ts, AppError, AppResult, Config, ErrorCode, MemoryKind, MemoryLayer, MemoryStatus, Scope,
};
use rusqlite::{params, OptionalExtension};
use std::str::FromStr;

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

/// Record a new memory atomically inside `with_write_tx` with secret validation,
/// strict status/supersedes checks, near-dedup merge, and alias warnings.
pub fn op_record(
    vault: &VaultStore,
    project_id: &str,
    root_path: &str,
    default_branch: &str,
    req: &RecordRequest,
    cfg: &Config,
) -> AppResult<RecordOutcome> {
    if !matches!(req.status, MemoryStatus::Active | MemoryStatus::Conflict) {
        return Err(AppError::invalid(format!(
            "op_record accepts only status='active' or 'conflict', got '{}'",
            req.status.as_str()
        )));
    }
    if req.status == MemoryStatus::Conflict
        && req.supersedes_id.as_deref().map(str::trim).unwrap_or("").is_empty()
    {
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

    let scope_branch = ag_mem_store::normalize_scope_branch(
        req.scope,
        req.scope_branch.as_deref(),
        default_branch,
        default_branch,
    );
    let mut warnings = Vec::new();
    let mut effective_aliases = req.search_aliases.trim().to_string();
    if req.layer == MemoryLayer::L2Semantic {
        let sparse_w = check_alias_warnings(&effective_aliases);
        if !sparse_w.is_empty() {
            let seeded = seed_aliases_if_sparse(&effective_aliases, title, &clean_syms);
            if seeded != effective_aliases && tokenize_query(&seeded, &[]).len() >= 2 {
                effective_aliases = seeded;
                warnings.push("AUTO_SEEDED_ALIASES: synthesized deterministic alias seeds; enrich with colloquial bilingual terms during maintenance".to_string());
            } else {
                warnings.extend(sparse_w);
            }
        }
        if req.body.trim().is_empty() {
            warnings.push("EMPTY_L2_BODY: add concise actionable body (commands, constraints, edge cases) for L2_SEMANTIC memory".to_string());
        }
        if req.scope == Scope::Project
            && clean_p.is_empty()
            && !matches!(req.kind, MemoryKind::Convention | MemoryKind::Runbook)
        {
            warnings.push("PATHLESS_PROJECT_L2: bind repo-relative paths when applicable or move universal rules to scope='global'".to_string());
        }
    }
    let binding = if req.scope == Scope::Project && !clean_p.is_empty() {
        compute_verified_binding(root_path, &clean_p)
    } else {
        String::new()
    };
    let now = now_ts();
    let content_hash = VaultStore::compute_content_hash(req.kind, title, summary, &req.body);

    vault.with_write_tx("op_record", |v| {
        if let Some(ref sup_id) = req.supersedes_id {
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
            if req.status == MemoryStatus::Conflict && target.memory.status != MemoryStatus::Active
            {
                return Err(AppError::invalid(format!(
                    "conflict supersedes_id {sup_id} must be active, got '{}'",
                    target.memory.status.as_str()
                )));
            }
            if target.memory.pinned
                && req.status != MemoryStatus::Conflict
                && !ag_mem_store::is_pin_admin_active()
            {
                return Err(AppError::coded(
                    ErrorCode::PinnedImmutable,
                    format!(
                        "cannot supersede pinned memory {sup_id} directly; emit status='conflict' instead"
                    ),
                ));
            }
        }

        // Exact dedup for active memories ONLY when NOT explicitly superseding another memory
        if req.status == MemoryStatus::Active && req.supersedes_id.is_none() {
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
                });
            }
        }

        // Exact conflict dedup to keep GC retries idempotent
        if req.status == MemoryStatus::Conflict {
            if let Some(ref sup_id) = req.supersedes_id {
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
                    });
                }
            }
        }

        // Write-time near-dedup (active, non-supersede, non-pinned)
        if req.status == MemoryStatus::Active && req.supersedes_id.is_none() && !req.pinned {
            if let Some(dup) = find_write_near_duplicate(
                v,
                project_id,
                &scope_branch,
                req.kind,
                req.layer,
                title,
                summary,
                &req.body,
                &clean_syms,
                &clean_p,
                cfg,
            )? {
                if let Some(existing) = v.get_memory(&dup.memory_id)? {
                    let mut merged_paths = existing.memory.paths.clone();
                    for p in &clean_p {
                        if !merged_paths.contains(p) {
                            merged_paths.push(p.clone());
                        }
                    }
                    let mut merged_syms = existing.memory.symbols.clone();
                    for s in &clean_syms {
                        if !merged_syms.contains(s) {
                            merged_syms.push(s.clone());
                        }
                    }
                    let mut merged_tags = existing.memory.tags.clone();
                    for t in &clean_tags {
                        if !merged_tags.contains(t) {
                            merged_tags.push(t.clone());
                        }
                    }
                    let merged_aliases =
                        merge_alias_strings(&existing.memory.search_aliases, &req.search_aliases);
                    let merged_why = if existing.memory.why_context.trim().is_empty()
                        && !req.why_context.trim().is_empty()
                    {
                        Some(req.why_context.trim().to_string())
                    } else if !req.why_context.trim().is_empty()
                        && !existing.memory.why_context.contains(req.why_context.trim())
                    {
                        Some(format!(
                            "{}\n{}",
                            existing.memory.why_context.trim(),
                            req.why_context.trim()
                        ))
                    } else {
                        None
                    };
                    let append_body = if !req.body.trim().is_empty()
                        && !existing.memory.body.contains(req.body.trim())
                    {
                        Some(req.body.trim().to_string())
                    } else {
                        None
                    };
                    let patch = UpdatePatch {
                        summary: if summary.len() > existing.memory.summary.len() {
                            Some(summary.to_string())
                        } else {
                            None
                        },
                        why_context: merged_why,
                        append_body,
                        search_aliases: Some(merged_aliases),
                        paths: Some(merged_paths),
                        symbols: Some(merged_syms),
                        tags: Some(merged_tags),
                        importance: Some(existing.memory.importance.max(req.importance)),
                        ..UpdatePatch::default()
                    };
                    op_update_in_tx(v, project_id, root_path, &dup.memory_id, &patch, cfg)?;
                    return Ok(RecordOutcome {
                        action: "merged_near_dup".to_string(),
                        memory_id: dup.memory_id,
                        warnings: warnings.clone(),
                    });
                }
            }
        }

        // Cross-kind same-layer near-duplicate advisory warning (non-blocking, does not overwrite)
        if req.status == MemoryStatus::Active && req.supersedes_id.is_none() && cfg.dedup.enabled {
            let incoming_blob = build_dedup_sig_blob(title, summary, &clean_syms, &clean_p);
            let incoming_sig = decode_dedup_sig_blob(&incoming_blob);
            if let Ok(mut stmt) = v.conn().prepare(
                "SELECT m.id, m.kind, m.pinned, m.body, idx.dedup_sig_blob
                 FROM memories m
                 JOIN memory_search_index idx ON idx.doc_id = m.doc_id
                 WHERE m.project_id = ?1 AND m.status = 'active' AND m.layer = ?2 AND m.kind != ?3
                 LIMIT 200",
            ) {
                if let Ok(rows) = stmt.query_map(
                    params![project_id, req.layer.as_str(), req.kind.as_str()],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)? != 0,
                            r.get::<_, String>(3)?,
                            r.get::<_, Vec<u8>>(4)?,
                        ))
                    },
                ) {
                    for row in rows.flatten() {
                        let (oid, okind_s, opinned, obody, oblob) = row;
                        let okind = MemoryKind::from_str(&okind_s).unwrap_or(MemoryKind::Gotcha);
                        let osig = decode_dedup_sig_blob(&oblob);
                        if evaluate_pair_similarity(
                            req.kind,
                            req.layer,
                            false,
                            &req.body,
                            &incoming_sig,
                            okind,
                            req.layer,
                            opinned,
                            &obody,
                            &osig,
                            false,
                            false,
                            0.85,
                            0.82,
                        )
                        .is_some()
                        {
                            warnings.push(format!("CROSS_KIND_NEAR_DUP:{oid}"));
                            break;
                        }
                    }
                }
            }
        }

        let input = NewMemoryInput {
            id: None,
            project_id: project_id.to_string(),
            scope: req.scope,
            scope_branch: scope_branch.clone(),
            kind: req.kind,
            layer: req.layer,
            status: req.status,
            pinned: req.pinned,
            origin: req.origin,
            title: ag_mem_text::clip_utf8_safe(title, 140),
            summary: ag_mem_text::clip_utf8_safe(summary, 360),
            why_context: ag_mem_text::clip_utf8_safe(req.why_context.trim(), 1200),
            body: ag_mem_text::clip_utf8_safe(req.body.trim(), 4000),
            search_aliases: ag_mem_text::clip_utf8_safe(effective_aliases.trim(), 400),
            paths: clean_p.clone(),
            symbols: clean_syms.clone(),
            tags: clean_tags.clone(),
            importance: req.importance.clamp(1, 5),
            confidence: req.confidence.clamp(0.0, 1.0),
            supersedes_id: req.supersedes_id.clone(),
            verified_binding: binding.clone(),
            now,
        };

        // Mark superseded target BEFORE inserting if active supersede to avoid idx_mem_active_hash collision
        if req.status == MemoryStatus::Active {
            if let Some(ref sup_id) = req.supersedes_id {
                let admin_ok = i64::from(ag_mem_store::is_pin_admin_active());
                v.conn()
                    .execute(
                        "UPDATE memories SET status = 'superseded', updated_at = ?1
                         WHERE id = ?2 AND (pinned = 0 OR ?3 = 1)",
                        params![now, sup_id, admin_ok],
                    )
                    .map_err(|e| map_sqlite_err("mark_superseded", e))?;
            }
        }

        let created = v.insert_memory(&input)?;
        let action = if req.status == MemoryStatus::Conflict {
            "conflict_created"
        } else {
            "created"
        };
        Ok(RecordOutcome {
            action: action.to_string(),
            memory_id: created.memory.id,
            warnings: warnings.clone(),
        })
    })
}
