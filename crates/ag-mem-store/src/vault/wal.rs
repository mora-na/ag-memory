use super::{map_sqlite_err, VaultStore};
use ag_mem_text::{fts_match_terms, tokenize_text};
use ag_mem_types::{AppResult, WalEpisodeRecord, WalEventRecord};
use rusqlite::{params, OptionalExtension};

impl VaultStore {
    /// Idempotent WAL append guarded by `wal_idempotency` (14-day TTL) in a SINGLE vault transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn append_wal_idempotent(
        &self,
        idempotency_key: Option<&str>,
        project_id: &str,
        conversation_id: &str,
        scope_branch: &str,
        event_type: &str,
        tool_name: &str,
        target_paths: &[String],
        payload_json: &str,
        bump_edit_seq: bool,
        mark_stop_synced: bool,
        now: i64,
        idempotency_ttl_days: i64,
    ) -> AppResult<Option<i64>> {
        self.with_write_tx("wal_append", |v| {
            if let Some(key) = idempotency_key {
                let exp = now + idempotency_ttl_days.max(1) * 86_400;
                let inserted = v
                    .conn()
                    .execute(
                        "INSERT INTO wal_idempotency(idempotency_key, event_type, created_at, expires_at)
                         VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT(idempotency_key) DO NOTHING",
                        params![key, event_type, now, exp],
                    )
                    .map_err(|e| map_sqlite_err("wal_idem_insert", e))?;
                if inserted == 0 {
                    return Ok(None);
                }
            }

            let paths_json = serde_json::to_string(target_paths)?;
            v.conn()
                .execute(
                    "INSERT INTO wal_events(
                        project_id, conversation_id, scope_branch, event_type,
                        tool_name, target_paths_json, payload_json, processed_state, created_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8)",
                    params![
                        project_id,
                        conversation_id,
                        scope_branch,
                        event_type,
                        tool_name,
                        paths_json,
                        payload_json,
                        now,
                    ],
                )
                .map_err(|e| map_sqlite_err("wal_event_insert", e))?;
            let event_id = v.conn().last_insert_rowid();

            v.recompute_wal_episode_in_tx(
                project_id,
                conversation_id,
                scope_branch,
                bump_edit_seq,
                mark_stop_synced,
                now,
            )?;
            Ok(Some(event_id))
        })
    }

    /// Recompute `wal_episodes` using a reverse sliding window (`ORDER BY id DESC`)
    /// so long conversations always surface the NEWEST 4 whys / 4 cmds / 6 notes / 24 paths.
    /// Deletes the episode row (and cleans `wal_staging_fts` via trigger) when 0 pending/leased events remain.
    pub fn recompute_wal_episode_in_tx(
        &self,
        project_id: &str,
        conversation_id: &str,
        scope_branch: &str,
        bump_edit_seq: bool,
        mark_stop_synced: bool,
        now: i64,
    ) -> AppResult<()> {
        let mut stmt = self
            .conn()
            .prepare(
                "SELECT event_type, tool_name, target_paths_json, payload_json
                 FROM wal_events
                 WHERE project_id = ?1 AND conversation_id = ?2
                   AND processed_state IN ('pending', 'leased')
                 ORDER BY id DESC",
            )
            .map_err(|e| map_sqlite_err("recompute_ep_prep", e))?;

        let mut paths_set: Vec<String> = Vec::new();
        let mut plan_whys: Vec<String> = Vec::new();
        let mut whys: Vec<String> = Vec::new();
        let mut cmds: Vec<String> = Vec::new();
        let mut rich_notes: Vec<String> = Vec::new();
        let mut conclusions: Vec<String> = Vec::new();
        let mut count = 0i64;
        let mut meaningful = false;

        let rows = stmt
            .query_map(params![project_id, conversation_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })
            .map_err(|e| map_sqlite_err("recompute_ep_q", e))?;

        for row in rows {
            let (etype, _tool, pjson, payload) =
                row.map_err(|e| map_sqlite_err("recompute_ep_row", e))?;
            count += 1;
            if matches!(
                etype.as_str(),
                "file_edit" | "cmd_fail" | "cmd_fix" | "plan_why"
            ) {
                meaningful = true;
            }
            if let Ok(arr) = serde_json::from_str::<Vec<String>>(&pjson) {
                for p in arr {
                    if !p.is_empty() && !paths_set.contains(&p) && paths_set.len() < 24 {
                        paths_set.push(p);
                    }
                }
            }
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&payload) {
                if let Some(w) = v.get("why").and_then(|x| x.as_str()) {
                    let wt = ag_mem_text::strip_leading_slash_commands(w).trim();
                    if !wt.is_empty() && !wt.eq_ignore_ascii_case("批准") {
                        if etype == "plan_why" {
                            if plan_whys.len() < 3 && !plan_whys.iter().any(|x| x == wt) {
                                plan_whys.push(wt.to_string());
                            }
                        } else if whys.len() < 4 && !whys.iter().any(|x| x == wt) {
                            whys.push(wt.to_string());
                        }
                    }
                }
                if let Some(s) = v.get("skeleton").and_then(|x| x.as_str()) {
                    let st = s.trim();
                    if !st.is_empty() && cmds.len() < 4 && !cmds.iter().any(|x| x == st) {
                        cmds.push(st.to_string());
                    }
                }
                for key in ["edit_summary", "error_tail", "conclusion"] {
                    if let Some(n) = v.get(key).and_then(|x| x.as_str()) {
                        let t = n.trim();
                        if !t.is_empty() {
                            if key == "conclusion" && conclusions.len() < 2 {
                                let first_sent = t
                                    .split(['\n', '。', '!', ';'])
                                    .next()
                                    .unwrap_or(t)
                                    .trim();
                                if !first_sent.is_empty() {
                                    conclusions.push(ag_mem_text::clip_utf8_safe(first_sent, 110));
                                }
                            }
                            if rich_notes.len() < 6 {
                                let clipped = ag_mem_text::clip_utf8_safe(t, 160);
                                if !rich_notes.contains(&clipped) {
                                    rich_notes.push(clipped);
                                }
                            }
                        }
                    }
                }
            }
        }

        if count == 0 {
            self.conn()
                .execute(
                    "DELETE FROM wal_episodes WHERE project_id = ?1 AND conversation_id = ?2",
                    params![project_id, conversation_id],
                )
                .map_err(|e| map_sqlite_err("ep_delete_empty", e))?;
            return Ok(());
        }

        // Reverse newest-first slices back to chronological order
        whys.reverse();
        cmds.reverse();
        rich_notes.reverse();
        paths_set.reverse();

        // Title priority: plan_why goal > richest (longest) user_why > turn_stop conclusion > module paths
        let best_plan_why = plan_whys
            .iter()
            .max_by_key(|s| s.chars().count())
            .map(String::as_str);
        let best_user_why = whys
            .iter()
            .filter(|s| s.chars().count() >= 6)
            .max_by_key(|s| s.chars().count())
            .map(String::as_str);
        let title = if let Some(pw) = best_plan_why {
            ag_mem_text::clip_utf8_safe(pw, 110)
        } else if let Some(uw) = best_user_why {
            ag_mem_text::clip_utf8_safe(uw, 110)
        } else if let Some(conc) = conclusions.first() {
            conc.clone()
        } else if !paths_set.is_empty() {
            format!(
                "Edited {}",
                paths_set
                    .iter()
                    .rev()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        } else {
            format!("Recent session activity ({count} events)")
        };

        let mut summary_parts = Vec::new();
        if !paths_set.is_empty() {
            summary_parts.push(format!(
                "files: {}",
                paths_set
                    .iter()
                    .rev()
                    .take(6)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !cmds.is_empty() {
            summary_parts.push(format!("cmds: {}", cmds.join("; ")));
        }
        if !rich_notes.is_empty() {
            summary_parts.push(rich_notes.join(" | "));
        }
        let summary = ag_mem_text::clip_utf8_safe(&summary_parts.join(" | "), 480);

        let idx_raw = format!(
            "{} {} {} {} {}",
            title,
            summary,
            whys.join(" "),
            rich_notes.join(" "),
            paths_set.join(" ")
        );
        let idx_toks = tokenize_text(&idx_raw, true, &[]);
        let idx_text = fts_match_terms(&idx_toks);
        let paths_json = serde_json::to_string(&paths_set)?;

        let existing: Option<(i64, i64)> = self
            .conn()
            .query_row(
                "SELECT edit_seq, last_stop_edit_seq FROM wal_episodes WHERE project_id = ?1 AND conversation_id = ?2",
                params![project_id, conversation_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_err("ep_lookup", e))?;

        let (prev_edit, prev_stop) = existing.unwrap_or((0, 0));
        let new_edit = if bump_edit_seq {
            prev_edit + 1
        } else {
            prev_edit
        };
        let new_stop = if mark_stop_synced {
            new_edit
        } else {
            prev_stop
        };

        self.conn()
            .execute(
                "INSERT INTO wal_episodes(
                    project_id, conversation_id, scope_branch, title, summary, idx_text,
                    paths_json, event_count, edit_seq, last_stop_edit_seq, has_meaningful, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                ON CONFLICT(project_id, conversation_id) DO UPDATE SET
                    scope_branch = excluded.scope_branch,
                    title = excluded.title,
                    summary = excluded.summary,
                    idx_text = excluded.idx_text,
                    paths_json = excluded.paths_json,
                    event_count = excluded.event_count,
                    edit_seq = excluded.edit_seq,
                    last_stop_edit_seq = excluded.last_stop_edit_seq,
                    has_meaningful = excluded.has_meaningful,
                    updated_at = excluded.updated_at",
                params![
                    project_id,
                    conversation_id,
                    scope_branch,
                    title,
                    summary,
                    idx_text,
                    paths_json,
                    count,
                    new_edit,
                    new_stop,
                    if meaningful { 1i64 } else { 0i64 },
                    now,
                ],
            )
            .map_err(|e| map_sqlite_err("ep_upsert", e))?;
        Ok(())
    }

    pub fn check_wal_episodes_drift(&self, project_id: &str) -> AppResult<Vec<(String, i64, i64)>> {
        let mut actual: std::collections::BTreeMap<String, i64> = std::collections::BTreeMap::new();
        {
            let mut stmt = self
                .conn()
                .prepare(
                    "SELECT conversation_id, COUNT(*) FROM wal_events
                     WHERE project_id = ?1 AND processed_state IN ('pending', 'leased')
                     GROUP BY conversation_id",
                )
                .map_err(|e| map_sqlite_err("wal_ep_drift_act", e))?;
            let rows = stmt
                .query_map([project_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                .map_err(|e| map_sqlite_err("wal_ep_drift_act_q", e))?;
            for r in rows {
                let (cid, cnt) = r.map_err(|e| map_sqlite_err("wal_ep_drift_act_r", e))?;
                actual.insert(cid, cnt);
            }
        }
        let mut recorded: std::collections::BTreeMap<String, i64> = std::collections::BTreeMap::new();
        {
            let mut stmt = self
                .conn()
                .prepare(
                    "SELECT conversation_id, event_count FROM wal_episodes WHERE project_id = ?1",
                )
                .map_err(|e| map_sqlite_err("wal_ep_drift_rec", e))?;
            let rows = stmt
                .query_map([project_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                .map_err(|e| map_sqlite_err("wal_ep_drift_rec_q", e))?;
            for r in rows {
                let (cid, cnt) = r.map_err(|e| map_sqlite_err("wal_ep_drift_rec_r", e))?;
                recorded.insert(cid, cnt);
            }
        }
        let all_keys: std::collections::BTreeSet<String> = actual
            .keys()
            .chain(recorded.keys())
            .cloned()
            .collect();
        let mut drift = Vec::new();
        for cid in all_keys {
            let a = actual.get(&cid).copied().unwrap_or(0);
            let e = recorded.get(&cid).copied().unwrap_or(0);
            if a != e {
                drift.push((cid, e, a));
            }
        }
        Ok(drift)
    }

    pub fn recompute_all_wal_episodes(&self, project_id: &str, now: i64) -> AppResult<usize> {
        self.with_write_tx("recompute_all_wal_episodes", |v| {
            let mut convs: std::collections::BTreeMap<String, String> =
                std::collections::BTreeMap::new();
            {
                let mut stmt = v
                    .conn()
                    .prepare(
                        "SELECT conversation_id, scope_branch FROM wal_events
                         WHERE project_id = ?1 AND processed_state IN ('pending', 'leased')
                         ORDER BY id ASC",
                    )
                    .map_err(|e| map_sqlite_err("rec_all_ep_sel", e))?;
                let rows = stmt
                    .query_map([project_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                    .map_err(|e| map_sqlite_err("rec_all_ep_q", e))?;
                for r in rows {
                    let (cid, br) = r.map_err(|e| map_sqlite_err("rec_all_ep_r", e))?;
                    convs.insert(cid, br);
                }
            }
            // Collect existing episodes too so stale 0-event rows get deleted
            {
                let mut stmt = v
                    .conn()
                    .prepare("SELECT conversation_id, scope_branch FROM wal_episodes WHERE project_id = ?1")
                    .map_err(|e| map_sqlite_err("rec_all_ep_old", e))?;
                let rows = stmt
                    .query_map([project_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                    .map_err(|e| map_sqlite_err("rec_all_ep_old_q", e))?;
                for r in rows {
                    let (cid, br) = r.map_err(|e| map_sqlite_err("rec_all_ep_old_r", e))?;
                    convs.entry(cid).or_insert(br);
                }
            }
            let total = convs.len();
            for (cid, br) in convs {
                v.recompute_wal_episode_in_tx(project_id, &cid, &br, false, false, now)?;
            }
            Ok(total)
        })
    }

    pub fn pending_wal_stats(&self, project_id: &str) -> AppResult<(i64, i64)> {
        self.conn()
            .query_row(
                "SELECT COUNT(*), COALESCE(MIN(created_at), 0)
                 FROM wal_events
                 WHERE project_id = ?1 AND processed_state = 'pending'",
                [project_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| map_sqlite_err("pending_wal_stats", e))
    }

    pub fn get_wal_episode_by_id(&self, episode_id: i64) -> AppResult<Option<WalEpisodeRecord>> {
        self.conn()
            .query_row(
                "SELECT episode_id, project_id, conversation_id, scope_branch, title, summary,
                        paths_json, event_count, edit_seq, last_stop_edit_seq, has_meaningful, updated_at
                 FROM wal_episodes WHERE episode_id = ?1",
                [episode_id],
                row_to_wal_episode,
            )
            .optional()
            .map_err(|e| map_sqlite_err("get_wal_episode_by_id", e))
    }

    pub fn get_wal_events_for_conv(
        &self,
        project_id: &str,
        conversation_id: &str,
        limit: usize,
    ) -> AppResult<Vec<WalEventRecord>> {
        let mut stmt = self
            .conn()
            .prepare(
                "SELECT id, project_id, conversation_id, scope_branch, event_type, tool_name,
                        target_paths_json, payload_json, processed_state, lease_id, created_at
                 FROM wal_events
                 WHERE project_id = ?1 AND conversation_id = ?2
                 ORDER BY id DESC LIMIT ?3",
            )
            .map_err(|e| map_sqlite_err("get_wal_events_conv_prep", e))?;
        let rows = stmt
            .query_map(
                params![project_id, conversation_id, limit as i64],
                row_to_wal_event,
            )
            .map_err(|e| map_sqlite_err("get_wal_events_conv_q", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_err("get_wal_events_conv_row", e))?);
        }
        out.reverse();
        Ok(out)
    }

    pub fn prune_expired_idempotency(&self, now: i64) -> AppResult<usize> {
        self.conn()
            .execute("DELETE FROM wal_idempotency WHERE expires_at < ?1", [now])
            .map_err(|e| map_sqlite_err("prune_idem", e))
    }
}

fn row_to_wal_episode(r: &rusqlite::Row<'_>) -> rusqlite::Result<WalEpisodeRecord> {
    let paths_json: String = r.get(6)?;
    Ok(WalEpisodeRecord {
        episode_id: r.get(0)?,
        project_id: r.get(1)?,
        conversation_id: r.get(2)?,
        scope_branch: r.get(3)?,
        title: r.get(4)?,
        summary: r.get(5)?,
        paths: serde_json::from_str(&paths_json).unwrap_or_default(),
        event_count: r.get(7)?,
        edit_seq: r.get(8)?,
        last_stop_edit_seq: r.get(9)?,
        has_meaningful: r.get::<_, i64>(10)? != 0,
        updated_at: r.get(11)?,
    })
}

fn row_to_wal_event(r: &rusqlite::Row<'_>) -> rusqlite::Result<WalEventRecord> {
    let paths_json: String = r.get(6)?;
    Ok(WalEventRecord {
        id: r.get(0)?,
        project_id: r.get(1)?,
        conversation_id: r.get(2)?,
        scope_branch: r.get(3)?,
        event_type: r.get(4)?,
        tool_name: r.get(5)?,
        target_paths: serde_json::from_str(&paths_json).unwrap_or_default(),
        payload_json: r.get(7)?,
        processed_state: r.get(8)?,
        lease_id: r.get(9)?,
        created_at: r.get(10)?,
    })
}
