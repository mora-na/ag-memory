use ag_mem_store::VaultStore;
use ag_mem_types::{AppResult, MemoryFull, ReconcileTicketRecord};

pub const RECONCILE_TICKET_TTL_SEC: i64 = 600;

pub fn issue_ticket(
    vault: &VaultStore,
    project_id: &str,
    content_hash: &str,
    candidates: &[MemoryFull],
    now: i64,
) -> AppResult<ReconcileTicketRecord> {
    let _ = vault.prune_expired_reconcile_tickets(now);
    let token = format!("RT-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let rec = ReconcileTicketRecord {
        token,
        project_id: project_id.to_string(),
        content_hash: content_hash.to_string(),
        candidate_ids: candidates.iter().map(|m| m.memory.id.clone()).collect(),
        created_at: now,
        expires_at: now + RECONCILE_TICKET_TTL_SEC,
    };
    vault.insert_reconcile_ticket(&rec)?;
    Ok(rec)
}

pub fn find_recent_ticket(
    vault: &VaultStore,
    project_id: &str,
    content_hash: &str,
    now: i64,
) -> AppResult<Option<ReconcileTicketRecord>> {
    vault.find_recent_reconcile_ticket(project_id, content_hash, now)
}

pub fn consume_ticket(
    vault: &VaultStore,
    token: &str,
    project_id: &str,
    content_hash: &str,
    now: i64,
) -> AppResult<Option<ReconcileTicketRecord>> {
    vault.consume_reconcile_ticket(token.trim(), project_id, content_hash, now)
}

pub fn snapshot_candidates(candidates: &[MemoryFull]) -> Vec<serde_json::Value> {
    candidates
        .iter()
        .map(|m| {
            serde_json::json!({
                "id": m.memory.id,
                "kind": m.memory.kind.as_str(),
                "title": m.memory.title,
                "summary": m.memory.summary,
                "revision": m.memory.revision,
                "pinned": m.memory.pinned,
                "drift_status": m.state.drift_status.as_str(),
                "module_scope": m.memory.module_scope,
            })
        })
        .collect()
}
