use crate::scoring::evaluate_recall_gate;
use ag_mem_store::{RuntimeStore, TelemetryStore};
use ag_mem_text::fnv1a_64;
use ag_mem_types::{
    merge_effective_config, AppResult, Config, DataLayout, GcRunRecord, LoadedConfig,
    PreGateCandidate, RecallOutcomeRecord, RecallTraceRecord, TuningPolicyRecord,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, Copy)]
pub struct ParamEnvelope {
    pub key: &'static str,
    pub lane: &'static str, // "recall_canary" | "gc_window"
    pub min: f64,
    pub max: f64,
    pub step: f64,
    pub cooldown_sec: i64,
    pub is_int: bool,
}

pub const TUNABLE_ENVELOPES: &[ParamEnvelope] = &[
    ParamEnvelope {
        key: "recall.min_score",
        lane: "recall_canary",
        min: 0.32,
        max: 0.58,
        step: 0.03,
        cooldown_sec: 86_400,
        is_int: false,
    },
    ParamEnvelope {
        key: "recall.min_cov_star",
        lane: "recall_canary",
        min: 0.20,
        max: 0.48,
        step: 0.03,
        cooldown_sec: 86_400,
        is_int: false,
    },
    ParamEnvelope {
        key: "recall.min_domain_weight",
        lane: "recall_canary",
        min: 0.60,
        max: 1.20,
        step: 0.10,
        cooldown_sec: 86_400,
        is_int: false,
    },
    ParamEnvelope {
        key: "recall.max_cards",
        lane: "recall_canary",
        min: 2.0,
        max: 5.0,
        step: 1.0,
        cooldown_sec: 172_800,
        is_int: true,
    },
    ParamEnvelope {
        key: "recall.multi_turn_cooldown_turns",
        lane: "recall_canary",
        min: 1.0,
        max: 4.0,
        step: 1.0,
        cooldown_sec: 172_800,
        is_int: true,
    },
    ParamEnvelope {
        key: "recall.multi_turn_jaccard_max",
        lane: "recall_canary",
        min: 0.15,
        max: 0.40,
        step: 0.03,
        cooldown_sec: 172_800,
        is_int: false,
    },
    ParamEnvelope {
        key: "recall.dampen_min_surfaced",
        lane: "recall_canary",
        min: 8.0,
        max: 30.0,
        step: 3.0,
        cooldown_sec: 259_200,
        is_int: true,
    },
    ParamEnvelope {
        key: "gc.watermark_signal_score",
        lane: "gc_window",
        min: 6.0,
        max: 30.0,
        step: 3.0,
        cooldown_sec: 172_800,
        is_int: false,
    },
    ParamEnvelope {
        key: "gc.completed_session_age_sec",
        lane: "gc_window",
        min: 60.0,
        max: 3600.0,
        step: 300.0,
        cooldown_sec: 172_800,
        is_int: true,
    },
];

pub fn is_canary_bucket(conv_hash: &str, canary_traffic_pct: i64) -> bool {
    let pct = canary_traffic_pct.clamp(5, 50) as u64;
    (fnv1a_64(conv_hash.as_bytes()) % 100) < pct
}

/// Resolve the effective `Config`, `policy_version`, and `arm` (`"control" | "canary"`) for a call.
pub fn resolve_runtime_config(
    loaded: &LoadedConfig,
    policy: Option<&TuningPolicyRecord>,
    conv_hash: Option<&str>,
) -> (Config, i64, &'static str) {
    let Some(p) = policy else {
        return (loaded.config.clone(), 0, "control");
    };
    let use_canary = p.state == "canary"
        && p.active_lane == "recall_canary"
        && conv_hash.is_some_and(|ch| !ch.is_empty() && is_canary_bucket(ch, p.canary_traffic_pct));
    let (overlay_str, version, arm) = if use_canary {
        (&p.candidate_params_json, p.candidate_version, "canary")
    } else {
        (&p.active_params_json, p.active_version, "control")
    };
    let overlay: Value = serde_json::from_str(overlay_str).unwrap_or_else(|_| json!({}));
    let (cfg, _) = merge_effective_config(loaded, &overlay);
    (cfg, version, arm)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReplayMetrics {
    pub trace_count: usize,
    pub session_count: usize,
    pub objective: f64,
    pub inject_rate: f64,
    pub positive_retention: f64,
    pub dismiss_rate: f64,
    pub p95_latency_ms: f64,
}

fn get_param_value(cfg: &Config, key: &str) -> f64 {
    match key {
        "recall.min_score" => cfg.recall.min_score,
        "recall.min_cov_star" => cfg.recall.min_cov_star,
        "recall.min_domain_weight" => cfg.recall.min_domain_weight,
        "recall.max_cards" => cfg.recall.max_cards as f64,
        "recall.multi_turn_cooldown_turns" => cfg.recall.multi_turn_cooldown_turns as f64,
        "recall.multi_turn_jaccard_max" => cfg.recall.multi_turn_jaccard_max,
        "recall.dampen_min_surfaced" => cfg.recall.dampen_min_surfaced as f64,
        "gc.watermark_signal_score" => cfg.gc.watermark_signal_score,
        "gc.completed_session_age_sec" => cfg.gc.completed_session_age_sec as f64,
        _ => 0.0,
    }
}

fn set_overlay_value(map: &mut serde_json::Map<String, Value>, env: &ParamEnvelope, raw: f64) {
    let clamped = raw.clamp(env.min, env.max);
    if env.is_int {
        map.insert(env.key.to_string(), json!(clamped.round() as i64));
    } else {
        let rounded = (clamped * 1000.0).round() / 1000.0;
        map.insert(env.key.to_string(), json!(rounded));
    }
}

/// Compute single-session-capped (`<= 25%`) weights so one noisy long session cannot dominate tuning.
fn compute_session_weights(traces: &[RecallTraceRecord]) -> HashMap<String, f64> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for t in traces {
        if !t.conv_hash.is_empty() {
            *counts.entry(t.conv_hash.clone()).or_default() += 1;
        }
    }
    let total = traces.len().max(1) as f64;
    let cap = 0.25 * total;
    let mut weights = HashMap::new();
    for (ch, cnt) in counts {
        let c = cnt as f64;
        weights.insert(ch, if c > cap { cap / c } else { 1.0 });
    }
    weights
}

pub fn percentile_f64(vals: &mut [f64], p: f64) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    vals.sort_by(|a, b| a.total_cmp(b));
    let idx = ((vals.len() as f64 - 1.0) * p.clamp(0.0, 1.0)).round() as usize;
    vals[idx.min(vals.len() - 1)]
}

/// Pure Lane A offline evaluation over `recall_traces` + `recall_outcomes` (strictly excluding
/// ambiguous multi-tab outcomes where `trace_id == ""`).
pub fn replay_lane_a(
    traces: &[RecallTraceRecord],
    outcomes: &[RecallOutcomeRecord],
    cfg: &Config,
    baseline_positive_ids: Option<&HashSet<(String, String)>>,
) -> (ReplayMetrics, HashSet<(String, String)>) {
    let hook_traces: Vec<&RecallTraceRecord> = traces
        .iter()
        .filter(|t| t.source == "hook_pre_invocation")
        .collect();
    if hook_traces.is_empty() {
        return (ReplayMetrics::default(), HashSet::new());
    }

    // Group ONLY unambiguous outcomes (`trace_id != ""`)
    let mut by_trace: HashMap<&str, Vec<&RecallOutcomeRecord>> = HashMap::new();
    for o in outcomes {
        if !o.trace_id.is_empty() {
            by_trace.entry(o.trace_id.as_str()).or_default().push(o);
        }
    }

    let sess_w = compute_session_weights(traces);
    let mut uniq_sessions = HashSet::new();
    let mut weighted_sum = 0.0f64;
    let mut weight_total = 0.0f64;
    let mut injected_traces = 0usize;
    let mut dismiss_count = 0usize;
    let mut latencies: Vec<f64> = Vec::with_capacity(hook_traces.len());
    let mut retained_pos: HashSet<(String, String)> = HashSet::new();

    for t in &hook_traces {
        uniq_sessions.insert(t.conv_hash.as_str());
        latencies.push(t.latency_ms);
        let w = sess_w.get(&t.conv_hash).copied().unwrap_or(1.0);
        let t_outcomes = by_trace.get(t.trace_id.as_str());

        // Simulate gating under `cfg`
        let cands: Vec<PreGateCandidate> =
            serde_json::from_str(&t.pre_gate_top_json).unwrap_or_default();
        let cooldown_blocked = t.turns_since_last_inject >= 0
            && t.turns_since_last_inject < cfg.recall.multi_turn_cooldown_turns;
        let same_topic_blocked = t.topic_jaccard_vs_prev >= cfg.recall.multi_turn_jaccard_max;

        let mut sim_injected: HashSet<String> = HashSet::new();
        if !cands.is_empty() && !cooldown_blocked && !same_topic_blocked {
            for c in &cands {
                if sim_injected.len() >= cfg.recall.max_cards {
                    break;
                }
                if evaluate_recall_gate(c, cfg, false) == "none" {
                    sim_injected.insert(c.id.clone());
                }
            }
        } else if cands.is_empty() && t.injected_count > 0 && !cooldown_blocked && !same_topic_blocked {
            let inj: Vec<String> = serde_json::from_str(&t.injected_ids_json).unwrap_or_default();
            for id in inj.into_iter().take(cfg.recall.max_cards) {
                sim_injected.insert(id);
            }
        }

        if !sim_injected.is_empty() {
            injected_traces += 1;
        }

        let mut u_pos = 0.0f64;
        let mut u_neg = 0.0f64;
        let mut used_ids: HashSet<&str> = HashSet::new();

        if let Some(outs) = t_outcomes {
            for o in outs {
                match o.outcome_type.as_str() {
                    "feedback_useful" => {
                        if sim_injected.contains(&o.memory_id) {
                            u_pos += 1.0;
                            used_ids.insert(o.memory_id.as_str());
                            retained_pos.insert((t.trace_id.clone(), o.memory_id.clone()));
                        }
                    }
                    "mcp_get_click" => {
                        if sim_injected.contains(&o.memory_id) {
                            u_pos += 0.8;
                            used_ids.insert(o.memory_id.as_str());
                            retained_pos.insert((t.trace_id.clone(), o.memory_id.clone()));
                        }
                    }
                    "implicit_adopt" => {
                        if sim_injected.contains(&o.memory_id) {
                            u_pos += 0.6;
                            used_ids.insert(o.memory_id.as_str());
                            retained_pos.insert((t.trace_id.clone(), o.memory_id.clone()));
                        }
                    }
                    "feedback_irrelevant" => {
                        if sim_injected.contains(&o.memory_id) {
                            u_neg += 1.5;
                            dismiss_count += 1;
                        }
                    }
                    "feedback_outdated" => {
                        if sim_injected.contains(&o.memory_id) {
                            u_neg += 1.0;
                            dismiss_count += 1;
                        }
                    }
                    "rescue_search"
                        // CRITICAL 3-Way isolation: ONLY `gate_filtered` penalizes recall thresholds!
                        if o.root_cause == "gate_filtered"
                            && !sim_injected.contains(&o.memory_id) =>
                    {
                        u_neg += 1.2;
                    }
                    _ => {}
                }
            }
        }
        let unused = sim_injected.len().saturating_sub(used_ids.len());
        u_neg += 0.08 * unused as f64;

        weighted_sum += w * (u_pos - u_neg);
        weight_total += w;
    }

    let inject_rate = injected_traces as f64 / hook_traces.len().max(1) as f64;
    let obj = if weight_total > 0.0 {
        (weighted_sum / weight_total) - 0.15 * (inject_rate - 0.65).max(0.0)
    } else {
        0.0
    };
    let pos_ret = match baseline_positive_ids {
        Some(base) if !base.is_empty() => {
            retained_pos.intersection(base).count() as f64 / base.len() as f64
        }
        _ => 1.0,
    };
    let dismiss_rate = dismiss_count as f64 / injected_traces.max(1) as f64;
    let p95 = percentile_f64(&mut latencies, 0.95);

    (
        ReplayMetrics {
            trace_count: hook_traces.len(),
            session_count: uniq_sessions.len(),
            objective: (obj * 10_000.0).round() / 10_000.0,
            inject_rate: (inject_rate * 10_000.0).round() / 10_000.0,
            positive_retention: (pos_ret * 10_000.0).round() / 10_000.0,
            dismiss_rate: (dismiss_rate * 10_000.0).round() / 10_000.0,
            p95_latency_ms: (p95 * 100.0).round() / 100.0,
        },
        retained_pos,
    )
}

/// Pure Lane B counterfactual evaluation over `gc_runs.readiness_json`.
pub fn replay_lane_b(gc_runs: &[GcRunRecord], project_id: &str, cfg: &Config) -> (usize, usize) {
    let mut sim_dispatches = 0usize;
    let mut sim_deferred = 0usize;
    for r in gc_runs {
        let rows: Vec<Value> = serde_json::from_str(&r.readiness_json).unwrap_or_default();
        for row in rows {
            if row.get("project_id").and_then(Value::as_str) != Some(project_id) {
                continue;
            }
            let sig = row.get("signal_score").and_then(Value::as_f64).unwrap_or(0.0);
            let comp = row
                .get("completed_sessions")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let comp_age = row
                .get("oldest_completed_age_sec")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let elig = row
                .get("eligible_wal_count")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize;
            let due = sig >= cfg.gc.watermark_signal_score
                || (comp >= 1 && comp_age >= cfg.gc.completed_session_age_sec)
                || elig >= cfg.gc.watermark_count;
            if due {
                sim_dispatches += 1;
            } else if elig > 0 {
                sim_deferred += 1;
            }
        }
    }
    (sim_dispatches, sim_deferred)
}

/// Propose the single best 1-coordinate-at-a-time candidate across unlocked parameters.
/// Strictly respects 3-Way root-cause isolation (`lexical_or_vocab_gap` NEVER lowers recall thresholds).
#[derive(Debug, Clone, Serialize)]
pub struct OptimizerStepReport {
    pub scope_id: String,
    pub prev_state: String,
    pub next_state: String,
    pub lane: String,
    pub candidate_key: String,
    pub reason: String,
    pub dry_run: bool,
    pub baseline_metrics: Option<ReplayMetrics>,
    pub candidate_metrics: Option<ReplayMetrics>,
}

pub fn step_project_optimizer(
    rt: &RuntimeStore,
    tel: &TelemetryStore,
    loaded: &LoadedConfig,
    project_id: &str,
    now: i64,
    dry_run: bool,
) -> AppResult<OptimizerStepReport> {
    let base_cfg = &loaded.config;
    if !base_cfg.optimizer.enabled || base_cfg.optimizer.mode == "off" {
        return Ok(OptimizerStepReport {
            scope_id: project_id.to_string(),
            prev_state: "off".to_string(),
            next_state: "off".to_string(),
            lane: "none".to_string(),
            candidate_key: String::new(),
            reason: "optimizer disabled".to_string(),
            dry_run,
            baseline_metrics: None,
            candidate_metrics: None,
        });
    }

    let mut pol = rt
        .get_tuning_policy(project_id)?
        .unwrap_or_else(|| TuningPolicyRecord::default_for(project_id, now));
    pol.locked_keys_json = serde_json::to_string(
        &loaded.explicit_keys.iter().cloned().collect::<Vec<_>>(),
    )
    .unwrap_or_else(|_| "[]".to_string());
    pol.canary_traffic_pct = base_cfg.optimizer.canary_traffic_pct as i64;
    let prev_state = pol.state.clone();

    if pol.state == "frozen" {
        return Ok(OptimizerStepReport {
            scope_id: project_id.to_string(),
            prev_state,
            next_state: "frozen".to_string(),
            lane: pol.active_lane.clone(),
            candidate_key: String::new(),
            reason: "policy frozen after consecutive rollbacks (manual unfreeze required)".to_string(),
            dry_run,
            baseline_metrics: None,
            candidate_metrics: None,
        });
    }

    // Active Canary or GC Window evaluation & Watchdog rollback
    if pol.state == "canary" {
        return evaluate_active_canary(rt, tel, loaded, &mut pol, now, dry_run);
    }

    if pol.cooldown_until > now {
        return Ok(OptimizerStepReport {
            scope_id: project_id.to_string(),
            prev_state,
            next_state: pol.state.clone(),
            lane: "none".to_string(),
            candidate_key: String::new(),
            reason: format!("in cooldown until {}", pol.cooldown_until),
            dry_run,
            baseline_metrics: None,
            candidate_metrics: None,
        });
    }

    let since_14d = now - 14 * 86_400;
    let traces = tel.query_recall_traces_window(Some(project_id), since_14d, 5000)?;
    let outcomes = tel.query_recall_outcomes_window(Some(project_id), since_14d, 5000)?;
    let (eff_cfg, _, _) = resolve_runtime_config(loaded, Some(&pol), None);

    // Symptom diagnostics (3-Way isolated!)
    let mut gate_filtered_cnt = 0usize;
    let mut vocab_gap_cnt = 0usize;
    let mut stale_corpus_cnt = 0usize;
    let mut dismiss_cnt = 0usize;
    let mut cooldown_rescue_cnt = 0usize;
    let mut same_topic_rescue_cnt = 0usize;

    let trace_by_id: HashMap<&str, &RecallTraceRecord> =
        traces.iter().map(|t| (t.trace_id.as_str(), t)).collect();
    for o in &outcomes {
        if o.trace_id.is_empty() {
            continue;
        }
        match o.outcome_type.as_str() {
            "feedback_irrelevant" | "feedback_outdated" => dismiss_cnt += 1,
            "rescue_search" => match o.root_cause.as_str() {
                "gate_filtered" => {
                    gate_filtered_cnt += 1;
                    if let Some(t) = trace_by_id.get(o.trace_id.as_str()) {
                        if t.gate_outcome == "skipped_cooldown" {
                            cooldown_rescue_cnt += 1;
                        } else if t.gate_outcome == "skipped_same_topic" {
                            same_topic_rescue_cnt += 1;
                        }
                    }
                }
                "lexical_or_vocab_gap" => vocab_gap_cnt += 1,
                "corpus_missing_or_stale" => stale_corpus_cnt += 1,
                _ => {}
            },
            _ => {}
        }
    }

    let (base_metrics, base_pos) = replay_lane_a(&traces, &outcomes, &eff_cfg, None);
    let active_overlay: serde_json::Map<String, Value> =
        serde_json::from_str::<Value>(&pol.active_params_json)
            .ok()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();

    // Generate 1-coordinate-at-a-time candidates ONLY for Lane A when enough traces exist
    let mut best_cand: Option<(
        &ParamEnvelope,
        serde_json::Map<String, Value>,
        ReplayMetrics,
        String,
    )> = None;

    if base_metrics.trace_count >= base_cfg.optimizer.min_traces_for_proposal
        && base_metrics.session_count >= 8
    {
        for env in TUNABLE_ENVELOPES.iter().filter(|e| e.lane == "recall_canary") {
            if loaded.explicit_keys.contains(env.key) {
                continue;
            }
            let cur_val = get_param_value(&eff_cfg, env.key);
            let mut dirs: Vec<(f64, &str)> = Vec::new();
            match env.key {
                "recall.min_score" | "recall.min_cov_star" | "recall.min_domain_weight" => {
                    // Only allow lowering thresholds on TRUE `gate_filtered` misses, NEVER on `vocab_gap`!
                    if gate_filtered_cnt > 0 {
                        dirs.push((-env.step, "gate_filtered_misses"));
                    }
                    if dismiss_cnt > 0 {
                        dirs.push((env.step, "dismiss_noise"));
                    }
                }
                "recall.max_cards" => {
                    if gate_filtered_cnt > 0 {
                        dirs.push((env.step, "expand_cap_for_filtered"));
                    }
                    if dismiss_cnt > 0 {
                        dirs.push((-env.step, "shrink_cap_for_noise"));
                    }
                }
                "recall.multi_turn_cooldown_turns" => {
                    if cooldown_rescue_cnt > 0 {
                        dirs.push((-env.step, "cooldown_rescue_misses"));
                    }
                }
                "recall.multi_turn_jaccard_max" => {
                    if same_topic_rescue_cnt > 0 {
                        dirs.push((env.step, "same_topic_rescue_misses"));
                    }
                }
                "recall.dampen_min_surfaced" if dismiss_cnt > 0 => {
                    dirs.push((-env.step, "dampen_overexposed"));
                }
                _ => {}
            }

            for (delta, reason) in dirs {
                let next_val = (cur_val + delta).clamp(env.min, env.max);
                if (next_val - cur_val).abs() < 1e-9 {
                    continue;
                }
                let mut cand_map = active_overlay.clone();
                set_overlay_value(&mut cand_map, env, next_val);
                let cand_overlay = Value::Object(cand_map.clone());
                let (cand_cfg, _) = merge_effective_config(loaded, &cand_overlay);
                let (cm, _) = replay_lane_a(&traces, &outcomes, &cand_cfg, Some(&base_pos));

                let lift = cm.objective - base_metrics.objective;
                let max_inj = 0.65_f64.min(base_metrics.inject_rate + 0.12);
                if lift >= base_cfg.optimizer.min_replay_lift
                    && cm.inject_rate <= max_inj
                    && cm.positive_retention >= 0.95
                {
                    let better = best_cand
                        .as_ref()
                        .is_none_or(|b| cm.objective > b.2.objective);
                    if better {
                        best_cand = Some((env, cand_map, cm, format!("{reason}: {cur_val:.3}->{next_val:.3}")));
                    }
                }
            }
        }
    }

    if let Some((env, cand_map, cm, reason)) = best_cand {
        if base_cfg.optimizer.mode == "shadow_only" || dry_run {
            return Ok(OptimizerStepReport {
                scope_id: project_id.to_string(),
                prev_state,
                next_state: "shadow_proposal".to_string(),
                lane: env.lane.to_string(),
                candidate_key: env.key.to_string(),
                reason,
                dry_run: true,
                baseline_metrics: Some(base_metrics),
                candidate_metrics: Some(cm),
            });
        }
        pol.state = "canary".to_string();
        pol.active_lane = "recall_canary".to_string();
        pol.previous_params_json = pol.active_params_json.clone();
        pol.candidate_key = env.key.to_string();
        pol.candidate_version = pol.active_version + 1;
        pol.candidate_params_json = serde_json::to_string(&Value::Object(cand_map))?;
        pol.canary_started_at = now;
        pol.canary_traces = 0;
        pol.control_traces = 0;
        pol.baseline_objective = base_metrics.objective;
        pol.candidate_objective = cm.objective;
        pol.last_proposal_reason = reason.clone();
        pol.last_transition_reason = "shadow_replay_passed".to_string();
        pol.updated_at = now;
        rt.save_tuning_policy(&pol)?;
        return Ok(OptimizerStepReport {
            scope_id: project_id.to_string(),
            prev_state,
            next_state: "canary".to_string(),
            lane: "recall_canary".to_string(),
            candidate_key: env.key.to_string(),
            reason,
            dry_run: false,
            baseline_metrics: Some(base_metrics),
            candidate_metrics: Some(cm),
        });
    }

    // Try Lane B (GC 2 params) when `corpus_missing_or_stale` dominates
    if stale_corpus_cnt >= 3 {
        let since_30d = now - 30 * 86_400;
        let gc_runs = tel.query_gc_runs(Some(project_id), since_30d, 500)?;
        if gc_runs.len() >= 5 {
            let (base_disp, _) = replay_lane_b(&gc_runs, project_id, &eff_cfg);
            for env in TUNABLE_ENVELOPES.iter().filter(|e| e.lane == "gc_window") {
                if loaded.explicit_keys.contains(env.key) {
                    continue;
                }
                let cur_val = get_param_value(&eff_cfg, env.key);
                let next_val = (cur_val - env.step).clamp(env.min, env.max);
                if (next_val - cur_val).abs() < 1e-9 {
                    continue;
                }
                let mut cand_map = active_overlay.clone();
                set_overlay_value(&mut cand_map, env, next_val);
                let (cand_cfg, _) = merge_effective_config(loaded, &Value::Object(cand_map.clone()));
                let (cand_disp, _) = replay_lane_b(&gc_runs, project_id, &cand_cfg);
                let upper = ((base_disp.max(1) as f64) * 1.50).ceil() as usize;
                let lower = ((base_disp as f64) * 0.60).floor() as usize;
                if cand_disp >= lower && cand_disp <= upper && cand_disp >= base_disp {
                    let reason = format!("corpus_missing_or_stale({stale_corpus_cnt}): {cur_val:.0}->{next_val:.0}");
                    if base_cfg.optimizer.mode == "shadow_only" || dry_run {
                        return Ok(OptimizerStepReport {
                            scope_id: project_id.to_string(),
                            prev_state,
                            next_state: "shadow_proposal".to_string(),
                            lane: "gc_window".to_string(),
                            candidate_key: env.key.to_string(),
                            reason,
                            dry_run: true,
                            baseline_metrics: Some(base_metrics),
                            candidate_metrics: None,
                        });
                    }
                    pol.state = "canary".to_string();
                    pol.active_lane = "gc_window".to_string();
                    pol.previous_params_json = pol.active_params_json.clone();
                    pol.candidate_key = env.key.to_string();
                    pol.candidate_version = pol.active_version + 1;
                    pol.candidate_params_json = serde_json::to_string(&Value::Object(cand_map))?;
                    pol.canary_started_at = now;
                    pol.canary_traces = 0;
                    pol.control_traces = 0;
                    pol.last_proposal_reason = reason.clone();
                    pol.last_transition_reason = "gc_counterfactual_passed".to_string();
                    pol.updated_at = now;
                    rt.save_tuning_policy(&pol)?;
                    return Ok(OptimizerStepReport {
                        scope_id: project_id.to_string(),
                        prev_state,
                        next_state: "canary".to_string(),
                        lane: "gc_window".to_string(),
                        candidate_key: env.key.to_string(),
                        reason,
                        dry_run: false,
                        baseline_metrics: Some(base_metrics),
                        candidate_metrics: None,
                    });
                }
            }
        }
    }

    let note = if vocab_gap_cnt > 0 && gate_filtered_cnt == 0 {
        format!("vocab_gap_only({vocab_gap_cnt}): threshold lowering suppressed per 3-way rule")
    } else {
        format!(
            "observing (traces={}, sessions={})",
            base_metrics.trace_count, base_metrics.session_count
        )
    };
    Ok(OptimizerStepReport {
        scope_id: project_id.to_string(),
        prev_state,
        next_state: "observing".to_string(),
        lane: "none".to_string(),
        candidate_key: String::new(),
        reason: note,
        dry_run,
        baseline_metrics: Some(base_metrics),
        candidate_metrics: None,
    })
}

fn evaluate_active_canary(
    rt: &RuntimeStore,
    tel: &TelemetryStore,
    loaded: &LoadedConfig,
    pol: &mut TuningPolicyRecord,
    now: i64,
    dry_run: bool,
) -> AppResult<OptimizerStepReport> {
    let base_cfg = &loaded.config;
    let prev_state = pol.state.clone();
    let cand_key = pol.candidate_key.clone();

    if pol.active_lane == "gc_window" {
        let runs = tel.query_gc_runs(Some(&pol.scope_id), pol.canary_started_at, 200)?;
        let dispatched = runs.iter().filter(|r| r.decision == "dispatched").count();
        let failed = runs.iter().filter(|r| r.decision == "spawn_failed").count();
        let st = rt.get_gc_state(&pol.scope_id)?;
        let window_elapsed = (now - pol.canary_started_at) >= 7 * 86_400;
        let rollback = failed > 0
            || (st.dispatch_state == "timeout_reclaimed" && dispatched >= 2);
        if rollback {
            return apply_rollback(rt, loaded, pol, now, dry_run, "gc_window_watchdog_rollback");
        }
        if runs.len() >= 5 || window_elapsed {
            return apply_promote(rt, pol, now, dry_run, "gc_window_promoted");
        }
        return Ok(OptimizerStepReport {
            scope_id: pol.scope_id.clone(),
            prev_state,
            next_state: "canary".to_string(),
            lane: "gc_window".to_string(),
            candidate_key: cand_key,
            reason: format!("gc_window observing ({}/5 runs)", runs.len()),
            dry_run,
            baseline_metrics: None,
            candidate_metrics: None,
        });
    }

    // Lane A: Recall Canary vs Control
    let traces = tel.query_recall_traces_window(Some(&pol.scope_id), pol.canary_started_at, 5000)?;
    let outcomes =
        tel.query_recall_outcomes_window(Some(&pol.scope_id), pol.canary_started_at, 5000)?;
    let canary_tr: Vec<RecallTraceRecord> = traces
        .iter()
        .filter(|t| t.source == "hook_pre_invocation" && t.arm == "canary")
        .cloned()
        .collect();
    let control_tr: Vec<RecallTraceRecord> = traces
        .iter()
        .filter(|t| t.source == "hook_pre_invocation" && t.arm == "control")
        .cloned()
        .collect();

    let (eff_ctrl, _) = merge_effective_config(
        loaded,
        &serde_json::from_str(&pol.active_params_json).unwrap_or_else(|_| json!({})),
    );
    let (eff_can, _) = merge_effective_config(
        loaded,
        &serde_json::from_str(&pol.candidate_params_json).unwrap_or_else(|_| json!({})),
    );
    let (m_ctrl, _) = replay_lane_a(&control_tr, &outcomes, &eff_ctrl, None);
    let (m_can, _) = replay_lane_a(&canary_tr, &outcomes, &eff_can, None);

    pol.canary_traces = m_can.trace_count as i64;
    pol.control_traces = m_ctrl.trace_count as i64;
    pol.baseline_objective = m_ctrl.objective;
    pol.candidate_objective = m_can.objective;

    // Watchdog immediate rollback guards
    let watchdog_hit = (m_can.trace_count >= 10 && m_can.dismiss_rate > m_ctrl.dismiss_rate + 0.08)
        || (m_can.trace_count >= 10 && m_can.objective < m_ctrl.objective - 0.05)
        || (m_can.trace_count >= 10 && m_can.inject_rate > 0.75)
        || (m_can.trace_count >= 5
            && m_can.p95_latency_ms > 30.0
            && m_can.p95_latency_ms > m_ctrl.p95_latency_ms * 1.5);
    if watchdog_hit {
        return apply_rollback(rt, loaded, pol, now, dry_run, "canary_watchdog_rollback");
    }

    // Promotion check
    let min_c = base_cfg.optimizer.min_canary_traces;
    if m_can.trace_count >= min_c
        && m_ctrl.trace_count >= min_c
        && m_can.session_count >= 6
        && (m_can.objective - m_ctrl.objective) >= 0.02
        && m_can.dismiss_rate <= m_ctrl.dismiss_rate + 0.03
        && m_can.p95_latency_ms <= 15.0_f64.max(m_ctrl.p95_latency_ms * 1.25)
    {
        return apply_promote(rt, pol, now, dry_run, "canary_promoted");
    }

    // Timeout (> 14d without reaching significance) -> soft return to observing (no rollback penalty)
    if (now - pol.canary_started_at) > 14 * 86_400 {
        if !dry_run {
            pol.state = "observing".to_string();
            pol.active_lane = "none".to_string();
            pol.candidate_key.clear();
            pol.last_transition_reason = "canary_timeout_soft_reset".to_string();
            pol.updated_at = now;
            rt.save_tuning_policy(pol)?;
        }
        return Ok(OptimizerStepReport {
            scope_id: pol.scope_id.clone(),
            prev_state,
            next_state: "observing".to_string(),
            lane: "none".to_string(),
            candidate_key: String::new(),
            reason: "canary timed out after 14d -> reset to observing".to_string(),
            dry_run,
            baseline_metrics: Some(m_ctrl),
            candidate_metrics: Some(m_can),
        });
    }

    if !dry_run {
        pol.updated_at = now;
        rt.save_tuning_policy(pol)?;
    }
    Ok(OptimizerStepReport {
        scope_id: pol.scope_id.clone(),
        prev_state,
        next_state: "canary".to_string(),
        lane: "recall_canary".to_string(),
        candidate_key: cand_key,
        reason: format!(
            "canary observing (can={}/{}, ctrl={}/{})",
            m_can.trace_count, min_c, m_ctrl.trace_count, min_c
        ),
        dry_run,
        baseline_metrics: Some(m_ctrl),
        candidate_metrics: Some(m_can),
    })
}

fn apply_promote(
    rt: &RuntimeStore,
    pol: &mut TuningPolicyRecord,
    now: i64,
    dry_run: bool,
    reason: &str,
) -> AppResult<OptimizerStepReport> {
    let prev = pol.state.clone();
    let lane = pol.active_lane.clone();
    let key = pol.candidate_key.clone();
    if !dry_run {
        pol.previous_params_json = pol.active_params_json.clone();
        pol.active_params_json = pol.candidate_params_json.clone();
        pol.active_version = pol.candidate_version;
        pol.state = "observing".to_string();
        pol.active_lane = "none".to_string();
        pol.candidate_key.clear();
        pol.consecutive_rollbacks = 0;
        pol.last_transition_reason = reason.to_string();
        pol.updated_at = now;
        rt.save_tuning_policy(pol)?;
    }
    Ok(OptimizerStepReport {
        scope_id: pol.scope_id.clone(),
        prev_state: prev,
        next_state: "promoted".to_string(),
        lane,
        candidate_key: key,
        reason: reason.to_string(),
        dry_run,
        baseline_metrics: None,
        candidate_metrics: None,
    })
}

fn apply_rollback(
    rt: &RuntimeStore,
    loaded: &LoadedConfig,
    pol: &mut TuningPolicyRecord,
    now: i64,
    dry_run: bool,
    reason: &str,
) -> AppResult<OptimizerStepReport> {
    let prev = pol.state.clone();
    let lane = pol.active_lane.clone();
    let key = pol.candidate_key.clone();
    let next_consecutive = pol.consecutive_rollbacks + 1;
    let next_state = if next_consecutive >= 2 {
        "frozen"
    } else {
        "rolled_back"
    };
    if !dry_run {
        pol.active_params_json = pol.previous_params_json.clone();
        pol.state = next_state.to_string();
        pol.active_lane = "none".to_string();
        pol.rollback_count += 1;
        pol.consecutive_rollbacks = next_consecutive;
        pol.cooldown_until = now + loaded.config.optimizer.cooldown_hours * 3600;
        pol.last_transition_reason = reason.to_string();
        pol.updated_at = now;
        rt.save_tuning_policy(pol)?;
    }
    Ok(OptimizerStepReport {
        scope_id: pol.scope_id.clone(),
        prev_state: prev,
        next_state: next_state.to_string(),
        lane,
        candidate_key: key,
        reason: reason.to_string(),
        dry_run,
        baseline_metrics: None,
        candidate_metrics: None,
    })
}

/// Step the optimizer for every registered project under `coord_lease("optimizer", 30s)`.
pub fn step_all_projects(
    layout: &DataLayout,
    rt: &RuntimeStore,
    now: i64,
) -> AppResult<Vec<OptimizerStepReport>> {
    let Some(_guard) = rt.try_acquire_coord_lease_guard("optimizer", 30, now)? else {
        return Ok(Vec::new());
    };
    let loaded = layout.load_config_full();
    if !loaded.config.optimizer.enabled || loaded.config.optimizer.mode == "off" {
        return Ok(Vec::new());
    }
    let tel = TelemetryStore::open_rw(&layout.telemetry_db(), loaded.config.telemetry.busy_timeout_ms)?;
    let mut reports = Vec::new();
    for p in rt.list_projects()? {
        if let Ok(r) = step_project_optimizer(rt, &tel, &loaded, &p.project_id, now, false) {
            reports.push(r);
        }
    }
    Ok(reports)
}

pub fn manual_policy_action(
    rt: &RuntimeStore,
    scope_id: &str,
    action: &str,
    now: i64,
) -> AppResult<TuningPolicyRecord> {
    let mut pol = rt
        .get_tuning_policy(scope_id)?
        .unwrap_or_else(|| TuningPolicyRecord::default_for(scope_id, now));
    match action {
        "approve" => {
            if pol.state == "canary" {
                pol.previous_params_json = pol.active_params_json.clone();
                pol.active_params_json = pol.candidate_params_json.clone();
                pol.active_version = pol.candidate_version;
                pol.state = "observing".to_string();
                pol.active_lane = "none".to_string();
                pol.candidate_key.clear();
                pol.consecutive_rollbacks = 0;
                pol.last_transition_reason = "manual_approve".to_string();
            }
        }
        "rollback" => {
            pol.active_params_json = pol.previous_params_json.clone();
            pol.state = "observing".to_string();
            pol.active_lane = "none".to_string();
            pol.candidate_key.clear();
            pol.rollback_count += 1;
            pol.last_transition_reason = "manual_rollback".to_string();
        }
        "freeze" => {
            pol.state = "frozen".to_string();
            pol.active_lane = "none".to_string();
            pol.last_transition_reason = "manual_freeze".to_string();
        }
        "unfreeze" => {
            pol.state = "observing".to_string();
            pol.consecutive_rollbacks = 0;
            pol.cooldown_until = 0;
            pol.last_transition_reason = "manual_unfreeze".to_string();
        }
        "reset" => {
            pol = TuningPolicyRecord::default_for(scope_id, now);
            pol.last_transition_reason = "manual_reset".to_string();
        }
        other => {
            return Err(ag_mem_types::AppError::invalid(format!(
                "unknown optimize action: {other}"
            )));
        }
    }
    pol.updated_at = now;
    rt.save_tuning_policy(&pol)?;
    Ok(pol)
}

/// Produce effective parameter provenance map for `ag-memory config show --effective`.
pub fn effective_config_summary(
    loaded: &LoadedConfig,
    policy: Option<&TuningPolicyRecord>,
) -> (Config, BTreeMap<String, String>) {
    let overlay: Value = policy
        .and_then(|p| serde_json::from_str(&p.active_params_json).ok())
        .unwrap_or_else(|| json!({}));
    merge_effective_config(loaded, &overlay)
}
