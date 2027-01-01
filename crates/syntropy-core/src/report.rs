use std::collections::{BTreeMap, HashMap};

use crate::hash::{parse_date_utc_unix, parse_ttl_secs};
use crate::model::{
    DeadCandidate, ExpiredHypothesis, FileLiveness, GuardrailStatus, HypothesisStatus, Manifest,
    ProbeKind, ProbeStatus, ProbeView, Report, ReportOptions, ReportSummary, Snapshot,
    SCHEMA_VERSION,
};

#[derive(Default)]
struct HitStats {
    snapshots: usize,
    last_seen_unix: Option<u64>,
}

/// Evaluate a static manifest against collected runtime snapshots across versions.
pub fn build_report(
    manifest: &Manifest,
    snapshots: &[Snapshot],
    opts: ReportOptions,
) -> Result<Report, String> {
    let window_secs = opts.window_days.saturating_mul(86_400);
    let cutoff = opts.now_unix.saturating_sub(window_secs);

    let mut hit_map: HashMap<u64, HitStats> = HashMap::new();
    let mut earliest: Option<u64> = None;
    let mut latest: Option<u64> = None;
    let mut loaded = 0usize;

    for snap in snapshots {
        if snap.window_end_unix < cutoff {
            continue;
        }
        loaded += 1;
        earliest = Some(match earliest {
            Some(e) => e.min(snap.window_start_unix),
            None => snap.window_start_unix,
        });
        latest = Some(match latest {
            Some(l) => l.max(snap.window_end_unix),
            None => snap.window_end_unix,
        });
        for &id in &snap.active_probe_ids {
            let entry = hit_map.entry(id).or_default();
            entry.snapshots += 1;
            entry.last_seen_unix = Some(match entry.last_seen_unix {
                Some(prev) => prev.max(snap.window_end_unix),
                None => snap.window_end_unix,
            });
        }
    }

    let observation_span_hours = match (earliest, latest) {
        (Some(e), Some(l)) if l >= e => (l - e) / 3_600,
        _ => 0,
    };
    let observation_sufficient = loaded > 0 && observation_span_hours >= opts.min_observation_hours;

    let mut dead_candidates = Vec::new();
    let mut expired_hypotheses = Vec::new();
    let mut active_hypotheses = Vec::new();
    let mut triggered_guardrails = Vec::new();
    let mut silent_guardrails = Vec::new();
    let mut probes = Vec::with_capacity(manifest.probes.len());
    let mut file_map: BTreeMap<String, FileLiveness> = BTreeMap::new();
    let mut live_probes = 0usize;

    for probe in &manifest.probes {
        let stats = hit_map.get(&probe.probe_id);
        let hit_snapshots = stats.map(|s| s.snapshots).unwrap_or(0);
        let last_seen_unix = stats.and_then(|s| s.last_seen_unix);
        let hit = hit_snapshots > 0;
        if hit {
            live_probes += 1;
        }

        let file_entry = file_map
            .entry(probe.file.clone())
            .or_insert_with(|| FileLiveness {
                file: probe.file.clone(),
                total_probes: 0,
                live_probes: 0,
                dead_candidates: 0,
                triggered_guardrails: 0,
                silent_guardrails: 0,
                active_hypotheses: 0,
                expired_hypotheses: 0,
            });
        file_entry.total_probes += 1;
        if hit {
            file_entry.live_probes += 1;
        }

        let mut expires_at_unix = None;
        let probe_status = match probe.kind {
            ProbeKind::FnEntry | ProbeKind::Branch => {
                if !hit {
                    file_entry.dead_candidates += 1;
                    dead_candidates.push(DeadCandidate {
                        probe_hex: probe.probe_hex.clone(),
                        kind: probe.kind,
                        file: probe.file.clone(),
                        fn_name: probe.fn_name.clone(),
                        branch_path: probe.branch_path.clone(),
                        label: probe.label.clone(),
                        explicit_id: probe.explicit_id.clone(),
                        line: probe.line,
                    });
                    ProbeStatus::Dead
                } else {
                    ProbeStatus::Live
                }
            }
            ProbeKind::Guardrail => {
                let status = GuardrailStatus {
                    probe_hex: probe.probe_hex.clone(),
                    file: probe.file.clone(),
                    fn_name: probe.fn_name.clone(),
                    branch_path: probe.branch_path.clone(),
                    label: probe.label.clone(),
                    explicit_id: probe.explicit_id.clone(),
                    line: probe.line,
                    reason: probe.reason.clone(),
                };
                if hit {
                    file_entry.triggered_guardrails += 1;
                    triggered_guardrails.push(status);
                    ProbeStatus::GuardrailTriggered
                } else {
                    file_entry.silent_guardrails += 1;
                    silent_guardrails.push(status);
                    ProbeStatus::GuardrailSilent
                }
            }
            ProbeKind::Hypothesis => {
                let since = probe.since.as_deref().unwrap_or("1970-01-01");
                let ttl = probe.ttl.as_deref().unwrap_or("30d");
                let since_unix = parse_date_utc_unix(since)?;
                let ttl_secs = parse_ttl_secs(ttl)?;
                let expires_at = since_unix.saturating_add(ttl_secs);
                expires_at_unix = Some(expires_at);

                if opts.now_unix >= expires_at {
                    file_entry.expired_hypotheses += 1;
                    expired_hypotheses.push(ExpiredHypothesis {
                        probe_hex: probe.probe_hex.clone(),
                        file: probe.file.clone(),
                        fn_name: probe.fn_name.clone(),
                        branch_path: probe.branch_path.clone(),
                        label: probe.label.clone(),
                        explicit_id: probe.explicit_id.clone(),
                        line: probe.line,
                        since: since.to_string(),
                        ttl: ttl.to_string(),
                        expired_at_unix: expires_at,
                        hit_in_window: hit,
                        reason: probe.reason.clone(),
                        owner: probe.owner.clone(),
                    });
                    ProbeStatus::HypothesisExpired
                } else {
                    file_entry.active_hypotheses += 1;
                    active_hypotheses.push(HypothesisStatus {
                        probe_hex: probe.probe_hex.clone(),
                        file: probe.file.clone(),
                        fn_name: probe.fn_name.clone(),
                        branch_path: probe.branch_path.clone(),
                        label: probe.label.clone(),
                        line: probe.line,
                        since: since.to_string(),
                        ttl: ttl.to_string(),
                        expires_at_unix: expires_at,
                        hit_in_window: hit,
                        reason: probe.reason.clone(),
                    });
                    ProbeStatus::HypothesisActive
                }
            }
        };

        probes.push(ProbeView {
            probe_hex: probe.probe_hex.clone(),
            kind: probe.kind,
            status: probe_status,
            file: probe.file.clone(),
            fn_name: probe.fn_name.clone(),
            branch_path: probe.branch_path.clone(),
            label: probe.label.clone(),
            explicit_id: probe.explicit_id.clone(),
            line: probe.line,
            hit_snapshots,
            last_seen_unix,
            reason: probe.reason.clone(),
            since: probe.since.clone(),
            ttl: probe.ttl.clone(),
            owner: probe.owner.clone(),
            expires_at_unix,
        });
    }

    let mut files: Vec<FileLiveness> = file_map.into_values().collect();
    files.sort_by(|a, b| {
        b.total_probes
            .cmp(&a.total_probes)
            .then_with(|| a.file.cmp(&b.file))
    });

    let summary = ReportSummary {
        total_probes: manifest.probes.len(),
        live_probes,
        dead_candidates: dead_candidates.len(),
        expired_hypotheses: expired_hypotheses.len(),
        active_hypotheses: active_hypotheses.len(),
        triggered_guardrails: triggered_guardrails.len(),
        silent_guardrails: silent_guardrails.len(),
        snapshots_loaded: loaded,
        observation_span_hours,
        observation_sufficient,
    };

    Ok(Report {
        schema_version: SCHEMA_VERSION,
        generated_at_unix: opts.now_unix,
        window_days: opts.window_days,
        summary,
        files,
        probes,
        dead_candidates,
        expired_hypotheses,
        active_hypotheses,
        triggered_guardrails,
        silent_guardrails,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{compute_probe_id, format_probe_id};
    use crate::model::ProbeSpec;

    fn mk_probe(
        kind: ProbeKind,
        branch: &str,
        since: Option<&str>,
        ttl: Option<&str>,
    ) -> ProbeSpec {
        let id = compute_probe_id("src/lib.rs", "demo", branch, 42);
        ProbeSpec {
            probe_id: id,
            probe_hex: format_probe_id(id),
            kind,
            file: "src/lib.rs".to_string(),
            fn_name: "demo".to_string(),
            branch_path: branch.to_string(),
            explicit_id: None,
            label: Some(branch.to_string()),
            ast_hash: 42,
            line: Some(10),
            reason: Some("test".to_string()),
            since: since.map(str::to_string),
            ttl: ttl.map(str::to_string),
            owner: None,
        }
    }

    #[test]
    fn guardrails_never_enter_dead_candidates_and_hypotheses_expire() {
        let live_fn = mk_probe(ProbeKind::FnEntry, "fn_entry", None, None);
        let dead_branch = mk_probe(ProbeKind::Branch, "if:0001:else", None, None);
        let silent_guard = mk_probe(ProbeKind::Guardrail, "guardrail", None, None);
        let expired_hyp = mk_probe(
            ProbeKind::Hypothesis,
            "hypothesis",
            Some("2026-11-01"),
            Some("30d"),
        );

        let manifest = Manifest {
            schema_version: SCHEMA_VERSION,
            build_sha: "abc".into(),
            generated_at_unix: 1_798_761_600,
            probes: vec![
                live_fn.clone(),
                dead_branch.clone(),
                silent_guard.clone(),
                expired_hyp.clone(),
            ],
        };

        let snap = Snapshot {
            schema_version: SCHEMA_VERSION,
            build_sha: "abc".into(),
            epoch: 1,
            window_start_unix: 1_798_700_000,
            window_end_unix: 1_798_761_600,
            active_probe_ids: vec![live_fn.probe_id],
        };

        let report = build_report(
            &manifest,
            &[snap],
            ReportOptions {
                now_unix: 1_798_761_600,
                window_days: 30,
                min_observation_hours: 1,
            },
        )
        .unwrap();

        assert!(report.summary.observation_sufficient);
        assert_eq!(report.dead_candidates.len(), 1);
        assert_eq!(report.dead_candidates[0].branch_path, "if:0001:else");
        assert_eq!(report.silent_guardrails.len(), 1);
        assert_eq!(report.triggered_guardrails.len(), 0);
        assert_eq!(report.expired_hypotheses.len(), 1);
        assert_eq!(report.files.len(), 1);
        assert_eq!(report.files[0].total_probes, 4);
        assert_eq!(report.files[0].live_probes, 1);
        assert_eq!(report.probes.len(), 4);
        assert_eq!(report.probes[0].status, ProbeStatus::Live);
        assert_eq!(report.probes[0].hit_snapshots, 1);
        assert_eq!(report.probes[1].status, ProbeStatus::Dead);
    }
}
