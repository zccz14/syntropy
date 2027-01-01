use syntropy_core::ast::scan_file_source;
use syntropy_core::{build_report, Manifest, ProbeKind, ReportOptions, SCHEMA_VERSION};

#[syntropy::track]
fn classify_value(x: i32, malicious: bool) -> &'static str {
    if malicious {
        syntropy::guardrail_block!("anti-abuse circuit breaker", {
            return "blocked";
        });
    }
    match x {
        0 => "zero",
        1..=10 => "small",
        _ => "large",
    }
}

#[syntropy::guardrail(reason = "never delete hard risk stop")]
fn hard_risk_stop() -> bool {
    true
}

#[syntropy::hypothesis(
    since = "2026-10-01",
    ttl = "30d",
    reason = "expired fallback shim",
    owner = "agent"
)]
fn expired_shim() -> i32 {
    7
}

#[syntropy::hypothesis(since = "2027-01-01", ttl = "30d", reason = "active experiment")]
fn active_experiment() -> i32 {
    42
}

#[test]
fn macro_and_static_scanner_produce_identical_probe_ids_and_accurate_report() {
    // Drain any prior test hits so this test runs in a clean epoch.
    let _ = syntropy::rt::rotate_and_snapshot("pre");

    // Exercise only a subset of branches:
    // - classify_value(0, false) hits fn_entry + match#0.arm#0
    // - active_experiment() hits hypothesis
    // - malicious guardrail, small/large arms, hard_risk_stop, and expired_shim remain 0-hit
    assert_eq!(classify_value(0, false), "zero");
    assert_eq!(active_experiment(), 42);
    let _ = hard_risk_stop as fn() -> bool;
    let _ = expired_shim as fn() -> i32;

    let snap = syntropy::rt::rotate_and_snapshot("test-sha");

    // Scan this exact test source file using the shared AST scanner.
    let rel_path = file!();
    let source = include_str!("e2e.rs");
    let probes = scan_file_source(rel_path, source).expect("static scan should succeed");

    // Verify expected probe counts from static scan:
    // - classify_value: fn_entry + match#0.arm#0 + match#0.arm#1 + match#0.arm#2 (if#0.then skipped for guardrail_block!)
    // - guardrail_block!: 1 guardrail
    // - hard_risk_stop: 1 guardrail
    // - expired_shim: 1 hypothesis
    // - active_experiment: 1 hypothesis
    assert_eq!(
        probes
            .iter()
            .filter(|p| p.kind == ProbeKind::Guardrail)
            .count(),
        2,
        "expected exactly 2 guardrails (fn + block)"
    );
    assert_eq!(
        probes
            .iter()
            .filter(|p| p.kind == ProbeKind::Hypothesis)
            .count(),
        2,
        "expected exactly 2 hypotheses"
    );
    assert!(
        !probes.iter().any(|p| p.branch_path == "if#0.then"),
        "if#0.then exclusively contains guardrail_block! and must not emit a duplicate generic Branch"
    );

    let manifest = Manifest {
        schema_version: SCHEMA_VERSION,
        build_sha: "test-sha".to_string(),
        generated_at_unix: 1_798_761_600,
        probes,
    };

    // Evaluate at 2027-01-05 UTC (1799107200): expired_shim is past 2026-10-01 + 30d,
    // while active_experiment (2027-01-01 + 30d) is still within TTL.
    let report = build_report(
        &manifest,
        &[snap],
        ReportOptions {
            now_unix: 1_799_107_200,
            window_days: 30,
            min_observation_hours: 0,
        },
    )
    .expect("report build should succeed");

    // Exactly 3 probes were hit at runtime:
    // 1. classify_value::fn_entry
    // 2. classify_value::match#0.arm#0
    // 3. active_experiment::hypothesis
    assert_eq!(report.summary.live_probes, 3, "report: {report:#?}");

    // Dead candidates must contain ONLY the 2 unhit match arms (arm#1 and arm#2), NEVER guardrails.
    let dead_branches: Vec<&str> = report
        .dead_candidates
        .iter()
        .map(|d| d.branch_path.as_str())
        .collect();
    assert_eq!(dead_branches, vec!["match#0.arm#1", "match#0.arm#2"]);

    // Both guardrails stayed silent (healthy) and never entered dead_candidates.
    assert_eq!(report.silent_guardrails.len(), 2);
    assert_eq!(report.triggered_guardrails.len(), 0);

    // One hypothesis expired, one remains active.
    assert_eq!(report.expired_hypotheses.len(), 1);
    assert_eq!(report.expired_hypotheses[0].fn_name, "expired_shim");
    assert!(!report.expired_hypotheses[0].hit_in_window);

    assert_eq!(report.active_hypotheses.len(), 1);
    assert_eq!(report.active_hypotheses[0].fn_name, "active_experiment");
    assert!(report.active_hypotheses[0].hit_in_window);
}
