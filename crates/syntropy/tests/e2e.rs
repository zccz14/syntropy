use syntropy_core::ast::scan_file_source;
use syntropy_core::{build_report, Manifest, ProbeKind, ReportOptions, SCHEMA_VERSION};

#[syntropy::track(id = "demo.classify")]
fn classify_value(input: Option<&str>, malicious: bool) -> &'static str {
    if malicious {
        syntropy::guardrail_block!("anti-abuse circuit breaker", {
            return "blocked";
        });
    }
    let Some(kind) = input else {
        return "missing";
    };
    match kind {
        "alpha" | "beta" | "gamma" => "greek",
        "zero" => "zero",
        _ => "other",
    }
}

#[syntropy::guardrail(id = "risk.hard_stop", reason = "never delete hard risk stop")]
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
fn or_pattern_implicit_else_let_else_and_guardrail_semantics() {
    let _ = syntropy::rt::rotate_and_snapshot("pre");

    // Exercise ONLY:
    // - `malicious == false` -> hits `if malicious [implicit_else]`
    // - `input == Some("alpha")` -> skips `let Some(kind) else`, hits ONLY `"alpha"` inside `"alpha" | "beta" | "gamma"`
    // - `active_experiment()` -> hits active hypothesis
    // Unhit: `"beta"`, `"gamma"`, `"zero"`, `_`, `let Some(kind) = input else`, both guardrails, expired_shim.
    assert_eq!(classify_value(Some("alpha"), false), "greek");
    assert_eq!(active_experiment(), 42);
    let _ = hard_risk_stop as fn() -> bool;
    let _ = expired_shim as fn() -> i32;

    let snap = syntropy::rt::rotate_and_snapshot("test-sha");

    let rel_path = file!();
    let source = include_str!("e2e.rs");
    let probes = scan_file_source(rel_path, source).expect("static scan should succeed");

    assert_eq!(
        probes
            .iter()
            .filter(|p| p.kind == ProbeKind::Guardrail)
            .count(),
        2
    );
    assert_eq!(
        probes
            .iter()
            .filter(|p| p.kind == ProbeKind::Hypothesis)
            .count(),
        2
    );

    let manifest = Manifest {
        schema_version: SCHEMA_VERSION,
        build_sha: "test-sha".to_string(),
        generated_at_unix: 1_798_761_600,
        probes,
    };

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

    // Live probes = 4:
    // 1. fn classify_value
    // 2. if malicious [implicit_else]
    // 3. match kind => "alpha"
    // 4. active_experiment
    assert_eq!(report.summary.live_probes, 4, "report: {report:#?}");

    // Dead candidates must contain the 2 unhit Or-Pattern siblings ("beta", "gamma"),
    // the 2 unhit match arms ("zero", "_"), and the unhit `let ... else` branch.
    let dead_labels: Vec<String> = report
        .dead_candidates
        .iter()
        .filter_map(|d| d.label.clone())
        .collect();
    assert_eq!(dead_labels.len(), 5, "dead_labels: {dead_labels:#?}");
    assert!(dead_labels.iter().any(|l| l.contains("\"beta\"")));
    assert!(dead_labels.iter().any(|l| l.contains("\"gamma\"")));
    assert!(dead_labels.iter().any(|l| l.contains("\"zero\"")));
    assert!(dead_labels.iter().any(|l| l.contains("=> _")));
    assert!(dead_labels
        .iter()
        .any(|l| l.starts_with("let Some") && l.ends_with("else")));
    assert!(!dead_labels.iter().any(|l| l.contains("\"alpha\"")));
    assert!(!dead_labels.iter().any(|l| l.contains("implicit_else")));

    assert_eq!(report.silent_guardrails.len(), 2);
    assert_eq!(report.triggered_guardrails.len(), 0);
    assert_eq!(report.expired_hypotheses.len(), 1);
    assert_eq!(report.active_hypotheses.len(), 1);
}

#[test]
fn probe_ids_stay_stable_across_unrelated_code_edits_and_reordering() {
    let v1 = r#"
#[syntropy::track]
fn route(kind: &str, amount: u64) -> i32 {
    if amount > 100 {
        return 1;
    }
    match kind {
        "limit" | "market" => 2,
        _ => 3,
    }
}
"#;

    // v2 adds a brand-new `if` at the top, adds logging inside bodies, reorders match arms,
    // and adds a third pattern `"ioc"` to the Or-Pattern.
    let v2 = r#"
#[syntropy::track]
fn route(kind: &str, amount: u64) -> i32 {
    if amount == 0 {
        return -1;
    }
    if amount > 100 {
        let _extra_log = 42;
        return 1;
    }
    match kind {
        _ => 3,
        "market" | "ioc" | "limit" => {
            let _another_edit = true;
            2
        }
    }
}
"#;

    let p1 = scan_file_source("src/router.rs", v1).unwrap();
    let p2 = scan_file_source("src/router.rs", v2).unwrap();

    let id_in = |probes: &[syntropy_core::ProbeSpec], needle: &str| -> u64 {
        probes
            .iter()
            .find(|p| p.label.as_deref().unwrap_or("").contains(needle))
            .unwrap_or_else(|| panic!("missing probe matching `{needle}`"))
            .probe_id
    };

    // Every surviving branch keeps the EXACT same probe_id across v1 -> v2!
    assert_eq!(id_in(&p1, "fn route"), id_in(&p2, "fn route"));
    assert_eq!(
        id_in(&p1, "if amount > 100 [then]"),
        id_in(&p2, "if amount > 100 [then]")
    );
    assert_eq!(
        id_in(&p1, "if amount > 100 [implicit_else]"),
        id_in(&p2, "if amount > 100 [implicit_else]")
    );
    assert_eq!(id_in(&p1, "\"limit\""), id_in(&p2, "\"limit\""));
    assert_eq!(id_in(&p1, "\"market\""), id_in(&p2, "\"market\""));
    assert_eq!(id_in(&p1, "=> _"), id_in(&p2, "=> _"));
}

#[test]
fn explicit_id_keeps_probe_ids_stable_across_file_move_and_fn_rename() {
    let old_file = r#"
#[syntropy::track(id = "billing.tier")]
fn legacy_tier(x: u32) -> u32 {
    match x {
        1 | 2 => 10,
        _ => 20,
    }
}
"#;

    let new_file = r#"
#[syntropy::track(id = "billing.tier")]
fn compute_pricing_tier(x: u32) -> u32 {
    match x {
        _ => 20,
        2 | 1 => 10,
    }
}
"#;

    let p1 = scan_file_source("src/old_billing.rs", old_file).unwrap();
    let p2 = scan_file_source("crates/pricing/src/tier.rs", new_file).unwrap();

    let ids1: std::collections::BTreeSet<u64> = p1.iter().map(|p| p.probe_id).collect();
    let ids2: std::collections::BTreeSet<u64> = p2.iter().map(|p| p.probe_id).collect();
    assert_eq!(ids1, ids2);
}
