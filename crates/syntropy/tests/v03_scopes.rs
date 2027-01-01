use std::collections::HashSet;
use syntropy_core::ast::scan_file_source;

struct Counter;

#[syntropy::track]
impl Counter {
    fn step(&self, up: bool) -> i32 {
        if up {
            1
        } else {
            -1
        }
    }

    #[syntropy::skip]
    fn skipped_helper(&self) -> i32 {
        0
    }
}

#[syntropy::track]
mod tracked_mod {
    pub fn classify(n: u8) -> &'static str {
        match n {
            0 | 1 => "small",
            _ => "big",
        }
    }
}

#[test]
fn impl_and_inline_mod_tracking_match_scanner_ids() {
    let manifest_probes = scan_file_source(
        "crates/syntropy/tests/v03_scopes.rs",
        include_str!("v03_scopes.rs"),
    )
    .expect("scan v03_scopes.rs");

    let _ = syntropy::rt::rotate_and_snapshot("pre-v03");
    let c = Counter;
    assert_eq!(c.step(true), 1);
    assert_eq!(c.skipped_helper(), 0);
    assert_eq!(tracked_mod::classify(1), "small");

    let snap = syntropy::rt::rotate_and_snapshot("test-v03");
    let hit_set: HashSet<u64> = snap.active_probe_ids.iter().copied().collect();

    let step_entry = manifest_probes
        .iter()
        .find(|p| p.fn_name == "Counter::step" && p.branch_path == "fn_entry")
        .expect("Counter::step fn_entry probe");
    assert!(hit_set.contains(&step_entry.probe_id));

    let step_then = manifest_probes
        .iter()
        .find(|p| {
            p.fn_name == "Counter::step" && p.label.as_deref().unwrap_or("").contains("[then]")
        })
        .expect("Counter::step then probe");
    assert!(hit_set.contains(&step_then.probe_id));

    let step_else = manifest_probes
        .iter()
        .find(|p| {
            p.fn_name == "Counter::step" && p.label.as_deref().unwrap_or("").contains("[else]")
        })
        .expect("Counter::step else probe");
    assert!(!hit_set.contains(&step_else.probe_id));

    assert!(
        !manifest_probes
            .iter()
            .any(|p| p.fn_name.contains("skipped_helper")),
        "#[syntropy::skip] method must not emit probes"
    );

    let mod_pat_1 = manifest_probes
        .iter()
        .find(|p| {
            p.fn_name == "tracked_mod::classify"
                && p.label.as_deref().unwrap_or("").ends_with("=> 1")
        })
        .expect("tracked_mod::classify pat 1 probe");
    let mod_pat_0 = manifest_probes
        .iter()
        .find(|p| {
            p.fn_name == "tracked_mod::classify"
                && p.label.as_deref().unwrap_or("").ends_with("=> 0")
        })
        .expect("tracked_mod::classify pat 0 probe");
    assert!(hit_set.contains(&mod_pat_1.probe_id));
    assert!(!hit_set.contains(&mod_pat_0.probe_id));
}
