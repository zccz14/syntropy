use std::path::PathBuf;

#[syntropy::track]
fn route_order(kind: &str, amount: u64, suspicious: bool) -> &'static str {
    if suspicious {
        syntropy::guardrail_block!("reject suspected wash-trade burst", {
            return "rejected_by_guardrail";
        });
    }

    match kind {
        "limit" => {
            if amount > 10_000 {
                "whale_limit"
            } else {
                "standard_limit"
            }
        }
        "market" => "market_fill",
        "legacy_iceberg_v1" => syntropy::hypothesis_block!(
            since = "2026-10-01",
            ttl = "30d",
            reason = "legacy v1 iceberg compatibility shim",
            { "legacy_iceberg" }
        ),
        _ => "unsupported",
    }
}

#[syntropy::guardrail(reason = "hard circuit breaker when exchange feed stalls")]
fn emergency_halt() -> &'static str {
    "halted"
}

#[syntropy::hypothesis(
    since = "2027-01-01",
    ttl = "30d",
    reason = "new adaptive maker fee tier experiment",
    owner = "cz"
)]
fn adaptive_fee_bps(volume: u64) -> u64 {
    if volume > 1_000_000 {
        1
    } else {
        2
    }
}

fn main() {
    let out_dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./syntropy-snapshots"));

    // Simulate normal production traffic:
    // - hits standard_limit and market_fill
    // - NEVER hits whale_limit, unsupported, emergency_halt, or legacy_iceberg_v1
    // - hits adaptive_fee_bps (still within its 30d TTL)
    let r1 = route_order("limit", 500, false);
    let r2 = route_order("market", 100, false);
    let bps = adaptive_fee_bps(2_000_000);
    let _keep_fn_ref: fn() -> &'static str = emergency_halt;

    let written = syntropy::rt::flush_to_dir(&out_dir, "demo-build")
        .expect("failed to flush syntropy snapshot");
    println!(
        "demo ran: r1={r1}, r2={r2}, bps={bps}, snapshot={}",
        written.display()
    );
}
