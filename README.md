# syntropy

**Life feeds on negative entropy.**

In the era of coding agents, writing a million lines of code is cheap. What remains scarce is **real-world execution feedback** that tells agents which branches are alive, which assumptions have expired, and which zero-hit paths are protected safety guardrails that must never be touched.

`syntropy` closes that loop for Rust services:

1. **Near-zero-overhead runtime liveness (`syntropy-rt`)** — Epoch-latched single-bit probes (`Read-before-Write` on `AtomicU32`). After a probe is hit once in the current observation epoch, hot paths execute only two `Relaxed` loads and a ~100%-predicted branch: zero writes, zero MESI cache-line bouncing, zero false sharing, zero `unsafe`, compatible with Native and Wasm.
2. **Semantic survival contracts (`syntropy-macros`)** — Source-level attributes distinguish prunable business logic from protected invariants and time-bounded experiments:
   - `#[syntropy::track]` — tracks function entries and conditional branches (`if` / `else` / `match` arms).
   - `#[syntropy::guardrail(reason = "...")]` / `syntropy::guardrail_block!` — marks circuit breakers, risk stops, anti-DoS checks, and invariants. **Zero hits is healthy and MUST NEVER be auto-pruned.**
   - `#[syntropy::hypothesis(since = "YYYY-MM-DD", ttl = "30d", reason = "...")]` / `syntropy::hypothesis_block!` — marks temporary fallbacks or experiments with an explicit expiration date forcing graduation or deletion.
3. **Agent negentropy loop (`syntropy-cli`)** — Deterministic static AST scanning (`syntropy scan`), rolling window reporting (`syntropy report`), and silent-when-healthy checks (`syntropy check`, exits `0` silently or `1` with compact JSON for automated repair agents / Cybion Ultimate Machines).

## Quick Start

```rust
#[syntropy::track]
fn route_order(kind: &str, amount: u64, suspicious: bool) -> &'static str {
    if suspicious {
        syntropy::guardrail_block!("reject suspected wash-trade burst", {
            return "rejected_by_guardrail";
        });
    }

    match kind {
        "limit" => if amount > 10_000 { "whale_limit" } else { "standard_limit" },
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
```

Run the end-to-end demo locally:

```bash
# 1. Scan source files into a deterministic probe manifest
cargo run -p syntropy-cli -- scan --root . --path crates/syntropy/examples/demo.rs --out /tmp/manifest.json

# 2. Run the instrumented binary to emit a production-style snapshot
cargo run -p syntropy --example demo -- /tmp/syntropy-snaps

# 3. Inspect the negentropy report
cargo run -p syntropy-cli -- report --manifest /tmp/manifest.json --snapshots /tmp/syntropy-snaps --format text

# 4. Run the Ultimate Machine check (exits 0 when clean, 1 with compact JSON when action is needed)
cargo run -p syntropy-cli -- check --manifest /tmp/manifest.json --snapshots /tmp/syntropy-snaps
```

## Workspace Layout

- `crates/syntropy-core` — Shared probe identity (`probe_id`), manifest/snapshot/report schema, TTL engine, and optional `ast` scanner (`feature = "ast"`).
- `crates/syntropy-rt` — Zero-`unsafe`, epoch-latched runtime collector and atomic snapshot flusher.
- `crates/syntropy-macros` — Proc-macros (`#[track]`, `#[guardrail]`, `#[hypothesis]`, `guardrail_block!`, `hypothesis_block!`).
- `crates/syntropy` — Facade crate re-exporting macros and runtime.
- `crates/syntropy-cli` — `syntropy` CLI (`scan`, `report`, `check`).

## License

MIT
