# syntropy

**Life feeds on negative entropy.**

In the era of coding agents, writing a million lines of code is cheap. What remains scarce is **real-world execution feedback** that tells agents which branches are alive, which assumptions have expired, and which zero-hit paths are protected safety guardrails that must never be touched.

`syntropy` closes that loop for Rust services:

1. **Near-zero-overhead runtime liveness (`syntropy-rt`)** — Epoch-latched single-bit probes (`Read-before-Write` on `AtomicU32`). After a probe is hit once in the current observation epoch, hot paths execute only two `Relaxed` loads and a ~100%-predicted branch: zero writes, zero MESI cache-line bouncing, zero false sharing, zero `unsafe`, compatible with Native and Wasm.
2. **Fine-grained branch & pattern tracking + cross-version stable IDs (`syntropy-macros`)** —
   - Tracks `if` / `else if` / `else` **plus implicit `else`** (catching always-true conditions), **`let ... else`** diverging paths, and **`match` per-pattern** (splitting top-level `A | B | C` Or-Patterns into independent probes).
   - **Cross-version stable probe IDs**: IDs are anchored to each branch's local semantic fingerprint (normalized condition / scrutinee + pattern), not line numbers or whole-function hashes — adding unrelated code, logging, or reordering `match` arms preserves historical snapshots across releases. Pin `id = "stable.name"` on any macro to preserve history even across file moves and function renames.
   - **Semantic survival contracts**:
     - `#[syntropy::track]` / `#[syntropy::track(id = "...")]` — prunable business logic.
     - `#[syntropy::guardrail(reason = "...")]` / `syntropy::guardrail_block!` — protected invariants / circuit breakers (**0 hits is healthy and MUST NEVER be auto-pruned**).
     - `#[syntropy::hypothesis(since = "YYYY-MM-DD", ttl = "30d", reason = "...")]` / `syntropy::hypothesis_block!` — time-bounded assumptions forcing graduation or deletion at expiration.
3. **Agent negentropy loop (`syntropy-cli`)** — Deterministic static AST scanning (`syntropy scan`), rolling multi-version snapshot reporting with human-readable labels (`syntropy report`), and silent-when-healthy checks (`syntropy check`, exits `0` silently or `1` with compact JSON for automated repair agents / Cybion Ultimate Machines).

## Quick Start

```rust
#[syntropy::track(id = "orders.route")]
fn route_order(kind: &str, amount: u64, suspicious: bool) -> &'static str {
    if suspicious {
        syntropy::guardrail_block!("reject suspected wash-trade burst", {
            return "rejected_by_guardrail";
        });
    }

    match kind {
        "limit" | "post_only" => if amount > 10_000 { "whale_limit" } else { "standard_limit" },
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
cargo run -p syntropy-cli -- scan --root . --path crates/syntropy/examples/demo.rs --out /tmp/manifest.json
cargo run -p syntropy --example demo -- /tmp/syntropy-snaps
cargo run -p syntropy-cli -- report --manifest /tmp/manifest.json --snapshots /tmp/syntropy-snaps --format text
cargo run -p syntropy-cli -- check --manifest /tmp/manifest.json --snapshots /tmp/syntropy-snaps
```

## License

MIT
