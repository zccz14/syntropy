# syntropy

Runtime liveness probes, semantic survival contracts, and agent-driven code negentropy for Rust services.

> *Life feeds on negative entropy.* — Instead of letting dead branches, forgotten compatibility shims, and stale assumptions accumulate forever, `syntropy` records what actually runs in production at near-zero overhead and hands an auditable negentropy report to humans or coding agents.

## Why `syntropy`?

- **Near-zero hot-path overhead (Epoch-Latched Read-before-Write)**: Every probe holds a static `AtomicU32`. The hot path performs two `Ordering::Relaxed` loads plus one predicted-not-taken cold branch (`#[cold] #[inline(never)]`). Once hit in the current epoch, there are **zero writes, zero MESI cache-line bouncing, zero false sharing, and zero `unsafe`**.
- **Zero-boilerplate whole-workspace auto-instrumentation (v0.3)**: Don't annotate functions one by one. Use `syntropy build` or `syntropy stage` (with `cargo` or `cross`) to auto-instrument every eligible function and method across every workspace crate that depends on `syntropy` — without touching your git source files, preserving 100% exact line numbers, and emitting a guaranteed-matching `syntropy-manifest.json`.
- **Fine-grained branch tracking**: Tracks function entries, `if` / `else` / implicit `else`, `match` per pattern (splitting top-level `A | B` Or-Patterns with guards preserved), and `let ... else`, with readable labels in reports.
- **Cross-version stable probe IDs**: Default IDs hash `(normalized_file, canonical_fn_name, local_semantic_key)` — editing unrelated lines or reordering code keeps historical liveness intact. Pin `id = "..."` to preserve history even across file moves or function renames.
- **Three semantic survival contracts**:
  - Default / `#[syntropy::track]` (also supported on `impl` and inline `mod`): prunable business logic.
  - `#[syntropy::guardrail(reason = "...")]` / `syntropy::guardrail_block!`: safety nets & invariants; 0 hits is healthy and must never be auto-pruned.
  - `#[syntropy::hypothesis(since = "YYYY-MM-DD", ttl = "30d", reason = "...")]` / `syntropy::hypothesis_block!`: time-bounded assumptions & compatibility shims that expire and require graduation or deletion.
  - `#[syntropy::skip]`: opt a function, `impl` block, or module out of automatic tracking.

## Quick Start

### 1. Add `syntropy` and start the periodic snapshot flusher

```toml
# Cargo.toml
[dependencies]
syntropy = { git = "https://github.com/zccz14/syntropy.git" }
```

```rust
let _syntropy_guard = syntropy::rt::FlushGuard::start(syntropy::rt::FlusherConfig {
    output_dir: data_dir.join("syntropy"),
    flush_interval: std::time::Duration::from_secs(300),
    build_sha: env!("CARGO_PKG_VERSION").to_string(),
});
```

Only annotate semantic exceptions in your code:

```rust
#[syntropy::guardrail(reason = "CSRF origin check")]
fn check_origin(...) { ... }

#[syntropy::hypothesis(since = "2027-01-01", ttl = "30d", reason = "legacy token format")]
fn parse_legacy_token(...) { ... }

#[syntropy::skip]
fn tight_crypto_loop(...) { ... }
```

### 2. Build the whole workspace with zero source edits

```bash
# One-command build (stages into target/syntropy-stage, reuses target/syntropy cache)
syntropy build --manifest-out syntropy-manifest.json --build-sha "$(git rev-parse --short HEAD)" -- --release --locked

# Or stage explicitly for CI / cross-compilation (`cross build`, Docker, etc.)
syntropy stage --root . --out /tmp/stage --target-os linux \
  --manifest-out dist/syntropy-manifest.json --build-sha "$(git rev-parse --short HEAD)"
(cd /tmp/stage && cross build --release --locked --target aarch64-unknown-linux-gnu)
```

Optional `syntropy.toml` at workspace root:

```toml
[instrument]
exclude_crates = []
exclude_paths = ["crates/my-app/src/generated.rs"]
fn_only_paths = ["crates/my-app/src/hot_parser.rs"]
```

### 3. Generate reports & automate negentropy checks

```bash
# Human-readable or JSON report
syntropy report --manifest syntropy-manifest.json --snapshots /var/lib/app/syntropy --format text

# Silent exit 0 while healthy or under observation window; exit 1 with compact JSON when action is needed
syntropy check --manifest syntropy-manifest.json --snapshots /var/lib/app/syntropy --min-observation-hours 168
```

## Workspace Crates

- `syntropy-core` — probe identity, AST branch/auto-instrumentation engine (feature-gated `ast`), and report/check logic
- `syntropy-rt` — zero-AST, zero-`unsafe` epoch-latched runtime and `FlushGuard`
- `syntropy-macros` — `#[track]`, `#[skip]`, `#[guardrail]`, `#[hypothesis]`, `guardrail_block!`, `hypothesis_block!`
- `syntropy` — unified facade crate
- `syntropy-cli` — `syntropy` binary (`scan`, `stage`, `build`, `report`, `check`)

## License

MIT
