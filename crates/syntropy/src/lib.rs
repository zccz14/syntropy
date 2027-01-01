//! # syntropy
//!
//! Runtime liveness probes, semantic guardrail/hypothesis contracts, and agent-driven code
//! negentropy for Rust.
//!
//! - Whole-workspace zero-boilerplate auto-instrumentation via `syntropy build` / `syntropy stage`
//!   / `syntropy scan --all` (opt-out with `#[syntropy::skip]`).
//! - `#[syntropy::track]` — tracks function entries and fine-grained branches (`if`/`else`/
//!   implicit `else`, `match` per pattern with Or-Pattern splitting, `let ... else`); also works
//!   on `impl` blocks and inline `mod` blocks.
//! - `#[syntropy::guardrail(reason = "...")]` / `syntropy::guardrail_block!` — marks protected
//!   invariants and safety nets whose zero-hit state is healthy and must never be auto-pruned.
//! - `#[syntropy::hypothesis(since = "YYYY-MM-DD", ttl = "30d", reason = "...")]` /
//!   `syntropy::hypothesis_block!` — marks time-bounded assumptions and fallbacks that expire and
//!   require graduation or deletion.
//! - `#[syntropy::skip]` — opts a function, `impl` block, or module out of automatic tracking.

pub use syntropy_core as core;
pub use syntropy_macros::{guardrail, guardrail_block, hypothesis, hypothesis_block, skip, track};
pub use syntropy_rt as rt;
