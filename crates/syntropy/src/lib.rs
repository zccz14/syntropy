//! # syntropy
//!
//! Runtime liveness probes, semantic guardrail/hypothesis contracts, and agent-driven code
//! negentropy for Rust.
//!
//! - `#[syntropy::track]` — tracks function entries and conditional branches (`if`/`else`/`match`).
//! - `#[syntropy::guardrail(reason = "...")]` / `syntropy::guardrail_block!` — marks protected
//!   invariants and safety nets whose zero-hit state is healthy and must never be auto-pruned.
//! - `#[syntropy::hypothesis(since = "YYYY-MM-DD", ttl = "30d", reason = "...")]` /
//!   `syntropy::hypothesis_block!` — marks time-bounded assumptions and fallbacks that expire and
//!   require graduation or deletion.

pub use syntropy_core as core;
pub use syntropy_macros::{guardrail, guardrail_block, hypothesis, hypothesis_block, track};
pub use syntropy_rt as rt;
