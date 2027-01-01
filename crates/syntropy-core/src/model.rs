use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    /// Entry point of a `#[syntropy::track]` function.
    FnEntry,
    /// Conditional branch (`if`/`else`/`implicit_else`, `match` pattern, or `let ... else`).
    Branch,
    /// Protected invariant / safety net (`#[syntropy::guardrail]` or `guardrail_block!`).
    /// Zero hits is healthy and MUST NEVER be auto-pruned.
    Guardrail,
    /// Time-bounded experiment / fallback (`#[syntropy::hypothesis]` or `hypothesis_block!`).
    /// Expires at `since + ttl` and forces graduation or deletion.
    Hypothesis,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    Live,
    Dead,
    GuardrailTriggered,
    GuardrailSilent,
    HypothesisActive,
    HypothesisExpired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeSpec {
    pub probe_id: u64,
    pub probe_hex: String,
    pub kind: ProbeKind,
    pub file: String,
    pub fn_name: String,
    pub branch_path: String,
    /// Optional explicit stable ID pinned by user (`id = "..."`) for cross-file/rename tracking.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explicit_id: Option<String>,
    /// Human- and agent-readable summary of the condition or pattern (never affects `probe_id`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub ast_hash: u64,
    /// Advisory line number from static scan (never part of `probe_id`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub schema_version: u32,
    pub build_sha: String,
    pub generated_at_unix: u64,
    pub probes: Vec<ProbeSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub schema_version: u32,
    pub build_sha: String,
    pub epoch: u32,
    pub window_start_unix: u64,
    pub window_end_unix: u64,
    pub active_probe_ids: Vec<u64>,
}

#[derive(Debug, Clone, Copy)]
pub struct ReportOptions {
    pub now_unix: u64,
    pub window_days: u64,
    pub min_observation_hours: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadCandidate {
    pub probe_hex: String,
    pub kind: ProbeKind,
    pub file: String,
    pub fn_name: String,
    pub branch_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explicit_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpiredHypothesis {
    pub probe_hex: String,
    pub file: String,
    pub fn_name: String,
    pub branch_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explicit_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub since: String,
    pub ttl: String,
    pub expired_at_unix: u64,
    pub hit_in_window: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HypothesisStatus {
    pub probe_hex: String,
    pub file: String,
    pub fn_name: String,
    pub branch_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub since: String,
    pub ttl: String,
    pub expires_at_unix: u64,
    pub hit_in_window: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardrailStatus {
    pub probe_hex: String,
    pub file: String,
    pub fn_name: String,
    pub branch_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explicit_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Complete per-probe status view for interactive dashboards and file/function drill-down.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeView {
    pub probe_hex: String,
    pub kind: ProbeKind,
    pub status: ProbeStatus,
    pub file: String,
    pub fn_name: String,
    pub branch_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explicit_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub hit_snapshots: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen_unix: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<u64>,
}

/// Per-file aggregated liveness rollup for treemap / heatmap visualizations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileLiveness {
    pub file: String,
    pub total_probes: usize,
    pub live_probes: usize,
    pub dead_candidates: usize,
    pub triggered_guardrails: usize,
    pub silent_guardrails: usize,
    pub active_hypotheses: usize,
    pub expired_hypotheses: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSummary {
    pub total_probes: usize,
    pub live_probes: usize,
    pub dead_candidates: usize,
    pub expired_hypotheses: usize,
    pub active_hypotheses: usize,
    pub triggered_guardrails: usize,
    pub silent_guardrails: usize,
    pub snapshots_loaded: usize,
    pub observation_span_hours: u64,
    pub observation_sufficient: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: u32,
    pub generated_at_unix: u64,
    pub window_days: u64,
    pub summary: ReportSummary,
    #[serde(default)]
    pub files: Vec<FileLiveness>,
    #[serde(default)]
    pub probes: Vec<ProbeView>,
    pub dead_candidates: Vec<DeadCandidate>,
    pub expired_hypotheses: Vec<ExpiredHypothesis>,
    pub active_hypotheses: Vec<HypothesisStatus>,
    pub triggered_guardrails: Vec<GuardrailStatus>,
    pub silent_guardrails: Vec<GuardrailStatus>,
}
