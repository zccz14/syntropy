use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use syntropy_core::ast::scan_file_source;
use syntropy_core::{
    build_report, Manifest, ProbeKind, ProbeSpec, Report, ReportOptions, Snapshot, SCHEMA_VERSION,
};
use walkdir::{DirEntry, WalkDir};

#[derive(Parser)]
#[command(
    name = "syntropy",
    version,
    about = "Runtime liveness probes, guardrail/hypothesis contracts, and agent-driven code negentropy"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan Rust source files and emit a deterministic probe manifest JSON.
    Scan {
        /// Repository / workspace root directory (paths in manifest are relative to this root).
        #[arg(long, default_value = ".")]
        root: PathBuf,
        /// Optional subdirectory or single file under `--root` to scan.
        #[arg(long)]
        path: Option<PathBuf>,
        /// Output manifest JSON path.
        #[arg(long, default_value = "syntropy-manifest.json")]
        out: PathBuf,
        /// Build SHA / version tag recorded in the manifest.
        #[arg(long, default_value = "unknown")]
        build_sha: String,
    },
    /// Aggregate runtime snapshots against a manifest and emit a negentropy report.
    Report {
        /// Manifest JSON produced by `syntropy scan`.
        #[arg(long)]
        manifest: PathBuf,
        /// Directory containing runtime snapshot JSON files.
        #[arg(long)]
        snapshots: PathBuf,
        /// Rolling observation window in days.
        #[arg(long, default_value_t = 30)]
        window_days: u64,
        /// Minimum observation span in hours required before trusting zero-hit results.
        #[arg(long, default_value_t = 0)]
        min_observation_hours: u64,
        /// Override current Unix timestamp in seconds (useful for deterministic audits/tests).
        #[arg(long)]
        now: Option<u64>,
        /// Output format.
        #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
        format: OutputFormat,
    },
    /// Ultimate-Machine-friendly check: exits 0 silently when clean, exits 1 with compact JSON when pruning/settlement is needed.
    Check {
        /// Manifest JSON produced by `syntropy scan`.
        #[arg(long)]
        manifest: PathBuf,
        /// Directory containing runtime snapshot JSON files.
        #[arg(long)]
        snapshots: PathBuf,
        /// Rolling observation window in days.
        #[arg(long, default_value_t = 30)]
        window_days: u64,
        /// Minimum observation span in hours required before failing on dead candidates.
        #[arg(long, default_value_t = 0)]
        min_observation_hours: u64,
        /// Maximum allowed dead candidates before exiting non-zero.
        #[arg(long, default_value_t = 0)]
        max_dead: usize,
        /// Override current Unix timestamp in seconds.
        #[arg(long)]
        now: Option<u64>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Json,
    Text,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn should_descend(entry: &DirEntry) -> bool {
    if !entry.file_type().is_dir() {
        return true;
    }
    let name = entry.file_name().to_string_lossy();
    !matches!(
        name.as_ref(),
        "target" | ".git" | ".worktrees" | "node_modules"
    )
}

fn cmd_scan(root: &Path, sub: Option<&Path>, out: &Path, build_sha: &str) -> Result<(), String> {
    let root_canon = fs::canonicalize(root)
        .map_err(|e| format!("failed to resolve root `{}`: {e}", root.display()))?;
    let scan_start = match sub {
        Some(p) if p.is_absolute() => fs::canonicalize(p)
            .map_err(|e| format!("failed to resolve path `{}`: {e}", p.display()))?,
        Some(p) => fs::canonicalize(root_canon.join(p))
            .map_err(|e| format!("failed to resolve path `{}`: {e}", p.display()))?,
        None => root_canon.clone(),
    };

    let mut probes: Vec<ProbeSpec> = Vec::new();
    let mut files_scanned = 0usize;

    for entry in WalkDir::new(&scan_start)
        .into_iter()
        .filter_entry(should_descend)
    {
        let entry = entry.map_err(|e| format!("walk error: {e}"))?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let rel = path
            .strip_prefix(&root_canon)
            .map_err(|e| format!("path `{}` outside root: {e}", path.display()))?;
        let rel_str = rel.to_string_lossy();
        let src = fs::read_to_string(path)
            .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
        files_scanned += 1;
        let file_probes = scan_file_source(&rel_str, &src)?;
        probes.extend(file_probes);
    }

    probes.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.branch_path.cmp(&b.branch_path))
            .then_with(|| a.probe_id.cmp(&b.probe_id))
    });

    let manifest = Manifest {
        schema_version: SCHEMA_VERSION,
        build_sha: build_sha.to_string(),
        generated_at_unix: now_unix(),
        probes,
    };

    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create `{}`: {e}", parent.display()))?;
        }
    }
    let json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| format!("failed to serialize manifest: {e}"))?;
    fs::write(out, json).map_err(|e| format!("failed to write `{}`: {e}", out.display()))?;

    let fn_entries = manifest
        .probes
        .iter()
        .filter(|p| p.kind == ProbeKind::FnEntry)
        .count();
    let branches = manifest
        .probes
        .iter()
        .filter(|p| p.kind == ProbeKind::Branch)
        .count();
    let guardrails = manifest
        .probes
        .iter()
        .filter(|p| p.kind == ProbeKind::Guardrail)
        .count();
    let hypotheses = manifest
        .probes
        .iter()
        .filter(|p| p.kind == ProbeKind::Hypothesis)
        .count();

    println!(
        "scanned {} files -> {} probes (fn_entry={}, branch={}, guardrail={}, hypothesis={}) -> {}",
        files_scanned,
        manifest.probes.len(),
        fn_entries,
        branches,
        guardrails,
        hypotheses,
        out.display()
    );
    Ok(())
}

fn load_manifest_and_snapshots(
    manifest_path: &Path,
    snapshots_dir: &Path,
) -> Result<(Manifest, Vec<Snapshot>), String> {
    let manifest_raw = fs::read_to_string(manifest_path)
        .map_err(|e| format!("failed to read manifest `{}`: {e}", manifest_path.display()))?;
    let manifest: Manifest = serde_json::from_str(&manifest_raw)
        .map_err(|e| format!("invalid manifest JSON `{}`: {e}", manifest_path.display()))?;

    let mut snapshots = Vec::new();
    if snapshots_dir.exists() {
        for entry in fs::read_dir(snapshots_dir).map_err(|e| {
            format!(
                "failed to read snapshots dir `{}`: {e}",
                snapshots_dir.display()
            )
        })? {
            let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with('.') || !name.ends_with(".json") {
                continue;
            }
            let raw = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read snapshot `{}`: {e}", path.display()))?;
            let snap: Snapshot = serde_json::from_str(&raw)
                .map_err(|e| format!("invalid snapshot JSON `{}`: {e}", path.display()))?;
            snapshots.push(snap);
        }
    }
    Ok((manifest, snapshots))
}

fn print_report_text(report: &Report) {
    let s = &report.summary;
    println!(
        "syntropy report (window={}d, snapshots={}, span={}h, sufficient={})",
        report.window_days, s.snapshots_loaded, s.observation_span_hours, s.observation_sufficient
    );
    println!(
        "  total={} live={} dead_candidates={} expired_hypotheses={} guardrails=(triggered={}, silent={})",
        s.total_probes,
        s.live_probes,
        s.dead_candidates,
        s.expired_hypotheses,
        s.triggered_guardrails,
        s.silent_guardrails
    );
    if !report.dead_candidates.is_empty() {
        println!("\nDead candidates (0 hits in window):");
        for d in &report.dead_candidates {
            println!(
                "  - {}:{} {} [{}] ({})",
                d.file,
                d.line.unwrap_or(0),
                d.fn_name,
                d.branch_path,
                d.probe_hex
            );
        }
    }
    if !report.expired_hypotheses.is_empty() {
        println!("\nExpired hypotheses (action required: graduate or delete):");
        for h in &report.expired_hypotheses {
            println!(
                "  - {}:{} {} [since={}, ttl={}, hit={}] reason={}",
                h.file,
                h.line.unwrap_or(0),
                h.fn_name,
                h.since,
                h.ttl,
                h.hit_in_window,
                h.reason.as_deref().unwrap_or("-")
            );
        }
    }
    if !report.triggered_guardrails.is_empty() {
        println!("\nTriggered guardrails (protection fired in production):");
        for g in &report.triggered_guardrails {
            println!(
                "  - {}:{} {} reason={}",
                g.file,
                g.line.unwrap_or(0),
                g.fn_name,
                g.reason.as_deref().unwrap_or("-")
            );
        }
    }
}

#[derive(Serialize)]
struct CompactCheckAlert<'a> {
    dead_candidates_count: usize,
    expired_hypotheses_count: usize,
    observation_span_hours: u64,
    top_dead: Vec<String>,
    expired_hypotheses: Vec<String>,
    note: &'a str,
}

fn run() -> Result<ExitCode, String> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan {
            root,
            path,
            out,
            build_sha,
        } => {
            cmd_scan(&root, path.as_deref(), &out, &build_sha)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Report {
            manifest,
            snapshots,
            window_days,
            min_observation_hours,
            now,
            format,
        } => {
            let (m, snaps) = load_manifest_and_snapshots(&manifest, &snapshots)?;
            let report = build_report(
                &m,
                &snaps,
                ReportOptions {
                    now_unix: now.unwrap_or_else(now_unix),
                    window_days,
                    min_observation_hours,
                },
            )?;
            match format {
                OutputFormat::Json => {
                    let out = serde_json::to_string_pretty(&report)
                        .map_err(|e| format!("failed to serialize report: {e}"))?;
                    println!("{out}");
                }
                OutputFormat::Text => print_report_text(&report),
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Check {
            manifest,
            snapshots,
            window_days,
            min_observation_hours,
            max_dead,
            now,
        } => {
            let (m, snaps) = load_manifest_and_snapshots(&manifest, &snapshots)?;
            let report = build_report(
                &m,
                &snaps,
                ReportOptions {
                    now_unix: now.unwrap_or_else(now_unix),
                    window_days,
                    min_observation_hours,
                },
            )?;

            // Expired hypotheses always require settlement regardless of observation window.
            let dead_tripped =
                report.summary.observation_sufficient && report.dead_candidates.len() > max_dead;
            let hyp_tripped = !report.expired_hypotheses.is_empty();

            if !dead_tripped && !hyp_tripped {
                return Ok(ExitCode::SUCCESS);
            }

            let top_dead: Vec<String> = report
                .dead_candidates
                .iter()
                .take(8)
                .map(|d| {
                    format!(
                        "{}:{} {} [{}]",
                        d.file,
                        d.line.unwrap_or(0),
                        d.fn_name,
                        d.branch_path
                    )
                })
                .collect();
            let expired: Vec<String> = report
                .expired_hypotheses
                .iter()
                .take(8)
                .map(|h| {
                    format!(
                        "{}:{} {} (since={}, ttl={}, hit={})",
                        h.file,
                        h.line.unwrap_or(0),
                        h.fn_name,
                        h.since,
                        h.ttl,
                        h.hit_in_window
                    )
                })
                .collect();

            let alert = CompactCheckAlert {
                dead_candidates_count: report.dead_candidates.len(),
                expired_hypotheses_count: report.expired_hypotheses.len(),
                observation_span_hours: report.summary.observation_span_hours,
                top_dead,
                expired_hypotheses: expired,
                note: "Prune dead candidates or promote missing safety checks to #[guardrail]; graduate or delete expired #[hypothesis].",
            };
            let json = serde_json::to_string(&alert)
                .map_err(|e| format!("failed to serialize alert: {e}"))?;
            eprintln!("{json}");
            Ok(ExitCode::from(1))
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("syntropy error: {err}");
            ExitCode::from(2)
        }
    }
}
