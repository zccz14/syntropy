mod html;
mod workspace;

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use syntropy_core::{
    build_report, Manifest, ProbeKind, ProbeSpec, Report, ReportOptions, Snapshot, SCHEMA_VERSION,
};

use workspace::{scan_workspace, stage_workspace};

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
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, default_value = "syntropy-manifest.json")]
        out: PathBuf,
        #[arg(long, default_value = "unknown")]
        build_sha: String,
        /// Auto-instrument all eligible functions across workspace crates that depend on `syntropy`
        /// (opt-out with `#[syntropy::skip]`).
        #[arg(long)]
        all: bool,
        /// Target OS for `#[cfg(...)]` filtering (e.g. `linux`, `macos`, `windows`).
        #[arg(long)]
        target_os: Option<String>,
    },
    /// Stage an auto-instrumented shadow copy of a workspace without touching original source files.
    /// Ideal for CI/CD, `cargo build`, or `cross build` alongside exact-match manifest generation.
    Stage {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        /// Output directory for the instrumented workspace copy.
        #[arg(long)]
        out: PathBuf,
        /// Optional path to emit the 100%-matching probe manifest JSON in the same pass.
        #[arg(long)]
        manifest_out: Option<PathBuf>,
        #[arg(long, default_value = "unknown")]
        build_sha: String,
        /// Target OS for `#[cfg(...)]` filtering (e.g. `linux`, `macos`, `windows`).
        #[arg(long)]
        target_os: Option<String>,
    },
    /// One-command whole-workspace auto-instrumented build: stages an instrumented copy,
    /// runs `cargo build` (or `--cargo cross`) reusing the workspace target cache, and optionally
    /// writes the matching `syntropy-manifest.json`.
    Build {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        /// Override stage directory (defaults to `<root>/target/syntropy-stage`).
        #[arg(long)]
        stage_dir: Option<PathBuf>,
        /// Optional path to emit the 100%-matching probe manifest JSON.
        #[arg(long)]
        manifest_out: Option<PathBuf>,
        #[arg(long, default_value = "unknown")]
        build_sha: String,
        /// Target OS for `#[cfg(...)]` filtering (e.g. `linux`, `macos`, `windows`).
        #[arg(long)]
        target_os: Option<String>,
        /// Build driver command (defaults to `cargo`; can be set to `cross`, `cargo-zigbuild`, etc.).
        #[arg(long, default_value = "cargo")]
        cargo: String,
        /// Arguments forwarded verbatim to `<cargo> build ...` (pass after `--`).
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        cargo_args: Vec<String>,
    },
    /// Aggregate runtime snapshots against a manifest and emit a negentropy report.
    Report {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        snapshots: PathBuf,
        #[arg(long, default_value_t = 30)]
        window_days: u64,
        #[arg(long, default_value_t = 0)]
        min_observation_hours: u64,
        #[arg(long)]
        now: Option<u64>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
        format: OutputFormat,
        /// Optional output file path (defaults to stdout).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Ultimate-Machine-friendly check: exits 0 silently when clean, exits 1 with compact JSON when action is needed.
    Check {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        snapshots: PathBuf,
        #[arg(long, default_value_t = 30)]
        window_days: u64,
        #[arg(long, default_value_t = 0)]
        min_observation_hours: u64,
        #[arg(long, default_value_t = 0)]
        max_dead: usize,
        #[arg(long)]
        now: Option<u64>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Json,
    Text,
    Html,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_manifest(out: &Path, build_sha: &str, probes: Vec<ProbeSpec>) -> Result<Manifest, String> {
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
    Ok(manifest)
}

fn count_probe_kinds(probes: &[ProbeSpec]) -> (usize, usize, usize, usize) {
    let fn_entries = probes
        .iter()
        .filter(|p| p.kind == ProbeKind::FnEntry)
        .count();
    let branches = probes
        .iter()
        .filter(|p| p.kind == ProbeKind::Branch)
        .count();
    let guardrails = probes
        .iter()
        .filter(|p| p.kind == ProbeKind::Guardrail)
        .count();
    let hypotheses = probes
        .iter()
        .filter(|p| p.kind == ProbeKind::Hypothesis)
        .count();
    (fn_entries, branches, guardrails, hypotheses)
}

fn cmd_scan(
    root: &Path,
    sub: Option<&Path>,
    out: &Path,
    build_sha: &str,
    auto_all: bool,
    target_os: Option<&str>,
) -> Result<(), String> {
    let root_canon = fs::canonicalize(root)
        .map_err(|e| format!("failed to resolve root `{}`: {e}", root.display()))?;
    let scan_start = match sub {
        Some(p) if p.is_absolute() => fs::canonicalize(p)
            .map_err(|e| format!("failed to resolve path `{}`: {e}", p.display()))?,
        Some(p) => fs::canonicalize(root_canon.join(p))
            .map_err(|e| format!("failed to resolve path `{}`: {e}", p.display()))?,
        None => root_canon.clone(),
    };

    let (files_scanned, probes) = scan_workspace(&root_canon, &scan_start, auto_all, target_os)?;
    let manifest = write_manifest(out, build_sha, probes)?;
    let (fn_entries, branches, guardrails, hypotheses) = count_probe_kinds(&manifest.probes);

    println!(
        "scanned {} files (mode={}) -> {} probes (fn_entry={}, branch={}, guardrail={}, hypothesis={}) -> {}",
        files_scanned,
        if auto_all { "all" } else { "explicit" },
        manifest.probes.len(),
        fn_entries,
        branches,
        guardrails,
        hypotheses,
        out.display()
    );
    Ok(())
}

fn cmd_stage(
    root: &Path,
    out: &Path,
    manifest_out: Option<&Path>,
    build_sha: &str,
    target_os: Option<&str>,
) -> Result<(), String> {
    let summary = stage_workspace(root, out, target_os, manifest_out.is_some())?;
    println!(
        "staged workspace -> {} (crates=[{}], files={}, fns_instrumented={}, fns_skipped={})",
        out.display(),
        summary.crates_instrumented.join(", "),
        summary.files_instrumented,
        summary.fns_instrumented,
        summary.fns_skipped
    );

    if let Some(m_out) = manifest_out {
        let manifest = write_manifest(m_out, build_sha, summary.probes)?;
        let (fn_entries, branches, guardrails, hypotheses) = count_probe_kinds(&manifest.probes);
        println!(
            "manifest -> {} ({} probes: fn_entry={}, branch={}, guardrail={}, hypothesis={})",
            m_out.display(),
            manifest.probes.len(),
            fn_entries,
            branches,
            guardrails,
            hypotheses
        );
    }
    Ok(())
}

fn cmd_build(
    root: &Path,
    stage_dir_opt: Option<&Path>,
    manifest_out: Option<&Path>,
    build_sha: &str,
    target_os: Option<&str>,
    cargo_cmd: &str,
    cargo_args: &[String],
) -> Result<ExitCode, String> {
    let root_canon = fs::canonicalize(root)
        .map_err(|e| format!("failed to resolve root `{}`: {e}", root.display()))?;
    let stage_dir = match stage_dir_opt {
        Some(p) => p.to_path_buf(),
        None => root_canon.join("target").join("syntropy-stage"),
    };

    cmd_stage(&root_canon, &stage_dir, manifest_out, build_sha, target_os)?;

    let mut cmd = Command::new(cargo_cmd);
    cmd.arg("build").args(cargo_args).current_dir(&stage_dir);

    if std::env::var_os("CARGO_TARGET_DIR").is_none() {
        cmd.env(
            "CARGO_TARGET_DIR",
            root_canon.join("target").join("syntropy"),
        );
    }

    let status = cmd
        .status()
        .map_err(|e| format!("failed to spawn `{cargo_cmd} build`: {e}"))?;
    if status.success() {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
    }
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

fn write_line_ignore_pipe(out: &mut impl Write, line: &str) -> io::Result<bool> {
    match writeln!(out, "{line}") {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(e) => Err(e),
    }
}

fn print_report_text(report: &Report) -> Result<(), String> {
    let mut stdout = io::stdout().lock();
    let s = &report.summary;
    let header1 = format!(
        "syntropy report (window={}d, snapshots={}, span={}h, sufficient={})",
        report.window_days, s.snapshots_loaded, s.observation_span_hours, s.observation_sufficient
    );
    let header2 = format!(
        "  total={} live={} dead_candidates={} expired_hypotheses={} guardrails=(triggered={}, silent={})",
        s.total_probes,
        s.live_probes,
        s.dead_candidates,
        s.expired_hypotheses,
        s.triggered_guardrails,
        s.silent_guardrails
    );
    if !write_line_ignore_pipe(&mut stdout, &header1).map_err(|e| e.to_string())?
        || !write_line_ignore_pipe(&mut stdout, &header2).map_err(|e| e.to_string())?
    {
        return Ok(());
    }

    if !report.dead_candidates.is_empty() {
        if !write_line_ignore_pipe(&mut stdout, "\nDead candidates (0 hits in window):")
            .map_err(|e| e.to_string())?
        {
            return Ok(());
        }
        for d in &report.dead_candidates {
            let desc = d.label.as_deref().unwrap_or(d.branch_path.as_str());
            let line = format!(
                "  - {}:{} {} [{}] ({})",
                d.file,
                d.line.unwrap_or(0),
                d.fn_name,
                desc,
                d.probe_hex
            );
            if !write_line_ignore_pipe(&mut stdout, &line).map_err(|e| e.to_string())? {
                return Ok(());
            }
        }
    }
    if !report.expired_hypotheses.is_empty() {
        if !write_line_ignore_pipe(
            &mut stdout,
            "\nExpired hypotheses (action required: graduate or delete):",
        )
        .map_err(|e| e.to_string())?
        {
            return Ok(());
        }
        for h in &report.expired_hypotheses {
            let line = format!(
                "  - {}:{} {} [since={}, ttl={}, hit={}] reason={}",
                h.file,
                h.line.unwrap_or(0),
                h.fn_name,
                h.since,
                h.ttl,
                h.hit_in_window,
                h.reason.as_deref().unwrap_or("-")
            );
            if !write_line_ignore_pipe(&mut stdout, &line).map_err(|e| e.to_string())? {
                return Ok(());
            }
        }
    }
    if !report.triggered_guardrails.is_empty() {
        if !write_line_ignore_pipe(
            &mut stdout,
            "\nTriggered guardrails (protection fired in production):",
        )
        .map_err(|e| e.to_string())?
        {
            return Ok(());
        }
        for g in &report.triggered_guardrails {
            let line = format!(
                "  - {}:{} {} reason={}",
                g.file,
                g.line.unwrap_or(0),
                g.fn_name,
                g.reason.as_deref().unwrap_or("-")
            );
            if !write_line_ignore_pipe(&mut stdout, &line).map_err(|e| e.to_string())? {
                return Ok(());
            }
        }
    }
    Ok(())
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
            all,
            target_os,
        } => {
            cmd_scan(
                &root,
                path.as_deref(),
                &out,
                &build_sha,
                all,
                target_os.as_deref(),
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Stage {
            root,
            out,
            manifest_out,
            build_sha,
            target_os,
        } => {
            cmd_stage(
                &root,
                &out,
                manifest_out.as_deref(),
                &build_sha,
                target_os.as_deref(),
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Build {
            root,
            stage_dir,
            manifest_out,
            build_sha,
            target_os,
            cargo,
            cargo_args,
        } => cmd_build(
            &root,
            stage_dir.as_deref(),
            manifest_out.as_deref(),
            &build_sha,
            target_os.as_deref(),
            &cargo,
            &cargo_args,
        ),
        Commands::Report {
            manifest,
            snapshots,
            window_days,
            min_observation_hours,
            now,
            format,
            out,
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
                    let json = serde_json::to_string_pretty(&report)
                        .map_err(|e| format!("failed to serialize report: {e}"))?;
                    if let Some(out_path) = out {
                        fs::write(&out_path, json).map_err(|e| {
                            format!("failed to write `{}`: {e}", out_path.display())
                        })?;
                    } else {
                        let mut stdout = io::stdout().lock();
                        let _ = write_line_ignore_pipe(&mut stdout, &json);
                    }
                }
                OutputFormat::Text => print_report_text(&report)?,
                OutputFormat::Html => {
                    let page = html::render_report_html(&report)?;
                    if let Some(out_path) = out {
                        fs::write(&out_path, page).map_err(|e| {
                            format!("failed to write `{}`: {e}", out_path.display())
                        })?;
                    } else {
                        let mut stdout = io::stdout().lock();
                        let _ = write_line_ignore_pipe(&mut stdout, &page);
                    }
                }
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
                    let desc = d.label.as_deref().unwrap_or(d.branch_path.as_str());
                    format!(
                        "{}:{} {} [{}]",
                        d.file,
                        d.line.unwrap_or(0),
                        d.fn_name,
                        desc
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
