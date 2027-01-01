use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use syntropy_core::ast::scan_file_source_with_target_os;
use syntropy_core::auto::{auto_instrument_source, AutoInstrumentOptions};
use syntropy_core::{normalize_path, ProbeSpec};
use walkdir::{DirEntry, WalkDir};

#[derive(Debug, Default, Deserialize)]
pub struct SyntropyConfig {
    #[serde(default)]
    pub instrument: InstrumentConfig,
}

#[derive(Debug, Default, Deserialize)]
pub struct InstrumentConfig {
    #[serde(default)]
    pub exclude_crates: Vec<String>,
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    #[serde(default)]
    pub fn_only_paths: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct TrackedCrate {
    pub name: String,
    pub src_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct StageSummary {
    pub crates_instrumented: Vec<String>,
    pub files_instrumented: usize,
    pub fns_instrumented: usize,
    pub fns_skipped: usize,
    pub probes: Vec<ProbeSpec>,
}

pub fn load_config(root_canon: &Path) -> Result<SyntropyConfig, String> {
    let path = root_canon.join("syntropy.toml");
    if !path.is_file() {
        return Ok(SyntropyConfig::default());
    }
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
    toml::from_str::<SyntropyConfig>(&raw).map_err(|e| format!("invalid `{}`: {e}", path.display()))
}

pub fn should_descend(entry: &DirEntry, skip_abs: Option<&Path>) -> bool {
    if !entry.file_type().is_dir() {
        return true;
    }
    if let Some(skip) = skip_abs {
        if entry.path() == skip {
            return false;
        }
    }
    let name = entry.file_name().to_string_lossy();
    !matches!(
        name.as_ref(),
        "target" | ".git" | ".worktrees" | "node_modules"
    )
}

fn table_has_syntropy_dep(val: &toml::Value) -> bool {
    if let Some(deps) = val.get("dependencies").and_then(|v| v.as_table()) {
        if deps.contains_key("syntropy") {
            return true;
        }
    }
    if let Some(targets) = val.get("target").and_then(|v| v.as_table()) {
        for cfg_table in targets.values() {
            if let Some(deps) = cfg_table.get("dependencies").and_then(|v| v.as_table()) {
                if deps.contains_key("syntropy") {
                    return true;
                }
            }
        }
    }
    false
}

pub fn discover_tracked_crates(
    root_canon: &Path,
    cfg: &SyntropyConfig,
) -> Result<Vec<TrackedCrate>, String> {
    let mut tracked = Vec::new();
    let excluded: HashSet<&str> = cfg
        .instrument
        .exclude_crates
        .iter()
        .map(String::as_str)
        .collect();

    for entry in WalkDir::new(root_canon)
        .into_iter()
        .filter_entry(|e| should_descend(e, None))
    {
        let entry = entry.map_err(|e| format!("walk error: {e}"))?;
        if !entry.file_type().is_file() {
            continue;
        }
        if entry.file_name() != "Cargo.toml" {
            continue;
        }
        let path = entry.path();
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
        let doc: toml::Value = toml::from_str(&raw)
            .map_err(|e| format!("failed to parse `{}`: {e}", path.display()))?;

        let Some(pkg_name) = doc
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
        else {
            continue;
        };
        if excluded.contains(pkg_name) {
            continue;
        }
        if !table_has_syntropy_dep(&doc) {
            continue;
        }
        let Some(manifest_dir) = path.parent() else {
            continue;
        };
        let src_dir = manifest_dir.join("src");
        if src_dir.is_dir() {
            tracked.push(TrackedCrate {
                name: pkg_name.to_string(),
                src_dir,
            });
        }
    }

    tracked.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(tracked)
}

fn path_matches_any(rel_norm: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| {
        let p_norm = normalize_path(p);
        rel_norm == p_norm || rel_norm.starts_with(&format!("{p_norm}/"))
    })
}

/// Returns `Some(fn_only)` if `abs_path` is an eligible crate `src/**/*.rs` file to auto-instrument.
pub fn eligible_auto_file(
    abs_path: &Path,
    rel_norm: &str,
    crates: &[TrackedCrate],
    cfg: &SyntropyConfig,
) -> Option<bool> {
    if abs_path.extension().and_then(|s| s.to_str()) != Some("rs") {
        return None;
    }
    if !crates.iter().any(|c| abs_path.starts_with(&c.src_dir)) {
        return None;
    }
    if path_matches_any(rel_norm, &cfg.instrument.exclude_paths) {
        return None;
    }
    let fn_only = path_matches_any(rel_norm, &cfg.instrument.fn_only_paths);
    Some(fn_only)
}

pub fn dedup_and_sort_probes(probes: &mut Vec<ProbeSpec>) {
    probes.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.branch_path.cmp(&b.branch_path))
            .then_with(|| a.probe_id.cmp(&b.probe_id))
    });
    let mut seen = HashSet::with_capacity(probes.len());
    probes.retain(|p| seen.insert(p.probe_id));
}

pub fn scan_workspace(
    root_canon: &Path,
    scan_start: &Path,
    auto_all: bool,
    target_os: Option<&str>,
) -> Result<(usize, Vec<ProbeSpec>), String> {
    let cfg = load_config(root_canon)?;
    let tracked_crates = if auto_all {
        discover_tracked_crates(root_canon, &cfg)?
    } else {
        Vec::new()
    };

    let mut probes = Vec::new();
    let mut files_scanned = 0usize;

    for entry in WalkDir::new(scan_start)
        .into_iter()
        .filter_entry(|e| should_descend(e, None))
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
            .strip_prefix(root_canon)
            .map_err(|e| format!("path `{}` outside root: {e}", path.display()))?;
        let rel_norm = normalize_path(&rel.to_string_lossy());
        let src = fs::read_to_string(path)
            .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
        files_scanned += 1;

        let effective_src = if auto_all {
            if let Some(fn_only) = eligible_auto_file(path, &rel_norm, &tracked_crates, &cfg) {
                auto_instrument_source(
                    &rel_norm,
                    &src,
                    &AutoInstrumentOptions {
                        target_os: target_os.map(ToString::to_string),
                        fn_only,
                    },
                )?
                .source
            } else {
                src
            }
        } else {
            src
        };

        let file_probes = scan_file_source_with_target_os(&rel_norm, &effective_src, target_os)?;
        probes.extend(file_probes);
    }

    dedup_and_sort_probes(&mut probes);
    Ok((files_scanned, probes))
}

fn absolutize(path: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        let cwd = std::env::current_dir().map_err(|e| format!("failed to get cwd: {e}"))?;
        Ok(cwd.join(path))
    }
}

pub fn stage_workspace(
    root: &Path,
    stage_out: &Path,
    target_os: Option<&str>,
    collect_manifest: bool,
) -> Result<StageSummary, String> {
    let root_canon = fs::canonicalize(root)
        .map_err(|e| format!("failed to resolve root `{}`: {e}", root.display()))?;
    let stage_abs = absolutize(stage_out)?;

    if stage_abs == root_canon || stage_abs == Path::new("/") {
        return Err(format!(
            "refusing unsafe stage directory `{}`",
            stage_abs.display()
        ));
    }

    if stage_abs.exists() {
        fs::remove_dir_all(&stage_abs).map_err(|e| {
            format!(
                "failed to clean existing stage dir `{}`: {e}",
                stage_abs.display()
            )
        })?;
    }
    fs::create_dir_all(&stage_abs)
        .map_err(|e| format!("failed to create stage dir `{}`: {e}", stage_abs.display()))?;

    let cfg = load_config(&root_canon)?;
    let tracked_crates = discover_tracked_crates(&root_canon, &cfg)?;

    let mut files_instrumented = 0usize;
    let mut fns_instrumented = 0usize;
    let mut fns_skipped = 0usize;
    let mut probes = Vec::new();

    for entry in WalkDir::new(&root_canon)
        .into_iter()
        .filter_entry(|e| should_descend(e, Some(&stage_abs)))
    {
        let entry = entry.map_err(|e| format!("walk error: {e}"))?;
        let src_path = entry.path();
        let rel = src_path
            .strip_prefix(&root_canon)
            .map_err(|e| format!("strip_prefix error: {e}"))?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let dst_path = stage_abs.join(rel);

        if entry.file_type().is_dir() {
            fs::create_dir_all(&dst_path)
                .map_err(|e| format!("failed to mkdir `{}`: {e}", dst_path.display()))?;
            continue;
        }

        if let Some(parent) = dst_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to mkdir `{}`: {e}", parent.display()))?;
        }

        if entry.file_type().is_symlink() {
            let link_target = fs::read_link(src_path)
                .map_err(|e| format!("failed to read_link `{}`: {e}", src_path.display()))?;
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&link_target, &dst_path)
                    .map_err(|e| format!("failed to symlink `{}`: {e}", dst_path.display()))?;
            }
            #[cfg(not(unix))]
            {
                let _ = link_target;
                fs::copy(src_path, &dst_path)
                    .map_err(|e| format!("failed to copy `{}`: {e}", dst_path.display()))?;
            }
            continue;
        }

        let rel_norm = normalize_path(&rel.to_string_lossy());
        if let Some(fn_only) = eligible_auto_file(src_path, &rel_norm, &tracked_crates, &cfg) {
            let raw = fs::read_to_string(src_path)
                .map_err(|e| format!("failed to read `{}`: {e}", src_path.display()))?;
            let res = auto_instrument_source(
                &rel_norm,
                &raw,
                &AutoInstrumentOptions {
                    target_os: target_os.map(ToString::to_string),
                    fn_only,
                },
            )?;
            fs::write(&dst_path, &res.source)
                .map_err(|e| format!("failed to write `{}`: {e}", dst_path.display()))?;
            files_instrumented += 1;
            fns_instrumented += res.instrumented_fns;
            fns_skipped += res.skipped_fns;
            if collect_manifest {
                let file_probes =
                    scan_file_source_with_target_os(&rel_norm, &res.source, target_os)?;
                probes.extend(file_probes);
            }
        } else {
            if fs::hard_link(src_path, &dst_path).is_err() {
                fs::copy(src_path, &dst_path)
                    .map_err(|e| format!("failed to copy `{}`: {e}", dst_path.display()))?;
            }
            if collect_manifest && src_path.extension().and_then(|s| s.to_str()) == Some("rs") {
                if let Ok(raw) = fs::read_to_string(src_path) {
                    if let Ok(file_probes) =
                        scan_file_source_with_target_os(&rel_norm, &raw, target_os)
                    {
                        probes.extend(file_probes);
                    }
                }
            }
        }
    }

    if collect_manifest {
        dedup_and_sort_probes(&mut probes);
    }

    Ok(StageSummary {
        crates_instrumented: tracked_crates.into_iter().map(|c| c.name).collect(),
        files_instrumented,
        fns_instrumented,
        fns_skipped,
        probes,
    })
}
