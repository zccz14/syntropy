//! Production-grade single-bit latch runtime for `syntropy`.
//!
//! Hot path design:
//! - Every probe site holds a local `static AtomicU32` (`seen_epoch`).
//! - On entry, we perform two `Ordering::Relaxed` loads (`CURRENT_EPOCH` and `seen_epoch`).
//! - Once a probe is hit in the current epoch, `seen_epoch == cur` holds until epoch rotation.
//!   No write instructions execute on the hot path, keeping the cache line permanently in MESI
//!   Shared state across all CPU cores with zero false-sharing bounce and ~100% branch prediction.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use std::sync::atomic::AtomicU32 as ProbeLatch;
pub use syntropy_core::{Snapshot, SCHEMA_VERSION};

static CURRENT_EPOCH: AtomicU32 = AtomicU32::new(1);

#[derive(Debug, Clone, Copy)]
pub struct ProbeKey {
    pub file: &'static str,
    pub fn_name: &'static str,
    pub branch_path: &'static str,
    pub ast_hash: u64,
}

struct Registry {
    window_start_unix: u64,
    hits: BTreeSet<u64>,
}

fn registry() -> &'static Mutex<Registry> {
    static REG: OnceLock<Mutex<Registry>> = OnceLock::new();
    REG.get_or_init(|| {
        Mutex::new(Registry {
            window_start_unix: now_unix(),
            hits: BTreeSet::new(),
        })
    })
}

#[inline]
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Hot-path liveness touch. Compiles to two Relaxed loads and a predicted-not-taken branch
/// once hit in the current observation epoch.
#[inline(always)]
pub fn touch<F>(seen: &AtomicU32, key_fn: F)
where
    F: FnOnce() -> ProbeKey,
{
    let cur = CURRENT_EPOCH.load(Ordering::Relaxed);
    if seen.load(Ordering::Relaxed) != cur {
        touch_cold(seen, key_fn);
    }
}

#[cold]
#[inline(never)]
fn touch_cold<F>(seen: &AtomicU32, key_fn: F)
where
    F: FnOnce() -> ProbeKey,
{
    let key = key_fn();
    let probe_id =
        syntropy_core::compute_probe_id(key.file, key.fn_name, key.branch_path, key.ast_hash);

    let mut reg = match registry().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    // Read epoch under lock so a concurrent rotation never drops this hit.
    let cur = CURRENT_EPOCH.load(Ordering::Acquire);
    reg.hits.insert(probe_id);
    seen.store(cur, Ordering::Relaxed);
}

/// Inspect the current window snapshot without rotating the epoch.
pub fn snapshot_peek(build_sha: &str) -> Snapshot {
    let reg = match registry().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    Snapshot {
        schema_version: SCHEMA_VERSION,
        build_sha: build_sha.to_string(),
        epoch: CURRENT_EPOCH.load(Ordering::Acquire),
        window_start_unix: reg.window_start_unix,
        window_end_unix: now_unix(),
        active_probe_ids: reg.hits.iter().copied().collect(),
    }
}

/// Advance the global observation epoch and drain the completed window into a `Snapshot`.
pub fn rotate_and_snapshot(build_sha: &str) -> Snapshot {
    let mut reg = match registry().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let prev_epoch = CURRENT_EPOCH.fetch_add(1, Ordering::AcqRel);
    // Avoid wrapping back to 0, which is the uninitialized latch sentinel.
    if prev_epoch == u32::MAX - 1 {
        CURRENT_EPOCH.store(1, Ordering::Release);
    }
    let now = now_unix();
    let active_probe_ids = reg.hits.iter().copied().collect();
    let window_start_unix = reg.window_start_unix;
    reg.hits.clear();
    reg.window_start_unix = now;

    Snapshot {
        schema_version: SCHEMA_VERSION,
        build_sha: build_sha.to_string(),
        epoch: prev_epoch,
        window_start_unix,
        window_end_unix: now,
        active_probe_ids,
    }
}

/// Atomically write a `Snapshot` as JSON into `dir`.
pub fn write_snapshot(dir: &Path, snapshot: &Snapshot) -> std::io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let pid = std::process::id();
    let file_name = format!(
        "snapshot-{}-e{}-p{}.json",
        snapshot.window_end_unix, snapshot.epoch, pid
    );
    let final_path = dir.join(file_name);
    let tmp_path = dir.join(format!(
        ".tmp-snapshot-{}-e{}-p{}.json",
        snapshot.window_end_unix, snapshot.epoch, pid
    ));
    let bytes = serde_json::to_vec_pretty(snapshot)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    fs::write(&tmp_path, bytes)?;
    fs::rename(&tmp_path, &final_path)?;
    Ok(final_path)
}

/// Rotate the current epoch and atomically persist the snapshot to `dir`.
pub fn flush_to_dir(dir: &Path, build_sha: &str) -> std::io::Result<PathBuf> {
    let snap = rotate_and_snapshot(build_sha);
    write_snapshot(dir, &snap)
}

#[derive(Debug, Clone)]
pub struct FlusherConfig {
    pub output_dir: PathBuf,
    pub build_sha: String,
    pub interval: Duration,
}

/// Background periodic flusher. Dropping the guard performs one final flush before exit.
pub struct FlushGuard {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    output_dir: PathBuf,
    build_sha: String,
}

impl FlushGuard {
    pub fn start(config: FlusherConfig) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let dir_bg = config.output_dir.clone();
        let sha_bg = config.build_sha.clone();
        let interval = config.interval.max(Duration::from_millis(50));

        let handle = thread::Builder::new()
            .name("syntropy-flusher".to_string())
            .spawn(move || {
                let tick = Duration::from_millis(50);
                let mut elapsed = Duration::ZERO;
                while !stop_bg.load(Ordering::Relaxed) {
                    thread::sleep(tick);
                    elapsed += tick;
                    if elapsed >= interval {
                        let _ = flush_to_dir(&dir_bg, &sha_bg);
                        elapsed = Duration::ZERO;
                    }
                }
            })
            .ok();

        Self {
            stop,
            handle,
            output_dir: config.output_dir,
            build_sha: config.build_sha,
        }
    }
}

impl Drop for FlushGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let _ = flush_to_dir(&self.output_dir, &self.build_sha);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_rotation_rearms_probe_safely_across_threads() {
        static LATCH: ProbeLatch = ProbeLatch::new(0);
        let _ = rotate_and_snapshot("pre");

        let mut threads = Vec::new();
        for _ in 0..8 {
            threads.push(thread::spawn(|| {
                for _ in 0..10_000 {
                    touch(&LATCH, || ProbeKey {
                        file: "src/lib.rs",
                        fn_name: "hot",
                        branch_path: "fn_entry",
                        ast_hash: 99,
                    });
                }
            }));
        }
        for t in threads {
            t.join().unwrap();
        }

        let expected = syntropy_core::compute_probe_id("src/lib.rs", "hot", "fn_entry", 99);
        let snap1 = rotate_and_snapshot("sha1");
        assert!(snap1.active_probe_ids.contains(&expected));

        // After rotation without touching again, probe is absent.
        let snap2 = rotate_and_snapshot("sha1");
        assert!(!snap2.active_probe_ids.contains(&expected));

        // Touching again re-activates under the new epoch.
        touch(&LATCH, || ProbeKey {
            file: "src/lib.rs",
            fn_name: "hot",
            branch_path: "fn_entry",
            ast_hash: 99,
        });
        let snap3 = rotate_and_snapshot("sha1");
        assert!(snap3.active_probe_ids.contains(&expected));
    }
}
