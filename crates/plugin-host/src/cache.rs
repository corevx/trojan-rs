use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::PluginError;
use crate::verify::verify_sha256;

/// Lockfile metadata persisted at `<cache-dir>/manifest.lock.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestLock {
    pub manifest_epoch: u64,
    #[serde(default)]
    pub installed: BTreeMap<String, InstalledPlugin>,
}

/// Record of an installed plugin binary verified in the local immutable cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledPlugin {
    pub name: String,
    pub version: String,
    pub target: String,
    pub sha256: String,
}

const SYNC_LOCK_STALE_SECS: u64 = 600;
const SYNC_LOCK_POLL_INTERVAL: Duration = Duration::from_millis(200);
const SYNC_LOCK_MAX_WAIT: Duration = Duration::from_secs(10);

#[derive(Debug, Serialize, Deserialize)]
struct SyncLockPayload {
    pid: u32,
    ts: u64,
}

/// Cross-process exclusive lock guard backed by `<cache-dir>/.sync.lock`.
pub struct SyncLock {
    path: PathBuf,
}

impl SyncLock {
    pub fn acquire(cache_dir: &Path) -> Result<Self, PluginError> {
        Self::acquire_with_options(
            cache_dir,
            SYNC_LOCK_MAX_WAIT,
            SYNC_LOCK_POLL_INTERVAL,
            Duration::from_secs(SYNC_LOCK_STALE_SECS),
        )
    }

    fn acquire_with_options(
        cache_dir: &Path,
        max_wait: Duration,
        poll_interval: Duration,
        stale_after: Duration,
    ) -> Result<Self, PluginError> {
        fs::create_dir_all(cache_dir)?;
        let path = cache_dir.join(".sync.lock");
        let start = Instant::now();
        let mut stale_retries = 0u32;

        loop {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut file) => {
                    let ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let payload = SyncLockPayload {
                        pid: std::process::id(),
                        ts,
                    };
                    if let Ok(bytes) = serde_json::to_vec(&payload) {
                        let _ = file.write_all(&bytes);
                        let _ = file.sync_all();
                    }
                    return Ok(Self { path });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    if is_lock_stale(&path, stale_after) && stale_retries < 8 {
                        stale_retries += 1;
                        match fs::remove_file(&path) {
                            Ok(()) => continue,
                            Err(rm_err) if rm_err.kind() == io::ErrorKind::NotFound => continue,
                            Err(rm_err) => return Err(PluginError::Io(rm_err)),
                        }
                    }
                    let elapsed = start.elapsed();
                    if elapsed >= max_wait {
                        return Err(PluginError::CacheLocked(path));
                    }
                    let sleep_for = poll_interval.min(max_wait.saturating_sub(elapsed));
                    std::thread::sleep(sleep_for);
                }
                Err(e) => return Err(PluginError::Io(e)),
            }
        }
    }
}

fn is_lock_stale(path: &Path, stale_after: Duration) -> bool {
    if let Ok(meta) = fs::metadata(path)
        && let Ok(modified) = meta.modified()
        && let Ok(age) = SystemTime::now().duration_since(modified)
        && age > stale_after
    {
        return true;
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(bytes) = fs::read(path)
            && let Ok(payload) = serde_json::from_slice::<SyncLockPayload>(&bytes)
            && !Path::new(&format!("/proc/{}", payload.pid)).exists()
        {
            return true;
        }
    }

    false
}

impl Drop for SyncLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Immutable local cache layout:
/// `<root>/<name>/<version>/<target-triple>/plugin.bin`
/// `<root>/manifest.lock.json`
#[derive(Debug, Clone)]
pub struct PluginCache {
    root: PathBuf,
}

impl PluginCache {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn binary_path(&self, name: &str, version: &str, target: &str) -> PathBuf {
        self.root
            .join(name)
            .join(version)
            .join(target)
            .join("plugin.bin")
    }

    pub fn lock_path(&self) -> PathBuf {
        self.root.join("manifest.lock.json")
    }

    pub fn acquire_sync_lock(&self) -> Result<SyncLock, PluginError> {
        SyncLock::acquire(&self.root)
    }

    pub fn read_lock(&self) -> Result<Option<ManifestLock>, PluginError> {
        let path = self.lock_path();
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(PluginError::Io(e)),
        }
    }

    pub fn write_lock(&self, lock: &ManifestLock) -> Result<(), PluginError> {
        fs::create_dir_all(&self.root)?;
        let bytes = serde_json::to_vec_pretty(lock)?;
        let tmp = self
            .root
            .join(format!(".manifest.lock.tmp.{}", std::process::id()));
        write_all_sync(&tmp, &bytes)?;
        fs::rename(&tmp, self.lock_path())?;
        Ok(())
    }

    /// Returns `Ok(true)` if the cached binary exists and matches `expected_sha256`.
    pub fn verify_cached(
        &self,
        name: &str,
        version: &str,
        target: &str,
        expected_sha256: &str,
    ) -> Result<bool, PluginError> {
        let path = self.binary_path(name, version, target);
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(PluginError::Io(e)),
        };
        verify_sha256(name, &bytes, expected_sha256)?;
        Ok(true)
    }

    /// Atomically verifies and persists `bytes` as `<root>/<name>/<version>/<target>/plugin.bin`.
    pub fn write_binary_atomic(
        &self,
        name: &str,
        version: &str,
        target: &str,
        expected_sha256: &str,
        bytes: &[u8],
    ) -> Result<PathBuf, PluginError> {
        verify_sha256(name, bytes, expected_sha256)?;
        let dest = self.binary_path(name, version, target);
        let Some(parent) = dest.parent() else {
            return Err(PluginError::Runtime(format!(
                "invalid cache path: {}",
                dest.display()
            )));
        };
        fs::create_dir_all(parent)?;
        let tmp = parent.join(format!(".plugin.bin.tmp.{}", std::process::id()));
        write_all_sync(&tmp, bytes)?;
        set_executable(&tmp)?;
        fs::rename(&tmp, &dest)?;
        Ok(dest)
    }

    /// Streams from `reader` into a temp file while computing SHA-256, verifies digest,
    /// sets `0755` on Unix, and atomically renames into place.
    pub fn write_reader_atomic<R: io::Read>(
        &self,
        name: &str,
        version: &str,
        target: &str,
        expected_sha256: &str,
        reader: &mut R,
    ) -> Result<PathBuf, PluginError> {
        let dest = self.binary_path(name, version, target);
        let Some(parent) = dest.parent() else {
            return Err(PluginError::Runtime(format!(
                "invalid cache path: {}",
                dest.display()
            )));
        };
        fs::create_dir_all(parent)?;
        let tmp = parent.join(format!(".plugin.bin.tmp.{}", std::process::id()));

        let mut file = File::create(&tmp)?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = match reader.read(&mut buf) {
                Ok(n) => n,
                Err(e) => {
                    let _ = fs::remove_file(&tmp);
                    return Err(PluginError::Io(e));
                }
            };
            if n == 0 {
                break;
            }
            if let Some(chunk) = buf.get(..n) {
                hasher.update(chunk);
                if let Err(e) = file.write_all(chunk) {
                    let _ = fs::remove_file(&tmp);
                    return Err(PluginError::Io(e));
                }
            }
        }
        if let Err(e) = file.sync_all() {
            let _ = fs::remove_file(&tmp);
            return Err(PluginError::Io(e));
        }
        drop(file);

        let actual = hex::encode(hasher.finalize());
        let expected = expected_sha256.trim().to_ascii_lowercase();
        if actual != expected {
            let _ = fs::remove_file(&tmp);
            return Err(PluginError::ChecksumMismatch {
                name: name.to_owned(),
                expected,
                actual,
            });
        }

        if let Err(e) = set_executable(&tmp) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = fs::rename(&tmp, &dest) {
            let _ = fs::remove_file(&tmp);
            return Err(PluginError::Io(e));
        }
        Ok(dest)
    }

    /// Removes cached plugin directories not listed in `manifest.lock.json`.
    pub fn clean_unused(&self) -> Result<usize, PluginError> {
        let lock = self.read_lock()?.unwrap_or_default();
        let entries = match fs::read_dir(&self.root) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(PluginError::Io(e)),
        };

        let mut removed = 0usize;
        for entry_res in entries {
            let entry = entry_res?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let installed_ver = lock.installed.get(name).map(|p| p.version.as_str());
            match installed_ver {
                None => {
                    fs::remove_dir_all(&path)?;
                    removed += 1;
                }
                Some(keep_ver) => {
                    for ver_res in fs::read_dir(&path)? {
                        let ver_entry = ver_res?;
                        let ver_path = ver_entry.path();
                        if !ver_path.is_dir() {
                            continue;
                        }
                        if ver_path.file_name().and_then(|s| s.to_str()) != Some(keep_ver) {
                            fs::remove_dir_all(&ver_path)?;
                            removed += 1;
                        }
                    }
                }
            }
        }
        Ok(removed)
    }
}

fn write_all_sync(path: &Path, bytes: &[u8]) -> Result<(), PluginError> {
    let mut file = File::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn set_executable(path: &Path) -> Result<(), PluginError> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> Result<(), PluginError> {
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn find_best_mount<'a>(mounts: &'a str, bin_path: &Path) -> Option<(&'a str, &'a str)> {
    let mut best: Option<(&str, &str, usize)> = None;
    for line in mounts.lines() {
        let mut cols = line.split_whitespace();
        let _dev = cols.next();
        let (Some(mount_point), _fstype, Some(opts)) = (cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        let mp_path = Path::new(mount_point);
        if bin_path.starts_with(mp_path) {
            let depth = mp_path.components().count();
            if best.is_none_or(|(_, _, prev_depth)| depth > prev_depth) {
                best = Some((mount_point, opts, depth));
            }
        }
    }
    best.map(|(mp, opts, _)| (mp, opts))
}

/// Formats an actionable error message when executing a cached plugin binary fails
/// (including `noexec` mount detection hint on `EACCES`).
pub fn diagnose_spawn_error(err: &io::Error, bin_path: &Path) -> String {
    if err.kind() == io::ErrorKind::PermissionDenied {
        #[cfg(target_os = "linux")]
        {
            if let Ok(mounts) = fs::read_to_string("/proc/mounts")
                && let Some((mp, opts)) = find_best_mount(&mounts, bin_path)
                && opts.split(',').any(|o| o == "noexec")
            {
                return format!(
                    "failed to execute '{}' (permission denied): filesystem '{}' is mounted with 'noexec'; relocate plugins cache_dir to an executable partition",
                    bin_path.display(),
                    mp
                );
            }
        }
        return format!(
            "failed to execute '{}' (permission denied): check file mode 0755 and whether cache_dir is mounted with 'noexec'",
            bin_path.display()
        );
    }
    format!("failed to execute '{}': {err}", bin_path.display())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_lock_writes_json_payload_and_recovers_stale_mtime() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let lock_path = dir.path().join(".sync.lock");

        // Acquire writes valid JSON with pid and ts.
        let lock = SyncLock::acquire(dir.path()).unwrap_or_else(|e| panic!("{e}"));
        let raw = fs::read(&lock_path).unwrap_or_else(|e| panic!("{e}"));
        let payload: SyncLockPayload =
            serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(payload.pid, std::process::id());
        assert!(payload.ts > 0);

        // Live lock holder causes CacheLocked after short backoff timeout.
        let err = SyncLock::acquire_with_options(
            dir.path(),
            Duration::from_millis(60),
            Duration::from_millis(20),
            Duration::from_secs(600),
        );
        assert!(matches!(err, Err(PluginError::CacheLocked(_))));
        drop(lock);

        // Simulate stale lock file older than 600s.
        let stale_file = File::create(&lock_path).unwrap_or_else(|e| panic!("{e}"));
        let stale_time = SystemTime::now() - Duration::from_secs(650);
        stale_file
            .set_modified(stale_time)
            .unwrap_or_else(|e| panic!("{e}"));
        drop(stale_file);

        let recovered = SyncLock::acquire_with_options(
            dir.path(),
            Duration::from_millis(60),
            Duration::from_millis(20),
            Duration::from_secs(600),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let raw2 = fs::read(&lock_path).unwrap_or_else(|e| panic!("{e}"));
        let payload2: SyncLockPayload =
            serde_json::from_slice(&raw2).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(payload2.pid, std::process::id());
        drop(recovered);
    }

    #[test]
    fn mount_point_boundary_and_longest_component_matching() {
        let mounts = "\
/dev/sda1 / ext4 rw,relatime 0 0
tmpfs /tmp tmpfs rw,nosuid,nodev,noexec 0 0
/dev/sdb1 /tmp/exec ext4 rw,exec 0 0
";
        // Boundary check: /tmp2 must NOT match /tmp; should fall back to /.
        assert_eq!(
            find_best_mount(mounts, Path::new("/tmp2/plugin.bin")),
            Some(("/", "rw,relatime"))
        );
        // Exact prefix match on /tmp picks noexec mount.
        assert_eq!(
            find_best_mount(mounts, Path::new("/tmp/plugin.bin")),
            Some(("/tmp", "rw,nosuid,nodev,noexec"))
        );
        // Nested mount /tmp/exec wins over /tmp by component count.
        assert_eq!(
            find_best_mount(mounts, Path::new("/tmp/exec/sub/plugin.bin")),
            Some(("/tmp/exec", "rw,exec"))
        );
        // /tmp/exec2 must NOT match /tmp/exec; should match /tmp.
        assert_eq!(
            find_best_mount(mounts, Path::new("/tmp/exec2/plugin.bin")),
            Some(("/tmp", "rw,nosuid,nodev,noexec"))
        );
    }
}
