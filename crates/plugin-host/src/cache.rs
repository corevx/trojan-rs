use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::PluginError;
use crate::manifest::{MAX_PLUGIN_BINARY_BYTES, validate_safe_segment};
use crate::verify::verify_sha256;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_tmp_path(parent: &Path, prefix: &str) -> PathBuf {
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".{prefix}.tmp.{}.{seq}", std::process::id()))
}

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

const SYNC_LOCK_POLL_INTERVAL: Duration = Duration::from_millis(200);
const SYNC_LOCK_MAX_WAIT: Duration = Duration::from_secs(10);

#[derive(Debug, Serialize, Deserialize)]
struct SyncLockPayload {
    pid: u32,
    ts: u64,
}

/// Cross-process exclusive lock guard backed by OS `flock` on `<cache-dir>/.sync.lock`.
///
/// Releasing the lock happens automatically when `_file` is dropped or the process exits,
/// eliminating stale-lock TOCTOU races and accidental unlink of another holder's lock file.
pub struct SyncLock {
    _file: File,
}

impl SyncLock {
    pub fn acquire(cache_dir: &Path) -> Result<Self, PluginError> {
        Self::acquire_with_options(cache_dir, SYNC_LOCK_MAX_WAIT, SYNC_LOCK_POLL_INTERVAL)
    }

    fn acquire_with_options(
        cache_dir: &Path,
        max_wait: Duration,
        poll_interval: Duration,
    ) -> Result<Self, PluginError> {
        fs::create_dir_all(cache_dir)?;
        let path = cache_dir.join(".sync.lock");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;
        let start = Instant::now();

        loop {
            match file.try_lock() {
                Ok(()) => {
                    let ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let payload = SyncLockPayload {
                        pid: std::process::id(),
                        ts,
                    };
                    if let Ok(bytes) = serde_json::to_vec(&payload) {
                        let _ = file.set_len(0);
                        let _ = io::Seek::rewind(&mut file);
                        let _ = file.write_all(&bytes);
                        let _ = file.sync_all();
                    }
                    return Ok(Self { _file: file });
                }
                Err(TryLockError::WouldBlock) => {
                    let elapsed = start.elapsed();
                    if elapsed >= max_wait {
                        return Err(PluginError::CacheLocked(path));
                    }
                    let sleep_for = poll_interval.min(max_wait.saturating_sub(elapsed));
                    std::thread::sleep(sleep_for);
                }
                Err(TryLockError::Error(e)) => return Err(PluginError::Io(e)),
            }
        }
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

    /// Validates `name`, `version`, and `target` segments against traversal before building the path.
    pub fn checked_binary_path(
        &self,
        name: &str,
        version: &str,
        target: &str,
    ) -> Result<PathBuf, PluginError> {
        validate_safe_segment(name, "plugin name")?;
        validate_safe_segment(version, "plugin version")?;
        validate_safe_segment(target, "target triple")?;
        Ok(self.binary_path(name, version, target))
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
        let tmp = unique_tmp_path(&self.root, "manifest.lock");
        write_all_sync(&tmp, &bytes)?;
        fs::rename(&tmp, self.lock_path())?;
        Ok(())
    }

    /// Returns `Ok(true)` if the cached binary exists and matches `expected_sha256`.
    /// Streams in 64 KiB chunks to avoid loading the entire binary into memory.
    pub fn verify_cached(
        &self,
        name: &str,
        version: &str,
        target: &str,
        expected_sha256: &str,
    ) -> Result<bool, PluginError> {
        let path = self.checked_binary_path(name, version, target)?;
        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(PluginError::Io(e)),
        };
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if let Some(chunk) = buf.get(..n) {
                hasher.update(chunk);
            }
        }
        let actual = hex::encode(hasher.finalize());
        let expected = expected_sha256.trim().to_ascii_lowercase();
        let eq = actual.as_bytes().ct_eq(expected.as_bytes());
        if !bool::from(eq) {
            return Err(PluginError::ChecksumMismatch {
                name: name.to_owned(),
                expected,
                actual,
            });
        }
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
        let dest = self.checked_binary_path(name, version, target)?;
        let Some(parent) = dest.parent() else {
            return Err(PluginError::Runtime(format!(
                "invalid cache path: {}",
                dest.display()
            )));
        };
        fs::create_dir_all(parent)?;
        let tmp = unique_tmp_path(parent, "plugin.bin");
        write_all_sync(&tmp, bytes)?;
        set_executable(&tmp)?;
        fs::rename(&tmp, &dest)?;
        Ok(dest)
    }

    /// Streams from `reader` into a temp file while computing SHA-256, enforcing
    /// `MAX_PLUGIN_BINARY_BYTES`, setting `0755` on Unix, and atomically renaming into place.
    pub fn write_reader_atomic<R: io::Read>(
        &self,
        name: &str,
        version: &str,
        target: &str,
        expected_sha256: &str,
        reader: &mut R,
    ) -> Result<PathBuf, PluginError> {
        self.write_reader_atomic_with_limit(
            name,
            version,
            target,
            expected_sha256,
            MAX_PLUGIN_BINARY_BYTES,
            None,
            reader,
        )
    }

    /// Bounded variant of [`Self::write_reader_atomic`] that aborts and removes the temp file
    /// as soon as more than `max_bytes` are read or if `expected_size` does not match at EOF.
    #[allow(clippy::too_many_arguments)]
    pub fn write_reader_atomic_with_limit<R: io::Read>(
        &self,
        name: &str,
        version: &str,
        target: &str,
        expected_sha256: &str,
        max_bytes: u64,
        expected_size: Option<u64>,
        reader: &mut R,
    ) -> Result<PathBuf, PluginError> {
        let dest = self.checked_binary_path(name, version, target)?;
        let Some(parent) = dest.parent() else {
            return Err(PluginError::Runtime(format!(
                "invalid cache path: {}",
                dest.display()
            )));
        };
        fs::create_dir_all(parent)?;
        let tmp = unique_tmp_path(parent, "plugin.bin");

        let mut file = File::create(&tmp)?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total_read = 0u64;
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
            total_read = total_read.saturating_add(n as u64);
            if total_read > max_bytes {
                let _ = fs::remove_file(&tmp);
                return Err(PluginError::Runtime(format!(
                    "plugin '{name}' download exceeded maximum allowed size ({max_bytes} bytes)"
                )));
            }
            if let Some(chunk) = buf.get(..n) {
                hasher.update(chunk);
                if let Err(e) = file.write_all(chunk) {
                    let _ = fs::remove_file(&tmp);
                    return Err(PluginError::Io(e));
                }
            }
        }
        if let Some(want) = expected_size
            && total_read != want
        {
            let _ = fs::remove_file(&tmp);
            return Err(PluginError::Runtime(format!(
                "plugin '{name}' size mismatch: expected {want} bytes, got {total_read} bytes"
            )));
        }
        if let Err(e) = file.sync_all() {
            let _ = fs::remove_file(&tmp);
            return Err(PluginError::Io(e));
        }
        drop(file);

        let actual = hex::encode(hasher.finalize());
        let expected = expected_sha256.trim().to_ascii_lowercase();
        let eq = actual.as_bytes().ct_eq(expected.as_bytes());
        if !bool::from(eq) {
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
        let _lock = self.acquire_sync_lock()?;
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
    fn sync_lock_uses_flock_and_writes_json_payload() {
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
        );
        assert!(matches!(err, Err(PluginError::CacheLocked(_))));
        drop(lock);

        // Once released, an existing lock file (even with stale mtime) is immediately re-acquirable.
        let stale_file = File::open(&lock_path).unwrap_or_else(|e| panic!("{e}"));
        let stale_time = SystemTime::now() - Duration::from_secs(650);
        stale_file
            .set_modified(stale_time)
            .unwrap_or_else(|e| panic!("{e}"));
        drop(stale_file);

        let recovered = SyncLock::acquire_with_options(
            dir.path(),
            Duration::from_millis(60),
            Duration::from_millis(20),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let raw2 = fs::read(&lock_path).unwrap_or_else(|e| panic!("{e}"));
        let payload2: SyncLockPayload =
            serde_json::from_slice(&raw2).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(payload2.pid, std::process::id());
        drop(recovered);
    }

    #[test]
    fn write_reader_atomic_enforces_size_limit_and_cleans_tmp() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let cache = PluginCache::new(dir.path().to_path_buf());
        let data = vec![b'A'; 2048];
        let digest = crate::verify::sha256_hex(&data);
        let mut cursor = io::Cursor::new(&data);

        let res = cache.write_reader_atomic_with_limit(
            "plugin-test",
            "0.1.0",
            "x86_64-unknown-linux-musl",
            &digest,
            1024,
            None,
            &mut cursor,
        );
        assert!(res.is_err());
        let parent = dir
            .path()
            .join("plugin-test")
            .join("0.1.0")
            .join("x86_64-unknown-linux-musl");
        let leftovers: Vec<_> = fs::read_dir(&parent)
            .unwrap_or_else(|e| panic!("{e}"))
            .filter_map(Result::ok)
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn checked_binary_path_rejects_traversal() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let cache = PluginCache::new(dir.path().to_path_buf());
        assert!(
            cache
                .checked_binary_path("../evil", "0.1.0", "x86_64-unknown-linux-musl")
                .is_err()
        );
        assert!(
            cache
                .checked_binary_path("plugin-ok", "..", "x86_64-unknown-linux-musl")
                .is_err()
        );
    }

    #[test]
    fn unique_tmp_paths_never_collide() {
        let p = Path::new("/tmp");
        let a = unique_tmp_path(p, "plugin.bin");
        let b = unique_tmp_path(p, "plugin.bin");
        assert_ne!(a, b);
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
