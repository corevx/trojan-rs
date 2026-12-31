use std::io;
use std::path::{Path, PathBuf};

use crate::PluginError;

pub use trojan_core::{ConnMeta, OutboundDialMeta};

/// Non-secret environment variable carrying the plugin UDS path.
pub const ENV_PLUGIN_SOCK: &str = "TROJAN_PLUGIN_SOCK";
/// Non-secret environment variable carrying the SIP003-Next plugin role.
pub const ENV_PLUGIN_ROLE: &str = "TROJAN_PLUGIN_ROLE";

/// Resolves the default UDS runtime directory:
/// explicit override -> `$XDG_RUNTIME_DIR/trojan-rs` -> `/var/lib/trojan-rs/run`.
pub fn resolve_runtime_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir.to_path_buf();
    }
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("trojan-rs");
    }
    PathBuf::from("/var/lib/trojan-rs/run")
}

/// Creates (if missing) and enforces `0700` permissions on the Unix runtime directory.
#[cfg(unix)]
pub fn ensure_runtime_dir(dir: &Path) -> Result<(), PluginError> {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fs::create_dir_all(dir)?;
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(PluginError::Runtime(format!(
            "runtime dir '{}' must be a real directory",
            dir.display()
        )));
    }
    let mut perms = meta.permissions();
    perms.set_mode(0o700);
    fs::set_permissions(dir, perms)?;
    Ok(())
}

#[cfg(not(unix))]
pub fn ensure_runtime_dir(_dir: &Path) -> Result<(), PluginError> {
    Err(PluginError::UnsupportedPlatform("windows"))
}

#[cfg(unix)]
const fn max_sun_path_len() -> usize {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    {
        103
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    )))]
    {
        107
    }
}

/// Binds a Unix Domain Socket at `path` with mode `0600`, removing any stale socket file first.
#[cfg(unix)]
pub fn bind_plugin_socket(path: &Path) -> Result<tokio::net::UnixListener, PluginError> {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let max_len = max_sun_path_len();
    let path_len = path.as_os_str().as_encoded_bytes().len();
    if path_len > max_len {
        return Err(PluginError::Runtime(format!(
            "socket path '{}' exceeds platform SUN_LEN limit ({path_len} > {max_len} bytes)",
            path.display()
        )));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_runtime_dir(parent)?;
    }
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(PluginError::Io(e)),
    }
    let listener = tokio::net::UnixListener::bind(path)?;
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(0o600);
    fs::set_permissions(path, perms)?;
    Ok(listener)
}

#[cfg(not(unix))]
pub fn bind_plugin_socket(_path: &Path) -> Result<(), PluginError> {
    Err(PluginError::UnsupportedPlatform("windows"))
}
