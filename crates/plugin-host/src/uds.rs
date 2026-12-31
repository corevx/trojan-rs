use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::PluginError;

/// Non-secret environment variable carrying the plugin UDS path.
pub const ENV_PLUGIN_SOCK: &str = "TROJAN_PLUGIN_SOCK";
/// Non-secret environment variable carrying the SIP003-Next plugin role.
pub const ENV_PLUGIN_ROLE: &str = "TROJAN_PLUGIN_ROLE";

const CONN_META_MAGIC: &[u8; 4] = b"TRPM";
const CONN_META_VERSION: u8 = 1;
const MAX_SNI_LEN: usize = 255;

/// Connection metadata prepended by `inbound-transport` plugins on each UDS stream
/// so `trojan-rs` preserves real client IP (`IpQuotaTracker` / audit logs) and SNI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnMeta {
    pub peer_addr: SocketAddr,
    pub sni: Option<String>,
}

impl ConnMeta {
    /// Encodes metadata using a compact fixed TLV header:
    /// `MAGIC(4) | VER(1) | IP_FAMILY(1: 4|6) | IP(4|16) | PORT(2 BE) | SNI_LEN(1) | SNI(...)`
    pub fn encode(&self) -> Result<Vec<u8>, PluginError> {
        let sni_bytes = self.sni.as_deref().unwrap_or("").as_bytes();
        if sni_bytes.len() > MAX_SNI_LEN {
            return Err(PluginError::Protocol(format!(
                "sni exceeds {MAX_SNI_LEN} bytes"
            )));
        }
        let sni_len = u8::try_from(sni_bytes.len())
            .map_err(|_| PluginError::Protocol("sni length overflow".to_owned()))?;
        let mut out = Vec::with_capacity(4 + 1 + 1 + 16 + 2 + 1 + sni_bytes.len());
        out.extend_from_slice(CONN_META_MAGIC);
        out.push(CONN_META_VERSION);
        match self.peer_addr.ip() {
            IpAddr::V4(v4) => {
                out.push(4);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(6);
                out.extend_from_slice(&v6.octets());
            }
        }
        out.extend_from_slice(&self.peer_addr.port().to_be_bytes());
        out.push(sni_len);
        out.extend_from_slice(sni_bytes);
        Ok(out)
    }

    pub async fn write_to<W: AsyncWrite + Unpin>(&self, w: &mut W) -> Result<(), PluginError> {
        let encoded = self.encode()?;
        w.write_all(&encoded).await?;
        Ok(())
    }

    pub async fn read_from<R: AsyncRead + Unpin>(r: &mut R) -> Result<Self, PluginError> {
        let mut prefix = [0u8; 6];
        r.read_exact(&mut prefix).await?;
        if prefix.get(..4) != Some(CONN_META_MAGIC.as_slice()) {
            return Err(PluginError::Protocol("invalid ConnMeta magic".to_owned()));
        }
        let ver = prefix.get(4).copied().unwrap_or(0);
        if ver != CONN_META_VERSION {
            return Err(PluginError::Protocol(format!(
                "unsupported ConnMeta version {ver}"
            )));
        }
        let family = prefix.get(5).copied().unwrap_or(0);
        let ip = match family {
            4 => {
                let mut octets = [0u8; 4];
                r.read_exact(&mut octets).await?;
                IpAddr::V4(Ipv4Addr::from(octets))
            }
            6 => {
                let mut octets = [0u8; 16];
                r.read_exact(&mut octets).await?;
                IpAddr::V6(Ipv6Addr::from(octets))
            }
            other => {
                return Err(PluginError::Protocol(format!(
                    "invalid ConnMeta IP family {other}"
                )));
            }
        };
        let mut tail = [0u8; 3];
        r.read_exact(&mut tail).await?;
        let port = u16::from_be_bytes([
            tail.first().copied().unwrap_or(0),
            tail.get(1).copied().unwrap_or(0),
        ]);
        let sni_len = usize::from(tail.get(2).copied().unwrap_or(0));
        let sni = if sni_len == 0 {
            None
        } else {
            let mut sni_buf = vec![0u8; sni_len];
            r.read_exact(&mut sni_buf).await?;
            Some(
                String::from_utf8(sni_buf)
                    .map_err(|_| PluginError::Protocol("invalid UTF-8 in ConnMeta SNI".to_owned()))?,
            )
        };
        Ok(Self {
            peer_addr: SocketAddr::new(ip, port),
            sni,
        })
    }
}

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

/// Binds a Unix Domain Socket at `path` with mode `0600`, removing any stale socket file first.
#[cfg(unix)]
pub fn bind_plugin_socket(path: &Path) -> Result<tokio::net::UnixListener, PluginError> {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = path.parent() {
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
