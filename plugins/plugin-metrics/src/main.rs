#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{RwLock, Semaphore};

const MAX_UDS_LINE_BYTES: u64 = 64 * 1024;
const MAX_HTTP_HDR_BYTES: usize = 16 * 1024;
const MAX_CONCURRENT_SCRAPES: usize = 64;
const MAX_UDS_CONNS: usize = 16;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(5);
const UDS_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Deserialize)]
struct MetricsPluginConfig {
    #[serde(default = "default_listen")]
    listen: String,
    #[serde(default)]
    sock_path: Option<String>,
}

fn default_listen() -> String {
    "127.0.0.1:9090".to_owned()
}

/// Snapshot pushed periodically by `trojan-rs` over the `control-metrics` UDS.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    #[serde(default)]
    pub active_connections: u64,
    #[serde(default)]
    pub bytes_tx: u64,
    #[serde(default)]
    pub bytes_rx: u64,
    #[serde(default)]
    pub fallback_hits: u64,
    #[serde(default)]
    pub reverse_ports: u64,
    #[serde(default)]
    pub reload_version: u64,
}

impl MetricsSnapshot {
    pub fn render_prometheus(&self, last_push_ts: u64) -> String {
        format!(
            "# HELP trojan_rs_active_connections Current active connections.\n\
             # TYPE trojan_rs_active_connections gauge\n\
             trojan_rs_active_connections {}\n\
             # HELP trojan_rs_bytes_tx_total Total transmitted bytes.\n\
             # TYPE trojan_rs_bytes_tx_total counter\n\
             trojan_rs_bytes_tx_total {}\n\
             # HELP trojan_rs_bytes_rx_total Total received bytes.\n\
             # TYPE trojan_rs_bytes_rx_total counter\n\
             trojan_rs_bytes_rx_total {}\n\
             # HELP trojan_rs_fallback_hits_total Total fallback hits.\n\
             # TYPE trojan_rs_fallback_hits_total counter\n\
             trojan_rs_fallback_hits_total {}\n\
             # HELP trojan_rs_reverse_ports Current bound reverse ports.\n\
             # TYPE trojan_rs_reverse_ports gauge\n\
             trojan_rs_reverse_ports {}\n\
             # HELP trojan_rs_reload_version Current policy reload version.\n\
             # TYPE trojan_rs_reload_version counter\n\
             trojan_rs_reload_version {}\n\
             # HELP trojan_rs_metrics_last_push_timestamp_seconds Unix epoch seconds of latest metrics push.\n\
             # TYPE trojan_rs_metrics_last_push_timestamp_seconds gauge\n\
             trojan_rs_metrics_last_push_timestamp_seconds {}\n",
            self.active_connections,
            self.bytes_tx,
            self.bytes_rx,
            self.fallback_hits,
            self.reverse_ports,
            self.reload_version,
            last_push_ts,
        )
    }
}

fn is_metrics_path(req_bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(req_bytes) else {
        return false;
    };
    let Some(first_line) = text.lines().next() else {
        return false;
    };
    let mut parts = first_line.split_whitespace();
    let Some(method) = parts.next() else {
        return false;
    };
    if method != "GET" {
        return false;
    }
    let Some(raw_path) = parts.next() else {
        return false;
    };
    let path = raw_path.split('?').next().unwrap_or(raw_path);
    path == "/metrics"
}

async fn read_http_request_head(stream: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        if let Some(chunk) = tmp.get(..n) {
            buf.extend_from_slice(chunk);
        }
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Some(buf);
        }
        if buf.len() > MAX_HTTP_HDR_BYTES {
            return None;
        }
    }
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: u64,
    out: &mut String,
) -> std::io::Result<bool> {
    out.clear();
    let n = reader.take(max_bytes).read_line(out).await?;
    if n == 0 {
        return Ok(false);
    }
    if out.len() as u64 >= max_bytes && !out.ends_with('\n') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "UDS line exceeded maximum allowed length",
        ));
    }
    Ok(true)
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

#[cfg(unix)]
fn bind_private_uds(
    sock_path: &std::path::Path,
) -> Result<tokio::net::UnixListener, Box<dyn std::error::Error + Send + Sync>> {
    use std::os::unix::fs::PermissionsExt;

    let max_len = max_sun_path_len();
    let path_len = sock_path.as_os_str().as_encoded_bytes().len();
    if path_len > max_len {
        return Err(format!(
            "socket path '{}' exceeds SUN_LEN limit ({path_len} > {max_len} bytes)",
            sock_path.display()
        )
        .into());
    }
    if let Some(parent) = sock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
        let meta = std::fs::symlink_metadata(parent)?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err(format!(
                "socket parent '{}' must be a real directory (not a symlink)",
                parent.display()
            )
            .into());
        }
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    let _ = std::fs::remove_file(sock_path);
    let listener = tokio::net::UnixListener::bind(sock_path)?;
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut stdin = BufReader::new(tokio::io::stdin());
    let mut cfg_line = String::new();
    let _ = stdin.read_line(&mut cfg_line).await?;
    let cfg: MetricsPluginConfig = if cfg_line.trim().is_empty() {
        MetricsPluginConfig {
            listen: default_listen(),
            sock_path: None,
        }
    } else {
        serde_json::from_str(cfg_line.trim())?
    };

    let snapshot = Arc::new(RwLock::new(MetricsSnapshot::default()));
    let last_push_ts = Arc::new(AtomicU64::new(0));
    let listen_addr: SocketAddr = cfg.listen.parse()?;
    let http_listener = TcpListener::bind(listen_addr).await?;
    let scrape_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SCRAPES));

    let (shut_tx, mut shut_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let mut sink = [0u8; 64];
        loop {
            match stdin.read(&mut sink).await {
                Ok(0) | Err(_) => {
                    let _ = shut_tx.send(true);
                    break;
                }
                Ok(_) => {}
            }
        }
    });

    #[cfg(unix)]
    let uds_task: Option<tokio::task::JoinHandle<()>> = if let Some(sock_str) = cfg
        .sock_path
        .or_else(|| std::env::var("TROJAN_PLUGIN_SOCK").ok())
    {
        let sock = PathBuf::from(sock_str);
        let uds = bind_private_uds(&sock)?;
        let uds_sem = Arc::new(Semaphore::new(MAX_UDS_CONNS));
        let snap = Arc::clone(&snapshot);
        let push_ts = Arc::clone(&last_push_ts);
        let mut uds_shut = shut_rx.clone();
        Some(tokio::spawn(async move {
            loop {
                let permit = tokio::select! {
                    _ = uds_shut.changed() => break,
                    p = uds_sem.clone().acquire_owned() => match p {
                        Ok(p) => p,
                        Err(_) => break,
                    },
                };
                tokio::select! {
                    _ = uds_shut.changed() => break,
                    res = uds.accept() => {
                        let Ok((stream, _)) = res else { break };
                        let snap_c = Arc::clone(&snap);
                        let push_ts_c = Arc::clone(&push_ts);
                        tokio::spawn(async move {
                            let _permit = permit;
                            let mut reader = BufReader::new(stream);
                            let mut line = String::new();
                            while let Ok(true) = read_bounded_line(&mut reader, MAX_UDS_LINE_BYTES, &mut line).await {
                                if let Ok(parsed) = serde_json::from_str::<MetricsSnapshot>(&line) {
                                    *snap_c.write().await = parsed;
                                    let now_secs = SystemTime::now()
                                        .duration_since(UNIX_EPOCH)
                                        .unwrap_or_default()
                                        .as_secs();
                                    push_ts_c.store(now_secs, Ordering::Relaxed);
                                }
                            }
                        });
                    }
                }
            }
            let _ = std::fs::remove_file(&sock);
        }))
    } else {
        None
    };

    loop {
        tokio::select! {
            _ = shut_rx.changed() => break,
            res = http_listener.accept() => {
                let Ok((mut stream, _)) = res else { break };
                let Ok(permit) = scrape_sem.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let snap = Arc::clone(&snapshot);
                let push_ts = Arc::clone(&last_push_ts);
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(Some(req_buf)) =
                        tokio::time::timeout(HTTP_IO_TIMEOUT, read_http_request_head(&mut stream))
                            .await
                    else {
                        return;
                    };
                    let resp = if is_metrics_path(&req_buf) {
                        let ts = push_ts.load(Ordering::Relaxed);
                        let body = snap.read().await.render_prometheus(ts);
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    } else {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                    };
                    let _ = tokio::time::timeout(HTTP_IO_TIMEOUT, async {
                        stream.write_all(resp.as_bytes()).await?;
                        stream.flush().await
                    })
                    .await;
                });
            }
        }
    }

    #[cfg(unix)]
    if let Some(handle) = uds_task {
        let _ = tokio::time::timeout(UDS_SHUTDOWN_TIMEOUT, handle).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_path_validation() {
        assert!(is_metrics_path(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n"));
        assert!(is_metrics_path(b"GET /metrics?format=prom HTTP/1.1\r\n\r\n"));
        assert!(!is_metrics_path(b"POST /metrics HTTP/1.1\r\n\r\n"));
        assert!(!is_metrics_path(b"DELETE /metrics HTTP/1.1\r\n\r\n"));
        assert!(!is_metrics_path(b"GET / HTTP/1.1\r\n\r\n"));
        assert!(!is_metrics_path(b"GET /metrics/extra HTTP/1.1\r\n\r\n"));
        assert!(!is_metrics_path(b"GET /healthz HTTP/1.1\r\n\r\n"));
        assert!(!is_metrics_path(b""));
        assert!(!is_metrics_path(&[0xff, 0xfe]));
    }

    #[tokio::test]
    async fn read_bounded_line_enforces_64k_limit() {
        let valid = b"{\"active_connections\":3}\n";
        let mut reader = BufReader::new(valid.as_slice());
        let mut line = String::new();
        assert!(matches!(
            read_bounded_line(&mut reader, MAX_UDS_LINE_BYTES, &mut line).await,
            Ok(true)
        ));

        let oversized = vec![b'x'; 64 * 1024 + 1];
        let mut reader = BufReader::new(oversized.as_slice());
        assert!(read_bounded_line(&mut reader, MAX_UDS_LINE_BYTES, &mut line).await.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bind_private_uds_sets_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir();
        assert!(dir.is_ok());
        if let Ok(dir) = dir {
            let parent = dir.path().join("metricsdir");
            let sock = parent.join("metrics.sock");
            let listener = bind_private_uds(&sock);
            assert!(listener.is_ok());
            if let (Ok(parent_meta), Ok(sock_meta)) =
                (std::fs::metadata(&parent), std::fs::metadata(&sock))
            {
                assert_eq!(parent_meta.permissions().mode() & 0o777, 0o700);
                assert_eq!(sock_meta.permissions().mode() & 0o777, 0o600);
            } else {
                panic!("failed to read metadata");
            }
        }
    }
}
