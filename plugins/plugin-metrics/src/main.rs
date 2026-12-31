#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::RwLock;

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
    pub fn render_prometheus(&self) -> String {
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
             trojan_rs_reload_version {}\n",
            self.active_connections,
            self.bytes_tx,
            self.bytes_rx,
            self.fallback_hits,
            self.reverse_ports,
            self.reload_version,
        )
    }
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
    let listen_addr: SocketAddr = cfg.listen.parse()?;
    let http_listener = TcpListener::bind(listen_addr).await?;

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
    if let Some(sock_str) = cfg
        .sock_path
        .or_else(|| std::env::var("TROJAN_PLUGIN_SOCK").ok())
    {
        let sock = PathBuf::from(sock_str);
        let _ = std::fs::remove_file(&sock);
        let uds = tokio::net::UnixListener::bind(&sock)?;
        let snap = Arc::clone(&snapshot);
        let mut uds_shut = shut_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = uds_shut.changed() => break,
                    res = uds.accept() => {
                        let Ok((stream, _)) = res else { break };
                        let snap_c = Arc::clone(&snap);
                        tokio::spawn(async move {
                            let mut lines = BufReader::new(stream).lines();
                            while let Ok(Some(line)) = lines.next_line().await {
                                if let Ok(parsed) = serde_json::from_str::<MetricsSnapshot>(&line) {
                                    *snap_c.write().await = parsed;
                                }
                            }
                        });
                    }
                }
            }
            let _ = std::fs::remove_file(&sock);
        });
    }

    loop {
        tokio::select! {
            _ = shut_rx.changed() => break,
            res = http_listener.accept() => {
                let Ok((mut stream, _)) = res else { break };
                let snap = Arc::clone(&snapshot);
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 1024];
                    let _ = stream.read(&mut req_buf).await;
                    let body = snap.read().await.render_prometheus();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.flush().await;
                });
            }
        }
    }
    Ok(())
}
