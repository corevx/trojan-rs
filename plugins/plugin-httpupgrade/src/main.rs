#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use trojan_core::ConnMeta;
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

const MAX_HTTP_HDR: usize = 16 * 1024;
const MAX_CONCURRENT_CONNS: usize = 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Deserialize)]
struct HttpUpgradeConfig {
    #[serde(default = "default_listen")]
    listen: String,
    #[serde(default = "default_path")]
    path: String,
    #[serde(default)]
    sock_path: Option<String>,
}

fn default_listen() -> String {
    "127.0.0.1:8080".to_owned()
}

fn default_path() -> String {
    "/upgrade".to_owned()
}

fn is_valid_upgrade_request(hdr_str: &str, expected_path: &str) -> bool {
    let first_line = hdr_str.lines().next().unwrap_or("");
    let req_path = first_line.split_whitespace().nth(1).unwrap_or("");
    let path_ok = req_path.split('?').next() == Some(expected_path);
    if !path_ok {
        return false;
    }

    let mut has_upgrade = false;
    let mut has_connection_upgrade = false;
    for line in hdr_str.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("upgrade") {
            let val_lower = value.to_ascii_lowercase();
            if val_lower.contains("websocket") || val_lower.contains("httpupgrade") {
                has_upgrade = true;
            }
        } else if name.trim().eq_ignore_ascii_case("connection")
            && value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        {
            has_connection_upgrade = true;
        }
    }
    has_upgrade && has_connection_upgrade
}

async fn read_upgrade_header(
    client: &mut TcpStream,
) -> Result<(Vec<u8>, usize), Box<dyn std::error::Error + Send + Sync>> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            return Err("unexpected EOF reading HTTP upgrade header".into());
        }
        if let Some(chunk) = tmp.get(..n) {
            buf.extend_from_slice(chunk);
        }
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HTTP_HDR {
            return Err("HTTP upgrade header too large".into());
        }
    };
    Ok((buf, header_end))
}

async fn handle_upgrade_conn(
    mut client: TcpStream,
    peer: SocketAddr,
    expected_path: String,
    sock_path: PathBuf,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Read HTTP/1.1 upgrade request header up to \r\n\r\n.
    let (buf, header_end) = tokio::time::timeout(HEADER_READ_TIMEOUT, read_upgrade_header(&mut client))
        .await
        .map_err(|_| "HTTP upgrade header read timed out")??;

    let (hdr_bytes, preread) = buf.split_at(header_end);
    let hdr_str = std::str::from_utf8(hdr_bytes)?;
    if !is_valid_upgrade_request(hdr_str, &expected_path) {
        let _ = client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return Err("invalid HTTP upgrade request".into());
    }

    #[cfg(unix)]
    {
        let mut upstream =
            tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::UnixStream::connect(&sock_path))
                .await
                .map_err(|_| "upstream UDS connect timed out")??;
        let meta = ConnMeta {
            peer_addr: peer,
            sni: None,
        };
        meta.write_to(&mut upstream).await?;
        if !preread.is_empty() {
            upstream.write_all(preread).await?;
        }
        upstream.flush().await?;

        client
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: httpupgrade\r\n\r\n",
            )
            .await?;
        client.flush().await?;

        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (peer, preread, sock_path);
        Err("plugin-httpupgrade requires Unix Domain Sockets".into())
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut stdin = BufReader::new(tokio::io::stdin());
    let mut cfg_line = String::new();
    let _ = stdin.read_line(&mut cfg_line).await?;
    let cfg: HttpUpgradeConfig = if cfg_line.trim().is_empty() {
        HttpUpgradeConfig {
            listen: default_listen(),
            path: default_path(),
            sock_path: None,
        }
    } else {
        serde_json::from_str(cfg_line.trim())?
    };

    let sock_path = cfg
        .sock_path
        .or_else(|| std::env::var("TROJAN_PLUGIN_SOCK").ok())
        .ok_or("missing TROJAN_PLUGIN_SOCK")?;
    let sock_path = PathBuf::from(sock_path);
    let listen_addr: SocketAddr = cfg.listen.parse()?;
    let listener = TcpListener::bind(listen_addr).await?;
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let mut join_set = JoinSet::new();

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

    loop {
        while join_set.try_join_next().is_some() {}
        let permit = tokio::select! {
            _ = shut_rx.changed() => break,
            p = conn_sem.clone().acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break,
            },
        };
        tokio::select! {
            _ = shut_rx.changed() => break,
            res = listener.accept() => {
                let Ok((stream, peer)) = res else { break };
                let sock = sock_path.clone();
                let path = cfg.path.clone();
                join_set.spawn(async move {
                    let _permit = permit;
                    let _ = handle_upgrade_conn(stream, peer, path, sock).await;
                });
            }
        }
    }

    let _ = tokio::time::timeout(DRAIN_TIMEOUT, async {
        while join_set.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_upgrade_requests() {
        let req = "GET /upgrade HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: httpupgrade\r\n\r\n";
        assert!(is_valid_upgrade_request(req, "/upgrade"));

        let req_query = "GET /upgrade?foo=bar&v=2 HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive, Upgrade\r\nUpgrade: WebSocket\r\n\r\n";
        assert!(is_valid_upgrade_request(req_query, "/upgrade"));
    }

    #[test]
    fn invalid_upgrade_requests() {
        let wrong_path = "GET /other HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: httpupgrade\r\n\r\n";
        assert!(!is_valid_upgrade_request(wrong_path, "/upgrade"));

        let prefix_path = "GET /upgrade/sub HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: httpupgrade\r\n\r\n";
        assert!(!is_valid_upgrade_request(prefix_path, "/upgrade"));

        let missing_conn = "GET /upgrade HTTP/1.1\r\nUpgrade: httpupgrade\r\n\r\n";
        assert!(!is_valid_upgrade_request(missing_conn, "/upgrade"));

        let bad_conn = "GET /upgrade HTTP/1.1\r\nConnection: keep-alive, not-upgrade\r\nUpgrade: httpupgrade\r\n\r\n";
        assert!(!is_valid_upgrade_request(bad_conn, "/upgrade"));

        let missing_upgrade = "GET /upgrade HTTP/1.1\r\nConnection: Upgrade\r\n\r\n";
        assert!(!is_valid_upgrade_request(missing_upgrade, "/upgrade"));
    }
}
