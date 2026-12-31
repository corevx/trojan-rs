#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::SocketAddr;
use std::path::PathBuf;

use plugin_host::ConnMeta;
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const MAX_HTTP_HDR: usize = 16 * 1024;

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

async fn handle_upgrade_conn(
    mut client: TcpStream,
    peer: SocketAddr,
    expected_path: String,
    sock_path: PathBuf,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Read HTTP/1.1 upgrade request header up to \r\n\r\n.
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

    let (hdr_bytes, preread) = buf.split_at(header_end);
    let hdr_str = std::str::from_utf8(hdr_bytes)?;
    let first_line = hdr_str.lines().next().unwrap_or("");
    let req_path = first_line.split_whitespace().nth(1).unwrap_or("");
    let has_upgrade = hdr_str
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("upgrade:") && l.to_ascii_lowercase().contains("websocket"))
        || hdr_str
            .lines()
            .any(|l| l.to_ascii_lowercase().starts_with("upgrade:") && l.to_ascii_lowercase().contains("httpupgrade"));

    if req_path != expected_path || !has_upgrade {
        let _ = client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return Err("invalid HTTP upgrade request".into());
    }

    #[cfg(unix)]
    {
        let mut upstream = tokio::net::UnixStream::connect(&sock_path).await?;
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
        tokio::select! {
            _ = shut_rx.changed() => break,
            res = listener.accept() => {
                let Ok((stream, peer)) = res else { break };
                let sock = sock_path.clone();
                let path = cfg.path.clone();
                tokio::spawn(async move {
                    let _ = handle_upgrade_conn(stream, peer, path, sock).await;
                });
            }
        }
    }
    Ok(())
}
