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
const TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const FALLBACK_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Deserialize)]
struct HttpUpgradeConfig {
    #[serde(default = "default_listen")]
    listen: String,
    #[serde(default = "default_path")]
    path: String,
    #[serde(default)]
    sock_path: Option<String>,
    /// Optional origin address (`host:port`) to transparently replay non-upgrade HTTP requests.
    #[serde(default)]
    fallback_addr: Option<String>,
}

fn default_listen() -> String {
    "127.0.0.1:8080".to_owned()
}

fn default_path() -> String {
    "/upgrade".to_owned()
}

fn sanitize_host_sni(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next()?.trim()
    } else {
        trimmed.split(':').next()?.trim()
    };
    if host.is_empty() || host.len() > 255 || host.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    Some(host.to_owned())
}

/// Validates an HTTP/1.1 Upgrade request and returns `Some(optional_sni_host)` when valid.
fn parse_upgrade_request(hdr_str: &str, expected_path: &str) -> Option<Option<String>> {
    let first_line = hdr_str.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?;
    let req_path = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if method != "GET" || version != "HTTP/1.1" {
        return None;
    }
    if req_path.split('?').next() != Some(expected_path) {
        return None;
    }

    let mut has_upgrade = false;
    let mut has_connection_upgrade = false;
    let mut host_sni: Option<String> = None;
    for line in hdr_str.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let key = name.trim();
        if key.eq_ignore_ascii_case("upgrade") {
            if value.split(',').any(|tok| {
                let t = tok.trim();
                t.eq_ignore_ascii_case("websocket") || t.eq_ignore_ascii_case("httpupgrade")
            }) {
                has_upgrade = true;
            }
        } else if key.eq_ignore_ascii_case("connection") {
            if value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
            {
                has_connection_upgrade = true;
            }
        } else if key.eq_ignore_ascii_case("host") && host_sni.is_none() {
            host_sni = sanitize_host_sni(value);
        }
    }
    (has_upgrade && has_connection_upgrade).then_some(host_sni)
}

#[cfg(test)]
fn is_valid_upgrade_request(hdr_str: &str, expected_path: &str) -> bool {
    parse_upgrade_request(hdr_str, expected_path).is_some()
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

async fn copy_bidirectional_idle<A, B>(
    a: &mut A,
    b: &mut B,
    idle_timeout: Duration,
) -> std::io::Result<()>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut a_read, mut a_write) = tokio::io::split(a);
    let (mut b_read, mut b_write) = tokio::io::split(b);
    let mut buf_a = vec![0u8; 16 * 1024];
    let mut buf_b = vec![0u8; 16 * 1024];
    let mut a_to_b_done = false;
    let mut b_to_a_done = false;
    let sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(sleep);

    loop {
        if a_to_b_done && b_to_a_done {
            return Ok(());
        }
        tokio::select! {
            res = a_read.read(&mut buf_a), if !a_to_b_done => {
                match res {
                    Ok(0) => {
                        let _ = b_write.shutdown().await;
                        a_to_b_done = true;
                    }
                    Ok(n) => {
                        sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                        if let Some(chunk) = buf_a.get(..n) {
                            tokio::time::timeout(idle_timeout, b_write.write_all(chunk))
                                .await
                                .map_err(|_| {
                                    std::io::Error::new(
                                        std::io::ErrorKind::TimedOut,
                                        "bidirectional relay write idle timeout",
                                    )
                                })??;
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            res = b_read.read(&mut buf_b), if !b_to_a_done => {
                match res {
                    Ok(0) => {
                        let _ = a_write.shutdown().await;
                        b_to_a_done = true;
                    }
                    Ok(n) => {
                        sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                        if let Some(chunk) = buf_b.get(..n) {
                            tokio::time::timeout(idle_timeout, a_write.write_all(chunk))
                                .await
                                .map_err(|_| {
                                    std::io::Error::new(
                                        std::io::ErrorKind::TimedOut,
                                        "bidirectional relay write idle timeout",
                                    )
                                })??;
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            () = &mut sleep => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "bidirectional relay idle timeout",
                ));
            }
        }
    }
}

async fn handle_upgrade_conn(
    mut client: TcpStream,
    peer: SocketAddr,
    expected_path: String,
    sock_path: PathBuf,
    fallback_addr: Option<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Read HTTP/1.1 upgrade request header up to \r\n\r\n.
    let (buf, header_end) = tokio::time::timeout(HEADER_READ_TIMEOUT, read_upgrade_header(&mut client))
        .await
        .map_err(|_| "HTTP upgrade header read timed out")??;

    let (hdr_bytes, preread) = buf.split_at(header_end);
    // Non-UTF-8 headers cleanly fall through to fallback replay rather than dropping.
    let host_sni_opt = std::str::from_utf8(hdr_bytes)
        .ok()
        .and_then(|hdr_str| parse_upgrade_request(hdr_str, &expected_path));
    let Some(host_sni) = host_sni_opt else {
        if let Some(ref addr) = fallback_addr {
            let mut origin = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
                .await
                .map_err(|_| "fallback origin connect timed out")??;
            origin.write_all(&buf).await?;
            origin.flush().await?;
            let _ = copy_bidirectional_idle(&mut client, &mut origin, FALLBACK_IDLE_TIMEOUT).await;
            return Ok(());
        }
        let _ = client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return Err("invalid HTTP upgrade request".into());
    };

    #[cfg(unix)]
    {
        let mut upstream =
            tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::UnixStream::connect(&sock_path))
                .await
                .map_err(|_| "upstream UDS connect timed out")??;
        let meta = ConnMeta {
            peer_addr: peer,
            sni: host_sni,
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

        let _ = copy_bidirectional_idle(&mut client, &mut upstream, TUNNEL_IDLE_TIMEOUT).await;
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
            fallback_addr: None,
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
                let fallback = cfg.fallback_addr.clone();
                join_set.spawn(async move {
                    let _permit = permit;
                    let _ = handle_upgrade_conn(stream, peer, path, sock, fallback).await;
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

        let post_method = "POST /upgrade HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: httpupgrade\r\n\r\n";
        assert!(!is_valid_upgrade_request(post_method, "/upgrade"));

        let http10 = "GET /upgrade HTTP/1.0\r\nConnection: Upgrade\r\nUpgrade: httpupgrade\r\n\r\n";
        assert!(!is_valid_upgrade_request(http10, "/upgrade"));

        let substr_upgrade = "GET /upgrade HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: not-websocket-v2\r\n\r\n";
        assert!(!is_valid_upgrade_request(substr_upgrade, "/upgrade"));
    }

    #[test]
    fn parse_upgrade_extracts_host_sni() {
        let req = "GET /upgrade HTTP/1.1\r\nHost: edge.example.com:8443\r\nConnection: Upgrade\r\nUpgrade: httpupgrade\r\n\r\n";
        assert_eq!(
            parse_upgrade_request(req, "/upgrade"),
            Some(Some("edge.example.com".to_owned()))
        );
    }
}
