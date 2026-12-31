#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use trojan_proto::{Address, Command, TargetAddr};

const MAX_CONCURRENT_CONNS: usize = 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Deserialize)]
struct Socks5Config {
    #[serde(default = "default_listen")]
    listen: String,
    #[serde(default)]
    sock_path: Option<String>,
}

fn default_listen() -> String {
    "127.0.0.1:1080".to_owned()
}

async fn socks5_handshake(
    client: &mut TcpStream,
) -> Result<TargetAddr, Box<dyn std::error::Error + Send + Sync>> {
    // 1. Greeting: VER(0x05) NMETHODS METHODS...
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr).await?;
    let [ver, nmethods] = hdr;
    if ver != 0x05 {
        return Err("unsupported SOCKS version".into());
    }
    let mut methods = vec![0u8; usize::from(nmethods)];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        let _ = client.write_all(&[0x05, 0xFF]).await;
        let _ = client.flush().await;
        return Err("client does not offer SOCKS5 NO AUTH (0x00)".into());
    }
    // Reply: NO AUTH (0x00)
    client.write_all(&[0x05, 0x00]).await?;
    client.flush().await?;

    // 2. Request: VER(0x05) CMD(0x01=CONNECT) RSV(0x00) ATYP ADDR PORT
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    let [rver, cmd, _rsv, atyp] = req;
    if rver != 0x05 || cmd != 0x01 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err("only SOCKS5 CONNECT is supported".into());
    }

    let addr = match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            client.read_exact(&mut b).await?;
            Address::Ipv4(std::net::Ipv4Addr::from(b))
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let [dlen] = len;
            if dlen == 0 {
                let _ = client
                    .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Err("empty SOCKS5 domain name".into());
            }
            let mut dom = vec![0u8; usize::from(dlen)];
            client.read_exact(&mut dom).await?;
            Address::Domain(String::from_utf8(dom)?)
        }
        0x04 => {
            let mut b = [0u8; 16];
            client.read_exact(&mut b).await?;
            Address::Ipv6(std::net::Ipv6Addr::from(b))
        }
        _ => {
            let _ = client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err("unsupported SOCKS5 ATYP".into());
        }
    };
    let mut port_buf = [0u8; 2];
    client.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);
    Ok(TargetAddr { addr, port })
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

/// Minimal SOCKS5 CONNECT handler forwarding target + stream as Trojan tail over UDS.
async fn handle_socks5_conn(
    mut client: TcpStream,
    sock_path: PathBuf,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let target = tokio::time::timeout(HANDSHAKE_TIMEOUT, socks5_handshake(&mut client))
        .await
        .map_err(|_| "SOCKS5 handshake timed out")??;

    // 3. Connect to trojan-rs local-inbound UDS and send Trojan tail header.
    #[cfg(unix)]
    {
        let mut upstream =
            tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::UnixStream::connect(&sock_path))
                .await
                .map_err(|_| "upstream UDS connect timed out")??;
        let mut tail = Vec::with_capacity(32);
        tail.push(Command::Connect as u8);
        match &target.addr {
            Address::Ipv4(v4) => {
                tail.push(0x01);
                tail.extend_from_slice(&v4.octets());
            }
            Address::Domain(dom) => {
                let len = u8::try_from(dom.len())
                    .map_err(|_| "domain name exceeds 255 bytes")?;
                tail.push(0x03);
                tail.push(len);
                tail.extend_from_slice(dom.as_bytes());
            }
            Address::Ipv6(v6) => {
                tail.push(0x04);
                tail.extend_from_slice(&v6.octets());
            }
        }
        tail.extend_from_slice(&target.port.to_be_bytes());
        tail.extend_from_slice(&[0x0d, 0x0a]);
        tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            upstream.write_all(&tail).await?;
            upstream.flush().await?;
            // SOCKS5 success reply (BND.ADDR = 0.0.0.0:0).
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            client.flush().await
        })
        .await
        .map_err(|_| "SOCKS5 reply timed out")??;

        let _ = copy_bidirectional_idle(&mut client, &mut upstream, TUNNEL_IDLE_TIMEOUT).await;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = sock_path;
        Err("plugin-socks5 requires Unix Domain Sockets".into())
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Read single-line JSON config from stdin lifelink pipe.
    let mut stdin = BufReader::new(tokio::io::stdin());
    let mut cfg_line = String::new();
    let _ = stdin.read_line(&mut cfg_line).await?;
    let cfg: Socks5Config = if cfg_line.trim().is_empty() {
        Socks5Config {
            listen: default_listen(),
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
    if !listen_addr.ip().is_loopback() {
        eprintln!(
            "warning: plugin-socks5 listening on non-loopback address {listen_addr} without authentication"
        );
    }
    let listener = TcpListener::bind(listen_addr).await?;
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let mut join_set = JoinSet::new();

    // Monitor stdin lifelink pipe: EOF causes clean self-exit.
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
                let Ok((stream, _peer)) = res else { break };
                let sock = sock_path.clone();
                join_set.spawn(async move {
                    let _permit = permit;
                    let _ = handle_socks5_conn(stream, sock).await;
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

    #[tokio::test]
    async fn socks5_handshake_rejects_bad_version() {
        let listener = TcpListener::bind("127.0.0.1:0").await;
        assert!(listener.is_ok());
        let Ok(listener) = listener else { return };
        let Ok(addr) = listener.local_addr() else { return };

        let client_task = tokio::spawn(async move {
            if let Ok(mut s) = TcpStream::connect(addr).await {
                let _ = s.write_all(&[0x04, 0x01, 0x00]).await;
            }
        });

        let Ok((mut server, _)) = listener.accept().await else { return };
        let res = socks5_handshake(&mut server).await;
        assert!(res.is_err());
        let _ = client_task.await;
    }

    #[tokio::test]
    async fn socks5_handshake_parses_ipv4_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").await;
        assert!(listener.is_ok());
        let Ok(listener) = listener else { return };
        let Ok(addr) = listener.local_addr() else { return };

        let client_task = tokio::spawn(async move {
            if let Ok(mut s) = TcpStream::connect(addr).await {
                let _ = s.write_all(&[0x05, 0x01, 0x00]).await;
                let mut reply = [0u8; 2];
                let _ = s.read_exact(&mut reply).await;
                assert_eq!(reply, [0x05, 0x00]);
                // CONNECT 127.0.0.1:443
                let _ = s
                    .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb])
                    .await;
            }
        });

        let Ok((mut server, _)) = listener.accept().await else { return };
        let res = socks5_handshake(&mut server).await;
        assert!(res.is_ok());
        if let Ok(target) = res {
            assert_eq!(target.port, 443);
            assert!(matches!(target.addr, Address::Ipv4(ip) if ip == std::net::Ipv4Addr::LOCALHOST));
        }
        let _ = client_task.await;
    }

    #[tokio::test]
    async fn socks5_handshake_rejects_missing_no_auth_method() {
        let listener = TcpListener::bind("127.0.0.1:0").await;
        assert!(listener.is_ok());
        let Ok(listener) = listener else { return };
        let Ok(addr) = listener.local_addr() else { return };

        let client_task = tokio::spawn(async move {
            if let Ok(mut s) = TcpStream::connect(addr).await {
                // Only USER/PASS (0x02), no NO AUTH (0x00).
                let _ = s.write_all(&[0x05, 0x01, 0x02]).await;
                let mut reply = [0u8; 2];
                let _ = s.read_exact(&mut reply).await;
                assert_eq!(reply, [0x05, 0xFF]);
            }
        });

        let Ok((mut server, _)) = listener.accept().await else { return };
        let res = socks5_handshake(&mut server).await;
        assert!(res.is_err());
        let _ = client_task.await;
    }

    #[tokio::test]
    async fn socks5_handshake_rejects_empty_domain() {
        let listener = TcpListener::bind("127.0.0.1:0").await;
        assert!(listener.is_ok());
        let Ok(listener) = listener else { return };
        let Ok(addr) = listener.local_addr() else { return };

        let client_task = tokio::spawn(async move {
            if let Ok(mut s) = TcpStream::connect(addr).await {
                let _ = s.write_all(&[0x05, 0x01, 0x00]).await;
                let mut reply = [0u8; 2];
                let _ = s.read_exact(&mut reply).await;
                assert_eq!(reply, [0x05, 0x00]);
                // CONNECT domain with length 0.
                let _ = s
                    .write_all(&[0x05, 0x01, 0x00, 0x03, 0x00, 0x01, 0xbb])
                    .await;
            }
        });

        let Ok((mut server, _)) = listener.accept().await else { return };
        let res = socks5_handshake(&mut server).await;
        assert!(res.is_err());
        let _ = client_task.await;
    }
}
