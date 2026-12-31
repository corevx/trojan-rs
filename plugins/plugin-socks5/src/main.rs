#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use trojan_proto::{Address, Command, TargetAddr, encode_udp_packet, read_udp_packet};

const MAX_CONCURRENT_CONNS: usize = 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_UDP_DATAGRAM_BYTES: usize = 65535;

enum Socks5Cmd {
    Connect(TargetAddr),
    UdpAssociate,
}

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
) -> Result<Socks5Cmd, Box<dyn std::error::Error + Send + Sync>> {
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

    // 2. Request: VER(0x05) CMD(0x01=CONNECT | 0x03=UDP ASSOCIATE) RSV(0x00) ATYP ADDR PORT
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    let [rver, cmd, _rsv, atyp] = req;
    if rver != 0x05 || (cmd != 0x01 && cmd != 0x03) {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err("only SOCKS5 CONNECT and UDP ASSOCIATE are supported".into());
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
    if cmd == 0x03 {
        Ok(Socks5Cmd::UdpAssociate)
    } else {
        Ok(Socks5Cmd::Connect(TargetAddr { addr, port }))
    }
}

/// Parse an RFC 1928 SOCKS5 UDP request datagram:
/// `RSV(2) | FRAG(1) | ATYP(1) | DST.ADDR | DST.PORT(2) | DATA`.
/// Returns `Ok(None)` when `FRAG != 0` (fragmented UDP is unsupported and dropped).
fn parse_socks5_udp_datagram(buf: &[u8]) -> Option<(TargetAddr, &[u8])> {
    if buf.len() < 4 {
        return None;
    }
    let frag = *buf.get(2)?;
    if frag != 0 {
        return None;
    }
    let atyp = *buf.get(3)?;
    let (addr, offset) = match atyp {
        0x01 => {
            let bytes = buf.get(4..8)?;
            let octets: [u8; 4] = bytes.try_into().ok()?;
            (Address::Ipv4(std::net::Ipv4Addr::from(octets)), 8)
        }
        0x03 => {
            let dlen = usize::from(*buf.get(4)?);
            if dlen == 0 {
                return None;
            }
            let end = 5usize.checked_add(dlen)?;
            let dom = std::str::from_utf8(buf.get(5..end)?).ok()?;
            (Address::Domain(dom.to_owned()), end)
        }
        0x04 => {
            let bytes = buf.get(4..20)?;
            let octets: [u8; 16] = bytes.try_into().ok()?;
            (Address::Ipv6(std::net::Ipv6Addr::from(octets)), 20)
        }
        _ => return None,
    };
    let port_end = offset.checked_add(2)?;
    let port_bytes: [u8; 2] = buf.get(offset..port_end)?.try_into().ok()?;
    let port = u16::from_be_bytes(port_bytes);
    let payload = buf.get(port_end..)?;
    Some((TargetAddr { addr, port }, payload))
}

/// Encode an RFC 1928 SOCKS5 UDP reply datagram.
fn encode_socks5_udp_datagram(src: &TargetAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(payload.len().saturating_add(32));
    out.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2) + FRAG(0)
    match &src.addr {
        Address::Ipv4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        Address::Domain(dom) => {
            let len = u8::try_from(dom.len()).ok()?;
            out.push(0x03);
            out.push(len);
            out.extend_from_slice(dom.as_bytes());
        }
        Address::Ipv6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&src.port.to_be_bytes());
    out.extend_from_slice(payload);
    Some(out)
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
    let last_activity = Arc::new(Mutex::new(Instant::now()));
    let touch = |la: &Arc<Mutex<Instant>>| {
        if let Ok(mut g) = la.lock() {
            *g = Instant::now();
        }
    };

    let la_ab = Arc::clone(&last_activity);
    let a_to_b = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match a_read.read(&mut buf).await {
                Ok(0) => {
                    let _ = b_write.shutdown().await;
                    return Ok::<(), std::io::Error>(());
                }
                Ok(n) => {
                    touch(&la_ab);
                    if let Some(chunk) = buf.get(..n) {
                        b_write.write_all(chunk).await?;
                        b_write.flush().await?;
                    }
                    touch(&la_ab);
                }
                Err(e) => return Err(e),
            }
        }
    };

    let la_ba = Arc::clone(&last_activity);
    let b_to_a = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match b_read.read(&mut buf).await {
                Ok(0) => {
                    let _ = a_write.shutdown().await;
                    return Ok::<(), std::io::Error>(());
                }
                Ok(n) => {
                    touch(&la_ba);
                    if let Some(chunk) = buf.get(..n) {
                        a_write.write_all(chunk).await?;
                        a_write.flush().await?;
                    }
                    touch(&la_ba);
                }
                Err(e) => return Err(e),
            }
        }
    };

    let idle_watch = async {
        loop {
            let elapsed = last_activity
                .lock()
                .map(|g| g.elapsed())
                .unwrap_or(Duration::ZERO);
            if elapsed >= idle_timeout {
                return std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "bidirectional relay idle timeout",
                );
            }
            tokio::time::sleep(idle_timeout.saturating_sub(elapsed)).await;
        }
    };

    tokio::select! {
        res = async { tokio::try_join!(a_to_b, b_to_a) } => {
            res.map(|((), ())| ())
        }
        err = idle_watch => Err(err),
    }
}

/// Minimal SOCKS5 CONNECT / UDP ASSOCIATE handler forwarding over Trojan UDS.
async fn handle_socks5_conn(
    mut client: TcpStream,
    peer: SocketAddr,
    sock_path: PathBuf,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let cmd = tokio::time::timeout(HANDSHAKE_TIMEOUT, socks5_handshake(&mut client))
        .await
        .map_err(|_| "SOCKS5 handshake timed out")??;

    // 3. Connect to trojan-rs local-inbound UDS and send Trojan tail header.
    #[cfg(unix)]
    {
        let mut upstream =
            tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::UnixStream::connect(&sock_path))
                .await
                .map_err(|_| "upstream UDS connect timed out")??;
        match cmd {
            Socks5Cmd::Connect(target) => {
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
            Socks5Cmd::UdpAssociate => {
                let bind_ip = client.local_addr()?.ip();
                let udp_sock = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
                let udp_addr = udp_sock.local_addr()?;

                let tail = [
                    Command::UdpAssociate as u8,
                    0x01,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0x0d,
                    0x0a,
                ];
                let mut reply = Vec::with_capacity(22);
                reply.extend_from_slice(&[0x05, 0x00, 0x00]);
                match udp_addr.ip() {
                    std::net::IpAddr::V4(v4) => {
                        reply.push(0x01);
                        reply.extend_from_slice(&v4.octets());
                    }
                    std::net::IpAddr::V6(v6) => {
                        reply.push(0x04);
                        reply.extend_from_slice(&v6.octets());
                    }
                }
                reply.extend_from_slice(&udp_addr.port().to_be_bytes());

                tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                    upstream.write_all(&tail).await?;
                    upstream.flush().await?;
                    client.write_all(&reply).await?;
                    client.flush().await
                })
                .await
                .map_err(|_| "SOCKS5 UDP ASSOCIATE reply timed out")??;

                let udp_sock = Arc::new(udp_sock);
                let (mut ur, mut uw) = tokio::io::split(upstream);
                let client_udp_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
                let last_activity = Arc::new(Mutex::new(Instant::now()));
                let touch = |la: &Arc<Mutex<Instant>>| {
                    if let Ok(mut g) = la.lock() {
                        *g = Instant::now();
                    }
                };
                let expected_ip = peer.ip().to_canonical();

                // RFC 1928 §7: UDP association terminates when TCP control closes.
                let ctrl_eof = async {
                    let mut ctrl_buf = [0u8; 64];
                    loop {
                        match client.read(&mut ctrl_buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                };

                let udp_up = Arc::clone(&udp_sock);
                let dst_up = Arc::clone(&client_udp_addr);
                let la_up = Arc::clone(&last_activity);
                let uplink = async {
                    let mut udp_buf = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
                    loop {
                        let Ok((n, from)) = udp_up.recv_from(&mut udp_buf).await else {
                            break;
                        };
                        if from.ip().to_canonical() != expected_ip {
                            continue;
                        }
                        if let Ok(mut g) = dst_up.lock() {
                            *g = Some(from);
                        }
                        let Some(raw) = udp_buf.get(..n) else {
                            continue;
                        };
                        let Some((target, payload)) = parse_socks5_udp_datagram(raw) else {
                            continue;
                        };
                        if let Ok(encoded) = encode_udp_packet(&target, payload) {
                            touch(&la_up);
                            if uw.write_all(&encoded).await.is_err() {
                                break;
                            }
                            let _ = uw.flush().await;
                            touch(&la_up);
                        }
                    }
                };

                let udp_down = Arc::clone(&udp_sock);
                let dst_down = Arc::clone(&client_udp_addr);
                let la_down = Arc::clone(&last_activity);
                let downlink = async {
                    loop {
                        // Keep read_udp_packet in a dedicated future: it is NOT cancellation-safe.
                        let Ok(udp_pkt) = read_udp_packet(&mut ur).await else {
                            break;
                        };
                        touch(&la_down);
                        let dst = dst_down.lock().ok().and_then(|g| *g);
                        if let Some(dst) = dst
                            && let Some(dgram) =
                                encode_socks5_udp_datagram(&udp_pkt.target, &udp_pkt.payload)
                        {
                            let _ = udp_down.send_to(&dgram, dst).await;
                        }
                    }
                };

                let idle_watch = async {
                    loop {
                        let elapsed = last_activity
                            .lock()
                            .map(|g| g.elapsed())
                            .unwrap_or(Duration::ZERO);
                        if elapsed >= TUNNEL_IDLE_TIMEOUT {
                            break;
                        }
                        tokio::time::sleep(TUNNEL_IDLE_TIMEOUT.saturating_sub(elapsed)).await;
                    }
                };

                tokio::select! {
                    () = ctrl_eof => {}
                    () = uplink => {}
                    () = downlink => {}
                    () = idle_watch => {}
                }
                Ok(())
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (peer, sock_path, cmd);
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
                let Ok((stream, peer)) = res else { break };
                let sock = sock_path.clone();
                join_set.spawn(async move {
                    let _permit = permit;
                    let _ = handle_socks5_conn(stream, peer, sock).await;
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
        if let Ok(Socks5Cmd::Connect(target)) = res {
            assert_eq!(target.port, 443);
            assert!(matches!(target.addr, Address::Ipv4(ip) if ip == std::net::Ipv4Addr::LOCALHOST));
        } else {
            panic!("expected Socks5Cmd::Connect");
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

    #[tokio::test]
    async fn socks5_handshake_parses_udp_associate() {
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
                // UDP ASSOCIATE 0.0.0.0:0
                let _ = s
                    .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
            }
        });

        let Ok((mut server, _)) = listener.accept().await else { return };
        let res = socks5_handshake(&mut server).await;
        assert!(matches!(res, Ok(Socks5Cmd::UdpAssociate)));
        let _ = client_task.await;
    }

    #[test]
    fn socks5_udp_datagram_roundtrip_and_frag_drop() {
        let target = TargetAddr {
            addr: Address::Ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
            port: 53,
        };
        let Some(encoded) = encode_socks5_udp_datagram(&target, b"dns-q") else {
            panic!("encode failed");
        };
        let Some((parsed_target, payload)) = parse_socks5_udp_datagram(&encoded) else {
            panic!("parse failed");
        };
        assert_eq!(parsed_target.port, 53);
        assert!(matches!(parsed_target.addr, Address::Ipv4(ip) if ip == std::net::Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(payload, b"dns-q");

        // Fragmented datagram (FRAG = 1) must be dropped.
        let mut frag = encoded;
        if let Some(f) = frag.get_mut(2) {
            *f = 1;
        }
        assert!(parse_socks5_udp_datagram(&frag).is_none());
    }
}
