use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use smux_shaped::{Session as SmuxSession, Version as SmuxVersion};
use trojan_proto::{
    Address, Command, TargetAddr, TrojanRequest, encode_udp_packet, read_udp_packet,
    safe_hash_prefix,
};

use super::ServerState;
use crate::smux_cfg::build_smux_config;
use crate::util::{format_host_port, relay_split_bidirectional, relay_stream_and_split, wait_shutdown};

const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Returns `true` for loopback, private (RFC1918), link-local/metadata, CGNAT,
/// benchmarking (`198.18.0.0/15`), `0.0.0.0/8`, `240.0.0.0/4`, multicast,
/// broadcast, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), site-local (`fec0::/10`),
/// IPv4-compatible (`::a.b.c.d`), or IPv4-mapped equivalents.
pub(crate) fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_v4(mapped);
            }
            let segs = v6.segments();
            let first = segs.first().copied().unwrap_or(0);
            let second = segs.get(1).copied().unwrap_or(0);
            let third = segs.get(2).copied().unwrap_or(0);
            let fourth = segs.get(3).copied().unwrap_or(0);
            let fifth = segs.get(4).copied().unwrap_or(0);
            let sixth = segs.get(5).copied().unwrap_or(0);
            let seventh = segs.get(6).copied().unwrap_or(0);
            let eighth = segs.get(7).copied().unwrap_or(0);
            let is_ula = (first & 0xfe00) == 0xfc00;
            let is_link_local = (first & 0xffc0) == 0xfe80;
            let is_site_local = (first & 0xffc0) == 0xfec0;
            let is_nat64_local = first == 0x0064 && second == 0xff9b && third == 0x0001;
            let is_nat64_well_known = first == 0x0064
                && second == 0xff9b
                && third == 0
                && fourth == 0
                && fifth == 0
                && sixth == 0;
            let is_v4_compat = first == 0
                && second == 0
                && third == 0
                && fourth == 0
                && fifth == 0
                && sixth == 0;
            if is_nat64_well_known {
                let [a, b] = seventh.to_be_bytes();
                let [c, d] = eighth.to_be_bytes();
                return is_private_v4(Ipv4Addr::new(a, b, c, d));
            }
            if is_v4_compat {
                let [a, b] = seventh.to_be_bytes();
                let [c, d] = eighth.to_be_bytes();
                return is_private_v4(Ipv4Addr::new(a, b, c, d)) || v6.is_loopback();
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ula
                || is_link_local
                || is_site_local
                || is_nat64_local
        }
    }
}

fn is_private_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    let a = o.first().copied().unwrap_or(0);
    let b = o.get(1).copied().unwrap_or(0);
    let is_cgnat = a == 100 && (64..=127).contains(&b);
    let is_benchmark = a == 198 && (b == 18 || b == 19);
    let is_this_network = a == 0;
    let is_reserved_high = a >= 240;
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || is_cgnat
        || is_benchmark
        || is_this_network
        || is_reserved_high
}

async fn resolve_target_addrs(
    target: &TargetAddr,
    block_private: bool,
) -> io::Result<Vec<SocketAddr>> {
    match &target.addr {
        Address::Ipv4(v4) => {
            let ip = IpAddr::V4(*v4);
            if block_private && is_private_or_reserved_ip(ip) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "egress to private/reserved IP blocked",
                ));
            }
            Ok(vec![SocketAddr::new(ip, target.port)])
        }
        Address::Ipv6(v6) => {
            let ip = IpAddr::V6(*v6);
            if block_private && is_private_or_reserved_ip(ip) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "egress to private/reserved IP blocked",
                ));
            }
            Ok(vec![SocketAddr::new(ip, target.port)])
        }
        Address::Domain(d) => {
            let host_port = format_host_port(d, target.port);
            let addrs: Vec<SocketAddr> =
                tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host(&host_port))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS lookup timed out"))??
                    .collect();
            if addrs.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "DNS resolved to no addresses",
                ));
            }
            if block_private && addrs.iter().any(|a| is_private_or_reserved_ip(a.ip())) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "egress to resolved private/reserved IP blocked",
                ));
            }
            Ok(addrs)
        }
    }
}

async fn connect_target_addr(target: &TargetAddr, block_private: bool) -> io::Result<TcpStream> {
    let addrs = resolve_target_addrs(target, block_private).await?;
    tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addrs.as_slice()))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect dial timed out"))?
}

pub(crate) async fn handle_connect<S>(
    stream: S,
    peer: SocketAddr,
    req: TrojanRequest,
    state: Arc<ServerState>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let upstream = match connect_target_addr(&req.target, state.egress_block_private).await {
        Ok(s) => s,
        Err(err) => {
            tracing::debug!(peer = %peer, target = %req.target, error = %err, "connect dial failed");
            return;
        }
    };
    let _ = upstream.set_nodelay(true);
    let (ur, uw) = upstream.into_split();
    let _ = relay_stream_and_split(
        stream,
        ur,
        uw,
        state.connect_idle_timeout,
        state.shutdown_rx.clone(),
    )
    .await;
}

pub(crate) async fn handle_udp_associate<S>(
    mut stream: S,
    peer: SocketAddr,
    _req: TrojanRequest,
    state: Arc<ServerState>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Paired IPv4 + IPv6 sockets avoid macOS/Linux IPV6_V6ONLY mismatches.
    let v4_sock = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => Arc::new(s),
        Err(err) => {
            tracing::warn!(peer = %peer, error = %err, "failed to bind IPv4 UDP socket");
            return;
        }
    };
    let v6_sock = match UdpSocket::bind("[::]:0").await {
        Ok(s) => Some(Arc::new(s)),
        Err(err) => {
            tracing::debug!(peer = %peer, error = %err, "IPv6 UDP socket unavailable; IPv4 only");
            None
        }
    };

    let last_activity = Arc::new(Mutex::new(Instant::now()));
    let touch = |la: &Arc<Mutex<Instant>>| {
        if let Ok(mut g) = la.lock() {
            *g = Instant::now();
        }
    };

    let (mut sr, mut sw) = tokio::io::split(&mut stream);
    let mut shutdown_tx = state.shutdown_rx.clone();
    let block_private = state.egress_block_private;
    let v4_tx = Arc::clone(&v4_sock);
    let v6_tx = v6_sock.clone();
    let la_tx = Arc::clone(&last_activity);

    let read_from_client = async {
        loop {
            let pkt = tokio::select! {
                res = read_udp_packet(&mut sr) => match res {
                    Ok(p) => p,
                    Err(_) => break,
                },
                _ = wait_shutdown(&mut shutdown_tx) => break,
            };
            touch(&la_tx);
            let Ok(addrs) = resolve_target_addrs(&pkt.target, block_private).await else {
                continue;
            };
            let selected = addrs.into_iter().find(|addr| match addr {
                SocketAddr::V4(_) => true,
                SocketAddr::V6(_) => v6_tx.is_some(),
            });
            if let Some(addr) = selected {
                match addr {
                    SocketAddr::V4(_) => {
                        let _ = v4_tx.send_to(&pkt.payload, addr).await;
                    }
                    SocketAddr::V6(_) => {
                        if let Some(ref s6) = v6_tx {
                            let _ = s6.send_to(&pkt.payload, addr).await;
                        }
                    }
                }
            }
        }
    };

    let mut shutdown_rx = state.shutdown_rx.clone();
    let v4_rx = v4_sock;
    let v6_rx = v6_sock;
    let la_rx = Arc::clone(&last_activity);
    let idle_timeout = state.udp_idle_timeout;

    let write_to_client = async {
        let mut buf4 = vec![0u8; 8192];
        let mut buf6 = vec![0u8; 8192];
        loop {
            let res = if let Some(ref s6) = v6_rx {
                tokio::select! {
                    r = v4_rx.recv_from(&mut buf4) => r.map(|(n, addr)| (n, addr, true)),
                    r = s6.recv_from(&mut buf6) => r.map(|(n, addr)| (n, addr, false)),
                    _ = wait_shutdown(&mut shutdown_rx) => break,
                }
            } else {
                tokio::select! {
                    r = v4_rx.recv_from(&mut buf4) => r.map(|(n, addr)| (n, addr, true)),
                    _ = wait_shutdown(&mut shutdown_rx) => break,
                }
            };
            let (n, src_addr, is_v4) = match res {
                Ok(triple) => triple,
                Err(_) => break,
            };
            touch(&la_rx);
            let buf = if is_v4 { &buf4 } else { &buf6 };
            let target = TargetAddr::from_ip_port(src_addr.ip(), src_addr.port());
            if let Some(payload) = buf.get(..n)
                && let Ok(encoded) = encode_udp_packet(&target, payload)
                && (sw.write_all(&encoded).await.is_err() || sw.flush().await.is_err())
            {
                break;
            }
        }
    };

    let idle_watch = async {
        let Some(limit) = idle_timeout else {
            std::future::pending::<()>().await;
            return;
        };
        let poll_step = (limit / 2).clamp(Duration::from_millis(50), Duration::from_secs(10));
        loop {
            tokio::time::sleep(poll_step).await;
            let elapsed = last_activity
                .lock()
                .map(|g| g.elapsed())
                .unwrap_or(Duration::ZERO);
            if elapsed >= limit {
                break;
            }
        }
    };

    tokio::select! {
        _ = read_from_client => {},
        _ = write_to_client => {},
        _ = idle_watch => {
            tracing::debug!(peer = %peer, "udp associate idle timeout");
        },
    }
}

pub(crate) async fn handle_mux_session<S>(
    stream: S,
    peer: SocketAddr,
    req: TrojanRequest,
    state: Arc<ServerState>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let smux_cfg = build_smux_config(
        SmuxVersion::V1,
        state.mux_smux_idle_timeout,
        state.reverse_stream_buffer,
        state.shaping,
    );
    let session = match SmuxSession::server(stream, smux_cfg) {
        Ok(s) => s,
        Err(err) => {
            tracing::debug!(peer = %peer, error = %err, "mux session init failed");
            return;
        }
    };
    let hash_prefix = safe_hash_prefix(req.user_hash.prefix().as_bytes());
    let stream_sem = state.mux_concurrency.map(|c| Arc::new(Semaphore::new(c)));
    let mut shutdown = state.shutdown_rx.clone();
    let mut stream_tasks = JoinSet::new();

    loop {
        while stream_tasks.try_join_next().is_some() {}
        let mux_stream = tokio::select! {
            res = session.accept_stream() => match res {
                Ok(s) => s,
                Err(_) => break,
            },
            _ = wait_shutdown(&mut shutdown) => break,
        };
        let permit = if let Some(ref sem) = stream_sem {
            match Arc::clone(sem).try_acquire_owned() {
                Ok(p) => Some(p),
                Err(_) => {
                    tracing::warn!(user = %hash_prefix, "mux stream concurrency cap reached");
                    drop(mux_stream);
                    continue;
                }
            }
        } else {
            None
        };
        let st = Arc::clone(&state);
        let hp = hash_prefix.clone();
        stream_tasks.spawn(async move {
            let _permit = permit;
            let mut s = mux_stream;
            let Ok(Ok((cmd, target))) = tokio::time::timeout(
                Duration::from_secs(10),
                trojan_proto::read_simplesocks_header(&mut s),
            )
            .await
            else {
                return;
            };
            if cmd != Command::Connect {
                tracing::debug!(user = %hp, cmd = ?cmd, "unsupported simplesocks cmd in mux");
                return;
            }
            if let Ok(upstream) = connect_target_addr(&target, st.egress_block_private).await {
                let _ = upstream.set_nodelay(true);
                let (sr, sw) = s.into_split();
                let (ur, uw) = upstream.into_split();
                let _ = relay_split_bidirectional(
                    sr,
                    sw,
                    ur,
                    uw,
                    st.mux_idle_timeout,
                    st.shutdown_rx.clone(),
                )
                .await;
            }
        });
    }
    session.close().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while stream_tasks.join_next().await.is_some() {}
    })
    .await;
    stream_tasks.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::is_private_or_reserved_ip;
    use std::net::IpAddr;

    #[test]
    fn is_private_or_reserved_ip_covers_all_special_ranges() {
        let blocked = [
            "0.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "192.168.1.1",
            "198.18.0.1",
            "240.0.0.1",
            "::1",
            "::169.254.169.254",
            "::ffff:127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
            "fc00::1",
            "fe80::1",
            "fec0::1",
        ];
        for s in blocked {
            let ip: IpAddr = s.parse().unwrap_or_else(|e| panic!("bad ip {s}: {e}"));
            assert!(is_private_or_reserved_ip(ip), "expected blocked: {s}");
        }
        let allowed = ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "64:ff9b::8.8.8.8"];
        for s in allowed {
            let ip: IpAddr = s.parse().unwrap_or_else(|e| panic!("bad ip {s}: {e}"));
            assert!(!is_private_or_reserved_ip(ip), "expected allowed: {s}");
        }
    }
}
