use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use smux_shaped::{Session as SmuxSession, Version as SmuxVersion};
use trojan_core::OutboundDialer;
use trojan_proto::{
    Command, MAX_UDP_PACKET_SIZE, TargetAddr, TrojanRequest, encode_udp_packet, read_udp_packet,
    safe_hash_prefix,
};

use super::ServerState;
use crate::smux_cfg::build_smux_config;
use crate::util::{relay_split_bidirectional, relay_stream_and_split, wait_shutdown};

const OUTBOUND_DIAL_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

async fn acquire_outbound_permit(
    sem: &Arc<Semaphore>,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    tokio::time::timeout(OUTBOUND_DIAL_WAIT_TIMEOUT, Arc::clone(sem).acquire_owned())
        .await
        .ok()
        .and_then(Result::ok)
}

pub(crate) async fn handle_connect<S>(
    stream: S,
    peer: SocketAddr,
    req: TrojanRequest,
    state: Arc<ServerState>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(_dial_permit) = acquire_outbound_permit(&state.limits.outbound_dial_sem).await else {
        tracing::warn!(peer = %peer, target = %req.target, "global outbound dial concurrency limit reached");
        return;
    };
    let block_private = state.policy.load().egress_block_private;
    let upstream = match state.dialer.dial_tcp_direct(&req.target, block_private).await {
        Ok(s) => s,
        Err(err) => {
            tracing::debug!(peer = %peer, target = %req.target, error = %err, "connect dial failed");
            return;
        }
    };
    let _ = upstream.set_nodelay(true);
    let (ur, uw) = upstream.into_split();
    if let Ok((tx, rx)) = relay_stream_and_split(
        stream,
        ur,
        uw,
        state.timeouts.connect_idle,
        state.shutdown_rx.clone(),
    )
    .await
    {
        state.metrics.add_bytes(tx, rx);
    }
}

pub(crate) async fn handle_udp_associate<S>(
    mut stream: S,
    peer: SocketAddr,
    _req: TrojanRequest,
    state: Arc<ServerState>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(_dial_permit) = acquire_outbound_permit(&state.limits.outbound_dial_sem).await else {
        tracing::warn!(peer = %peer, "global outbound dial concurrency limit reached for UDP associate");
        return;
    };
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
    let policy_ref = state.policy.clone();
    let dialer = Arc::clone(&state.dialer);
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
            let block_private = policy_ref.load().egress_block_private;
            let Ok(addrs) = dialer.resolve(&pkt.target, block_private).await else {
                continue;
            };
            let selected = addrs.into_iter().find(|addr| match addr {
                SocketAddr::V4(_) => true,
                SocketAddr::V6(_) => v6_tx.is_some(),
            });
            if let Some(addr) = selected {
                let sent_ok = match addr {
                    SocketAddr::V4(_) => v4_tx.send_to(&pkt.payload, addr).await.is_ok(),
                    SocketAddr::V6(_) => match v6_tx {
                        Some(ref s6) => s6.send_to(&pkt.payload, addr).await.is_ok(),
                        None => false,
                    },
                };
                if sent_ok {
                    state.metrics.add_bytes(pkt.payload.len() as u64, 0);
                }
            }
        }
    };

    let mut shutdown_rx = state.shutdown_rx.clone();
    let v4_rx = v4_sock;
    let v6_rx = v6_sock;
    let la_rx = Arc::clone(&last_activity);
    let idle_timeout = state.timeouts.udp_idle;

    let write_to_client = async {
        // Allocate +1 byte so oversized datagrams (> MAX_UDP_PACKET_SIZE) are detected
        // and dropped instead of silently truncated.
        let mut buf4 = vec![0u8; MAX_UDP_PACKET_SIZE + 1];
        let mut buf6 = vec![0u8; MAX_UDP_PACKET_SIZE + 1];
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
            if n > MAX_UDP_PACKET_SIZE {
                tracing::debug!(
                    peer = %peer,
                    src = %src_addr,
                    size = n,
                    max = MAX_UDP_PACKET_SIZE,
                    "dropping oversized UDP datagram"
                );
                continue;
            }
            touch(&la_rx);
            let buf = if is_v4 { &buf4 } else { &buf6 };
            let target = TargetAddr::from_ip_port(src_addr.ip(), src_addr.port());
            if let Some(payload) = buf.get(..n)
                && let Ok(encoded) = encode_udp_packet(&target, payload)
            {
                if sw.write_all(&encoded).await.is_err() || sw.flush().await.is_err() {
                    break;
                }
                state.metrics.add_bytes(0, payload.len() as u64);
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
    mut stream: S,
    peer: SocketAddr,
    req: TrojanRequest,
    state: Arc<ServerState>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    // Auto-negotiate smux v1/v2 by sniffing the very first version byte while
    // keeping trojan-proto's 0x7f/MUX_CONN wire framing 100% frozen.
    let mut ver_buf = [0u8; 1];
    match tokio::time::timeout(
        state.timeouts.handshake,
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut ver_buf),
    )
    .await
    {
        Ok(Ok(_)) => {}
        Ok(Err(err)) => {
            tracing::debug!(peer = %peer, error = %err, "mux version byte read failed");
            return;
        }
        Err(_) => {
            tracing::debug!(peer = %peer, "mux version byte read timeout");
            return;
        }
    }
    let [ver_byte] = ver_buf;
    let negotiated_ver = match ver_byte {
        1 => SmuxVersion::V1,
        2 => SmuxVersion::V2,
        other => {
            tracing::debug!(peer = %peer, version = other, "unsupported mux smux version");
            return;
        }
    };
    let prefixed = transport_tls::PrefixedStream::new(vec![ver_byte], stream);
    let smux_cfg = build_smux_config(
        negotiated_ver,
        state.timeouts.mux_smux_idle,
        state.reverse_cfg.stream_buffer,
        state.reverse_cfg.shaping,
    );
    let session = match SmuxSession::server(prefixed, smux_cfg) {
        Ok(s) => s,
        Err(err) => {
            tracing::debug!(peer = %peer, error = %err, "mux session init failed");
            return;
        }
    };
    let hash_prefix = safe_hash_prefix(req.user_hash.prefix().as_bytes());
    let req_user_hash = req.user_hash.clone();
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
        let sub_hash = req_user_hash.clone();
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
            match cmd {
                Command::Connect => {
                    let Some(_dial_permit) =
                        acquire_outbound_permit(&st.limits.outbound_dial_sem).await
                    else {
                        tracing::warn!(
                            user = %hp,
                            target = %target,
                            "global outbound dial concurrency limit reached for mux connect"
                        );
                        return;
                    };
                    let block_private = st.policy.load().egress_block_private;
                    if let Ok(upstream) = st.dialer.dial_tcp_direct(&target, block_private).await {
                        let _ = upstream.set_nodelay(true);
                        let (sr, sw) = s.into_split();
                        let (ur, uw) = upstream.into_split();
                        if let Ok((tx, rx)) = relay_split_bidirectional(
                            sr,
                            sw,
                            ur,
                            uw,
                            st.timeouts.mux_idle,
                            st.shutdown_rx.clone(),
                        )
                        .await
                        {
                            st.metrics.add_bytes(tx, rx);
                        }
                    }
                }
                Command::UdpAssociate => {
                    let sub_req = TrojanRequest {
                        user_hash: sub_hash,
                        command: cmd,
                        target,
                    };
                    handle_udp_associate(s, peer, sub_req, st).await;
                }
                other => {
                    tracing::debug!(user = %hp, cmd = ?other, "unsupported simplesocks cmd in mux");
                }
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
