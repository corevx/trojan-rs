use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;

use smux_shaped::Version as SmuxVersion;
use transport_tls::{
    InnerDemux, OuterDemux, PrefixedStream, accept_tls_or_fallback_deadline, demux_http_or_trojan,
    relay_half_close,
};
use trojan_proto::{
    Command, FallbackReason, RewindStream, SniffConfig, SniffOutcome, TrojanRequest, UserHash,
    read_trojan_tail, safe_hash_prefix, sniff_and_auth,
};
use ws_lite::{ServerHandshakeOutcome, accept_with_preread};

use super::ServerState;
use super::control::ActiveConnGuard;
use super::proxy::{handle_connect, handle_mux_session, handle_udp_associate};
use super::reverse::handle_reverse_session;
use crate::util::wait_shutdown;

const PLAIN_HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const FALLBACK_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Controls whether an unauthenticated Trojan connection is replayed to the HTTP
/// fallback upstream or closed cleanly (to prevent leaking raw origin HTTP inside
/// already-upgraded 101 tunnels such as WebSocket / HTTPUpgrade).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FallbackPolicy {
    TransparentReplay,
    CloseOnUpgradedTunnel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthSource {
    StaticPolicy,
    ExternalControlAuth,
}

pub(crate) async fn handle_tls_conn<S>(
    stream: S,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    permit: OwnedSemaphorePermit,
    state: Arc<ServerState>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let deadline = Instant::now() + state.timeouts.handshake;
    let mut shut_rx = state.shutdown_rx.clone();

    let outer = tokio::select! {
        _ = wait_shutdown(&mut shut_rx) => return,
        res = accept_tls_or_fallback_deadline(stream, &acceptor, deadline) => {
            match res {
                Ok(o) => o,
                Err(err) => {
                    tracing::debug!(peer = %peer, error = %err, "tls handshake failed");
                    return;
                }
            }
        }
    };

    match outer {
        OuterDemux::Eof => {}
        OuterDemux::NonTls(prefixed) => {
            drop(permit);
            handle_fallback(prefixed, peer, &state).await;
        }
        OuterDemux::Tls(tls_stream) => {
            let inner_timeout = state
                .sniff_cfg
                .sniff_window
                .min(deadline.saturating_duration_since(Instant::now()));
            let inner = tokio::select! {
                _ = wait_shutdown(&mut shut_rx) => return,
                res = demux_http_or_trojan(*tls_stream, inner_timeout) => {
                    match res {
                        Ok(i) => i,
                        Err(err) => {
                            tracing::debug!(peer = %peer, error = %err, "inner demux failed");
                            return;
                        }
                    }
                }
            };
            match inner {
                InnerDemux::Eof => {}
                InnerDemux::EmptyTimeout { stream } => {
                    // Hand silent TLS preconnects to fallback rather than hard-closing.
                    drop(permit);
                    handle_fallback(stream, peer, &state).await;
                }
                InnerDemux::Http { prefix, stream } => {
                    if state.ws_enabled {
                        let ws_res = tokio::select! {
                            _ = wait_shutdown(&mut shut_rx) => return,
                            r = tokio::time::timeout_at(
                                deadline,
                                accept_with_preread(stream, &prefix, &state.ws_cfg),
                            ) => r,
                        };
                        match ws_res {
                            Ok(Ok(ServerHandshakeOutcome::Accepted(ws))) => {
                                handle_trojan_transport(
                                    RewindStream::new(ws),
                                    peer,
                                    permit,
                                    deadline,
                                    FallbackPolicy::CloseOnUpgradedTunnel,
                                    state,
                                )
                                .await;
                            }
                            Ok(Ok(ServerHandshakeOutcome::Rejected {
                                stream, preread, ..
                            })) => {
                                drop(permit);
                                let prefixed = PrefixedStream::new(preread.to_vec(), stream);
                                handle_fallback(prefixed, peer, &state).await;
                            }
                            Ok(Ok(ServerHandshakeOutcome::BadRequest(err))) => {
                                tracing::debug!(peer = %peer, error = %err, "bad ws upgrade");
                            }
                            Ok(Err(err)) => {
                                tracing::debug!(peer = %peer, error = %err, "ws upgrade io error");
                            }
                            Err(_) => {
                                tracing::debug!(peer = %peer, "ws upgrade timed out");
                            }
                        }
                    } else {
                        drop(permit);
                        let prefixed = PrefixedStream::new(prefix, stream);
                        handle_fallback(prefixed, peer, &state).await;
                    }
                }
                InnerDemux::Trojan { prefix, stream } => {
                    let rew = RewindStream::from_prefixed(stream, BytesMut::from(prefix.as_slice()));
                    handle_trojan_transport(
                        rew,
                        peer,
                        permit,
                        deadline,
                        FallbackPolicy::TransparentReplay,
                        state,
                    )
                    .await;
                }
            }
        }
    }
}

pub(crate) async fn handle_plain_ws_conn(
    stream: TcpStream,
    peer: SocketAddr,
    permit: OwnedSemaphorePermit,
    state: Arc<ServerState>,
) {
    let deadline = Instant::now() + state.timeouts.handshake;
    let mut shut_rx = state.shutdown_rx.clone();

    let ws_res = tokio::select! {
        _ = wait_shutdown(&mut shut_rx) => return,
        r = tokio::time::timeout_at(
            deadline,
            accept_with_preread(stream, &[], &state.ws_cfg),
        ) => r,
    };

    match ws_res {
        Ok(Ok(ServerHandshakeOutcome::Accepted(ws))) => {
            handle_trojan_transport(
                RewindStream::new(ws),
                peer,
                permit,
                deadline,
                FallbackPolicy::CloseOnUpgradedTunnel,
                state,
            )
            .await;
        }
        Ok(Ok(ServerHandshakeOutcome::Rejected {
            stream, preread, ..
        })) => {
            drop(permit);
            let prefixed = PrefixedStream::new(preread.to_vec(), stream);
            handle_fallback(prefixed, peer, &state).await;
        }
        Ok(Ok(ServerHandshakeOutcome::BadRequest(err))) => {
            tracing::debug!(peer = %peer, error = %err, "ws_plain bad request");
        }
        Ok(Err(err)) => {
            tracing::debug!(peer = %peer, error = %err, "ws_plain handshake error");
        }
        Err(_) => {
            tracing::debug!(peer = %peer, "ws_plain handshake timed out");
        }
    }
}

pub(crate) async fn handle_trojan_transport<S>(
    mut stream: RewindStream<S>,
    peer: SocketAddr,
    permit: OwnedSemaphorePermit,
    deadline: Instant,
    fallback_policy: FallbackPolicy,
    state: Arc<ServerState>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let policy = state.policy.load();
    let remaining = deadline.saturating_duration_since(Instant::now());
    let sniff_cfg = SniffConfig {
        sniff_window: state.sniff_cfg.sniff_window.min(remaining),
        tail_timeout: state.sniff_cfg.tail_timeout.min(remaining),
    };
    let mut shut_rx = state.shutdown_rx.clone();
    let outcome = tokio::select! {
        _ = wait_shutdown(&mut shut_rx) => return,
        res = sniff_and_auth(&mut stream, &policy.auth, &sniff_cfg) => {
            match res {
                Ok(o) => o,
                Err(err) => {
                    tracing::debug!(peer = %peer, error = %err, "trojan sniff error");
                    return;
                }
            }
        }
    };

    match outcome {
        SniffOutcome::Fallback {
            reason: FallbackReason::AuthFailed,
        } => {
            if let Some(ref auth_client) = state.control_auth {
                let mut prefix = [0u8; 58];
                let read_ok = tokio::time::timeout(
                    sniff_cfg.tail_timeout,
                    stream.read_exact(&mut prefix),
                )
                .await;
                if matches!(read_ok, Ok(Ok(_)))
                    && let Some(hash_slice) = prefix.get(..56)
                    && let Ok(user_hash) = UserHash::from_hex_bytes(hash_slice)
                {
                    let allowed = tokio::select! {
                        _ = wait_shutdown(&mut shut_rx) => return,
                        r = auth_client.check_hash(&user_hash) => r,
                    };
                    if allowed {
                        let tail_res = tokio::select! {
                            _ = wait_shutdown(&mut shut_rx) => return,
                            r = tokio::time::timeout(
                                sniff_cfg.tail_timeout,
                                read_trojan_tail(&mut stream),
                            ) => r,
                        };
                        match tail_res {
                            Ok(Ok((command, target))) => {
                                drop(permit);
                                let request = TrojanRequest {
                                    user_hash,
                                    command,
                                    target,
                                };
                                handle_authenticated_request(
                                    stream,
                                    peer,
                                    request,
                                    &policy,
                                    AuthSource::ExternalControlAuth,
                                    state,
                                )
                                .await;
                                return;
                            }
                            _ => {
                                // Never replay an authenticated credential hash to fallback.
                                tracing::debug!(
                                    peer = %peer,
                                    "closing malformed externally-authenticated trojan request"
                                );
                                stream.release();
                                return;
                            }
                        }
                    }
                }
                drop(permit);
                match fallback_policy {
                    FallbackPolicy::TransparentReplay => {
                        tracing::debug!(peer = %peer, "control-auth rejected; falling back");
                        let prefixed = PrefixedStream::new(prefix.to_vec(), stream);
                        handle_fallback(prefixed, peer, &state).await;
                    }
                    FallbackPolicy::CloseOnUpgradedTunnel => {
                        state.metrics.inc_fallback();
                        tracing::debug!(peer = %peer, "control-auth rejected in upgraded tunnel; closing");
                        stream.release();
                    }
                }
                return;
            }
            drop(permit);
            match fallback_policy {
                FallbackPolicy::TransparentReplay => {
                    tracing::debug!(peer = %peer, reason = ?FallbackReason::AuthFailed, "falling back non-trojan connection");
                    handle_fallback(stream, peer, &state).await;
                }
                FallbackPolicy::CloseOnUpgradedTunnel => {
                    state.metrics.inc_fallback();
                    tracing::debug!(peer = %peer, reason = ?FallbackReason::AuthFailed, "closing unauthenticated upgraded tunnel");
                    stream.release();
                }
            }
        }
        SniffOutcome::Fallback { reason } => {
            drop(permit);
            match fallback_policy {
                FallbackPolicy::TransparentReplay => {
                    tracing::debug!(peer = %peer, reason = ?reason, "falling back non-trojan connection");
                    handle_fallback(stream, peer, &state).await;
                }
                FallbackPolicy::CloseOnUpgradedTunnel => {
                    state.metrics.inc_fallback();
                    tracing::debug!(peer = %peer, reason = ?reason, "closing non-trojan upgraded tunnel");
                    stream.release();
                }
            }
        }
        SniffOutcome::MalformedAuthenticatedRequest => {
            drop(permit);
            // Never rewind/replay a verified credential hash to fallback!
            tracing::debug!(peer = %peer, "closing malformed authenticated trojan request");
            stream.release();
        }
        SniffOutcome::Trojan { request } => {
            drop(permit);
            handle_authenticated_request(
                stream,
                peer,
                request,
                &policy,
                AuthSource::StaticPolicy,
                state,
            )
            .await;
        }
    }
}

async fn handle_authenticated_request<S>(
    stream: S,
    peer: SocketAddr,
    request: TrojanRequest,
    policy: &trojan_core::ReloadablePolicy,
    auth_source: AuthSource,
    state: Arc<ServerState>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let hash_prefix = safe_hash_prefix(request.user_hash.prefix().as_bytes());
    let Ok(_active_permit) = Arc::clone(&state.limits.active_conn_sem).try_acquire_owned() else {
        tracing::warn!(peer = %peer, user = %hash_prefix, "max active connections reached");
        return;
    };
    let _quota = policy.ip_quota.try_acquire(&request.user_hash, peer.ip());
    if _quota.is_none() {
        tracing::warn!(peer = %peer, user = %hash_prefix, "IP quota exceeded");
        return;
    }
    let _metrics_guard = ActiveConnGuard::enter(&state.metrics);
    tracing::debug!(
        peer = %peer,
        user = %hash_prefix,
        cmd = ?request.command,
        "trojan request authenticated"
    );

    let forward_allowed = matches!(auth_source, AuthSource::ExternalControlAuth)
        || policy
            .forward_auth
            .verify(request.user_hash.expose_bytes())
            .is_some();

    match request.command {
        Command::Connect => {
            if request.is_mux_conn() {
                if state.reverse_cfg.only {
                    tracing::warn!(peer = %peer, user = %hash_prefix, "mux rejected in cascade reverse-only mode");
                    return;
                }
                if !forward_allowed {
                    tracing::warn!(peer = %peer, user = %hash_prefix, "mux rejected for reverse-only credential");
                    return;
                }
                handle_mux_session(stream, peer, request, state).await;
            } else {
                if state.reverse_cfg.only {
                    tracing::warn!(peer = %peer, user = %hash_prefix, "connect rejected in cascade reverse-only mode");
                    return;
                }
                if !forward_allowed {
                    tracing::warn!(peer = %peer, user = %hash_prefix, "connect rejected for reverse-only credential");
                    return;
                }
                handle_connect(stream, peer, request, state).await;
            }
        }
        Command::Mux => {
            if state.reverse_cfg.only {
                tracing::warn!(peer = %peer, user = %hash_prefix, "mux rejected in cascade reverse-only mode");
                return;
            }
            if !forward_allowed {
                tracing::warn!(peer = %peer, user = %hash_prefix, "mux rejected for reverse-only credential");
                return;
            }
            handle_mux_session(stream, peer, request, state).await;
        }
        Command::UdpAssociate => {
            if state.reverse_cfg.only {
                tracing::warn!(peer = %peer, user = %hash_prefix, "udp rejected in cascade reverse-only mode");
                return;
            }
            if !forward_allowed {
                tracing::warn!(peer = %peer, user = %hash_prefix, "udp rejected for reverse-only credential");
                return;
            }
            handle_udp_associate(stream, peer, request, state).await;
        }
        Command::Reverse => {
            if state.reverse_cfg.enabled {
                handle_reverse_session(stream, peer, request, SmuxVersion::V1, state).await;
            } else {
                tracing::warn!(peer = %peer, user = %hash_prefix, "reverse disabled; rejecting");
            }
        }
        Command::ReverseV2 => {
            if state.reverse_cfg.enabled {
                handle_reverse_session(stream, peer, request, SmuxVersion::V2, state).await;
            } else {
                tracing::warn!(peer = %peer, user = %hash_prefix, "reverse disabled; rejecting v2");
            }
        }
    }
}

pub(crate) async fn handle_fallback<S>(mut client: S, peer: SocketAddr, state: &ServerState)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    state.metrics.inc_fallback();
    let Ok(_fb_permit) = Arc::clone(&state.limits.fallback_sem).try_acquire_owned() else {
        tracing::warn!(peer = %peer, "fallback concurrency limit reached; dropping connection");
        return;
    };
    let policy = state.policy.load();
    let mut shut_rx = state.shutdown_rx.clone();
    if let Some(ref target) = policy.fallback_target {
        let connect_res = tokio::select! {
            _ = wait_shutdown(&mut shut_rx) => return,
            r = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(target)) => r,
        };
        match connect_res {
            Ok(Ok(mut upstream)) => {
                let _ = upstream.set_nodelay(true);
                let _ = tokio::select! {
                    _ = wait_shutdown(&mut shut_rx) => Ok((0, 0)),
                    r = relay_half_close(&mut client, &mut upstream, FALLBACK_IDLE_TIMEOUT) => r,
                };
                return;
            }
            Ok(Err(err)) => {
                tracing::debug!(peer = %peer, target = %target, error = %err, "fallback connect failed");
            }
            Err(_) => {
                tracing::debug!(peer = %peer, target = %target, "fallback connect timed out");
            }
        }
    }
    if !policy.plain_http_response.is_empty() {
        let _ = tokio::time::timeout(PLAIN_HTTP_WRITE_TIMEOUT, async {
            let _ = client.write_all(&policy.plain_http_response).await;
            let _ = client.flush().await;
            let _ = client.shutdown().await;
        })
        .await;
    }
}
