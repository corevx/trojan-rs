use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use smux_shaped::{Session as SmuxSession, SmuxError, Version as SmuxVersion};
use trojan_proto::{
    BindCode, PortGuard, ReverseFrame, TrojanRequest, read_frame, safe_hash_prefix, write_frame,
};

use super::ServerState;
use super::accept::bind_high_backlog_listener;
use super::control::ServerMetrics;
use crate::smux_cfg::build_smux_config;
use crate::util::{format_host_port, relay_split_bidirectional, wait_shutdown};

pub(crate) async fn handle_reverse_session<S>(
    stream: S,
    peer: SocketAddr,
    req: TrojanRequest,
    smux_version: SmuxVersion,
    state: Arc<ServerState>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let session_id = state.next_session_id.fetch_add(1, Ordering::Relaxed);
    let user_hash = req.user_hash;
    let hash_prefix = safe_hash_prefix(user_hash.prefix().as_bytes());
    let client_ip: IpAddr = peer.ip();

    let smux_cfg = build_smux_config(
        smux_version,
        state.reverse_cfg.idle_timeout,
        state.reverse_cfg.stream_buffer,
        state.reverse_cfg.shaping,
    );

    // Reverse role inversion: Server acts as smux.Client (odd stream IDs: 1, 3, 5...).
    let session = match SmuxSession::client(stream, smux_cfg) {
        Ok(s) => Arc::new(s),
        Err(err) => {
            tracing::warn!(user = %hash_prefix, error = %err, "reverse smux init failed");
            return;
        }
    };

    let mut control = match session.open_stream().await {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(user = %hash_prefix, error = %err, "reverse open control stream failed");
            session.close().await;
            return;
        }
    };

    let first_frame =
        match tokio::time::timeout(state.timeouts.handshake, read_frame(&mut control)).await {
            Ok(Ok(f)) => f,
            Ok(Err(err)) => {
                tracing::debug!(user = %hash_prefix, error = %err, "reverse failed to read BindReq");
                session.close().await;
                return;
            }
            Err(_) => {
                tracing::debug!(user = %hash_prefix, "reverse BindReq timed out");
                session.close().await;
                return;
            }
        };

    let requested_port = match first_frame {
        ReverseFrame::BindReq { port, .. } => port,
        _ => {
            let _ = write_frame(
                &mut control,
                &ReverseFrame::BindResp {
                    code: BindCode::BadParam,
                    port: 0,
                    msg: "expected bind request".to_owned(),
                },
            )
            .await;
            let _ = control.flush().await;
            let _ = control.shutdown().await;
            session.close().await;
            return;
        }
    };

    // Level-triggered preemption watch channel (eliminates Notify lost-wakeup race).
    let (preempt_tx, preempt_rx) = watch::channel(false);
    let bind_res = state.registry.try_bind(
        &user_hash,
        session_id,
        requested_port,
        Some(client_ip),
        Some(preempt_tx),
    );

    if bind_res.code != BindCode::Ok {
        let _ = write_frame(
            &mut control,
            &ReverseFrame::BindResp {
                code: bind_res.code,
                port: requested_port,
                msg: bind_res.msg,
            },
        )
        .await;
        let _ = control.flush().await;
        let _ = control.shutdown().await;
        session.close().await;
        return;
    }

    let Some(mut port_guard) = bind_res.guard else {
        session.close().await;
        return;
    };
    if *preempt_rx.borrow() {
        drop(port_guard);
        session.close().await;
        return;
    }

    let bind_host = bind_res
        .bind_host
        .unwrap_or_else(|| "127.0.0.1".to_owned());
    let bind_target = format_host_port(&bind_host, requested_port);
    let was_preempted = bind_res.preempted.is_some();

    let listener = match bind_tcp_with_preempt_retry(&bind_target, was_preempted).await {
        Ok(l) => l,
        Err(err) => {
            let _ = port_guard.release();
            let _ = write_frame(
                &mut control,
                &ReverseFrame::BindResp {
                    code: BindCode::InUse,
                    port: requested_port,
                    msg: format!("failed to bind port {requested_port}: {err}"),
                },
            )
            .await;
            let _ = control.flush().await;
            let _ = control.shutdown().await;
            session.close().await;
            return;
        }
    };

    if *preempt_rx.borrow() {
        drop(listener);
        drop(port_guard);
        session.close().await;
        return;
    }

    if write_frame(
        &mut control,
        &ReverseFrame::BindResp {
            code: BindCode::Ok,
            port: requested_port,
            msg: String::new(),
        },
    )
    .await
    .is_err()
        || control.flush().await.is_err()
    {
        drop(listener);
        drop(port_guard);
        session.close().await;
        return;
    }

    tracing::info!(
        user = %hash_prefix,
        port = requested_port,
        bind = %bind_target,
        peer = %peer,
        smux = ?smux_version,
        preempted = was_preempted,
        "reverse port bound"
    );

    let (session_dead_tx, session_dead_rx) = watch::channel(false);
    let accept_task = {
        let sess = Arc::clone(&session);
        let dead_tx = session_dead_tx.clone();
        let dead_rx = session_dead_rx.clone();
        let shut_rx = state.shutdown_rx.clone();
        let prx = preempt_rx.clone();
        let max_conns = state.reverse_cfg.max_conns_per_port;
        let stream_idle = state.reverse_cfg.stream_idle;
        let metrics = Arc::clone(&state.metrics);
        let hp = hash_prefix.clone();
        tokio::spawn(async move {
            reverse_accept_loop(
                listener,
                requested_port,
                hp,
                sess,
                dead_tx,
                dead_rx,
                shut_rx,
                prx,
                max_conns,
                stream_idle,
                metrics,
                port_guard,
            )
            .await;
        })
    };

    let mut shutdown = state.shutdown_rx.clone();
    let mut dead_rx = session_dead_rx;
    let mut preempt_wait = preempt_rx;
    let control_read_timeout = if state.reverse_cfg.idle_timeout > 0 {
        Some(Duration::from_secs(
            state.reverse_cfg.idle_timeout.saturating_mul(2),
        ))
    } else {
        None
    };

    loop {
        let frame_res = tokio::select! {
            r = read_frame_opt_timeout(&mut control, control_read_timeout) => r,
            _ = wait_shutdown(&mut preempt_wait) => {
                tracing::info!(user = %hash_prefix, port = requested_port, "reverse session preempted");
                break;
            }
            _ = wait_shutdown(&mut dead_rx) => break,
            _ = wait_shutdown(&mut shutdown) => break,
        };

        match frame_res {
            Ok(ReverseFrame::Ping { nonce }) => {
                let write_res = tokio::time::timeout(Duration::from_secs(5), async {
                    write_frame(&mut control, &ReverseFrame::Pong { nonce }).await?;
                    control.flush().await?;
                    Ok::<(), trojan_proto::ProtoError>(())
                })
                .await;
                if !matches!(write_res, Ok(Ok(()))) {
                    break;
                }
            }
            Ok(ReverseFrame::UnbindReq { port }) => {
                if port == requested_port {
                    tracing::info!(user = %hash_prefix, port, "reverse port unbound by client");
                    break;
                }
            }
            Ok(other) => {
                tracing::debug!(user = %hash_prefix, frame = ?other, "unexpected reverse control frame");
            }
            Err(_) => break,
        }
    }

    // Signal accept_task AND close the smux session BEFORE awaiting accept_task
    // so blocked `open_stream()` / `accept()` calls unblock immediately without deadlock.
    let _ = session_dead_tx.send(true);
    session.close().await;
    let _ = accept_task.await;
    // Guarantee complete cleanup even if accept_task exited early.
    state.registry.release_session(session_id);
    tracing::info!(
        user = %hash_prefix,
        port = requested_port,
        "reverse session closed, listener released"
    );
}

#[allow(clippy::too_many_arguments)]
async fn reverse_accept_loop(
    listener: TcpListener,
    port: u16,
    hash_prefix: String,
    session: Arc<SmuxSession>,
    dead_tx: watch::Sender<bool>,
    mut dead_rx: watch::Receiver<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
    mut preempt_rx: watch::Receiver<bool>,
    max_conns: usize,
    stream_idle: Option<Duration>,
    metrics: Arc<ServerMetrics>,
    port_guard: PortGuard,
) {
    let sem = Arc::new(Semaphore::new(max_conns));
    let mut visitor_tasks = JoinSet::new();
    loop {
        while visitor_tasks.try_join_next().is_some() {}
        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = wait_shutdown(&mut preempt_rx) => break,
            _ = wait_shutdown(&mut dead_rx) => break,
            _ = wait_shutdown(&mut shutdown_rx) => break,
        };
        let (visitor, visitor_addr) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(user = %hash_prefix, port, error = %err, "reverse listener accept error");
                tokio::select! {
                    _ = wait_shutdown(&mut preempt_rx) => break,
                    _ = wait_shutdown(&mut dead_rx) => break,
                    _ = wait_shutdown(&mut shutdown_rx) => break,
                    _ = tokio::time::sleep(Duration::from_millis(100)) => continue,
                }
            }
        };
        let _ = visitor.set_nodelay(true);

        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
            tracing::warn!(user = %hash_prefix, port, "reverse listener concurrency cap reached; dropping visitor");
            continue;
        };

        let stream = tokio::select! {
            res = session.open_stream() => match res {
                Ok(s) => s,
                Err(SmuxError::MaxStreamsReached(_)) => {
                    tracing::warn!(user = %hash_prefix, port, "smux max streams reached; dropping visitor only");
                    drop(permit);
                    drop(visitor);
                    continue;
                }
                Err(err) => {
                    tracing::warn!(user = %hash_prefix, port, error = %err, "reverse open_stream failed; tearing down listener");
                    drop(permit);
                    drop(visitor);
                    let _ = dead_tx.send(true);
                    break;
                }
            },
            _ = wait_shutdown(&mut preempt_rx) => break,
            _ = wait_shutdown(&mut dead_rx) => break,
            _ = wait_shutdown(&mut shutdown_rx) => break,
        };

        tracing::debug!(user = %hash_prefix, port, visitor = %visitor_addr, "reverse visitor accepted");
        let shut = dead_rx.clone();
        let metrics_c = Arc::clone(&metrics);
        visitor_tasks.spawn(async move {
            let _permit = permit;
            let (vr, vw) = visitor.into_split();
            let (sr, sw) = stream.into_split();
            if let Ok((tx, rx)) =
                relay_split_bidirectional(vr, vw, sr, sw, stream_idle, shut).await
            {
                metrics_c.add_bytes(tx, rx);
            }
        });
    }
    drop(listener);
    drop(port_guard);
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while visitor_tasks.join_next().await.is_some() {}
    })
    .await;
    visitor_tasks.shutdown().await;
}

async fn read_frame_opt_timeout<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Option<Duration>,
) -> io::Result<ReverseFrame> {
    match timeout {
        Some(dur) => match tokio::time::timeout(dur, read_frame(reader)).await {
            Ok(Ok(f)) => Ok(f),
            Ok(Err(e)) => Err(io::Error::new(io::ErrorKind::InvalidData, e)),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "control frame timeout",
            )),
        },
        None => read_frame(reader)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
    }
}

async fn bind_tcp_with_preempt_retry(addr: &str, was_preempted: bool) -> io::Result<TcpListener> {
    let parsed: SocketAddr = addr
        .parse()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let attempts = if was_preempted { 25 } else { 1 };
    let mut last_err = io::Error::new(io::ErrorKind::AddrInUse, "bind failed");
    for i in 0..attempts {
        match bind_high_backlog_listener(parsed) {
            Ok(l) => return Ok(l),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && i + 1 < attempts => {
                last_err = e;
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err)
}
