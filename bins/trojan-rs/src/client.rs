use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::Rng;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use smux_shaped::{Session as SmuxSession, ShapingConfig as SmuxShapingConfig, Version as SmuxVersion};
use transport_tls::{ClientTlsOptions, TlsClientConnector};
use trojan_core::ClientTransportStack;
use trojan_proto::{
    BindCode, ReverseFrame, UserHash, build_reverse_header, read_frame, safe_hash_prefix,
    write_frame,
};
use ws_lite::ClientConfig as WsClientConfig;

use crate::config::AppConfig;
use crate::smux_cfg::build_smux_config;
use crate::util::{format_host_port, relay_split_bidirectional, wait_shutdown};

/// Minimum healthy session uptime before resetting reconnect backoff delay.
const HEALTHY_UPTIME_FOR_BACKOFF_RESET: Duration = Duration::from_secs(30);
/// Default max concurrent accepted streams on the local-inbound UDS bridge.
#[cfg(all(feature = "plugins", unix))]
const DEFAULT_LOCAL_INBOUND_MAX_CONNS: usize = 1024;
/// Graceful drain timeout for in-flight local-inbound forward streams on shutdown.
#[cfg(all(feature = "plugins", unix))]
const LOCAL_INBOUND_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// Default dial timeout when connecting to the remote server or outbound plugin.
#[cfg(all(feature = "plugins", unix))]
const LOCAL_INBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(all(feature = "plugins", unix))]
fn parse_host_port(addr: &str) -> Result<(String, u16), String> {
    let trimmed = addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((host, port_part)) = rest.split_once("]:") else {
            return Err(format!("invalid bracketed remote_addr: {addr}"));
        };
        let port: u16 = port_part
            .parse()
            .map_err(|_| format!("invalid port in remote_addr: {addr}"))?;
        return Ok((host.to_owned(), port));
    }
    let Some((host, port_part)) = trimmed.rsplit_once(':') else {
        return Err(format!("missing port in remote_addr: {addr}"));
    };
    let port: u16 = port_part
        .parse()
        .map_err(|_| format!("invalid port in remote_addr: {addr}"))?;
    Ok((host.to_owned(), port))
}

#[cfg(all(feature = "plugins", unix))]
fn build_plugin_uds_stack(
    sock_path: PathBuf,
    remote_addr: &str,
    sni: &str,
    handshake_timeout: Duration,
) -> Result<ClientTransportStack, String> {
    let (remote_host, remote_port) = parse_host_port(remote_addr)?;
    let effective_sni = if sni.trim().is_empty() {
        remote_host.clone()
    } else {
        sni.trim().to_owned()
    };
    Ok(ClientTransportStack::PluginUds {
        sock_path,
        remote_host,
        remote_port,
        sni: effective_sni,
        handshake_timeout,
    })
}

/// Run the reverse client mode (one supervised loop per entry in `reverse.forwards`).
pub async fn run_client(
    cfg: AppConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    cfg.validate()?;
    let password = cfg
        .password
        .first()
        .ok_or("client mode requires at least one password")?;
    let user_hash = Arc::new(UserHash::from_password(password.expose()));
    let remote_addr = format_host_port(&cfg.remote_addr, cfg.remote_port);

    let tls_connector = if cfg.websocket.plain {
        None
    } else {
        let mut opts = ClientTlsOptions::new(cfg.effective_sni());
        opts.verify_tls = cfg.ssl.verify;
        if !cfg.ssl.cert_pin_sha256.trim().is_empty() {
            opts.cert_pin_sha256 = Some(cfg.ssl.cert_pin_sha256.clone());
        }
        if !cfg.ssl.cert.trim().is_empty() {
            opts.ca_cert_path = Some(PathBuf::from(cfg.ssl.cert.trim()));
        }
        if let Some(reuse) = cfg.ssl.reuse_session {
            opts.enable_session_resumption = reuse;
        }
        if !opts.verify_tls && opts.cert_pin_sha256.is_none() {
            tracing::warn!(
                sni = %opts.sni,
                "client TLS verification disabled without cert_pin_sha256; vulnerable to MITM"
            );
        }
        opts.alpn = cfg
            .ssl
            .alpn
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| s.as_bytes().to_vec())
            .collect();
        opts.handshake_timeout = Duration::from_secs(cfg.handshake_timeout_secs.min(15));
        Some(Arc::new(TlsClientConnector::new(&opts)?))
    };

    let ws_cfg = if cfg.websocket.enabled || cfg.websocket.plain {
        let host = if cfg.websocket.host.is_empty() {
            cfg.effective_sni().to_owned()
        } else {
            cfg.websocket.host.clone()
        };
        let mut c = WsClientConfig::new(host, cfg.websocket.normalized_path());
        if cfg.websocket.plain {
            c.origin = Some(format!("http://{}", c.host));
        }
        Some(Arc::new(c))
    } else {
        None
    };

    let shaping = SmuxShapingConfig {
        frame_min: cfg.shaping.frame_min,
        frame_max: cfg.shaping.frame_max,
        keepalive_jitter: cfg.shaping.keepalive_jitter,
    };

    #[cfg(feature = "plugins")]
    let mut plugin_runtime = if !cfg.plugins.enabled.is_empty() {
        Some(crate::plugins::PluginRuntime::bootstrap(&cfg.plugins).await?)
    } else {
        None
    };

    #[cfg(all(feature = "plugins", unix))]
    let resolved_local_inbound: Option<(PathBuf, Option<tokio::net::UnixListener>)> = cfg
        .plugins
        .local_inbound_sock
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|s| (PathBuf::from(s.trim()), None))
        .or_else(|| {
            plugin_runtime
                .as_mut()
                .and_then(|rt| rt.take_local_inbound())
                .map(|(p, l)| (p, Some(l)))
        });

    #[cfg(all(feature = "plugins", unix))]
    let resolved_outbound_sock: Option<PathBuf> = cfg
        .plugins
        .outbound_plugin_sock
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|s| PathBuf::from(s.trim()))
        .or_else(|| {
            plugin_runtime
                .as_ref()
                .and_then(|rt| rt.outbound_transport_sock())
                .map(std::path::Path::to_path_buf)
        });

    let handshake_timeout = Duration::from_secs(cfg.handshake_timeout_secs.clamp(1, 15));
    let mut tasks = Vec::new();
    #[cfg(all(feature = "plugins", unix))]
    if let Some((sock_path, prebound_listener)) = resolved_local_inbound {
        let stack = ClientTransportStack::from_parts(
            tls_connector.clone(),
            ws_cfg.clone(),
            handshake_timeout,
        );
        let fwd_remote = remote_addr.clone();
        let fwd_sni = cfg.effective_sni().to_owned();
        let fwd_hash = Arc::clone(&user_hash);
        let fwd_shut = shutdown_rx.clone();
        let fwd_idle = (cfg.connect_idle_timeout_secs > 0)
            .then(|| Duration::from_secs(cfg.connect_idle_timeout_secs));
        let fwd_out_sock = resolved_outbound_sock.clone();
        tasks.push(tokio::spawn(async move {
            if let Err(e) = run_local_inbound_uds_loop_inner(
                sock_path,
                prebound_listener,
                fwd_remote,
                fwd_sni,
                fwd_hash,
                stack,
                fwd_out_sock,
                fwd_idle,
                fwd_shut,
            )
            .await
            {
                tracing::error!(error = %e, "local-inbound UDS forward loop exited with error");
            }
        }));
    }

    #[cfg(all(feature = "plugins", unix))]
    let reverse_stack_override: Option<ClientTransportStack> = match resolved_outbound_sock {
        Some(sock) => match build_plugin_uds_stack(
            sock,
            &remote_addr,
            cfg.effective_sni(),
            handshake_timeout,
        ) {
            Ok(stack) => Some(stack),
            Err(e) => {
                if let Some(rt) = plugin_runtime.take() {
                    rt.shutdown().await;
                }
                return Err(e.into());
            }
        },
        None => None,
    };

    for fwd in cfg.reverse.forwards.clone() {
        let params = ReverseForwardParams {
            remote_addr: remote_addr.clone(),
            remote_port: fwd.remote_port,
            target: fwd.target,
            user_hash: Arc::clone(&user_hash),
            tls_connector: tls_connector.clone(),
            ws_cfg: ws_cfg.clone(),
            use_v2: cfg.reverse.use_v2,
            idle_timeout_secs: cfg.reverse.idle_timeout,
            stream_buffer: cfg.reverse.stream_buffer.max(65_536),
            stream_idle: cfg
                .reverse
                .effective_stream_idle_secs()
                .map(Duration::from_secs),
            max_conns: cfg.reverse.max_conns_per_port.max(1),
            handshake_timeout,
            shaping,
            shutdown_rx: shutdown_rx.clone(),
        };
        #[cfg(all(feature = "plugins", unix))]
        let stack = reverse_stack_override.clone().unwrap_or_else(|| {
            ClientTransportStack::from_parts(
                params.tls_connector.clone(),
                params.ws_cfg.clone(),
                params.handshake_timeout,
            )
        });
        #[cfg(not(all(feature = "plugins", unix)))]
        let stack = ClientTransportStack::from_parts(
            params.tls_connector.clone(),
            params.ws_cfg.clone(),
            params.handshake_timeout,
        );
        tasks.push(tokio::spawn(async move {
            run_reverse_forward_loop_with_stack(params, stack).await;
        }));
    }

    for t in tasks {
        let _ = t.await;
    }

    #[cfg(feature = "plugins")]
    if let Some(rt) = plugin_runtime {
        rt.shutdown().await;
    }

    Ok(())
}

pub struct ReverseForwardParams {
    pub remote_addr: String,
    pub remote_port: u16,
    pub target: String,
    pub user_hash: Arc<UserHash>,
    pub tls_connector: Option<Arc<TlsClientConnector>>,
    pub ws_cfg: Option<Arc<WsClientConfig>>,
    pub use_v2: bool,
    pub idle_timeout_secs: u64,
    pub stream_buffer: usize,
    pub stream_idle: Option<Duration>,
    pub max_conns: usize,
    pub handshake_timeout: Duration,
    pub shaping: SmuxShapingConfig,
    pub shutdown_rx: watch::Receiver<bool>,
}

/// Runs a single reverse forward session once until disconnect, shutdown, or permanent ACL rejection.
/// Returns `Ok(())` on graceful shutdown or normal disconnect, or `Err(permanent)` on bind rejection.
pub async fn run_reverse_forward_once(
    params: &ReverseForwardParams,
    ready_tx: Option<tokio::sync::oneshot::Sender<Result<(), String>>>,
) -> Result<(), bool> {
    let transport_stack = ClientTransportStack::from_parts(
        params.tls_connector.clone(),
        params.ws_cfg.clone(),
        params.handshake_timeout,
    );
    run_reverse_forward_once_with_stack(params, &transport_stack, ready_tx).await
}

/// Runs a single reverse forward session once using an explicit [`ClientTransportStack`]
/// (supports `PluginUds` outbound transport plugins seamlessly).
pub async fn run_reverse_forward_once_with_stack(
    params: &ReverseForwardParams,
    transport_stack: &ClientTransportStack,
    ready_tx: Option<tokio::sync::oneshot::Sender<Result<(), String>>>,
) -> Result<(), bool> {
    let mut ready_tx = ready_tx;
    let mut shut_startup = params.shutdown_rx.clone();

    let mut underlay = tokio::select! {
        _ = wait_shutdown(&mut shut_startup) => return Ok(()),
        res = tokio::time::timeout(
            Duration::from_secs(10),
            transport_stack.connect(&params.remote_addr),
        ) => {
            match res {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err(e));
                    }
                    return Err(false);
                }
                Err(_) => {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err("connect timeout".to_owned()));
                    }
                    return Err(false);
                }
            }
        }
    };

    // Send Trojan reverse header immediately (zero 100ms delay).
    let header = match build_reverse_header(&params.user_hash, params.remote_port, params.use_v2) {
        Ok(h) => h,
        Err(e) => {
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err(e.to_string()));
            }
            return Err(true);
        }
    };
    if underlay.write_all(&header).await.is_err() || underlay.flush().await.is_err() {
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Err("failed to send trojan reverse header".to_owned()));
        }
        return Err(false);
    }

    let version = if params.use_v2 {
        SmuxVersion::V2
    } else {
        SmuxVersion::V1
    };
    let smux_cfg = build_smux_config(
        version,
        params.idle_timeout_secs,
        params.stream_buffer,
        params.shaping,
    );

    // Reverse role inversion: Client/Agent acts as smux.Server (even stream IDs: 2, 4, 6...).
    let session = match SmuxSession::server(underlay, smux_cfg) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err(e.to_string()));
            }
            return Err(false);
        }
    };

    let mut control = tokio::select! {
        _ = wait_shutdown(&mut shut_startup) => {
            session.close().await;
            return Ok(());
        }
        res = tokio::time::timeout(Duration::from_secs(30), session.accept_stream()) => {
            match res {
                Ok(Ok(s)) => s,
                _ => {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err("failed to accept reverse control stream".to_owned()));
                    }
                    session.close().await;
                    return Err(false);
                }
            }
        }
    };

    if write_frame(
        &mut control,
        &ReverseFrame::BindReq {
            port: params.remote_port,
            flags: 0,
            reserved: 0,
        },
    )
    .await
    .is_err()
        || control.flush().await.is_err()
    {
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Err("failed to send BindReq".to_owned()));
        }
        session.close().await;
        return Err(false);
    }

    let resp = tokio::select! {
        _ = wait_shutdown(&mut shut_startup) => {
            session.close().await;
            return Ok(());
        }
        res = tokio::time::timeout(Duration::from_secs(30), read_frame(&mut control)) => {
            match res {
                Ok(Ok(ReverseFrame::BindResp { code, port, msg })) => (code, port, msg),
                _ => {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err("failed to read BindResp".to_owned()));
                    }
                    session.close().await;
                    return Err(false);
                }
            }
        }
    };

    if resp.0 != BindCode::Ok {
        let msg = format!(
            "reverse bind rejected: code={:?} port={} msg={}",
            resp.0, resp.1, resp.2
        );
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Err(msg));
        }
        session.close().await;
        return Err(resp.0.is_permanent());
    }

    tracing::info!(
        user = %safe_hash_prefix(params.user_hash.prefix().as_bytes()),
        remote = %params.remote_addr,
        remote_port = params.remote_port,
        target = %params.target,
        smux = ?version,
        "reverse forward bound"
    );
    if let Some(tx) = ready_tx.take() {
        let _ = tx.send(Ok(()));
    }

    let (dead_tx, dead_rx) = watch::channel(false);
    let accept_task = {
        let sess = Arc::clone(&session);
        let dtx = dead_tx.clone();
        let mut drx = dead_rx.clone();
        let mut shut = params.shutdown_rx.clone();
        let target = params.target.clone();
        let stream_idle = params.stream_idle;
        let sem = Arc::new(Semaphore::new(params.max_conns));
        tokio::spawn(async move {
            let mut relay_tasks = JoinSet::new();
            loop {
                while relay_tasks.try_join_next().is_some() {}
                let stream = tokio::select! {
                    r = sess.accept_stream() => match r {
                        Ok(s) => s,
                        Err(_) => break,
                    },
                    _ = wait_shutdown(&mut drx) => break,
                    _ = wait_shutdown(&mut shut) => break,
                };
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    tracing::warn!(target = %target, "reverse client concurrency cap reached");
                    continue;
                };
                let tgt = target.clone();
                let mut conn_dead = drx.clone();
                let mut conn_shut = shut.clone();
                relay_tasks.spawn(async move {
                    let _permit = permit;
                    let outbound = tokio::select! {
                        res = tokio::time::timeout(
                            Duration::from_secs(10),
                            TcpStream::connect(&tgt),
                        ) => match res {
                            Ok(Ok(s)) => s,
                            _ => return,
                        },
                        _ = wait_shutdown(&mut conn_dead) => return,
                        _ = wait_shutdown(&mut conn_shut) => return,
                    };
                    let _ = outbound.set_nodelay(true);
                    let (sr, sw) = stream.into_split();
                    let (or, ow) = outbound.into_split();
                    let _ = relay_split_bidirectional(sr, sw, or, ow, stream_idle, conn_dead).await;
                });
            }
            let _ = dtx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                while relay_tasks.join_next().await.is_some() {}
            })
            .await;
            relay_tasks.shutdown().await;
        })
    };

    let (mut ctrl_r, mut ctrl_w) = control.into_split();
    let mut shut_ctrl = params.shutdown_rx.clone();
    let mut dead_ctrl = dead_rx;
    let ping_interval = if params.idle_timeout_secs > 0 {
        Duration::from_secs((params.idle_timeout_secs / 3).max(1))
    } else {
        Duration::from_secs(20)
    };
    let jitter = params.shaping.keepalive_jitter;
    let remote_port = params.remote_port;
    let mut nonce: u64 = 1;
    let mut got_shutdown = false;
    let ping_sleep = tokio::time::sleep(jitter_duration(ping_interval, jitter));
    tokio::pin!(ping_sleep);

    loop {
        tokio::select! {
            _ = &mut ping_sleep => {
                let res = tokio::time::timeout(
                    Duration::from_secs(5),
                    async {
                        write_frame(&mut ctrl_w, &ReverseFrame::Ping { nonce }).await?;
                        ctrl_w.flush().await?;
                        Ok::<(), trojan_proto::ProtoError>(())
                    },
                ).await;
                if !matches!(res, Ok(Ok(()))) {
                    break;
                }
                nonce = nonce.wrapping_add(1);
                ping_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + jitter_duration(ping_interval, jitter));
            }
            frame_res = read_frame(&mut ctrl_r) => {
                match frame_res {
                    Ok(ReverseFrame::Ping { nonce: n }) => {
                        let res = tokio::time::timeout(Duration::from_secs(5), async {
                            write_frame(&mut ctrl_w, &ReverseFrame::Pong { nonce: n }).await?;
                            ctrl_w.flush().await?;
                            Ok::<(), trojan_proto::ProtoError>(())
                        }).await;
                        if !matches!(res, Ok(Ok(()))) {
                            break;
                        }
                    }
                    Ok(ReverseFrame::Pong { .. }) => {}
                    Ok(other) => {
                        tracing::debug!(frame = ?other, "ignoring unexpected server reverse frame");
                    }
                    Err(_) => break,
                }
            }
            _ = wait_shutdown(&mut dead_ctrl) => break,
            _ = wait_shutdown(&mut shut_ctrl) => {
                got_shutdown = true;
                break;
            }
        }
    }

    // Send UnbindReq cleanly after breaking on shutdown (never raced against drain_task).
    if got_shutdown {
        let _ = tokio::time::timeout(Duration::from_secs(3), async {
            let _ = write_frame(
                &mut ctrl_w,
                &ReverseFrame::UnbindReq { port: remote_port },
            )
            .await;
            let _ = ctrl_w.flush().await;
        })
        .await;
    }

    // Signal accept_task AND close the smux session BEFORE awaiting accept_task to prevent deadlock.
    let _ = dead_tx.send(true);
    session.close().await;
    let _ = accept_task.await;
    Ok(())
}

async fn run_reverse_forward_loop_with_stack(
    params: ReverseForwardParams,
    transport_stack: ClientTransportStack,
) {
    let mut shutdown = params.shutdown_rx.clone();
    let mut delay = Duration::from_secs(1);
    let max_delay = Duration::from_secs(30);

    loop {
        if *shutdown.borrow() {
            return;
        }
        let started = Instant::now();
        match run_reverse_forward_once_with_stack(&params, &transport_stack, None).await {
            Ok(()) => {
                if *shutdown.borrow() {
                    return;
                }
                if started.elapsed() >= HEALTHY_UPTIME_FOR_BACKOFF_RESET {
                    delay = Duration::from_secs(1);
                }
                let jitter = Duration::from_millis(rand::rng().random_range(0..=500));
                let sleep_dur = (delay + jitter).min(max_delay);
                tracing::warn!(
                    remote_port = params.remote_port,
                    retry_in_ms = sleep_dur.as_millis() as u64,
                    "reverse forward closed; reconnecting with backoff"
                );
                tokio::select! {
                    _ = tokio::time::sleep(sleep_dur) => {}
                    _ = wait_shutdown(&mut shutdown) => return,
                }
                delay = (delay * 2).min(max_delay);
            }
            Err(true) => {
                tracing::error!(
                    remote_port = params.remote_port,
                    "reverse forward permanently rejected; stopping retry loop"
                );
                return;
            }
            Err(false) => {
                let jitter = Duration::from_millis(rand::rng().random_range(0..=500));
                let sleep_dur = (delay + jitter).min(max_delay);
                tracing::warn!(
                    remote_port = params.remote_port,
                    retry_in_ms = sleep_dur.as_millis() as u64,
                    "reverse forward disconnected; retrying"
                );
                tokio::select! {
                    _ = tokio::time::sleep(sleep_dur) => {}
                    _ = wait_shutdown(&mut shutdown) => return,
                }
                delay = (delay * 2).min(max_delay);
            }
        }
    }
}

fn jitter_duration(base: Duration, jitter: f64) -> Duration {
    if jitter <= 0.0 || jitter >= 1.0 {
        return base;
    }
    let delta: f64 = 2.0 * rand::rng().random::<f64>() - 1.0;
    let scaled = base.as_secs_f64() * (1.0 + jitter * delta);
    Duration::from_secs_f64(scaled.max(0.05))
}

/// Forward-proxy UDS accept loop for `local-inbound` plugins (e.g. `plugin-socks5`).
///
/// Protocol on each accepted UDS stream:
/// 1. Plugin writes Trojan tail header: `CMD(1) + ATYP(1) + ADDR + PORT(2 BE) + CRLF(2)`.
/// 2. `trojan-rs` connects to the remote server (via `outbound_plugin_sock` if configured,
///    otherwise `TcpStream` wrapped by `ClientTransportStack`).
/// 3. `trojan-rs` writes the standard Trojan request header (`hash + CRLF + tail`) and
///    relays bidirectionally.
#[cfg(all(feature = "plugins", unix))]
pub async fn run_local_inbound_uds_loop(
    sock_path: PathBuf,
    remote_addr: String,
    user_hash: Arc<UserHash>,
    stack: ClientTransportStack,
    outbound_plugin_sock: Option<PathBuf>,
    idle_timeout: Option<Duration>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    run_local_inbound_uds_loop_inner(
        sock_path,
        None,
        remote_addr,
        String::new(),
        user_hash,
        stack,
        outbound_plugin_sock,
        idle_timeout,
        shutdown_rx,
    )
    .await
}

#[cfg(all(feature = "plugins", unix))]
#[allow(clippy::too_many_arguments)]
async fn run_local_inbound_uds_loop_inner(
    sock_path: PathBuf,
    prebound_listener: Option<tokio::net::UnixListener>,
    remote_addr: String,
    sni: String,
    user_hash: Arc<UserHash>,
    stack: ClientTransportStack,
    outbound_plugin_sock: Option<PathBuf>,
    idle_timeout: Option<Duration>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let effective_stack = if let Some(out_sock) = outbound_plugin_sock {
        build_plugin_uds_stack(out_sock, &remote_addr, &sni, LOCAL_INBOUND_CONNECT_TIMEOUT)?
    } else {
        stack
    };

    let listener = match prebound_listener {
        Some(l) => l,
        None => plugin_host::uds::bind_plugin_socket(&sock_path)?,
    };
    tracing::info!(sock = %sock_path.display(), "listening on local-inbound UDS forward bridge");

    let sem = Arc::new(Semaphore::new(DEFAULT_LOCAL_INBOUND_MAX_CONNS));
    let mut tasks = JoinSet::new();

    loop {
        while tasks.try_join_next().is_some() {}
        tokio::select! {
            _ = wait_shutdown(&mut shutdown_rx) => break,
            accept_res = listener.accept() => {
                let Ok((local_stream, _)) = accept_res else {
                    break;
                };
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    tracing::warn!(
                        sock = %sock_path.display(),
                        max_conns = DEFAULT_LOCAL_INBOUND_MAX_CONNS,
                        "local-inbound UDS concurrency cap reached; dropping connection"
                    );
                    continue;
                };
                let remote = remote_addr.clone();
                let hash = Arc::clone(&user_hash);
                let stack_c = effective_stack.clone();
                let shut_c = shutdown_rx.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(e) = handle_local_inbound_stream(
                        local_stream,
                        &remote,
                        &hash,
                        &stack_c,
                        idle_timeout,
                        shut_c,
                    )
                    .await
                    {
                        tracing::debug!(error = %e, "local-inbound forward stream ended");
                    }
                });
            }
        }
    }

    let _ = tokio::time::timeout(LOCAL_INBOUND_DRAIN_TIMEOUT, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    tasks.shutdown().await;
    let _ = std::fs::remove_file(&sock_path);
    Ok(())
}

#[cfg(all(feature = "plugins", unix))]
async fn handle_local_inbound_stream(
    mut local_stream: tokio::net::UnixStream,
    remote_addr: &str,
    user_hash: &UserHash,
    stack: &ClientTransportStack,
    idle_timeout: Option<Duration>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (cmd, target) = tokio::time::timeout(
        LOCAL_INBOUND_CONNECT_TIMEOUT,
        trojan_proto::read_trojan_tail(&mut local_stream),
    )
    .await
    .map_err(|_| "local-inbound header timeout")??;

    let mut upstream: trojan_core::BoxedStream = tokio::time::timeout(
        LOCAL_INBOUND_CONNECT_TIMEOUT,
        stack.connect(remote_addr),
    )
    .await
    .map_err(|_| "remote connect timeout")?
    .map_err(|e| format!("transport stack connect failed: {e}"))?;

    let hdr = trojan_proto::build_request_header(user_hash, cmd, &target)?;
    upstream.write_all(&hdr).await?;
    upstream.flush().await?;

    let (mut lr, mut lw) = tokio::io::split(local_stream);
    let (mut ur, mut uw) = tokio::io::split(upstream);
    let _ = relay_split_bidirectional(&mut lr, &mut lw, &mut ur, &mut uw, idle_timeout, shutdown_rx).await;
    Ok(())
}
