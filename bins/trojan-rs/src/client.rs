use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use smux_shaped::{Session as SmuxSession, ShapingConfig as SmuxShapingConfig, Version as SmuxVersion};
use transport_tls::{ClientTlsOptions, TlsClientConnector};
use trojan_proto::{
    BindCode, ReverseFrame, UserHash, build_reverse_header, read_frame, safe_hash_prefix,
    write_frame,
};
use ws_lite::{ClientConfig as WsClientConfig, connect as ws_connect};

use crate::config::AppConfig;
use crate::smux_cfg::build_smux_config;
use crate::util::{format_host_port, relay_split_bidirectional, wait_shutdown};

/// Minimum healthy session uptime before resetting reconnect backoff delay.
const HEALTHY_UPTIME_FOR_BACKOFF_RESET: Duration = Duration::from_secs(30);

/// Type-erased async stream so TLS / WSS / `ws_plain` share the same reverse client logic.
trait DynStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> DynStream for T {}

struct BoxedStream(Pin<Box<dyn DynStream>>);

impl AsyncRead for BoxedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.0.as_mut().poll_read(cx, buf)
    }
}

impl AsyncWrite for BoxedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.as_mut().poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.as_mut().poll_shutdown(cx)
    }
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

    let mut tasks = Vec::new();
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
            handshake_timeout: Duration::from_secs(cfg.handshake_timeout_secs.clamp(1, 15)),
            shaping,
            shutdown_rx: shutdown_rx.clone(),
        };
        tasks.push(tokio::spawn(async move {
            run_reverse_forward_loop(params).await;
        }));
    }

    for t in tasks {
        let _ = t.await;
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
    let mut ready_tx = ready_tx;
    let mut shut_startup = params.shutdown_rx.clone();

    let tcp = tokio::select! {
        _ = wait_shutdown(&mut shut_startup) => return Ok(()),
        res = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&params.remote_addr)) => {
            match res {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err(e.to_string()));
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
    let _ = tcp.set_nodelay(true);

    let mut underlay = tokio::select! {
        _ = wait_shutdown(&mut shut_startup) => return Ok(()),
        res = wrap_transport(
            tcp,
            params.tls_connector.as_deref(),
            params.ws_cfg.as_deref(),
            params.handshake_timeout,
        ) => {
            match res {
                Ok(s) => s,
                Err(e) => {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err(e));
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

async fn run_reverse_forward_loop(params: ReverseForwardParams) {
    let mut shutdown = params.shutdown_rx.clone();
    let mut delay = Duration::from_secs(1);
    let max_delay = Duration::from_secs(30);

    loop {
        if *shutdown.borrow() {
            return;
        }
        let started = Instant::now();
        match run_reverse_forward_once(&params, None).await {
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

async fn wrap_transport(
    tcp: TcpStream,
    tls: Option<&TlsClientConnector>,
    ws: Option<&WsClientConfig>,
    handshake_timeout: Duration,
) -> Result<BoxedStream, String> {
    let ws_timeout = if handshake_timeout.is_zero() {
        Duration::from_secs(15)
    } else {
        handshake_timeout
    };
    match (tls, ws) {
        (Some(tls_conn), Some(ws_cfg)) => {
            let tls_stream = tls_conn.connect(tcp, None).await.map_err(|e| e.to_string())?;
            let ws_stream = tokio::time::timeout(ws_timeout, ws_connect(tls_stream, ws_cfg))
                .await
                .map_err(|_| "wss handshake timeout".to_owned())?
                .map_err(|e| e.to_string())?;
            Ok(BoxedStream(Box::pin(ws_stream)))
        }
        (Some(tls_conn), None) => {
            let tls_stream = tls_conn.connect(tcp, None).await.map_err(|e| e.to_string())?;
            Ok(BoxedStream(Box::pin(tls_stream)))
        }
        (None, Some(ws_cfg)) => {
            let ws_stream = tokio::time::timeout(ws_timeout, ws_connect(tcp, ws_cfg))
                .await
                .map_err(|_| "ws_plain handshake timeout".to_owned())?
                .map_err(|e| e.to_string())?;
            Ok(BoxedStream(Box::pin(ws_stream)))
        }
        (None, None) => Ok(BoxedStream(Box::pin(tcp))),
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
