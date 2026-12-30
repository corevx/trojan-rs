use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::BytesMut;
use secrecy::SecretString;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{Notify, Semaphore, watch};
use tokio_rustls::TlsAcceptor;

use smux_shaped::{
    Config as SmuxConfig, DEFAULT_MAX_FRAME_SIZE, DEFAULT_MAX_RECEIVE_BUFFER, Session as SmuxSession,
    ShapingConfig as SmuxShapingConfig, Version as SmuxVersion,
};
use transport_tls::{
    HotReloadCertResolver, InnerDemux, OuterDemux, PrefixedStream, ServerTlsOptions, TlsMinVersion,
    accept_tls_or_fallback, build_server_config, demux_http_or_trojan, relay_half_close,
};
use trojan_proto::{
    Authenticator, BindCode, Command, DEFAULT_MAX_LISTENER_CONNS, IpQuotaTracker, PortGuard,
    PortRegistry, ReverseFrame, ReverseUserAcl, RewindStream, SniffConfig, SniffOutcome,
    TargetAddr, TrojanRequest, UserHash, encode_udp_packet, parse_port_ranges, read_frame,
    read_udp_packet, sniff_and_auth, write_frame,
};
use ws_lite::{ServerConfig as WsServerConfig, ServerHandshakeOutcome, accept_with_preread};

use crate::config::{AppConfig, ConfigError};
use crate::util::{
    format_host_port, relay_split_bidirectional, relay_stream_and_split, safe_hash_prefix,
    wait_shutdown,
};

/// Handle for an active server instance (used by CLI and integration tests).
pub struct RunningServer {
    pub tls_addr: Option<SocketAddr>,
    pub plain_ws_addr: Option<SocketAddr>,
    pub cert_resolver: Option<Arc<HotReloadCertResolver>>,
    pub registry: Arc<PortRegistry>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl RunningServer {
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub async fn wait(self) {
        for task in self.tasks {
            let _ = task.await;
        }
    }

    pub async fn shutdown_and_wait(self) {
        self.shutdown();
        self.wait().await;
    }
}

struct ServerState {
    auth: Arc<Authenticator>,
    registry: Arc<PortRegistry>,
    ip_quota: Arc<IpQuotaTracker>,
    handshake_sem: Arc<Semaphore>,
    fallback_sem: Arc<Semaphore>,
    handshake_timeout: Duration,
    sniff_cfg: SniffConfig,
    ws_enabled: bool,
    ws_cfg: WsServerConfig,
    fallback_target: Option<String>,
    plain_http_response: Arc<Vec<u8>>,
    reverse_enabled: bool,
    reverse_idle_timeout: u64,
    reverse_stream_buffer: usize,
    reverse_stream_idle: Option<Duration>,
    reverse_max_conns_per_port: usize,
    shaping: SmuxShapingConfig,
    next_session_id: AtomicU64,
    shutdown_rx: watch::Receiver<bool>,
}

/// Start server listeners and return a `RunningServer` handle immediately once bound.
pub async fn start_server(
    cfg: AppConfig,
    shutdown_tx: watch::Sender<bool>,
) -> Result<RunningServer, Box<dyn std::error::Error + Send + Sync>> {
    cfg.validate()?;
    let shutdown_rx = shutdown_tx.subscribe();

    let mut auth = Authenticator::new();
    for pw in cfg.all_passwords() {
        let secret = SecretString::from(pw.to_owned());
        auth.add_password(&secret);
    }

    let cooldown = Duration::from_secs(cfg.reverse.preempt_min_interval_secs.min(10));
    let alert_window = Duration::from_secs(cfg.reverse.preempt_min_interval_secs.max(60));
    let registry = Arc::new(PortRegistry::with_preempt_policy(alert_window, cooldown));

    for u in &cfg.reverse.users {
        let ranges = parse_port_ranges(&u.allow_ports)?;
        let bind_host = if u.bind_host.is_empty() {
            cfg.reverse.default_bind_host.clone()
        } else {
            u.bind_host.clone()
        };
        let max_listeners = if u.max_listeners == 0 {
            1
        } else {
            u.max_listeners
        };
        let same_user_preempt = u.same_user_preempt.unwrap_or(cfg.reverse.same_user_preempt);
        let user_hash = UserHash::from_password(u.password.expose());
        registry.set_user_acl(
            user_hash,
            ReverseUserAcl {
                bind_host,
                max_listeners,
                allow_ports: ranges,
                same_user_preempt,
            },
        );
    }

    let plain_http_response = Arc::new(cfg.load_plain_http_response()?);
    let handshake_timeout = Duration::from_secs(cfg.handshake_timeout_secs);
    let ws_cfg = WsServerConfig {
        path: Some(cfg.websocket.normalized_path().to_owned()),
        host: if cfg.websocket.host.is_empty() {
            None
        } else {
            Some(cfg.websocket.host.clone())
        },
        max_header_bytes: 16 * 1024,
        require_client_mask: !cfg.websocket.allow_unmasked_client,
        auto_pong: true,
    };

    let state = Arc::new(ServerState {
        auth: Arc::new(auth),
        registry: Arc::clone(&registry),
        ip_quota: Arc::new(IpQuotaTracker::new(cfg.ip_limit)),
        handshake_sem: Arc::new(Semaphore::new(cfg.max_handshake_concurrency)),
        fallback_sem: Arc::new(Semaphore::new(cfg.max_fallback_concurrency)),
        handshake_timeout,
        sniff_cfg: SniffConfig {
            sniff_window: Duration::from_millis(2500),
            tail_timeout: handshake_timeout,
        },
        ws_enabled: cfg.websocket.enabled,
        ws_cfg,
        fallback_target: cfg.fallback_target(),
        plain_http_response,
        reverse_enabled: cfg.reverse.enabled,
        reverse_idle_timeout: cfg.reverse.idle_timeout,
        reverse_stream_buffer: cfg.reverse.stream_buffer.max(65_536),
        reverse_stream_idle: cfg
            .reverse
            .effective_stream_idle_secs()
            .map(Duration::from_secs),
        reverse_max_conns_per_port: if cfg.reverse.max_conns_per_port == 0 {
            DEFAULT_MAX_LISTENER_CONNS
        } else {
            cfg.reverse.max_conns_per_port
        },
        shaping: SmuxShapingConfig {
            frame_min: cfg.shaping.frame_min,
            frame_max: cfg.shaping.frame_max,
            keepalive_jitter: cfg.shaping.keepalive_jitter,
        },
        next_session_id: AtomicU64::new(1),
        shutdown_rx: shutdown_rx.clone(),
    });

    let mut tasks = Vec::new();
    let mut tls_addr = None;
    let mut plain_ws_addr = None;
    let mut cert_resolver = None;

    let primary_addr = cfg.listen_addr()?;
    let primary_is_plain_ws = cfg.websocket.plain && cfg.websocket.plain_port == 0;

    if primary_is_plain_ws {
        let listener = bind_high_backlog_listener(primary_addr)?;
        let bound = listener.local_addr()?;
        plain_ws_addr = Some(bound);
        tracing::info!(addr = %bound, path = %cfg.websocket.normalized_path(), "listening (ws_plain)");
        let st = Arc::clone(&state);
        tasks.push(spawn_dedicated_accept_thread(
            "accept-ws",
            listener,
            tokio::runtime::Handle::current(),
            shutdown_rx.clone(),
            move |std_stream, peer, handle| {
                let st_conn = Arc::clone(&st);
                handle.spawn(async move {
                    if let Ok(stream) = TcpStream::from_std(std_stream) {
                        handle_plain_ws_conn(stream, peer, st_conn).await;
                    }
                });
            },
        )?);
    } else {
        let min_version = match cfg.ssl.min_tls_version.as_str() {
            "1.3" | "tls1.3" | "TLS1.3" => TlsMinVersion::Tls13,
            _ => TlsMinVersion::Tls12,
        };
        let alpn: Vec<Vec<u8>> = cfg
            .ssl
            .alpn
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| s.as_bytes().to_vec())
            .collect();
        let mut tls_opts =
            ServerTlsOptions::new(PathBuf::from(&cfg.ssl.cert), PathBuf::from(&cfg.ssl.key));
        tls_opts.alpn = alpn;
        tls_opts.min_version = min_version;
        if cfg.ssl.verify_hostname && !cfg.ssl.sni.is_empty() {
            tls_opts.verify_sni = true;
            tls_opts.expected_sni = Some(cfg.ssl.sni.clone());
        }
        tls_opts.handshake_timeout = handshake_timeout;
        tls_opts.cert_check_rate = Duration::from_secs(cfg.ssl.cert_check_rate.max(1));
        tls_opts.reuse_session = cfg.ssl.reuse_session.unwrap_or(true);

        let (tls_cfg, resolver) = build_server_config(&tls_opts)?;
        let reload_task = resolver.spawn_reloader(tls_opts.cert_check_rate, shutdown_rx.clone());
        tasks.push(reload_task);
        cert_resolver = Some(resolver);

        let acceptor = TlsAcceptor::from(tls_cfg);
        let listener = bind_high_backlog_listener(primary_addr)?;
        let bound = listener.local_addr()?;
        tls_addr = Some(bound);
        tracing::info!(
            addr = %bound,
            ws = state.ws_enabled,
            reverse = state.reverse_enabled,
            "listening (tls)"
        );
        let st = Arc::clone(&state);
        tasks.push(spawn_dedicated_accept_thread(
            "accept-tls",
            listener,
            tokio::runtime::Handle::current(),
            shutdown_rx.clone(),
            move |std_stream, peer, handle| {
                let st_conn = Arc::clone(&st);
                let acc = acceptor.clone();
                handle.spawn(async move {
                    if let Ok(stream) = TcpStream::from_std(std_stream) {
                        handle_tls_conn(stream, peer, acc, st_conn).await;
                    }
                });
            },
        )?);

        if let Some(ws_addr) = cfg.plain_ws_listen_addr()? {
            let ws_listener = bind_high_backlog_listener(ws_addr)?;
            let ws_bound = ws_listener.local_addr()?;
            plain_ws_addr = Some(ws_bound);
            tracing::info!(
                addr = %ws_bound,
                path = %cfg.websocket.normalized_path(),
                "listening (ws_plain, shared PortRegistry)"
            );
            let st = Arc::clone(&state);
            tasks.push(spawn_dedicated_accept_thread(
                "accept-ws",
                ws_listener,
                tokio::runtime::Handle::current(),
                shutdown_rx.clone(),
                move |std_stream, peer, handle| {
                    let st_conn = Arc::clone(&st);
                    handle.spawn(async move {
                        if let Ok(stream) = TcpStream::from_std(std_stream) {
                            handle_plain_ws_conn(stream, peer, st_conn).await;
                        }
                    });
                },
            )?);
        }
    }

    Ok(RunningServer {
        tls_addr,
        plain_ws_addr,
        cert_resolver,
        registry,
        shutdown_tx,
        tasks,
    })
}

/// Run the server until `shutdown_rx` triggers.
pub async fn run_server(
    cfg: AppConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (tx, _rx) = watch::channel(false);
    let server = start_server(cfg, tx).await?;
    wait_shutdown(&mut shutdown_rx).await;
    server.shutdown_and_wait().await;
    Ok(())
}

/// Helper to build a `ServerTlsOptions` error-checked from `AppConfig`.
pub fn _check_config_addr(cfg: &AppConfig) -> Result<SocketAddr, ConfigError> {
    cfg.listen_addr()
}

const ACCEPT_BACKLOG: u32 = 4096;

/// Bind a TCP listener with `SO_REUSEADDR` and a high listen backlog (`4096`)
/// to prevent SYN-queue drops under burst TLS waves (C256–C1000+).
fn bind_high_backlog_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(ACCEPT_BACKLOG)
}

/// Run `listener.accept()` on a dedicated single-thread OS accept runtime so
/// CPU-heavy TLS handshakes on the main workers can never starve `accept()`.
/// Exits immediately on `shutdown_rx` and drops the listener cleanly.
fn spawn_dedicated_accept_thread<F>(
    thread_name: &'static str,
    listener: TcpListener,
    main_handle: tokio::runtime::Handle,
    mut shutdown_rx: watch::Receiver<bool>,
    dispatch: F,
) -> io::Result<tokio::task::JoinHandle<()>>
where
    F: Fn(std::net::TcpStream, SocketAddr, &tokio::runtime::Handle) + Send + 'static,
{
    let std_listener = listener.into_std()?;
    std_listener.set_nonblocking(true)?;

    let join = std::thread::Builder::new()
        .name(thread_name.to_owned())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    tracing::error!(thread = thread_name, error = %err, "accept runtime init failed");
                    return;
                }
            };
            rt.block_on(async move {
                let listener = match TcpListener::from_std(std_listener) {
                    Ok(l) => l,
                    Err(err) => {
                        tracing::error!(thread = thread_name, error = %err, "accept listener wrap failed");
                        return;
                    }
                };
                loop {
                    let accepted = tokio::select! {
                        res = listener.accept() => res,
                        _ = wait_shutdown(&mut shutdown_rx) => return,
                    };
                    let (stream, peer) = match accepted {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::warn!(thread = thread_name, error = %err, "accept error");
                            tokio::select! {
                                _ = wait_shutdown(&mut shutdown_rx) => return,
                                _ = async {
                                    std::thread::sleep(Duration::from_millis(20));
                                } => continue,
                            }
                        }
                    };
                    if let Ok(std_stream) = stream.into_std() {
                        let _ = std_stream.set_nonblocking(true);
                        let _ = std_stream.set_nodelay(true);
                        dispatch(std_stream, peer, &main_handle);
                    }
                }
            });
        })?;

    Ok(tokio::task::spawn_blocking(move || {
        let _ = join.join();
    }))
}

async fn handle_tls_conn(
    stream: TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    state: Arc<ServerState>,
) {
    let permit = match Arc::clone(&state.handshake_sem).try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            tracing::warn!(peer = %peer, "handshake concurrency limit reached; dropping connection");
            return;
        }
    };

    let outer = match accept_tls_or_fallback(stream, &acceptor, state.handshake_timeout).await {
        Ok(o) => o,
        Err(err) => {
            tracing::debug!(peer = %peer, error = %err, "tls handshake failed");
            return;
        }
    };

    match outer {
        OuterDemux::Eof => {}
        OuterDemux::NonTls(prefixed) => {
            drop(permit);
            handle_fallback(prefixed, peer, &state).await;
        }
        OuterDemux::Tls(tls_stream) => {
            let inner = match demux_http_or_trojan(*tls_stream, state.sniff_cfg.sniff_window).await {
                Ok(i) => i,
                Err(err) => {
                    tracing::debug!(peer = %peer, error = %err, "inner demux failed");
                    return;
                }
            };
            match inner {
                InnerDemux::Eof => {}
                InnerDemux::Http { prefix, stream } => {
                    if state.ws_enabled {
                        let ws_res = tokio::time::timeout(
                            state.handshake_timeout,
                            accept_with_preread(stream, &prefix, &state.ws_cfg),
                        )
                        .await;
                        match ws_res {
                            Ok(Ok(ServerHandshakeOutcome::Accepted(ws))) => {
                                handle_trojan_transport(
                                    RewindStream::new(ws),
                                    peer,
                                    permit,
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
                    handle_trojan_transport(rew, peer, permit, state).await;
                }
            }
        }
    }
}

async fn handle_plain_ws_conn(stream: TcpStream, peer: SocketAddr, state: Arc<ServerState>) {
    let permit = match Arc::clone(&state.handshake_sem).try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            tracing::warn!(peer = %peer, "ws_plain handshake concurrency limit reached; dropping connection");
            return;
        }
    };

    let ws_res = tokio::time::timeout(
        state.handshake_timeout,
        accept_with_preread(stream, &[], &state.ws_cfg),
    )
    .await;

    match ws_res {
        Ok(Ok(ServerHandshakeOutcome::Accepted(ws))) => {
            handle_trojan_transport(RewindStream::new(ws), peer, permit, state).await;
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

async fn handle_trojan_transport<S>(
    mut stream: RewindStream<S>,
    peer: SocketAddr,
    permit: tokio::sync::OwnedSemaphorePermit,
    state: Arc<ServerState>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let outcome = match sniff_and_auth(&mut stream, &state.auth, &state.sniff_cfg).await {
        Ok(o) => o,
        Err(err) => {
            tracing::debug!(peer = %peer, error = %err, "trojan sniff error");
            return;
        }
    };
    drop(permit);

    match outcome {
        SniffOutcome::Fallback { reason } => {
            tracing::debug!(peer = %peer, reason = ?reason, "falling back non-trojan connection");
            handle_fallback(stream, peer, &state).await;
        }
        SniffOutcome::Trojan { request } => {
            let hash_prefix = safe_hash_prefix(request.user_hash.prefix());
            let _quota = state.ip_quota.try_acquire(&request.user_hash, peer.ip());
            if _quota.is_none() {
                tracing::warn!(peer = %peer, user = hash_prefix, "IP quota exceeded");
                return;
            }
            tracing::debug!(
                peer = %peer,
                user = hash_prefix,
                cmd = ?request.command,
                "trojan request authenticated"
            );

            match request.command {
                Command::Connect => {
                    if request.is_mux_conn() {
                        handle_mux_session(stream, peer, request, state).await;
                    } else {
                        handle_connect(stream, peer, request, state).await;
                    }
                }
                Command::Mux => {
                    handle_mux_session(stream, peer, request, state).await;
                }
                Command::UdpAssociate => {
                    handle_udp_associate(stream, peer, request, state).await;
                }
                Command::Reverse => {
                    if state.reverse_enabled {
                        handle_reverse_session(stream, peer, request, SmuxVersion::V1, state).await;
                    } else {
                        tracing::warn!(peer = %peer, user = hash_prefix, "reverse disabled; rejecting");
                    }
                }
                Command::ReverseV2 => {
                    if state.reverse_enabled {
                        handle_reverse_session(stream, peer, request, SmuxVersion::V2, state).await;
                    } else {
                        tracing::warn!(peer = %peer, user = hash_prefix, "reverse disabled; rejecting v2");
                    }
                }
            }
        }
    }
}

async fn handle_fallback<S>(mut client: S, peer: SocketAddr, state: &ServerState)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Ok(_fb_permit) = Arc::clone(&state.fallback_sem).try_acquire_owned() else {
        tracing::warn!(peer = %peer, "fallback concurrency limit reached; dropping connection");
        return;
    };
    if let Some(ref target) = state.fallback_target {
        match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(target)).await {
            Ok(Ok(mut upstream)) => {
                let _ = upstream.set_nodelay(true);
                let _ = relay_half_close(&mut client, &mut upstream, Duration::from_secs(30)).await;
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
    if !state.plain_http_response.is_empty() {
        let _ = client.write_all(&state.plain_http_response).await;
        let _ = client.flush().await;
        let _ = client.shutdown().await;
    }
}

async fn connect_target_addr(target: &TargetAddr) -> io::Result<TcpStream> {
    match &target.addr {
        trojan_proto::Address::Ipv4(v4) => {
            TcpStream::connect(SocketAddr::new(IpAddr::V4(*v4), target.port)).await
        }
        trojan_proto::Address::Ipv6(v6) => {
            TcpStream::connect(SocketAddr::new(IpAddr::V6(*v6), target.port)).await
        }
        trojan_proto::Address::Domain(d) => {
            let host_port = format_host_port(d, target.port);
            TcpStream::connect(host_port).await
        }
    }
}

async fn handle_connect<S>(
    stream: S,
    peer: SocketAddr,
    req: TrojanRequest,
    state: Arc<ServerState>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let upstream = match tokio::time::timeout(
        Duration::from_secs(10),
        connect_target_addr(&req.target),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            tracing::debug!(peer = %peer, target = %target_addr_to_string(&req.target), error = %err, "connect dial failed");
            return;
        }
        Err(_) => {
            tracing::debug!(peer = %peer, target = %target_addr_to_string(&req.target), "connect dial timed out");
            return;
        }
    };
    let _ = upstream.set_nodelay(true);
    let (ur, uw) = upstream.into_split();
    let _ = relay_stream_and_split(stream, ur, uw, None, state.shutdown_rx.clone()).await;
}

async fn handle_udp_associate<S>(
    mut stream: S,
    peer: SocketAddr,
    _req: TrojanRequest,
    state: Arc<ServerState>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let socket = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => Arc::new(s),
        Err(err) => {
            tracing::warn!(peer = %peer, error = %err, "failed to bind UDP socket");
            return;
        }
    };
    let (mut sr, mut sw) = tokio::io::split(&mut stream);
    let mut shutdown = state.shutdown_rx.clone();
    let sock_tx = Arc::clone(&socket);
    let sock_rx = socket;

    let read_from_client = async {
        loop {
            let pkt = tokio::select! {
                res = read_udp_packet(&mut sr) => match res {
                    Ok(p) => p,
                    Err(_) => break,
                },
                _ = wait_shutdown(&mut shutdown) => break,
            };
            let dest = target_addr_to_string(&pkt.target);
            if let Ok(addrs) = tokio::net::lookup_host(&dest).await
                && let Some(addr) = addrs.into_iter().next()
            {
                let _ = sock_tx.send_to(&pkt.payload, addr).await;
            }
        }
    };

    let mut shutdown2 = state.shutdown_rx.clone();
    let write_to_client = async {
        let mut buf = vec![0u8; 8192];
        loop {
            let res = tokio::select! {
                r = sock_rx.recv_from(&mut buf) => r,
                _ = wait_shutdown(&mut shutdown2) => break,
            };
            let (n, src_addr) = match res {
                Ok(pair) => pair,
                Err(_) => break,
            };
            let target = TargetAddr::from_ip_port(src_addr.ip(), src_addr.port());
            if let Some(payload) = buf.get(..n)
                && let Ok(encoded) = encode_udp_packet(&target, payload)
                && sw.write_all(&encoded).await.is_err()
            {
                break;
            }
        }
    };

    tokio::select! {
        _ = read_from_client => {},
        _ = write_to_client => {},
    }
}

async fn handle_mux_session<S>(
    stream: S,
    peer: SocketAddr,
    req: TrojanRequest,
    state: Arc<ServerState>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let smux_cfg = build_smux_config(
        SmuxVersion::V1,
        state.reverse_idle_timeout,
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
    let hash_prefix = safe_hash_prefix(req.user_hash.prefix()).to_owned();
    let mut shutdown = state.shutdown_rx.clone();
    loop {
        let mux_stream = tokio::select! {
            res = session.accept_stream() => match res {
                Ok(s) => s,
                Err(_) => break,
            },
            _ = wait_shutdown(&mut shutdown) => break,
        };
        let st = Arc::clone(&state);
        let hp = hash_prefix.clone();
        tokio::spawn(async move {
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
            if let Ok(Ok(upstream)) =
                tokio::time::timeout(Duration::from_secs(10), connect_target_addr(&target)).await
            {
                let _ = upstream.set_nodelay(true);
                let (sr, sw) = s.into_split();
                let (ur, uw) = upstream.into_split();
                let _ = relay_split_bidirectional(sr, sw, ur, uw, None, st.shutdown_rx.clone()).await;
            }
        });
    }
    session.close().await;
}

async fn handle_reverse_session<S>(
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
    let hash_prefix = safe_hash_prefix(user_hash.prefix()).to_owned();
    let client_ip: IpAddr = peer.ip();

    let smux_cfg = build_smux_config(
        smux_version,
        state.reverse_idle_timeout,
        state.reverse_stream_buffer,
        state.shaping,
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

    let first_frame = match tokio::time::timeout(state.handshake_timeout, read_frame(&mut control)).await
    {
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

    let preempt_notify = Arc::new(Notify::new());
    let bind_res = state.registry.try_bind(
        &user_hash,
        session_id,
        requested_port,
        Some(client_ip),
        Some(Arc::clone(&preempt_notify)),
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
        let preempt = Arc::clone(&preempt_notify);
        let max_conns = state.reverse_max_conns_per_port;
        let stream_idle = state.reverse_stream_idle;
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
                preempt,
                max_conns,
                stream_idle,
                port_guard,
            )
            .await;
        })
    };

    let mut shutdown = state.shutdown_rx.clone();
    let mut dead_rx = session_dead_rx;
    let control_read_timeout = if state.reverse_idle_timeout > 0 {
        Some(Duration::from_secs(state.reverse_idle_timeout.saturating_mul(2)))
    } else {
        None
    };

    loop {
        let frame_res = tokio::select! {
            r = read_frame_opt_timeout(&mut control, control_read_timeout) => r,
            _ = preempt_notify.notified() => {
                tracing::info!(user = %hash_prefix, port = requested_port, "reverse session preempted");
                break;
            }
            _ = wait_shutdown(&mut dead_rx) => break,
            _ = wait_shutdown(&mut shutdown) => break,
        };

        match frame_res {
            Ok(ReverseFrame::Ping { nonce }) => {
                let write_res = tokio::time::timeout(
                    Duration::from_secs(5),
                    async {
                        write_frame(&mut control, &ReverseFrame::Pong { nonce }).await?;
                        control.flush().await?;
                        Ok::<(), trojan_proto::ProtoError>(())
                    },
                )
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

    let _ = session_dead_tx.send(true);
    let _ = accept_task.await;
    // Guarantee complete cleanup even if accept_task exited early.
    state.registry.release_session(session_id);
    session.close().await;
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
    preempt_notify: Arc<Notify>,
    max_conns: usize,
    stream_idle: Option<Duration>,
    port_guard: PortGuard,
) {
    let sem = Arc::new(Semaphore::new(max_conns));
    loop {
        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = preempt_notify.notified() => break,
            _ = wait_shutdown(&mut dead_rx) => break,
            _ = wait_shutdown(&mut shutdown_rx) => break,
        };
        let (visitor, visitor_addr) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(user = %hash_prefix, port, error = %err, "reverse listener accept error");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let _ = visitor.set_nodelay(true);

        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
            tracing::warn!(user = %hash_prefix, port, "reverse listener concurrency cap reached; dropping visitor");
            continue;
        };

        let stream = match session.open_stream().await {
            Ok(s) => s,
            Err(err) => {
                tracing::warn!(user = %hash_prefix, port, error = %err, "reverse open_stream failed; tearing down listener");
                drop(permit);
                drop(visitor);
                // Signal control loop to tear down the session and release ALL port ownership.
                let _ = dead_tx.send(true);
                break;
            }
        };

        tracing::debug!(user = %hash_prefix, port, visitor = %visitor_addr, "reverse visitor accepted");
        let shut = dead_rx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let (vr, vw) = visitor.into_split();
            let (sr, sw) = stream.into_split();
            let _ = relay_split_bidirectional(vr, vw, sr, sw, stream_idle, shut).await;
        });
    }
    drop(listener);
    drop(port_guard);
}

async fn read_frame_opt_timeout<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Option<Duration>,
) -> io::Result<ReverseFrame> {
    match timeout {
        Some(dur) => match tokio::time::timeout(dur, read_frame(reader)).await {
            Ok(Ok(f)) => Ok(f),
            Ok(Err(e)) => Err(io::Error::new(io::ErrorKind::InvalidData, e)),
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "control frame timeout")),
        },
        None => read_frame(reader)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
    }
}

async fn bind_tcp_with_preempt_retry(addr: &str, was_preempted: bool) -> io::Result<TcpListener> {
    let parsed: SocketAddr = addr.parse().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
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

pub(crate) fn build_smux_config(
    version: SmuxVersion,
    idle_timeout_secs: u64,
    stream_buffer: usize,
    shaping: SmuxShapingConfig,
) -> SmuxConfig {
    let mut cfg = SmuxConfig::default();
    cfg.version = version;
    cfg.max_stream_buffer = stream_buffer.max(65_536);
    cfg.max_receive_buffer = cfg.max_stream_buffer.max(DEFAULT_MAX_RECEIVE_BUFFER);
    if shaping.frame_randomization_enabled() {
        let max_frame = shaping.frame_max.clamp(shaping.frame_min, usize::from(u16::MAX));
        cfg.max_frame_size = max_frame.max(DEFAULT_MAX_FRAME_SIZE).min(usize::from(u16::MAX));
        cfg.shaping = SmuxShapingConfig {
            frame_min: shaping.frame_min,
            frame_max: max_frame,
            keepalive_jitter: shaping.keepalive_jitter,
        };
    } else {
        cfg.shaping = SmuxShapingConfig {
            frame_min: 0,
            frame_max: 0,
            keepalive_jitter: shaping.keepalive_jitter,
        };
    }
    if idle_timeout_secs == 0 {
        cfg.keepalive_disabled = true;
    } else {
        let interval = (idle_timeout_secs / 3).clamp(1, 10);
        cfg.keepalive_interval = Duration::from_secs(interval);
        cfg.keepalive_timeout = Duration::from_secs(interval * 3);
    }
    cfg
}

fn target_addr_to_string(target: &TargetAddr) -> String {
    match &target.addr {
        trojan_proto::Address::Ipv4(v4) => format!("{v4}:{}", target.port),
        trojan_proto::Address::Ipv6(v6) => format!("[{v6}]:{}", target.port),
        trojan_proto::Address::Domain(d) => format_host_port(d, target.port),
    }
}
