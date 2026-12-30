mod accept;
mod handshake;
mod proxy;
mod reverse;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use secrecy::SecretString;
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;

use smux_shaped::ShapingConfig as SmuxShapingConfig;
use transport_tls::{HotReloadCertResolver, ServerTlsOptions, TlsMinVersion, build_server_config};
use trojan_proto::{
    Authenticator, DEFAULT_MAX_LISTENER_CONNS, IpQuotaTracker, PortRegistry, ReverseUserAcl,
    SniffConfig, UserHash, parse_port_ranges,
};
use ws_lite::ServerConfig as WsServerConfig;

use crate::config::{AppConfig, RunType};
use crate::util::wait_shutdown;

use accept::{bind_high_backlog_listener, spawn_dedicated_accept_thread};
use handshake::{handle_plain_ws_conn, handle_tls_conn};

const GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Handle for an active server instance (used by CLI and integration tests).
pub struct RunningServer {
    pub tls_addr: Option<SocketAddr>,
    pub plain_ws_addr: Option<SocketAddr>,
    pub cert_resolver: Option<Arc<HotReloadCertResolver>>,
    pub registry: Arc<PortRegistry>,
    shutdown_tx: watch::Sender<bool>,
    accept_threads: Vec<std::thread::JoinHandle<()>>,
    bg_tasks: Vec<JoinHandle<()>>,
    conn_tasks: Arc<Mutex<JoinSet<()>>>,
}

impl RunningServer {
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub async fn wait(self) {
        let threads = self.accept_threads;
        if !threads.is_empty() {
            let _ = tokio::task::spawn_blocking(move || {
                for th in threads {
                    let _ = th.join();
                }
            })
            .await;
        }
        for task in self.bg_tasks {
            let _ = task.await;
        }
        let mut set = self
            .conn_tasks
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        let _ = tokio::time::timeout(GRACEFUL_DRAIN_TIMEOUT, async {
            while set.join_next().await.is_some() {}
        })
        .await;
        set.shutdown().await;
    }

    pub async fn shutdown_and_wait(self) {
        self.shutdown();
        self.wait().await;
    }
}

pub(crate) struct ServerState {
    pub(crate) auth: Arc<Authenticator>,
    pub(crate) registry: Arc<PortRegistry>,
    pub(crate) ip_quota: Arc<IpQuotaTracker>,
    pub(crate) handshake_sem: Arc<Semaphore>,
    pub(crate) fallback_sem: Arc<Semaphore>,
    pub(crate) active_conn_sem: Arc<Semaphore>,
    pub(crate) handshake_timeout: Duration,
    pub(crate) connect_idle_timeout: Option<Duration>,
    pub(crate) udp_idle_timeout: Option<Duration>,
    pub(crate) mux_idle_timeout: Option<Duration>,
    pub(crate) mux_smux_idle_timeout: u64,
    pub(crate) mux_concurrency: Option<usize>,
    pub(crate) sniff_cfg: SniffConfig,
    pub(crate) ws_enabled: bool,
    pub(crate) ws_cfg: WsServerConfig,
    pub(crate) fallback_target: Option<String>,
    pub(crate) plain_http_response: Arc<Vec<u8>>,
    pub(crate) reverse_only: bool,
    pub(crate) egress_block_private: bool,
    pub(crate) reverse_enabled: bool,
    pub(crate) reverse_idle_timeout: u64,
    pub(crate) reverse_stream_buffer: usize,
    pub(crate) reverse_stream_idle: Option<Duration>,
    pub(crate) reverse_max_conns_per_port: usize,
    pub(crate) shaping: SmuxShapingConfig,
    pub(crate) next_session_id: AtomicU64,
    pub(crate) shutdown_rx: watch::Receiver<bool>,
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

    // Honor configured `preempt_min_interval_secs` explicitly (no silent .min(10) clamp).
    let cooldown = Duration::from_secs(cfg.reverse.preempt_min_interval_secs);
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
    let connect_idle_timeout =
        (cfg.connect_idle_timeout_secs > 0).then(|| Duration::from_secs(cfg.connect_idle_timeout_secs));
    let udp_idle_timeout =
        (cfg.udp_idle_timeout_secs > 0).then(|| Duration::from_secs(cfg.udp_idle_timeout_secs));
    let mux_idle_timeout = (cfg.mux.idle_timeout > 0)
        .then(|| Duration::from_secs(cfg.mux.idle_timeout))
        .or(connect_idle_timeout);
    let mux_smux_idle_timeout = if cfg.mux.idle_timeout > 0 {
        cfg.mux.idle_timeout
    } else {
        cfg.reverse.idle_timeout
    };
    let mux_concurrency = (cfg.mux.concurrency > 0).then_some(cfg.mux.concurrency);
    let reverse_only = cfg.run_type == RunType::Cascade;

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
        active_conn_sem: Arc::new(Semaphore::new(cfg.max_active_connections)),
        handshake_timeout,
        connect_idle_timeout,
        udp_idle_timeout,
        mux_idle_timeout,
        mux_smux_idle_timeout,
        mux_concurrency,
        sniff_cfg: SniffConfig {
            sniff_window: Duration::from_millis(2500),
            tail_timeout: handshake_timeout,
        },
        ws_enabled: cfg.websocket.enabled,
        ws_cfg,
        fallback_target: cfg.fallback_target(),
        plain_http_response,
        reverse_only,
        egress_block_private: cfg.egress_block_private,
        reverse_enabled: cfg.reverse.enabled || reverse_only,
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

    let mut accept_threads = Vec::new();
    let mut bg_tasks = Vec::new();
    let conn_tasks = Arc::new(Mutex::new(JoinSet::new()));
    let mut tls_addr = None;
    let mut plain_ws_addr = None;
    let mut cert_resolver = None;

    let primary_addr = cfg.listen_addr()?;
    let primary_is_plain_ws = cfg.websocket.plain && cfg.websocket.plain_port == 0;

    if primary_is_plain_ws {
        let listener = bind_high_backlog_listener(primary_addr)?;
        let bound = listener.local_addr()?;
        plain_ws_addr = Some(bound);
        tracing::info!(
            addr = %bound,
            path = %cfg.websocket.normalized_path(),
            reverse_only = state.reverse_only,
            "listening (ws_plain)"
        );
        let st = Arc::clone(&state);
        let ct = Arc::clone(&conn_tasks);
        accept_threads.push(spawn_dedicated_accept_thread(
            "accept-ws",
            listener,
            Arc::clone(&state.handshake_sem),
            tokio::runtime::Handle::current(),
            shutdown_rx.clone(),
            move |std_stream, peer, permit, handle| {
                let st_conn = Arc::clone(&st);
                let fut = async move {
                    if let Ok(stream) = TcpStream::from_std(std_stream) {
                        handle_plain_ws_conn(stream, peer, permit, st_conn).await;
                    }
                };
                if let Ok(mut set) = ct.lock() {
                    while set.try_join_next().is_some() {}
                    set.spawn_on(fut, handle);
                } else {
                    handle.spawn(fut);
                }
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
        bg_tasks.push(resolver.spawn_reloader(tls_opts.cert_check_rate, shutdown_rx.clone()));
        cert_resolver = Some(resolver);

        let acceptor = TlsAcceptor::from(tls_cfg);
        let listener = bind_high_backlog_listener(primary_addr)?;
        let bound = listener.local_addr()?;
        tls_addr = Some(bound);
        tracing::info!(
            addr = %bound,
            ws = state.ws_enabled,
            reverse = state.reverse_enabled,
            reverse_only = state.reverse_only,
            "listening (tls)"
        );
        let st = Arc::clone(&state);
        let ct = Arc::clone(&conn_tasks);
        accept_threads.push(spawn_dedicated_accept_thread(
            "accept-tls",
            listener,
            Arc::clone(&state.handshake_sem),
            tokio::runtime::Handle::current(),
            shutdown_rx.clone(),
            move |std_stream, peer, permit, handle| {
                let st_conn = Arc::clone(&st);
                let acc = acceptor.clone();
                let fut = async move {
                    if let Ok(stream) = TcpStream::from_std(std_stream) {
                        handle_tls_conn(stream, peer, acc, permit, st_conn).await;
                    }
                };
                if let Ok(mut set) = ct.lock() {
                    while set.try_join_next().is_some() {}
                    set.spawn_on(fut, handle);
                } else {
                    handle.spawn(fut);
                }
            },
        )?);

        if let Some(ws_addr) = cfg.plain_ws_listen_addr()? {
            let ws_listener = bind_high_backlog_listener(ws_addr)?;
            let ws_bound = ws_listener.local_addr()?;
            plain_ws_addr = Some(ws_bound);
            tracing::info!(
                addr = %ws_bound,
                path = %cfg.websocket.normalized_path(),
                reverse_only = state.reverse_only,
                "listening (ws_plain, shared PortRegistry)"
            );
            let st = Arc::clone(&state);
            let ct = Arc::clone(&conn_tasks);
            accept_threads.push(spawn_dedicated_accept_thread(
                "accept-ws",
                ws_listener,
                Arc::clone(&state.handshake_sem),
                tokio::runtime::Handle::current(),
                shutdown_rx.clone(),
                move |std_stream, peer, permit, handle| {
                    let st_conn = Arc::clone(&st);
                    let fut = async move {
                        if let Ok(stream) = TcpStream::from_std(std_stream) {
                            handle_plain_ws_conn(stream, peer, permit, st_conn).await;
                        }
                    };
                    if let Ok(mut set) = ct.lock() {
                        while set.try_join_next().is_some() {}
                        set.spawn_on(fut, handle);
                    } else {
                        handle.spawn(fut);
                    }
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
        accept_threads,
        bg_tasks,
        conn_tasks,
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
