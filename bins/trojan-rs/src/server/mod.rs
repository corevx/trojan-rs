mod accept;
pub mod control;
mod handshake;
mod proxy;
mod reverse;

pub use control::{ControlAuthClient, MetricsSnapshot, ServerMetrics};

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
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
use trojan_core::{DirectDialer, HotSwap, ReloadablePolicy};
use trojan_proto::{
    Authenticator, DEFAULT_MAX_LISTENER_CONNS, IpQuotaTracker, PortRegistry, ReverseUserAcl,
    SniffConfig, UserHash, parse_port_ranges,
};
use ws_lite::ServerConfig as WsServerConfig;

use crate::config::{AppConfig, RunType, ShapingConfig};
use crate::util::wait_shutdown;

use accept::{bind_high_backlog_listener, spawn_dedicated_accept_thread};
use handshake::{handle_plain_ws_conn, handle_tls_conn};

const GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

struct NonReloadableSnapshot {
    run_type: RunType,
    local_addr: String,
    local_port: u16,
    websocket_enabled: bool,
    websocket_plain: bool,
    websocket_plain_addr: String,
    websocket_plain_port: u16,
    websocket_path: String,
    max_handshake_concurrency: usize,
    max_fallback_concurrency: usize,
    max_active_connections: usize,
    handshake_timeout_secs: u64,
    connect_idle_timeout_secs: u64,
    udp_idle_timeout_secs: u64,
    mux_concurrency: usize,
    mux_idle_timeout: u64,
    reverse_enabled: bool,
    reverse_idle_timeout: u64,
    reverse_stream_buffer: usize,
    reverse_max_conns_per_port: usize,
    plugins_enabled: Vec<String>,
    plugins_repo: String,
    plugins_tag: Option<String>,
    plugins_mirror_url: Option<String>,
    plugins_inbound_count: usize,
    plugins_configs: HashMap<String, serde_json::Value>,
    shaping: ShapingConfig,
}

impl NonReloadableSnapshot {
    fn from_config(cfg: &AppConfig) -> Self {
        Self {
            run_type: cfg.run_type,
            local_addr: cfg.local_addr.clone(),
            local_port: cfg.local_port,
            websocket_enabled: cfg.websocket.enabled,
            websocket_plain: cfg.websocket.plain,
            websocket_plain_addr: cfg.websocket.plain_addr.clone(),
            websocket_plain_port: cfg.websocket.plain_port,
            websocket_path: cfg.websocket.normalized_path().to_owned(),
            max_handshake_concurrency: cfg.max_handshake_concurrency,
            max_fallback_concurrency: cfg.max_fallback_concurrency,
            max_active_connections: cfg.max_active_connections,
            handshake_timeout_secs: cfg.handshake_timeout_secs,
            connect_idle_timeout_secs: cfg.connect_idle_timeout_secs,
            udp_idle_timeout_secs: cfg.udp_idle_timeout_secs,
            mux_concurrency: cfg.mux.concurrency,
            mux_idle_timeout: cfg.mux.idle_timeout,
            reverse_enabled: cfg.reverse.enabled,
            reverse_idle_timeout: cfg.reverse.idle_timeout,
            reverse_stream_buffer: cfg.reverse.stream_buffer,
            reverse_max_conns_per_port: cfg.reverse.max_conns_per_port,
            plugins_enabled: cfg.plugins.enabled.clone(),
            plugins_repo: cfg.plugins.repo.clone(),
            plugins_tag: cfg.plugins.tag.clone(),
            plugins_mirror_url: cfg.plugins.mirror_url.clone(),
            plugins_inbound_count: cfg.plugins.inbound_plugins.len(),
            plugins_configs: cfg.plugins.plugin_configs.clone(),
            shaping: cfg.shaping.clone(),
        }
    }

    fn diff(&self, cfg: &AppConfig) -> Vec<&'static str> {
        let mut changed = Vec::new();
        if self.run_type != cfg.run_type {
            changed.push("run_type");
        }
        if self.local_addr != cfg.local_addr {
            changed.push("local_addr");
        }
        if self.local_port != cfg.local_port {
            changed.push("local_port");
        }
        if self.websocket_enabled != cfg.websocket.enabled {
            changed.push("websocket.enabled");
        }
        if self.websocket_plain != cfg.websocket.plain {
            changed.push("websocket.plain");
        }
        if self.websocket_plain_addr != cfg.websocket.plain_addr {
            changed.push("websocket.plain_addr");
        }
        if self.websocket_plain_port != cfg.websocket.plain_port {
            changed.push("websocket.plain_port");
        }
        if self.websocket_path != cfg.websocket.normalized_path() {
            changed.push("websocket.path");
        }
        if self.max_handshake_concurrency != cfg.max_handshake_concurrency {
            changed.push("max_handshake_concurrency");
        }
        if self.max_fallback_concurrency != cfg.max_fallback_concurrency {
            changed.push("max_fallback_concurrency");
        }
        if self.max_active_connections != cfg.max_active_connections {
            changed.push("max_active_connections");
        }
        if self.handshake_timeout_secs != cfg.handshake_timeout_secs {
            changed.push("handshake_timeout_secs");
        }
        if self.connect_idle_timeout_secs != cfg.connect_idle_timeout_secs {
            changed.push("connect_idle_timeout_secs");
        }
        if self.udp_idle_timeout_secs != cfg.udp_idle_timeout_secs {
            changed.push("udp_idle_timeout_secs");
        }
        if self.mux_concurrency != cfg.mux.concurrency {
            changed.push("mux.concurrency");
        }
        if self.mux_idle_timeout != cfg.mux.idle_timeout {
            changed.push("mux.idle_timeout");
        }
        if self.reverse_enabled != cfg.reverse.enabled {
            changed.push("reverse.enabled");
        }
        if self.reverse_idle_timeout != cfg.reverse.idle_timeout {
            changed.push("reverse.idle_timeout");
        }
        if self.reverse_stream_buffer != cfg.reverse.stream_buffer {
            changed.push("reverse.stream_buffer");
        }
        if self.reverse_max_conns_per_port != cfg.reverse.max_conns_per_port {
            changed.push("reverse.max_conns_per_port");
        }
        if self.plugins_enabled != cfg.plugins.enabled
            || self.plugins_repo != cfg.plugins.repo
            || self.plugins_tag != cfg.plugins.tag
            || self.plugins_mirror_url != cfg.plugins.mirror_url
            || self.plugins_inbound_count != cfg.plugins.inbound_plugins.len()
            || self.plugins_configs != cfg.plugins.plugin_configs
        {
            changed.push("plugins");
        }
        if self.shaping != cfg.shaping {
            changed.push("shaping");
        }
        changed
    }
}

/// Handle for an active server instance (used by CLI and integration tests).
pub struct RunningServer {
    pub tls_addr: Option<SocketAddr>,
    pub plain_ws_addr: Option<SocketAddr>,
    pub cert_resolver: Option<Arc<HotReloadCertResolver>>,
    pub registry: Arc<PortRegistry>,
    pub metrics: Arc<ServerMetrics>,
    control_auth: Option<Arc<ControlAuthClient>>,
    policy: HotSwap<ReloadablePolicy>,
    dialer: Arc<DirectDialer>,
    startup_snapshot: NonReloadableSnapshot,
    shutdown_tx: watch::Sender<bool>,
    accept_threads: Vec<std::thread::JoinHandle<()>>,
    bg_tasks: Vec<JoinHandle<()>>,
    conn_tasks: Arc<Mutex<JoinSet<()>>>,
    #[cfg(feature = "plugins")]
    plugin_runtime: Option<crate::plugins::PluginRuntime>,
}

impl RunningServer {
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Hot-reloads passwords, reverse user ACLs, IP quota limit, fallback target,
    /// static HTTP response, and egress SSRF policy without dropping active connections.
    ///
    /// Listener addresses, TLS ports, and transport modes remain bound as started.
    /// If `cfg.validate()` or ACL/file parsing fails, the current policy stays intact.
    pub fn reload_from_config(
        &self,
        cfg: &AppConfig,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        cfg.validate()?;
        let new_acls = build_reverse_acls(cfg)?;
        let existing_quota = Arc::clone(&self.policy.load().ip_quota);
        let new_policy = build_reloadable_policy(cfg, Arc::clone(&existing_quota))?;
        let user_count = new_policy.auth.len();
        let acl_count = new_acls.len();

        existing_quota.set_default_limit(cfg.ip_limit);
        let evicted_ports = self.registry.replace_all_acls(new_acls);
        let _prev = self.policy.store(Arc::new(new_policy));
        self.dialer.dns().clear();
        if let Some(ref auth_client) = self.control_auth {
            auth_client.clear_cache();
        }
        self.metrics.inc_reload();

        let changed_non_reloadable = self.startup_snapshot.diff(cfg);
        if !changed_non_reloadable.is_empty() {
            tracing::warn!(
                fields = ?changed_non_reloadable,
                "non-reloadable configuration fields changed; restart required to apply"
            );
        }

        tracing::info!(
            users = user_count,
            reverse_acls = acl_count,
            evicted_reverse_ports = evicted_ports,
            "server policy hot-reloaded with zero connection drops"
        );
        Ok(())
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
        #[cfg(feature = "plugins")]
        if let Some(rt) = self.plugin_runtime {
            rt.shutdown().await;
        }
    }

    pub async fn shutdown_and_wait(self) {
        self.shutdown();
        self.wait().await;
    }
}

pub(crate) struct ServerLimits {
    pub(crate) handshake_sem: Arc<Semaphore>,
    pub(crate) fallback_sem: Arc<Semaphore>,
    pub(crate) active_conn_sem: Arc<Semaphore>,
    pub(crate) outbound_dial_sem: Arc<Semaphore>,
}

pub(crate) struct ServerTimeouts {
    pub(crate) handshake: Duration,
    pub(crate) connect_idle: Option<Duration>,
    pub(crate) udp_idle: Option<Duration>,
    pub(crate) mux_idle: Option<Duration>,
    pub(crate) mux_smux_idle: u64,
}

pub(crate) struct ServerReverseSettings {
    pub(crate) enabled: bool,
    pub(crate) only: bool,
    pub(crate) idle_timeout: u64,
    pub(crate) stream_buffer: usize,
    pub(crate) stream_idle: Option<Duration>,
    pub(crate) max_conns_per_port: usize,
    pub(crate) shaping: SmuxShapingConfig,
}

pub(crate) struct ServerState {
    pub(crate) policy: HotSwap<ReloadablePolicy>,
    pub(crate) dialer: Arc<DirectDialer>,
    pub(crate) registry: Arc<PortRegistry>,
    pub(crate) limits: ServerLimits,
    pub(crate) timeouts: ServerTimeouts,
    pub(crate) reverse_cfg: ServerReverseSettings,
    pub(crate) mux_concurrency: Option<usize>,
    pub(crate) sniff_cfg: SniffConfig,
    pub(crate) ws_enabled: bool,
    pub(crate) ws_cfg: WsServerConfig,
    pub(crate) control_auth: Option<Arc<ControlAuthClient>>,
    pub(crate) metrics: Arc<ServerMetrics>,
    pub(crate) next_session_id: AtomicU64,
    pub(crate) shutdown_rx: watch::Receiver<bool>,
}

fn build_reloadable_policy(
    cfg: &AppConfig,
    ip_quota: Arc<IpQuotaTracker>,
) -> Result<ReloadablePolicy, Box<dyn std::error::Error + Send + Sync>> {
    let mut auth = Authenticator::new();
    for pw in cfg.all_passwords() {
        let secret = SecretString::from(pw.to_owned());
        auth.add_password(&secret);
    }
    let mut forward_auth = Authenticator::new();
    for pw in &cfg.password {
        if !pw.is_empty() {
            let secret = SecretString::from(pw.expose().to_owned());
            forward_auth.add_password(&secret);
        }
    }
    let plain_http_response = Arc::new(cfg.load_plain_http_response()?);
    Ok(ReloadablePolicy {
        auth: Arc::new(auth),
        forward_auth: Arc::new(forward_auth),
        ip_quota,
        fallback_target: cfg.fallback_target(),
        plain_http_response,
        egress_block_private: cfg.egress_block_private,
    })
}

fn build_reverse_acls(
    cfg: &AppConfig,
) -> Result<Vec<(UserHash, ReverseUserAcl)>, Box<dyn std::error::Error + Send + Sync>> {
    let mut out = Vec::with_capacity(cfg.reverse.users.len());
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
        out.push((
            user_hash,
            ReverseUserAcl {
                bind_host,
                max_listeners,
                allow_ports: ranges,
                same_user_preempt,
            },
        ));
    }
    Ok(out)
}

/// Start server listeners and return a `RunningServer` handle immediately once bound.
pub async fn start_server(
    cfg: AppConfig,
    shutdown_tx: watch::Sender<bool>,
) -> Result<RunningServer, Box<dyn std::error::Error + Send + Sync>> {
    cfg.validate()?;
    let shutdown_rx = shutdown_tx.subscribe();

    let initial_policy =
        build_reloadable_policy(&cfg, Arc::new(IpQuotaTracker::new(cfg.ip_limit)))?;
    let policy = HotSwap::new(Arc::new(initial_policy));
    let dialer = Arc::new(DirectDialer::default());

    // Honor configured `preempt_min_interval_secs` explicitly (no silent .min(10) clamp).
    let cooldown = Duration::from_secs(cfg.reverse.preempt_min_interval_secs);
    let alert_window = Duration::from_secs(cfg.reverse.preempt_min_interval_secs.max(60));
    let registry = Arc::new(PortRegistry::with_preempt_policy(alert_window, cooldown));
    registry.replace_all_acls(build_reverse_acls(&cfg)?);

    let handshake_timeout = Duration::from_secs(cfg.handshake_timeout_secs);
    let connect_idle_timeout = (cfg.connect_idle_timeout_secs > 0)
        .then(|| Duration::from_secs(cfg.connect_idle_timeout_secs));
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

    let metrics = Arc::new(ServerMetrics::new());

    #[cfg(feature = "plugins")]
    let mut plugin_runtime = if !cfg.plugins.enabled.is_empty() {
        Some(crate::plugins::PluginRuntime::bootstrap(&cfg.plugins).await?)
    } else {
        None
    };

    #[cfg(feature = "plugins")]
    let init_res = start_server_with_runtime(
        cfg,
        shutdown_tx,
        shutdown_rx,
        policy,
        dialer,
        registry,
        metrics,
        handshake_timeout,
        connect_idle_timeout,
        udp_idle_timeout,
        mux_idle_timeout,
        mux_smux_idle_timeout,
        mux_concurrency,
        reverse_only,
        ws_cfg,
        &mut plugin_runtime,
    )
    .await;
    #[cfg(feature = "plugins")]
    return match init_res {
        Ok(mut server) => {
            server.plugin_runtime = plugin_runtime;
            Ok(server)
        }
        Err(err) => {
            if let Some(rt) = plugin_runtime {
                rt.shutdown().await;
            }
            Err(err)
        }
    };

    #[cfg(not(feature = "plugins"))]
    start_server_with_runtime(
        cfg,
        shutdown_tx,
        shutdown_rx,
        policy,
        dialer,
        registry,
        metrics,
        handshake_timeout,
        connect_idle_timeout,
        udp_idle_timeout,
        mux_idle_timeout,
        mux_smux_idle_timeout,
        mux_concurrency,
        reverse_only,
        ws_cfg,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn start_server_with_runtime(
    cfg: AppConfig,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    policy: HotSwap<ReloadablePolicy>,
    dialer: Arc<DirectDialer>,
    registry: Arc<PortRegistry>,
    metrics: Arc<ServerMetrics>,
    handshake_timeout: Duration,
    connect_idle_timeout: Option<Duration>,
    udp_idle_timeout: Option<Duration>,
    mux_idle_timeout: Option<Duration>,
    mux_smux_idle_timeout: u64,
    mux_concurrency: Option<usize>,
    reverse_only: bool,
    ws_cfg: WsServerConfig,
    #[cfg(feature = "plugins")] plugin_runtime: &mut Option<crate::plugins::PluginRuntime>,
) -> Result<RunningServer, Box<dyn std::error::Error + Send + Sync>> {

    #[cfg(feature = "plugins")]
    let control_auth: Option<Arc<ControlAuthClient>> = plugin_runtime
        .as_ref()
        .and_then(|rt| rt.control_auth_sock())
        .map(|p| Arc::new(ControlAuthClient::new(p.to_path_buf())));
    #[cfg(not(feature = "plugins"))]
    let control_auth: Option<Arc<ControlAuthClient>> = None;

    #[cfg(all(feature = "plugins", unix))]
    let control_metrics_sock: Option<PathBuf> = plugin_runtime
        .as_ref()
        .and_then(|rt| rt.control_metrics_sock())
        .map(Path::to_path_buf);

    let outbound_dial_limit = cfg.max_active_connections.saturating_mul(2).max(1024);
    let startup_snapshot = NonReloadableSnapshot::from_config(&cfg);
    let state = Arc::new(ServerState {
        policy: policy.clone(),
        dialer: Arc::clone(&dialer),
        registry: Arc::clone(&registry),
        limits: ServerLimits {
            handshake_sem: Arc::new(Semaphore::new(cfg.max_handshake_concurrency)),
            fallback_sem: Arc::new(Semaphore::new(cfg.max_fallback_concurrency)),
            active_conn_sem: Arc::new(Semaphore::new(cfg.max_active_connections)),
            outbound_dial_sem: Arc::new(Semaphore::new(outbound_dial_limit)),
        },
        timeouts: ServerTimeouts {
            handshake: handshake_timeout,
            connect_idle: connect_idle_timeout,
            udp_idle: udp_idle_timeout,
            mux_idle: mux_idle_timeout,
            mux_smux_idle: mux_smux_idle_timeout,
        },
        reverse_cfg: ServerReverseSettings {
            enabled: cfg.reverse.enabled || reverse_only,
            only: reverse_only,
            idle_timeout: cfg.reverse.idle_timeout,
            stream_buffer: cfg.reverse.stream_buffer.max(65_536),
            stream_idle: cfg
                .reverse
                .effective_stream_idle_secs()
                .map(Duration::from_secs),
            max_conns_per_port: if cfg.reverse.max_conns_per_port == 0 {
                DEFAULT_MAX_LISTENER_CONNS
            } else {
                cfg.reverse.max_conns_per_port
            },
            shaping: SmuxShapingConfig {
                frame_min: cfg.shaping.frame_min,
                frame_max: cfg.shaping.frame_max,
                keepalive_jitter: cfg.shaping.keepalive_jitter,
            },
        },
        mux_concurrency,
        sniff_cfg: SniffConfig {
            sniff_window: Duration::from_millis(2500),
            tail_timeout: handshake_timeout,
        },
        ws_enabled: cfg.websocket.enabled,
        ws_cfg,
        control_auth: control_auth.clone(),
        metrics: Arc::clone(&metrics),
        next_session_id: AtomicU64::new(1),
        shutdown_rx: shutdown_rx.clone(),
    });

    let mut accept_threads = Vec::new();
    let mut bg_tasks = Vec::new();
    #[cfg(all(feature = "plugins", unix))]
    if let Some(metrics_sock) = control_metrics_sock {
        tracing::info!(
            sock = %metrics_sock.display(),
            "spawning control-metrics UDS pusher"
        );
        bg_tasks.push(control::spawn_metrics_pusher(
            metrics_sock,
            Arc::clone(&metrics),
            Arc::clone(&registry),
            shutdown_rx.clone(),
        ));
    }
    let conn_tasks = Arc::new(Mutex::new(JoinSet::new()));
    let mut tls_addr = None;
    let mut plain_ws_addr = None;
    let mut cert_resolver = None;
    let mut tls_acceptor_for_plugins: Option<tokio_rustls::TlsAcceptor> = None;

    let primary_addr = cfg.listen_addr()?;
    let primary_is_plain_ws = cfg.websocket.plain && cfg.websocket.plain_port == 0;

    if primary_is_plain_ws {
        let listener = bind_high_backlog_listener(primary_addr)?;
        let bound = listener.local_addr()?;
        plain_ws_addr = Some(bound);
        tracing::info!(
            addr = %bound,
            path = %cfg.websocket.normalized_path(),
            reverse_only = state.reverse_cfg.only,
            "listening (ws_plain)"
        );
        let st = Arc::clone(&state);
        let ct = Arc::clone(&conn_tasks);
        accept_threads.push(spawn_dedicated_accept_thread(
            "accept-ws",
            listener,
            Arc::clone(&state.limits.handshake_sem),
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
        tls_acceptor_for_plugins = Some(acceptor.clone());
        let listener = bind_high_backlog_listener(primary_addr)?;
        let bound = listener.local_addr()?;
        tls_addr = Some(bound);
        tracing::info!(
            addr = %bound,
            ws = state.ws_enabled,
            reverse = state.reverse_cfg.enabled,
            reverse_only = state.reverse_cfg.only,
            "listening (tls)"
        );
        let st = Arc::clone(&state);
        let ct = Arc::clone(&conn_tasks);
        accept_threads.push(spawn_dedicated_accept_thread(
            "accept-tls",
            listener,
            Arc::clone(&state.limits.handshake_sem),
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
                reverse_only = state.reverse_cfg.only,
                "listening (ws_plain, shared PortRegistry)"
            );
            let st = Arc::clone(&state);
            let ct = Arc::clone(&conn_tasks);
            accept_threads.push(spawn_dedicated_accept_thread(
                "accept-ws",
                ws_listener,
                Arc::clone(&state.limits.handshake_sem),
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

    #[cfg(all(feature = "plugins", unix))]
    {
        let mut bound_inbound_socks = std::collections::HashSet::<PathBuf>::new();

        // 1. Wire managed InboundTransport plugins from PluginRuntime (pre-bound before spawn).
        if let Some(rt) = plugin_runtime.as_mut() {
            for managed in rt.take_inbound_transports() {
                if !bound_inbound_socks.insert(managed.sock_path.clone()) {
                    return Err(format!(
                        "conflicting inbound transport UDS path '{}' for plugin '{}'",
                        managed.sock_path.display(),
                        managed.name
                    )
                    .into());
                }
                let is_tls_raw = matches!(managed.payload_mode, plugin_host::PayloadMode::TlsRaw);
                if is_tls_raw && tls_acceptor_for_plugins.is_none() {
                    return Err(format!(
                        "inbound plugin '{}' specifies payload_mode='tls-raw' but TLS acceptor is not configured",
                        managed.name
                    )
                    .into());
                }
                bg_tasks.push(spawn_uds_inbound_bridge(
                    managed.name,
                    managed.sock_path,
                    managed.listener,
                    is_tls_raw,
                    tls_acceptor_for_plugins.clone(),
                    None,
                    true,
                    Arc::clone(&state),
                    Arc::clone(&conn_tasks),
                    shutdown_rx.clone(),
                ));
            }
        }

        // 2. Wire manual cfg.plugins.inbound_plugins entries (error on duplicate sock_path).
        for ip_cfg in &cfg.plugins.inbound_plugins {
            let sock_path = std::path::PathBuf::from(ip_cfg.sock_path.trim());
            if !bound_inbound_socks.insert(sock_path.clone()) {
                return Err(format!(
                    "conflicting inbound plugin UDS path '{}' for plugin '{}'",
                    sock_path.display(),
                    ip_cfg.name
                )
                .into());
            }
            let host_binds = plugin_host::PluginRole::InboundTransport.host_binds_socket();
            let listener = if host_binds {
                plugin_host::uds::bind_plugin_socket(&sock_path)?
            } else {
                return Err("inbound plugin role must be host-bound".into());
            };
            let is_tls_raw = ip_cfg.payload_mode == "tls-raw";
            let acceptor_opt = tls_acceptor_for_plugins.clone();
            if is_tls_raw && acceptor_opt.is_none() {
                return Err(format!(
                    "inbound plugin '{}' specifies payload_mode='tls-raw' but TLS acceptor is not configured",
                    ip_cfg.name
                )
                .into());
            }
            let supervisor = if let Some(bin_str) = ip_cfg.bin_path.as_deref().filter(|s| !s.trim().is_empty()) {
                let mut spec = plugin_host::PluginProcessSpec::new(
                    ip_cfg.name.clone(),
                    plugin_host::PluginRole::InboundTransport,
                    std::path::PathBuf::from(bin_str.trim()),
                    sock_path.clone(),
                    ip_cfg.config_json.clone().unwrap_or_else(|| "{}".to_owned()),
                );
                spec.payload_mode = Some(if is_tls_raw {
                    plugin_host::PayloadMode::TlsRaw
                } else {
                    plugin_host::PayloadMode::TrojanPlain
                });
                match plugin_host::PluginSupervisor::start(spec).await {
                    Ok(sup) => Some(sup),
                    Err(e) => {
                        let _ = std::fs::remove_file(&sock_path);
                        return Err(e.into());
                    }
                }
            } else {
                None
            };
            bg_tasks.push(spawn_uds_inbound_bridge(
                ip_cfg.name.clone(),
                sock_path,
                listener,
                is_tls_raw,
                acceptor_opt,
                supervisor,
                host_binds,
                Arc::clone(&state),
                Arc::clone(&conn_tasks),
                shutdown_rx.clone(),
            ));
        }
    }

    #[cfg(not(all(feature = "plugins", unix)))]
    let _ = &tls_acceptor_for_plugins;

    Ok(RunningServer {
        tls_addr,
        plain_ws_addr,
        cert_resolver,
        registry,
        metrics,
        control_auth,
        policy,
        dialer,
        startup_snapshot,
        shutdown_tx,
        accept_threads,
        bg_tasks,
        conn_tasks,
        #[cfg(feature = "plugins")]
        plugin_runtime: None,
    })
}

#[cfg(all(feature = "plugins", unix))]
#[allow(clippy::too_many_arguments)]
fn spawn_uds_inbound_bridge(
    plugin_name: String,
    sock_path: PathBuf,
    listener: tokio::net::UnixListener,
    is_tls_raw: bool,
    acceptor_opt: Option<tokio_rustls::TlsAcceptor>,
    supervisor: Option<plugin_host::PluginSupervisor>,
    host_binds: bool,
    state: Arc<ServerState>,
    conn_tasks: Arc<Mutex<JoinSet<()>>>,
    mut shut: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let payload_mode = if is_tls_raw { "tls-raw" } else { "trojan-plain" };
    tracing::info!(
        plugin = %plugin_name,
        sock = %sock_path.display(),
        payload_mode,
        "listening on SIP003-Next UDS inbound bridge"
    );
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = crate::util::wait_shutdown(&mut shut) => break,
                accept_res = listener.accept() => {
                    let Ok((mut unix_stream, _)) = accept_res else {
                        break;
                    };
                    let Ok(permit) = Arc::clone(&state.limits.handshake_sem).try_acquire_owned() else {
                        continue;
                    };
                    let st_conn = Arc::clone(&state);
                    let acc_conn = acceptor_opt.clone();
                    let fut = async move {
                        let meta = match tokio::time::timeout(
                            st_conn.timeouts.handshake,
                            plugin_host::ConnMeta::read_from(&mut unix_stream),
                        )
                        .await
                        {
                            Ok(Ok(m)) => m,
                            Ok(Err(e)) => {
                                tracing::debug!(error = %e, "invalid UDS ConnMeta header");
                                return;
                            }
                            Err(_) => {
                                tracing::debug!("UDS ConnMeta read timeout");
                                return;
                            }
                        };
                        let peer = meta.peer_addr;
                        if is_tls_raw {
                            if let Some(acc) = acc_conn {
                                handle_tls_conn(unix_stream, peer, acc, permit, st_conn).await;
                            }
                        } else {
                            let deadline = tokio::time::Instant::now() + st_conn.timeouts.handshake;
                            handshake::handle_trojan_transport(
                                trojan_proto::RewindStream::new(unix_stream),
                                peer,
                                permit,
                                deadline,
                                handshake::FallbackPolicy::CloseOnUpgradedTunnel,
                                st_conn,
                            )
                            .await;
                        }
                    };
                    if let Ok(mut set) = conn_tasks.lock() {
                        while set.try_join_next().is_some() {}
                        set.spawn(fut);
                    } else {
                        tokio::spawn(fut);
                    }
                }
            }
        }
        if let Some(sup) = supervisor {
            sup.shutdown().await;
        }
        if host_binds {
            let _ = std::fs::remove_file(&sock_path);
        }
    })
}

/// Run the server until `shutdown_rx` triggers.
pub async fn run_server(
    cfg: AppConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    run_server_with_reload(cfg, None, shutdown_rx).await
}

/// Run the server until `shutdown_rx` triggers, hot-reloading policy & ACLs on Unix `SIGHUP`
/// whenever `config_path` is provided.
pub async fn run_server_with_reload(
    cfg: AppConfig,
    config_path: Option<&Path>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (tx, _rx) = watch::channel(false);
    let server = start_server(cfg, tx).await?;

    #[cfg(unix)]
    if let Some(path) = config_path {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sighup = match signal(SignalKind::hangup()) {
            Ok(s) => Some(s),
            Err(err) => {
                tracing::warn!(error = %err, "failed to register SIGHUP handler; hot-reload disabled");
                None
            }
        };
        loop {
            tokio::select! {
                _ = wait_shutdown(&mut shutdown_rx) => break,
                sig = async {
                    if let Some(ref mut s) = sighup {
                        s.recv().await
                    } else {
                        std::future::pending::<Option<()>>().await
                    }
                } => {
                    if sig.is_none() {
                        tracing::warn!("SIGHUP signal stream closed; disabling hot-reload listener");
                        sighup = None;
                        continue;
                    }
                    tracing::info!(path = %path.display(), "SIGHUP received, reloading configuration");
                    match AppConfig::from_file(path) {
                        Ok(new_cfg) => {
                            if let Err(err) = server.reload_from_config(&new_cfg) {
                                tracing::warn!(error = %err, "config hot-reload rejected; keeping previous policy");
                            }
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "failed to parse config on SIGHUP; keeping previous policy");
                        }
                    }
                }
            }
        }
    } else {
        wait_shutdown(&mut shutdown_rx).await;
    }

    #[cfg(not(unix))]
    {
        let _ = config_path;
        wait_shutdown(&mut shutdown_rx).await;
    }

    server.shutdown_and_wait().await;
    Ok(())
}
