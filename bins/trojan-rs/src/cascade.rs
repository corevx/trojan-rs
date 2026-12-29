use tokio::sync::watch;

use crate::config::AppConfig;
use crate::server::run_server;

/// Run `cascade` relay mode (reverse-only server pinned to local loopback by default,
/// supporting both TLS and `ws_plain` with single-port-per-user ACLs).
pub async fn run_cascade(
    mut cfg: AppConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    cfg.reverse.enabled = true;
    if cfg.reverse.default_bind_host.is_empty() {
        cfg.reverse.default_bind_host = "127.0.0.1".to_owned();
    }
    if cfg.reverse.stream_idle_timeout == 0 {
        // Match frpbin cascade.go: disable stream-level idle cutoff for long-lived SSH sessions.
        cfg.reverse.stream_idle_timeout = -1;
    }
    run_server(cfg, shutdown_rx).await
}
