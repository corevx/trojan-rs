use std::path::PathBuf;

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use crate::config::{AppConfig, RunType};
use crate::plugins::PluginAction;

#[derive(Debug, Parser)]
#[command(
    name = "trojan-rs",
    version,
    about = "Protocol-compatible Rust Trojan server/client/cascade with reverse tunnel and frameshape support"
)]
pub struct CliArgs {
    /// Path to YAML or JSON configuration file (compatible with /etc/tg-ops/config.yaml).
    #[arg(short = 'c', long = "config", global = true, default_value = "config.yaml")]
    pub config: PathBuf,

    /// Validate configuration file and exit without starting the service.
    #[arg(long = "check-config")]
    pub check_config: bool,

    /// Override log level (trace, debug, info, warn, error).
    #[arg(long = "log-level", global = true)]
    pub log_level: Option<String>,

    #[command(subcommand)]
    pub command: Option<SubCommand>,
}

#[derive(Debug, Subcommand)]
pub enum SubCommand {
    /// Manage optional external SIP003-Next plugins.
    Plugin {
        #[command(subcommand)]
        action: PluginAction,
    },
}

pub fn init_tracing(cfg: &AppConfig, cli_override: Option<&str>) {
    let filter_str = cli_override
        .or_else(|| cfg.log_level.as_ref().map(|l| l.to_filter_str()))
        .unwrap_or("info");
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(filter_str));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .try_init();
}

pub async fn run() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args = CliArgs::parse();
    let cfg = AppConfig::from_file(&args.config)?;

    if let Some(SubCommand::Plugin { action }) = args.command {
        init_tracing(&cfg, args.log_level.as_deref());
        return crate::plugins::run_plugin_cli(&cfg, action);
    }

    cfg.validate()?;

    if args.check_config {
        println!(
            "config ok: run_type={:?} passwords={} reverse_enabled={} reverse_users={}",
            cfg.run_type,
            cfg.all_passwords().len(),
            cfg.reverse.enabled,
            cfg.reverse.users.len(),
        );
        return Ok(());
    }

    init_tracing(&cfg, args.log_level.as_deref());
    if !cfg.ignored_sections.is_empty() {
        tracing::warn!(
            sections = ?cfg.ignored_sections,
            "ignoring unsupported Tier 3 trojan-go config sections"
        );
    }
    for warning in cfg.warnings() {
        tracing::warn!("{warning}");
    }
    tracing::info!(
        run_type = ?cfg.run_type,
        version = env!("CARGO_PKG_VERSION"),
        "starting trojan-rs"
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let signal_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        tracing::info!("shutdown signal received, draining...");
        let _ = signal_tx.send(true);
    });

    let res = match cfg.run_type {
        RunType::Server => {
            crate::server::run_server_with_reload(cfg, Some(&args.config), shutdown_rx).await
        }
        RunType::Cascade => {
            crate::cascade::run_cascade_with_reload(cfg, Some(&args.config), shutdown_rx).await
        }
        RunType::Client => crate::client::run_client(cfg, shutdown_rx).await,
    };

    let _ = shutdown_tx.send(true);
    res
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
