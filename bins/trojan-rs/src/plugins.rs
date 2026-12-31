#[cfg(not(feature = "plugins"))]
use std::path::PathBuf;

use clap::Subcommand;

#[cfg(not(feature = "plugins"))]
use crate::config::AppConfig;

#[derive(Debug, Subcommand)]
pub enum PluginAction {
    /// Download plugins from GitHub Releases or a configured mirror.
    Sync {
        /// Download all official plugins declared in manifest.json for this platform.
        #[arg(long)]
        all: bool,
        /// Download a single plugin by name.
        #[arg(long)]
        name: Option<String>,
        /// Allow loading a manifest with an older epoch than the local lockfile.
        #[arg(long)]
        allow_downgrade: bool,
    },
    /// List locally cached and configured plugins.
    List,
    /// Re-verify SHA-256 digests for all cached plugin binaries.
    Verify,
    /// Remove unused or older plugin versions not recorded in manifest.lock.json.
    Clean,
}

#[cfg(feature = "plugins")]
mod enabled {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};

    use plugin_host::{
        PayloadMode, PluginCache, PluginFetcher, PluginRole, ReleaseSource, TrustedKey,
        TrustedKeyring, current_target_triple, default_trusted_keys, resolve_runtime_dir,
    };

    #[cfg(unix)]
    use tokio::net::UnixListener;

    #[cfg(unix)]
    use plugin_host::{PluginProcessSpec, PluginSupervisor};

    use super::PluginAction;
    use crate::config::{AppConfig, PluginsConfig};

    pub fn build_cache(cfg: &PluginsConfig) -> PluginCache {
        let root = cfg
            .cache_dir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(default_cache_dir);
        PluginCache::new(root)
    }

    pub fn build_source(cfg: &PluginsConfig) -> ReleaseSource {
        if let Some(mirror) = cfg.mirror_url.as_deref().filter(|s| !s.trim().is_empty()) {
            return ReleaseSource::custom_base(mirror);
        }
        if let Some(tag) = cfg.tag.as_deref().filter(|s| !s.trim().is_empty()) {
            return ReleaseSource::github_tag(&cfg.repo, tag);
        }
        ReleaseSource::github_latest(&cfg.repo)
    }

    /// Builds the Ed25519 keyring used to verify plugin release manifests.
    ///
    /// When `cfg.keys` is empty, falls back to `plugin_host::default_trusted_keys()`.
    /// When the user specifies one or more keys under `plugins.keys`, ONLY those
    /// user-specified keys are trusted.
    pub fn build_keyring(
        cfg: &PluginsConfig,
    ) -> Result<TrustedKeyring, Box<dyn std::error::Error + Send + Sync>> {
        let keys = if cfg.keys.is_empty() {
            default_trusted_keys()
        } else {
            let mut custom = Vec::with_capacity(cfg.keys.len());
            for entry in &cfg.keys {
                custom.push(TrustedKey::from_hex(&entry.key_id, &entry.public_key_hex)?);
            }
            custom
        };
        if keys.is_empty() {
            return Err(
                "no Ed25519 trusted keys available for plugin verification (fail-closed)".into(),
            );
        }
        Ok(TrustedKeyring::new(keys))
    }

    /// Maps known official plugin binary names to their SIP003-Next role and optional payload mode.
    /// Returns an error for unknown plugin names instead of silently defaulting to `OutboundTransport`.
    pub fn infer_plugin_role(name: &str) -> Result<(PluginRole, Option<PayloadMode>), String> {
        match name {
            "plugin-auth-http" => Ok((PluginRole::ControlAuth, None)),
            "plugin-metrics" => Ok((PluginRole::ControlMetrics, None)),
            "plugin-socks5" => Ok((PluginRole::LocalInbound, None)),
            "plugin-httpupgrade" => Ok((PluginRole::InboundTransport, Some(PayloadMode::TrojanPlain))),
            "plugin-shadowtls" => Ok((PluginRole::InboundTransport, Some(PayloadMode::TrojanPlain))),
            "plugin-utls" => Ok((PluginRole::OutboundTransport, None)),
            "plugin-router" => Ok((PluginRole::ControlRouter, None)),
            other => Err(format!(
                "unknown plugin '{other}'; cannot infer SIP003-Next role safely"
            )),
        }
    }

    /// Pre-bound inbound transport listener owned by [`PluginRuntime`] until handed to the server.
    #[cfg(unix)]
    pub struct ManagedInboundTransport {
        pub name: String,
        pub sock_path: PathBuf,
        pub payload_mode: PayloadMode,
        pub listener: UnixListener,
    }

    /// Manages enabled external SIP003-Next plugin subprocesses for the lifetime
    /// of a server or client run.
    pub struct PluginRuntime {
        #[cfg(unix)]
        supervisors: Vec<PluginSupervisor>,
        sockets: HashMap<String, PathBuf>,
        control_auth_sock: Option<PathBuf>,
        control_metrics_sock: Option<PathBuf>,
        outbound_transport_sock: Option<PathBuf>,
        local_inbound_sock: Option<PathBuf>,
        #[cfg(unix)]
        local_inbound_listener: Option<UnixListener>,
        inbound_transport_socks: Vec<(String, PathBuf, PayloadMode)>,
        #[cfg(unix)]
        inbound_transport_listeners: Vec<ManagedInboundTransport>,
    }

    impl PluginRuntime {
        /// Returns an empty runtime with zero I/O or background tasks.
        pub fn empty() -> Self {
            Self {
                #[cfg(unix)]
                supervisors: Vec::new(),
                sockets: HashMap::new(),
                control_auth_sock: None,
                control_metrics_sock: None,
                outbound_transport_sock: None,
                local_inbound_sock: None,
                #[cfg(unix)]
                local_inbound_listener: None,
                inbound_transport_socks: Vec::new(),
                #[cfg(unix)]
                inbound_transport_listeners: Vec::new(),
            }
        }

        /// Bootstraps all plugins listed in `cfg.plugins.enabled`.
        ///
        /// 1. If `cfg.enabled` is empty, returns [`PluginRuntime::empty`] immediately.
        /// 2. Checks `PluginCache` + `manifest.lock.json` and verifies SHA-256 digests.
        /// 3. If any enabled plugin is missing/corrupt and `cfg.auto_fetch` is true,
        ///    fetches them via `PluginFetcher::sync_selected`; otherwise returns an error.
        /// 4. Allocates `<runtime-dir>/<name>.sock` via `resolve_runtime_dir`, injects
        ///    the corresponding `cfg.plugin_configs` entry as stdin JSON, and starts each
        ///    plugin via `PluginSupervisor`.
        pub async fn bootstrap(
            cfg: &PluginsConfig,
        ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
            let enabled_names: Vec<String> = cfg
                .enabled
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if enabled_names.is_empty() {
                return Ok(Self::empty());
            }

            let cache = build_cache(cfg);
            let cache_for_check = cache.clone();
            let names_for_check = enabled_names.clone();
            let (mut lock, missing) = tokio::task::spawn_blocking(move || {
                let lock = cache_for_check
                    .read_lock()
                    .map_err(|e| e.to_string())?
                    .unwrap_or_default();
                let mut missing = Vec::new();
                for name in &names_for_check {
                    let cached_ok = match lock.installed.get(name) {
                        Some(entry) => cache_for_check
                            .verify_cached(
                                &entry.name,
                                &entry.version,
                                &entry.target,
                                &entry.sha256,
                            )
                            .unwrap_or(false),
                        None => false,
                    };
                    if !cached_ok {
                        missing.push(name.clone());
                    }
                }
                Ok::<_, String>((lock, missing))
            })
            .await??;

            if !missing.is_empty() {
                if !cfg.auto_fetch {
                    return Err(format!(
                        "enabled plugin(s) missing or corrupt in cache '{}' and auto_fetch=false: {}",
                        cache.root().display(),
                        missing.join(", ")
                    )
                    .into());
                }
                let keyring = build_keyring(cfg)?;
                let source = build_source(cfg);
                let fetcher = PluginFetcher::new(source, keyring, env!("CARGO_PKG_VERSION"))
                    .with_target(current_target_triple())
                    .with_allow_downgrade(cfg.allow_downgrade);
                let cache_for_sync = cache.clone();
                let missing_for_sync = missing;
                lock = tokio::task::spawn_blocking(move || {
                    let _installed = fetcher
                        .sync_selected(&cache_for_sync, &missing_for_sync)
                        .map_err(|e| e.to_string())?;
                    Ok::<_, String>(
                        cache_for_sync
                            .read_lock()
                            .map_err(|e| e.to_string())?
                            .unwrap_or_default(),
                    )
                })
                .await??;
            }

            let explicit_rt = cfg
                .runtime_dir
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(Path::new);
            let runtime_dir = resolve_runtime_dir(explicit_rt);

            let mut runtime = Self::empty();
            for name in &enabled_names {
                let Some(entry) = lock.installed.get(name) else {
                    runtime.shutdown().await;
                    return Err(format!(
                        "plugin '{name}' is not recorded in manifest.lock.json after cache check"
                    )
                    .into());
                };
                let bin_path = cache.binary_path(&entry.name, &entry.version, &entry.target);
                let (role, payload_mode) = match infer_plugin_role(name) {
                    Ok(pair) => pair,
                    Err(e) => {
                        runtime.shutdown().await;
                        return Err(e.into());
                    }
                };
                if role == PluginRole::ControlRouter {
                    runtime.shutdown().await;
                    return Err(format!(
                        "plugin '{name}' has role ControlRouter, which is not yet wired in this build"
                    )
                    .into());
                }
                let duplicate_role = match role {
                    PluginRole::ControlAuth => runtime.control_auth_sock.is_some(),
                    PluginRole::ControlMetrics => runtime.control_metrics_sock.is_some(),
                    PluginRole::OutboundTransport => runtime.outbound_transport_sock.is_some(),
                    PluginRole::LocalInbound => runtime.local_inbound_sock.is_some(),
                    PluginRole::InboundTransport | PluginRole::ControlRouter => false,
                };
                if duplicate_role {
                    runtime.shutdown().await;
                    return Err(format!(
                        "multiple plugins enabled for single-slot role {role:?} (conflict on '{name}')"
                    )
                    .into());
                }

                let sock_path = runtime_dir.join(format!("{name}.sock"));

                let config_json = match cfg
                    .plugin_configs
                    .get(name)
                    .map(serde_json::to_string)
                    .transpose()
                {
                    Ok(Some(s)) => s,
                    Ok(None) => "{}".to_owned(),
                    Err(e) => {
                        runtime.shutdown().await;
                        return Err(e.into());
                    }
                };

                #[cfg(unix)]
                let prebound_listener: Option<UnixListener> = if role.host_binds_socket() {
                    match plugin_host::uds::bind_plugin_socket(&sock_path) {
                        Ok(l) => Some(l),
                        Err(e) => {
                            runtime.shutdown().await;
                            return Err(format!(
                                "failed to pre-bind UDS '{}' for plugin '{name}': {e}",
                                sock_path.display()
                            )
                            .into());
                        }
                    }
                } else {
                    None
                };

                #[cfg(unix)]
                {
                    let mut spec = PluginProcessSpec::new(
                        name.clone(),
                        role,
                        bin_path,
                        sock_path.clone(),
                        config_json,
                    );
                    spec.payload_mode = payload_mode;
                    spec.expected_sha256 = Some(entry.sha256.clone());
                    let supervisor = match PluginSupervisor::start(spec).await {
                        Ok(s) => s,
                        Err(e) => {
                            if prebound_listener.is_some() {
                                let _ = std::fs::remove_file(&sock_path);
                            }
                            runtime.shutdown().await;
                            return Err(format!("failed to start plugin '{name}': {e}").into());
                        }
                    };
                    runtime.supervisors.push(supervisor);
                }

                #[cfg(not(unix))]
                {
                    let _ = (bin_path, config_json, payload_mode);
                    return Err(format!(
                        "plugin '{name}' cannot be supervised on this platform (Unix required)"
                    )
                    .into());
                }

                runtime.sockets.insert(name.clone(), sock_path.clone());
                match role {
                    PluginRole::ControlAuth => {
                        runtime.control_auth_sock = Some(sock_path);
                    }
                    PluginRole::ControlMetrics => {
                        runtime.control_metrics_sock = Some(sock_path);
                    }
                    PluginRole::OutboundTransport => {
                        runtime.outbound_transport_sock = Some(sock_path);
                    }
                    PluginRole::LocalInbound => {
                        runtime.local_inbound_sock = Some(sock_path);
                        #[cfg(unix)]
                        {
                            runtime.local_inbound_listener = prebound_listener;
                        }
                    }
                    PluginRole::InboundTransport => {
                        let mode = payload_mode.unwrap_or(PayloadMode::TrojanPlain);
                        runtime.inbound_transport_socks.push((
                            name.clone(),
                            sock_path.clone(),
                            mode,
                        ));
                        #[cfg(unix)]
                        if let Some(listener) = prebound_listener {
                            runtime.inbound_transport_listeners.push(ManagedInboundTransport {
                                name: name.clone(),
                                sock_path,
                                payload_mode: mode,
                                listener,
                            });
                        }
                    }
                    PluginRole::ControlRouter => {}
                }
            }

            Ok(runtime)
        }

        pub fn control_auth_sock(&self) -> Option<&Path> {
            self.control_auth_sock.as_deref()
        }

        pub fn control_metrics_sock(&self) -> Option<&Path> {
            self.control_metrics_sock.as_deref()
        }

        pub fn outbound_transport_sock(&self) -> Option<&Path> {
            self.outbound_transport_sock.as_deref()
        }

        pub fn local_inbound_sock(&self) -> Option<&Path> {
            self.local_inbound_sock.as_deref()
        }

        pub fn inbound_transport_socks(&self) -> &[(String, PathBuf, PayloadMode)] {
            &self.inbound_transport_socks
        }

        #[cfg(unix)]
        pub fn take_local_inbound(&mut self) -> Option<(PathBuf, UnixListener)> {
            let sock = self.local_inbound_sock.clone()?;
            let listener = self.local_inbound_listener.take()?;
            Some((sock, listener))
        }

        #[cfg(unix)]
        pub fn take_inbound_transports(&mut self) -> Vec<ManagedInboundTransport> {
            std::mem::take(&mut self.inbound_transport_listeners)
        }

        pub fn socket_for(&self, name: &str) -> Option<&Path> {
            self.sockets.get(name).map(PathBuf::as_path)
        }

        /// Shuts down all supervised plugin subprocesses gracefully and cleans up
        /// any host-bound sockets that were never transferred to accept loops.
        pub async fn shutdown(self) {
            #[cfg(unix)]
            {
                for sup in self.supervisors {
                    sup.shutdown().await;
                }
                if self.local_inbound_listener.is_some()
                    && let Some(ref sock) = self.local_inbound_sock
                {
                    let _ = std::fs::remove_file(sock);
                }
                for item in self.inbound_transport_listeners {
                    let _ = std::fs::remove_file(&item.sock_path);
                }
            }
        }
    }

    pub fn run_plugin_cli(
        cfg: &AppConfig,
        action: PluginAction,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let cache = build_cache(&cfg.plugins);
        match action {
            PluginAction::Sync {
                all,
                name,
                allow_downgrade,
            } => {
                if !all && name.is_none() {
                    return Err("specify either --all or --name <plugin>".into());
                }
                let keyring = build_keyring(&cfg.plugins)?;
                let source = build_source(&cfg.plugins);
                let fetcher = PluginFetcher::new(source, keyring, env!("CARGO_PKG_VERSION"))
                    .with_target(current_target_triple())
                    .with_allow_downgrade(allow_downgrade || cfg.plugins.allow_downgrade);

                let installed = if all {
                    fetcher.sync_all(&cache)?
                } else if let Some(plugin_name) = name {
                    fetcher.sync_selected(&cache, &[plugin_name])?
                } else {
                    Vec::new()
                };
                for item in installed {
                    println!(
                        "synced {} {} ({}) sha256={}",
                        item.name, item.version, item.target, item.sha256
                    );
                }
            }
            PluginAction::List => {
                let lock = cache.read_lock()?.unwrap_or_default();
                println!(
                    "cache_dir={} manifest_epoch={} enabled={:?}",
                    cache.root().display(),
                    lock.manifest_epoch,
                    cfg.plugins.enabled
                );
                for item in lock.installed.values() {
                    let ok = cache
                        .verify_cached(&item.name, &item.version, &item.target, &item.sha256)
                        .unwrap_or(false);
                    println!(
                        "- {} {} ({}) status={}",
                        item.name,
                        item.version,
                        item.target,
                        if ok { "ok" } else { "missing_or_corrupt" }
                    );
                }
            }
            PluginAction::Verify => {
                let lock = cache.read_lock()?.unwrap_or_default();
                let mut verified = 0usize;
                for item in lock.installed.values() {
                    let ok = cache.verify_cached(
                        &item.name,
                        &item.version,
                        &item.target,
                        &item.sha256,
                    )?;
                    if !ok {
                        return Err(format!(
                            "plugin binary missing: {} {} ({})",
                            item.name, item.version, item.target
                        )
                        .into());
                    }
                    verified += 1;
                }
                println!("verified {verified} cached plugin(s)");
            }
            PluginAction::Clean => {
                let removed = cache.clean_unused()?;
                println!("cleaned {removed} unused plugin director(y/ies)");
            }
        }
        Ok(())
    }

    pub fn default_cache_dir() -> PathBuf {
        PathBuf::from("/var/lib/trojan-rs/plugins")
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::config::PluginTrustedKeyConfig;
        use ed25519_dalek::SigningKey;

        #[test]
        fn build_keyring_falls_back_to_default_trusted_keys() {
            let cfg = PluginsConfig::default();
            let ring = build_keyring(&cfg).unwrap_or_else(|e| panic!("default keyring: {e}"));
            assert!(!ring.is_empty());
        }

        #[test]
        fn build_keyring_trusts_only_user_specified_keys() {
            use ed25519_dalek::Signer;
            use plugin_host::ManifestSignatureEnvelope;

            let signing = SigningKey::from_bytes(&[7u8; 32]);
            let pub_hex = hex::encode(signing.verifying_key().to_bytes());
            let cfg = PluginsConfig {
                keys: vec![PluginTrustedKeyConfig {
                    key_id: "custom-2026".to_owned(),
                    public_key_hex: pub_hex,
                }],
                ..PluginsConfig::default()
            };
            let ring = build_keyring(&cfg).unwrap_or_else(|e| panic!("custom keyring: {e}"));
            let payload = br#"{"manifest_epoch":1,"plugins":[]}"#;
            let sig = signing.sign(payload);
            let env_custom = ManifestSignatureEnvelope {
                key_id: "custom-2026".to_owned(),
                signature_hex: hex::encode(sig.to_bytes()),
            };
            assert!(ring.verify_manifest_bytes(payload, &env_custom).is_ok());

            let env_official = ManifestSignatureEnvelope {
                key_id: plugin_host::OFFICIAL_KEY_ID.to_owned(),
                signature_hex: hex::encode(sig.to_bytes()),
            };
            assert!(ring.verify_manifest_bytes(payload, &env_official).is_err());
        }

        #[test]
        fn infer_plugin_role_maps_official_plugins() {
            assert_eq!(
                infer_plugin_role("plugin-auth-http"),
                Ok((PluginRole::ControlAuth, None))
            );
            assert_eq!(
                infer_plugin_role("plugin-metrics"),
                Ok((PluginRole::ControlMetrics, None))
            );
            assert_eq!(
                infer_plugin_role("plugin-socks5"),
                Ok((PluginRole::LocalInbound, None))
            );
            assert_eq!(
                infer_plugin_role("plugin-httpupgrade"),
                Ok((PluginRole::InboundTransport, Some(PayloadMode::TrojanPlain)))
            );
            assert_eq!(
                infer_plugin_role("plugin-utls"),
                Ok((PluginRole::OutboundTransport, None))
            );
            assert!(infer_plugin_role("plugin-unknown-xyz").is_err());
        }
    }
}

#[cfg(all(feature = "plugins", unix))]
pub use enabled::ManagedInboundTransport;

#[cfg(feature = "plugins")]
pub use enabled::{
    PluginRuntime, build_cache, build_keyring, build_source, default_cache_dir,
    infer_plugin_role, run_plugin_cli,
};

#[cfg(not(feature = "plugins"))]
pub fn run_plugin_cli(
    _cfg: &AppConfig,
    _action: PluginAction,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    Err("this binary was built without the 'plugins' feature; rebuild with `--features plugins`".into())
}

#[cfg(not(feature = "plugins"))]
pub fn default_cache_dir() -> PathBuf {
    PathBuf::from("/var/lib/trojan-rs/plugins")
}
