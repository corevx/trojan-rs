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
    use std::path::PathBuf;

    use plugin_host::{
        PluginCache, PluginFetcher, ReleaseSource, TrustedKey, TrustedKeyring,
        current_target_triple,
    };

    use super::PluginAction;
    use crate::config::{AppConfig, PluginsConfig};

    pub fn build_cache(cfg: &PluginsConfig) -> PluginCache {
        let root = cfg
            .cache_dir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/var/lib/trojan-rs/plugins"));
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

    pub fn build_keyring(
        cfg: &PluginsConfig,
    ) -> Result<TrustedKeyring, Box<dyn std::error::Error + Send + Sync>> {
        let mut keys = Vec::with_capacity(cfg.keys.len());
        for entry in &cfg.keys {
            keys.push(TrustedKey::from_hex(&entry.key_id, &entry.public_key_hex)?);
        }
        if keys.is_empty() {
            return Err(
                "no Ed25519 trusted keys configured under plugins.keys (fail-closed)".into(),
            );
        }
        Ok(TrustedKeyring::new(keys))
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
}

#[cfg(feature = "plugins")]
pub use enabled::{build_cache, build_keyring, build_source, default_cache_dir, run_plugin_cli};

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
