use std::time::Duration;

use crate::PluginError;
use crate::cache::{InstalledPlugin, ManifestLock, PluginCache};
use crate::manifest::{
    ManifestSignatureEnvelope, PluginEntry, PluginManifest, current_target_triple,
    is_core_compatible,
};
use crate::verify::{TrustedKeyring, check_anti_rollback};

/// Default GitHub repository slug hosting official plugin releases.
pub const DEFAULT_GITHUB_REPO: &str = "toimc/trojan-rs";

/// Static release endpoint builder (avoids `api.github.com` unauthenticated rate limits).
#[derive(Debug, Clone)]
pub enum ReleaseSource {
    /// `https://github.com/<owner>/<repo>/releases/latest/download/<asset>`
    GitHubLatest { repo: String },
    /// `https://github.com/<owner>/<repo>/releases/download/<tag>/<asset>`
    GitHubTag { repo: String, tag: String },
    /// Custom mirror or mock server base URL (`<base>/<asset>`).
    CustomBaseUrl { base_url: String },
}

impl ReleaseSource {
    pub fn github_latest(repo: impl Into<String>) -> Self {
        Self::GitHubLatest { repo: repo.into() }
    }

    pub fn github_tag(repo: impl Into<String>, tag: impl Into<String>) -> Self {
        Self::GitHubTag {
            repo: repo.into(),
            tag: tag.into(),
        }
    }

    pub fn custom_base(base_url: impl Into<String>) -> Self {
        Self::CustomBaseUrl {
            base_url: base_url.into(),
        }
    }

    /// Resolves the static download URL for `asset_name`.
    pub fn asset_url(&self, asset_name: &str) -> String {
        match self {
            Self::GitHubLatest { repo } => format!(
                "https://github.com/{}/releases/latest/download/{asset_name}",
                repo.trim_matches('/')
            ),
            Self::GitHubTag { repo, tag } => format!(
                "https://github.com/{}/releases/download/{}/{asset_name}",
                repo.trim_matches('/'),
                tag.trim_matches('/')
            ),
            Self::CustomBaseUrl { base_url } => {
                format!("{}/{asset_name}", base_url.trim_end_matches('/'))
            }
        }
    }
}

/// HTTPS plugin manifest & bare-binary downloader backed by `ureq` + `rustls`.
pub struct PluginFetcher {
    source: ReleaseSource,
    keyring: TrustedKeyring,
    core_version: String,
    target: String,
    allow_downgrade: bool,
    timeout: Duration,
    agent: ureq::Agent,
}

impl PluginFetcher {
    pub fn new(
        source: ReleaseSource,
        keyring: TrustedKeyring,
        core_version: impl Into<String>,
    ) -> Self {
        let _ = transport_tls::install_default_crypto_provider();
        let timeout = Duration::from_secs(60);
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .max_redirects(5)
            .build();
        Self {
            source,
            keyring,
            core_version: core_version.into(),
            target: current_target_triple().to_owned(),
            allow_downgrade: false,
            timeout,
            agent: ureq::Agent::new_with_config(config),
        }
    }

    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = target.into();
        self
    }

    pub fn with_allow_downgrade(mut self, allow: bool) -> Self {
        self.allow_downgrade = allow;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .max_redirects(5)
            .build();
        self.agent = ureq::Agent::new_with_config(config);
        self
    }

    pub fn source(&self) -> &ReleaseSource {
        &self.source
    }

    /// Downloads, verifies Ed25519 signature, checks anti-rollback epoch, and validates `manifest.json`.
    pub fn fetch_verified_manifest(
        &self,
        locked_epoch: Option<u64>,
    ) -> Result<PluginManifest, PluginError> {
        let manifest_url = self.source.asset_url("manifest.json");
        let sig_url = self.source.asset_url("manifest.json.sig");

        let manifest_bytes = self.get_bytes(&manifest_url)?;
        let sig_bytes = self.get_bytes(&sig_url)?;
        let envelope: ManifestSignatureEnvelope = serde_json::from_slice(&sig_bytes)?;

        self.keyring
            .verify_manifest_bytes(&manifest_bytes, &envelope)?;
        let manifest = PluginManifest::parse_and_validate(&manifest_bytes)?;
        check_anti_rollback(manifest.manifest_epoch, locked_epoch, self.allow_downgrade)?;
        Ok(manifest)
    }

    /// Lazy-fetch mode: downloads only the named plugins (skipping verified cache hits).
    pub fn sync_selected(
        &self,
        cache: &PluginCache,
        names: &[String],
    ) -> Result<Vec<InstalledPlugin>, PluginError> {
        let _lock = cache.acquire_sync_lock()?;
        let mut lock_state = cache.read_lock()?.unwrap_or_default();
        let locked_epoch = (lock_state.manifest_epoch > 0).then_some(lock_state.manifest_epoch);
        let manifest = self.fetch_verified_manifest(locked_epoch)?;

        let mut synced = Vec::with_capacity(names.len());
        for name in names {
            let Some(entry) = manifest.find(name) else {
                return Err(PluginError::PluginNotFound(name.clone()));
            };
            let installed = self.ensure_plugin(cache, entry)?;
            lock_state.installed.insert(name.clone(), installed.clone());
            synced.push(installed);
        }
        lock_state.manifest_epoch = lock_state.manifest_epoch.max(manifest.manifest_epoch);
        cache.write_lock(&lock_state)?;
        Ok(synced)
    }

    /// One-shot sync mode: downloads all plugins declared in `manifest.json` for this target.
    pub fn sync_all(&self, cache: &PluginCache) -> Result<Vec<InstalledPlugin>, PluginError> {
        let _lock = cache.acquire_sync_lock()?;
        let mut lock_state = cache.read_lock()?.unwrap_or_default();
        let locked_epoch = (lock_state.manifest_epoch > 0).then_some(lock_state.manifest_epoch);
        let manifest = self.fetch_verified_manifest(locked_epoch)?;

        let mut synced = Vec::with_capacity(manifest.plugins.len());
        for entry in &manifest.plugins {
            if !entry.assets.contains_key(&self.target) {
                continue;
            }
            let installed = self.ensure_plugin(cache, entry)?;
            lock_state
                .installed
                .insert(entry.name.clone(), installed.clone());
            synced.push(installed);
        }
        lock_state.manifest_epoch = lock_state.manifest_epoch.max(manifest.manifest_epoch);
        cache.write_lock(&lock_state)?;
        Ok(synced)
    }

    fn ensure_plugin(
        &self,
        cache: &PluginCache,
        entry: &PluginEntry,
    ) -> Result<InstalledPlugin, PluginError> {
        is_core_compatible(&self.core_version, &entry.min_core_version)?;
        let Some(asset) = entry.assets.get(&self.target) else {
            return Err(PluginError::UnsupportedTarget(format!(
                "plugin '{}' has no binary for target '{}'",
                entry.name, self.target
            )));
        };

        let cached_ok = cache
            .verify_cached(&entry.name, &entry.version, &self.target, &asset.sha256)
            .unwrap_or(false);
        if !cached_ok {
            let url = self.source.asset_url(&asset.asset);
            let mut resp = self.agent.get(&url).call().map_err(|e| PluginError::Fetch {
                url: url.clone(),
                message: e.to_string(),
            })?;
            let mut reader = resp.body_mut().as_reader();
            let _path = cache.write_reader_atomic(
                &entry.name,
                &entry.version,
                &self.target,
                &asset.sha256,
                &mut reader,
            )?;
        }

        Ok(InstalledPlugin {
            name: entry.name.clone(),
            version: entry.version.clone(),
            target: self.target.clone(),
            sha256: asset.sha256.to_ascii_lowercase(),
        })
    }

    fn get_bytes(&self, url: &str) -> Result<Vec<u8>, PluginError> {
        let mut resp = self.agent.get(url).call().map_err(|e| PluginError::Fetch {
            url: url.to_owned(),
            message: e.to_string(),
        })?;
        resp.body_mut()
            .with_config()
            .limit(4 * 1024 * 1024)
            .read_to_vec()
            .map_err(|e| PluginError::Fetch {
                url: url.to_owned(),
                message: e.to_string(),
            })
    }
}

/// Helper to read the lockfile epoch without instantiating a fetcher.
pub fn locked_epoch_from_cache(cache: &PluginCache) -> Result<Option<u64>, PluginError> {
    let lock: Option<ManifestLock> = cache.read_lock()?;
    Ok(lock.and_then(|l| (l.manifest_epoch > 0).then_some(l.manifest_epoch)))
}
