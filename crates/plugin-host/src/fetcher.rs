use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::PluginError;
use crate::cache::{InstalledPlugin, ManifestLock, PluginCache};
use crate::manifest::{
    MAX_PLUGIN_BINARY_BYTES, ManifestSignatureEnvelope, PluginEntry, PluginManifest,
    current_target_triple, is_core_compatible,
};
use crate::verify::{TrustedKeyring, check_anti_rollback};

const MAX_FETCH_REDIRECTS: usize = 5;

/// Default GitHub repository slug hosting official plugin releases.
pub const DEFAULT_GITHUB_REPO: &str = "corevx/trojan-rs";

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
    allow_insecure_http: bool,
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
            .max_redirects(0)
            .http_status_as_error(false)
            .build();
        Self {
            source,
            keyring,
            core_version: core_version.into(),
            target: current_target_triple().to_owned(),
            allow_downgrade: false,
            allow_insecure_http: false,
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

    /// Explicitly permits plain `http://` endpoints for non-loopback mirrors (disabled by default).
    pub fn with_allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .max_redirects(0)
            .http_status_as_error(false)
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
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        manifest.check_not_expired(now_unix)?;
        if let Some(manifest_repo) = &manifest.repo {
            match &self.source {
                ReleaseSource::GitHubLatest { repo } | ReleaseSource::GitHubTag { repo, .. } => {
                    if !manifest_repo.trim().eq_ignore_ascii_case(repo.trim_matches('/')) {
                        return Err(PluginError::InvalidManifest(format!(
                            "manifest repo '{manifest_repo}' does not match source repo '{repo}'"
                        )));
                    }
                }
                ReleaseSource::CustomBaseUrl { .. } => {}
            }
        }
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
            // Persist each verified plugin incrementally so partial failures don't orphan files.
            cache.write_lock(&lock_state)?;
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
            cache.write_lock(&lock_state)?;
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
            let mut resp = self.get_response_validated(&url)?;
            let cap = asset
                .size
                .unwrap_or(MAX_PLUGIN_BINARY_BYTES)
                .min(MAX_PLUGIN_BINARY_BYTES);
            let mut reader = resp.body_mut().as_reader().take(cap.saturating_add(1));
            let _path = cache.write_reader_atomic_with_limit(
                &entry.name,
                &entry.version,
                &self.target,
                &asset.sha256,
                cap,
                asset.size,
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

    fn get_response_validated(
        &self,
        initial_url: &str,
    ) -> Result<ureq::http::Response<ureq::Body>, PluginError> {
        let mut current = initial_url.to_owned();
        let mut from_https = false;
        for hop in 0..=MAX_FETCH_REDIRECTS {
            validate_fetch_url(&current, self.allow_insecure_http, from_https, hop > 0)?;
            if current.starts_with("https://") {
                from_https = true;
            }
            let resp = self.agent.get(&current).call().map_err(|e| PluginError::Fetch {
                url: current.clone(),
                message: e.to_string(),
            })?;
            let status = resp.status();
            if status.is_redirection() {
                if hop == MAX_FETCH_REDIRECTS {
                    return Err(PluginError::Fetch {
                        url: current,
                        message: format!("exceeded maximum redirect limit ({MAX_FETCH_REDIRECTS})"),
                    });
                }
                let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok()) else {
                    return Err(PluginError::Fetch {
                        url: current,
                        message: "redirect response missing Location header".to_owned(),
                    });
                };
                current = resolve_redirect_location(&current, loc)?;
                continue;
            }
            if !status.is_success() {
                return Err(PluginError::Fetch {
                    url: current,
                    message: format!("HTTP status {status}"),
                });
            }
            return Ok(resp);
        }
        Err(PluginError::Fetch {
            url: initial_url.to_owned(),
            message: "redirect loop aborted".to_owned(),
        })
    }

    fn get_bytes(&self, url: &str) -> Result<Vec<u8>, PluginError> {
        let mut resp = self.get_response_validated(url)?;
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

fn resolve_redirect_location(base: &str, location: &str) -> Result<String, PluginError> {
    let loc = location.trim();
    if loc.is_empty() {
        return Err(PluginError::Fetch {
            url: base.to_owned(),
            message: "redirect response has empty Location header".to_owned(),
        });
    }
    if loc.starts_with("https://") || loc.starts_with("http://") {
        return Ok(loc.to_owned());
    }
    let Some((scheme, rest)) = base.split_once("://") else {
        return Err(PluginError::Fetch {
            url: base.to_owned(),
            message: format!("cannot resolve relative redirect '{loc}' against base URL"),
        });
    };
    if loc.starts_with("//") {
        return Ok(format!("{scheme}:{loc}"));
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = rest.get(..authority_end).unwrap_or(rest);
    if authority.is_empty() {
        return Err(PluginError::Fetch {
            url: base.to_owned(),
            message: format!("cannot resolve relative redirect '{loc}' without base authority"),
        });
    }
    let origin = format!("{scheme}://{authority}");
    if loc.starts_with('/') {
        return Ok(format!("{origin}{loc}"));
    }
    let path_and_more = rest.get(authority_end..).unwrap_or("");
    let path = path_and_more.split(['?', '#']).next().unwrap_or("");
    if loc.starts_with('?') {
        let base_path = if path.is_empty() { "/" } else { path };
        return Ok(format!("{origin}{base_path}{loc}"));
    }
    let dir = match path.rfind('/') {
        Some(idx) => path.get(..=idx).unwrap_or("/"),
        None => "/",
    };
    Ok(format!("{origin}{dir}{loc}"))
}

fn validate_fetch_url(
    url: &str,
    allow_insecure_http: bool,
    forbid_downgrade_from_https: bool,
    is_redirect: bool,
) -> Result<(), PluginError> {
    if let Some(rest) = url.strip_prefix("https://") {
        if is_redirect {
            let host = extract_url_host(rest);
            if host.eq_ignore_ascii_case("localhost") || is_disallowed_redirect_ip(host) {
                return Err(PluginError::Fetch {
                    url: url.to_owned(),
                    message: format!("refusing redirect to disallowed host '{host}'"),
                });
            }
        }
        return Ok(());
    }
    if let Some(rest) = url.strip_prefix("http://") {
        if forbid_downgrade_from_https {
            return Err(PluginError::Fetch {
                url: url.to_owned(),
                message: "refusing HTTPS to HTTP downgrade redirect".to_owned(),
            });
        }
        if allow_insecure_http || is_loopback_authority(rest) {
            return Ok(());
        }
        return Err(PluginError::Fetch {
            url: url.to_owned(),
            message: "plain http:// URL rejected (use https:// or loopback host)".to_owned(),
        });
    }
    Err(PluginError::Fetch {
        url: url.to_owned(),
        message: "unsupported URL scheme (expected https://)".to_owned(),
    })
}

fn extract_url_host(after_scheme: &str) -> &str {
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = after_scheme.get(..authority_end).unwrap_or(after_scheme);
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    }
}

fn is_loopback_authority(after_scheme: &str) -> bool {
    let host = extract_url_host(after_scheme);
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

fn is_disallowed_ipv4(v4: std::net::Ipv4Addr) -> bool {
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
}

fn is_disallowed_redirect_ip(host: &str) -> bool {
    let Ok(ip) = host.parse::<std::net::IpAddr>() else {
        return false;
    };
    match ip {
        std::net::IpAddr::V4(v4) => is_disallowed_ipv4(v4),
        std::net::IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            let first = v6.segments().first().copied().unwrap_or(0);
            // Unique local (fc00::/7) and unicast link-local (fe80::/10).
            if (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80 {
                return true;
            }
            // IPv4-mapped IPv6 (::ffff:a.b.c.d).
            if let [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d] = v6.octets() {
                return is_disallowed_ipv4(std::net::Ipv4Addr::new(a, b, c, d));
            }
            false
        }
    }
}

/// Helper to read the lockfile epoch without instantiating a fetcher.
pub fn locked_epoch_from_cache(cache: &PluginCache) -> Result<Option<u64>, PluginError> {
    let lock: Option<ManifestLock> = cache.read_lock()?;
    Ok(lock.and_then(|l| (l.manifest_epoch > 0).then_some(l.manifest_epoch)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_redirect_handles_relative_and_absolute_locations() {
        let base = "https://github.com/corevx/trojan-rs/releases/latest/download/manifest.json";
        assert_eq!(
            resolve_redirect_location(base, "/corevx/trojan-rs/releases/download/v1/manifest.json")
                .ok()
                .as_deref(),
            Some("https://github.com/corevx/trojan-rs/releases/download/v1/manifest.json")
        );
        assert_eq!(
            resolve_redirect_location(base, "manifest-v2.json")
                .ok()
                .as_deref(),
            Some("https://github.com/corevx/trojan-rs/releases/latest/download/manifest-v2.json")
        );
        assert_eq!(
            resolve_redirect_location(base, "//cdn.example.com/plugin.bin")
                .ok()
                .as_deref(),
            Some("https://cdn.example.com/plugin.bin")
        );
        assert_eq!(
            resolve_redirect_location(base, "?token=abc")
                .ok()
                .as_deref(),
            Some("https://github.com/corevx/trojan-rs/releases/latest/download/manifest.json?token=abc")
        );
    }

    #[test]
    fn validate_fetch_url_blocks_private_https_redirects() {
        assert!(validate_fetch_url("https://127.0.0.1/bin", false, true, true).is_err());
        assert!(validate_fetch_url("https://localhost/bin", false, true, true).is_err());
        assert!(validate_fetch_url("https://10.0.0.1/bin", false, true, true).is_err());
        assert!(validate_fetch_url("https://192.168.1.1/bin", false, true, true).is_err());
        assert!(validate_fetch_url("https://169.254.169.254/latest/meta-data", false, true, true).is_err());
        assert!(validate_fetch_url("https://[::1]/bin", false, true, true).is_err());
        assert!(validate_fetch_url("https://[fc00::1]/bin", false, true, true).is_err());
        assert!(validate_fetch_url("https://[fe80::1]/bin", false, true, true).is_err());
        assert!(validate_fetch_url("https://[::ffff:127.0.0.1]/bin", false, true, true).is_err());
        assert!(validate_fetch_url("https://objects.githubusercontent.com/bin", false, true, true).is_ok());
    }
}
