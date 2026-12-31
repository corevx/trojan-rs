use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::PluginError;

/// Rust target triples supported by `.github/workflows/release.yml`.
pub const SUPPORTED_TARGETS: &[&str] = &[
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
    "x86_64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc",
];

/// Returns the compile-time Rust target triple for this binary.
pub const fn current_target_triple() -> &'static str {
    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "musl"))]
    {
        "x86_64-unknown-linux-musl"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64", target_env = "musl"))]
    {
        "aarch64-unknown-linux-musl"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64", not(target_env = "musl")))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "x86_64-pc-windows-msvc"
    }
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64", target_env = "musl"),
        all(target_os = "linux", target_arch = "aarch64", target_env = "musl"),
        all(target_os = "linux", target_arch = "x86_64", not(target_env = "musl")),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "windows", target_arch = "x86_64"),
    )))]
    {
        "unknown-target"
    }
}

/// Plugin execution role defined by SIP003-Next.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PluginRole {
    InboundTransport,
    OutboundTransport,
    LocalInbound,
    ControlAuth,
    ControlRouter,
    ControlMetrics,
}

impl PluginRole {
    pub const fn as_env_str(self) -> &'static str {
        match self {
            Self::InboundTransport => "inbound-transport",
            Self::OutboundTransport => "outbound-transport",
            Self::LocalInbound => "local-inbound",
            Self::ControlAuth => "control-auth",
            Self::ControlRouter => "control-router",
            Self::ControlMetrics => "control-metrics",
        }
    }

    /// Returns `true` when the host (`trojan-rs`) binds `sock_path` and the plugin
    /// connects as a client; returns `false` when the plugin binds `sock_path` itself.
    pub const fn host_binds_socket(self) -> bool {
        match self {
            Self::InboundTransport | Self::LocalInbound => true,
            Self::OutboundTransport
            | Self::ControlAuth
            | Self::ControlRouter
            | Self::ControlMetrics => false,
        }
    }
}

/// Inbound transport payload framing handed over UDS to `trojan-rs` server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PayloadMode {
    /// Outer encryption already stripped (e.g. ShadowTLS / HTTP Upgrade).
    /// Bypasses `TlsAcceptor` and enters `handle_trojan_transport` directly.
    TrojanPlain,
    /// Raw TLS byte stream (e.g. L4 demux). Enters `handle_tls_conn`.
    TlsRaw,
}

/// Detached signature envelope stored alongside `manifest.json` (`manifest.json.sig`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSignatureEnvelope {
    pub key_id: String,
    pub signature_hex: String,
}

/// Platform-specific raw single-file binary asset entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginPlatformAsset {
    /// Bare binary asset filename (no `.tar.gz`/`.zip`, no path separators).
    pub asset: String,
    /// Lowercase hex-encoded SHA-256 digest of the bare binary.
    pub sha256: String,
}

/// Metadata for one official external plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginEntry {
    pub name: String,
    pub version: String,
    pub role: PluginRole,
    pub min_core_version: String,
    #[serde(default)]
    pub payload_mode: Option<PayloadMode>,
    /// Map of Rust target triple -> raw binary asset descriptor.
    pub assets: BTreeMap<String, PluginPlatformAsset>,
}

/// Signed plugin release manifest (`manifest.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    /// Monotonically increasing epoch used for anti-rollback enforcement.
    pub manifest_epoch: u64,
    #[serde(default)]
    pub generated_at: Option<String>,
    pub plugins: Vec<PluginEntry>,
}

impl PluginManifest {
    /// Parses a manifest from raw JSON bytes and validates structural safety invariants.
    pub fn parse_and_validate(bytes: &[u8]) -> Result<Self, PluginError> {
        let manifest: Self = serde_json::from_slice(bytes)?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validates names, versions, asset paths, SHA-256 hex format, and target triples.
    pub fn validate(&self) -> Result<(), PluginError> {
        if self.manifest_epoch == 0 {
            return Err(PluginError::InvalidManifest(
                "manifest_epoch must be >= 1".to_owned(),
            ));
        }
        for plugin in &self.plugins {
            validate_safe_segment(&plugin.name, "plugin name")?;
            validate_safe_segment(&plugin.version, "plugin version")?;
            let _ = parse_semver(&plugin.min_core_version)?;
            if plugin.assets.is_empty() {
                return Err(PluginError::InvalidManifest(format!(
                    "plugin '{}' declares no platform assets",
                    plugin.name
                )));
            }
            for (target, asset) in &plugin.assets {
                if !SUPPORTED_TARGETS.contains(&target.as_str()) {
                    return Err(PluginError::InvalidManifest(format!(
                        "plugin '{}' declares unsupported target '{target}'",
                        plugin.name
                    )));
                }
                validate_safe_segment(&asset.asset, "asset filename")?;
                let lower = asset.asset.to_ascii_lowercase();
                if lower.ends_with(".tar.gz")
                    || lower.ends_with(".tgz")
                    || lower.ends_with(".zip")
                    || lower.ends_with(".tar")
                {
                    return Err(PluginError::InvalidManifest(format!(
                        "plugin '{}' asset '{}' must be a bare binary, not an archive",
                        plugin.name, asset.asset
                    )));
                }
                if asset.sha256.len() != 64
                    || !asset.sha256.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err(PluginError::InvalidManifest(format!(
                        "plugin '{}' target '{target}' has invalid sha256 hex digest",
                        plugin.name
                    )));
                }
            }
        }
        Ok(())
    }

    /// Looks up a plugin entry by exact name.
    pub fn find(&self, name: &str) -> Option<&PluginEntry> {
        self.plugins.iter().find(|p| p.name == name)
    }
}

fn validate_safe_segment(value: &str, label: &str) -> Result<(), PluginError> {
    if value.is_empty() || value == "." || value == ".." {
        return Err(PluginError::InvalidManifest(format!(
            "invalid {label}: '{value}'"
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
    {
        return Err(PluginError::InvalidManifest(format!(
            "{label} contains disallowed characters: '{value}'"
        )));
    }
    Ok(())
}

/// Parses a `MAJOR.MINOR.PATCH` SemVer string (ignoring any `-pre`/`+build` suffix).
pub fn parse_semver(raw: &str) -> Result<(u64, u64, u64), PluginError> {
    let core = raw
        .trim()
        .strip_prefix('v')
        .unwrap_or_else(|| raw.trim())
        .split(['-', '+'])
        .next()
        .unwrap_or("");
    let mut parts = core.split('.');
    let major = parts
        .next()
        .ok_or_else(|| PluginError::InvalidManifest(format!("invalid semver '{raw}'")))?
        .parse::<u64>()
        .map_err(|_| PluginError::InvalidManifest(format!("invalid semver '{raw}'")))?;
    let minor = parts
        .next()
        .ok_or_else(|| PluginError::InvalidManifest(format!("invalid semver '{raw}'")))?
        .parse::<u64>()
        .map_err(|_| PluginError::InvalidManifest(format!("invalid semver '{raw}'")))?;
    let patch = parts
        .next()
        .ok_or_else(|| PluginError::InvalidManifest(format!("invalid semver '{raw}'")))?
        .parse::<u64>()
        .map_err(|_| PluginError::InvalidManifest(format!("invalid semver '{raw}'")))?;
    if parts.next().is_some() {
        return Err(PluginError::InvalidManifest(format!(
            "invalid semver '{raw}'"
        )));
    }
    Ok((major, minor, patch))
}

/// Returns `Ok(())` if `running_core >= required_min_core`.
pub fn is_core_compatible(running_core: &str, required_min_core: &str) -> Result<(), PluginError> {
    let running = parse_semver(running_core)?;
    let required = parse_semver(required_min_core)?;
    if running < required {
        return Err(PluginError::IncompatibleCore {
            running: running_core.to_owned(),
            required: required_min_core.to_owned(),
        });
    }
    Ok(())
}
