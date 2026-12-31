use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use serde::{Deserialize, Deserializer};
use thiserror::Error;
use zeroize::Zeroizing;

/// Wrapper for secret configuration strings that zeroizes memory on drop and
/// always redacts itself in `Debug` output.
#[derive(Clone, Default)]
pub struct SecretField(Zeroizing<String>);

impl SecretField {
    pub fn new(s: impl Into<String>) -> Self {
        Self(Zeroizing::new(s.into()))
    }

    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for SecretField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("\"[REDACTED]\"")
    }
}

impl<'de> Deserialize<'de> for SecretField {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Ok(Self(Zeroizing::new(s)))
    }
}

impl From<String> for SecretField {
    fn from(s: String) -> Self {
        Self(Zeroizing::new(s))
    }
}

impl From<&str> for SecretField {
    fn from(s: &str) -> Self {
        Self(Zeroizing::new(s.to_owned()))
    }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("failed to parse YAML config: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("failed to parse JSON config: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RunType {
    #[default]
    Server,
    Client,
    Cascade,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    #[serde(alias = "run-type")]
    pub run_type: RunType,

    #[serde(alias = "local-addr")]
    pub local_addr: String,

    #[serde(alias = "local-port")]
    pub local_port: u16,

    #[serde(alias = "remote-addr")]
    pub remote_addr: String,

    #[serde(alias = "remote-port")]
    pub remote_port: u16,

    /// Trojan passwords (zeroized on drop, redacted in Debug).
    pub password: Vec<SecretField>,

    /// Optional log level (0..=5 or string like "info", "debug").
    #[serde(alias = "log-level")]
    pub log_level: Option<LogLevel>,

    /// Global max concurrent TLS/WS handshakes on server.
    #[serde(alias = "max-handshake-concurrency", alias = "max_handshake_concurrency")]
    pub max_handshake_concurrency: usize,

    /// Global max concurrent fallback relay connections on server.
    #[serde(alias = "max-fallback-concurrency", alias = "max_fallback_concurrency")]
    pub max_fallback_concurrency: usize,

    /// Global max concurrent active post-auth connections on server.
    #[serde(alias = "max-active-connections", alias = "max_active_connections")]
    pub max_active_connections: usize,

    /// Hard timeout (seconds) for TLS/WS/Trojan handshake.
    #[serde(alias = "handshake-timeout-secs", alias = "handshake_timeout_secs")]
    pub handshake_timeout_secs: u64,

    /// Shared activity idle timeout (seconds) for TCP Connect and Mux streams (0 = disabled).
    #[serde(alias = "connect-idle-timeout-secs", alias = "connect_idle_timeout_secs")]
    pub connect_idle_timeout_secs: u64,

    /// Shared activity idle timeout (seconds) for UDP Associate sessions (0 = disabled).
    #[serde(alias = "udp-idle-timeout-secs", alias = "udp_idle_timeout_secs")]
    pub udp_idle_timeout_secs: u64,

    /// Opt-in egress SSRF guard: block outbound Connect/Mux/UDP dials to loopback,
    /// RFC1918 private, link-local/metadata, CGNAT, multicast, and unspecified ranges.
    /// Defaults to `false` for full `trojan-go` server compatibility.
    #[serde(alias = "egress-block-private", alias = "egress_block_private")]
    pub egress_block_private: bool,

    /// Optional global per-user distinct IP limit (0 = unlimited, matching trojan-go default).
    #[serde(alias = "ip-limit", alias = "ip_limit")]
    pub ip_limit: usize,

    pub ssl: SslConfig,
    pub websocket: WebsocketConfig,
    #[serde(alias = "transport-plugin")]
    pub transport_plugin: TransportPluginConfig,
    pub mux: MuxConfig,
    pub reverse: ReverseConfig,
    pub shaping: ShapingConfig,
    pub plugins: PluginsConfig,

    /// Tier 3 section names recognized and safely ignored (for drop-in trojan-go config compat).
    #[serde(skip)]
    pub ignored_sections: Vec<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            run_type: RunType::Server,
            local_addr: "0.0.0.0".to_string(),
            local_port: 443,
            remote_addr: String::new(),
            remote_port: 0,
            password: Vec::new(),
            log_level: None,
            max_handshake_concurrency: 256,
            max_fallback_concurrency: 256,
            max_active_connections: 4096,
            handshake_timeout_secs: 30,
            connect_idle_timeout_secs: 300,
            udp_idle_timeout_secs: 60,
            egress_block_private: false,
            ip_limit: 0,
            ssl: SslConfig::default(),
            websocket: WebsocketConfig::default(),
            transport_plugin: TransportPluginConfig::default(),
            mux: MuxConfig::default(),
            reverse: ReverseConfig::default(),
            shaping: ShapingConfig::default(),
            plugins: PluginsConfig::default(),
            ignored_sections: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum LogLevel {
    Num(u8),
    Str(String),
}

impl LogLevel {
    pub fn to_filter_str(&self) -> &str {
        match self {
            LogLevel::Num(0) => "trace",
            LogLevel::Num(1) => "info",
            LogLevel::Num(2) => "warn",
            LogLevel::Num(3) => "error",
            LogLevel::Num(4) => "error",
            LogLevel::Num(_) => "off",
            LogLevel::Str(s) => s.as_str(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SslConfig {
    pub cert: String,
    pub key: String,
    #[serde(alias = "key-password")]
    pub key_password: SecretField,
    pub sni: String,
    pub alpn: Vec<String>,
    #[serde(alias = "fallback-addr")]
    pub fallback_addr: String,
    #[serde(alias = "fallback-port")]
    pub fallback_port: u16,
    #[serde(alias = "plain-http-response")]
    pub plain_http_response: String,
    pub verify: bool,
    #[serde(alias = "verify-hostname")]
    pub verify_hostname: bool,
    #[serde(alias = "cert-pin-sha256")]
    pub cert_pin_sha256: String,
    #[serde(alias = "cert-check-rate")]
    pub cert_check_rate: u64,
    #[serde(alias = "min-tls-version")]
    pub min_tls_version: String,
    #[serde(alias = "reuse-session")]
    pub reuse_session: Option<bool>,
    pub cipher: String,
    #[serde(alias = "prefer-server-cipher")]
    pub prefer_server_cipher: Option<bool>,
    pub curves: String,
    pub fingerprint: String,
    #[serde(alias = "key-log")]
    pub key_log: String,
}

impl Default for SslConfig {
    fn default() -> Self {
        Self {
            cert: String::new(),
            key: String::new(),
            key_password: SecretField::default(),
            sni: String::new(),
            alpn: vec!["http/1.1".to_string()],
            fallback_addr: String::new(),
            fallback_port: 0,
            plain_http_response: String::new(),
            verify: true,
            verify_hostname: true,
            cert_pin_sha256: String::new(),
            cert_check_rate: 60,
            min_tls_version: String::new(),
            reuse_session: None,
            cipher: String::new(),
            prefer_server_cipher: None,
            curves: String::new(),
            fingerprint: String::new(),
            key_log: String::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct WebsocketConfig {
    pub enabled: bool,
    pub path: String,
    #[serde(alias = "hostname")]
    pub host: String,
    /// When true:
    /// - In `client` or `cascade` mode: use plain HTTP Upgrade (no TLS).
    /// - In `server` mode: if `plain_port` / `plain_addr` is not set, treat the
    ///   primary listener as plain WS; if `plain_port > 0`, spawn an extra
    ///   plain WS listener sharing the same `PortRegistry`.
    pub plain: bool,
    /// Optional dedicated plain-WS bind addr for server mode (defaults to `local_addr`).
    #[serde(alias = "plain-addr")]
    pub plain_addr: String,
    /// Optional dedicated plain-WS port for server mode (0 = disabled unless `plain == true`).
    #[serde(alias = "plain-port")]
    pub plain_port: u16,
    /// Allow unmasked client frames (for testing only; RFC 6455 requires masking).
    #[serde(alias = "allow-unmasked-client")]
    pub allow_unmasked_client: bool,
}

impl Default for WebsocketConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: "/".to_string(),
            host: String::new(),
            plain: false,
            plain_addr: String::new(),
            plain_port: 0,
            allow_unmasked_client: false,
        }
    }
}

impl WebsocketConfig {
    pub fn normalized_path(&self) -> &str {
        if self.path.is_empty() {
            "/"
        } else {
            self.path.as_str()
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ReverseConfig {
    pub enabled: bool,
    #[serde(alias = "default-bind-host")]
    pub default_bind_host: String,
    #[serde(alias = "idle-timeout")]
    pub idle_timeout: u64,
    #[serde(alias = "stream-buffer")]
    pub stream_buffer: usize,
    /// -1 disables stream-level idle cutoff; 0 follows `idle_timeout`.
    #[serde(alias = "stream-idle-timeout")]
    pub stream_idle_timeout: i64,
    /// Max concurrent visitor connections per bound reverse listener port.
    #[serde(alias = "max-conns-per-port", alias = "max_conns_per_port")]
    pub max_conns_per_port: usize,
    /// Allow same `user_hash` to preempt an older session holding a port.
    /// Defaults to false; guarded by per-user rate limit & cross-IP alert.
    #[serde(alias = "same-user-preempt")]
    pub same_user_preempt: bool,
    /// Minimum interval (seconds) between cross-IP preempt warning logs / rate limit.
    #[serde(alias = "preempt-min-interval-secs")]
    pub preempt_min_interval_secs: u64,
    /// Supports both YAML/JSON list (`[]UserConfig` from trojan-go) and map
    /// (`{name: UserConfig}`).
    #[serde(deserialize_with = "deserialize_reverse_users")]
    pub users: Vec<ReverseUserConfig>,
    /// Client-side forward entries.
    pub forwards: Vec<ForwardConfig>,
    /// Client-side opt-in for `Cmd=0x05` (`ReverseV2` / `smux v2`).
    #[serde(alias = "use-v2", alias = "use_v2")]
    pub use_v2: bool,
    /// Optional shaping overrides inside `reverse:` (trojan-go YAML compat).
    #[serde(alias = "frame-min")]
    pub frame_min: usize,
    #[serde(alias = "frame-max")]
    pub frame_max: usize,
    #[serde(alias = "keepalive-jitter")]
    pub keepalive_jitter: f64,
}

impl Default for ReverseConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            default_bind_host: "127.0.0.1".to_string(),
            idle_timeout: 60,
            stream_buffer: 262_144,
            stream_idle_timeout: 0,
            max_conns_per_port: 128,
            same_user_preempt: false,
            preempt_min_interval_secs: 60,
            users: Vec::new(),
            forwards: Vec::new(),
            use_v2: false,
            frame_min: 0,
            frame_max: 0,
            keepalive_jitter: 0.0,
        }
    }
}

impl ReverseConfig {
    /// Effective stream idle timeout in seconds (`None` means disabled).
    pub fn effective_stream_idle_secs(&self) -> Option<u64> {
        if self.stream_idle_timeout < 0 {
            None
        } else if self.stream_idle_timeout > 0 {
            Some(self.stream_idle_timeout as u64)
        } else if self.idle_timeout > 0 {
            Some(self.idle_timeout)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ReverseUserConfig {
    /// Optional label when parsed from a map.
    pub name: Option<String>,
    pub password: SecretField,
    #[serde(alias = "allow-ports", deserialize_with = "deserialize_allow_ports")]
    pub allow_ports: Vec<String>,
    #[serde(alias = "bind-host")]
    pub bind_host: String,
    #[serde(alias = "max-listeners")]
    pub max_listeners: usize,
    #[serde(alias = "same-user-preempt")]
    pub same_user_preempt: Option<bool>,
}

impl Default for ReverseUserConfig {
    fn default() -> Self {
        Self {
            name: None,
            password: SecretField::default(),
            allow_ports: Vec::new(),
            bind_host: String::new(),
            max_listeners: 1,
            same_user_preempt: None,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ForwardConfig {
    #[serde(alias = "remote-port")]
    pub remote_port: u16,
    pub target: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TransportPluginConfig {
    pub enabled: bool,
    #[serde(rename = "type")]
    pub plugin_type: String,
    pub command: String,
    pub option: String,
    pub arg: Vec<String>,
    pub env: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct MuxConfig {
    pub enabled: bool,
    #[serde(alias = "idle-timeout")]
    pub idle_timeout: u64,
    pub concurrency: usize,
    #[serde(alias = "frame-min")]
    pub frame_min: usize,
    #[serde(alias = "frame-max")]
    pub frame_max: usize,
    #[serde(alias = "keepalive-jitter")]
    pub keepalive_jitter: f64,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            idle_timeout: 0,
            concurrency: 64,
            frame_min: 0,
            frame_max: 0,
            keepalive_jitter: 0.0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct ShapingConfig {
    #[serde(alias = "frame-min")]
    pub frame_min: usize,
    #[serde(alias = "frame-max")]
    pub frame_max: usize,
    #[serde(alias = "keepalive-jitter")]
    pub keepalive_jitter: f64,
}

/// External SIP003-Next plugin host configuration (zero overhead when unused).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct PluginsConfig {
    /// Plugin names enabled for lazy fetch / runtime startup.
    pub enabled: Vec<String>,
    /// Local immutable plugin cache directory.
    #[serde(alias = "cache-dir")]
    pub cache_dir: Option<String>,
    /// Runtime UDS directory (defaults to `$XDG_RUNTIME_DIR/trojan-rs` or `/var/lib/trojan-rs/run`).
    #[serde(alias = "runtime-dir")]
    pub runtime_dir: Option<String>,
    /// GitHub repository `<owner>/<repo>` hosting official plugin releases.
    pub repo: String,
    /// Optional release tag override (defaults to `latest`).
    pub tag: Option<String>,
    /// Optional custom mirror base URL (overrides GitHub Releases URL).
    #[serde(alias = "mirror-url")]
    pub mirror_url: Option<String>,
    /// Automatically fetch missing enabled plugins on startup.
    #[serde(alias = "auto-fetch")]
    pub auto_fetch: bool,
    /// Allow loading manifests with older `manifest_epoch` than local lockfile.
    #[serde(alias = "allow-downgrade")]
    pub allow_downgrade: bool,
    /// Pinned Ed25519 public keys (supports primary/backup rotation via `key_id`).
    pub keys: Vec<PluginTrustedKeyConfig>,
    /// Unix Domain Socket path receiving forward proxy requests from a `local-inbound` plugin.
    #[serde(alias = "local-inbound-sock")]
    pub local_inbound_sock: Option<String>,
    /// Unix Domain Socket path of an `outbound-transport` plugin (e.g. `plugin-utls`).
    #[serde(alias = "outbound-plugin-sock")]
    pub outbound_plugin_sock: Option<String>,
    /// Server-side `inbound-transport` UDS bridge entries.
    #[serde(alias = "inbound-plugins")]
    pub inbound_plugins: Vec<InboundPluginConfig>,
    /// Per-plugin JSON configuration delivered over the plugin's `stdin` lifelink pipe.
    #[serde(default, alias = "plugin-configs")]
    pub plugin_configs: HashMap<String, serde_json::Value>,
}

impl Default for PluginsConfig {
    fn default() -> Self {
        Self {
            enabled: Vec::new(),
            cache_dir: None,
            runtime_dir: None,
            repo: "corevx/trojan-rs".to_owned(),
            tag: None,
            mirror_url: None,
            auto_fetch: true,
            allow_downgrade: false,
            keys: Vec::new(),
            local_inbound_sock: None,
            outbound_plugin_sock: None,
            inbound_plugins: Vec::new(),
            plugin_configs: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PluginTrustedKeyConfig {
    #[serde(alias = "key-id")]
    pub key_id: String,
    #[serde(alias = "public-key-hex")]
    pub public_key_hex: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct InboundPluginConfig {
    pub name: String,
    #[serde(alias = "sock-path")]
    pub sock_path: String,
    /// `"trojan-plain"` (outer TLS already stripped) or `"tls-raw"`.
    #[serde(alias = "payload-mode")]
    pub payload_mode: String,
    #[serde(alias = "bin-path")]
    pub bin_path: Option<String>,
    #[serde(alias = "config-json")]
    pub config_json: Option<String>,
}

impl Default for InboundPluginConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            sock_path: String::new(),
            payload_mode: "trojan-plain".to_owned(),
            bin_path: None,
            config_json: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PortEntryRepr {
    Str(String),
    Num(u16),
}

fn deserialize_allow_ports<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<Vec<PortEntryRepr>>::deserialize(deserializer)?;
    Ok(match opt {
        None => Vec::new(),
        Some(items) => items
            .into_iter()
            .map(|item| match item {
                PortEntryRepr::Str(s) => s,
                PortEntryRepr::Num(n) => n.to_string(),
            })
            .collect(),
    })
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ReverseUsersRepr {
    List(Vec<ReverseUserConfig>),
    Map(HashMap<String, ReverseUserConfig>),
}

fn deserialize_reverse_users<'de, D>(deserializer: D) -> Result<Vec<ReverseUserConfig>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<ReverseUsersRepr>::deserialize(deserializer)?;
    match opt {
        None => Ok(Vec::new()),
        Some(ReverseUsersRepr::List(v)) => Ok(v),
        Some(ReverseUsersRepr::Map(m)) => {
            let mut out = Vec::with_capacity(m.len());
            for (name, mut u) in m {
                if u.name.is_none() {
                    u.name = Some(name);
                }
                out.push(u);
            }
            out.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(out)
        }
    }
}

impl AppConfig {
    /// Load config from a file (detects JSON vs YAML by extension or leading `{`).
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let content = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase());
        let cfg = if ext.as_deref() == Some("json") || content.trim_start().starts_with('{') {
            Self::from_json_str(&content)?
        } else {
            Self::from_yaml_str(&content)?
        };
        Ok(cfg)
    }

    pub fn from_yaml_str(s: &str) -> Result<Self, ConfigError> {
        let mut cfg: AppConfig = serde_yaml::from_str(s)?;
        if let Ok(serde_yaml::Value::Mapping(map)) = serde_yaml::from_str::<serde_yaml::Value>(s) {
            cfg.ignored_sections = collect_ignored_sections(
                map.keys().filter_map(|k| k.as_str()),
            );
        }
        cfg.normalize();
        Ok(cfg)
    }

    pub fn from_json_str(s: &str) -> Result<Self, ConfigError> {
        let mut cfg: AppConfig = serde_json::from_str(s)?;
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(s) {
            cfg.ignored_sections = collect_ignored_sections(map.keys().map(String::as_str));
        }
        cfg.normalize();
        Ok(cfg)
    }

    fn normalize(&mut self) {
        // Support trojan-go `transport-plugin: { enabled: true, type: plaintext }` as ws_plain.
        if self.transport_plugin.enabled
            && self
                .transport_plugin
                .plugin_type
                .eq_ignore_ascii_case("plaintext")
        {
            self.websocket.plain = true;
            self.websocket.enabled = false;
        }
        // Merge trojan-go `reverse.frame-*` and `mux.frame-*` into top-level `shaping` if unset.
        if self.shaping.frame_min == 0 {
            if self.reverse.frame_min > 0 {
                self.shaping.frame_min = self.reverse.frame_min;
            } else if self.mux.frame_min > 0 {
                self.shaping.frame_min = self.mux.frame_min;
            }
        }
        if self.shaping.frame_max == 0 {
            if self.reverse.frame_max > 0 {
                self.shaping.frame_max = self.reverse.frame_max;
            } else if self.mux.frame_max > 0 {
                self.shaping.frame_max = self.mux.frame_max;
            }
        }
        if self.shaping.keepalive_jitter == 0.0 {
            if self.reverse.keepalive_jitter > 0.0 {
                self.shaping.keepalive_jitter = self.reverse.keepalive_jitter;
            } else if self.mux.keepalive_jitter > 0.0 {
                self.shaping.keepalive_jitter = self.mux.keepalive_jitter;
            }
        }
        if self.mux.concurrency == 0 {
            self.mux.concurrency = 64;
        }
        if self.reverse.default_bind_host.is_empty() {
            self.reverse.default_bind_host = "127.0.0.1".to_string();
        }
        if self.reverse.max_conns_per_port == 0 {
            self.reverse.max_conns_per_port = 128;
        }
        if self.max_handshake_concurrency == 0 {
            self.max_handshake_concurrency = 256;
        }
        if self.max_fallback_concurrency == 0 {
            self.max_fallback_concurrency = 256;
        }
        if self.max_active_connections == 0 {
            self.max_active_connections = 4096;
        }
        if self.handshake_timeout_secs == 0 {
            self.handshake_timeout_secs = 30;
        }
    }

    /// Validate critical configuration constraints before startup.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let has_min = self.shaping.frame_min > 0;
        let has_max = self.shaping.frame_max > 0;
        if has_min != has_max {
            return Err(ConfigError::Invalid(
                "shaping.frame_min and shaping.frame_max must both be set or both be 0".to_string(),
            ));
        }
        if has_min {
            if self.shaping.frame_max < self.shaping.frame_min {
                return Err(ConfigError::Invalid(
                    "shaping.frame_max must be >= shaping.frame_min".to_string(),
                ));
            }
            if self.shaping.frame_min > usize::from(u16::MAX)
                || self.shaping.frame_max > usize::from(u16::MAX)
            {
                return Err(ConfigError::Invalid(
                    "shaping.frame_min and shaping.frame_max must be <= 65535".to_string(),
                ));
            }
        }
        if !(0.0..1.0).contains(&self.shaping.keepalive_jitter) {
            return Err(ConfigError::Invalid(
                "shaping.keepalive_jitter must be in [0.0, 1.0)".to_string(),
            ));
        }
        if self.mux.concurrency > 1024 {
            return Err(ConfigError::Invalid(
                "mux.concurrency must be <= 1024".to_string(),
            ));
        }
        if self.reverse.stream_buffer > i32::MAX as usize {
            return Err(ConfigError::Invalid(
                "reverse.stream_buffer must be <= i32::MAX".to_string(),
            ));
        }
        if !matches!(
            self.ssl.min_tls_version.as_str(),
            "" | "1.2" | "tls1.2" | "TLS1.2" | "1.3" | "tls1.3" | "TLS1.3"
        ) {
            return Err(ConfigError::Invalid(format!(
                "unsupported ssl.min_tls_version: {}",
                self.ssl.min_tls_version
            )));
        }
        if !self.ssl.cert_pin_sha256.trim().is_empty() {
            transport_tls::normalize_cert_pin(&self.ssl.cert_pin_sha256)
                .map_err(|e| ConfigError::Invalid(e.to_string()))?;
        }
        if (self.websocket.enabled || self.websocket.plain || self.websocket.plain_port > 0)
            && !self.websocket.normalized_path().starts_with('/')
        {
            return Err(ConfigError::Invalid(
                "websocket.path must start with '/'".to_string(),
            ));
        }

        // Guard against conflicting legacy transport-plugin and V3 plugins.enabled.
        let legacy_non_plaintext = self.transport_plugin.enabled
            && !self.transport_plugin.plugin_type.trim().is_empty()
            && !self
                .transport_plugin
                .plugin_type
                .eq_ignore_ascii_case("plaintext");
        if legacy_non_plaintext && !self.plugins.enabled.is_empty() {
            return Err(ConfigError::Invalid(
                "legacy transport_plugin (non-plaintext) cannot be enabled together with plugins.enabled; migrate to V3 plugins".to_string(),
            ));
        }
        for ip in &self.plugins.inbound_plugins {
            if ip.sock_path.trim().is_empty() {
                return Err(ConfigError::Invalid(
                    "plugins.inbound_plugins[].sock_path must not be empty".to_string(),
                ));
            }
            if !matches!(ip.payload_mode.as_str(), "trojan-plain" | "tls-raw") {
                return Err(ConfigError::Invalid(format!(
                    "unsupported plugins.inbound_plugins[].payload_mode: '{}' (expected 'trojan-plain' or 'tls-raw')",
                    ip.payload_mode
                )));
            }
        }

        match self.run_type {
            RunType::Server | RunType::Cascade => {
                if self.local_port == 0 {
                    return Err(ConfigError::Invalid("local_port must be 1..=65535".to_string()));
                }
                let _ = self.listen_addr()?;
                let _ = self.plain_ws_listen_addr()?;
                if self.reverse.enabled || self.run_type == RunType::Cascade {
                    let _: IpAddr = self.reverse.default_bind_host.parse().map_err(|_| {
                        ConfigError::Invalid(format!(
                            "invalid reverse.default_bind_host IP: {}",
                            self.reverse.default_bind_host
                        ))
                    })?;
                }
                let primary_is_plain_ws = self.websocket.plain && self.websocket.plain_port == 0;
                if !primary_is_plain_ws && (self.ssl.cert.is_empty() || self.ssl.key.is_empty()) {
                    return Err(ConfigError::Invalid(
                        "ssl.cert and ssl.key are required unless websocket.plain is enabled"
                            .to_string(),
                    ));
                }
                let has_control_auth = self.run_type == RunType::Server
                    && self
                        .plugins
                        .enabled
                        .iter()
                        .any(|p| p.trim() == "plugin-auth-http");
                if !has_control_auth && self.password.is_empty() && self.reverse.users.is_empty() {
                    return Err(ConfigError::Invalid(
                        "at least one password or reverse user is required".to_string(),
                    ));
                }
                if self.run_type == RunType::Cascade && self.reverse.users.is_empty() {
                    return Err(ConfigError::Invalid(
                        "cascade mode requires at least one entry in reverse.users".to_string(),
                    ));
                }
                let mut seen_hashes = std::collections::HashSet::new();
                for u in &self.reverse.users {
                    if u.password.is_empty() {
                        return Err(ConfigError::Invalid(
                            "reverse user password must not be empty".to_string(),
                        ));
                    }
                    let h = trojan_proto::UserHash::from_password(u.password.expose());
                    if !seen_hashes.insert(h) {
                        return Err(ConfigError::Invalid(
                            "duplicate password detected in reverse.users".to_string(),
                        ));
                    }
                    if !u.bind_host.is_empty() {
                        let _: IpAddr = u.bind_host.parse().map_err(|_| {
                            ConfigError::Invalid(format!(
                                "invalid reverse user bind_host IP: {}",
                                u.bind_host
                            ))
                        })?;
                    }
                    let _ = trojan_proto::parse_port_ranges(&u.allow_ports)
                        .map_err(|e| ConfigError::Invalid(e.to_string()))?;
                }
            }
            RunType::Client => {
                if self.remote_addr.is_empty() || self.remote_port == 0 {
                    return Err(ConfigError::Invalid(
                        "remote_addr and remote_port are required in client mode".to_string(),
                    ));
                }
                if self.password.is_empty() {
                    return Err(ConfigError::Invalid(
                        "password is required in client mode".to_string(),
                    ));
                }
                if self.websocket.enabled && self.websocket.plain {
                    return Err(ConfigError::Invalid(
                        "websocket.enabled (wss) and websocket.plain are mutually exclusive"
                            .to_string(),
                    ));
                }
                let has_local_inbound = self
                    .plugins
                    .local_inbound_sock
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                    || self
                        .plugins
                        .enabled
                        .iter()
                        .any(|p| p.trim() == "plugin-socks5");
                if !has_local_inbound
                    && (!self.reverse.enabled || self.reverse.forwards.is_empty())
                {
                    return Err(ConfigError::Invalid(
                        "client mode requires reverse.enabled=true with reverse.forwards, plugins.local_inbound_sock, or 'plugin-socks5' in plugins.enabled"
                            .to_string(),
                    ));
                }
                for f in &self.reverse.forwards {
                    if f.remote_port == 0 {
                        return Err(ConfigError::Invalid(
                            "reverse forward remote_port must be 1..=65535".to_string(),
                        ));
                    }
                    if f.target.is_empty() {
                        return Err(ConfigError::Invalid(
                            "reverse forward target must not be empty".to_string(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Returns non-fatal configuration warnings (privileged ports, unsupported fields, insecure TLS).
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.websocket.enabled
            && self.ssl.alpn.iter().any(|p| p.eq_ignore_ascii_case("h2"))
        {
            out.push(
                "websocket.enabled is true while ssl.alpn contains 'h2'; HTTP/1.1 Upgrade requires 'http/1.1' ALPN"
                    .to_string(),
            );
        }
        if !self.ssl.key_password.is_empty() {
            out.push("ssl.key_password is not supported; use an unencrypted PEM private key".to_string());
        }
        if !self.ssl.fingerprint.is_empty() {
            out.push("ssl.fingerprint is parsed for compat but ignored by rustls".to_string());
        }
        if self.transport_plugin.enabled
            && !self
                .transport_plugin
                .plugin_type
                .eq_ignore_ascii_case("plaintext")
        {
            out.push(format!(
                "transport_plugin type '{}' is not supported and will be ignored",
                self.transport_plugin.plugin_type
            ));
        }
        if self.run_type == RunType::Client
            && !self.websocket.plain
            && !self.ssl.verify
            && self.ssl.cert_pin_sha256.trim().is_empty()
        {
            out.push(
                "client TLS has ssl.verify=false and no cert_pin_sha256; vulnerable to MITM"
                    .to_string(),
            );
        }
        for u in &self.reverse.users {
            if let Ok(ranges) = trojan_proto::parse_port_ranges(&u.allow_ports)
                && ranges.iter().any(|r| r.min < 1024)
            {
                out.push(
                    "reverse user allow_ports contains privileged port(s) < 1024 which are always rejected at runtime"
                        .to_string(),
                );
            }
        }
        out
    }

    pub fn listen_addr(&self) -> Result<SocketAddr, ConfigError> {
        let host = if self.local_addr.is_empty() {
            "0.0.0.0"
        } else {
            self.local_addr.as_str()
        };
        let ip: IpAddr = host
            .parse()
            .map_err(|_| ConfigError::Invalid(format!("invalid local_addr IP: {host}")))?;
        Ok(SocketAddr::new(ip, self.local_port))
    }

    pub fn plain_ws_listen_addr(&self) -> Result<Option<SocketAddr>, ConfigError> {
        if self.websocket.plain_port == 0 {
            return Ok(None);
        }
        let host = if self.websocket.plain_addr.is_empty() {
            if self.local_addr.is_empty() {
                "0.0.0.0"
            } else {
                self.local_addr.as_str()
            }
        } else {
            self.websocket.plain_addr.as_str()
        };
        let ip: IpAddr = host
            .parse()
            .map_err(|_| ConfigError::Invalid(format!("invalid websocket.plain_addr: {host}")))?;
        Ok(Some(SocketAddr::new(ip, self.websocket.plain_port)))
    }

    /// Fallback TCP target address if configured (`remote_addr` takes precedence only when
    /// `ssl.fallback_addr` is unset, matching trojan-go server semantics).
    pub fn fallback_target(&self) -> Option<String> {
        let host = if !self.ssl.fallback_addr.is_empty() {
            self.ssl.fallback_addr.as_str()
        } else if !self.remote_addr.is_empty() {
            self.remote_addr.as_str()
        } else {
            return None;
        };
        let port = if self.ssl.fallback_port > 0 {
            self.ssl.fallback_port
        } else if self.remote_port > 0 {
            self.remote_port
        } else {
            return None;
        };
        Some(crate::util::format_host_port(host, port))
    }

    /// Effective plain HTTP response bytes (loaded from `ssl.plain_http_response` file if set).
    pub fn load_plain_http_response(&self) -> Result<Vec<u8>, ConfigError> {
        if self.ssl.plain_http_response.is_empty() {
            return Ok(Vec::new());
        }
        fs::read(&self.ssl.plain_http_response).map_err(|source| ConfigError::Io {
            path: self.ssl.plain_http_response.clone(),
            source,
        })
    }

    /// All authorized Trojan passwords (deduplicated union of `password` and `reverse.users`).
    pub fn all_passwords(&self) -> Vec<&str> {
        let mut out = Vec::new();
        for p in &self.password {
            if !p.is_empty() && !out.contains(&p.expose()) {
                out.push(p.expose());
            }
        }
        for u in &self.reverse.users {
            if !u.password.is_empty() && !out.contains(&u.password.expose()) {
                out.push(u.password.expose());
            }
        }
        out
    }

    pub fn effective_sni(&self) -> &str {
        if !self.ssl.sni.is_empty() {
            self.ssl.sni.as_str()
        } else {
            self.remote_addr.as_str()
        }
    }
}

const IGNORED_TIER3_SECTIONS: &[&str] = &[
    "router",
    "mysql",
    "api",
    "shadowsocks",
    "shadowtls",
    "reality",
    "forward_proxy",
    "forward-proxy",
    "tcp",
    "metrics",
    "log_file",
    "log-file",
];

fn collect_ignored_sections<'a>(keys: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut found = Vec::new();
    for k in keys {
        if IGNORED_TIER3_SECTIONS.contains(&k) && !found.iter().any(|s| s == k) {
            found.push(k.to_owned());
        }
    }
    found.sort();
    found
}

/// Parse allow-ports entries using `trojan-proto`'s single source of truth.
pub fn parse_port_ranges(entries: &[String]) -> Result<Vec<(u16, u16)>, ConfigError> {
    trojan_proto::parse_port_ranges(entries)
        .map(|ranges| ranges.into_iter().map(|r| (r.min, r.max)).collect())
        .map_err(|e| ConfigError::Invalid(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_trojan_go_yaml_kebab() {
        let yaml = r#"
run-type: server
local-addr: 0.0.0.0
local-port: 27100
remote-addr: 127.0.0.1
remote-port: 80
password:
  - secret1
reverse:
  enabled: true
  default-bind-host: 127.0.0.1
  idle-timeout: 60
  stream-buffer: 262144
  frame-min: 4096
  frame-max: 16384
  keepalive-jitter: 0.2
  users:
    - password: u1
      allow-ports: ['27061-27099']
      max-listeners: 2
ssl:
  cert: /etc/ssl/fullchain.pem
  key: /etc/ssl/privkey.pem
  sni: frp.toimc.com
  fallback-addr: 127.0.0.1
  fallback-port: 8080
  cert-check-rate: 30
websocket:
  enabled: true
  path: /ws
  host: frp.toimc.com
"#;
        let cfg = AppConfig::from_yaml_str(yaml).unwrap_or_else(|e| panic!("parse failed: {e}"));
        assert_eq!(cfg.run_type, RunType::Server);
        assert_eq!(cfg.local_port, 27100);
        assert_eq!(cfg.shaping.frame_min, 4096);
        assert_eq!(cfg.shaping.frame_max, 16384);
        assert_eq!(cfg.reverse.users.len(), 1);
        assert_eq!(cfg.fallback_target().as_deref(), Some("127.0.0.1:8080"));
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn parse_users_map_snake_case_json() {
        let json = r#"{
            "run_type": "server",
            "local_addr": "127.0.0.1",
            "local_port": 27100,
            "ssl": {"cert": "c.pem", "key": "k.pem"},
            "reverse": {
                "enabled": true,
                "same_user_preempt": true,
                "users": {
                    "spark": {"password": "pw1", "allow_ports": ["27061"], "max_listeners": 1},
                    "gn": {"password": "pw2", "allow_ports": ["27062-27065"], "max_listeners": 2}
                }
            },
            "shaping": {"frame_min": 4096, "frame_max": 32768, "keepalive_jitter": 0.2}
        }"#;
        let cfg = AppConfig::from_json_str(json).unwrap_or_else(|e| panic!("parse failed: {e}"));
        assert_eq!(cfg.reverse.users.len(), 2);
        assert!(cfg.reverse.same_user_preempt);
        assert_eq!(cfg.all_passwords().len(), 2);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn reject_invalid_port_range() {
        let entries = vec!["27099-27061".to_string()];
        assert!(parse_port_ranges(&entries).is_err());
    }

    #[test]
    fn parse_full_trojan_go_compat_fields() {
        let yaml = r#"
run-type: server
local-addr: 127.0.0.1
local-port: 37305
log-level: 1
ip-limit: 2
password:
  - pw1
transport-plugin:
  enabled: true
  type: plaintext
websocket:
  enabled: true
  hostname: ws.example.com
  path: /ws
mux:
  enabled: true
  idle-timeout: 30
  concurrency: 8
  frame-min: 2048
  frame-max: 8192
  keepalive-jitter: 0.15
reverse:
  enabled: true
  users:
    - password: pw1
      allow-ports: [27061, "27062-27065"]
      max-listeners: 2
ssl:
  reuse-session: true
  fingerprint: chrome
router:
  enabled: true
api:
  enabled: true
mysql:
  enabled: false
"#;
        let cfg = AppConfig::from_yaml_str(yaml).unwrap_or_else(|e| panic!("parse failed: {e}"));
        assert!(cfg.websocket.plain);
        assert!(!cfg.websocket.enabled);
        assert_eq!(cfg.websocket.host, "ws.example.com");
        assert_eq!(cfg.ip_limit, 2);
        assert_eq!(cfg.shaping.frame_min, 2048);
        assert_eq!(cfg.shaping.frame_max, 8192);
        assert!((cfg.shaping.keepalive_jitter - 0.15).abs() < 1e-6);
        assert_eq!(cfg.reverse.users.first().map(|u| u.allow_ports.clone()).unwrap_or_default(), vec!["27061", "27062-27065"]);
        assert_eq!(cfg.ignored_sections, vec!["api", "mysql", "router"]);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn reject_invalid_shaping_and_bind_host_and_client_noop() {
        let mut cfg = AppConfig {
            run_type: RunType::Server,
            local_addr: "127.0.0.1".to_string(),
            local_port: 27100,
            password: vec![SecretField::from("pw")],
            ..Default::default()
        };
        cfg.ssl.cert = "c.pem".to_string();
        cfg.ssl.key = "k.pem".to_string();

        // frame_min > u16::MAX must be rejected before runtime clamp.
        cfg.shaping.frame_min = 70_000;
        cfg.shaping.frame_max = 80_000;
        assert!(cfg.validate().is_err());

        // Only one of frame_min/frame_max set must be rejected.
        cfg.shaping.frame_min = 0;
        cfg.shaping.frame_max = 4096;
        assert!(cfg.validate().is_err());
        cfg.shaping.frame_max = 0;

        // Invalid min_tls_version rejected.
        cfg.ssl.min_tls_version = "1.1".to_string();
        assert!(cfg.validate().is_err());
        cfg.ssl.min_tls_version.clear();

        // Invalid bind_host hostname rejected when reverse enabled.
        cfg.reverse.enabled = true;
        cfg.reverse.default_bind_host = "not-an-ip".to_string();
        assert!(cfg.validate().is_err());
        cfg.reverse.default_bind_host = "127.0.0.1".to_string();

        // Duplicate reverse user passwords rejected.
        cfg.reverse.users = vec![
            ReverseUserConfig {
                password: SecretField::from("dup"),
                allow_ports: vec!["27061".to_string()],
                ..Default::default()
            },
            ReverseUserConfig {
                password: SecretField::from("dup"),
                allow_ports: vec!["27062".to_string()],
                ..Default::default()
            },
        ];
        assert!(cfg.validate().is_err());

        // Privileged port warning emitted.
        cfg.reverse.users.truncate(1);
        if let Some(u) = cfg.reverse.users.first_mut() {
            u.allow_ports = vec!["443".to_string()];
        }
        assert!(cfg.validate().is_ok());
        assert!(!cfg.warnings().is_empty());

        // No-op client config rejected.
        let cli = AppConfig {
            run_type: RunType::Client,
            remote_addr: "127.0.0.1".to_string(),
            remote_port: 443,
            password: vec![SecretField::from("pw")],
            ..Default::default()
        };
        assert!(cli.validate().is_err());

        // Cascade with omitted reverse.enabled still validates default_bind_host.
        let mut cascade = AppConfig {
            run_type: RunType::Cascade,
            local_addr: "127.0.0.1".to_string(),
            local_port: 27100,
            ..Default::default()
        };
        cascade.ssl.cert = "c.pem".to_string();
        cascade.ssl.key = "k.pem".to_string();
        cascade.reverse.enabled = false;
        cascade.reverse.default_bind_host = "localhost".to_string();
        cascade.reverse.users = vec![ReverseUserConfig {
            password: SecretField::from("pw"),
            allow_ports: vec!["27061".to_string()],
            ..Default::default()
        }];
        assert!(cascade.validate().is_err());

        // plain_port > 0 validates websocket.path even if enabled/plain are false.
        let mut ws_srv = AppConfig {
            run_type: RunType::Server,
            local_addr: "127.0.0.1".to_string(),
            local_port: 27100,
            password: vec![SecretField::from("pw")],
            ..Default::default()
        };
        ws_srv.ssl.cert = "c.pem".to_string();
        ws_srv.ssl.key = "k.pem".to_string();
        ws_srv.websocket.enabled = false;
        ws_srv.websocket.plain = false;
        ws_srv.websocket.plain_port = 27101;
        ws_srv.websocket.path = "no-leading-slash".to_string();
        assert!(ws_srv.validate().is_err());
    }

    #[test]
    fn parse_plugins_config_with_plugin_configs_map() {
        let yaml = r#"
run-type: server
local-addr: 127.0.0.1
local-port: 443
password:
  - pw1
ssl:
  cert: c.pem
  key: k.pem
plugins:
  enabled:
    - plugin-auth-http
    - plugin-metrics
  auto-fetch: false
  plugin-configs:
    plugin-auth-http:
      webhook_url: "https://auth.example.com/check"
      cache_ttl_secs: 45
    plugin-metrics:
      listen: "127.0.0.1:9090"
"#;
        let cfg = AppConfig::from_yaml_str(yaml).unwrap_or_else(|e| panic!("parse failed: {e}"));
        assert_eq!(cfg.plugins.enabled, vec!["plugin-auth-http", "plugin-metrics"]);
        assert!(!cfg.plugins.auto_fetch);
        assert_eq!(cfg.plugins.plugin_configs.len(), 2);
        let auth_cfg = cfg.plugins.plugin_configs.get("plugin-auth-http");
        assert!(auth_cfg.is_some());
        assert_eq!(
            auth_cfg
                .and_then(|v| v.get("cache_ttl_secs"))
                .and_then(serde_json::Value::as_u64),
            Some(45)
        );
        let metrics_cfg = cfg.plugins.plugin_configs.get("plugin-metrics");
        assert_eq!(
            metrics_cfg
                .and_then(|v| v.get("listen"))
                .and_then(serde_json::Value::as_str),
            Some("127.0.0.1:9090")
        );
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn declarative_plugins_enabled_pass_validate() {
        let mut client_cfg = AppConfig {
            run_type: RunType::Client,
            remote_addr: "127.0.0.1".to_string(),
            remote_port: 443,
            password: vec![SecretField::from("pw1")],
            ..Default::default()
        };
        client_cfg.plugins.enabled = vec!["plugin-socks5".to_string()];
        assert!(client_cfg.validate().is_ok());

        let mut server_cfg = AppConfig {
            run_type: RunType::Server,
            local_addr: "127.0.0.1".to_string(),
            local_port: 443,
            ..Default::default()
        };
        server_cfg.ssl.cert = "c.pem".to_string();
        server_cfg.ssl.key = "k.pem".to_string();
        server_cfg.plugins.enabled = vec!["plugin-auth-http".to_string()];
        assert!(server_cfg.validate().is_ok());

        let mut cascade_cfg = server_cfg.clone();
        cascade_cfg.run_type = RunType::Cascade;
        assert!(cascade_cfg.validate().is_err());
    }
}
