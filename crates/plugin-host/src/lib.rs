#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

pub mod cache;
pub mod fetcher;
pub mod manifest;
pub mod supervisor;
pub mod uds;
pub mod verify;

use std::path::PathBuf;

pub use cache::{InstalledPlugin, ManifestLock, PluginCache, SyncLock, diagnose_spawn_error};
pub use fetcher::{PluginFetcher, ReleaseSource};
pub use manifest::{
    ManifestSignatureEnvelope, PayloadMode, PluginEntry, PluginManifest, PluginPlatformAsset,
    PluginRole, SUPPORTED_TARGETS, current_target_triple, is_core_compatible,
};
pub use supervisor::{PluginProcessSpec, PluginSupervisor};
pub use uds::{ConnMeta, ENV_PLUGIN_ROLE, ENV_PLUGIN_SOCK, resolve_runtime_dir};
pub use verify::{
    OFFICIAL_KEY_ID, OFFICIAL_PUBLIC_KEY_2026, TrustedKey, TrustedKeyring, check_anti_rollback,
    default_trusted_keys, sha256_hex, verify_sha256,
};

/// Errors produced by the external plugin host, manifest verifier, cache, or supervisor.
#[derive(Debug, thiserror::Error)]
pub enum PluginError {
    #[error("invalid manifest: {0}")]
    InvalidManifest(String),

    #[error("unsupported target platform: {0}")]
    UnsupportedTarget(String),

    #[error("plugin host IPC is not supported on this platform: {0}")]
    UnsupportedPlatform(&'static str),

    #[error("incompatible core version: running {running}, requires >= {required}")]
    IncompatibleCore { running: String, required: String },

    #[error("unknown signing key id: {0}")]
    UnknownKeyId(String),

    #[error("signature verification failed: {0}")]
    BadSignature(String),

    #[error("manifest rollback rejected: incoming epoch {incoming} < locked epoch {locked}")]
    RollbackRejected { incoming: u64, locked: u64 },

    #[error("checksum mismatch for {name}: expected {expected}, actual {actual}")]
    ChecksumMismatch {
        name: String,
        expected: String,
        actual: String,
    },

    #[error("plugin not found in manifest: {0}")]
    PluginNotFound(String),

    #[error("cache lock already held at {0}")]
    CacheLocked(PathBuf),

    #[error("http fetch failed for {url}: {message}")]
    Fetch { url: String, message: String },

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("plugin runtime error: {0}")]
    Runtime(String),
}
