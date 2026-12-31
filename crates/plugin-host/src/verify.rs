use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::PluginError;
use crate::manifest::ManifestSignatureEnvelope;

/// Key identifier for the built-in official 2026 release signing key.
pub const OFFICIAL_KEY_ID: &str = "official-2026";

/// Official 32-byte Ed25519 verifying key for `official-2026`.
///
/// Corresponds to the `PLUGINS_ED25519_SECRET_KEY_HEX` GitHub Actions secret
/// used by `.github/workflows/plugins-release.yml` (`PLUGINS_KEY_ID=official-2026`).
pub const OFFICIAL_PUBLIC_KEY_2026: [u8; 32] = [
    0x83, 0x74, 0xe0, 0xb0, 0x8c, 0xda, 0x98, 0x8c,
    0x93, 0x83, 0xad, 0xf0, 0x9a, 0x5f, 0xb1, 0x07,
    0xec, 0xaf, 0x3d, 0x02, 0x71, 0xda, 0x44, 0x4c,
    0x59, 0xc5, 0xef, 0x4a, 0x7a, 0xb4, 0x23, 0x75,
];

/// Returns the built-in official trusted keys used as a fallback when
/// `cfg.plugins.keys` is empty.
pub fn default_trusted_keys() -> Vec<TrustedKey> {
    vec![TrustedKey {
        key_id: OFFICIAL_KEY_ID.to_owned(),
        public_key: OFFICIAL_PUBLIC_KEY_2026,
    }]
}

/// A pinned Ed25519 public key identified by `key_id` (supports smooth rotation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    pub key_id: String,
    pub public_key: [u8; 32],
}

impl TrustedKey {
    pub fn from_hex(key_id: impl Into<String>, hex_key: &str) -> Result<Self, PluginError> {
        let decoded = hex::decode(hex_key.trim())
            .map_err(|e| PluginError::BadSignature(format!("invalid public key hex: {e}")))?;
        let public_key: [u8; 32] = decoded
            .try_into()
            .map_err(|_| PluginError::BadSignature("public key must be 32 bytes".to_owned()))?;
        Ok(Self {
            key_id: key_id.into(),
            public_key,
        })
    }
}

/// Set of pinned primary/backup Ed25519 verifying keys for manifest authentication.
#[derive(Debug, Clone, Default)]
pub struct TrustedKeyring {
    keys: Vec<TrustedKey>,
}

impl TrustedKeyring {
    pub fn new(keys: Vec<TrustedKey>) -> Self {
        Self { keys }
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Strictly verifies `manifest_bytes` against `envelope` using the key matching `envelope.key_id`.
    pub fn verify_manifest_bytes(
        &self,
        manifest_bytes: &[u8],
        envelope: &ManifestSignatureEnvelope,
    ) -> Result<(), PluginError> {
        let Some(entry) = self.keys.iter().find(|k| k.key_id == envelope.key_id) else {
            return Err(PluginError::UnknownKeyId(envelope.key_id.clone()));
        };

        let verifying_key = VerifyingKey::from_bytes(&entry.public_key)
            .map_err(|e| PluginError::BadSignature(format!("invalid verifying key: {e}")))?;
        let sig_bytes = hex::decode(envelope.signature_hex.trim())
            .map_err(|e| PluginError::BadSignature(format!("invalid signature hex: {e}")))?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| PluginError::BadSignature("signature must be 64 bytes".to_owned()))?;
        let signature = Signature::from_bytes(&sig_arr);

        verifying_key
            .verify_strict(manifest_bytes, &signature)
            .map_err(|e| PluginError::BadSignature(format!("ed25519 verify failed: {e}")))
    }
}

/// Rejects manifests whose `manifest_epoch` is strictly older than `locked_epoch`
/// unless `allow_downgrade` is explicitly enabled.
pub fn check_anti_rollback(
    incoming_epoch: u64,
    locked_epoch: Option<u64>,
    allow_downgrade: bool,
) -> Result<(), PluginError> {
    if !allow_downgrade
        && let Some(locked) = locked_epoch
        && incoming_epoch < locked
    {
        return Err(PluginError::RollbackRejected {
            incoming: incoming_epoch,
            locked,
        });
    }
    Ok(())
}

/// Returns the lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Constant-time SHA-256 verification against a hex digest string.
pub fn verify_sha256(name: &str, bytes: &[u8], expected_hex: &str) -> Result<(), PluginError> {
    let actual = sha256_hex(bytes);
    let expected = expected_hex.trim().to_ascii_lowercase();
    let eq = actual.as_bytes().ct_eq(expected.as_bytes());
    if !bool::from(eq) {
        return Err(PluginError::ChecksumMismatch {
            name: name.to_owned(),
            expected,
            actual,
        });
    }
    Ok(())
}
