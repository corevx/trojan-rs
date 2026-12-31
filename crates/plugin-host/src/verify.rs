use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::PluginError;
use crate::manifest::ManifestSignatureEnvelope;

/// Key identifier for the built-in official 2026 release signing key.
pub const OFFICIAL_KEY_ID: &str = "official-2026";

/// Placeholder 32-byte Ed25519 verifying key for `official-2026`.
///
/// Derived as a nothing-up-my-sleeve prime-order curve point
/// (`8 * H("trojan-rs-official-2026-placeholder-0")`) so it is strictly valid
/// for `VerifyingKey::from_bytes` while having no known private key.
/// Replace these bytes with the real production public key corresponding to
/// `PLUGINS_ED25519_SECRET_KEY_HEX` before shipping signed official releases.
pub const OFFICIAL_PUBLIC_KEY_2026: [u8; 32] = [
    0x42, 0xf0, 0x2f, 0xd2, 0x4c, 0xf4, 0x02, 0x26,
    0x3d, 0x84, 0x28, 0xc5, 0xc2, 0x3f, 0x9a, 0x65,
    0x5d, 0x00, 0xf1, 0x15, 0xb6, 0x91, 0xe0, 0x18,
    0xe9, 0xf0, 0x30, 0x06, 0x4e, 0xf9, 0x02, 0xf9,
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
