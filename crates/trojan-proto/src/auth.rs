use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha224};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::ProtoError;

/// Exact wire length of a SHA-224 lowercase hex password hash in Trojan.
pub const HASH_LEN: usize = 56;

/// Safe prefix length for logging (never log the full 56-byte credential hash).
pub const HASH_PREFIX_LEN: usize = 8;

/// Returns `true` iff `b` is a lowercase ASCII hexadecimal digit (`0-9` or `a-f`).
#[inline]
pub const fn is_lower_hex_byte(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

/// Returns `true` iff `bytes` is exactly 56 lowercase ASCII hex bytes.
#[inline]
pub fn is_valid_hash_bytes(bytes: &[u8]) -> bool {
    bytes.len() == HASH_LEN && bytes.iter().all(|&b| is_lower_hex_byte(b))
}

/// Formats at most `HASH_PREFIX_LEN` bytes of a candidate hash safely as hex
/// (capped to prevent log injection and credential leakage).
pub fn sanitize_prefix_hex(bytes: &[u8], max_bytes: usize) -> String {
    let cap = max_bytes.min(HASH_PREFIX_LEN);
    let prefix = bytes.get(..cap).unwrap_or(bytes);
    hex::encode(prefix)
}

/// Returns the safe 8-byte ASCII prefix of a validated hash slice, or hex-encoded
/// truncated bytes if non-ASCII/short.
pub fn safe_hash_prefix(bytes: &[u8]) -> String {
    let prefix = bytes.get(..HASH_PREFIX_LEN).unwrap_or(bytes);
    if prefix.iter().all(|&b| is_lower_hex_byte(b))
        && let Ok(s) = std::str::from_utf8(prefix)
    {
        return s.to_owned();
    }
    hex::encode(prefix)
}

/// A 56-byte lowercase hex SHA-224 Trojan user credential hash.
///
/// - Zeroized deterministically on drop.
/// - `Debug` and `Display` emit only an 8-byte prefix so full credentials cannot
///   accidentally leak into logs.
/// - Equality uses `subtle::ConstantTimeEq`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct UserHash([u8; HASH_LEN]);

impl UserHash {
    /// Parses a 56-byte lowercase hex slice into a `UserHash`.
    pub fn from_hex_bytes(bytes: &[u8]) -> Result<Self, ProtoError> {
        let arr: [u8; HASH_LEN] = bytes
            .try_into()
            .map_err(|_| ProtoError::InvalidHashFormat)?;
        if !arr.iter().all(|&b| is_lower_hex_byte(b)) {
            return Err(ProtoError::InvalidHashFormat);
        }
        Ok(Self(arr))
    }

    /// Computes the Trojan SHA-224 lowercase hex hash from a plaintext password.
    pub fn from_password(password: &str) -> Self {
        Self::from_password_bytes(password.as_bytes())
    }

    /// Computes the Trojan SHA-224 lowercase hex hash from a `SecretString`.
    pub fn from_secret(password: &SecretString) -> Self {
        Self::from_password_bytes(password.expose_secret().as_bytes())
    }

    /// Computes the Trojan SHA-224 lowercase hex hash from raw password bytes.
    pub fn from_password_bytes(password: &[u8]) -> Self {
        let mut hasher = Sha224::new();
        hasher.update(password);
        let mut digest = hasher.finalize();
        let mut out = [0u8; HASH_LEN];
        // SHA-224 digest is 28 bytes; lowercase hex is exactly 56 bytes.
        let _ = hex::encode_to_slice(digest, &mut out);
        digest.zeroize();
        Self(out)
    }

    /// Returns the safe 8-byte prefix suitable for structured logging.
    pub fn prefix(&self) -> &str {
        let slice = self.0.get(..HASH_PREFIX_LEN).unwrap_or(&[]);
        std::str::from_utf8(slice).unwrap_or("")
    }

    /// Exposes the raw 56-byte lowercase hex credential hash for wire framing.
    ///
    /// Never pass this return value to logs or error messages.
    #[inline]
    pub fn expose_bytes(&self) -> &[u8; HASH_LEN] {
        &self.0
    }

    /// Exposes the 56-byte lowercase hex credential hash as `&str` for wire framing.
    ///
    /// Never pass this return value to logs or error messages.
    #[inline]
    pub fn expose_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("")
    }

    /// Constant-time comparison against an arbitrary candidate byte slice.
    #[inline]
    pub fn ct_eq_bytes(&self, candidate: &[u8]) -> bool {
        if candidate.len() != HASH_LEN {
            return false;
        }
        bool::from(self.0.ct_eq(candidate))
    }
}

impl ConstantTimeEq for UserHash {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for UserHash {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for UserHash {}

impl Hash for UserHash {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl fmt::Debug for UserHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UserHash({}...)", self.prefix())
    }
}

impl fmt::Display for UserHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}...", self.prefix())
    }
}

impl FromStr for UserHash {
    type Err = ProtoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex_bytes(s.as_bytes())
    }
}

impl TryFrom<&[u8]> for UserHash {
    type Error = ProtoError;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        Self::from_hex_bytes(value)
    }
}

/// Computes the Trojan SHA-224 lowercase hex `UserHash` for a plaintext password.
pub fn hash_password(password: &str) -> UserHash {
    UserHash::from_password(password)
}

/// Constant-time authenticator storing only SHA-224 derived `UserHash` values.
/// Plaintext passwords are never retained after construction.
#[derive(Clone, Default)]
pub struct Authenticator {
    hashes: Vec<UserHash>,
}

impl fmt::Debug for Authenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authenticator")
            .field("user_count", &self.hashes.len())
            .finish()
    }
}

impl Authenticator {
    /// Creates an empty authenticator.
    pub fn new() -> Self {
        Self { hashes: Vec::new() }
    }

    /// Builds an authenticator from plaintext `SecretString` passwords.
    pub fn from_passwords(passwords: impl IntoIterator<Item = SecretString>) -> Self {
        let hashes = passwords.into_iter().map(|p| UserHash::from_secret(&p)).collect();
        Self { hashes }
    }

    /// Builds an authenticator from pre-computed `UserHash` entries.
    pub fn from_hashes(hashes: impl IntoIterator<Item = UserHash>) -> Self {
        Self {
            hashes: hashes.into_iter().collect(),
        }
    }

    /// Hashes and registers a plaintext password, returning its `UserHash`.
    pub fn add_password(&mut self, password: &SecretString) -> UserHash {
        let h = UserHash::from_secret(password);
        self.hashes.push(h.clone());
        h
    }

    /// Registers a pre-computed `UserHash`.
    pub fn add_hash(&mut self, hash: UserHash) {
        self.hashes.push(hash);
    }

    /// Returns the number of registered user hashes.
    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    /// Returns `true` if no users are configured.
    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    /// Verifies a 56-byte lowercase hex candidate against all registered users
    /// using constant-time equality without early exit.
    ///
    /// Returns the matching `UserHash` on success, or `None` on mismatch or
    /// malformed candidate.
    pub fn verify(&self, candidate: &[u8]) -> Option<UserHash> {
        if !is_valid_hash_bytes(candidate) {
            // Still perform a dummy comparison loop to reduce side-channel skew
            // only if needed; malformed candidates already failed prefix scan.
            return None;
        }
        let mut matched_idx: usize = 0;
        let mut found = subtle::Choice::from(0u8);
        for (idx, entry) in self.hashes.iter().enumerate() {
            let eq = entry.0.ct_eq(candidate);
            let is_first = eq & !found;
            // Branchless index capture using constant-time choice.
            let mask = usize::from(is_first.unwrap_u8()).wrapping_neg();
            matched_idx = (matched_idx & !mask) | (idx & mask);
            found |= eq;
        }
        if bool::from(found) {
            self.hashes.get(matched_idx).cloned()
        } else {
            None
        }
    }
}
