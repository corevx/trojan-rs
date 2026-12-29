use std::sync::Arc;

use rustls::crypto::CryptoProvider;

use crate::error::TlsError;

/// Returns the active compile-time TLS crypto backend name.
pub const fn crypto_provider_name() -> &'static str {
    #[cfg(feature = "tls-aws-lc-rs")]
    {
        "aws-lc-rs"
    }
    #[cfg(all(feature = "tls-ring", not(feature = "tls-aws-lc-rs")))]
    {
        "ring"
    }
    #[cfg(not(any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    {
        "none"
    }
}

/// Builds the default `CryptoProvider` matching the enabled Cargo feature.
pub fn build_crypto_provider() -> Result<Arc<CryptoProvider>, TlsError> {
    #[cfg(feature = "tls-aws-lc-rs")]
    {
        Ok(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
    }
    #[cfg(all(feature = "tls-ring", not(feature = "tls-aws-lc-rs")))]
    {
        // Intentional optional fallback backend when `tls-aws-lc-rs` is disabled.
        #[allow(deprecated)]
        Ok(Arc::new(rustls::crypto::ring::default_provider()))
    }
    #[cfg(not(any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    {
        Err(TlsError::CryptoProvider(
            "enable either `tls-aws-lc-rs` (default) or `tls-ring` feature".to_owned(),
        ))
    }
}

/// Installs the process-global default `rustls::crypto::CryptoProvider` if not already set.
/// Safe to invoke concurrently and repeatedly.
pub fn install_default_crypto_provider() -> Result<Arc<CryptoProvider>, TlsError> {
    if let Some(existing) = CryptoProvider::get_default() {
        return Ok(existing.clone());
    }
    let provider = build_crypto_provider()?;
    let _ = CryptoProvider::install_default((*provider).clone());
    Ok(CryptoProvider::get_default()
        .cloned()
        .unwrap_or(provider))
}
