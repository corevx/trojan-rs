use thiserror::Error;

/// Errors produced by `transport-tls`.
#[derive(Debug, Error)]
pub enum TlsError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("rustls error: {0}")]
    Rustls(#[from] rustls::Error),

    #[error("no certificates found in PEM file")]
    NoCertificates,

    #[error("no private key found in PEM file")]
    NoPrivateKey,

    #[error("invalid cert_pin_sha256 format (expected 64 hex chars, optional colons)")]
    InvalidCertPin,

    #[error("invalid server name / SNI: {0}")]
    InvalidServerName(String),

    #[error("failed to construct crypto provider: {0}")]
    CryptoProvider(String),

    #[error("certificate chain verification failed")]
    VerificationFailed,

    #[error("tls handshake timed out")]
    HandshakeTimeout,

    #[error("invalid certificate key pair")]
    InvalidKeyPair,
}
