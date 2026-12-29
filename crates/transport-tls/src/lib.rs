#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

pub mod cert;
pub mod client;
pub mod error;
pub mod provider;
pub mod server;

pub use cert::{
    HotReloadCertResolver, cert_sha256_hex, is_sni_matched, load_certified_key,
    load_certified_key_from_pem, load_certs_from_pem, load_private_key_from_pem,
    normalize_cert_pin, verify_cert_pin_ct,
};
pub use client::{ClientTlsOptions, TlsClientConnector, parse_server_name};
pub use error::TlsError;
pub use provider::{
    build_crypto_provider, crypto_provider_name, install_default_crypto_provider,
};
pub use server::{
    InnerDemux, OuterDemux, PrefixedStream, ServerTlsOptions, TlsMinVersion,
    accept_tls_or_fallback, build_server_config, classify_http_prefix, demux_http_or_trojan,
    looks_like_tls_client_hello, relay_half_close,
};
