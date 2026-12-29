use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::cert::{load_certs_from_pem, normalize_cert_pin, verify_cert_pin_ct};
use crate::error::TlsError;
use crate::provider::install_default_crypto_provider;

/// Client-side TLS configuration options.
#[derive(Debug, Clone)]
pub struct ClientTlsOptions {
    pub sni: String,
    pub verify_tls: bool,
    pub cert_pin_sha256: Option<String>,
    pub ca_cert_path: Option<PathBuf>,
    pub alpn: Vec<Vec<u8>>,
    pub handshake_timeout: Duration,
    pub enable_session_resumption: bool,
}

impl ClientTlsOptions {
    pub fn new(sni: impl Into<String>) -> Self {
        Self {
            sni: sni.into(),
            verify_tls: true,
            cert_pin_sha256: None,
            ca_cert_path: None,
            alpn: vec![b"http/1.1".to_vec()],
            handshake_timeout: Duration::from_secs(10),
            enable_session_resumption: true,
        }
    }
}

/// Parses either a DNS name or an IPv4/IPv6 literal into a `rustls::pki_types::ServerName`.
pub fn parse_server_name(sni: &str) -> Result<ServerName<'static>, TlsError> {
    let trimmed = sni.trim();
    if trimmed.is_empty() {
        return Err(TlsError::InvalidServerName("empty SNI".to_owned()));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    // Strip optional IPv6 brackets `[::1]`.
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && let Ok(ip) = inner.parse::<IpAddr>()
    {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(trimmed.to_owned())
        .map_err(|_| TlsError::InvalidServerName(trimmed.to_owned()))
}

/// Custom `ServerCertVerifier` supporting:
/// - `verify_tls = false` (including self-signed / no-SAN certificates and IP ServerNames),
/// - constant-time leaf DER SHA-256 pinning (`cert_pin_sha256`),
/// - optional delegation to standard WebPKI verification before checking the pin.
///
/// Always verifies TLS 1.2 / 1.3 handshake signatures so a MITM cannot replay a
/// pinned certificate without possessing its private key.
#[derive(Debug)]
struct CustomServerCertVerifier {
    provider: Arc<CryptoProvider>,
    inner: Option<Arc<dyn ServerCertVerifier>>,
    pin_sha256: Option<[u8; 32]>,
    verify_tls: bool,
}

impl ServerCertVerifier for CustomServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if self.verify_tls
            && let Some(inner) = &self.inner
        {
            inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        }

        if let Some(expected_pin) = &self.pin_sha256 {
            verify_cert_pin_ct(end_entity.as_ref(), expected_pin).map_err(|_| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure)
            })?;
        }

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Reusable TLS client connector with shared `ClientConfig` (enabling session resumption).
#[derive(Clone)]
pub struct TlsClientConnector {
    connector: TlsConnector,
    default_sni: ServerName<'static>,
    handshake_timeout: Duration,
}

impl TlsClientConnector {
    /// Constructs a `TlsClientConnector` honoring `verify_tls`, `cert_pin_sha256`,
    /// custom CA files, IP/no-SAN self-signed certs, and ALPN.
    pub fn new(opts: &ClientTlsOptions) -> Result<Self, TlsError> {
        let provider = install_default_crypto_provider()?;
        let default_sni = parse_server_name(&opts.sni)?;

        let pin_sha256 = match opts.cert_pin_sha256.as_deref() {
            Some(p) if !p.trim().is_empty() => Some(normalize_cert_pin(p)?),
            _ => None,
        };

        let mut config = if opts.verify_tls && pin_sha256.is_none() {
            let root_store = build_root_store(opts.ca_cert_path.as_deref())?;
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(TlsError::Rustls)?
                .with_root_certificates(root_store)
                .with_no_client_auth()
        } else {
            let inner_verifier = if opts.verify_tls {
                let root_store = build_root_store(opts.ca_cert_path.as_deref())?;
                Some(
                    rustls::client::WebPkiServerVerifier::builder_with_provider(
                        Arc::new(root_store),
                        Arc::clone(&provider),
                    )
                    .build()
                    .map_err(|_| TlsError::VerificationFailed)?
                        as Arc<dyn ServerCertVerifier>,
                )
            } else {
                None
            };

            let verifier = Arc::new(CustomServerCertVerifier {
                provider: Arc::clone(&provider),
                inner: inner_verifier,
                pin_sha256,
                verify_tls: opts.verify_tls,
            });

            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(TlsError::Rustls)?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth()
        };

        if !opts.alpn.is_empty() {
            config.alpn_protocols = opts.alpn.clone();
        }
        // Force session resumption off whenever certificate pinning is active so a
        // cached TLS 1.3 PSK ticket can never bypass `ServerCertVerifier` after rotation.
        if !opts.enable_session_resumption || pin_sha256.is_some() {
            config.resumption = rustls::client::Resumption::disabled();
        }

        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            default_sni,
            handshake_timeout: opts.handshake_timeout,
        })
    }

    /// Performs a TLS client handshake over `stream` using the default SNI or an override.
    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        sni_override: Option<&str>,
    ) -> Result<TlsStream<S>, TlsError> {
        let server_name = match sni_override {
            Some(sni) => parse_server_name(sni)?,
            None => self.default_sni.clone(),
        };
        tokio::time::timeout(
            self.handshake_timeout,
            self.connector.connect(server_name, stream),
        )
        .await
        .map_err(|_| TlsError::HandshakeTimeout)?
        .map_err(TlsError::Io)
    }
}

fn build_root_store(ca_cert_path: Option<&std::path::Path>) -> Result<RootCertStore, TlsError> {
    let mut store = RootCertStore::empty();
    if let Some(path) = ca_cert_path {
        let pem = std::fs::read(path)?;
        let certs = load_certs_from_pem(&pem)?;
        for cert in certs {
            store.add(cert).map_err(TlsError::Rustls)?;
        }
        return Ok(store);
    }
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = store.add(cert);
    }
    Ok(store)
}
