use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::ServerConfig;
use rustls::version::{TLS12, TLS13};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::cert::HotReloadCertResolver;
use crate::error::TlsError;
use crate::provider::install_default_crypto_provider;

/// Minimum TLS protocol version allowed by the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsMinVersion {
    #[default]
    Tls12,
    Tls13,
}

/// Server-side TLS configuration options.
#[derive(Debug, Clone)]
pub struct ServerTlsOptions {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub alpn: Vec<Vec<u8>>,
    pub min_version: TlsMinVersion,
    pub verify_sni: bool,
    pub expected_sni: Option<String>,
    pub cert_check_rate: Duration,
    pub handshake_timeout: Duration,
    pub reuse_session: bool,
}

impl ServerTlsOptions {
    pub fn new(cert_path: PathBuf, key_path: PathBuf) -> Self {
        Self {
            cert_path,
            key_path,
            alpn: Vec::new(),
            min_version: TlsMinVersion::Tls12,
            verify_sni: false,
            expected_sni: None,
            cert_check_rate: Duration::from_secs(30),
            handshake_timeout: Duration::from_secs(30),
            reuse_session: true,
        }
    }
}

/// Builds a shared `rustls::ServerConfig` backed by a `HotReloadCertResolver`.
pub fn build_server_config(
    opts: &ServerTlsOptions,
) -> Result<(Arc<ServerConfig>, Arc<HotReloadCertResolver>), TlsError> {
    let provider = install_default_crypto_provider()?;
    let resolver = Arc::new(HotReloadCertResolver::from_files(
        opts.cert_path.clone(),
        opts.key_path.clone(),
        Arc::clone(&provider),
        opts.verify_sni,
        opts.expected_sni.clone(),
    )?);

    let versions: &[&'static rustls::SupportedProtocolVersion] = match opts.min_version {
        TlsMinVersion::Tls12 => &[&TLS13, &TLS12],
        TlsMinVersion::Tls13 => &[&TLS13],
    };

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(TlsError::Rustls)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn rustls::server::ResolvesServerCert>);

    if !opts.alpn.is_empty() {
        config.alpn_protocols = opts.alpn.clone();
    }
    if opts.reuse_session {
        config.session_storage = rustls::server::ServerSessionMemoryCache::new(4096);
    } else {
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    }

    Ok((Arc::new(config), resolver))
}

/// Stream wrapper that replays already-peeked prefix bytes before reading from `inner`.
/// Preserves `poll_shutdown` for TCP half-close fidelity.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let avail = this.prefix.get(this.pos..).unwrap_or(&[]);
            let to_copy = avail.len().min(out.remaining());
            if let Some(slice) = avail.get(..to_copy) {
                out.put_slice(slice);
            }
            this.pos += to_copy;
            if this.pos >= this.prefix.len() {
                this.prefix = Vec::new();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, out)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Result of inspecting the opening bytes of a TCP connection on a TLS listener.
pub enum OuterDemux<S> {
    /// Connection presented a TLS ClientHello and completed the TLS handshake.
    Tls(Box<TlsStream<PrefixedStream<S>>>),
    /// Connection did NOT start with a TLS record (e.g. plain HTTP); `stream` replays all read bytes.
    NonTls(PrefixedStream<S>),
    /// Connection closed before sending enough bytes to determine protocol.
    Eof,
}

/// Checks whether the first 3 bytes look like a TLS Handshake (ClientHello) record header.
pub fn looks_like_tls_client_hello(prefix: &[u8]) -> bool {
    match prefix {
        [0x16, 0x03, minor, ..] => *minor <= 0x04,
        [0x16, 0x03] | [0x16] => true,
        _ => false,
    }
}

/// Sniffs whether an inbound TCP stream is TLS or plaintext, performing the async
/// TLS handshake under `handshake_timeout` if it starts with a TLS ClientHello.
pub async fn accept_tls_or_fallback<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    acceptor: &TlsAcceptor,
    handshake_timeout: Duration,
) -> Result<OuterDemux<S>, TlsError> {
    let mut prefix = Vec::new();
    let mut buf = [0u8; 512];
    let sniff_res = tokio::time::timeout(handshake_timeout, async {
        while prefix.len() < 3 {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                return Ok::<bool, io::Error>(false);
            }
            if let Some(chunk) = buf.get(..n) {
                prefix.extend_from_slice(chunk);
            }
            if !looks_like_tls_client_hello(&prefix) {
                return Ok(true);
            }
        }
        Ok(true)
    })
    .await
    .map_err(|_| TlsError::HandshakeTimeout)?
    .map_err(TlsError::Io)?;

    if !sniff_res {
        return Ok(OuterDemux::Eof);
    }

    if !looks_like_tls_client_hello(&prefix) {
        return Ok(OuterDemux::NonTls(PrefixedStream::new(prefix, stream)));
    }

    let prefixed = PrefixedStream::new(prefix, stream);
    let tls_stream = tokio::time::timeout(handshake_timeout, acceptor.accept(prefixed))
        .await
        .map_err(|_| TlsError::HandshakeTimeout)?
        .map_err(TlsError::Io)?;
    Ok(OuterDemux::Tls(Box::new(tls_stream)))
}

/// Result of inspecting the opening bytes inside a TLS session to demux HTTP/WS vs Trojan.
pub enum InnerDemux<S> {
    /// Bytes start with an HTTP/1.x request method prefix (suitable for `ws-lite` or HTTP fallback).
    Http {
        prefix: Vec<u8>,
        stream: S,
    },
    /// Not an HTTP/1.x request; pass `prefix` + `stream` directly to Trojan sniffing.
    Trojan {
        prefix: Vec<u8>,
        stream: S,
    },
    Eof,
}

const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

/// Returns `true` if `buf` matches a complete HTTP method prefix, `None` if it is
/// still a valid prefix of some HTTP method, or `Some(false)` if impossible.
pub fn classify_http_prefix(buf: &[u8]) -> Option<bool> {
    if buf.is_empty() {
        return None;
    }
    let mut could_match = false;
    for method in HTTP_METHODS {
        if buf.starts_with(method) {
            return Some(true);
        }
        if method.starts_with(buf) {
            could_match = true;
        }
    }
    if could_match {
        None
    } else {
        Some(false)
    }
}

/// Demuxes an already-decrypted TLS stream into HTTP/WebSocket vs raw Trojan with
/// zero delay for non-HTTP prefixes (reads at most 8 bytes to recognize HTTP methods).
pub async fn demux_http_or_trojan<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    timeout: Duration,
) -> io::Result<InnerDemux<S>> {
    let mut prefix = Vec::new();
    let mut buf = [0u8; 64];

    let timed_out_res = tokio::time::timeout(timeout, async {
        while prefix.len() < 8 {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                return Ok::<Option<bool>, io::Error>(if prefix.is_empty() {
                    None
                } else {
                    Some(false)
                });
            }
            if let Some(chunk) = buf.get(..n) {
                prefix.extend_from_slice(chunk);
            }
            if let Some(is_http) = classify_http_prefix(&prefix) {
                return Ok(Some(is_http));
            }
        }
        Ok(Some(false))
    })
    .await;

    let res = match timed_out_res {
        Ok(inner) => inner?,
        Err(_) => {
            if prefix.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "inner protocol sniff timed out",
                ));
            }
            // Partial HTTP-method prefix stalled before completing: hand it off
            // with all read bytes intact so caller can fall back without dropping
            // or waiting a full 30s handshake timeout. Because HTTP methods are
            // uppercase ASCII, Trojan's lowercase-hex scanner rejects immediately.
            return Ok(InnerDemux::Trojan { prefix, stream });
        }
    };

    match res {
        None => Ok(InnerDemux::Eof),
        Some(true) => Ok(InnerDemux::Http { prefix, stream }),
        Some(false) => Ok(InnerDemux::Trojan { prefix, stream }),
    }
}

/// Bidirectional fallback relay that strictly preserves TCP half-close semantics.
///
/// When one direction hits EOF, it calls `AsyncWriteExt::shutdown()` on the peer's
/// write half and **continues** relaying the reverse direction until it finishes
/// (or `idle_timeout` expires). This prevents truncating HTTP responses after a
/// client sends FIN (`shutdown(SHUT_WR)`).
pub async fn relay_half_close<A, B>(
    a: &mut A,
    b: &mut B,
    idle_timeout: Duration,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);

    let a_to_b = copy_with_idle_and_shutdown(&mut ar, &mut bw, idle_timeout);
    let b_to_a = copy_with_idle_and_shutdown(&mut br, &mut aw, idle_timeout);

    let (res_ab, res_ba) = tokio::join!(a_to_b, b_to_a);
    let tx = res_ab?;
    let rx = res_ba?;
    Ok((tx, rx))
}

async fn copy_with_idle_and_shutdown<R, W>(
    reader: &mut R,
    writer: &mut W,
    idle_timeout: Duration,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 8192];
    let mut total: u64 = 0;
    loop {
        let n = if idle_timeout.is_zero() {
            reader.read(&mut buf).await?
        } else {
            match tokio::time::timeout(idle_timeout, reader.read(&mut buf)).await {
                Ok(res) => res?,
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "fallback relay idle timeout",
                    ));
                }
            }
        };
        if n == 0 {
            // Propagate half-close FIN while keeping the reverse direction alive.
            let _ = writer.shutdown().await;
            return Ok(total);
        }
        let chunk = buf.get(..n).unwrap_or(&[]);
        if idle_timeout.is_zero() {
            writer.write_all(chunk).await?;
        } else {
            tokio::time::timeout(idle_timeout, writer.write_all(chunk))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "fallback relay write timeout")
                })??;
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
}
