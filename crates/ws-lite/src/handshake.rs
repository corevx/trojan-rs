use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::{Bytes, BytesMut};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    DEFAULT_MAX_HEADER_BYTES, HARD_MAX_HEADER_BYTES, WsError, WsStream, compute_accept_key,
};

/// Server-side WebSocket handshake configuration.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Expected URL path (query string stripped). `None` accepts any path.
    pub path: Option<String>,
    /// Expected `Host` header (case-insensitive; optional port ignored if
    /// config has no port). `None` or empty accepts any host.
    pub host: Option<String>,
    /// Maximum HTTP/1.1 upgrade header bytes buffered before rejecting (capped
    /// at [`HARD_MAX_HEADER_BYTES`]).
    pub max_header_bytes: usize,
    /// Require client-to-server frames to carry the RFC 6455 MASK bit.
    /// Defaults to `true`.
    pub require_client_mask: bool,
    /// Automatically respond to incoming `Ping` frames with `Pong`.
    /// Defaults to `true`.
    pub auto_pong: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            path: None,
            host: None,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            require_client_mask: true,
            auto_pong: true,
        }
    }
}

/// Client-side WebSocket handshake configuration.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// `Host` header value.
    pub host: String,
    /// Request path (should start with `/`).
    pub path: String,
    /// Optional `Origin` header. Defaults to `https://<host>` when `None` to
    /// match `trojan-go` client behavior.
    pub origin: Option<String>,
    /// Maximum HTTP/1.1 response header bytes buffered (capped at
    /// [`HARD_MAX_HEADER_BYTES`]).
    pub max_header_bytes: usize,
    /// Require server-to-client frames to be unmasked per RFC 6455 §5.1.
    /// Defaults to `true`.
    pub require_server_unmasked: bool,
}

impl ClientConfig {
    #[must_use]
    pub fn new(host: impl Into<String>, path: impl Into<String>) -> Self {
        let host = host.into();
        let origin = Some(format!("https://{host}"));
        Self {
            host,
            path: path.into(),
            origin,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            require_server_unmasked: true,
        }
    }
}

/// Reason a server handshake fell back to non-WebSocket handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    NotHttp,
    HeaderTooLarge,
    NotWebSocketUpgrade,
    PathMismatch,
    HostMismatch,
    UnexpectedEof,
}

/// Result of [`accept`] / [`accept_with_preread`].
///
/// For non-WebSocket requests, [`ServerHandshakeOutcome::Rejected`] returns the
/// underlying stream together with **all** bytes already read so the caller can
/// replay them losslessly to a fallback upstream.
// `Accepted` is the hot path; keep `WsStream<S>` inline to avoid an extra heap allocation.
#[allow(clippy::large_enum_variant)]
pub enum ServerHandshakeOutcome<S> {
    Accepted(WsStream<S>),
    Rejected {
        stream: S,
        preread: Bytes,
        reason: RejectReason,
    },
    /// The request looked like a WebSocket upgrade on the configured path, but
    /// lacked a valid `Sec-WebSocket-Key`; a `400 Bad Request` response has
    /// already been written (matching `trojan-go`).
    BadRequest(WsError),
}

struct ParsedRequest<'a> {
    method: &'a str,
    target: &'a str,
    version: &'a str,
    upgrade: Option<&'a str>,
    connection: Option<&'a str>,
    host: Option<&'a str>,
    ws_key: Option<&'a str>,
}

/// Performs an async server-side RFC 6455 HTTP/1.1 upgrade handshake.
pub async fn accept<S>(
    stream: S,
    config: &ServerConfig,
) -> Result<ServerHandshakeOutcome<S>, WsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    accept_with_preread(stream, &[], config).await
}

/// Performs an async server-side RFC 6455 handshake starting with already
/// peeked/buffered bytes.
pub async fn accept_with_preread<S>(
    mut stream: S,
    initial_preread: &[u8],
    config: &ServerConfig,
) -> Result<ServerHandshakeOutcome<S>, WsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let limit = clamp_header_limit(config.max_header_bytes);
    let mut buf = BytesMut::with_capacity(initial_preread.len().clamp(512, limit));
    buf.extend_from_slice(initial_preread);

    let header_end = loop {
        if let Some(end) = find_header_end(&buf) {
            break end;
        }
        if buf.len() >= limit {
            return Ok(ServerHandshakeOutcome::Rejected {
                stream,
                preread: buf.freeze(),
                reason: RejectReason::HeaderTooLarge,
            });
        }
        let remaining = limit.saturating_sub(buf.len());
        let read_cap = remaining.min(4096);
        let mut chunk = [0u8; 4096];
        let Some(slice) = chunk.get_mut(..read_cap) else {
            return Ok(ServerHandshakeOutcome::Rejected {
                stream,
                preread: buf.freeze(),
                reason: RejectReason::HeaderTooLarge,
            });
        };
        let n = stream.read(slice).await?;
        if n == 0 {
            return Ok(ServerHandshakeOutcome::Rejected {
                stream,
                preread: buf.freeze(),
                reason: RejectReason::UnexpectedEof,
            });
        }
        if let Some(read_bytes) = slice.get(..n) {
            buf.extend_from_slice(read_bytes);
        }
    };

    let Some(header_bytes) = buf.get(..header_end) else {
        return Ok(ServerHandshakeOutcome::Rejected {
            stream,
            preread: buf.freeze(),
            reason: RejectReason::NotHttp,
        });
    };

    let Ok(header_str) = std::str::from_utf8(header_bytes) else {
        return Ok(ServerHandshakeOutcome::Rejected {
            stream,
            preread: buf.freeze(),
            reason: RejectReason::NotHttp,
        });
    };

    let Some(req) = parse_request(header_str) else {
        return Ok(ServerHandshakeOutcome::Rejected {
            stream,
            preread: buf.freeze(),
            reason: RejectReason::NotHttp,
        });
    };

    if !req.method.eq_ignore_ascii_case("GET") || !req.version.starts_with("HTTP/1.") {
        return Ok(ServerHandshakeOutcome::Rejected {
            stream,
            preread: buf.freeze(),
            reason: RejectReason::NotWebSocketUpgrade,
        });
    }

    let is_upgrade = req
        .upgrade
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
    let conn_has_upgrade = req
        .connection
        .is_some_and(|v| header_has_token(v, "upgrade"));
    if !is_upgrade || !conn_has_upgrade {
        return Ok(ServerHandshakeOutcome::Rejected {
            stream,
            preread: buf.freeze(),
            reason: RejectReason::NotWebSocketUpgrade,
        });
    }

    let req_path = strip_query(req.target);
    if let Some(expected_path) = &config.path
        && req_path != expected_path
    {
        return Ok(ServerHandshakeOutcome::Rejected {
            stream,
            preread: buf.freeze(),
            reason: RejectReason::PathMismatch,
        });
    }

    if let Some(expected_host) = &config.host
        && !expected_host.is_empty()
    {
        let host_ok = req
            .host
            .is_some_and(|actual| host_matches(actual, expected_host));
        if !host_ok {
            return Ok(ServerHandshakeOutcome::Rejected {
                stream,
                preread: buf.freeze(),
                reason: RejectReason::HostMismatch,
            });
        }
    }

    let key = req.ws_key.map(str::trim).unwrap_or("");
    if key.is_empty() {
        let _ = stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )
            .await;
        let _ = stream.flush().await;
        return Ok(ServerHandshakeOutcome::BadRequest(WsError::MissingHeader(
            "Sec-WebSocket-Key",
        )));
    }

    let accept_val = compute_accept_key(key);
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept_val}\r\n\r\n"
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;

    // Preserve any pipelined WebSocket frame bytes that arrived with the HTTP request.
    let leftover = buf.split_off(header_end);
    let mut ws = WsStream::new_server(stream, leftover, config.require_client_mask);
    ws.set_auto_pong(config.auto_pong);
    Ok(ServerHandshakeOutcome::Accepted(ws))
}

fn has_header_injection(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

/// Performs an async client-side RFC 6455 HTTP/1.1 upgrade handshake.
pub async fn connect<S>(mut stream: S, config: &ClientConfig) -> Result<WsStream<S>, WsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if !config.path.starts_with('/') {
        return Err(WsError::InvalidHttp(
            "WebSocket path must start with '/'".to_string(),
        ));
    }
    if config.host.is_empty()
        || has_header_injection(&config.host)
        || has_header_injection(&config.path)
        || config.origin.as_deref().is_some_and(has_header_injection)
    {
        return Err(WsError::InvalidHttp(
            "WebSocket handshake header contains invalid control characters".to_string(),
        ));
    }
    let mut nonce = [0u8; 16];
    rand::rng().fill_bytes(&mut nonce);
    let key = BASE64_STANDARD.encode(nonce);
    let expected_accept = compute_accept_key(&key);

    let mut req = format!(
        "GET {} HTTP/1.1\r\n\
         Host: {}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n",
        config.path, config.host
    );
    if let Some(origin) = &config.origin {
        req.push_str("Origin: ");
        req.push_str(origin);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let limit = clamp_header_limit(config.max_header_bytes);
    let mut buf = BytesMut::with_capacity(512);
    let header_end = loop {
        if let Some(end) = find_header_end(&buf) {
            break end;
        }
        if buf.len() >= limit {
            return Err(WsError::HeaderTooLarge { limit });
        }
        let remaining = limit.saturating_sub(buf.len());
        let read_cap = remaining.min(4096);
        let mut chunk = [0u8; 4096];
        let Some(slice) = chunk.get_mut(..read_cap) else {
            return Err(WsError::HeaderTooLarge { limit });
        };
        let n = stream.read(slice).await?;
        if n == 0 {
            return Err(WsError::ConnectionClosed);
        }
        if let Some(read_bytes) = slice.get(..n) {
            buf.extend_from_slice(read_bytes);
        }
    };

    let header_bytes = buf
        .get(..header_end)
        .ok_or_else(|| WsError::InvalidHttp("truncated response header".to_string()))?;
    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| WsError::InvalidHttp("non-UTF-8 response header".to_string()))?;

    let (status, upgrade, accept_hdr) = parse_response(header_str)?;
    if status != 101 {
        return Err(WsError::UnexpectedStatus(status));
    }
    if !upgrade.is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket")) {
        return Err(WsError::MissingHeader("Upgrade: websocket"));
    }
    match accept_hdr.map(str::trim) {
        Some(val) if val == expected_accept => {}
        Some(_) => return Err(WsError::BadAcceptKey),
        None => return Err(WsError::MissingHeader("Sec-WebSocket-Accept")),
    }

    let leftover = buf.split_off(header_end);
    let mut ws = WsStream::new_client(stream, leftover);
    ws.set_require_server_unmasked(config.require_server_unmasked);
    Ok(ws)
}

fn clamp_header_limit(limit: usize) -> usize {
    if limit == 0 {
        DEFAULT_MAX_HEADER_BYTES
    } else {
        limit.min(HARD_MAX_HEADER_BYTES)
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn strip_query(target: &str) -> &str {
    target.split('?').next().unwrap_or(target)
}

fn header_has_token(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(token))
}

fn host_matches(actual: &str, expected: &str) -> bool {
    let actual = actual.trim();
    let expected = expected.trim();
    if actual.eq_ignore_ascii_case(expected) {
        return true;
    }
    if !expected.contains(':') {
        let actual_no_port = strip_port(actual);
        return actual_no_port.eq_ignore_ascii_case(expected);
    }
    false
}

fn strip_port(host: &str) -> &str {
    if host.starts_with('[') {
        // IPv6 literal `[::1]:443`
        if let Some(end) = host.find(']') {
            return host.get(..=end).unwrap_or(host);
        }
        return host;
    }
    host.rsplit_once(':').map_or(host, |(h, _)| h)
}

fn parse_request(header: &str) -> Option<ParsedRequest<'_>> {
    let mut lines = header.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let mut upgrade = None;
    let mut connection = None;
    let mut host = None;
    let mut ws_key = None;

    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("upgrade") {
            upgrade = Some(value);
        } else if name.eq_ignore_ascii_case("connection") {
            connection = Some(value);
        } else if name.eq_ignore_ascii_case("host") {
            host = Some(value);
        } else if name.eq_ignore_ascii_case("sec-websocket-key") {
            ws_key = Some(value);
        }
    }

    Some(ParsedRequest {
        method,
        target,
        version,
        upgrade,
        connection,
        host,
        ws_key,
    })
}

fn parse_response(header: &str) -> Result<(u16, Option<&str>, Option<&str>), WsError> {
    let mut lines = header.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| WsError::InvalidHttp("empty response status line".to_string()))?;
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| WsError::InvalidHttp("missing HTTP version".to_string()))?;
    if !version.starts_with("HTTP/1.") {
        return Err(WsError::InvalidHttp(format!(
            "unsupported HTTP version: {version}"
        )));
    }
    let status_str = parts
        .next()
        .ok_or_else(|| WsError::InvalidHttp("missing HTTP status code".to_string()))?;
    let status = status_str
        .parse::<u16>()
        .map_err(|_| WsError::InvalidHttp(format!("invalid status code: {status_str}")))?;

    let mut upgrade = None;
    let mut accept = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("upgrade") {
                upgrade = Some(value);
            } else if name.eq_ignore_ascii_case("sec-websocket-accept") {
                accept = Some(value);
            }
        }
    }
    Ok((status, upgrade, accept))
}
