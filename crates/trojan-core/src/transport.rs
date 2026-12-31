use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use transport_tls::TlsClientConnector;
use ws_lite::{ClientConfig as WsClientConfig, connect as ws_connect};

use crate::stream::BoxedStream;

/// Composable client-side underlay transport pipeline.
///
/// Replaces ad-hoc `(Option<Tls>, Option<Ws>)` branching and provides a clean
/// extension point for future Phase 2 UDS plugin transports (e.g. `plugin-utls`,
/// `plugin-shadowtls`) without modifying Trojan protocol logic.
#[derive(Clone)]
pub enum ClientTransportStack {
    /// Raw TCP without TLS or WebSocket framing.
    PlainTcp,
    /// Native Rustls TLS underlay.
    Tls {
        tls: Arc<TlsClientConnector>,
    },
    /// Plain HTTP Upgrade WebSocket (`ws_plain`).
    WsPlain {
        ws: Arc<WsClientConfig>,
        handshake_timeout: Duration,
    },
    /// WebSocket over TLS (`wss`).
    Wss {
        tls: Arc<TlsClientConnector>,
        ws: Arc<WsClientConfig>,
        handshake_timeout: Duration,
    },
}

impl ClientTransportStack {
    /// Constructs the matching stack from optional TLS and WebSocket configurations.
    pub fn from_parts(
        tls: Option<Arc<TlsClientConnector>>,
        ws: Option<Arc<WsClientConfig>>,
        handshake_timeout: Duration,
    ) -> Self {
        let timeout = if handshake_timeout.is_zero() {
            Duration::from_secs(15)
        } else {
            handshake_timeout
        };
        match (tls, ws) {
            (Some(tls), Some(ws)) => Self::Wss {
                tls,
                ws,
                handshake_timeout: timeout,
            },
            (Some(tls), None) => Self::Tls { tls },
            (None, Some(ws)) => Self::WsPlain {
                ws,
                handshake_timeout: timeout,
            },
            (None, None) => Self::PlainTcp,
        }
    }

    /// Wraps an established `TcpStream` according to the configured transport stack.
    pub async fn wrap(&self, tcp: TcpStream) -> Result<BoxedStream, String> {
        match self {
            Self::PlainTcp => Ok(BoxedStream::new(tcp)),
            Self::Tls { tls } => {
                let tls_stream = tls.connect(tcp, None).await.map_err(|e| e.to_string())?;
                Ok(BoxedStream::new(tls_stream))
            }
            Self::WsPlain {
                ws,
                handshake_timeout,
            } => {
                let ws_stream = tokio::time::timeout(*handshake_timeout, ws_connect(tcp, ws))
                    .await
                    .map_err(|_| "ws_plain handshake timeout".to_owned())?
                    .map_err(|e| e.to_string())?;
                Ok(BoxedStream::new(ws_stream))
            }
            Self::Wss {
                tls,
                ws,
                handshake_timeout,
            } => {
                let tls_stream = tls.connect(tcp, None).await.map_err(|e| e.to_string())?;
                let ws_stream =
                    tokio::time::timeout(*handshake_timeout, ws_connect(tls_stream, ws))
                        .await
                        .map_err(|_| "wss handshake timeout".to_owned())?
                        .map_err(|e| e.to_string())?;
                Ok(BoxedStream::new(ws_stream))
            }
        }
    }
}
