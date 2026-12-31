#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
use transport_tls::TlsClientConnector;
use ws_lite::{ClientConfig as WsClientConfig, connect as ws_connect};

use crate::stream::BoxedStream;
#[cfg(unix)]
use crate::uds_meta::OutboundDialMeta;

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Composable client-side underlay transport pipeline.
///
/// Replaces ad-hoc `(Option<Tls>, Option<Ws>)` branching and provides a clean
/// extension point for UDS plugin transports (e.g. `plugin-utls`,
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
    /// Outbound transport plugin reached over a Unix Domain Socket with [`OutboundDialMeta`].
    #[cfg(unix)]
    PluginUds {
        sock_path: PathBuf,
        remote_host: String,
        remote_port: u16,
        sni: String,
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
            DEFAULT_HANDSHAKE_TIMEOUT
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

    /// Establishes an underlay connection to `remote_addr` (ignored for [`Self::PluginUds`],
    /// which dials `sock_path` and sends [`OutboundDialMeta`]).
    pub async fn connect(&self, remote_addr: &str) -> Result<BoxedStream, String> {
        match self {
            #[cfg(unix)]
            Self::PluginUds {
                sock_path,
                remote_host,
                remote_port,
                sni,
                handshake_timeout,
            } => {
                let timeout = if handshake_timeout.is_zero() {
                    DEFAULT_HANDSHAKE_TIMEOUT
                } else {
                    *handshake_timeout
                };
                let meta = OutboundDialMeta::new(remote_host.clone(), *remote_port, sni.clone());
                let stream = tokio::time::timeout(timeout, async {
                    let mut uds = UnixStream::connect(sock_path)
                        .await
                        .map_err(|e| format!("plugin uds connect failed: {e}"))?;
                    meta.write_to(&mut uds)
                        .await
                        .map_err(|e| format!("plugin uds dial meta write failed: {e}"))?;
                    Ok::<_, String>(uds)
                })
                .await
                .map_err(|_| "plugin uds handshake timeout".to_owned())??;
                Ok(BoxedStream::new(stream))
            }
            _ => {
                let connect_timeout = match self {
                    Self::WsPlain {
                        handshake_timeout, ..
                    }
                    | Self::Wss {
                        handshake_timeout, ..
                    } if !handshake_timeout.is_zero() => *handshake_timeout,
                    _ => DEFAULT_HANDSHAKE_TIMEOUT,
                };
                let tcp = tokio::time::timeout(connect_timeout, TcpStream::connect(remote_addr))
                    .await
                    .map_err(|_| "tcp connect timeout".to_owned())?
                    .map_err(|e| e.to_string())?;
                self.wrap(tcp).await
            }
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
            #[cfg(unix)]
            Self::PluginUds { .. } => {
                Err("PluginUds transport does not wrap a TcpStream; use connect()".to_owned())
            }
        }
    }
}
