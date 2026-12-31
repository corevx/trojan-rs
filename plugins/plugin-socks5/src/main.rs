#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use trojan_proto::{Address, Command, TargetAddr};

#[derive(Debug, Deserialize)]
struct Socks5Config {
    #[serde(default = "default_listen")]
    listen: String,
    #[serde(default)]
    sock_path: Option<String>,
}

fn default_listen() -> String {
    "127.0.0.1:1080".to_owned()
}

/// Minimal SOCKS5 CONNECT handler forwarding target + stream as Trojan tail over UDS.
async fn handle_socks5_conn(
    mut client: TcpStream,
    sock_path: PathBuf,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // 1. Greeting: VER(0x05) NMETHODS METHODS...
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr).await?;
    let [ver, nmethods] = hdr;
    if ver != 0x05 {
        return Err("unsupported SOCKS version".into());
    }
    let mut methods = vec![0u8; usize::from(nmethods)];
    client.read_exact(&mut methods).await?;
    // Reply: NO AUTH (0x00)
    client.write_all(&[0x05, 0x00]).await?;
    client.flush().await?;

    // 2. Request: VER(0x05) CMD(0x01=CONNECT) RSV(0x00) ATYP ADDR PORT
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    let [rver, cmd, _rsv, atyp] = req;
    if rver != 0x05 || cmd != 0x01 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err("only SOCKS5 CONNECT is supported".into());
    }

    let addr = match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            client.read_exact(&mut b).await?;
            Address::Ipv4(std::net::Ipv4Addr::from(b))
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let [dlen] = len;
            let mut dom = vec![0u8; usize::from(dlen)];
            client.read_exact(&mut dom).await?;
            Address::Domain(String::from_utf8(dom)?)
        }
        0x04 => {
            let mut b = [0u8; 16];
            client.read_exact(&mut b).await?;
            Address::Ipv6(std::net::Ipv6Addr::from(b))
        }
        _ => {
            let _ = client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err("unsupported SOCKS5 ATYP".into());
        }
    };
    let mut port_buf = [0u8; 2];
    client.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);
    let target = TargetAddr { addr, port };

    // 3. Connect to trojan-rs local-inbound UDS and send Trojan tail header.
    #[cfg(unix)]
    {
        let mut upstream = tokio::net::UnixStream::connect(&sock_path).await?;
        let mut tail = Vec::with_capacity(32);
        tail.push(Command::Connect as u8);
        match &target.addr {
            Address::Ipv4(v4) => {
                tail.push(0x01);
                tail.extend_from_slice(&v4.octets());
            }
            Address::Domain(dom) => {
                let len = u8::try_from(dom.len())
                    .map_err(|_| "domain name exceeds 255 bytes")?;
                tail.push(0x03);
                tail.push(len);
                tail.extend_from_slice(dom.as_bytes());
            }
            Address::Ipv6(v6) => {
                tail.push(0x04);
                tail.extend_from_slice(&v6.octets());
            }
        }
        tail.extend_from_slice(&target.port.to_be_bytes());
        tail.extend_from_slice(&[0x0d, 0x0a]);
        upstream.write_all(&tail).await?;
        upstream.flush().await?;

        // SOCKS5 success reply (BND.ADDR = 0.0.0.0:0).
        client
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        client.flush().await?;

        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = sock_path;
        Err("plugin-socks5 requires Unix Domain Sockets".into())
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Read single-line JSON config from stdin lifelink pipe.
    let mut stdin = BufReader::new(tokio::io::stdin());
    let mut cfg_line = String::new();
    let _ = stdin.read_line(&mut cfg_line).await?;
    let cfg: Socks5Config = if cfg_line.trim().is_empty() {
        Socks5Config {
            listen: default_listen(),
            sock_path: None,
        }
    } else {
        serde_json::from_str(cfg_line.trim())?
    };

    let sock_path = cfg
        .sock_path
        .or_else(|| std::env::var("TROJAN_PLUGIN_SOCK").ok())
        .ok_or("missing TROJAN_PLUGIN_SOCK")?;
    let sock_path = PathBuf::from(sock_path);
    let listen_addr: SocketAddr = cfg.listen.parse()?;
    let listener = TcpListener::bind(listen_addr).await?;

    // Monitor stdin lifelink pipe: EOF causes clean self-exit.
    let (shut_tx, mut shut_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let mut sink = [0u8; 64];
        loop {
            match stdin.read(&mut sink).await {
                Ok(0) | Err(_) => {
                    let _ = shut_tx.send(true);
                    break;
                }
                Ok(_) => {}
            }
        }
    });

    loop {
        tokio::select! {
            _ = shut_rx.changed() => break,
            res = listener.accept() => {
                let Ok((stream, _peer)) = res else { break };
                let sock = sock_path.clone();
                tokio::spawn(async move {
                    let _ = handle_socks5_conn(stream, sock).await;
                });
            }
        }
    }
    Ok(())
}
