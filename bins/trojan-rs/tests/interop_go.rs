#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command as ProcCommand, Stdio};
use std::sync::Arc;
use std::time::Duration;

use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};

use smux_shaped::ShapingConfig as SmuxShaping;
use transport_tls::{ClientTlsOptions, TlsClientConnector, cert_sha256_hex};
use trojan_proto::UserHash;
use trojan_rs::client::{ReverseForwardParams, run_reverse_forward_once};
use trojan_rs::config::{AppConfig, ReverseUserConfig, RunType, SecretField};
use trojan_rs::server::start_server;
use ws_lite::ClientConfig as WsClientConfig;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const GO_INTEROP_SRC: &str = r#"package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	tgconfig "github.com/p4gefau1t/trojan-go/config"
	"github.com/p4gefau1t/trojan-go/statistic/memory"
	tgtunnel "github.com/p4gefau1t/trojan-go/tunnel"
	tgfreedom "github.com/p4gefau1t/trojan-go/tunnel/freedom"
	tgreverse "github.com/p4gefau1t/trojan-go/tunnel/reverse"
	tgtls "github.com/p4gefau1t/trojan-go/tunnel/tls"
	tgtransport "github.com/p4gefau1t/trojan-go/tunnel/transport"
	tgtrojan "github.com/p4gefau1t/trojan-go/tunnel/trojan"
	tgwebsocket "github.com/p4gefau1t/trojan-go/tunnel/websocket"
)

func must(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "interop error: %v\n", err)
		os.Exit(1)
	}
}

func waitStdinEOF() {
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
	}
}

func main() {
	mode := flag.String("mode", "", "client-connect | client-reverse | server")
	addr := flag.String("addr", "127.0.0.1", "host")
	port := flag.Int("port", 0, "port")
	pw := flag.String("password", "interop-pw", "password")
	cert := flag.String("cert", "", "cert path")
	key := flag.String("key", "", "key path")
	ws := flag.Bool("ws", false, "enable websocket over TLS")
	wsPlain := flag.Bool("ws-plain", false, "enable plain websocket (no TLS)")
	wsPath := flag.String("ws-path", "/", "websocket path")
	remotePort := flag.Int("remote-port", 0, "reverse remote port")
	target := flag.String("target", "", "host:port target")
	payload := flag.String("payload", "hello-go-rust", "echo payload")
	frameMin := flag.Int("frame-min", 0, "smux frame min")
	frameMax := flag.Int("frame-max", 0, "smux frame max")
	jitter := flag.Float64("jitter", 0, "keepalive jitter")
	flag.Parse()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	switch *mode {
	case "client-connect":
		runClientConnect(ctx, *addr, *port, *pw, *ws, *wsPlain, *wsPath, *target, *payload)
	case "client-reverse":
		runClientReverse(ctx, *addr, *port, *pw, *ws, *wsPlain, *wsPath, *remotePort, *target, *frameMin, *frameMax, *jitter)
	case "server":
		runServer(ctx, *addr, *port, *pw, *cert, *key, *ws, *wsPlain, *wsPath, *remotePort)
	default:
		must(fmt.Errorf("unknown mode: %s", *mode))
	}
}

func buildClientTrojan(ctx context.Context, host string, port int, pw string, ws, wsPlain bool, wsPath string) (tgtunnel.Client, func()) {
	ctx = tgconfig.WithConfig(ctx, tgtransport.Name, &tgtransport.Config{RemoteHost: host, RemotePort: port})
	ctx = tgconfig.WithConfig(ctx, tgfreedom.Name, &tgfreedom.Config{})
	tcpCli, err := tgtransport.NewClient(ctx, nil)
	must(err)

	var underlay tgtunnel.Client
	if wsPlain {
		ctx = tgconfig.WithConfig(ctx, tgwebsocket.Name, &tgwebsocket.Config{
			RemoteHost: host,
			RemotePort: port,
			Websocket:  tgwebsocket.WebsocketConfig{Enabled: true, Host: host, Path: wsPath},
		})
		wsCli, err := tgwebsocket.NewClient(ctx, tcpCli)
		must(err)
		underlay = wsCli
	} else {
		tlsCfg := &tgtls.Config{
			TLS: tgtls.TLSConfig{SNI: "localhost", Verify: false},
		}
		if ws {
			tlsCfg.Websocket = tgtls.WebsocketConfig{Enabled: true}
		}
		ctx = tgconfig.WithConfig(ctx, tgtls.Name, tlsCfg)
		tlsCli, err := tgtls.NewClient(ctx, tcpCli)
		must(err)
		underlay = tlsCli
	}

	ctx = tgconfig.WithConfig(ctx, tgtrojan.Name, &tgtrojan.Config{RemoteHost: host, RemotePort: port})
	ctx = tgconfig.WithConfig(ctx, memory.Name, &memory.Config{Passwords: []string{pw}})
	trCli, err := tgtrojan.NewClient(ctx, underlay)
	must(err)
	return trCli, func() {
		_ = trCli.Close()
		_ = underlay.Close()
		_ = tcpCli.Close()
	}
}

func runClientConnect(ctx context.Context, host string, port int, pw string, ws, wsPlain bool, wsPath, target, payload string) {
	trCli, cleanup := buildClientTrojan(ctx, host, port, pw, ws, wsPlain, wsPath)
	defer cleanup()

	tHost, tPortStr, err := net.SplitHostPort(target)
	must(err)
	tPort, err := strconv.Atoi(tPortStr)
	must(err)

	addr := &tgtunnel.Address{DomainName: tHost, Port: tPort, AddressType: tgtunnel.DomainName}
	conn, err := trCli.DialConn(addr, nil)
	must(err)
	defer conn.Close()

	_, err = conn.Write([]byte(payload))
	must(err)
	buf := make([]byte, len(payload))
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	n := 0
	for n < len(buf) {
		k, err := conn.Read(buf[n:])
		must(err)
		n += k
	}
	if string(buf) != payload {
		must(fmt.Errorf("echo mismatch: got %q want %q", string(buf), payload))
	}
	fmt.Println("OK")
}

func runClientReverse(ctx context.Context, host string, port int, pw string, ws, wsPlain bool, wsPath string, remotePort int, target string, frameMin, frameMax int, jitter float64) {
	trCli, cleanup := buildClientTrojan(ctx, host, port, pw, ws, wsPlain, wsPath)
	defer cleanup()

	ctx = tgconfig.WithConfig(ctx, tgreverse.Name, &tgreverse.Config{
		Reverse: tgreverse.Section{
			StreamBuffer:      262144,
			IdleTimeout:       15,
			StreamIdleTimeout: -1,
			FrameMin:          frameMin,
			FrameMax:          frameMax,
			KeepaliveJitter:   jitter,
		},
	})
	revCli, err := tgreverse.NewClient(ctx, trCli)
	must(err)
	defer revCli.Close()

	ln, err := revCli.DialReverse(ctx, remotePort, tgreverse.WithTarget(target))
	must(err)
	defer ln.Close()

	fmt.Println("READY")
	waitStdinEOF()
}

func runServer(ctx context.Context, host string, port int, pw, cert, key string, ws, wsPlain bool, wsPath string, allowPort int) {
	ctx = tgconfig.WithConfig(ctx, tgtransport.Name, &tgtransport.Config{LocalHost: host, LocalPort: port})
	ctx = tgconfig.WithConfig(ctx, memory.Name, &memory.Config{Passwords: []string{pw}})
	ctx = tgconfig.WithConfig(ctx, tgtrojan.Name, &tgtrojan.Config{RemoteHost: host, RemotePort: port})
	ctx = tgconfig.WithConfig(ctx, tgreverse.Name, &tgreverse.Config{
		Reverse: tgreverse.Section{
			Enabled:           true,
			DefaultBindHost:   "127.0.0.1",
			IdleTimeout:       15,
			StreamBuffer:      262144,
			StreamIdleTimeout: -1,
			Users: []tgreverse.UserConfig{
				{
					Password:     pw,
					AllowPorts:   []string{strconv.Itoa(allowPort)},
					MaxListeners: 1,
				},
			},
		},
	})
	tcpSrv, err := tgtransport.NewServer(ctx, nil)
	must(err)
	defer tcpSrv.Close()

	var underlay tgtunnel.Server
	var wsSrv tgtunnel.Server
	if wsPlain {
		ctx = tgconfig.WithConfig(ctx, tgwebsocket.Name, &tgwebsocket.Config{
			RemoteHost: host,
			RemotePort: port,
			Websocket:  tgwebsocket.WebsocketConfig{Enabled: true, Host: host, Path: wsPath},
		})
		s, err := tgwebsocket.NewServer(ctx, tcpSrv)
		must(err)
		underlay = s
	} else {
		ctx = tgconfig.WithConfig(ctx, tgtls.Name, &tgtls.Config{
			TLS: tgtls.TLSConfig{CertPath: cert, KeyPath: key},
		})
		s, err := tgtls.NewServer(ctx, tcpSrv)
		must(err)
		underlay = s
		if ws {
			ctx = tgconfig.WithConfig(ctx, tgwebsocket.Name, &tgwebsocket.Config{
				RemoteHost: host,
				RemotePort: port,
				Websocket:  tgwebsocket.WebsocketConfig{Enabled: true, Path: wsPath},
			})
			w, err := tgwebsocket.NewServer(ctx, underlay)
			must(err)
			wsSrv = w
		}
	}

	var trSrv tgtunnel.Server
	if wsSrv != nil {
		trDirect, err := tgtrojan.NewServer(ctx, underlay)
		must(err)
		defer trDirect.Close()
		trWS, err := tgtrojan.NewServer(ctx, wsSrv)
		must(err)
		defer trWS.Close()
		revSrv, err := tgreverse.NewServer(ctx, trDirect)
		must(err)
		revSrv.ListenOn(trWS)
		defer revSrv.Close()
	} else {
		s, err := tgtrojan.NewServer(ctx, underlay)
		must(err)
		defer s.Close()
		trSrv = s
		revSrv, err := tgreverse.NewServer(ctx, trSrv)
		must(err)
		defer revSrv.Close()
	}

	fmt.Println("READY")
	waitStdinEOF()
}
"#;

fn build_go_interop_bin(tmp: &Path) -> TestResult<PathBuf> {
    let tg_dir = std::env::var("TROJAN_GO_DIR")
        .unwrap_or_else(|_| "/Users/toimc/Projects/trojan-go".to_owned());
    let src_dir = tmp.join("go_interop");
    std::fs::create_dir_all(&src_dir)?;
    let go_mod = format!(
        "module interop_helper\n\ngo 1.26.0\n\nrequire github.com/p4gefau1t/trojan-go v0.0.0\n\nreplace github.com/p4gefau1t/trojan-go => {tg_dir}\nreplace github.com/xtaci/smux => git.toimc.com/toimc/smux v1.5.57-frameshape.1\n"
    );
    std::fs::write(src_dir.join("go.mod"), go_mod)?;
    std::fs::write(src_dir.join("main.go"), GO_INTEROP_SRC)?;

    let out_bin = src_dir.join("tg_interop");
    let status = ProcCommand::new("go")
        .current_dir(&src_dir)
        .args(["build", "-o"])
        .arg(&out_bin)
        .arg(".")
        .env("GOFLAGS", "-mod=mod")
        .output()?;
    if !status.status.success() {
        let stderr = String::from_utf8_lossy(&status.stderr);
        return Err(format!("failed to compile Go interop helper: {stderr}").into());
    }
    Ok(out_bin)
}

fn gen_cert(dir: &Path) -> TestResult<(String, String, String)> {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
    let pin = cert_sha256_hex(certified.cert.der());
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, certified.cert.pem())?;
    std::fs::write(&key_path, certified.key_pair.serialize_pem())?;
    Ok((
        cert_path.display().to_string(),
        key_path.display().to_string(),
        pin,
    ))
}

async fn pick_free_port() -> TestResult<u16> {
    let l = TcpListener::bind("127.0.0.1:0").await?;
    Ok(l.local_addr()?.port())
}

async fn spawn_echo() -> TestResult<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Some(c) = buf.get(..n)
                                && s.write_all(c).await.is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    Ok((addr, handle))
}

fn wait_ready(child: &mut Child) -> TestResult {
    let stdout = child.stdout.take().ok_or("missing stdout")?;
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n == 0 || !line.trim().starts_with("READY") {
        let mut stderr = String::new();
        if let Some(mut se) = child.stderr.take() {
            let _ = std::io::Read::read_to_string(&mut se, &mut stderr);
        }
        return Err(format!("Go process did not print READY (got {line:?}, stderr={stderr})").into());
    }
    Ok(())
}

fn stop_child(mut child: Child) {
    drop(child.stdin.take());
    let _ = child.kill();
    let _ = child.wait();
}

async fn verify_echo(addr: &str, payload: &[u8]) -> TestResult {
    let mut s = TcpStream::connect(addr).await?;
    s.write_all(payload).await?;
    s.flush().await?;
    let mut out = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut out)).await??;
    if out != payload {
        return Err("echo mismatch".into());
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn go_rust_bidirectional_interop() -> TestResult {
    // Skip cleanly only if `go` is unavailable or `TROJAN_GO_DIR` doesn't exist.
    let tg_dir = std::env::var("TROJAN_GO_DIR")
        .unwrap_or_else(|_| "/Users/toimc/Projects/trojan-go".to_owned());
    if !Path::new(&tg_dir).exists() {
        eprintln!("skipping Go interop test: {tg_dir} not found");
        return Ok(());
    }

    let tmp = TempDir::new()?;
    let go_bin = match build_go_interop_bin(tmp.path()) {
        Ok(b) => b,
        Err(e) => {
            // Print loudly so review sees any real failure rather than silent skip.
            return Err(e);
        }
    };

    let (cert, key, pin) = gen_cert(tmp.path())?;
    let (echo_addr, echo_task) = spawn_echo().await?;
    let rev_port_tls = pick_free_port().await?;
    let rev_port_ws = pick_free_port().await?;
    let plain_ws_port = pick_free_port().await?;
    let pw = "interop-secret-pw";

    // =========================================================================
    // Part A: Go trojan-go client -> Rust trojan-rs server (TLS, WSS, ws_plain)
    // =========================================================================
    let mut scfg = AppConfig {
        run_type: RunType::Server,
        local_addr: "127.0.0.1".to_owned(),
        local_port: pick_free_port().await?,
        password: vec![SecretField::from(pw)],
        ..Default::default()
    };
    scfg.ssl.cert = cert.clone();
    scfg.ssl.key = key.clone();
    scfg.websocket.enabled = true;
    scfg.websocket.plain_port = plain_ws_port;
    scfg.websocket.path = "/".to_owned();
    scfg.reverse.enabled = true;
    scfg.reverse.idle_timeout = 15;
    scfg.reverse.users = vec![ReverseUserConfig {
        name: Some("go-agent".to_owned()),
        password: SecretField::from(pw),
        allow_ports: vec![format!("{rev_port_tls}"), format!("{rev_port_ws}")],
        bind_host: "127.0.0.1".to_owned(),
        max_listeners: 2,
        same_user_preempt: Some(false),
    }];
    scfg.shaping.frame_min = 4096;
    scfg.shaping.frame_max = 16384;
    scfg.shaping.keepalive_jitter = 0.2;

    let (shut_tx, _shut_rx) = watch::channel(false);
    let srv = start_server(scfg, shut_tx).await?;
    let rust_tls_port = srv.tls_addr.ok_or("missing tls_addr")?.port();
    let rust_ws_port = srv.plain_ws_addr.ok_or("missing plain_ws_addr")?.port();

    // A1: Go Connect over TLS -> Rust Server
    let out = ProcCommand::new(&go_bin)
        .args([
            "-mode", "client-connect",
            "-addr", "127.0.0.1",
            "-port", &rust_tls_port.to_string(),
            "-password", pw,
            "-target", &echo_addr.to_string(),
            "-payload", "go-tls-to-rust-server",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "Go->Rust TLS Connect failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A2: Go Connect over WSS -> Rust Server
    let out = ProcCommand::new(&go_bin)
        .args([
            "-mode", "client-connect",
            "-addr", "127.0.0.1",
            "-port", &rust_tls_port.to_string(),
            "-password", pw,
            "-ws",
            "-target", &echo_addr.to_string(),
            "-payload", "go-wss-to-rust-server",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "Go->Rust WSS Connect failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A3: Go Connect over ws_plain -> Rust Server
    let out = ProcCommand::new(&go_bin)
        .args([
            "-mode", "client-connect",
            "-addr", "127.0.0.1",
            "-port", &rust_ws_port.to_string(),
            "-password", pw,
            "-ws-plain",
            "-target", &echo_addr.to_string(),
            "-payload", "go-wsplain-to-rust-server",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "Go->Rust ws_plain Connect failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A4: Go reverse client (TLS + frameshape) -> Rust Server
    let mut go_rev_tls = ProcCommand::new(&go_bin)
        .args([
            "-mode", "client-reverse",
            "-addr", "127.0.0.1",
            "-port", &rust_tls_port.to_string(),
            "-password", pw,
            "-remote-port", &rev_port_tls.to_string(),
            "-target", &echo_addr.to_string(),
            "-frame-min", "4096",
            "-frame-max", "16384",
            "-jitter", "0.2",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    wait_ready(&mut go_rev_tls)?;
    let big_payload = vec![0x42u8; 48 * 1024];
    verify_echo(&format!("127.0.0.1:{rev_port_tls}"), &big_payload).await?;
    stop_child(go_rev_tls);

    // A5: Go reverse client (ws_plain) -> Rust Server
    let mut go_rev_ws = ProcCommand::new(&go_bin)
        .args([
            "-mode", "client-reverse",
            "-addr", "127.0.0.1",
            "-port", &rust_ws_port.to_string(),
            "-password", pw,
            "-ws-plain",
            "-remote-port", &rev_port_ws.to_string(),
            "-target", &echo_addr.to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    wait_ready(&mut go_rev_ws)?;
    verify_echo(&format!("127.0.0.1:{rev_port_ws}"), b"go-wsplain-reverse-to-rust").await?;
    stop_child(go_rev_ws);

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(srv.registry.active_ports(), 0);
    srv.shutdown_and_wait().await;

    // =========================================================================
    // Part B: Rust trojan-rs client -> Go trojan-go server (TLS + ws_plain reverse)
    // =========================================================================
    let go_srv_tls_port = pick_free_port().await?;
    let go_rev_port_tls = pick_free_port().await?;
    let mut go_srv_tls = ProcCommand::new(&go_bin)
        .args([
            "-mode", "server",
            "-addr", "127.0.0.1",
            "-port", &go_srv_tls_port.to_string(),
            "-password", pw,
            "-cert", &cert,
            "-key", &key,
            "-remote-port", &go_rev_port_tls.to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    wait_ready(&mut go_srv_tls)?;

    let mut tls_opts = ClientTlsOptions::new("localhost");
    tls_opts.verify_tls = false;
    tls_opts.cert_pin_sha256 = Some(pin);
    let tls_conn = Arc::new(TlsClientConnector::new(&tls_opts)?);
    let user_hash = Arc::new(UserHash::from_password(pw));

    let (rs_shut_tx, rs_shut_rx) = watch::channel(false);
    let (rdy_tx, rdy_rx) = oneshot::channel();
    let params = ReverseForwardParams {
        remote_addr: format!("127.0.0.1:{go_srv_tls_port}"),
        remote_port: go_rev_port_tls,
        target: echo_addr.to_string(),
        user_hash: Arc::clone(&user_hash),
        tls_connector: Some(tls_conn),
        ws_cfg: None,
        use_v2: false,
        idle_timeout_secs: 15,
        stream_buffer: 262_144,
        stream_idle: None,
        max_conns: 128,
        handshake_timeout: Duration::from_secs(10),
        shaping: SmuxShaping {
            frame_min: 4096,
            frame_max: 16384,
            keepalive_jitter: 0.2,
        },
        shutdown_rx: rs_shut_rx,
    };
    let rs_task = tokio::spawn(async move {
        let _ = run_reverse_forward_once(&params, Some(rdy_tx)).await;
    });
    tokio::time::timeout(Duration::from_secs(10), rdy_rx)
        .await??
        .map_err(|e| format!("Rust->Go TLS reverse bind failed: {e}"))?;
    verify_echo(&format!("127.0.0.1:{go_rev_port_tls}"), &big_payload).await?;
    let _ = rs_shut_tx.send(true);
    let _ = rs_task.await;
    stop_child(go_srv_tls);

    // B2: Rust reverse client over ws_plain -> Go trojan-go ws_plain server
    let go_srv_ws_port = pick_free_port().await?;
    let go_rev_port_ws = pick_free_port().await?;
    let mut go_srv_ws = ProcCommand::new(&go_bin)
        .args([
            "-mode", "server",
            "-addr", "127.0.0.1",
            "-port", &go_srv_ws_port.to_string(),
            "-password", pw,
            "-ws-plain",
            "-remote-port", &go_rev_port_ws.to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    wait_ready(&mut go_srv_ws)?;

    let (rs2_shut_tx, rs2_shut_rx) = watch::channel(false);
    let (rdy2_tx, rdy2_rx) = oneshot::channel();
    let params2 = ReverseForwardParams {
        remote_addr: format!("127.0.0.1:{go_srv_ws_port}"),
        remote_port: go_rev_port_ws,
        target: echo_addr.to_string(),
        user_hash,
        tls_connector: None,
        ws_cfg: Some(Arc::new(WsClientConfig::new("127.0.0.1", "/"))),
        use_v2: false,
        idle_timeout_secs: 15,
        stream_buffer: 262_144,
        stream_idle: None,
        max_conns: 128,
        handshake_timeout: Duration::from_secs(10),
        shaping: SmuxShaping::default(),
        shutdown_rx: rs2_shut_rx,
    };
    let rs2_task = tokio::spawn(async move {
        let _ = run_reverse_forward_once(&params2, Some(rdy2_tx)).await;
    });
    tokio::time::timeout(Duration::from_secs(10), rdy2_rx)
        .await??
        .map_err(|e| format!("Rust->Go ws_plain reverse bind failed: {e}"))?;
    verify_echo(&format!("127.0.0.1:{go_rev_port_ws}"), b"rust-wsplain-reverse-to-go").await?;
    let _ = rs2_shut_tx.send(true);
    let _ = rs2_task.await;
    stop_child(go_srv_ws);

    echo_task.abort();
    Ok(())
}
