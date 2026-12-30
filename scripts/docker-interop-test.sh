#!/usr/bin/env bash
set -euo pipefail

RS_IMAGE="${RS_IMAGE:-trojan-rs:v0.1.0-test}"
GO_IMAGE="${GO_IMAGE:-trojan-go:v1.5.1-test}"

if [ -n "${TROJAN_GO_DIR:-}" ]; then
    TG_DIR="$TROJAN_GO_DIR"
elif [ -d "/Users/toimc/Projects/trojan-go-v151" ]; then
    TG_DIR="/Users/toimc/Projects/trojan-go-v151"
else
    TG_DIR="/Users/toimc/Projects/trojan-go"
fi

if [ ! -d "$TG_DIR" ]; then
    echo "ERROR: trojan-go source dir not found: $TG_DIR" >&2
    exit 1
fi

for img in "$RS_IMAGE" "$GO_IMAGE"; do
    if ! docker image inspect "$img" >/dev/null 2>&1; then
        echo "ERROR: Docker image not found: $img" >&2
        exit 1
    fi
done

HOST_ARCH="$(uname -m)"
case "$HOST_ARCH" in
    arm64|aarch64) GOARCH="arm64" ;;
    x86_64|amd64)  GOARCH="amd64" ;;
    *) echo "ERROR: unsupported host arch: $HOST_ARCH" >&2; exit 1 ;;
esac

TMP_DIR="$(mktemp -d /tmp/trojan-docker-interop.XXXXXX)"
NET_NAME="trojan-interop-$$"
PW="docker-interop-secret-pw"
FULL_HASH="$(printf '%s' "$PW" | openssl dgst -sha224 | awk '{print $NF}')"
CONTAINERS=()

cleanup() {
    set +e
    for c in "${CONTAINERS[@]:-}"; do
        [ -n "$c" ] && docker rm -f "$c" >/dev/null 2>&1
    done
    docker network rm "$NET_NAME" >/dev/null 2>&1
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

track() {
    CONTAINERS+=("$1")
}

echo "[1/7] Generating TLS test certificate and Go helper binary (from $TG_DIR)..."
cat > "$TMP_DIR/openssl.cnf" <<'EOF'
[req]
distinguished_name = req_dn
x509_extensions = v3_ext
prompt = no

[req_dn]
CN = rs-srv

[v3_ext]
subjectAltName = DNS:rs-srv,DNS:go-srv-tls,DNS:localhost
EOF

openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$TMP_DIR/key.pem" -out "$TMP_DIR/cert.pem" \
    -config "$TMP_DIR/openssl.cnf" >/dev/null 2>&1
chmod 644 "$TMP_DIR/cert.pem" "$TMP_DIR/key.pem"

mkdir -p "$TMP_DIR/gohelper"
cat > "$TMP_DIR/gohelper/go.mod" <<EOF
module docker_interop

go 1.26.0

require github.com/p4gefau1t/trojan-go v0.0.0

replace github.com/p4gefau1t/trojan-go => $TG_DIR
replace github.com/xtaci/smux => git.toimc.com/toimc/smux v1.5.57-frameshape.1
EOF

cat > "$TMP_DIR/gohelper/main.go" <<'EOF'
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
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

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "helper error: %v\n", err)
	os.Exit(1)
}

func waitSig() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	<-ch
}

func main() {
	mode := flag.String("mode", "", "echo|fallback|visitor|probe-http|client-connect|client-reverse|server-ws-plain")
	addr := flag.String("addr", "127.0.0.1", "host")
	port := flag.Int("port", 0, "port")
	pw := flag.String("password", "", "password")
	ws := flag.Bool("ws", false, "wss")
	wsPlain := flag.Bool("ws-plain", false, "ws plain")
	wsPath := flag.String("ws-path", "/", "ws path")
	remotePort := flag.Int("remote-port", 0, "reverse port")
	target := flag.String("target", "", "target host:port")
	size := flag.Int("size", 1024, "payload size")
	sni := flag.String("sni", "rs-srv", "tls sni")
	frameMin := flag.Int("frame-min", 0, "frame min")
	frameMax := flag.Int("frame-max", 0, "frame max")
	jitter := flag.Float64("jitter", 0, "keepalive jitter")
	reqText := flag.String("req", "GET / HTTP/1.1\r\nHost: rs-srv\r\n\r\n", "http probe request")
	flag.Parse()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	switch *mode {
	case "echo":
		ln, err := net.Listen("tcp", net.JoinHostPort(*addr, strconv.Itoa(*port)))
		if err != nil {
			fatal(err)
		}
		fmt.Println("READY")
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}

	case "fallback":
		ln, err := net.Listen("tcp", net.JoinHostPort(*addr, strconv.Itoa(*port)))
		if err != nil {
			fatal(err)
		}
		fmt.Println("READY")
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				// Read until client half-closes (EOF) to explicitly verify half-close preservation.
				raw, _ := io.ReadAll(conn)
				body := fmt.Sprintf("FALLBACK_OK_LEN=%d", len(raw))
				resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
				_, _ = conn.Write([]byte(resp))
			}(c)
		}

	case "visitor":
		payload := bytes.Repeat([]byte{0x4b}, *size)
		targetAddr := net.JoinHostPort(*addr, strconv.Itoa(*port))
		var conn net.Conn
		var err error
		for i := 0; i < 40; i++ {
			conn, err = net.DialTimeout("tcp", targetAddr, 2*time.Second)
			if err == nil {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		if err != nil {
			fatal(fmt.Errorf("dial %s failed: %w", targetAddr, err))
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		if _, err := conn.Write(payload); err != nil {
			fatal(err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil {
			fatal(err)
		}
		if !bytes.Equal(got, payload) {
			fatal(fmt.Errorf("echo payload mismatch"))
		}
		fmt.Printf("OK:%d\n", len(got))

	case "probe-http":
		targetAddr := net.JoinHostPort(*addr, strconv.Itoa(*port))
		d := &net.Dialer{Timeout: 5 * time.Second}
		conn, err := tls.DialWithDialer(d, "tcp", targetAddr, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         *sni,
		})
		if err != nil {
			fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := conn.Write([]byte(*reqText)); err != nil {
			fatal(err)
		}
		// Trigger TCP half-close so fallback must preserve reverse HTTP response.
		if err := conn.CloseWrite(); err != nil {
			fatal(err)
		}
		resp, err := io.ReadAll(conn)
		if err != nil {
			fatal(err)
		}
		want := fmt.Sprintf("FALLBACK_OK_LEN=%d", len(*reqText))
		if !bytes.Contains(resp, []byte(want)) {
			fatal(fmt.Errorf("unexpected fallback response: %q (want %q)", string(resp), want))
		}
		fmt.Printf("OK:%s\n", want)

	case "client-connect":
		trCli, cleanup := buildClient(ctx, *addr, *port, *pw, *ws, *wsPlain, *wsPath, *sni)
		defer cleanup()
		tHost, tPortStr, err := net.SplitHostPort(*target)
		if err != nil {
			fatal(err)
		}
		tPort, err := strconv.Atoi(tPortStr)
		if err != nil {
			fatal(err)
		}
		conn, err := trCli.DialConn(&tgtunnel.Address{DomainName: tHost, Port: tPort, AddressType: tgtunnel.DomainName}, nil)
		if err != nil {
			fatal(err)
		}
		defer conn.Close()
		payload := bytes.Repeat([]byte{0x5a}, *size)
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		if _, err := conn.Write(payload); err != nil {
			fatal(err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil {
			fatal(err)
		}
		if !bytes.Equal(got, payload) {
			fatal(fmt.Errorf("connect echo mismatch"))
		}
		fmt.Printf("OK:%d\n", len(got))

	case "client-reverse":
		trCli, cleanup := buildClient(ctx, *addr, *port, *pw, *ws, *wsPlain, *wsPath, *sni)
		defer cleanup()
		ctx = tgconfig.WithConfig(ctx, tgreverse.Name, &tgreverse.Config{
			Reverse: tgreverse.Section{
				StreamBuffer:      262144,
				IdleTimeout:       15,
				StreamIdleTimeout: -1,
				FrameMin:          *frameMin,
				FrameMax:          *frameMax,
				KeepaliveJitter:   *jitter,
			},
		})
		revCli, err := tgreverse.NewClient(ctx, trCli)
		if err != nil {
			fatal(err)
		}
		defer revCli.Close()
		ln, err := revCli.DialReverse(ctx, *remotePort, tgreverse.WithTarget(*target))
		if err != nil {
			fatal(err)
		}
		defer ln.Close()
		fmt.Println("READY")
		waitSig()

	case "server-ws-plain":
		ctx = tgconfig.WithConfig(ctx, tgtransport.Name, &tgtransport.Config{LocalHost: *addr, LocalPort: *port})
		ctx = tgconfig.WithConfig(ctx, memory.Name, &memory.Config{Passwords: []string{*pw}})
		ctx = tgconfig.WithConfig(ctx, tgtrojan.Name, &tgtrojan.Config{RemoteHost: *addr, RemotePort: *port})
		ctx = tgconfig.WithConfig(ctx, tgwebsocket.Name, &tgwebsocket.Config{
			RemoteHost: *addr,
			RemotePort: *port,
			Websocket:  tgwebsocket.WebsocketConfig{Enabled: true, Host: "go-srv-ws", Path: *wsPath},
		})
		ctx = tgconfig.WithConfig(ctx, tgreverse.Name, &tgreverse.Config{
			Reverse: tgreverse.Section{
				Enabled:           true,
				DefaultBindHost:   "0.0.0.0",
				IdleTimeout:       15,
				StreamBuffer:      262144,
				StreamIdleTimeout: -1,
				Users: []tgreverse.UserConfig{
					{Password: *pw, AllowPorts: []string{strconv.Itoa(*remotePort)}, MaxListeners: 1},
				},
			},
		})
		tcpSrv, err := tgtransport.NewServer(ctx, nil)
		if err != nil {
			fatal(err)
		}
		defer tcpSrv.Close()
		wsSrv, err := tgwebsocket.NewServer(ctx, tcpSrv)
		if err != nil {
			fatal(err)
		}
		defer wsSrv.Close()
		trSrv, err := tgtrojan.NewServer(ctx, wsSrv)
		if err != nil {
			fatal(err)
		}
		defer trSrv.Close()
		revSrv, err := tgreverse.NewServer(ctx, trSrv)
		if err != nil {
			fatal(err)
		}
		defer revSrv.Close()
		fmt.Println("READY")
		waitSig()

	default:
		fatal(fmt.Errorf("unknown mode: %s", *mode))
	}
}

func buildClient(ctx context.Context, host string, port int, pw string, ws, wsPlain bool, wsPath, sni string) (tgtunnel.Client, func()) {
	ctx = tgconfig.WithConfig(ctx, tgtransport.Name, &tgtransport.Config{RemoteHost: host, RemotePort: port})
	ctx = tgconfig.WithConfig(ctx, tgfreedom.Name, &tgfreedom.Config{})
	tcpCli, err := tgtransport.NewClient(ctx, nil)
	if err != nil {
		fatal(err)
	}
	var underlay tgtunnel.Client
	if wsPlain {
		ctx = tgconfig.WithConfig(ctx, tgwebsocket.Name, &tgwebsocket.Config{
			RemoteHost: host,
			RemotePort: port,
			Websocket:  tgwebsocket.WebsocketConfig{Enabled: true, Host: host, Path: wsPath},
		})
		wsCli, err := tgwebsocket.NewClient(ctx, tcpCli)
		if err != nil {
			fatal(err)
		}
		underlay = wsCli
	} else {
		tlsCfg := &tgtls.Config{TLS: tgtls.TLSConfig{SNI: sni, Verify: false}}
		if ws {
			tlsCfg.Websocket = tgtls.WebsocketConfig{Enabled: true}
		}
		ctx = tgconfig.WithConfig(ctx, tgtls.Name, tlsCfg)
		tlsCli, err := tgtls.NewClient(ctx, tcpCli)
		if err != nil {
			fatal(err)
		}
		underlay = tlsCli
	}
	ctx = tgconfig.WithConfig(ctx, tgtrojan.Name, &tgtrojan.Config{RemoteHost: host, RemotePort: port})
	ctx = tgconfig.WithConfig(ctx, memory.Name, &memory.Config{Passwords: []string{pw}})
	trCli, err := tgtrojan.NewClient(ctx, underlay)
	if err != nil {
		fatal(err)
	}
	return trCli, func() {
		_ = trCli.Close()
		_ = underlay.Close()
		_ = tcpCli.Close()
	}
}
EOF

(cd "$TMP_DIR/gohelper" && CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" GOFLAGS=-mod=mod go build -o "$TMP_DIR/tg-interop" .)
chmod 755 "$TMP_DIR/tg-interop"

echo "[2/7] Creating isolated Docker network ($NET_NAME) and helper servers..."
docker network create "$NET_NAME" >/dev/null

ECHO_NAME="echo-srv-$$"
FB_NAME="fb-srv-$$"
track "$ECHO_NAME"
track "$FB_NAME"

docker run -d --name "$ECHO_NAME" --network "$NET_NAME" --network-alias echo-srv \
    -v "$TMP_DIR/tg-interop:/work/tg-interop:ro" \
    --entrypoint /work/tg-interop "$GO_IMAGE" -mode echo -addr 0.0.0.0 -port 9000 >/dev/null

docker run -d --name "$FB_NAME" --network "$NET_NAME" --network-alias fb-srv \
    -v "$TMP_DIR/tg-interop:/work/tg-interop:ro" \
    --entrypoint /work/tg-interop "$GO_IMAGE" -mode fallback -addr 0.0.0.0 -port 8080 >/dev/null

wait_port_log() {
    local name="$1"
    for _ in $(seq 1 40); do
        if docker logs "$name" 2>&1 | grep -q "READY"; then
            return 0
        fi
        sleep 0.25
    done
    echo "ERROR: container $name did not become READY:" >&2
    docker logs "$name" >&2 || true
    exit 1
}

wait_log_match() {
    local name="$1"
    local pat="$2"
    for _ in $(seq 1 40); do
        if docker logs "$name" 2>&1 | grep -q "$pat"; then
            return 0
        fi
        sleep 0.25
    done
    echo "ERROR: container $name logs missing '$pat':" >&2
    docker logs "$name" >&2 || true
    exit 1
}

wait_port_log "$ECHO_NAME"
wait_port_log "$FB_NAME"

echo "[3/7] Starting trojan-rs server container ($RS_IMAGE)..."
cat > "$TMP_DIR/rs-server.yaml" <<EOF
run-type: server
local-addr: 0.0.0.0
local-port: 27100
log-level: debug
password:
  - "$PW"
ssl:
  cert: /etc/trojan-rs/cert.pem
  key: /etc/trojan-rs/key.pem
  sni: rs-srv
  fallback-addr: fb-srv
  fallback-port: 8080
websocket:
  enabled: true
  path: /
  plain-addr: 0.0.0.0
  plain-port: 27101
reverse:
  enabled: true
  default-bind-host: 0.0.0.0
  idle-timeout: 15
  stream-buffer: 262144
  frame-min: 4096
  frame-max: 16384
  keepalive-jitter: 0.2
  users:
    - password: "$PW"
      allow-ports: ["27061-27065"]
      max-listeners: 2
EOF
chmod 644 "$TMP_DIR/rs-server.yaml"

RS_SRV="rs-srv-$$"
track "$RS_SRV"
docker run -d --name "$RS_SRV" --network "$NET_NAME" --network-alias rs-srv \
    -v "$TMP_DIR/rs-server.yaml:/etc/trojan-rs/config.yaml:ro" \
    -v "$TMP_DIR/cert.pem:/etc/trojan-rs/cert.pem:ro" \
    -v "$TMP_DIR/key.pem:/etc/trojan-rs/key.pem:ro" \
    "$RS_IMAGE" -c /etc/trojan-rs/config.yaml >/dev/null
wait_log_match "$RS_SRV" "listening (ws_plain"

echo "[4/7] Direction A: trojan-go client container -> trojan-rs server container..."
echo "  A1: TLS Connect"
docker run --rm --network "$NET_NAME" \
    -v "$TMP_DIR/tg-interop:/work/tg-interop:ro" \
    --entrypoint /work/tg-interop "$GO_IMAGE" \
    -mode client-connect -addr rs-srv -port 27100 -password "$PW" -target echo-srv:9000 -size 32768

echo "  A2: WSS Connect (same-port TLS demux)"
docker run --rm --network "$NET_NAME" \
    -v "$TMP_DIR/tg-interop:/work/tg-interop:ro" \
    --entrypoint /work/tg-interop "$GO_IMAGE" \
    -mode client-connect -addr rs-srv -port 27100 -ws -password "$PW" -target echo-srv:9000 -size 16384

echo "  A3: ws_plain Connect"
docker run --rm --network "$NET_NAME" \
    -v "$TMP_DIR/tg-interop:/work/tg-interop:ro" \
    --entrypoint /work/tg-interop "$GO_IMAGE" \
    -mode client-connect -addr rs-srv -port 27101 -ws-plain -password "$PW" -target echo-srv:9000 -size 16384

echo "  A4: TLS reverse + frameshape (64 KiB echo via visitor container)"
GO_REV_TLS="go-rev-tls-$$"
track "$GO_REV_TLS"
docker run -d --name "$GO_REV_TLS" --network "$NET_NAME" \
    -v "$TMP_DIR/tg-interop:/work/tg-interop:ro" \
    --entrypoint /work/tg-interop "$GO_IMAGE" \
    -mode client-reverse -addr rs-srv -port 27100 -password "$PW" \
    -remote-port 27061 -target echo-srv:9000 \
    -frame-min 4096 -frame-max 16384 -jitter 0.2 >/dev/null
wait_port_log "$GO_REV_TLS"
docker run --rm --network "$NET_NAME" \
    -v "$TMP_DIR/tg-interop:/work/tg-interop:ro" \
    --entrypoint /work/tg-interop "$GO_IMAGE" \
    -mode visitor -addr rs-srv -port 27061 -size 65536
docker rm -f "$GO_REV_TLS" >/dev/null

echo "  A5: ws_plain reverse (32 KiB echo via visitor container)"
GO_REV_WS="go-rev-ws-$$"
track "$GO_REV_WS"
docker run -d --name "$GO_REV_WS" --network "$NET_NAME" \
    -v "$TMP_DIR/tg-interop:/work/tg-interop:ro" \
    --entrypoint /work/tg-interop "$GO_IMAGE" \
    -mode client-reverse -addr rs-srv -port 27101 -ws-plain -password "$PW" \
    -remote-port 27062 -target echo-srv:9000 >/dev/null
wait_port_log "$GO_REV_WS"
docker run --rm --network "$NET_NAME" \
    -v "$TMP_DIR/tg-interop:/work/tg-interop:ro" \
    --entrypoint /work/tg-interop "$GO_IMAGE" \
    -mode visitor -addr rs-srv -port 27062 -size 32768
docker rm -f "$GO_REV_WS" >/dev/null

echo "  A6: HTTP/1.1 fallback with TCP half-close (GET / and DEAD /)"
docker run --rm --network "$NET_NAME" \
    -v "$TMP_DIR/tg-interop:/work/tg-interop:ro" \
    --entrypoint /work/tg-interop "$GO_IMAGE" \
    -mode probe-http -addr rs-srv -port 27100 -sni rs-srv \
    -req $'GET / HTTP/1.1\r\nHost: rs-srv\r\n\r\n'
docker run --rm --network "$NET_NAME" \
    -v "$TMP_DIR/tg-interop:/work/tg-interop:ro" \
    --entrypoint /work/tg-interop "$GO_IMAGE" \
    -mode probe-http -addr rs-srv -port 27100 -sni rs-srv \
    -req $'DEAD / HTTP/1.1\r\nHost: rs-srv\r\n\r\n'

echo "  A7: Verifying trojan-rs debug logs contain ZERO full 56B hash / plaintext password..."
if docker logs "$RS_SRV" 2>&1 | grep -qF "$FULL_HASH"; then
    echo "ERROR: Full 56B SHA-224 hash leaked into trojan-rs logs!" >&2
    exit 1
fi
if docker logs "$RS_SRV" 2>&1 | grep -qF "$PW"; then
    echo "ERROR: Plaintext password leaked into trojan-rs logs!" >&2
    exit 1
fi
echo "  OK: Zero full hash / plaintext password leakage in debug logs"

docker rm -f "$RS_SRV" >/dev/null

echo "[5/7] Direction B1: trojan-rs client container -> trojan-go server container (TLS reverse + frameshape)..."
cat > "$TMP_DIR/go-server.yaml" <<EOF
run-type: server
local-addr: 0.0.0.0
local-port: 27100
remote-addr: fb-srv
remote-port: 8080
password:
  - "$PW"
ssl:
  cert: /etc/trojan-go/cert.pem
  key: /etc/trojan-go/key.pem
  sni: go-srv-tls
  fallback-addr: fb-srv
  fallback-port: 8080
websocket:
  enabled: true
  path: /
reverse:
  enabled: true
  default-bind-host: 0.0.0.0
  idle-timeout: 15
  stream-buffer: 262144
  frame-min: 4096
  frame-max: 16384
  keepalive-jitter: 0.2
  users:
    - password: "$PW"
      allow-ports: ["27063"]
      max-listeners: 1
EOF
chmod 644 "$TMP_DIR/go-server.yaml"

GO_SRV_TLS="go-srv-tls-$$"
track "$GO_SRV_TLS"
docker run -d --name "$GO_SRV_TLS" --network "$NET_NAME" --network-alias go-srv-tls \
    -v "$TMP_DIR/go-server.yaml:/etc/trojan-go/config.yaml:ro" \
    -v "$TMP_DIR/cert.pem:/etc/trojan-go/cert.pem:ro" \
    -v "$TMP_DIR/key.pem:/etc/trojan-go/key.pem:ro" \
    "$GO_IMAGE" /etc/trojan-go/config.yaml >/dev/null
sleep 1

cat > "$TMP_DIR/rs-client-tls.yaml" <<EOF
run-type: client
remote-addr: go-srv-tls
remote-port: 27100
password:
  - "$PW"
ssl:
  sni: go-srv-tls
  verify: false
reverse:
  enabled: true
  idle-timeout: 15
  stream-buffer: 262144
  forwards:
    - remote-port: 27063
      target: echo-srv:9000
shaping:
  frame-min: 4096
  frame-max: 16384
  keepalive-jitter: 0.2
EOF
chmod 644 "$TMP_DIR/rs-client-tls.yaml"

RS_CLI_TLS="rs-cli-tls-$$"
track "$RS_CLI_TLS"
docker run -d --name "$RS_CLI_TLS" --network "$NET_NAME" \
    -v "$TMP_DIR/rs-client-tls.yaml:/etc/trojan-rs/config.yaml:ro" \
    "$RS_IMAGE" -c /etc/trojan-rs/config.yaml >/dev/null
wait_log_match "$RS_CLI_TLS" "reverse forward bound"

docker run --rm --network "$NET_NAME" \
    -v "$TMP_DIR/tg-interop:/work/tg-interop:ro" \
    --entrypoint /work/tg-interop "$GO_IMAGE" \
    -mode visitor -addr go-srv-tls -port 27063 -size 65536

docker rm -f "$RS_CLI_TLS" "$GO_SRV_TLS" >/dev/null

echo "[6/7] Direction B2: trojan-rs client container -> trojan-go server container (ws_plain reverse)..."
GO_SRV_WS="go-srv-ws-$$"
track "$GO_SRV_WS"
docker run -d --name "$GO_SRV_WS" --network "$NET_NAME" --network-alias go-srv-ws \
    -v "$TMP_DIR/tg-interop:/work/tg-interop:ro" \
    --entrypoint /work/tg-interop "$GO_IMAGE" \
    -mode server-ws-plain -addr 0.0.0.0 -port 27101 -password "$PW" -remote-port 27064 >/dev/null
wait_port_log "$GO_SRV_WS"

cat > "$TMP_DIR/rs-client-ws.yaml" <<EOF
run-type: client
remote-addr: go-srv-ws
remote-port: 27101
password:
  - "$PW"
websocket:
  plain: true
  host: go-srv-ws
  path: /
reverse:
  enabled: true
  idle-timeout: 15
  stream-buffer: 262144
  forwards:
    - remote-port: 27064
      target: echo-srv:9000
EOF
chmod 644 "$TMP_DIR/rs-client-ws.yaml"

RS_CLI_WS="rs-cli-ws-$$"
track "$RS_CLI_WS"
docker run -d --name "$RS_CLI_WS" --network "$NET_NAME" \
    -v "$TMP_DIR/rs-client-ws.yaml:/etc/trojan-rs/config.yaml:ro" \
    "$RS_IMAGE" -c /etc/trojan-rs/config.yaml >/dev/null
wait_log_match "$RS_CLI_WS" "reverse forward bound"

docker run --rm --network "$NET_NAME" \
    -v "$TMP_DIR/tg-interop:/work/tg-interop:ro" \
    --entrypoint /work/tg-interop "$GO_IMAGE" \
    -mode visitor -addr go-srv-ws -port 27064 -size 32768

echo "[7/7] ALL Docker cross-container Go<->Rust interop tests PASSED! Cleaning up..."
