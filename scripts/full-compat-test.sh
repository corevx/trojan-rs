#!/usr/bin/env bash
set -euo pipefail

RS_BIN="${RS_BIN:-/home/ubuntu/trojan-rs-test/trojan-rs}"
GO_BIN="${GO_BIN:-/home/ubuntu/trojan-rs-test/trojan-go}"
TG_DIR="${TROJAN_GO_DIR:-/Users/toimc/Projects/trojan-go}"
COMPAT_HELPER="${COMPAT_HELPER:-}"
REPORT_FILE="${REPORT_FILE:-}"
PORT_BASE="${PORT_BASE:-37300}"

for b in "$RS_BIN" "$GO_BIN"; do
    if [ ! -x "$b" ]; then
        echo "ERROR: executable not found: $b" >&2
        exit 1
    fi
done

TMP_DIR="$(mktemp -d /tmp/trojan-full-compat.XXXXXX)"
chmod 700 "$TMP_DIR"
PIDS=()

cleanup() {
    set +e
    for pid in "${PIDS[@]:-}"; do
        [ -n "$pid" ] && kill "$pid" >/dev/null 2>&1 || true
    done
    wait >/dev/null 2>&1 || true
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

stop_pid() {
    local pid="$1"
    kill "$pid" >/dev/null 2>&1 || true
    wait "$pid" >/dev/null 2>&1 || true
}

kill_pid() {
    local pid="$1"
    kill -9 "$pid" >/dev/null 2>&1 || true
    wait "$pid" >/dev/null 2>&1 || true
}

wait_port() {
    local port="$1"
    for _ in $(seq 1 60); do
        if ss -tln 2>/dev/null | grep -q ":${port}\b"; then
            return 0
        fi
        sleep 0.1
    done
    echo "FAIL: port $port did not open" >&2
    return 1
}

wait_port_gone() {
    local port="$1"
    for _ in $(seq 1 50); do
        if ! ss -tln 2>/dev/null | grep -q ":${port}\b"; then
            return 0
        fi
        sleep 0.1
    done
    echo "FAIL: port $port still open" >&2
    return 1
}

if [ -z "$COMPAT_HELPER" ]; then
    echo "ERROR: set COMPAT_HELPER path to compiled compat-suite binary" >&2
    exit 1
fi
if [ ! -x "$COMPAT_HELPER" ]; then
    echo "ERROR: COMPAT_HELPER not executable: $COMPAT_HELPER" >&2
    exit 1
fi

PW="compat-secret-pw-2026"
PW2="compat-other-pw-2026"
FULL_HASH="$(printf '%s' "$PW" | openssl dgst -sha224 | awk '{print $NF}')"
FULL_HASH2="$(printf '%s' "$PW2" | openssl dgst -sha224 | awk '{print $NF}')"

# Generate 2 distinct certs for hot-reload + cert_pin_sha256 testing
cat > "$TMP_DIR/openssl1.cnf" <<'EOF'
[req]
distinguished_name = req_dn
x509_extensions = v3_ext
prompt = no
[req_dn]
CN = localhost
[v3_ext]
subjectAltName = DNS:localhost,IP:127.0.0.1
EOF
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$TMP_DIR/key1.pem" -out "$TMP_DIR/cert1.pem" \
    -config "$TMP_DIR/openssl1.cnf" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$TMP_DIR/key2.pem" -out "$TMP_DIR/cert2.pem" \
    -config "$TMP_DIR/openssl1.cnf" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$TMP_DIR/nosan.key" -out "$TMP_DIR/nosan.pem" \
    -subj "/CN=nosan.local" >/dev/null 2>&1
cp "$TMP_DIR/cert1.pem" "$TMP_DIR/live.pem"
cp "$TMP_DIR/key1.pem" "$TMP_DIR/live.key"
chmod 600 "$TMP_DIR/key1.pem" "$TMP_DIR/key2.pem" "$TMP_DIR/nosan.key" "$TMP_DIR/live.key"

PIN1="$(openssl x509 -in "$TMP_DIR/cert1.pem" -outform DER | openssl dgst -sha256 | awk '{print $NF}')"
PIN2="$(openssl x509 -in "$TMP_DIR/cert2.pem" -outform DER | openssl dgst -sha256 | awk '{print $NF}')"

cat > "$TMP_DIR/static.http" <<'EOF'
HTTP/1.1 200 OK
Content-Type: text/plain
Content-Length: 16
Connection: close

STATIC_FALLBACK!
EOF

P_ECHO=$((PORT_BASE + 1))
P_ECHO6=$((PORT_BASE + 2))
P_UDP=$((PORT_BASE + 3))
P_FB=$((PORT_BASE + 4))
P_SRV=$((PORT_BASE + 10))
P_WSPLAIN=$((PORT_BASE + 11))
P_STATIC=$((PORT_BASE + 12))
P_NOSAN=$((PORT_BASE + 13))
P_REV1=$((PORT_BASE + 20))
P_REV2=$((PORT_BASE + 21))
P_REV3=$((PORT_BASE + 22))
P_REV_UNAUTH=$((PORT_BASE + 29))

PASS_CNT=0
FAIL_CNT=0
DIFF_CNT=0
record() {
    local status="$1"; shift
    echo "[$status] $*"
    case "$status" in
        PASS) PASS_CNT=$((PASS_CNT + 1)) ;;
        FAIL) FAIL_CNT=$((FAIL_CNT + 1)) ;;
        DIFF) DIFF_CNT=$((DIFF_CNT + 1)) ;;
    esac
}

run_all() {
echo "================================================================================"
echo "Same-Config Full-Feature Compatibility Matrix (trojan-go v1.5.1 vs trojan-rs v0.1.0)"
echo "Date: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "Kernel: $(uname -srm)"
echo "trojan-rs: $("$RS_BIN" --version) (sha256=$(sha256sum "$RS_BIN" | awk '{print $1}'))"
echo "trojan-go: $("$GO_BIN" -version | head -n 1) (sha256=$(sha256sum "$GO_BIN" | awk '{print $1}'))"
echo "================================================================================"

# Start backend test servers
"$COMPAT_HELPER" -mode tcp-echo -addr "127.0.0.1:${P_ECHO}" >"$TMP_DIR/echo4.log" 2>&1 & PIDS+=($!)
"$COMPAT_HELPER" -mode tcp-echo -addr "[::1]:${P_ECHO6}" >"$TMP_DIR/echo6.log" 2>&1 & PIDS+=($!)
"$COMPAT_HELPER" -mode udp-echo -addr "127.0.0.1:${P_UDP}" >"$TMP_DIR/udp.log" 2>&1 & PIDS+=($!)
"$COMPAT_HELPER" -mode http-fb -addr "127.0.0.1:${P_FB}" >"$TMP_DIR/fb.log" 2>&1 & PIDS+=($!)
wait_port "$P_ECHO"
wait_port "$P_FB"
sleep 0.2
IPV6_OK=0
if ss -tln 2>/dev/null | grep -q ":${P_ECHO6}\b"; then
    IPV6_OK=1
fi

# ------------------------------------------------------------------------------
echo ""
echo "### M1: Identical Config File Loading & Format Coverage"
# ------------------------------------------------------------------------------
# M1a: Identical kebab-case YAML with mux shaping, log-level: 1, websocket.hostname, Tier 3 sections
cat > "$TMP_DIR/m1_prod.yaml" <<EOF
run-type: server
local-addr: 127.0.0.1
local-port: $P_SRV
remote-addr: 127.0.0.1
remote-port: $P_FB
log-level: 1
password:
  - "$PW"
  - "$PW2"
ssl:
  cert: $TMP_DIR/live.pem
  key: $TMP_DIR/live.key
  sni: localhost
  cert-check-rate: 1
  fallback-addr: 127.0.0.1
  fallback-port: $P_FB
  reuse-session: true
  fingerprint: chrome
websocket:
  enabled: true
  hostname: localhost
  path: /ws
mux:
  enabled: true
  idle-timeout: 30
  concurrency: 8
  frame-min: 4096
  frame-max: 16384
  keepalive-jitter: 0.2
reverse:
  enabled: true
  default-bind-host: 127.0.0.1
  idle-timeout: 15
  stream-buffer: 262144
  users:
    - password: "$PW"
      allow-ports: ["$P_REV1", "$P_REV2", "443"]
      max-listeners: 2
    - password: "$PW2"
      allow-ports: ["$P_REV1", "$P_REV3"]
      max-listeners: 1
router:
  enabled: false
api:
  enabled: false
mysql:
  enabled: false
EOF

for eng in go rs; do
    if [ "$eng" = "go" ]; then
        "$GO_BIN" -config "$TMP_DIR/m1_prod.yaml" >"$TMP_DIR/m1a-$eng.log" 2>&1 &
    else
        "$RS_BIN" -c "$TMP_DIR/m1_prod.yaml" >"$TMP_DIR/m1a-$eng.log" 2>&1 &
    fi
    SPID=$!
    wait_port "$P_SRV"
    if "$COMPAT_HELPER" -mode connect -addr 127.0.0.1 -port "$P_SRV" -hash "$FULL_HASH" -target "127.0.0.1:${P_ECHO}" -size 1024 >/dev/null 2>&1; then
        record PASS "M1a ($eng): identical kebab YAML + mux + websocket.hostname + log-level:1 + Tier3 ignored"
    else
        record FAIL "M1a ($eng): failed on identical kebab YAML"
    fi
    if [ "$eng" = "rs" ]; then
        if grep -q "ignoring unsupported Tier 3" "$TMP_DIR/m1a-rs.log"; then
            record PASS "M1e (rs): WARN emitted for ignored Tier 3 sections (api/mysql/router)"
        else
            record FAIL "M1e (rs): missing WARN for ignored Tier 3 sections"
        fi
    fi
    stop_pid "$SPID"
done

# M1b: Identical snake_case JSON (trojan-go compatible) + Rust mixed int/range allow_ports & users map
cat > "$TMP_DIR/m1_compat.json" <<EOF
{
  "run_type": "server",
  "local_addr": "127.0.0.1",
  "local_port": $P_SRV,
  "remote_addr": "127.0.0.1",
  "remote_port": $P_FB,
  "log_level": 1,
  "password": ["$PW"],
  "ssl": {"cert": "$TMP_DIR/cert1.pem", "key": "$TMP_DIR/key1.pem", "sni": "localhost"},
  "websocket": {"enabled": true, "hostname": "localhost", "path": "/ws"},
  "reverse": {
    "enabled": true,
    "default_bind_host": "127.0.0.1",
    "idle_timeout": 15,
    "stream_buffer": 262144,
    "users": [
      {"password": "$PW", "allow_ports": ["$P_REV1", "$P_REV2-$P_REV3"], "max_listeners": 2}
    ]
  }
}
EOF
for eng in go rs; do
    if [ "$eng" = "go" ]; then
        "$GO_BIN" -config "$TMP_DIR/m1_compat.json" >"$TMP_DIR/m1b-$eng.log" 2>&1 &
    else
        "$RS_BIN" -c "$TMP_DIR/m1_compat.json" >"$TMP_DIR/m1b-$eng.log" 2>&1 &
    fi
    SPID=$!
    wait_port "$P_SRV"
    if "$COMPAT_HELPER" -mode connect -addr 127.0.0.1 -port "$P_SRV" -hash "$FULL_HASH" -target "127.0.0.1:${P_ECHO}" -size 1024 >/dev/null 2>&1; then
        record PASS "M1b ($eng): identical snake_case JSON"
    else
        record FAIL "M1b ($eng): failed on identical JSON"
    fi
    stop_pid "$SPID"
done

cat > "$TMP_DIR/m1_rs_map.json" <<EOF
{
  "run_type": "server",
  "local_addr": "127.0.0.1",
  "local_port": $P_SRV,
  "ssl": {"cert": "$TMP_DIR/cert1.pem", "key": "$TMP_DIR/key1.pem"},
  "reverse": {
    "enabled": true,
    "users": {
      "nodeA": {"password": "$PW", "allow_ports": [$P_REV1, "$P_REV2-$P_REV3"], "max_listeners": 2}
    }
  }
}
EOF
if "$RS_BIN" -c "$TMP_DIR/m1_rs_map.json" --check-config >/dev/null 2>&1; then
    record PASS "M1b-ext (rs): JSON users map + mixed integer/range allow_ports"
else
    record FAIL "M1b-ext (rs): failed JSON users map + mixed allow_ports"
fi

# M1d: Identical ws_plain config using transport-plugin: {enabled: true, type: plaintext}
cat > "$TMP_DIR/m1_wsplain.yaml" <<EOF
run-type: server
local-addr: 127.0.0.1
local-port: $P_WSPLAIN
remote-addr: 127.0.0.1
remote-port: $P_FB
log-level: 1
password:
  - "$PW"
transport-plugin:
  enabled: true
  type: plaintext
websocket:
  enabled: true
  hostname: localhost
  path: /plain
reverse:
  enabled: true
  default-bind-host: 127.0.0.1
  idle-timeout: 15
  stream-buffer: 262144
  users:
    - password: "$PW"
      allow-ports: ["$P_REV1"]
      max-listeners: 1
EOF

# ------------------------------------------------------------------------------
echo ""
echo "### M2: Core Proxy Connectivity (TCP v4/v6/domain, UDP Associate, Mux simplesocks)"
# ------------------------------------------------------------------------------
for eng in go rs; do
    if [ "$eng" = "go" ]; then
        "$GO_BIN" -config "$TMP_DIR/m1_prod.yaml" >"$TMP_DIR/m2-$eng.log" 2>&1 &
    else
        "$RS_BIN" -c "$TMP_DIR/m1_prod.yaml" >"$TMP_DIR/m2-$eng.log" 2>&1 &
    fi
    SPID=$!
    wait_port "$P_SRV"

    "$COMPAT_HELPER" -mode connect -addr 127.0.0.1 -port "$P_SRV" -hash "$FULL_HASH" -target "127.0.0.1:${P_ECHO}" -size 4096 >/dev/null \
        && record PASS "M2a ($eng): TCP Connect IPv4 127.0.0.1" \
        || record FAIL "M2a ($eng): TCP Connect IPv4 failed"

    if [ "$IPV6_OK" -eq 1 ]; then
        "$COMPAT_HELPER" -mode connect -addr 127.0.0.1 -port "$P_SRV" -hash "$FULL_HASH" -target "[::1]:${P_ECHO6}" -size 4096 >/dev/null \
            && record PASS "M2b ($eng): TCP Connect IPv6 [::1]" \
            || record FAIL "M2b ($eng): TCP Connect IPv6 failed"
    else
        record DIFF "M2b ($eng): IPv6 loopback unavailable on host"
    fi

    "$COMPAT_HELPER" -mode connect -addr 127.0.0.1 -port "$P_SRV" -hash "$FULL_HASH" -target "localhost:${P_ECHO}" -size 4096 >/dev/null \
        && record PASS "M2c ($eng): TCP Connect domain localhost" \
        || record FAIL "M2c ($eng): TCP Connect domain failed"

    "$COMPAT_HELPER" -mode udp -addr 127.0.0.1 -port "$P_SRV" -hash "$FULL_HASH" -target "127.0.0.1:${P_UDP}" >/dev/null \
        && record PASS "M2d ($eng): UDP Associate (Cmd=0x03, 16B + 1400B MTU x 5)" \
        || record FAIL "M2d ($eng): UDP Associate failed"

    "$COMPAT_HELPER" -mode mux -addr 127.0.0.1 -port "$P_SRV" -hash "$FULL_HASH" -target "127.0.0.1:${P_ECHO}" -c 8 >/dev/null \
        && record PASS "M2e ($eng): Mux (0x7f MUX_CONN + no-CRLF simplesocks, 8 concurrent streams)" \
        || record FAIL "M2e ($eng): Mux failed"

    # M3a: Same-port TLS + WSS + HTTPS fallback 3-way concurrent
    "$COMPAT_HELPER" -mode m3a -addr 127.0.0.1 -port "$P_SRV" -hash "$FULL_HASH" -target "127.0.0.1:${P_ECHO}" -ws-path "/ws" -ws-host "localhost" >/dev/null \
        && record PASS "M3a ($eng): same-port TLS + WSS + HTTPS fallback 3-way concurrent" \
        || record FAIL "M3a ($eng): same-port 3-way demux failed"

    # M3c: Wrong WS path falls back cleanly
    "$COMPAT_HELPER" -mode ws-bad-path -addr 127.0.0.1 -port "$P_SRV" -ws-path "/wrong" -ws-host "localhost" >/dev/null \
        && record PASS "M3c ($eng): wrong WS path falls back cleanly" \
        || record FAIL "M3c ($eng): wrong WS path did not fall back"

    # M3d: Legacy v1.1.0 non-UTF-8 TextFrame(0x1) over WSS
    "$COMPAT_HELPER" -mode ws-v110-text -addr 127.0.0.1 -port "$P_SRV" -tls -hash "$FULL_HASH" -target "127.0.0.1:${P_ECHO}" -ws-path "/ws" -ws-host "localhost" >/dev/null \
        && record PASS "M3d ($eng): v1.1.0 non-UTF-8 TextFrame(0x1) raw binary echo" \
        || record FAIL "M3d ($eng): v1.1.0 non-UTF-8 TextFrame(0x1) failed"

    stop_pid "$SPID"
done

# ------------------------------------------------------------------------------
echo ""
echo "### M3b: ws_plain via identical transport-plugin: plaintext config"
# ------------------------------------------------------------------------------
for eng in go rs; do
    if [ "$eng" = "go" ]; then
        "$GO_BIN" -config "$TMP_DIR/m1_wsplain.yaml" >"$TMP_DIR/m3b-$eng.log" 2>&1 &
    else
        "$RS_BIN" -c "$TMP_DIR/m1_wsplain.yaml" >"$TMP_DIR/m3b-$eng.log" 2>&1 &
    fi
    SPID=$!
    wait_port "$P_WSPLAIN"

    "$COMPAT_HELPER" -mode ws-v110-text -addr 127.0.0.1 -port "$P_WSPLAIN" -hash "$FULL_HASH" -target "127.0.0.1:${P_ECHO}" -ws-path "/plain" -ws-host "localhost" >/dev/null \
        && record PASS "M3b-connect ($eng): ws_plain (transport-plugin:plaintext) + TextFrame(0x1)" \
        || record FAIL "M3b-connect ($eng): ws_plain failed"

    "$COMPAT_HELPER" -mode rev-wsplain -addr 127.0.0.1 -port "$P_WSPLAIN" -pw "$PW" -rev-port "$P_REV1" -target "127.0.0.1:${P_ECHO}" -ws-path "/plain" -ws-host "localhost" >/dev/null \
        && record PASS "M3b-reverse ($eng): ws_plain reverse echo" \
        || record FAIL "M3b-reverse ($eng): ws_plain reverse failed"

    stop_pid "$SPID"
done

# ------------------------------------------------------------------------------
echo ""
echo "### M4: reverse 5-Frame Lifecycle (ACL, Unbind/Rebind, SIGKILL reclaim, mux frameshape, v2, preempt)"
# ------------------------------------------------------------------------------
for eng in go rs; do
    if [ "$eng" = "go" ]; then
        "$GO_BIN" -config "$TMP_DIR/m1_prod.yaml" >"$TMP_DIR/m4-$eng.log" 2>&1 &
    else
        "$RS_BIN" -c "$TMP_DIR/m1_prod.yaml" >"$TMP_DIR/m4-$eng.log" 2>&1 &
    fi
    SPID=$!
    wait_port "$P_SRV"

    "$COMPAT_HELPER" -mode rev-lifecycle -addr 127.0.0.1 -port "$P_SRV" -pw "$PW" -pw2 "$PW2" \
        -rev-port "$P_REV1" -rev-port2 "$P_REV2" -rev-port3 "$P_REV3" -unauth-port "$P_REV_UNAUTH" \
        -target "127.0.0.1:${P_ECHO}" >/dev/null \
        && record PASS "M4a-c ($eng): Bind/multi-stream/Ping-Pong/Unbind/Rebind/ACL(<1024,unauth,CodeLimit,CodeInUse)" \
        || record FAIL "M4a-c ($eng): reverse lifecycle failed"

    # M4d: SIGKILL client -> server reclaims port immediately
    "$COMPAT_HELPER" -mode rev-hold -addr 127.0.0.1 -port "$P_SRV" -pw "$PW" -rev-port "$P_REV1" -target "127.0.0.1:${P_ECHO}" >"$TMP_DIR/revh-$eng.log" 2>&1 &
    HPID=$!
    wait_port "$P_REV1"
    kill_pid "$HPID"
    wait_port_gone "$P_REV1" \
        && "$COMPAT_HELPER" -mode rev-once -addr 127.0.0.1 -port "$P_SRV" -pw "$PW" -rev-port "$P_REV1" -target "127.0.0.1:${P_ECHO}" >/dev/null \
        && record PASS "M4d ($eng): client SIGKILL reclaims port and allows immediate rebind" \
        || record FAIL "M4d ($eng): port not reclaimed after SIGKILL"

    stop_pid "$SPID"
done

# M4f: smux v2 (Cmd=0x05) + same_user_preempt on trojan-rs
cat > "$TMP_DIR/m4_preempt.yaml" <<EOF
run-type: server
local-addr: 127.0.0.1
local-port: $P_SRV
log-level: info
password:
  - "$PW"
  - "$PW2"
ssl:
  cert: $TMP_DIR/cert1.pem
  key: $TMP_DIR/key1.pem
reverse:
  enabled: true
  default-bind-host: 127.0.0.1
  idle-timeout: 15
  stream-buffer: 262144
  same-user-preempt: true
  preempt-min-interval-secs: 0
  users:
    - password: "$PW"
      allow-ports: ["$P_REV1"]
      max-listeners: 1
    - password: "$PW2"
      allow-ports: ["$P_REV1"]
      max-listeners: 1
EOF
"$RS_BIN" -c "$TMP_DIR/m4_preempt.yaml" >"$TMP_DIR/m4f-rs.log" 2>&1 &
SPID=$!
wait_port "$P_SRV"
cat > "$TMP_DIR/rs-cli-v2.yaml" <<EOF
run-type: client
remote-addr: 127.0.0.1
remote-port: $P_SRV
password: ["$PW"]
ssl: { sni: localhost, verify: false }
reverse:
  enabled: true
  use-v2: true
  forwards: [{ remote-port: $P_REV1, target: "127.0.0.1:$P_ECHO" }]
EOF
"$RS_BIN" -c "$TMP_DIR/rs-cli-v2.yaml" >"$TMP_DIR/m4f-c1.log" 2>&1 &
C1=$!
wait_port "$P_REV1"
"$COMPAT_HELPER" -mode rev-echo-only -addr 127.0.0.1 -port "$P_REV1" >/dev/null \
    && record PASS "M4f-v2 (rs): smux v2 (Cmd=0x05) reverse echo" \
    || record FAIL "M4f-v2 (rs): smux v2 failed"

# Different user MUST still get CodeInUse even with same_user_preempt=true
"$COMPAT_HELPER" -mode rev-expect-code -addr 127.0.0.1 -port "$P_SRV" -pw "$PW2" -rev-port "$P_REV1" -expect-code 2 >/dev/null \
    && record PASS "M4f-cross (rs): cross-user bind still refused with CodeInUse" \
    || record FAIL "M4f-cross (rs): cross-user preemption guard failed"

# Same user preempts C1 cleanly
"$RS_BIN" -c "$TMP_DIR/rs-cli-v2.yaml" >"$TMP_DIR/m4f-c2.log" 2>&1 &
C2=$!
sleep 0.4
"$COMPAT_HELPER" -mode rev-echo-only -addr 127.0.0.1 -port "$P_REV1" >/dev/null \
    && record PASS "M4f-preempt (rs): same_user_preempt replaces old session without losing port" \
    || record FAIL "M4f-preempt (rs): same_user_preempt failed"
stop_pid "$C1"; stop_pid "$C2"; stop_pid "$SPID"

# ------------------------------------------------------------------------------
echo ""
echo "### M5: Security, Anti-Probe, Hot-Reload, IP Quota, Log Audit, SIGTERM"
# ------------------------------------------------------------------------------
for eng in go rs; do
    if [ "$eng" = "go" ]; then
        "$GO_BIN" -config "$TMP_DIR/m1_prod.yaml" >"$TMP_DIR/m5-$eng.log" 2>&1 &
    else
        "$RS_BIN" -c "$TMP_DIR/m1_prod.yaml" >"$TMP_DIR/m5-$eng.log" 2>&1 &
    fi
    SPID=$!
    wait_port "$P_SRV"

    # M5a: wrong pw, GET /, DEAD /, 1B probes, 4KB header fallback (half-close tested honestly)
    OUT_M5A="$("$COMPAT_HELPER" -mode anti-probe -addr 127.0.0.1 -port "$P_SRV" -bad-hash "$(printf 'wrong' | openssl dgst -sha224 | awk '{print $NF}')" 2>&1 || true)"
    echo "    M5a ($eng): $OUT_M5A"
    if [ "$eng" = "rs" ]; then
        echo "$OUT_M5A" | grep -q "HALF_CLOSE_OK=true" && echo "$OUT_M5A" | grep -q "BIG4K_OK=true" \
            && record PASS "M5a (rs): anti-probe + 4KB header + TCP half-close 100%" \
            || record FAIL "M5a (rs): anti-probe failed: $OUT_M5A"
    else
        echo "$OUT_M5A" | grep -q "GET_NO_FIN_OK=true" \
            && record DIFF "M5a (go): non-FIN fallback OK; half-close/4KB reflects known redirector.go/512B behavior ($OUT_M5A)" \
            || record FAIL "M5a (go): anti-probe failed: $OUT_M5A"
    fi

    stop_pid "$SPID"
done

# M5b: plain_http_response static file fallback (fallback_port=0, remote_port=0)
cat > "$TMP_DIR/m5_static.yaml" <<EOF
run-type: server
local-addr: 127.0.0.1
local-port: $P_STATIC
log-level: info
password: ["$PW"]
ssl:
  cert: $TMP_DIR/cert1.pem
  key: $TMP_DIR/key1.pem
  plain-http-response: $TMP_DIR/static.http
EOF
for eng in go rs; do
    if [ "$eng" = "go" ]; then
        "$GO_BIN" -config "$TMP_DIR/m5_static.yaml" >"$TMP_DIR/m5b-$eng.log" 2>&1 &
    else
        "$RS_BIN" -c "$TMP_DIR/m5_static.yaml" >"$TMP_DIR/m5b-$eng.log" 2>&1 &
    fi
    SPID=$!
    if ! wait_port "$P_STATIC" 2>/dev/null; then
        if [ "$eng" = "go" ]; then
            record DIFF "M5b (go): did not bind when remote_port==0 && fallback_port==0 ($(head -n 1 "$TMP_DIR/m5b-go.log" 2>/dev/null || echo 'exited'))"
            stop_pid "$SPID"
            continue
        else
            record FAIL "M5b (rs): port $P_STATIC did not open"
            stop_pid "$SPID"
            continue
        fi
    fi
    OUT_B="$("$COMPAT_HELPER" -mode static-fb -addr 127.0.0.1 -port "$P_STATIC" 2>&1 || true)"
    if echo "$OUT_B" | grep -q "STATIC_FALLBACK!"; then
        record PASS "M5b ($eng): plain_http_response static fallback"
    else
        if [ "$eng" = "go" ]; then
            record DIFF "M5b (go): plain_http_response ignored when fallback_port==0 (known trojan-go tls/server.go:189 behavior)"
        else
            record FAIL "M5b (rs): plain_http_response failed: $OUT_B"
        fi
    fi
    stop_pid "$SPID"
done

# M5c + M5d: No-SAN cert + IP SNI + cert_pin_sha256 + ACME hot-reload zero-drop on live reverse tunnel
cp "$TMP_DIR/cert1.pem" "$TMP_DIR/live.pem"
cp "$TMP_DIR/key1.pem" "$TMP_DIR/live.key"
"$RS_BIN" -c "$TMP_DIR/m1_prod.yaml" >"$TMP_DIR/m5d-rs.log" 2>&1 &
SPID=$!
wait_port "$P_SRV"
# Check initial leaf SHA-256 == PIN1
GOT_PIN1="$("$COMPAT_HELPER" -mode leaf-pin -addr 127.0.0.1 -port "$P_SRV")"
# Start live reverse tunnel
"$COMPAT_HELPER" -mode rev-hold -addr 127.0.0.1 -port "$P_SRV" -pw "$PW" -rev-port "$P_REV1" -target "127.0.0.1:${P_ECHO}" >"$TMP_DIR/m5d-rev.log" 2>&1 &
RPID=$!
wait_port "$P_REV1"
# Rotate cert on disk atomically
cp "$TMP_DIR/cert2.pem" "$TMP_DIR/live.pem.tmp" && mv "$TMP_DIR/live.pem.tmp" "$TMP_DIR/live.pem"
cp "$TMP_DIR/key2.pem" "$TMP_DIR/live.key.tmp" && mv "$TMP_DIR/live.key.tmp" "$TMP_DIR/live.key"
sleep 1.6
GOT_PIN2="$("$COMPAT_HELPER" -mode leaf-pin -addr 127.0.0.1 -port "$P_SRV")"
# Active reverse tunnel MUST still echo cleanly!
if [ "$GOT_PIN1" = "$PIN1" ] && [ "$GOT_PIN2" = "$PIN2" ] && "$COMPAT_HELPER" -mode rev-echo-only -addr 127.0.0.1 -port "$P_REV1" >/dev/null 2>&1; then
    record PASS "M5d (rs): ACME cert hot-reload zero-drop (pin rotated $PIN1 -> $PIN2 while reverse stayed alive)"
else
    record FAIL "M5d (rs): hot-reload failed (got1=$GOT_PIN1 got2=$GOT_PIN2)"
fi
# M5g: SIGTERM graceful shutdown releases bound port
kill -TERM "$SPID"
wait "$SPID" >/dev/null 2>&1 || true
wait_port_gone "$P_REV1" && wait_port_gone "$P_SRV" \
    && record PASS "M5g (rs): SIGTERM graceful shutdown releases listener + reverse ports" \
    || record FAIL "M5g (rs): SIGTERM did not release ports"
stop_pid "$RPID"

# M5c: No-SAN self-signed cert + IP SNI + cert_pin_sha256 (client verify:false + pin)
cat > "$TMP_DIR/m5_nosan.yaml" <<EOF
run-type: server
local-addr: 127.0.0.1
local-port: $P_NOSAN
log-level: 0
password: ["$PW"]
ssl:
  cert: $TMP_DIR/nosan.pem
  key: $TMP_DIR/nosan.key
reverse:
  enabled: true
  users: [{ password: "$PW", allow-ports: ["$P_REV1"], max-listeners: 1 }]
EOF
NOSAN_PIN="$(openssl x509 -in "$TMP_DIR/nosan.pem" -outform DER | openssl dgst -sha256 | awk '{print $NF}')"
"$RS_BIN" -c "$TMP_DIR/m5_nosan.yaml" >"$TMP_DIR/m5c-rs.log" 2>&1 &
SPID=$!
wait_port "$P_NOSAN"
cat > "$TMP_DIR/rs-cli-pin.yaml" <<EOF
run-type: client
remote-addr: 127.0.0.1
remote-port: $P_NOSAN
password: ["$PW"]
ssl:
  sni: 127.0.0.1
  verify: false
  cert-pin-sha256: "$NOSAN_PIN"
reverse:
  enabled: true
  forwards: [{ remote-port: $P_REV1, target: "127.0.0.1:$P_ECHO" }]
EOF
"$RS_BIN" -c "$TMP_DIR/rs-cli-pin.yaml" >"$TMP_DIR/m5c-cli.log" 2>&1 &
CPID=$!
wait_port "$P_REV1" \
    && "$COMPAT_HELPER" -mode rev-echo-only -addr 127.0.0.1 -port "$P_REV1" >/dev/null \
    && record PASS "M5c (rs): no-SAN self-signed + IP SNI + cert_pin_sha256 match" \
    || record FAIL "M5c (rs): no-SAN/IP-SNI/pin failed"
stop_pid "$CPID"; stop_pid "$SPID"

# M5e: IP quota enforcement (ip-limit: 1 on trojan-rs, testing 2 conns from 127.0.0.1, close 1 -> reject 127.0.0.2 -> close 2 -> admit 127.0.0.2)
cat > "$TMP_DIR/m5_quota.yaml" <<EOF
run-type: server
local-addr: 127.0.0.1
local-port: $P_SRV
ip-limit: 1
log-level: 0
password: ["$PW"]
ssl:
  cert: $TMP_DIR/cert1.pem
  key: $TMP_DIR/key1.pem
EOF
"$RS_BIN" -c "$TMP_DIR/m5_quota.yaml" >"$TMP_DIR/m5e-rs.log" 2>&1 &
SPID=$!
wait_port "$P_SRV"
"$COMPAT_HELPER" -mode ip-quota -addr 127.0.0.1 -port "$P_SRV" -hash "$FULL_HASH" -target "127.0.0.1:${P_ECHO}" >/dev/null \
    && record PASS "M5e (rs): ip-limit=1 (2 conns same IP, close 1 still blocks 2nd IP, close 2 admits)" \
    || record FAIL "M5e (rs): ip-limit=1 failed"
stop_pid "$SPID"

# M5f: Log security audit across all Rust debug/info logs
LEAKS=0
for lf in "$TMP_DIR"/m*-rs.log; do
    [ -f "$lf" ] || continue
    if grep -qF "$FULL_HASH" "$lf" || grep -qF "$FULL_HASH2" "$lf" || grep -qF "$PW" "$lf" || grep -qF "$PW2" "$lf"; then
        echo "FAIL: secret leaked in $lf" >&2
        LEAKS=$((LEAKS + 1))
    fi
done
[ "$LEAKS" -eq 0 ] \
    && record PASS "M5f (rs): log audit clean across all runs incl. log-level:0 (0 full 56B hash, 0 plaintext pw)" \
    || record FAIL "M5f (rs): $LEAKS log file(s) leaked secrets"

echo ""
echo "================================================================================"
echo "SUMMARY: PASS=$PASS_CNT DIFF=$DIFF_CNT FAIL=$FAIL_CNT"
echo "================================================================================"
[ "$FAIL_CNT" -eq 0 ]
}

if [ -n "$REPORT_FILE" ]; then
    run_all > >(tee "$REPORT_FILE") 2>&1
    RC=$?
    cleanup
    exit "$RC"
else
    run_all
fi
