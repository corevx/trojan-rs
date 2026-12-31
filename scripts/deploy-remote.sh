#!/usr/bin/env bash
# Atomic Docker image deploy & auto-rollback for remote trojan-rs nodes (e.g. bwg, fiber).
# Always uploads both the image tarball (+ SHA-256) and a self-contained remote cutover
# script to the target host, then executes the cutover remotely so rollback still runs
# even if the SSH session drops mid-restart.
set -euo pipefail

CONTAINER_NAME="${CONTAINER_NAME:-trojan-rs}"
HEALTH_PORT="${HEALTH_PORT:-443}"
HEALTH_MODE="${HEALTH_MODE:-tcp}" # tcp | http
HEALTH_PATH="${HEALTH_PATH:-/}"
SOAK_SEC="${SOAK_SEC:-20}"
IMAGE_TAG="${IMAGE_TAG:-}"
IMAGE_TAR="${IMAGE_TAR:-}"
HOSTS=()
DRY_RUN=0
BUILD_AMD64=0
CARGO_FEATURES="${CARGO_FEATURES:-}"
USE_IMAGE_USER=0

usage() {
    cat <<'EOF'
Usage:
  scripts/deploy-remote.sh --image-tag <tag> (--image-tar <path> | --build-amd64) [options] <host> [host...]

Options:
  --image-tag <tag>       Target Docker image tag (e.g. trojan-rs:v3-84a39cb)
  --image-tar <path>      Pre-built linux/amd64 image tarball (.tar or .tar.gz)
  --build-amd64           Build linux/amd64 image locally via docker buildx & export tarball
  --features <flags>      Extra CARGO_FEATURES when using --build-amd64 (e.g. "--features plugins")
  --container <name>      Container name on remote hosts (default: trojan-rs)
  --port <port>           Local healthcheck port (default: 443)
  --health-mode <mode>    Healthcheck mode: tcp or http (default: tcp)
  --health-path <path>    HTTP probe path when --health-mode=http (default: /)
  --soak-sec <sec>        Healthcheck soak window in seconds (default: 20)
  --use-image-user        Do not inject --user 0:0 when the old container has no explicit User
  --dry-run               Inspect remote hosts and print plan without changing containers
  -h, --help              Show this help message

Example:
  scripts/deploy-remote.sh --image-tag trojan-rs:v3-84a39cb --build-amd64 bwg fiber
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --image-tag) IMAGE_TAG="$2"; shift 2 ;;
        --image-tar) IMAGE_TAR="$2"; shift 2 ;;
        --build-amd64) BUILD_AMD64=1; shift ;;
        --features) CARGO_FEATURES="$2"; shift 2 ;;
        --container) CONTAINER_NAME="$2"; shift 2 ;;
        --port) HEALTH_PORT="$2"; shift 2 ;;
        --health-mode) HEALTH_MODE="$2"; shift 2 ;;
        --health-path) HEALTH_PATH="$2"; shift 2 ;;
        --soak-sec) SOAK_SEC="$2"; shift 2 ;;
        --use-image-user) USE_IMAGE_USER=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        -*) echo "ERROR: unknown option: $1" >&2; usage >&2; exit 2 ;;
        *) HOSTS+=("$1"); shift ;;
    esac
done

if [ "${#HOSTS[@]}" -eq 0 ]; then
    echo "ERROR: at least one SSH host is required" >&2
    usage >&2
    exit 2
fi

if [ -z "$IMAGE_TAG" ] && [ "$DRY_RUN" -eq 0 ]; then
    echo "ERROR: --image-tag is required" >&2
    exit 2
fi

if [ "$DRY_RUN" -eq 0 ] && [ "$BUILD_AMD64" -eq 0 ] && [ -z "$IMAGE_TAR" ]; then
    echo "ERROR: specify either --image-tar <path> or --build-amd64" >&2
    exit 2
fi

TMP_LOCAL="$(mktemp -d /tmp/trojan-deploy-local.XXXXXX)"
cleanup_local() {
    rm -rf "$TMP_LOCAL"
}
trap cleanup_local EXIT

if [ "$DRY_RUN" -eq 0 ] && [ "$BUILD_AMD64" -eq 1 ]; then
    IMAGE_TAR="$TMP_LOCAL/image.tar.gz"
    echo "[local] Building linux/amd64 image: $IMAGE_TAG (CARGO_FEATURES='$CARGO_FEATURES')..."
    docker buildx build --platform linux/amd64 \
        --build-arg "CARGO_FEATURES=${CARGO_FEATURES}" \
        -t "$IMAGE_TAG" --load .
    echo "[local] Exporting $IMAGE_TAG -> $IMAGE_TAR..."
    docker save "$IMAGE_TAG" | gzip -1 > "$IMAGE_TAR"
fi

SHA256_VAL=""
if [ "$DRY_RUN" -eq 0 ]; then
    if [ ! -f "$IMAGE_TAR" ]; then
        echo "ERROR: image tarball not found: $IMAGE_TAR" >&2
        exit 1
    fi
    if command -v sha256sum >/dev/null 2>&1; then
        SHA256_VAL="$(sha256sum "$IMAGE_TAR" | awk '{print $1}')"
    else
        SHA256_VAL="$(shasum -a 256 "$IMAGE_TAR" | awk '{print $1}')"
    fi
    echo "[local] Tarball SHA-256: $SHA256_VAL"
fi

# Generate self-contained remote cutover + auto-rollback script.
REMOTE_SCRIPT="$TMP_LOCAL/remote-cutover.sh"
cat > "$REMOTE_SCRIPT" <<'REMOTE_EOF'
#!/usr/bin/env bash
set -euo pipefail

STAGE_DIR="$1"
IMAGE_TAG="$2"
EXPECTED_SHA="$3"
CONTAINER_NAME="$4"
HEALTH_PORT="$5"
SOAK_SEC="$6"
TAR_NAME="$7"
HEALTH_MODE="${8:-tcp}"
HEALTH_PATH="${9:-/}"
USE_IMAGE_USER="${10:-0}"

if docker info >/dev/null 2>&1; then
    DOCKER=(docker)
elif sudo -n docker info >/dev/null 2>&1; then
    DOCKER=(sudo -n docker)
else
    echo "ERROR: cannot access docker daemon on $(hostname)" >&2
    exit 1
fi

TS="$(date +%Y%m%d%H%M%S)"
PREV_CONTAINER="${CONTAINER_NAME}-prev-${TS}"
ROLLBACK_TAG="trojan-rs:rollback-${TS}"
TAR_PATH="${STAGE_DIR}/${TAR_NAME}"
LOG_FILE="${STAGE_DIR}/cutover.log"
CUTOVER_STARTED=0
ROLLBACK_DONE=0

log() {
    printf '[%s] [%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(hostname)" "$*" | tee -a "$LOG_FILE"
}

check_health() {
    local running restarts
    running="$("${DOCKER[@]}" inspect -f '{{.State.Running}}' "$CONTAINER_NAME" 2>/dev/null || echo false)"
    restarts="$("${DOCKER[@]}" inspect -f '{{.RestartCount}}' "$CONTAINER_NAME" 2>/dev/null || echo 999)"
    if [ "$running" != "true" ] || [ "$restarts" != "0" ]; then
        log "healthcheck failed: running=$running restarts=$restarts"
        return 1
    fi
    # Note: Raw TCP connect can false-positive if a dedicated accept thread stays alive
    # while the Tokio runtime stalls. Prefer --health-mode=http (e.g. plugin-metrics /health)
    # or an application-level probe whenever exposed.
    if [ "$HEALTH_MODE" = "http" ] && command -v python3 >/dev/null 2>&1; then
        python3 - "$HEALTH_PORT" "$HEALTH_PATH" <<'PY'
import http.client, sys
port = int(sys.argv[1])
path = sys.argv[2]
conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
try:
    conn.request("GET", path)
    resp = conn.getresponse()
    if resp.status >= 500:
        raise RuntimeError(f"HTTP healthcheck returned {resp.status}")
finally:
    conn.close()
PY
    elif command -v python3 >/dev/null 2>&1; then
        python3 - "$HEALTH_PORT" <<'PY'
import socket, sys
port = int(sys.argv[1])
s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
s.close()
PY
    elif command -v nc >/dev/null 2>&1; then
        nc -z -w 2 127.0.0.1 "$HEALTH_PORT" >/dev/null 2>&1
    else
        ss -tln 2>/dev/null | grep -qE "[:.]${HEALTH_PORT}\b"
    fi
}

rollback() {
    if [ "$CUTOVER_STARTED" -ne 1 ] || [ "$ROLLBACK_DONE" -eq 1 ]; then
        return 0
    fi
    ROLLBACK_DONE=1
    log "ROLLBACK TRIGGERED: capturing failed container logs..."
    "${DOCKER[@]}" logs --tail 40 "$CONTAINER_NAME" >> "$LOG_FILE" 2>&1 || true
    # Persist rollback diagnostics before on_exit cleans up STAGE_DIR.
    local fail_log="/var/log/trojan-rs-cutover-failed-${TS}.log"
    if [ -f "$LOG_FILE" ]; then
        cp -f "$LOG_FILE" "$fail_log" 2>/dev/null || cat "$LOG_FILE" >&2 || true
        log "Saved rollback diagnostics to $fail_log"
    fi
    "${DOCKER[@]}" rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
    if "${DOCKER[@]}" inspect "$PREV_CONTAINER" >/dev/null 2>&1; then
        "${DOCKER[@]}" rename "$PREV_CONTAINER" "$CONTAINER_NAME"
        "${DOCKER[@]}" start "$CONTAINER_NAME" >/dev/null
        sleep 2
        if check_health; then
            log "ROLLBACK SUCCEEDED: restored previous container ($PREV_CONTAINER)"
        else
            log "ROLLBACK WARNING: previous container started but healthcheck failed!"
        fi
    else
        log "ROLLBACK ERROR: backup container $PREV_CONTAINER not found!"
    fi
}

on_exit() {
    local rc=$?
    if [ "$rc" -ne 0 ]; then
        rollback
        if [ -f "$LOG_FILE" ]; then
            cat "$LOG_FILE" >&2 || true
        fi
    fi
    rm -rf "$STAGE_DIR"
}
trap '' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
trap on_exit EXIT

log "Verifying uploaded image checksum..."
ACTUAL_SHA="$(sha256sum "$TAR_PATH" | awk '{print $1}')"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    log "ERROR: checksum mismatch expected=$EXPECTED_SHA actual=$ACTUAL_SHA"
    exit 1
fi

if ! "${DOCKER[@]}" inspect "$CONTAINER_NAME" >/dev/null 2>&1; then
    log "ERROR: existing container $CONTAINER_NAME not found"
    exit 1
fi

PREV_IMAGE="$("${DOCKER[@]}" inspect -f '{{.Config.Image}}' "$CONTAINER_NAME")"
log "Current container image: $PREV_IMAGE"
"${DOCKER[@]}" tag "$PREV_IMAGE" "$ROLLBACK_TAG"
log "Tagged rollback image: $ROLLBACK_TAG"

# Capture container runtime spec (network, restart, mounts, cmd) as JSON via python3
# or bash without leaking config file contents.
RUN_ARGS_FILE="${STAGE_DIR}/run_args.txt"
INSPECT_JSON="${STAGE_DIR}/inspect.json"
"${DOCKER[@]}" inspect "$CONTAINER_NAME" > "$INSPECT_JSON"
python3 - "$RUN_ARGS_FILE" "$INSPECT_JSON" "$USE_IMAGE_USER" <<'PY'
import json, sys
out_path, in_path = sys.argv[1], sys.argv[2]
use_image_user = (sys.argv[3] if len(sys.argv) > 3 else "0") == "1"
with open(in_path, "r") as f:
    data = json.load(f)[0]
hc = data.get("HostConfig") or {}
cfg = data.get("Config") or {}
args = []
net_mode = hc.get("NetworkMode") or ""
if net_mode:
    args += ["--network", net_mode]
# Preserve the effective runtime user from the previous container unless --use-image-user is set.
prev_user = (cfg.get("User") or "").strip()
if prev_user:
    args += ["--user", prev_user]
elif not use_image_user:
    args += ["--user", "0:0"]
restart = (hc.get("RestartPolicy") or {}).get("Name") or ""
if restart and restart != "no":
    max_retry = (hc.get("RestartPolicy") or {}).get("MaximumRetryCount") or 0
    if restart == "on-failure" and max_retry:
        args += ["--restart", f"{restart}:{max_retry}"]
    else:
        args += ["--restart", restart]
if hc.get("Init"):
    args.append("--init")
for cap in hc.get("CapAdd") or []:
    args += ["--cap-add", cap]
for opt in hc.get("SecurityOpt") or []:
    args += ["--security-opt", opt]
for ulim in hc.get("Ulimits") or []:
    name = ulim.get("Name") or ""
    soft = ulim.get("Soft")
    hard = ulim.get("Hard")
    if name and soft is not None and hard is not None:
        args += ["--ulimit", f"{name}={soft}:{hard}"]
log_cfg = hc.get("LogConfig") or {}
log_type = log_cfg.get("Type") or ""
if log_type:
    args += ["--log-driver", log_type]
    for lk, lv in (log_cfg.get("Config") or {}).items():
        args += ["--log-opt", f"{lk}={lv}"]
for env_entry in cfg.get("Env") or []:
    args += ["-e", env_entry]
for lk, lv in (cfg.get("Labels") or {}).items():
    args += ["--label", f"{lk}={lv}"]
entrypoint = cfg.get("Entrypoint")
extra_cmd = []
if isinstance(entrypoint, list) and entrypoint:
    # Docker's --entrypoint accepts only argv[0]; prepend entrypoint[1:] before Cmd
    # so multi-element entrypoints (e.g. ["/usr/bin/tini", "--", "/usr/local/bin/trojan-rs"])
    # are preserved verbatim.
    args += ["--entrypoint", entrypoint[0]]
    extra_cmd = entrypoint[1:]
for m in data.get("Mounts") or []:
    mtype = m.get("Type")
    dst = m.get("Destination") or ""
    mode = "rw" if m.get("RW", True) else "ro"
    if mtype == "bind":
        src = m["Source"]
        args += ["-v", f"{src}:{dst}:{mode}"]
    elif mtype == "volume":
        src = m.get("Name") or m.get("Source") or ""
        if src and dst:
            args += ["-v", f"{src}:{dst}:{mode}"]
    elif mtype == "tmpfs" and dst:
        args += ["--tmpfs", dst]
# For non-host networking, preserve published ports.
if net_mode != "host":
    pb = hc.get("PortBindings") or {}
    for cport, binds in pb.items():
        if not binds:
            continue
        for b in binds:
            hip = b.get("HostIp") or ""
            hp = b.get("HostPort") or ""
            if hip:
                args += ["-p", f"{hip}:{hp}:{cport}"]
            elif hp:
                args += ["-p", f"{hp}:{cport}"]
for k in [*extra_cmd, *(cfg.get("Cmd") or [])]:
    args.append(f"CMD::{k}")
with open(out_path, "wb") as f:
    for a in args:
        f.write(a.encode("utf-8") + b"\0")
PY

DOCKER_RUN_FLAGS=()
DOCKER_CMD_ARGS=()
while IFS= read -r -d '' line; do
    case "$line" in
        CMD::*) DOCKER_CMD_ARGS+=("${line#CMD::}") ;;
        *) DOCKER_RUN_FLAGS+=("$line") ;;
    esac
done < "$RUN_ARGS_FILE"

log "Loading new image: $IMAGE_TAG..."
case "$TAR_PATH" in
    *.gz) gzip -dc "$TAR_PATH" | "${DOCKER[@]}" load >/dev/null ;;
    *) "${DOCKER[@]}" load -i "$TAR_PATH" >/dev/null ;;
esac

if ! "${DOCKER[@]}" image inspect "$IMAGE_TAG" >/dev/null 2>&1; then
    log "ERROR: loaded image tag not found: $IMAGE_TAG"
    exit 1
fi

log "Starting atomic cutover: $CONTAINER_NAME -> $PREV_CONTAINER"
CUTOVER_STARTED=1
"${DOCKER[@]}" stop -t 10 "$CONTAINER_NAME" >/dev/null
"${DOCKER[@]}" rename "$CONTAINER_NAME" "$PREV_CONTAINER"

"${DOCKER[@]}" run -d --name "$CONTAINER_NAME" \
    "${DOCKER_RUN_FLAGS[@]}" \
    "$IMAGE_TAG" \
    "${DOCKER_CMD_ARGS[@]}" >/dev/null

log "Running healthcheck soak window (${SOAK_SEC}s on port $HEALTH_PORT)..."
deadline=$(( $(date +%s) + SOAK_SEC ))
sleep 2
while true; do
    check_health
    now=$(date +%s)
    if [ "$now" -ge "$deadline" ]; then
        break
    fi
    sleep 2
done

log "Healthcheck passed for full ${SOAK_SEC}s soak window; removing backup container $PREV_CONTAINER"
"${DOCKER[@]}" rm -f "$PREV_CONTAINER" >/dev/null 2>&1 || true
log "DEPLOY_OK image=$IMAGE_TAG rollback_tag=$ROLLBACK_TAG"
REMOTE_EOF
chmod +x "$REMOTE_SCRIPT"

for host in "${HOSTS[@]}"; do
    echo "============================================================"
    echo "Target host: $host"
    echo "============================================================"
    if [ "$DRY_RUN" -eq 1 ]; then
        ssh -o BatchMode=yes -o ConnectTimeout=10 "$host" bash -s -- "$CONTAINER_NAME" "$HEALTH_PORT" "$IMAGE_TAG" <<'DRY_EOF'
CONTAINER_NAME="$1"
HEALTH_PORT="$2"
IMAGE_TAG="$3"
if docker info >/dev/null 2>&1; then
    DOCKER=(docker)
elif sudo -n docker info >/dev/null 2>&1; then
    DOCKER=(sudo -n docker)
else
    echo "DRY_RUN ERROR: cannot access docker daemon on $(hostname)" >&2
    exit 1
fi
echo "host=$(hostname) arch=$(uname -m) docker=${DOCKER[*]}"
"${DOCKER[@]}" inspect "$CONTAINER_NAME" --format "current_image={{.Config.Image}} net={{.HostConfig.NetworkMode}} restart={{.HostConfig.RestartPolicy.Name}} cmd={{.Config.Cmd}}"
echo "plan: upload image tarball + remote-cutover.sh -> verify SHA-256 -> stop/rename old -> start ${IMAGE_TAG:-<tag>} -> soak port $HEALTH_PORT -> auto-rollback on any error"
DRY_EOF
        continue
    fi

    TAR_NAME="$(basename "$IMAGE_TAR")"
    REMOTE_STAGE="/tmp/trojan-rs-deploy-$(date +%Y%m%d%H%M%S)-$$"
    Q_STAGE=$(printf '%q' "$REMOTE_STAGE")
    Q_SCRIPT=$(printf '%q' "${REMOTE_STAGE}/remote-cutover.sh")
    Q_LOG=$(printf '%q' "${REMOTE_STAGE}/stdout.log")
    Q_PID=$(printf '%q' "${REMOTE_STAGE}/pid")
    Q_CONTAINER=$(printf '%q' "$CONTAINER_NAME")
    REMOTE_CUTOVER_ARGS=$(printf '%q ' \
        "${REMOTE_STAGE}/remote-cutover.sh" \
        "$REMOTE_STAGE" \
        "$IMAGE_TAG" \
        "$SHA256_VAL" \
        "$CONTAINER_NAME" \
        "$HEALTH_PORT" \
        "$SOAK_SEC" \
        "$TAR_NAME" \
        "$HEALTH_MODE" \
        "$HEALTH_PATH" \
        "$USE_IMAGE_USER")
    echo "[$host] Creating staging dir $REMOTE_STAGE..."
    ssh -o BatchMode=yes -o ConnectTimeout=10 "$host" "mkdir -p ${Q_STAGE} && chmod 700 ${Q_STAGE}"
    echo "[$host] Uploading $TAR_NAME and remote-cutover.sh..."
    scp -q -o BatchMode=yes "$IMAGE_TAR" "$REMOTE_SCRIPT" "${host}:${REMOTE_STAGE}/"
    echo "[$host] Executing remote cutover with automatic rollback (SIGHUP-safe)..."
    ssh -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=10 "$host" \
        "chmod +x ${Q_SCRIPT} && (nohup setsid ${REMOTE_CUTOVER_ARGS}</dev/null >${Q_LOG} 2>&1 & echo \$! > ${Q_PID}) && while kill -0 \$(cat ${Q_PID}) 2>/dev/null; do sleep 1; done && cat ${Q_LOG} 2>/dev/null || true" || true
    # Wait up to SOAK_SEC + 30s in case SSH dropped mid-restart while remote script finished cutover/rollback.
    echo "[$host] Verifying final remote container state..."
    WAIT_TIMEOUT=$((SOAK_SEC + 30))
    WAIT_DEADLINE=$(( $(date +%s) + WAIT_TIMEOUT ))
    STAGE_DONE=0
    while true; do
        if ssh -o BatchMode=yes -o ConnectTimeout=5 "$host" "test ! -d ${Q_STAGE}" >/dev/null 2>&1; then
            STAGE_DONE=1
            break
        fi
        if [ "$(date +%s)" -ge "$WAIT_DEADLINE" ]; then
            break
        fi
        sleep 2
    done
    if [ "$STAGE_DONE" -ne 1 ]; then
        echo "[$host] FAILED: remote staging dir $REMOTE_STAGE still present after ${WAIT_TIMEOUT}s" >&2
        exit 1
    fi
    FINAL_STATE="$(ssh -o BatchMode=yes -o ConnectTimeout=10 "$host" "if docker info >/dev/null 2>&1; then D=docker; else D='sudo -n docker'; fi; \$D inspect -f '{{.Config.Image}} {{.State.Running}} {{.RestartCount}}' ${Q_CONTAINER}" 2>/dev/null || echo "UNKNOWN")"
    echo "[$host] Final state: $FINAL_STATE"
    case "$FINAL_STATE" in
        "${IMAGE_TAG} true 0")
            echo "[$host] SUCCESS: $CONTAINER_NAME is running $IMAGE_TAG cleanly!"
            ;;
        *)
            echo "[$host] FAILED: expected '${IMAGE_TAG} true 0', got '$FINAL_STATE'" >&2
            exit 1
            ;;
    esac
done

echo "ALL TARGETS COMPLETED."
