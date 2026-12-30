#!/bin/sh
set -eu

# CNET §13.3 GPIO integration & HIL demonstration script.
# Usage:
#   sh test/integration/demo_gpio.sh [--build-dir DIR] --local
#   sh test/integration/demo_gpio.sh [--build-dir DIR] <peer-name> [pin]

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BUILD_DIR="${REPO_ROOT}/build/wp04_full"
MODE="auto"
PEER=""
PIN="2"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --build-dir)
            BUILD_DIR="$2"
            shift 2
            ;;
        --local)
            MODE="local"
            shift
            ;;
        --help|-h)
            echo "Usage: $0 [--build-dir DIR] [--local | <peer-name> [pin]]"
            exit 0
            ;;
        *)
            if [ -z "$PEER" ]; then
                PEER="$1"
                MODE="remote"
            else
                PIN="$1"
            fi
            shift
            ;;
    esac
done

if [ "$MODE" = "auto" ]; then
    MODE="local"
fi

if [ -x "${BUILD_DIR}/daemon/cnet" ]; then
    CNET_CLI="${BUILD_DIR}/daemon/cnet"
else
    CNET_CLI="${BUILD_DIR}/cnet"
fi
if [ -x "${BUILD_DIR}/daemon/cnetd" ]; then
    CNETD_BIN="${BUILD_DIR}/daemon/cnetd"
else
    CNETD_BIN="${BUILD_DIR}/cnetd"
fi

if [ ! -x "$CNET_CLI" ]; then
    echo "error: CLI binary not found at $CNET_CLI (build FULL profile first)" >&2
    exit 1
fi

run_remote_demo() {
    local_sock_flag=""
    if [ -n "${CNET_SOCK:-}" ]; then
        local_sock_flag="--sock ${CNET_SOCK}"
    fi

    echo "=== Checking peers for ${PEER} ==="
    # shellcheck disable=SC2086
    "$CNET_CLI" $local_sock_flag peers | grep -F "$PEER"

    echo "=== Remote abilities on ${PEER} ==="
    # shellcheck disable=SC2086
    "$CNET_CLI" $local_sock_flag abilities "$PEER"

    echo "=== Calling core.info on ${PEER} ==="
    # shellcheck disable=SC2086
    "$CNET_CLI" $local_sock_flag call "$PEER" core info

    echo "=== Turning GPIO ${PIN} ON ==="
    # shellcheck disable=SC2086
    "$CNET_CLI" $local_sock_flag call "$PEER" "gpio/${PIN}" write level=1
    # shellcheck disable=SC2086
    OUT_ON=$("$CNET_CLI" $local_sock_flag call "$PEER" "gpio/${PIN}" read)
    echo "$OUT_ON"
    echo "$OUT_ON" | grep -F "results=[1]"

    echo "=== Turning GPIO ${PIN} OFF ==="
    # shellcheck disable=SC2086
    "$CNET_CLI" $local_sock_flag call "$PEER" "gpio/${PIN}" write level=0
    # shellcheck disable=SC2086
    OUT_OFF=$("$CNET_CLI" $local_sock_flag call "$PEER" "gpio/${PIN}" read)
    echo "$OUT_OFF"
    echo "$OUT_OFF" | grep -F "results=[0]"

    echo "PASS: GPIO demo completed for peer '${PEER}' pin ${PIN}"
}

if [ "$MODE" = "remote" ]; then
    run_remote_demo
    exit 0
fi

if [ ! -x "$CNETD_BIN" ]; then
    echo "error: cnetd binary not found at $CNETD_BIN" >&2
    exit 1
fi

find_plugin() {
    name="$1"
    for ext in so dylib; do
        for sub in plugins/app plugins/com ""; do
            cand="${BUILD_DIR}${sub:+/$sub}/cnet_${name}.${ext}"
            if [ -f "$cand" ]; then
                echo "$cand"
                return 0
            fi
        done
    done
    return 1
}

GPIO_MOD="$(find_plugin gpio || true)"
FS_MOD="$(find_plugin fs || true)"
if [ -z "$GPIO_MOD" ] || [ -z "$FS_MOD" ]; then
    echo "error: cnet_gpio / cnet_fs plugin modules not found in $BUILD_DIR" >&2
    exit 1
fi

WORK="/tmp/cnet_demo_$$"
PID_A=""
PID_B=""

cleanup() {
    if [ -n "$PID_A" ]; then
        kill "$PID_A" 2>/dev/null || true
        wait "$PID_A" 2>/dev/null || true
    fi
    if [ -n "$PID_B" ]; then
        kill "$PID_B" 2>/dev/null || true
        wait "$PID_B" 2>/dev/null || true
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

mkdir -p "$WORK/plug_a/app" "$WORK/plug_b/app" "$WORK/data_a" "$WORK/data_b" "$WORK/fs_root"
cp "$FS_MOD" "$WORK/plug_a/app/"
cp "$GPIO_MOD" "$WORK/plug_b/app/"
echo "hello-cnet" > "$WORK/fs_root/readme.txt"

PORT_A=17420
PORT_B=17421
if command -v python3 >/dev/null 2>&1; then
    PORTS=$(python3 - <<'PY'
import socket
s1 = socket.socket(); s1.bind(("127.0.0.1", 0))
s2 = socket.socket(); s2.bind(("127.0.0.1", 0))
print(s1.getsockname()[1], s2.getsockname()[1])
s1.close(); s2.close()
PY
    ) || true
    if [ -n "${PORTS:-}" ]; then
        PORT_A=$(echo "$PORTS" | awk '{print $1}')
        PORT_B=$(echo "$PORTS" | awk '{print $2}')
    fi
fi

PSK="000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

cat > "$WORK/a.ini" <<EOF
[node]
name = "mac-ctl"
node_id = "0102030405060708"
plugin_dir = "$WORK/plug_a"
data_dir = "$WORK/data_a"
socket = "$WORK/a.sock"
[security]
auth_mode = "psk"
psk = "$PSK"
[export.default]
abilities = ["cnet.fs:ro", "cnet.wifi"]
[plugins.wifi]
port = "$PORT_A"
mdns = "0"
static_peers = "127.0.0.1:$PORT_B"
[plugins.fs]
roots = "shared=$WORK/fs_root"
EOF

cat > "$WORK/b.ini" <<EOF
[node]
name = "esp-sim"
node_id = "f1f2f3f4f5f6f7f8"
plugin_dir = "$WORK/plug_b"
data_dir = "$WORK/data_b"
socket = "$WORK/b.sock"
[security]
auth_mode = "psk"
psk = "$PSK"
[export.default]
abilities = ["cnet.gpio"]
[plugins.wifi]
port = "$PORT_B"
mdns = "0"
ability = "0"
[plugins.gpio]
allowed = "2,4,5,18-19"
default_level = "0"
EOF

"$CNETD_BIN" --config "$WORK/b.ini" --foreground >"$WORK/b.log" 2>&1 &
PID_B="$!"
"$CNETD_BIN" --config "$WORK/a.ini" --foreground >"$WORK/a.log" 2>&1 &
PID_A="$!"

# Wait for handshake between mac-ctl and esp-sim
WAIT_OK=0
i=0
while [ "$i" -lt 60 ]; do
    if [ -S "$WORK/a.sock" ] && [ -S "$WORK/b.sock" ]; then
        if "$CNET_CLI" --sock "$WORK/a.sock" peers 2>/dev/null | grep -F "esp-sim" >/dev/null 2>&1; then
            WAIT_OK=1
            break
        fi
    fi
    sleep 0.1
    i=$((i + 1))
done

if [ "$WAIT_OK" -ne 1 ]; then
    echo "error: local daemons did not complete handshake" >&2
    cat "$WORK/a.log" >&2 || true
    cat "$WORK/b.log" >&2 || true
    exit 1
fi

export CNET_SOCK="$WORK/a.sock"
PEER="esp-sim"
run_remote_demo

echo "=== Verifying GPIO hold_ms auto-revert ==="
"$CNET_CLI" --sock "$WORK/a.sock" call "$PEER" "gpio/${PIN}" write level=1 hold_ms=150
sleep 0.3
OUT_REV=$("$CNET_CLI" --sock "$WORK/a.sock" call "$PEER" "gpio/${PIN}" read)
echo "$OUT_REV"
echo "$OUT_REV" | grep -F "results=[0]"

echo "=== Verifying :ro export on mac-ctl (esp-sim -> mac-ctl fs) ==="
"$CNET_CLI" --sock "$WORK/b.sock" call mac-ctl fs/0 list path=. start=0
set +e
"$CNET_CLI" --sock "$WORK/b.sock" call mac-ctl fs/0 mkdir path=blocked
RC=$?
set -e
if [ "$RC" -eq 0 ]; then
    echo "error: expected read-only fs export to deny mkdir" >&2
    exit 1
fi
echo "Confirmed :ro export rejected mutating mkdir with exit=$RC"

"$CNET_CLI" --sock "$WORK/a.sock" shutdown
"$CNET_CLI" --sock "$WORK/b.sock" shutdown
wait "$PID_A" 2>/dev/null || true
wait "$PID_B" 2>/dev/null || true
PID_A=""
PID_B=""

echo "PASS: Local CNET two-daemon GPIO & FS integration demo passed"
