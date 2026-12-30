#!/bin/sh
set -eu

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$REPO_ROOT"

# Allow Xcode toolchain inside environments without /var/db/xcode_select_link access.
if ! cc --version >/dev/null 2>&1; then
    if [ -d "/Applications/Xcode.app/Contents/Developer" ]; then
        export DEVELOPER_DIR="/Applications/Xcode.app/Contents/Developer"
    fi
fi

sh daemon/tools/check_headers.sh

for prof in FULL LITE; do
    build_dir="build/ci_${prof}"
    echo "=== Configuring ${prof} (ASan+UBSan) ==="
    cmake -S . -B "${build_dir}" -G Ninja \
        -DCNET_PROFILE="${prof}" \
        -DCNET_SANITIZE=ON \
        -DCNET_BUILD_TESTS=ON
    cmake --build "${build_dir}" -j
    ctest --test-dir "${build_dir}" --output-on-failure
done

echo "=== Configuring FULL (TSan) ==="
cmake -S . -B build/ci_TSAN -G Ninja \
    -DCNET_PROFILE=FULL \
    -DCNET_SANITIZE=ON \
    -DCNET_TSAN=ON \
    -DCNET_BUILD_TESTS=ON
cmake --build build/ci_TSAN -j
ctest --test-dir build/ci_TSAN --output-on-failure

echo "=== Building standalone daemon/backend (FULL & LITE) ==="
for prof in FULL LITE; do
    bk_tmp="$(mktemp -d "${TMPDIR:-/tmp}/cnet_ci_backend_${prof}.XXXXXX")"
    trap 'rm -rf "$bk_tmp"' EXIT
    cmake -S daemon/backend -B "${bk_tmp}" -G Ninja -DCNET_PROFILE="${prof}"
    cmake --build "${bk_tmp}" -j
    rm -rf "${bk_tmp}"
    trap - EXIT
done

echo "=== Building standalone application/terminal ==="
term_tmp="$(mktemp -d "${TMPDIR:-/tmp}/cnet_ci_term.XXXXXX")"
trap 'rm -rf "$term_tmp"' EXIT
cmake -S application/terminal -B "${term_tmp}" -G Ninja
cmake --build "${term_tmp}" -j
rm -rf "${term_tmp}"
trap - EXIT

echo "=== ESP32 firmware check (optional) ==="
if ! command -v idf.py >/dev/null 2>&1 && [ -f "$HOME/SDK/esp/export.sh" ]; then
    # shellcheck disable=SC1091
    . "$HOME/SDK/esp/export.sh" >/dev/null
fi
if command -v idf.py >/dev/null 2>&1; then
    (cd daemon/devices/esp32/examples/cnet_node && idf.py build)
else
    echo "idf.py not found; skipping ESP32 firmware build"
fi
