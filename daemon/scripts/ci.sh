#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

# Allow Xcode toolchain inside environments without /var/db/xcode_select_link access.
if ! cc --version >/dev/null 2>&1; then
    if [ -d "/Applications/Xcode.app/Contents/Developer" ]; then
        export DEVELOPER_DIR="/Applications/Xcode.app/Contents/Developer"
    fi
fi

sh tools/check_headers.sh

for prof in FULL LITE; do
    build_dir="build/ci_${prof}"
    echo "=== Configuring ${prof} (ASan+UBSan) ==="
    cmake -S . -B "${build_dir}" -G Ninja \
        -DCNET_PROFILE="${prof}" \
        -DCNET_SANITIZE=ON \
        -DCNET_BUILD_TESTS=ON
    cmake --build "${build_dir}"
    ctest --test-dir "${build_dir}" --output-on-failure
done
