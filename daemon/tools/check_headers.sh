#!/bin/sh
# Compiles every spec header in both profiles with the strict warning set required by SDS section 3.
set -e
cd "$(dirname "$0")/.."
for prof in LITE FULL; do
  for stat in "" "-DCNET_BUILD_STATIC"; do
    gcc -std=c11 -Wall -Wextra -Wpedantic -Wmissing-prototypes -Wconversion -Werror \
        -Ibackend/include/cnet -DCNET_PROFILE_$prof $stat test/header_check.c -o /tmp/cnet_hdr_check
    echo "headers OK: $prof $stat"
  done
done
PY="${PYTHON:-python3}"
if ! "$PY" -c "import cryptography" >/dev/null 2>&1; then
  for cand in "$HOME"/.espressif/python_env/*/bin/python; do
    if [ -x "$cand" ] && "$cand" -c "import cryptography" >/dev/null 2>&1; then
      PY="$cand"
      break
    fi
  done
fi
"$PY" tools/gen_vectors.py | cmp - test/golden/vectors.txt && echo "golden vectors up to date"
