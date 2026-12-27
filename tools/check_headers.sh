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
python3 tools/gen_vectors.py | cmp - test/golden/vectors.txt && echo "golden vectors up to date"
