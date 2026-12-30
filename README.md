# CNET Monorepo

Single repository containing the CNET backbone daemon, platform plugins/firmware, vendored dependencies, tests, and end-user applications.

## Layout

- `daemon/` — Core C11 protocol backbone (`backend/`), platform targets (`devices/macos/`, `devices/esp32/`, `devices/shared/`), vendored dependencies (`third_party/`: `mbedtls`, `unity`, `espressif__mdns`), specs (`docs/`), tests (`test/`), tooling (`tools/`), and CI (`scripts/ci.sh`). See [daemon/README.md](daemon/README.md).
- `application/` — End-user applications built on CNET:
  - `application/terminal/` — Universal schema-driven interactive terminal (`cnet_terminal`). See [application/terminal/README.md](application/terminal/README.md).

## Build & Verify

From the repository root:

```sh
# FULL profile (daemon, plugins, CLI, cnet_terminal, tests)
cmake -S . -B build/macos -G Ninja -DCNET_PROFILE=FULL -DCNET_SANITIZE=OFF -DCNET_BUILD_TESTS=ON
cmake --build build/macos -j
ctest --test-dir build/macos --output-on-failure

# Unified CI (headers + vectors, FULL, LITE, TSan, standalone terminal, optional ESP32)
sh daemon/scripts/ci.sh
```

Individual subprojects also remain buildable standalone:
- `cmake -S daemon/backend -B build/backend -DCNET_PROFILE=FULL` (or `LITE`)
- `cmake -S daemon -B build/daemon ...`
- `cmake -S application/terminal -B build/terminal`
- `cd daemon/devices/esp32/examples/cnet_node && idf.py build` (fully offline — `espressif__mdns` 1.16.1 is vendored in `daemon/third_party/espressif__mdns`)
