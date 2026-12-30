# CNET Monorepo

Single repository containing the CNET protocol core, platform daemons/nodes, communication and app plugins, vendored dependencies, tests, and end-user applications.

## Layout

- `core/` — Platform-independent C11 protocol core, codecs, session/multipath state machine, and deterministic simulation PAL (`pal_sim/`). See [core/README.md](core/README.md).
- `daemon/` — Host daemon and embedded node targets (`macos/`, `esp32/` including `cnet_node/`). See [daemon/README.md](daemon/README.md).
- `plugins/` — Platform plugins split into `com/` and `app/` under `plugins/macos/` and `plugins/esp32/`, plus shared wire helpers under `plugins/shared/`.
- `application/` — End-user applications built on CNET:
  - `application/terminal/` — Universal schema-driven interactive terminal (`cnet_terminal`). See [application/terminal/README.md](application/terminal/README.md).
- `third_party/`, `test/`, `docs/`, `tools/`, `scripts/`, `cmake/` — Vendored dependencies (`mbedtls`, `unity`, `espressif__mdns`), Unity/fuzz/integration/ESP32 tests, protocol specs, scripts, CI, and CMake helpers.

## Build & Verify

From the repository root:

```sh
# FULL profile (daemon, plugins, CLI, cnet_terminal, tests)
cmake -S . -B build/macos -G Ninja -DCNET_PROFILE=FULL -DCNET_SANITIZE=OFF -DCNET_BUILD_TESTS=ON
cmake --build build/macos -j
ctest --test-dir build/macos --output-on-failure

# Unified CI (headers + vectors, FULL, LITE, TSan, standalone core, standalone terminal, optional ESP32)
sh scripts/ci.sh
```

Individual subprojects also remain buildable standalone:
- `cmake -S core -B build/core -DCNET_PROFILE=FULL` (or `LITE`)
- `cmake -S daemon -B build/daemon ...`
- `cmake -S application/terminal -B build/terminal`
- `cd daemon/esp32/cnet_node && idf.py build` (fully offline — `espressif__mdns` 1.16.1 is vendored in `third_party/espressif__mdns`)
