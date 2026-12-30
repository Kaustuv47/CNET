# CNET — Distributed Device Backbone

CNET is a capability-oriented distributed device backbone written in strict C11 with two build profiles:

- **FULL**: macOS / POSIX host daemon (`cnetd`), dynamic plugin hot-loading (`dlopen`), `libcnet` Unix-socket SDK, `cnet` CLI, descriptor caching, `UPDATE` announcements, and remote ability invocation by name.
- **LITE**: ESP32 / FreeRTOS embedded target (`CNET_PROFILE_LITE`), zero heap allocation in hot paths, static plugin registration, bounded frames (`512` bytes default), and hardware plugins.

> **Protocol & Porting Specification:** See [../docs/PROTOCOL.md](../docs/PROTOCOL.md) for the complete normative wire specification, handshake math, descriptor schemas, signature grammar, daemon control protocol, and device/language porting guide.

---

## Repository Layout

- `../core/` — Common CNET protocol core shared across all platforms:
  - `../core/include/cnet/` — Core C11 headers (`cnet_config.h`, `cnet_status.h`, `cnet_cbor.h`, `cnet_sig.h`, `cnet_abil.h`, `cnet_wire.h`, `cnet_session.h`, `cnet_plugin.h`, `cnet_pal.h`, `cnet_core.h`, `libcnet.h`).
  - `../core/src/` — CBOR codecs, framing, signature parser, fixed block pool, wire codecs, ability tables, crypto (`mbedtls`), timers, core loop, handshake, session state machine, dispatcher, and plugin host.
  - `../core/pal_sim/` — Deterministic virtual-clock simulation PAL and simulated byte link.
- `macos/` — macOS / POSIX host daemon target: POSIX/dlopen PAL (`pal/`), `libcnet` client library (`libcnet/`), `cnetd` control daemon (`cnetd/`), `cnet` CLI (`cnet-cli/`), and `launchd` plist (`packaging/`).
- `ESP32-D0WD-V3/` — ESP32-D0WD-V3 / FreeRTOS target: FreeRTOS ESP-IDF PAL (`pal/pal_esp_idf.c`), `cnet-core` ESP-IDF component (`cnet-core/`), and complete ESP-IDF firmware (`cnet_node/`).
- `../plugins/` — Platform plugins:
  - `../plugins/shared/` — Shared transport framing/protocol headers and helpers (`cnet_ble_proto.h`, `cnet_serial_proto.{c,h}`).
  - `../plugins/macos/` — Standalone macOS plugins split into `com/` (`wifi/`, `serial/`, `bluetooth/`) and `app/` (`fs/`, `gpio/`, `testfix/`).
  - `../plugins/ESP32-D0WD-V3/` — Standalone ESP32-D0WD-V3 plugin ESP-IDF components split into `com/` (`cnet-plugin-wifi/`, `cnet-plugin-serial/`, `cnet-plugin-bluetooth/`) and `app/` (`cnet-plugin-gpio/`, `cnet-plugin-fs/`).
- `../application/` — End-user applications built on CNET:
  - `../application/terminal/` — Interactive controller terminal (`cnet_terminal`) shared across devices (`term_backend.c` + `main.c`) for discovering peers, inspecting abilities/live values, and invoking operations.
- `../tools/` — Header/vector checker (`check_headers.sh`) and golden vector generator (`gen_vectors.py`).
- `../test/` — Unity unit suites, two-core simulation tests (`test/sim/test_safety.c`), golden wire vectors (`test/golden/vectors.txt`), integration demo (`test/integration/demo_gpio.sh`), and libFuzzer targets.

---

## Host Build & Verification

### 1. Check Header Portability & Golden Vectors
```sh
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer sh tools/check_headers.sh
```

### 2. Build & Test Both Profiles (`FULL` and `LITE` with ASan + UBSan)
```sh
cmake -S . -B build/wp04_full -G Ninja -DCNET_PROFILE=FULL -DCNET_SANITIZE=ON -DCNET_BUILD_TESTS=ON
cmake --build build/wp04_full
ctest --test-dir build/wp04_full --output-on-failure

cmake -S . -B build/wp04_lite -G Ninja -DCNET_PROFILE=LITE -DCNET_SANITIZE=ON -DCNET_BUILD_TESTS=ON
cmake --build build/wp04_lite
ctest --test-dir build/wp04_lite --output-on-failure
```
*(Run from the monorepo root, or pass `-S daemon` to build `daemon/` standalone. Run `sh scripts/ci.sh` to execute headers + vectors, FULL, LITE, TSan, standalone `core`, standalone `application/terminal`, and optional ESP32 build.)*

### 3. ThreadSanitizer (TSan) Verification
```sh
cmake -S . -B build/wp08_tsan -G Ninja -DCNET_PROFILE=FULL -DCNET_TSAN=ON -DCNET_BUILD_TESTS=ON
cmake --build build/wp08_tsan
ctest --test-dir build/wp08_tsan -R "pool|pal|host_threads|wifi" --output-on-failure
```

### 4. Fuzzing (`clang` with libFuzzer)
```sh
cmake -S . -B build/fuzz -G Ninja -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/clang_fuzz.cmake -DCNET_PROFILE=FULL -DCNET_BUILD_FUZZ=ON
cmake --build build/fuzz
./build/fuzz/fuzz_cbor -max_total_time=10
./build/fuzz/fuzz_frame_rx -max_total_time=10
./build/fuzz/fuzz_sig_check -max_total_time=10
./build/fuzz/fuzz_wire_dec -max_total_time=10
./build/fuzz/fuzz_session_rx -max_total_time=10
./build/fuzz/fuzz_control -max_total_time=10
```

---

## Daemon (`cnetd`) and CLI (`cnet`)

Create a daemon configuration (default path if `--config` is omitted: `$HOME/.cnet/config.toml` INI format):

```ini
[node]
name = "mac-host"
# node_id = "0102030405060708"
plugin_dir = "~/.cnet/plugins"
data_dir = "~/.cnet/data"
socket = "~/.cnet/cnetd.sock"

[security]
auth_mode = "psk"   # "psk", "none", or "psk+none"
psk = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

[export.default]
abilities = ["cnet.fs:ro", "cnet.wifi"]

[export.peer."esp32-a1b2"]
abilities = ["*"]

[plugins.wifi]
port = "7420"
mdns = "1"
# static_peers = "192.168.1.50:7420"

[plugins.serial]
# Connect purely over USB-UART without Wi-Fi/BLE:
port = "/dev/cu.usbserial-0001"
baud = "115200"
role = "initiator"

[plugins.fs]
roots = "shared=/tmp/cnet_shared"
```

Start the daemon:
```sh
./build/wp04_full/daemon/cnetd --config /path/to/config.ini --foreground
```

A macOS `launchd` service definition is included at `daemon/macos/packaging/com.cnet.daemon.plist`.

CLI commands:
```sh
./build/wp04_full/daemon/cnet status
./build/wp04_full/daemon/cnet peers
./build/wp04_full/daemon/cnet abilities esp32-a1b2
./build/wp04_full/daemon/cnet instances esp32-a1b2
./build/wp04_full/daemon/cnet describe esp32-a1b2 cnet.gpio
./build/wp04_full/daemon/cnet call esp32-a1b2 gpio/2 write level=1 hold_ms=500
./build/wp04_full/daemon/cnet call esp32-a1b2 gpio/2 read
./build/wp04_full/daemon/cnet watch esp32-a1b2 gpio/2 event=edge
./build/wp04_full/daemon/cnet plugins
./build/wp04_full/daemon/cnet shutdown
```

---

## Integration Demo (`demo_gpio.sh`)

Run a self-contained local two-daemon integration demo (GPIO + read-only FS export):
```sh
sh test/integration/demo_gpio.sh --build-dir build/wp04_full --local
```

Or target a discovered peer connected to a running `cnetd`:
```sh
sh test/integration/demo_gpio.sh --build-dir build/wp04_full esp32-a1b2 2
```

---

## ESP32 Firmware (`daemon/ESP32-D0WD-V3/cnet_node`)

With ESP-IDF (`idf.py`) sourced in your environment:
```sh
cd daemon/ESP32-D0WD-V3/cnet_node
idf.py set-target esp32
idf.py menuconfig   # Configure Wi-Fi SSID/password, CNET PSK, GPIO allowed pins, task settings
idf.py build flash monitor
```

Key `menuconfig` menus:
- **CNET Backbone** (`daemon/ESP32-D0WD-V3/cnet-core`): `CNET_NODE_NAME`, `CNET_AUTH_MODE`, `CNET_PSK_HEX`, `CNET_EXPORT_PAIRED`, `CNET_TASK_STACK`, `CNET_TASK_PRIO`, `CNET_MAX_FRAME`.
- **CNET Wi-Fi Plugin** (`plugins/ESP32-D0WD-V3/com/cnet-plugin-wifi`): `CNET_PLUGIN_WIFI`, `CNET_WIFI_SSID`, `CNET_WIFI_PASSWORD`, `CNET_WIFI_PORT`, `CNET_WIFI_STATIC_PEERS`.
- **CNET Serial Plugin** (`plugins/ESP32-D0WD-V3/com/cnet-plugin-serial`): `CNET_PLUGIN_SERIAL`, `CNET_SERIAL_UART_NUM`, `CNET_SERIAL_TX_PIN`, `CNET_SERIAL_RX_PIN`, `CNET_SERIAL_BAUD`, `CNET_SERIAL_ROLE` *(when using `UART0` for serial-only over USB, also disable console UART via `CONFIG_ESP_CONSOLE_NONE=y`)*.
- **CNET GPIO Plugin** (`plugins/ESP32-D0WD-V3/app/cnet-plugin-gpio`): `CNET_PLUGIN_GPIO`, `CNET_GPIO_ALLOWED_PINS`, `CNET_GPIO_DEFAULT_LEVEL`.
- **CNET Filesystem Plugin** (`plugins/ESP32-D0WD-V3/app/cnet-plugin-fs`): `CNET_PLUGIN_FS`, `CNET_FS_PARTITION_LABEL`, `CNET_FS_MOUNT_PATH`, `CNET_FS_ROOT_NAME`, `CNET_FS_MAX_FILES` (mounts the `storage` SPIFFS partition from `partitions.csv`).
- **CNET Bluetooth Plugin** (`plugins/ESP32-D0WD-V3/com/cnet-plugin-bluetooth`): `CNET_PLUGIN_BLUETOOTH`.
