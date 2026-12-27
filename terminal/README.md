# CNET Terminal Explorer (`cnet_terminal`)

Interactive terminal application built on CNET's shared `backend/` codecs (`cnet_cbor`, `cnet_sig`, `cnet_status`) and `devices/macos/backend/libcnet` client library to:

1. **Discover** the local `cnetd` host daemon and all connected devices (`peers`).
2. **Inspect capabilities & live values** exported by each peer (`abilities`, allowed instances, operation signatures, attributes, events, and live read-only values such as `gpio/<pin>.read`, `wifi.status`, `wifi.rssi`, and `core.info`).
3. **Change values / invoke operations** interactively with guided parameter prompts (or one-line `set` / `get` commands) and immediately refresh the readback state.

---

## Build

Built automatically with the root `FULL` profile CMake builds (e.g. `build/macos` or `build/wp04_full`):

```sh
cmake -S . -B build/macos -G Ninja -DCNET_PROFILE=FULL -DCNET_SANITIZE=ON -DCNET_BUILD_TESTS=ON
cmake --build build/macos --target cnet_terminal
```

Or standalone directly from `terminal/`:

```sh
cmake -S terminal -B terminal/build -G Ninja
cmake --build terminal/build
```

---

## Usage

Start the macOS daemon (`cnetd`) if not already running:

```sh
./build/macos/cnetd --config build/macos/run/cnetd.ini --foreground
```

Run `cnet_terminal`:

```sh
./build/macos/cnet_terminal
# or specify a socket / jump straight to a peer:
./build/macos/cnet_terminal --sock build/macos/run/cnetd.sock --peer esp32-d9c4
```

### Interactive Walkthrough

- At `cnet>`, connected devices are listed (`[1] esp32-d9c4 ...`). Enter `1` (or `use esp32-d9c4`) to open that device.
- At `cnet(esp32-d9c4)>`, all device capabilities (`cnet.core`, `cnet.gpio`, `cnet.wifi`, `cnet.bluetooth`, etc.) and probed live values are displayed.
  - Enter `#` (e.g. `3` for `cnet.gpio`) or ability name (`gpio`) to inspect operations.
  - Or change a value directly with `set gpio/2 write level=1` or `set gpio/2 toggle`.
- At `cnet(esp32-d9c4:cnet.gpio)>`, enter an operation `#` or name (e.g. `1` or `write`) to get guided prompts for instance + typed parameters (`level (u8, required): `, `hold_ms (u32, optional): `), apply the change, and see the updated readback level immediately.
