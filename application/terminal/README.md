# CNET Universal Terminal (`cnet_terminal`)

Schema-driven interactive terminal application built on CNET's shared `backend/` codecs (`cnet_cbor`, `cnet_sig`, `cnet_status`) and `libcnet` client library. It is **not hardcoded to any single device or plugin**: every device, capability, instance range, operation parameter type, return type, attribute, and event is discovered dynamically at runtime from the peer's exchanged CNET descriptors (`OFFER` / `UPDATE`).

1. **Discover** the local `cnetd` host daemon and all connected CNET devices (`peers`, any platform/profile).
2. **Inspect capabilities & live values** exported by each peer (`abilities`, arbitrary instances, op/event schemas, static attributes, and automatic live readback for parameterless read/status ops).
3. **Change values / invoke operations** with typed guided prompts (`u8..u64`, `i8..i64`, `f32`/`f64`, `bool`, `str`, `bytes`, `enum(...)`, optional `?`) or one-line `set` / `get` / `watch` commands, and automatically preserve/update selections across live plugin changes.

---

## Build & Global Install

Build via the monorepo root `FULL` CMake build (or standalone with `-S application/terminal`):

```sh
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer cmake -S . -B build/macos -G Ninja -DCNET_PROFILE=FULL -DCNET_SANITIZE=ON -DCNET_BUILD_TESTS=ON
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer cmake --build build/macos --target cnet_terminal
cmake --install build/macos --prefix "$HOME/.local"
```

*(Ensure `~/.local/bin` is on your `PATH`, or use `/usr/local` as `--prefix` to run `cnet_terminal` globally from anywhere.)*

---

## Global Usage

`cnet_terminal` resolves the daemon control socket automatically from:
`--sock <path>` → `$CNET_SOCK` → active workspace dev sockets → `$XDG_RUNTIME_DIR/cnetd.sock` → `$HOME/.cnet/cnetd.sock` → `/tmp/cnetd.sock`.

```sh
cnet_terminal
# or target any daemon socket / jump directly to a peer:
cnet_terminal --sock /path/to/cnetd.sock --peer my-device
```

### Universal Interaction

- At `cnet>`, connected peers (`esp32`, `macOS`, `Linux`, sensors, etc.) are listed. Enter `#` or device name (`use <peer>`).
- At `cnet(<peer>)>`, **Capabilities** are listed dynamically showing each capability name, 4-byte version (`vX.Y.Z.W`), and description (`insts` switches to an Instances-first view at any time). Enter `#` or capability name.
- If a capability has multiple bound instances, `cnet(<peer>:<capability>)>` lists only those instances to pick from (`#`, `#<id>`, or name); singleton capabilities enter the operations loop directly.
- At `cnet(<peer>:<capability>/#<id>)>`, the terminal stays pinned in an interactive **Operations Loop** for that `(capability, instance)`: pick an op `#` or name for typed prompts generated straight from `args_sig`, inspect refreshed live values automatically, switch instance with `inst <#id>`, or use `b` to go back.
