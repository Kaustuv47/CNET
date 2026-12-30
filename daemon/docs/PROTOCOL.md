# CNET Protocol & Device Implementation Specification

**Normative protocol version:** `CNET_PROTO_VERSION = 4` · **Wire header version:** `CNET_WIRE_VERSION = 1` · **Plugin ABI version:** `CNET_ABI_VERSION = 4`

This document is the complete, self-contained specification of the **CNET** distributed device backbone and wire protocol. It is written so that an engineer or LLM can either:

1. **Implement a brand-new CNET device/peer from scratch** in any language (Python, Rust, Go, C++, MicroPython, Arduino, Zephyr, Linux, browser/bridge, etc.) and interoperate byte-for-byte with existing `cnetd` and ESP32 nodes; or
2. **Port the existing C11 CNET core (`backend/`)** to a new OS or microcontroller by writing only a Platform Abstraction Layer (`cnet_pal.h`), a link plugin (`cnet_link_ops`), and ability plugins (`cnet_plugin`).

All byte layouts, constants, cryptographic formulas, CBOR schemas, and state rules below match the authoritative C sources in `backend/` and reference generator in `tools/gen_vectors.py`.

---

## Table of Contents

1. [Architecture & Core Concepts](#1-architecture--core-concepts)
2. [Normative Constants, Limits & Profiles](#2-normative-constants-limits--profiles)
3. [Deterministic CBOR Dialect](#3-deterministic-cbor-dialect)
4. [Discovery, Transport & Connection Roles](#4-discovery-transport--connection-roles)
5. [Wire Frame Format & Stream Reassembly](#5-wire-frame-format--stream-reassembly)
6. [Cryptography, Keys & Frame Encryption](#6-cryptography-keys--frame-encryption)
7. [Handshake & Session State Machine](#7-handshake--session-state-machine)
8. [Capabilities, Instances, Descriptors & Hashing](#8-capabilities-instances-descriptors--hashing)
9. [Argument Signature Grammar (`cnet_sig`)](#9-argument-signature-grammar-cnet_sig)
10. [Runtime Messages (`CALL`, `REPLY`, `EVENT`, `CANCEL`, `PING`/`PONG`, `CLOSE`, `ERROR`)](#10-runtime-messages)
11. [Built-in Core Capability (`cnet.core`, `aid = 0`)](#11-built-in-core-capability-cnetcore-aid--0)
12. [Status & Error Codes](#12-status--error-codes)
13. [Host Daemon Unix Control Protocol (`cnetd` / `libcnet`)](#13-host-daemon-unix-control-protocol-cnetd--libcnet)
14. [Porting CNET to a New Device or Language](#14-porting-cnet-to-a-new-device-or-language)
15. [Golden Test Vectors & Verification](#15-golden-test-vectors--verification)

---

## 1. Architecture & Core Concepts

CNET models every device on the network as a symmetric **node** (not strictly client/server after handshake): either side can export capabilities to the other and call operations or subscribe to events on the other.

- **Node (`name`, `node_id`):** Identified by an 8-byte binary `node_id` (unique, persistent hardware/device ID) and a short ASCII `name` (`1..24` bytes, e.g., `mac-host`, `esp32-d9c4`).
- **Capability / Ability (`cnet_ability`):** A named interface (e.g., `cnet.gpio`, `cnet.wifi`, `cnet.fs`, or custom device capabilities like `acme.thermostat`) with:
  - A **4-byte binary version** (`[major, minor, patch, build]`)
  - A **human description** (`1..128` printable ASCII bytes)
  - Numbered **operations** (`op_id` `1..255`) with typed argument & return signatures
  - Optional numbered **events** (`ev_id` `1..255`) with typed field signatures
  - Optional sorted metadata **attributes**
  - Assigned a per-node numeric `aid` (`1..65535`; `aid = 0` is reserved for the implicit built-in `cnet.core` capability).
- **Instance (`id` `0..65535`):** An addressable endpoint bound to one or more abilities (e.g., instance `0` = `"node"` root device bound to `cnet.wifi`/`cnet.bluetooth`, instances `2`, `4`, `5`, `18`, `19` = individual GPIO pins bound to `cnet.gpio`, or instances `0`, `1` = filesystem roots bound to `cnet.fs`). Every `CALL` and `EVENT` targets an `(aid, instance)` pair.
- **Link (`cnet_link_ops`):** Any reliable, ordered byte stream (TCP over Wi-Fi/Ethernet, UART/USB serial, BLE L2CAP, etc.). CNET handles framing, encryption, discovery, handshake, and RPC multiplexing identically across links.
- **Profiles (`LITE = 0`, `FULL = 1`):**
  - `LITE (0)`: Designed for MCUs (`CNET_MAX_FRAME = 512`, static plugins, zero heap allocation in hot paths, `CNET_KEEP_PEER_DESC = 0`).
  - `FULL (1)`: Designed for hosts (`CNET_MAX_FRAME = 16384`, dynamic plugin loading/reloading, descriptor disk caching, Unix control socket `cnetd`, `CNET_KEEP_PEER_DESC = 1`).
  - **FULL ↔ LITE interoperability:** Both peers respect `min(local_max_frame, peer_max_frame)`. When a FULL node sends `OFFER` descriptors to a LITE node, it splits `OFFER` into chunks that fit within the LITE peer's `max_frame`.

---

## 2. Normative Constants, Limits & Profiles

Source: `backend/include/cnet/cnet_config.h`

### Protocol Constants
| Constant | Value | Meaning |
| --- | --- | --- |
| `CNET_PROTO_VERSION` | `4` | Handshake protocol version (`HELLO` key `1`) |
| `CNET_WIRE_VERSION` | `1` | 10-byte frame header version (`hdr[0]`) |
| `CNET_ABI_VERSION` | `4` | C plugin ABI version (`cnet_plugin.abi`, `cnet_host.abi`) |
| `CNET_NODE_ID_LEN` | `8` | Fixed byte length of `node_id` |
| `CNET_NONCE_LEN` | `16` | Random handshake nonce length |
| `CNET_HASH_LEN` | `8` | Truncated SHA-256 hash of canonical descriptor array |
| `CNET_HDR_SIZE` | `10` | Frame header byte length |
| `CNET_TAG_SIZE` | `16` | AES-128-GCM authentication tag length |
| `CNET_AEAD_KEY_LEN` | `16` | AES-128 key length |
| `CNET_AEAD_IV_LEN` | `4` | Static per-direction nonce prefix length |
| `CNET_AEAD_NONCE_LEN` | `12` | Total GCM nonce length (`4B IV + 8B BE counter`) |
| `CNET_MAC_LEN` | `32` | HMAC-SHA256 digest length |
| `CNET_NAME_MAX` | `24` | Max node name length (`[A-Za-z0-9._-]+`, 1..24 bytes) |
| `CNET_ABIL_NAME_MAX` | `31` | Max ability name length (`[a-z0-9_.]+`, 1..31 bytes) |
| `CNET_ABIL_VER_LEN` | `4` | Exact binary version length for every ability |
| `CNET_ABIL_DESC_MAX` | `128` | Max description length (1..128 printable ASCII bytes) |
| `CNET_INST_NAME_MAX` | `31` | Max instance label length (0..31 printable ASCII bytes) |
| `CNET_OP_NAME_MAX` | `15` | Max operation/event name length (1..15 bytes) |
| `CNET_PSK_MAX` | `32` | Max PSK length (minimum enforced by `cnet_core_init` is `16` bytes; i.e., `16..32` B) |

### Timing Defaults
| Constant | Default | Meaning |
| --- | --- | --- |
| `CNET_HANDSHAKE_TIMEOUT_MS` | `5000` | Max time from link connect to `READY` |
| `CNET_KEEPALIVE_MS` | `2000` | Idle threshold before sending `PING` |
| `CNET_MISSED_PONGS_MAX` | `3` | Session declared lost after 3 missed keepalive intervals |
| `CNET_DEFAULT_OP_TIMEOUT_MS` | `1000` | Default `CALL` timeout when `op_timeout_ms` is omitted / `0` |
| `CNET_MAX_OP_TIMEOUT_MS` | `60000` | Upper clamp on `CALL` `op_timeout_ms` |
| `CNET_TICK_MS` | `50` | Session & reconnect housekeeping tick |

### Per-Profile Defaults
| Parameter | `LITE (0)` | `FULL (1)` | Notes |
| --- | --- | --- | --- |
| `CNET_MAX_FRAME` | `512` | `16384` | `CNET_MAX_PAYLOAD = CNET_MAX_FRAME - 26` (`486` / `16358` B); hard floor `>= 155` B |
| `CNET_MAX_SESSIONS` | `4` | `64` | Concurrent peer sessions |
| `CNET_MAX_CALLS` | `8` | `64` | In-flight calls per direction per session |
| `CNET_MAX_LOCAL_ABILITIES` | `8` | `32` | Max ceiling `32` (32-bit export masks) |
| `CNET_MAX_LOCAL_INSTANCES` | `16` | `64` | Max local endpoint instances |
| `CNET_MAX_PEER_ABILITIES` | `8` | `32` | Decoded abilities retained per session |
| `CNET_MAX_PEER_INSTANCES` | `16` | `64` | Decoded instances retained per session |
| `CNET_MAX_PEER_OPS` | `8` | `32` | Decoded ops per peer ability |
| `CNET_MAX_PLUGINS` | `8` | `32` | Max ceiling `32` (32-bit instance owner masks) |
| `CNET_MAX_KNOWN_PEERS` | `4` | `64` | Discovery/reconnect slots |
| `CNET_KEEP_PEER_DESC` | `0` | `1` | FULL stores raw CBOR descriptors & disk cache |

---

## 3. Deterministic CBOR Dialect

Source: `backend/include/cnet/cnet_cbor.h`, `backend/src/cnet_cbor.c`

All frame payloads and descriptors are encoded as a constrained **RFC 8949 CBOR** subset:

- **Encoder rules (MUST follow for interoperability & deterministic hashing):**
  - **Definite lengths only** (never indefinite-length arrays/maps/strings with `0xFF` break).
  - **Shortest-form integers** (`0..23` inline in initial byte, `24` + u8, `25` + u16 BE, `26` + u32 BE, `27` + u64 BE).
  - Supported primitives: `uint` (major `0`), `nint` (major `1`: negative `v` encoded with `-1 - v`), `bstr` (major `2`), `tstr` (major `3`), `array` (major `4`), `map` (major `5`), `false` (`0xF4`), `true` (`0xF5`), `null` (`0xF6`), `f32` (`0xFA`), `f64` (`0xFB`).
  - **Do NOT emit CBOR tags (major `6`)**.
  - **Map key ordering:**
    - Protocol maps use **unsigned integer keys in strictly ascending order** (`0, 1, 2, ...`).
    - Metadata attribute maps (`cnet_attr`) use **text-string keys sorted lexicographically (bytewise ascending)** (`strcmp`).
- **Decoder rules (lenient on non-minimal integers, strict on validity):**
  - Reject indefinite lengths (`additional info == 31`), reserved additional info (`28..30`), tags (`major 6`), and unknown simple values (`major 7` other than `20..22`, `25..27`).
  - Accept map keys in any order, ignore unknown keys (`skip` supports max nesting depth `8`), and reject duplicate mandatory keys or missing mandatory keys with `CNET_E_PROTO` (or `CNET_E_ARGS` in `CALL` args).
  - Accept `f16` (`0xF9`), `f32` (`0xFA`), `f64` (`0xFB`), and integer values when decoding floating-point parameters.

---

## 4. Discovery, Transport & Connection Roles

Source: `devices/*/plugins/*wifi*`, `backend/src/cnet_core.c`, `backend/src/cnet_hs.c`

### Transport
- Any reliable, ordered byte stream.
- **Default Wi-Fi/LAN transport (`wifi-tcp`):** TCP/IPv4 listening on port **`7420`** (`wifi.port` config override) with `TCP_NODELAY`, `SO_KEEPALIVE`, non-blocking sockets. Multiple CNET frames simply follow back-to-back on the TCP byte stream (delimited by the 10-byte header's `len` + optional 16-byte tag).
- **Serial / UART transport (`serial`):** SLIP (`0xC0` END, `0xDB 0xDC`/`0xDD` ESC) + CRC-16-CCITT (`0x1021`, init `0xFFFF`, 2-byte LE trailer) over `[u8 pkt_type][payload]` (`0x01 = DATA <= 512 B`, `0x02 = HELLO [u32le my_epoch, u32le your_epoch, u8 role, u8 up]`, `0x03 = RESET [u32le my_epoch]`), defined in `devices/shared/cnet_serial_proto.{h,c}`. Automatically drops unframed ROM/log ASCII bytes via CRC-16 and re-syncs if either end resets or unplugs. Configured via `[plugins.serial]` (`port`/`ports`, `baud`, `role`) on macOS/POSIX and `CNET_PLUGIN_SERIAL` (`UART0..2`) on ESP32.
- **`cnet_addr` encodings in CNET:**
  - `kind = 1` (IPv4): `6` bytes = `4B IPv4 address (network order)` + `2B TCP port (network order)`
  - `kind = 2` (BLE): `6` bytes
  - `kind = 3` (IPv6): `18` bytes (`16B IPv6 + 2B port`)
  - `kind = 4` (Serial): device path or UART label (e.g., `"/dev/cu.usbserial-0001"`, `"uart0"`)

### mDNS Service Discovery
- Service type: **`_cnet._tcp`** (on `.local`) pointing to the device's TCP port (`7420` by default).
- TXT record key/value pairs:
  - `v` = `"1"` (discovery version)
  - `id` = 16-character lowercase hex string of `node_id` (e.g., `"582abd60d9c4ce01"`)
  - `p` = `"0"` (`LITE`) or `"1"` (`FULL`)
  - `n` = node name (e.g., `"esp32-d9c4"`)

### Deterministic Initiator & Collision Rules
To prevent two peers on the LAN from opening redundant duplicate connections:
1. **Discovery connect decision (`cnet_known_on_found`):**
   - Ignore self (`discovered.node_id == local.node_id`).
   - If `node_id` is known (from mDNS), only the peer with **`memcmp(local_node_id, peer_node_id, 8) < 0`** initiates outbound connections.
   - Static peers configured as `IP:port` without a `node_id` are marked `pinned = true` and also initiate outbound connections.
   - Reconnect backoff: starts at `1000 ms`, doubles on each attempt (`2000`, `4000`, ...) capped at `30000 ms`, resets to `1000 ms` upon `READY`.
2. **Simultaneous connect / duplicate session tie-breaking (`handle_duplicate_sessions`):**
   - Never connect to self (`m.node_id == c.node_id` → close with `CNET_E_PROTO`).
   - If another session to the same `peer_id` is already `CNET_SS_READY`, reject the new one with `CNET_E_BUSY`.
   - If two handshaking sessions exist for the same `peer_id`, compare their **initiator's** 8-byte `node_id`s: the one whose `initiator_id` is lexicographically smaller (`memcmp < 0`) wins; the loser is closed with `CNET_E_BUSY`.

---

## 5. Wire Frame Format & Stream Reassembly

Source: `backend/include/cnet/cnet_frame.h`, `backend/src/cnet_frame.c`

Every CNET frame consists of a **10-byte little-endian header**, followed by `len` payload bytes, followed by a `16`-byte AES-128-GCM tag if `flags & 0x01`:

```text
 0       1       2       3       4   5   6   7   8   9   10 .. 10+len-1   (+16B if ENC)
+-------+-------+-------+-------+-------+-------+-------+---------------+-------------+
|  ver  | type  | flags |  qos  |  sid  |  seq  |  len  |    payload    |  [GCM tag]  |
|  u8   |  u8   |  u8   |  u8   | le16  | le16  | le16  | (CBOR or ct)  |   (16 B)    |
+-------+-------+-------+-------+-------+-------+-------+---------------+-------------+
```

### Header Fields
- **`ver` (offset 0, u8):** MUST be `1` (`CNET_WIRE_VERSION`). Otherwise reject with `CNET_E_PROTO`.
- **`type` (offset 1, u8):**
  | Value | Name | Phase | Meaning |
  | --- | --- | --- | --- |
  | `0x01` | `HELLO` | Handshake (plain) | Initiator → Responder |
  | `0x02` | `HELLO_R` | Handshake (plain) | Responder → Initiator |
  | `0x03` | `AUTH` | Handshake (plain) | Initiator → Responder |
  | `0x04` | `AUTH_OK` | Handshake (plain) | Responder → Initiator |
  | `0x05` | `OFFER` | Handshake (enc*) | Capability/instance descriptor chunk or cache ref |
  | `0x06` | `OFFER_ACK` | Handshake / Update (enc*) | Acknowledges `OFFER` set or `UPDATE` |
  | `0x07` | `READY` | Handshake (enc*) | Empty payload (`len = 0`); session ready |
  | `0x08` | `UPDATE` | Ready (enc*) | Incremental add/remove abilities/instances |
  | `0x10` | `CALL` | Ready (enc*) | Invoke an operation |
  | `0x11` | `REPLY` | Ready (enc*) | Operation result |
  | `0x12` | `EVENT` | Ready (enc*) | Unsolicited asynchronous event |
  | `0x13` | `CANCEL` | Ready (enc*) | Cancel in-flight call |
  | `0x20` | `PING` | Offering/Ready (enc*) | Keepalive request |
  | `0x21` | `PONG` | Offering/Ready (enc*) | Keepalive response |
  | `0x30` | `CLOSE` | Any (enc* after auth) | Graceful teardown with reason |
  | `0x7F` | `ERROR` | Any (enc* after auth) | Protocol/fatal error `[code, text]` |
  *(Note: "enc\*" means `CNET_FLAG_ENC = 1` when `auth_mode == PSK`, `0` when `auth_mode == NONE`.)*
- **`flags` (offset 2, u8):**
  - `0x01` (`CNET_FLAG_ENC`): Payload is encrypted and 16-byte tag follows.
  - `0x02` (`CNET_FLAG_FRAG`), `0x04` (`CNET_FLAG_MORE`), `0x08` (`CNET_FLAG_ACK_REQ`): Reserved in proto v4; MUST reject with `CNET_E_UNSUPPORTED`.
  - Bits `0xF0` MUST be `0`; otherwise reject with `CNET_E_PROTO`.
- **`qos` (offset 3, u8):** `((class & 3) << 6) | (prio & 0x3F)`. Classes: `0 = RT`, `1 = REL`, `2 = BULK`, `3 = EVT`. Standard handshake/RPC frames use `0x40` (`REL, prio 0`); events use `0xC0` (`EVT, prio 0`).
- **`sid` (offset 4..5, le16):**
  - MUST be `0` on `HELLO`, `HELLO_R`, and any `CLOSE`/`ERROR` sent before `sid` is assigned.
  - On all other frames, MUST equal the `sid` (`1..65535`) chosen by the responder in `HELLO_R`.
- **`seq` (offset 6..7, le16):** MUST equal `counter & 0xFFFF` of the monotonic 64-bit per-direction frame counter.
- **`len` (offset 8..9, le16):** Plaintext/ciphertext payload byte length **excluding** the 16-byte GCM tag. Total wire bytes = `10 + len + ((flags & 0x01) ? 16 : 0)`.
- **Frame length limit:** Total wire bytes MUST be `<= local_max_frame`, and (once peer's `HELLO`/`HELLO_R` is received) outgoing frames MUST be `<= peer_max_frame`. Exceeding this on receive triggers `CNET_E_PROTO` and closes the link.

### Per-Direction Frame Counters (`ctr_tx`, `ctr_rx`)
Each direction maintains an independent **64-bit unsigned counter** starting at `0` when the connection opens:
- Frame `0` (Initiator→Responder `HELLO`, Responder→Initiator `HELLO_R`): `ctr = 0` (`seq = 0`)
- Frame `1` (`AUTH`, `AUTH_OK`): `ctr = 1` (`seq = 1`)
- Frame `2` (first `OFFER`): `ctr = 2` (`seq = 2`), and so on for **every** frame (encrypted or not).
- Out-of-sequence `seq != (ctr_rx & 0xFFFF)` is a fatal `CNET_E_PROTO`.

---

## 6. Cryptography, Keys & Frame Encryption

Source: `backend/include/cnet/cnet_crypto.h`, `backend/src/cnet_hs.c`, `backend/src/cnet_session.c`, `backend/src/crypto/crypto_mbedtls.c`

All cryptographic primitives use **SHA-256**, **HMAC-SHA256**, **HKDF-SHA256 (RFC 5869)**, and **AES-128-GCM**:

### 1. Pre-Shared Key Authentication MAC (`CNET_AUTH_PSK = 0x02`)
Let `psk` be `16..32` raw bytes, `n_i`/`n_r` be the 16-byte nonces from `HELLO`/`HELLO_R`, and `id_i`/`id_r` be the 8-byte `node_id`s:

- **Initiator proof (`AUTH` key 2):**
  ```text
  mac_i = HMAC-SHA256(key = psk, msg = "cnet-auth-i" || n_i || n_r || id_i || id_r)
  ```
  (ASCII prefix `"cnet-auth-i"` is `11` bytes; total message length = `11 + 16 + 16 + 8 + 8 = 59` bytes.)

- **Responder proof (`AUTH_OK` key 2):**
  ```text
  mac_r = HMAC-SHA256(key = psk, msg = "cnet-auth-r" || n_i || n_r || id_i || id_r)
  ```
  MAC comparison MUST be constant-time (`cnet_ct_equal`). Mismatch returns `CNET_E_AUTH`.

### 2. Directional Session Key Derivation (HKDF-SHA256)
Using `salt = n_i || n_r` (`32` bytes) and `ikm = psk`:
```text
prk    = HKDF-Extract(salt = n_i || n_r, ikm = psk)     # 32 bytes (HMAC-SHA256(salt, ikm))
k_i2r  = HKDF-Expand(prk, info = "cnet-key-i2r", L = 16)  # AES-128 key (Initiator -> Responder)
k_r2i  = HKDF-Expand(prk, info = "cnet-key-r2i", L = 16)  # AES-128 key (Responder -> Initiator)
iv_i2r = HKDF-Expand(prk, info = "cnet-iv-i2r",  L = 4)   # Nonce prefix (Initiator -> Responder)
iv_r2i = HKDF-Expand(prk, info = "cnet-iv-r2i",  L = 4)   # Nonce prefix (Responder -> Initiator)
```
- Initiator transmits with `(k_i2r, iv_i2r)` and receives with `(k_r2i, iv_r2i)`.
- Responder transmits with `(k_r2i, iv_r2i)` and receives with `(k_i2r, iv_i2r)`.

### 3. AES-128-GCM Per-Frame AEAD
For any frame sent or received with `CNET_FLAG_ENC` (`0x01`):
- **Nonce (`12` bytes):** `direction_iv[0..3] || ctr_be64[0..7]` (`ctr` encoded as **8-byte big-endian unsigned 64-bit integer** — note the header's `seq`/`sid`/`len` are little-endian, whereas the GCM nonce counter is **big-endian**).
- **AAD (`10` bytes):** The exact 10-byte encoded wire header (`hdr[0..9]`, where `hdr[2]` already includes `CNET_FLAG_ENC = 0x01`).
- **Plaintext/Ciphertext:** `len` bytes (`payload` in-place), followed immediately on the wire by the **`16`-byte GCM tag**.
- Tag verification failure returns `CNET_E_AUTH`, MUST NOT reveal unverified plaintext, and closes the session.

---

## 7. Handshake & Session State Machine

Source: `backend/include/cnet/cnet_session.h`, `backend/src/cnet_hs.c`, `backend/src/cnet_wire.c`

### Sequence Flow

```text
Initiator                                              Responder
(state: I_WAIT_HELLO_R)                                (state: R_WAIT_HELLO)
   |                                                        |
   |--- HELLO [plain, sid=0, ctr=0] ----------------------->|
   |                                                        | checks proto_ver==4, duplicate, auth
   |                                                        | assigns sid (1..65535), checks cache
   |<-- HELLO_R [plain, sid=0, ctr=0] ----------------------| (state -> R_WAIT_AUTH)
   | checks proto_ver==4, picks auth_mode,                  |
   | computes mac_i, checks cache for peer_hash             |
   |--- AUTH [plain, sid=SID, ctr=1] ---------------------->| (state -> I_WAIT_AUTH_OK)
   |                                                        | verifies mac_i (ct_equal), sets trust=1 (PSK)
   |                                                        | computes mac_r, derives keys
   |<-- AUTH_OK [plain, sid=SID, ctr=1] --------------------| (state -> OFFERING, enc = (mode==PSK))
   | verifies mac_r, derives keys, enc = (mode==PSK)        | immediately sends Responder's OFFER(s)
   | (state -> OFFERING) sends Initiator's OFFER(s)         |
   |                                                        |
   |=== Encrypted channel active if PSK (ctr starts at 2) ==|
   |--- OFFER chunk 0..N-1 [enc, sid=SID, ctr=2..] -------->|
   |<-- OFFER chunk 0..M-1 [enc, sid=SID, ctr=2..] ---------|
   |--- OFFER_ACK {hash, 0} ------------------------------->|
   |<-- OFFER_ACK {hash, 0} --------------------------------|
   |--- READY (len=0) [when rx_offer_done & tx_offer_acked]>|
   |<-- READY (len=0) --------------------------------------|
   | (state -> READY when sent_ready && got_ready)          | (state -> READY)
   |                                                        |
   |=== CALL / REPLY / EVENT / UPDATE / PING / PONG ========|
```

### Auth Mode Negotiation
Both peers advertise an `auth_modes` bitmap in `HELLO`/`HELLO_R`:
- Bit `0` (`0x01`): `CNET_AUTH_NONE` (bench/unauthenticated plaintext, `trust = 0`)
- Bit `1` (`0x02`): `CNET_AUTH_PSK` (authenticated + AES-128-GCM encrypted, `trust = 1`)
- `choose_auth_mode`: Let `common = local_modes & peer_modes`. If `common & 0x02` → `PSK`; else if `common & 0x01` → `NONE`; else `CNET_E_AUTH`.
- After `AUTH_OK` (`state = OFFERING` or `READY`), `CNET_FLAG_ENC` MUST be `1` iff `auth_mode == PSK` (`0` iff `NONE`); any mismatch closes the session with `CNET_E_PROTO`.

### Handshake Message Payloads

#### 1. `HELLO` (`0x01`) and `HELLO_R` (`0x02`)
CBOR map with ascending unsigned keys:
| Key | Type | Required In | Description |
| --- | --- | --- | --- |
| `1` | `uint` | Both | `proto_ver`: MUST be `4` (if different, close with `CNET_E_VERSION`) |
| `2` | `bstr(8)` | Both | `node_id` (8 bytes) |
| `3` | `tstr` | Both | `name` (`1..24` bytes, `[A-Za-z0-9._-]+`) |
| `4` | `uint` | Both | `profile`: `0` (`LITE`) or `1` (`FULL`) |
| `5` | `uint` | Both | `max_frame`: `128..65535` (e.g. `512` for LITE, `16384` for FULL) |
| `6` | `uint` | Both | `features` bitmask: `0x01=ENC \| 0x02=UPDATE \| 0x04=EVENTS` (`0x07`) |
| `7` | `bstr(8)` | Both | `abil_hash`: advisory hash of default paired export set (cache hint) |
| `8` | `uint` | Both | `auth_modes` bitmap (`0x01=NONE`, `0x02=PSK`, `0x03=both`) |
| `9` | `bstr(16)` | Both | `nonce`: 16-byte CSPRNG random nonce |
| `10` | `bool` | `HELLO_R` only | `cache_hit`: `true` if responder has cached descriptors for initiator's key-7 `abil_hash` |
| `11` | `uint` | `HELLO_R` only | `sid`: responder-chosen session ID (`1..65535`) |

#### 2. `AUTH` (`0x03`) and `AUTH_OK` (`0x04`)
| Key | Type | Required In | Description |
| --- | --- | --- | --- |
| `1` | `uint` | Both | Negotiated `mode`: `1` (`NONE`) or `2` (`PSK`) |
| `2` | `bstr(32)` | Both iff `mode==2` | HMAC-SHA256 authentication tag (`mac_i` in `AUTH`, `mac_r` in `AUTH_OK`). MUST be absent if `mode==1`. |
| `3` | `bool` / `uint` | `AUTH` (`bool`), `AUTH_OK` (`uint`) | In `AUTH`: `cache_hit` (`bool`). In `AUTH_OK`: `trust` (`0`=unpaired, `1`=paired). |

#### 3. `OFFER` (`0x05`)
| Key | Type | Description |
| --- | --- | --- |
| `1` | `bstr(8)` | `hash` of the actual descriptor set exported to **this** peer |
| `2` | `bool` | `full`: `true` if sending descriptors inline; `false` if referencing cached set (`peer_cache_hit && own_hash == adv_hash`) |
| `3` | `uint` | `chunk_idx` (`0 .. chunk_count-1`; must be `0` if `full == false`) |
| `4` | `uint` | `chunk_count` (`>= 1`; must be `1` if `full == false`) |
| `5` | `array` | `descriptors`: present **if and only if** `full == true`. Array of CBOR descriptor maps (Kind `1` and Kind `2`) in this chunk. |

- **Chunk planning rule:** Pack Kind-1 descriptors (ascending `aid`) followed by Kind-2 descriptors (ascending `inst_id`) greedily into chunks so each `OFFER` payload length is `<= min(peer_max_frame, local_max_frame) - 26`. If nothing is exported, send a single frame `{1: hash_empty, 2: true, 3: 0, 4: 1, 5: []}`.

#### 4. `OFFER_ACK` (`0x06`)
| Key | Type | Description |
| --- | --- | --- |
| `1` | `bstr(8)` | `hash` of the `OFFER` set or `UPDATE` being acknowledged |
| `2` | `int` | `status` (`0` = `CNET_OK`) |

#### 5. `READY` (`0x07`)
- Payload length = **`0` bytes** (`len == 0` in header).
- Each side sends `READY` once it has both received and ACKed the peer's full `OFFER` **and** received `OFFER_ACK` for its own `OFFER`. Session transitions to `CNET_SS_READY` once `READY` has been both sent and received.

#### 6. `UPDATE` (`0x08`, `READY` state only)
Sent when plugins load/unload/reload or instance bindings change at runtime:
| Key | Type | Description |
| --- | --- | --- |
| `1` | `bstr(8)` | `new_hash` of the peer's updated full exported descriptor set |
| `2` | `array[uint]` | `removed_aids` (may be `[]`) |
| `3` | `array[uint]` | Optional `removed_insts` (omitted when empty in C encoder) |
| `4` | `array[map]` | Added or modified Kind-1 and Kind-2 descriptor maps |

Peer removes `removed_aids` (also stripping them from cached instances), removes `removed_insts`, upserts new/changed descriptors, updates its stored `peer_hash`, updates cache (if FULL), and replies with `OFFER_ACK {1: new_hash, 2: 0}`.

---

## 8. Capabilities, Instances, Descriptors & Hashing

Source: `backend/include/cnet/cnet_abil.h`, `backend/include/cnet/cnet_plugin.h`, `backend/src/cnet_abil.c`

### Ability IDs & Export Policy
- `aid = 0` is reserved for `cnet.core` (implicit; never sent in `OFFER`).
- Local abilities are sorted lexicographically by name (`strcmp`) at freeze/startup and assigned `aid = 1..N`. Dynamically loaded abilities added after freeze receive monotonically increasing `next_aid++`. Removed `aid`s are never reused within a daemon lifetime.
- Export filtering:
  - If `trust == 0` (unpaired `AUTH_NONE`): nothing is exported except `cnet.core` (unless development flag `dev_export_all = true`).
  - If `trust == 1` (paired `AUTH_PSK`): first matching rule wins (peer-specific rule matching `peer_name`, else default `NULL` rule). Rule entries may be `"*"`, `"<ability>"`, `"*:ro"`, or `"<ability>:ro"`. Any `:ro` ability blocks `CNET_OPF_MUTATING` (`0x01`) operations with `CNET_E_PERM`.

### Descriptor Kind 1 — Ability (`CNET_DESC_ABILITY = 1`)
| Key | Type | Required | Constraints / Contents |
| --- | --- | --- | --- |
| `0` | `uint` | Yes | Descriptor kind = **`1`** |
| `1` | `uint` | Yes | `aid` (`1..65535`) |
| `2` | `tstr` | Yes | `name`: `1..31` bytes matching `[a-z0-9_.]+` (e.g., `"cnet.gpio"`) |
| `3` | `bstr(4)` | Yes | **4-byte** binary version (`[major, minor, patch, build]`, e.g., `h'01000000'` for `v1.0.0.0`) |
| `4` | `tstr` | Yes | **1..128** printable ASCII bytes (`0x20..0x7E`, no `0x7F` or control chars) describing the capability |
| `5` | `array[map]` | Yes | Array of operations (may be `[]`). Each op map has keys `1..4`: `{1: id (1..255), 2: name (tstr 1..15), 3: args_sig (tstr), 4: ret_sig (tstr)}` |
| `6` | `array[map]` | Optional | Present when `n_events > 0`. Each event map has keys `1..3`: `{1: id (1..255), 2: name (tstr 1..15), 3: fields_sig (tstr)}` |
| `7` | `map` | Optional | Present when `n_attrs > 0`. `{attr_key (tstr, sorted bytewise asc): uint \| bool \| tstr}` |

### Descriptor Kind 2 — Instance (`CNET_DESC_INSTANCE = 2`)
| Key | Type | Required | Constraints / Contents |
| --- | --- | --- | --- |
| `0` | `uint` | Yes | Descriptor kind = **`2`** |
| `1` | `uint` | Yes | Instance `id` (`0..65535`; convention: `0` = `"node"` device root) |
| `2` | `tstr` | Optional | Instance label (`1..31` printable ASCII bytes; omitted when empty, e.g. `"gpio2"`) |
| `3` | `array[uint]` | Yes | Sorted ascending list of **bound, exported non-zero `aid`s** active on this instance |
| `4` | `map` | Optional | Instance metadata attributes `{attr_key (sorted bytewise asc): uint \| bool \| tstr}` |

Only instances with at least one bound, exported ability (`aid >= 1`) are included in `OFFER` and `abil_hash`.

### Canonical `abil_hash` Computation
1. Collect all exported Kind-1 descriptors ordered by **ascending `aid`**.
2. Collect all exported Kind-2 descriptors (having `>= 1` exported bound `aid`) ordered by **ascending instance `id`**.
3. Encode a CBOR array header for `(n_abils + n_insts)` items followed immediately by those concatenated deterministic CBOR maps.
4. `abil_hash = SHA-256(bytes)[0:8]`.
   - When nothing is exported: `SHA-256(0x80)[0:8]` = `76be8b528d0075f7`.

---

## 9. Argument Signature Grammar (`cnet_sig`)

Source: `backend/include/cnet/cnet_sig.h`, `backend/src/cnet_sig.c`

Signatures describe operation inputs (`args`), operation outputs (`ret`), and event fields (`fields`). Notice this allows **any client or UI (like `cnet_terminal`) to dynamically discover parameter names, types, optional flags, and enum choices with zero hardcoding**.

### Grammar
```text
sig   := "" | item ("," item)*
item  := [ name ":" ] type [ "?" ]        ("?" allowed ONLY on trailing items)
type  := "u8" | "u16" | "u32" | "u64"
       | "i8" | "i16" | "i32" | "i64"
       | "f32" | "f64" | "bool" | "str" | "bytes"
       | "enum(" ident ("," ident)* ")"
name, ident := [a-z0-9_]+
```
- Max items per signature: `32`.
- Once `?` (optional) appears on an item, every subsequent item MUST also be optional.

### 1-Based Positional Parameter IDs & Type Rules
Items in `sig` are numbered **`1, 2, ..., N` from left to right**. In a `CALL` message's `args_map`, key `k` (`1 <= k <= N`) supplies the `k`-th parameter:
- `u8..u64`: CBOR unsigned integer (`major 0`), range-checked (`0..255`, `0..65535`, `0..4294967295`, `u64`).
- `i8..i64`: CBOR `uint` or `nint` (`major 0` or `1`), range-checked (`[-128..127]`, `[-32768..32767]`, `[-2^31..2^31-1]`, `i64`).
- `f32`, `f64`: CBOR float (`f16`/`f32`/`f64`) **or** integer (`uint`/`nint`).
- `bool`: strictly CBOR `true` (`0xF5`) or `false` (`0xF4`).
- `str`: CBOR text string (`tstr`, major `3`).
- `bytes`: CBOR byte string (`bstr`, major `2`).
- `enum(a,b,c)`: transmitted on the wire as CBOR unsigned integer **0-based index** (`0` = `a`, `1` = `b`, ... `< count`).
- Unknown key, duplicate key, `0` key, key `> N`, missing required parameter, or type/range violation returns **`CNET_E_ARGS` (`-3`)**. Omitted optional parameters simply have no entry in `args_map`.

Example: `"level:u8,hold_ms:u32?"` → parameter `1` (`level:u8`, required), parameter `2` (`hold_ms:u32?`, optional).
- `write level=1` → `{1: 1}` (`a1 01 01`)
- `write level=1 hold_ms=500` → `{1: 1, 2: 500}` (`a2 01 01 02 19 01 f4`)
- `read` (`""`) → `{}` (`a0`)

---

## 10. Runtime Messages

All messages in this section are sent only in `CNET_SS_READY` (except `PING`/`PONG`/`CLOSE`/`ERROR` which also apply in `OFFERING`), using the framing/encryption rules in Sections 5–6.

### 1. `CALL` (`0x10`)
CBOR array of **5 or 6 elements**:
```text
[ call_id (u32), aid (u16), instance (u16), op_id (u8), args_map (map), op_timeout_ms? (u32) ]
```
- `op_timeout_ms` (element 6) is optional: **omitted** (5-element array) when using the default `1000 ms`, or present (6-element array) to override the timeout. Clamped to `1..CNET_MAX_OP_TIMEOUT_MS (60000)` ms.
- Example: `[call_id=7, aid=2, inst=1, op=1, {1: 1}, 100]` → `86 07 02 01 01 a1 01 01 18 64`.
- **Receiver dispatch check order:**
  1. Not `READY` → drop.
  2. `aid == 0` → built-in `cnet.core` (`instance != 0` → `CNET_E_NOENT`).
  3. Look up `aid`: absent → `CNET_E_NOENT`; unloaded (`!alive`) → `CNET_E_GONE`; not in session's `exported_mask` → `CNET_E_PERM`.
  4. Verify `instance` is bound to `aid` → else `CNET_E_NOENT`.
  5. Look up `op_id` → else `CNET_E_NOENT`.
  6. If `(op.flags & CNET_OPF_MUTATING)` and ability exported `:ro` → `CNET_E_PERM`.
  7. Validate `args_map` via `cnet_sig_check_args(op.args, ...)` → else `CNET_E_ARGS`.
  8. Allocate `in_calls` slot (full → `CNET_E_BUSY`).
  9. Run op handler (on worker pool if `CNET_OPF_BLOCKING`, else on core loop). If wall-clock exceeds `deadline_abs_ms` before sending reply → send `REPLY` with `CNET_E_TIMEOUT`.

### 2. `REPLY` (`0x11`)
CBOR array of **3 elements**:
```text
[ call_id (u32), status (int32), results_array (array) ]
```
- `results_array` is a CBOR array matching the operation's `ret` signature fields in order (e.g., `[0]` or `[]`).
- Whenever `status != 0`, `results_array` MUST be `[]` (`0x80`). Internal errors (`<= -20`) are mapped via `cnet_status_to_wire` to `-10` (`CNET_E_IO`).
- Example: `[7, 0, []]` → `83 07 00 80`.

### 3. `EVENT` (`0x12`)
CBOR array of **5 elements** (QoS `CNET_QOS(CNET_QOS_EVT, 0)` = `0xC0`):
```text
[ aid (u16), instance (u16), ev_id (u8), fields_array (array), ts_us (u64) ]
```
- `fields_array` holds the event fields in order per `evdef.fields` (e.g., `[level, ts_us]` for `edge`).
- Emitted only to sessions whose `state == READY` and `(exported_mask & (1 << abil_index)) != 0`.

### 4. `CANCEL` (`0x13`)
```text
[ call_id (u32) ]
```
Best-effort cancellation of a pending incoming call.

### 5. `PING` (`0x20`) & `PONG` (`0x21`)
```text
[ token (u32) ]
```
- Allowed in `OFFERING` and `READY`.
- If no frame is received for `keepalive_ms` (`2000 ms`), send `PING [1]`. If still idle at `2*ka`, `3*ka`, send `PING [2]`, `PING [3]`. At `4*ka` (`CNET_MISSED_PONGS_MAX = 3` missed intervals), close with `CNET_E_PEERLOST`.
- Upon receiving `PING [tok]`, reply with `PONG [tok]`. Any valid incoming frame resets `last_rx_ms` and clears `missed_pongs`/`ping_token`.

### 6. `CLOSE` (`0x30`) & `ERROR` (`0x7F`)
- `CLOSE`: `[ reason (int32) ]` (e.g., `[-6]` for graceful disconnect / `E_PEERLOST`).
- `ERROR`: `[ code (int32), text (tstr <= 32 B) ]`. Fatal protocol/auth/version violation; peer closes the session immediately after receiving/sending `ERROR`.

---

## 11. Built-in Core Capability (`cnet.core`, `aid = 0`)

Source: `backend/src/cnet_core_ability.c`, `backend/src/cnet_dispatch.c`

Every CNET node **MUST** implement `aid = 0` on `instance = 0` (`instance != 0` returns `CNET_E_NOENT`):

| `op_id` | Name | `args_sig` | `ret_sig` / Wire Result Array |
| --- | --- | --- | --- |
| `1` | `info` | `""` (`{}`) | `[name:str, profile:u8, version:str, uptime_s:u32, free_heap:u32]` *(e.g. `["esp32-d9c4", 0, "0.1.0", 392, 155592]`)* |
| `2` | `ping` | `""` (`{}`) | `[]` |
| `3` | `list_abilities` | `"index:u8"` (`{1: idx}`) | `[total_exported:uint, ability_descriptor_map]` *(returns `CNET_E_NOENT` if `idx >= total`; lets `LITE` nodes or tools enumerate exported abilities without caching raw descriptors)* |
| `4` | `time` | `""` (`{}`) | `[now_us:u64]` |

---

## 12. Status & Error Codes

Source: `backend/include/cnet/cnet_status.h`, `backend/src/cnet_status.c`

Codes `0` through `-11` may travel on the wire; internal codes `<= -20` are mapped by `cnet_status_to_wire()` to `-10` (`CNET_E_IO`) before transmission (except protocol violations sent in `ERROR`).

| Code | Name | Wire? | Meaning |
| --- | --- | --- | --- |
| `0` | `CNET_OK` | Yes | Success |
| `-1` | `CNET_E_PERM` | Yes | Ability not exported or `:ro` blocks mutating op |
| `-2` | `CNET_E_NOENT` | Yes | Unknown ability, instance, or operation |
| `-3` | `CNET_E_ARGS` | Yes | Arguments do not match operation signature |
| `-4` | `CNET_E_TIMEOUT` | Yes | Call `op_timeout_ms` or handshake timeout exceeded |
| `-5` | `CNET_E_BUSY` | Yes | Queue/table busy or duplicate connection lost tiebreak |
| `-6` | `CNET_E_PEERLOST` | Yes | Session closed or keepalive timeout |
| `-7` | `CNET_E_VERSION` | Yes | Unsupported `CNET_PROTO_VERSION` |
| `-8` | `CNET_E_GONE` | Yes | Ability unregistered/unloaded |
| `-9` | `CNET_E_AUTH` | Yes | Auth mode incompatible, PSK MAC invalid, or GCM tag invalid |
| `-10` | `CNET_E_IO` | Yes | Hardware/plugin I/O failure or mapped internal error |
| `-11` | `CNET_E_UNSUPPORTED` | Yes | Reserved frame flags or unsupported operation/feature |
| `-20` | `CNET_E_NOMEM` | Internal | Allocation failure |
| `-21` | `CNET_E_PROTO` | Internal* | Malformed CBOR/header, bad `seq`/`sid`, unexpected frame type (*may appear in `ERROR`) |
| `-22` | `CNET_E_STATE` | Internal | Invalid API/session state |
| `-23` | `CNET_E_OVERFLOW` | Internal | Frame/buffer limit exceeded |
| `-24` | `CNET_E_INVAL` | Internal | Invalid internal API argument |
| `-25` | `CNET_E_FULL` | Internal | Fixed pool/table exhausted |

---

## 13. Host Daemon Unix Control Protocol (`cnetd` / `libcnet`)

Source: `backend/include/cnet/libcnet.h`, `devices/macos/backend/cnetd/cnetd_ctrl.c`

External tools, GUIs, bridges, and `cnet_terminal` talk to a running `cnetd` instance over a local **UNIX stream socket** (`--sock`, `$CNET_SOCK`, or `$HOME/.cnet/cnetd.sock`, path `<= 100` bytes).

### Packet Framing & Envelopes
Each message is **`uint32_le payload_len`** (`<= 65536` bytes) followed by **`payload_len` bytes of CBOR**:

- **Request:** `{ 1: req_id (u32), 2: command (tstr), 3: params (map) }`
- **Response:** `{ 1: req_id (u32), 2: status (int), 3: result (any) }`
  - `status == 0`: success (`result` contains command payload)
  - `status < 0`: `cnet_status` error (`result` is `null`)
  - `status == 1`: streaming event packet (for active `watch` subscription)

### Supported Control Commands
| `command` | `params` map (tstr keys) | `result` payload |
| --- | --- | --- |
| `"status"` | `{}` | `{name, node_id, profile, version, uptime_s, plugins: [{name, state}], links: [str], sessions: uint}` |
| `"peers"` | `{}` | `[{name, node_id, profile, state, trust, link, rtt_ms}, ...]` |
| `"plugins"` | `{}` | `[{name, version, state, reason, abilities: [str]}, ...]` |
| `"abilities"` | `{"peer": "<name>"}` | Array of raw Kind-1 ability descriptor maps `{0: 1, 1: aid, 2: name, 3: ver(4B), 4: desc, 5: ops, 6?: events, 7?: attrs}` |
| `"instances"` | `{"peer": "<name>"}` | Array of raw Kind-2 instance descriptor maps `{0: 2, 1: id, 2?: name, 3: [aids], 4?: attrs}` |
| `"describe"` | `{"peer": "<name>", "ability": "<name>"}` | Single Kind-1 ability descriptor map |
| `"call"` | `{"peer": "<name>", "ability": "<name>", "inst": uint, "op": "<name>", "kv": ["k=v", ...], "op_timeout_ms"?: uint}` | `{"status": int, "results": [...]}` |
| `"watch"` | `{"peer": "<name>", "ability": "<name>", "inst"?: uint, "event"?: "<name>"}` | Keeps stream open; emits `status=1` packets with `result: {peer, ability, inst, event, fields, ts_us}` |
| `"plugin_reload"` | `{"name": "<plugin>"}` | `{}` (rescans `plugin_dir` and pushes `UPDATE` to ready peers) |
| `"shutdown"` | `{}` | `{}` (stops daemon cleanly) |

---

## 14. Porting CNET to a New Device or Language

### Option A: Porting the C11 CNET Core (`backend/`) to a New OS or MCU
Create `devices/<your_device>/backend/` and `devices/<your_device>/plugins/` (mirroring `devices/esp32/` and `devices/macos/`):

1. **Choose a profile:** Define `CNET_PROFILE_LITE` (bare-metal/RTOS/MCU) or `CNET_PROFILE_FULL` (Linux/POSIX host), and link `crypto_mbedtls.c` + mbedTLS (`SHA-256`, `AES-GCM`) and all `backend/src/*.c`.
2. **Implement `cnet_pal.h` (`pal_<os>.c`):**
   - Time: `cnet_pal_now_ms()`, `cnet_pal_now_us()` (monotonic).
   - Identity & RNG: `cnet_pal_random()` (hardware TRNG/`getentropy`), `cnet_pal_node_id()` (stable 8-byte ID, e.g., MAC + tag), `cnet_pal_default_name()`, `cnet_pal_free_heap()`.
   - Sync & Queue: `cnet_pal_mutex_*`, bounded thread-safe MPSC `cnet_pal_queue_*`, `cnet_pal_task_*`, `cnet_pal_workers_*`.
   - Logging: `cnet_pal_log()`.
   - (`FULL` only): `cnet_pal_dl_*`, `cnet_pal_dir_scan()`, `cnet_pal_data_dir()`.
3. **Implement a Transport Link Plugin (`cnet_link_ops`):**
   - Provide `open`, `close`, `connect` (async, later invoke `host->link_conn_up`), `send` (MUST copy bytes and **never block**; return `CNET_E_BUSY` if TX ring full), `disconnect`, `max_chunk` (`0` for byte streams).
   - Feed received byte chunks asynchronously to `host->link_rx(l, conn, data, n)`. If `link_rx` returns `CNET_E_BUSY`, hold & retry the same chunk later (TCP/link backpressure).
   - Recommended: advertise/browse `_cnet._tcp` via mDNS (`v=1`, `id=<hex>`, `p=0|1`, `n=<name>`) and call `host->link_peer_found`/`link_peer_lost`.
4. **Implement Hardware/Domain Ability Plugins (`cnet_plugin` ABI):**
   - Include only `cnet/cnet_plugin.h` (never link core internals directly).
   - In `init()`, fill `cnet_ability` (including **4-byte `version[4]`** and **1..128-byte `description`**), call `host->ability_register(...)`, `host->instance_register(...)`, and `host->instance_bind(...)`.
   - Read arguments sequentially via `cnet_arg_u8/u32/str/...` or optional `cnet_arg_*_opt(...)` (or `cnet_arg_seek(args, arg_id)`), and return values via `cnet_reply_*`.
   - Mark state-changing ops with `CNET_OPF_MUTATING`, slow/I/O ops with `CNET_OPF_BLOCKING`, and event-starting ops with `CNET_OPF_STREAMS`.
   - Implement `on_peer_lost(state, session, peer_name)` to safely revert actuators/outputs owned by a disconnected peer (`last_writer == session`) back to safe defaults.
   - End `com` plugins (links, plus optional `cnet.<plugin_name>` control ability) with `CNET_COM_PLUGIN(<name>, s_desc)` (`kind = CNET_PLUGIN_KIND_COM`, `dlsym("cnet_com_plugin_entry")` in `plugins/com/`).
   - End `app` plugins (abilities only; `link_register()` returns `CNET_E_PERM`) with `CNET_APP_PLUGIN(<name>, s_desc)` (`kind = CNET_PLUGIN_KIND_APP`, `dlsym("cnet_app_plugin_entry")` in `plugins/app/`).

### Option B: Implementing a Standalone Peer in Any Language (Python, Rust, Go, TypeScript, etc.)
Follow this checklist to interoperate cleanly with `cnetd` and ESP32 peers:

1. **Identity:** Generate/persist an 8-byte `node_id` and ASCII `name` (`1..24` chars). Pick `profile = 0` (`LITE`) or `1` (`FULL`), `max_frame >= 512`, `auth_modes` (`0x02` for PSK, `0x01` for none), and optional 16..32-byte `psk`.
2. **Discovery / TCP:** Listen on TCP `7420` (and optionally register/browse `_cnet._tcp` mDNS with `v`, `id`, `p`, `n` TXT records). Only initiate outbound TCP if `local_node_id < peer_node_id` (or when connecting to an explicit static IP:port).
3. **CBOR + Frame Codec:** Implement deterministic definite-length CBOR, 10-byte LE frame header encode/decode, stream chunk reassembly (`cnet_rx`), and independent 64-bit `ctr_tx` / `ctr_rx` counters starting at `0`.
4. **Handshake & Crypto:**
   - Send/receive `HELLO` (`0x01`, `sid=0`, `ctr=0`) and `HELLO_R` (`0x02`, `sid=0`, `ctr=0`). Reject `proto_ver != 4`.
   - Exchange `AUTH` (`0x03`, `ctr=1`) and `AUTH_OK` (`0x04`, `ctr=1`) with constant-time HMAC-SHA256 verification using `"cnet-auth-i"` / `"cnet-auth-r"`.
   - Derive `k_i2r`, `k_r2i`, `iv_i2r`, `iv_r2i` via HKDF-SHA256 and turn on AES-128-GCM (`CNET_FLAG_ENC = 0x01`) for all frames at `ctr >= 2`.
5. **Descriptors & Hash:**
   - Assign `aid = 1..N` sorted by ability name (`0` reserved for `cnet.core`).
   - Build Kind-1 ability maps (with 4B `version` and 1..128B `description`) and Kind-2 instance maps, compute `abil_hash = SHA256(cbor_array || descs)[0:8]`.
   - Chunk `OFFER` frames to fit `min(local_max_frame, peer_max_frame) - 26`.
   - Send `OFFER_ACK` on full `OFFER` reception; send empty `READY` when `rx_offer_done && tx_offer_acked`; enter `READY` when both sides sent `READY`.
6. **Runtime Loop:**
   - Implement `cnet.core` (`aid=0`, `inst=0`, ops `1..4`: `info`, `ping`, `list_abilities`, `time`).
   - Validate incoming `CALL` args against `cnet_sig` and 1-based keys `{1: ..., 2: ...}` within `op_timeout_ms` (`1000 ms` default, `<= 60000 ms`).
   - Always answer `PING` with `PONG [token]` and send `PING` after `2000 ms` idle; drop after 3 missed intervals.

---

## 15. Golden Test Vectors & Verification

Any new implementation MUST verify byte-for-byte compatibility against `test/golden/vectors.txt`, generated by the Python reference implementation in `tools/gen_vectors.py`:

```sh
python3 tools/gen_vectors.py | cmp - test/golden/vectors.txt
```

`test/golden/vectors.txt` provides known-answer hex test vectors covering:
- **Primitives:** RFC 5869 HKDF-SHA256 A.1 (`rfc5869_a1_okm`), RFC 4231 HMAC-SHA256 (`rfc4231_tc1_hmac`), AES-128-GCM (`gcm_tc2_ct_tag`).
- **Payloads & Frames:** `call_payload` (`8607020101a101011864`), `reply_payload` (`83070080`), `call_frame_plain`, `reply_frame_plain`, `ping_payload`, `event_payload`.
- **Descriptors & Hashes:** `desc_bluetooth_aid1`, `desc_gpio_aid2`, `desc_wifi_aid3`, `desc_fs_aid2`, `desc_inst_gpio2`, `hash_esp32_all` (`70d3c7cfbf4687a4`), `hash_mac_all` (`cadac3ba176f6563`), `hash_empty` (`76be8b528d0075f7`).
- **Full Encrypted Handshake + RPC Transcript:** `mac_initiator`, `mac_responder`, `derived_*`, and every wire frame `frame_I_0_HELLO`..`frame_I_5_CALL` and `frame_R_0_HELLO_R`..`frame_R_5_REPLY`, plus small-MTU chunk planning (`plan_chunks_peer200_counts = 01010206`).

Once implemented, test interoperability live against `cnetd` (e.g., via `cnet_terminal` or `cnet --sock ... peers` / `abilities` / `instances` / `call`) — any conformant device is automatically discovered and usable in `cnet_terminal` with zero host code changes.
