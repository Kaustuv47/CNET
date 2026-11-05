# CNET — Resilient Network Transport (QNX 7.1 QNET Alternative over UDP)

> **C23 | Pure UDP Transport | IEC 61508 SIL 4 & MISRA C:2012 Aligned | Single-Entry / Single-Exit (SESE) Control Flow | POSIX BSD Sockets**

`CNET` is a high-assurance, safety-critical C implementation of the **RNET (Resilient Network Transport)** protocol stack, architected as a drop-in, pure-UDP replacement for **QNX 7.1 QNET**. Engineered from first principles to align with safety-critical software standards (IEC 61508 SIL 4 and MISRA C:2012), `CNET` provides transparent, distributed inter-process communication (IPC), autonomous node discovery, and a **Distributed Virtual File System (VFS / Resource Manager)** across distinct physical machines without requiring raw Ethernet frames, proprietary network drivers, or heavyweight operating system dependencies.

It pairs high-speed networking primitives with a strictly disciplined coding style: **Single Entry / Single Exit (SESE)**, **positive-path nesting**, **concealed opaque handle overlays**, **dual-channel integrity verification**, **autonomous peer discovery**, **synchronous request-reply IPC**, **non-blocking pulses**, **per-peer 256-bit sliding deduplication windows**, and **distributed path space file management (`/net/<node_name>/<path>`)**.

---

## Table of Contents

1. [Executive Summary & Architectural Pillars](#1-executive-summary--architectural-pillars)
2. [QNX 7.1 QNET Functional Equivalence](#2-qnx-71-qnet-functional-equivalence)
3. [Safety & Coding Directives (SIL 4 / MISRA C:2012 Alignment)](#3-safety--coding-directives-sil-4--misra-c2012-alignment)
4. [Wire Protocol & Frame Specification](#4-wire-protocol--frame-specification)
   - [RNP Frame Layout (20-byte LE Header)](#rnp-frame-layout-20-byte-little-endian-header)
   - [Distributed VFS Wire Protocol Layout](#distributed-vfs-wire-protocol-layout)
5. [Sliding Deduplication Window & Reliability](#5-sliding-deduplication-window--reliability)
6. [SIL 4 Runtime Diagnostics & Anomaly Detection](#6-sil-4-runtime-diagnostics--anomaly-detection)
7. [Complete API Reference with Code Examples](#7-complete-api-reference-with-code-examples)
   - [Core UDP Transport API](#core-udp-transport-api)
   - [QNET Synchronous IPC API](#qnet-synchronous-ipc-api)
   - [Distributed Node Registry API](#distributed-node-registry-api)
   - [Deduplication Window API](#deduplication-window-api)
   - [Distributed Virtual File System (VFS) API](#distributed-virtual-file-system-vfs-api)
8. [Repository File Tree & Module Breakdown](#8-repository-file-tree--module-breakdown)
9. [Build, Test, and Quality Assurance](#9-build-test-and-quality-assurance)
10. [Application Runtime Modes & Operational Guide](#10-application-runtime-modes--operational-guide)
    - [Mode 1: Self-Contained Full System Demo (Phases 1–7)](#mode-1-self-contained-full-system-demo-default)
    - [Mode 2: Main-Gateway Node Mode](#mode-2-main-gateway-node-mode)
    - [Mode 3: Edge-Sensor Node Mode](#mode-3-edge-sensor-node-mode)
    - [Mode 4: Distributed File System Server (`fs-server`)](#mode-4-distributed-file-system-server-fs-server)
    - [Mode 5: Distributed File Operations (`ls`, `get`, `put`, `touch`, `mkdir`, `rm`)](#mode-5-distributed-file-operations-cli)
    - [Multi-Terminal Interactive Walkthrough](#multi-terminal-interactive-walkthrough)
11. [Comprehensive Test Suite Matrix](#11-comprehensive-test-suite-matrix)
12. [License & Safety Disclaimer](#12-license--safety-disclaimer)

---

## 1. Executive Summary & Architectural Pillars

`CNET` delivers deterministic, transparent distributed message passing, autonomous peer discovery, and distributed file operations over standard UDP datagram networks:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                            CNET PROTOCOL STACK                              │
├─────────────────────────────────────────────────────────────────────────────┤
│  Application Layer: Gateway Node / Edge-Sensor / CLI VFS Tooling            │
├─────────────────────────────────────────────────────────────────────────────┤
│  Distributed VFS Engine:      list, fetch, upload, create, remove, stat     │
│  QNET Distributed Path Space: Autonomous Registry ('/net/<node_name>/...')  │
│  Synchronous IPC Engine:      CnetSend (MsgSend) / CnetReply (MsgReply)     │
│  Asynchronous Pulse Engine:   CnetSendPulse (MsgSendPulse)                  │
│  Reliability & Idempotence:   Per-Peer 256-bit Sliding Deduplication Window │
├─────────────────────────────────────────────────────────────────────────────┤
│  Framing & Safety: RNP Frame Engine (20-byte LE Header, 48-bit Channels)    │
│                    Dual-Channel Verification: CRC32 / Checksum Engine       │
├─────────────────────────────────────────────────────────────────────────────┤
│  Transport Core:   POSIX BSD UDP Sockets (Server, Client, Multicast, Bcast) │
│                    Asynchronous Control Self-Pipes & Worker Poll Loops      │
│                    Concealed Handle Overlay with _Static_assert Validation  │
└─────────────────────────────────────────────────────────────────────────────┘
```

### Core Design Principles:
- **Zero Raw Socket Privileges:** Operates entirely over standard unprivileged POSIX UDP sockets (`SOCK_DGRAM`), avoiding root / `CAP_NET_RAW` dependencies.
- **Deterministic Memory Model:** Zero dynamic heap allocation in steady-state operation; bounded arrays, tables, and transfer chunk buffers prevent memory fragmentation.
- **Microsecond Blocking RPC:** Client threads block efficiently on condition variables (`pthread_cond_timedwait`) and are unblocked instantaneously upon server response.
- **Per-Peer Sliding Window Deduplication:** Channel deduplication tracks remote endpoints individually, preventing sequence collisions across distinct client processes.
- **Path Traversal Sandboxing:** All remote file system operations validate paths strictly against relative directory traversals (`..`), confining operations within designated export roots.
- **Dual-Channel Integrity Verification:** Transport-level checksum header combined with payload-level CRC32 guarantees error detection down to bit flips and transmission corruption.

---

## 2. QNX 7.1 QNET Functional Equivalence

QNX QNET is a distributed native network manager that transparently extends Neutrino's microkernel message passing and pathname space across network boundaries. `CNET` reproduces this exact operational paradigm strictly over UDP:

| QNX 7.1 QNET Primitive | `CNET` POSIX UDP Implementation | Functional Characteristics |
| :--- | :--- | :--- |
| **Path Space Resolution** (`/net/<node_name>/...`) | `CnetRegistryResolve(&handle, name, &nodeInfo)` | Autonomous background beacons (`RNP_TYPE_DISCOVER`). Dynamic registry mapping Node Name $\leftrightarrow$ 128-bit GUID $\leftrightarrow$ IP/Port. Continuous liveness tracking (`ACTIVE` $\rightarrow$ `SUSPENDED` $\rightarrow$ `LOST`). |
| **Synchronous IPC** (`MsgSend`) | `CnetSend(&handle, ip, port, chid, req, rlen, rep, rmax, &out, tmo_ms)` | Thread-safe, bounded pending transaction table (`CnetTransactionSlot`). Condition-variable wait (`pthread_cond_timedwait`) with microsecond accuracy. Unblocks immediately upon server reply. |
| **Server Response** (`MsgReply`) | `CnetReply(&handle, tid, clientEp, chid, rep, rlen, status)` | Unicasts response datagram directly matching caller transaction ID (`TID`). Transfers return status code and unblocks client thread. |
| **Asynchronous Pulses** (`MsgSendPulse`) | `CnetSendPulse(&handle, ip, port, chid, code, value)` | Non-blocking one-way control messages with 8-bit code and 32-bit payload value. Delivered asynchronously to registered channel pulse handler without blocking sender. |
| **Channel Multiplexing** (`ChannelCreate`) | `CnetChannelCreate(&handle, chid, rx_cb, pulse_cb, uctx)` | 48-bit virtual service channel identifiers. Independent receive and pulse callback dispatching per channel over a single physical UDP port. |
| **Distributed Resource Manager** (`/net/<node>/<path>`) | `CnetFsServerInit(...)` & `CnetFsListDir`, `CnetFsFetchFile`, `CnetFsUploadFile`, `CnetFsCreateFile`, `CnetFsRemoveFile` | Transparent remote file operations: directory listing, chunked upload/download (2048-byte chunks), remote creation (`touch`/`mkdir`), and deletion (`rm`/`rmdir`) over Virtual Channel `0x3000`. |
| **Deduplication & Idempotence** | `CnetDedupCheckAndMark(&window, sequence)` | Per-peer 256-bit sliding window bitmap. Rejects retransmitted or duplicate datagrams in $O(1)$ time complexity without dynamic heap allocation. |
| **Integrity & Checksum** | CRC32 polynomial computation matching POSIX `cksum` | Dual-channel integrity check: 32-bit CRC in frame payload plus transport-level checksum in packet header. Corrupted frames rejected at socket boundary. |

---

## 3. Safety & Coding Directives (SIL 4 / MISRA C:2012 Alignment)

All source modules in `CNET` strictly adhere to the following safety constraints:

### 1. Single Entry / Single Exit (SESE)
Every function contains exactly **one return statement** located at the final line of the function body (`return status;` or `return exitCode;`). Early returns, mid-function breaks, and `goto` labels are strictly prohibited.

```c
/* Standard SESE Pattern used throughout CNET */
CnetStatus ExampleFunction(CnetRegistryHandle *handle, const char *name) {
  CnetStatus status = RNET_ERR_PARAM;

  if (handle != NULL && name != NULL) {
    if (strlen(name) > 0) {
      /* Positive execution path */
      status = RNET_OK;
    } else {
      status = RNET_ERR_PARAM;
    }
  } else {
    status = RNET_ERR_PARAM;
  }

  return status; /* Single exit point */
}
```

### 2. Positive-Path Nesting
Success conditions dive deeper into nested `if` blocks. Guard clauses with early exits are avoided, ensuring that post-conditions, resource unlocks, and diagnostic counters execute predictably.

### 3. Handle Overlay & Information Hiding
Callers allocate an opaque, zero-initialized handle on the stack:
```c
CnetIpcHandle ipcHandle = {0};
CnetRegistryHandle regHandle = {0};
```
Internally, this memory block is validated and mapped onto private subsystem structures with compile-time assertions:
```c
_Static_assert(offsetof(CnetRegistryStructure, udpHandle) == 0,
               "udpHandle must be at offset 0 of CnetRegistryStructure");
_Static_assert(offsetof(CnetIpcStructure, udpHandle) == 0,
               "udpHandle must be at offset 0 of CnetIpcStructure");
```

### 4. Path Traversal Defense & Sanitization
All file operations in `cnet_fs.c` validate incoming remote paths to ensure sandboxed isolation within the exported directory tree:
```c
/* Sanitizes and blocks path traversal attempts */
if (strstr(requestedPath, "..") != NULL) {
  status = CNET_FS_ERR_PERMISSION; /* Access denied */
}
```

### 5. Idempotent Lifecycle & Explicit Sentinels
Uninitialized file descriptors can collide with `stdin` (`fd == 0`). `CNET` eliminates descriptor confusion by maintaining explicit role sentinels (`isRunning`, `isServerActive`, `isClientActive`) and initializing descriptors to `-1`. Calling teardown functions multiple times is guaranteed to be safe and leak-free.

---

## 4. Wire Protocol & Frame Specification

### RNP Frame Layout (20-byte Little-Endian Header)

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Magic (0x524E)       |    Version    |   Msg Type    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     Flags     |              Channel ID (Bytes 0..2)          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    Channel ID (Bytes 3..5)    |        Sequence (16-bit)      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Payload Length (32-bit)                  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      CRC32 Checksum (32-bit)                  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Payload Data (Variable)                 |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### Wire Header Field Breakdown:
- **Magic (16-bit):** `0x524E` (ASCII `'R'`, `'N'`). Rejects foreign datagrams instantly.
- **Version (8-bit):** Protocol version identifier (`0x01`).
- **Msg Type (8-bit):**
  - `0x01`: `RNP_TYPE_PING` (Heartbeat / Keepalive)
  - `0x02`: `RNP_TYPE_PONG` (Heartbeat Response)
  - `0x03`: `RNP_TYPE_DISCOVER` (Autonomous Beacon Probe)
  - `0x04`: `RNP_TYPE_ANNOUNCE` (Node Capability Declaration)
  - `0x07`: `RNP_TYPE_RPC_REQUEST` (Synchronous MsgSend)
  - `0x08`: `RNP_TYPE_RPC_RESPONSE` (Synchronous MsgReply)
  - `0x09`: `RNP_TYPE_CONTROL` (Non-blocking MsgSendPulse)
  - `0x0A`: `RNP_TYPE_DATA` (Streaming Telemetry / Payload)
- **Flags (8-bit):** Bitmask containing `RNP_FLAG_PRIORITY_HIGH` (`0x02`), `RNP_FLAG_ACK_REQ` (`0x04`), and `RNP_FLAG_ENCRYPTED` (`0x08`).
- **Channel ID (48-bit):** 6-byte virtual service channel identifier.
- **Sequence (16-bit):** Monotonically increasing sequence number for ordering and deduplication.
- **Payload Length (32-bit):** Exact byte count of the appended payload data.
- **CRC32 Checksum (32-bit):** High-speed CRC polynomial calculated across the entire payload buffer.

---

### Distributed VFS Wire Protocol Layout

Distributed file operations are transmitted over **Channel `0x3000`** via RPC request and response envelopes:

#### Request Wire Envelope (`CnetFsRequestWire`):
```c
#pragma pack(push, 1)
typedef struct {
  uint8_t opCode;               /* CNET_FS_OP_STAT, LIST_DIR, READ_CHUNK, WRITE_CHUNK, CREATE, REMOVE */
  uint8_t isDirectory;          /* Flag for create/remove operations: 1 = directory, 0 = file */
  uint16_t reserved;            /* Alignment padding */
  uint64_t offset;              /* Byte offset for chunked read/write operations */
  uint32_t length;              /* Chunk size in bytes (up to CNET_FS_CHUNK_SIZE = 2048) */
  char path[CNET_FS_MAX_PATH];  /* Target relative path (e.g. "telemetry/log.bin") */
} CnetFsRequestWire;
#pragma pack(pop)
```

#### Response Wire Envelope (`CnetFsResponseWire`):
```c
#pragma pack(push, 1)
typedef struct {
  int32_t status;               /* CNET_FS_OK (0) or negative error code */
  uint8_t isEof;                /* End-of-file indicator: 1 = EOF reached, 0 = more chunks follow */
  uint8_t reserved[3];          /* Alignment padding */
  uint64_t totalSize;           /* Total size in bytes of the target file or directory */
  uint32_t dataLength;          /* Actual byte count of appended data payload */
} CnetFsResponseWire;
#pragma pack(pop)
```

#### Directory Entry Wire Structure (`CnetFsDirEntry`):
```c
#pragma pack(push, 1)
typedef struct {
  char name[CNET_FS_MAX_NAME];  /* Entry name (e.g. "data.csv") */
  uint64_t sizeBytes;           /* File size in bytes (0 for directories) */
  uint32_t mode;                /* POSIX permissions mode */
  uint64_t modifiedTime;        /* POSIX epoch modification timestamp */
  uint8_t isDirectory;          /* 1 = directory, 0 = regular file */
} CnetFsDirEntry;
#pragma pack(pop)
```

---

## 5. Sliding Deduplication Window & Reliability

Pure UDP does not guarantee packet delivery order or uniqueness. In multi-hop switches or network retry loops, duplicate packets can arrive and corrupt state. `CNET` incorporates a **256-bit sliding deduplication window bitmap** (`uint64_t bitmap[4]`) tracked independently **per peer endpoint**:

```
Higher Sequence Numbers --->                                             <--- Older Packets
[ bit 63 ... bit 0 ]  [ bit 127 ... bit 64 ]  [ bit 191 ... bit 128 ]  [ bit 255 ... bit 192 ]
    Word 0                     Word 1                     Word 2                     Word 3
(S_max offset 0)           (offsets 64..127)         (offsets 128..191)         (offsets 192..255)
```

### Deduplication Logic ($O(1)$ Time Complexity):
1. **$S > S_{max}$ (Newer Sequence):**
   - Shift the entire 256-bit bitmap left by $(S - S_{max})$ bits.
   - Set bit 0 of Word 0 (representing $S$).
   - Update $S_{max} \leftarrow S$.
   - **Result:** `CNET_DEDUP_ACCEPTED`.
2. **$S \le S_{max}$ (In-Window Sequence):**
   - Calculate offset $d = S_{max} - S$.
   - If $d < 256$:
     - Check bit $d$ (`word = d / 64`, `bit = d % 64`).
     - If bit is set $\rightarrow$ **`CNET_DEDUP_DUPLICATE`** (silently dropped).
     - If bit is clear $\rightarrow$ Set bit $d$ and return **`CNET_DEDUP_ACCEPTED`** (in-window out-of-order packet accepted).
   - If $d \ge 256$:
     - Packet is older than window capacity $\rightarrow$ **`CNET_DEDUP_EXPIRED`** (dropped).

---

## 6. SIL 4 Runtime Diagnostics & Anomaly Detection

Every UDP handle continuously aggregates runtime diagnostic counters (`UdpStats`) in thread-safe memory:

```c
typedef struct {
  uint64_t packetsSent;      /* Total successfully transmitted UDP datagrams */
  uint64_t packetsReceived;  /* Total valid UDP datagrams processed */
  uint64_t bytesSent;        /* Cumulative outbound payload and header bytes */
  uint64_t bytesReceived;    /* Cumulative inbound payload and header bytes */
  uint64_t checksumErrors;   /* Packets dropped due to illicit CRC32 mismatches */
  uint64_t sequenceErrors;   /* Packets arriving out-of-order or triggering resync */
  uint64_t timeoutCount;     /* Inactivity timeout intervals triggered */
  uint64_t sendErrors;       /* Operating system socket send failures */
  uint64_t malformedPackets; /* Packets rejected due to truncated headers or bad magic */
} UdpStats;
```

These stats are queried via `UdpGetStats()` and formatted into a human-readable SIL 4 audit report:

```text
--- SIL 4 Diagnostics Report [Main-Gateway] ---
  Packets Sent:        1250
  Packets Received:    1250
  Bytes Sent:          65000 bytes
  Bytes Received:      65000 bytes
  Checksum Mismatches: 0 (Illicit dropped)
  Sequence Anomalies:  0 (Out-of-order/resync)
  Inactivity Timeouts: 0
  Socket Send Errors:  0
  Malformed Frames:    0
----------------------------------------------------
```

---

## 7. Complete API Reference with Code Examples

### Core UDP Transport API

#### 1. Initializing a UDP Server Node
```c
#include "udp.h"

UdpHandle serverHandle = {0};
UdpStatus status = InitUdpServer(
    &serverHandle, "0.0.0.0", 9000,
    OnMessageReceived,      /* Standard in-order packet callback */
    OnAsyncReceived,        /* Sequence mismatch / resync callback */
    OnIllicitReceived,      /* Corrupted checksum security callback */
    3000,                   /* Inactivity timeout in milliseconds */
    OnInactivityTimeout);   /* Inactivity callback */
```

#### 2. Initializing a UDP Client Node with Periodic Heartbeat
```c
UdpHandle clientHandle = {0};
char heartbeat[] = "{\"node\":\"Edge-01\",\"status\":\"ALIVE\"}";

UdpStatus status = InitUdpClient(
    &clientHandle, "127.0.0.1", 9000,
    0x01,                   /* MsgID / RNP_TYPE_PING */
    heartbeat, sizeof(heartbeat),
    1000,                   /* Transmission interval (ms) */
    OnPeriodicTx);          /* Periodic transmission callback */
```

#### 3. Unicast and Multi-Peer Transmissions
```c
/* Transmit to configured client destination */
UdpTransmit(&clientHandle, 0x0A, payload, payloadLen, true /* ordinality */);

/* Direct sendto transmission to explicit peer */
UdpSendTo(&serverHandle, "192.168.1.50", 9001, 0x0A, payload, payloadLen, true);

/* Broadcast to subnet */
UdpBroadcast(&serverHandle, 9000, 0x03, beaconPayload, beaconLen);
```

---

### QNET Synchronous IPC API

#### 1. Initializing IPC Engine and Attaching Channels
```c
#include "cnet_ipc.h"

CnetIpcHandle ipcHandle = {0};
InitCnetIpc(&ipcHandle, "127.0.0.1", 19003);

/* Attach Virtual Channel 0x1000 for synchronous RPC */
CnetChannelCreate(&ipcHandle, 0x1000, OnRpcService, NULL, &ipcHandle);

/* Attach Virtual Channel 0x2000 for non-blocking pulses */
CnetChannelCreate(&ipcHandle, 0x2000, NULL, OnPulseService, &ipcHandle);
```

#### 2. Server Request Callback and Synchronous Reply (`CnetReply`)
```c
static void OnRpcService(
    uint64_t transactionId, const UdpEndpoint *clientEndpoint,
    const void *payload, size_t payloadLength, void *userContext) {
  CnetIpcHandle *ipcServer = (CnetIpcHandle *)userContext;

  /* Process request payload... */
  char replyData[] = "STATUS=OK;RESULT=SUCCESS";

  /* Unblock caller with return status 0 */
  CnetReply(ipcServer, transactionId, clientEndpoint, 0x1000,
            replyData, strlen(replyData) + 1, 0);
}
```

#### 3. Client Synchronous RPC Request (`CnetSend`)
```c
char request[] = "GET_TELEMETRY";
char replyBuffer[128] = {0};
size_t actualReplyLen = 0;

/* Blocks calling thread until reply is received or 1000ms timeout expires */
CnetIpcStatus status = CnetSend(
    &clientIpc, "127.0.0.1", 19003, 0x1000,
    request, strlen(request) + 1,
    replyBuffer, sizeof(replyBuffer) - 1, &actualReplyLen,
    1000 /* timeoutMs */);

if (status == CNET_IPC_SUCCESS) {
  printf("Received Reply: %s\n", replyBuffer);
}
```

#### 4. Client Non-Blocking Pulse (`CnetSendPulse`)
```c
/* Dispatches pulse with 8-bit code 42 and 32-bit token 1001 */
CnetSendPulse(&clientIpc, "127.0.0.1", 19003, 0x2000, 42, 1001);
```

---

### Distributed Node Registry API

#### 1. Initializing Autonomous Discovery Engine
```c
#include "cnet_registry.h"

CnetRegistryHandle regHandle = {0};
InitCnetRegistry(
    &regHandle, "Edge-Sensor-01", NULL /* localGuid */,
    "127.0.0.1", 19002 /* listenPort */, 19001 /* broadcastPort */,
    50   /* beaconIntervalMs */,
    1000 /* nodeTimeoutMs */,
    OnNodeTopologyEvent, NULL);
```

#### 2. Resolving Path Space (`/net/<node_name>`)
```c
CnetNodeInfo info;
CnetStatus status = CnetRegistryResolve(&regHandle, "Main-Gateway", &info);

if (status == RNET_OK) {
  printf("Resolved '/net/Main-Gateway' -> %s:%u (State: %d)\n",
         info.ipString, info.port, info.state);
}
```

---

### Deduplication Window API

```c
#include "cnet_dedup.h"

CnetDedupWindow window;
CnetDedupInit(&window);

/* Returns CNET_DEDUP_ACCEPTED on first sequence */
CnetDedupResult r1 = CnetDedupCheckAndMark(&window, 10); // ACCEPTED

/* Returns CNET_DEDUP_DUPLICATE on retransmission */
CnetDedupResult r2 = CnetDedupCheckAndMark(&window, 10); // DUPLICATE

/* Out-of-order older sequence within 256 bits */
CnetDedupResult r3 = CnetDedupCheckAndMark(&window, 8);  // ACCEPTED
```

---

### Distributed Virtual File System (VFS) API

#### 1. Initializing and Exporting a Server Directory Tree
```c
#include "cnet_fs.h"

CnetIpcHandle serverIpc = {0};
InitCnetIpc(&serverIpc, "0.0.0.0", 19003);

/* Sandboxes and serves '/var/data/exports' on channel 0x3000 */
CnetFsStatus status = CnetFsServerInit(&serverIpc, CNET_FS_DEFAULT_CHANNEL, "/var/data/exports");
if (status == CNET_FS_OK) {
  printf("CNET File System Server active on Channel 0x3000\n");
}
```

#### 2. Listing Files on a Remote Node (`CnetFsListDir`)
```c
CnetFsDirEntry dirEntries[32];
size_t actualCount = 0;

/* Lists files under root ('/') on target node */
CnetFsStatus status = CnetFsListDir(
    &regHandle, &clientIpc, "Main-Gateway", "/",
    dirEntries, 32, &actualCount, 1000 /* timeoutMs */);

if (status == CNET_FS_OK) {
  for (size_t i = 0; i < actualCount; i++) {
    printf("%-6s %10llu bytes  %s\n",
           dirEntries[i].isDirectory ? "<DIR>" : "<FILE>",
           (unsigned long long)dirEntries[i].sizeBytes,
           dirEntries[i].name);
  }
}
```

#### 3. Uploading a File to Remote Node (`CnetFsUploadFile`)
```c
uint64_t bytesUploaded = 0;

/* Transfers local 'firmware.bin' to remote 'firmware.bin' in 2048-byte chunks */
CnetFsStatus status = CnetFsUploadFile(
    &regHandle, &clientIpc, "Main-Gateway",
    "./firmware.bin", "firmware.bin",
    &bytesUploaded, 1000 /* timeoutMs */);

if (status == CNET_FS_OK) {
  printf("Successfully uploaded %llu bytes over UDP!\n", (unsigned long long)bytesUploaded);
}
```

#### 4. Fetching / Downloading a File from Remote Node (`CnetFsFetchFile`)
```c
uint64_t bytesFetched = 0;

/* Fetches 'report.pdf' from remote node and saves to local disk */
CnetFsStatus status = CnetFsFetchFile(
    &regHandle, &clientIpc, "Main-Gateway",
    "report.pdf", "./local_report.pdf",
    &bytesFetched, 1000 /* timeoutMs */);

if (status == CNET_FS_OK) {
  printf("Successfully downloaded %llu bytes!\n", (unsigned long long)bytesFetched);
}
```

#### 5. Creating Remote Files & Directories (`CnetFsCreateFile`)
```c
/* Remote touch: creates an empty file */
CnetFsCreateFile(&regHandle, &clientIpc, "Main-Gateway", "telemetry.log", false /* isDir */, 1000);

/* Remote mkdir: creates a directory */
CnetFsCreateFile(&regHandle, &clientIpc, "Main-Gateway", "telemetry", true /* isDir */, 1000);
```

#### 6. Deleting Remote Files & Directories (`CnetFsRemoveFile`)
```c
/* Deletes remote file */
CnetFsRemoveFile(&regHandle, &clientIpc, "Main-Gateway", "telemetry.log", 1000);

/* Deletes remote empty directory */
CnetFsRemoveFile(&regHandle, &clientIpc, "Main-Gateway", "telemetry", 1000);
```

#### 7. Parsing Canonical QNET Paths (`CnetFsParsePath`)
```c
char nodeName[64];
char relPath[256];

CnetFsParsePath("/net/Main-Gateway/configs/network.json",
                nodeName, sizeof(nodeName),
                relPath, sizeof(relPath));
/* nodeName -> "Main-Gateway" */
/* relPath  -> "configs/network.json" */
```

---

## 8. Repository File Tree & Module Breakdown

```text
CNET/
├── CMakeLists.txt                 # CMake build definition (C23 standard, AppleClang / GCC)
├── main.c                         # Complete QNET Demo and CLI runtime application
├── README.md                      # Comprehensive architecture, API, and user guide
├── protocols/
│   ├── inc/
│   │   ├── Checksum.h             # High-speed CRC32 polynomial computation engine
│   │   ├── cnet_dedup.h           # 256-bit sliding deduplication window header
│   │   ├── cnet_fs.h              # Distributed Virtual File System (VFS) header
│   │   ├── cnet_ipc.h             # QNET Synchronous IPC & Virtual Channel header
│   │   ├── cnet_registry.h        # Distributed Node Registry & Discovery header
│   │   ├── protocol.h             # RNP wire framing, header formats, types, and flags
│   │   └── udp.h                  # POSIX BSD UDP transport layer header
│   └── src/
│       ├── Checksum.c             # CRC32 implementation matching POSIX cksum
│       ├── cnet_dedup.c           # Deduplication bitmap shift and mark implementation
│       ├── cnet_fs.c              # VFS chunked transfer, sandboxing, and directory server
│       ├── cnet_ipc.c             # Synchronous RPC, per-peer TID table, pulses, channels
│       ├── cnet_registry.c        # Autonomous beacons, node table, liveness tracker
│       ├── protocol.c             # RNP frame encode/decode, discover payload builder
│       └── udp.c                  # Core UDP socket engine, poll workers, self-pipes
└── tests/
    ├── test_protocol.c            # Framing, header encode/decode, bitmask validation
    ├── test_udp.c                 # Socket lifecycles, unicast, timeouts, fault injection
    ├── test_ipc.c                 # Synchronous CnetSend/Reply, pulses, concurrent RPC
    ├── test_registry.c            # Discovery beacons, /net/ resolution, node timeouts
    ├── test_dedup.c               # Sliding window deduplication and re-anchoring tests
    └── test_fs.c                  # Distributed VFS multi-chunk upload, fetch, list, remove
```

---

## 9. Build, Test, and Quality Assurance

### Prerequisites
- Clang / AppleClang (supporting `-std=gnu2x` / C23) or GCC 12+
- CMake 3.20+
- Ninja or Make

### Compilation Steps

```bash
# Configure debug build with Ninja generator
cmake -B cmake-build-debug -G Ninja

# Compile main binary and all 6 automated test targets
cmake --build cmake-build-debug
```

### Running Automated Test Suites via CTest

Execute all 6 automated test targets in batch mode:

```bash
ctest --test-dir cmake-build-debug --output-on-failure
```

```text
Test project /Users/kaustuv/Documents/Workspace/CLionProjects/CNET/cmake-build-debug
    Start 1: test_protocol
1/6 Test #1: test_protocol ....................   Passed    0.00 sec
    Start 2: test_udp
2/6 Test #2: test_udp .........................   Passed    1.01 sec
    Start 3: test_ipc
3/6 Test #3: test_ipc .........................   Passed    0.23 sec
    Start 4: test_registry
4/6 Test #4: test_registry ....................   Passed    0.40 sec
    Start 5: test_dedup
5/6 Test #5: test_dedup .......................   Passed    0.02 sec
    Start 6: test_fs
6/6 Test #6: test_fs ..........................   Passed    0.06 sec

100% tests passed, 0 tests failed out of 6

Total Test time (real) =   1.73 sec
```

---

## 10. Application Runtime Modes & Operational Guide

The executable `CNET` supports comprehensive runtime modes for system demonstrations, standalone daemon servers, and distributed file operations:

### Mode 1: Self-Contained Full System Demo (Default)
Runs an automated local loop demonstration executing all 7 QNET phases end-to-end:

```bash
./cmake-build-debug/CNET demo
```

```text
============================================================
  CNET (QNX 7.1 QNET ALTERNATIVE) FULL SYSTEM DEMONSTRATION
============================================================

[QNET PHASE 1] Bootstrapping Autonomous Node Registry & Discovery...
  -> Node 1: 'Main-Gateway' listening on port 19001
  -> Node 2: 'Edge-Sensor-01' listening on port 19002
[QNET PHASE 1] Both node registries active. Exchanging RNP_TYPE_DISCOVER beacons...
[QNET PATH RESOLUTION SUCCESS]
  '/net/Edge-Sensor-01' -> 127.0.0.1:19002 (State: ACTIVE)
  '/net/Main-Gateway'   -> 127.0.0.1:19001 (State: ACTIVE)

[QNET PHASE 2] Initializing QNET Synchronous IPC Transaction Engines...
  -> Attached Service Channel 0x1000 (Telemetry RPC)
  -> Attached Service Channel 0x2000 (Control Pulses)

[QNET PHASE 3] Executing Transparent Synchronous CnetSend (MsgSend) RPC...
  [CLIENT] Calling CnetSend to /net/Main-Gateway (Timeout = 1000ms)...
[GATEWAY IPC RPC] Received TID=0x3E9 from 127.0.0.1:19004 | Request="QUERY_DIAGNOSTICS_PAYLOAD"
[GATEWAY IPC RPC] Dispatched CnetReply for TID=0x3E9: "STATUS=OK;SENSOR_ACK=PROCESSED;TIMESTAMP=1792269566"
  [CLIENT] CnetSend unblocked successfully!
  [CLIENT] Received Reply (52 bytes): "STATUS=OK;SENSOR_ACK=PROCESSED;TIMESTAMP=1792269566"

[QNET PHASE 4] Executing Non-Blocking Asynchronous CnetSendPulse...
  [CLIENT] Pulse code=42, value=1001 dispatched non-blocking!
[GATEWAY IPC PULSE] Received non-blocking Pulse from 127.0.0.1:19004 | Code=42 | Value=1001

[QNET PHASE 5] Verifying 256-bit Sliding Deduplication Window Engine...
  -> Deduplication Bitmap rejected in-flight duplicate sequence numbers: PASS

[QNET PHASE 6] Simulating Corrupted Packet Injection (SIL 4 Checksum Integrity)...
  -> Injected frame with corrupted CRC: rejected at transport boundary: PASS

[QNET PHASE 7] Demonstrating Distributed Virtual File System Operations...
  -> Gateway File System Server initialized (Serving /tmp/cnet_gateway_export)
  [CLIENT] Creating remote file 'system_manifest.json' on Gateway...
  [CLIENT] Uploading 3500-byte telemetry log to Gateway over UDP...
  [CLIENT] Successfully uploaded 3500 bytes!
  [CLIENT] Querying Gateway directory listing ('/')...
    [<FILE>] system_manifest.json     (0 bytes)
    [<FILE>] telemetry_dump.bin       (3500 bytes)
  [CLIENT] Downloading 'telemetry_dump.bin' back from Gateway...
  [CLIENT] Successfully fetched 3500 bytes!
  [CLIENT] Removing remote file 'system_manifest.json'...
  -> Distributed File Operations verified: PASS

============================================================
  CNET (QNX 7.1 QNET ALTERNATIVE) DEMO COMPLETE: ALL PASS   
  - RPC Requests Serviced: 1
  - Pulses Serviced:       1
============================================================
```

### Mode 2: Main-Gateway Node Mode
Listens indefinitely on all network interfaces (`0.0.0.0:port`) for peer telemetry:

```bash
./cmake-build-debug/CNET gateway 9000
```
- Dispatches inbound telemetry datagrams to `OnGatewayMessageReceived`.
- Outputs SIL 4 diagnostic reports every 5 seconds.
- Handles `SIGINT` / `SIGTERM` gracefully, ensuring clean socket unbind and zero memory leaks.

### Mode 3: Edge-Sensor Node Mode
Runs as an autonomous IoT sensor publishing real-time telemetry to a remote Gateway:

```bash
./cmake-build-debug/CNET sensor 127.0.0.1 9000
```
- Establishes a 1000ms periodic heartbeat background thread.
- Publishes simulated environmental telemetry (temperature and barometric pressure) every 2 seconds.
- Performs idempotent teardown on `Ctrl+C`.

### Mode 4: Distributed File System Server (`fs-server`)
Launches the CNET Distributed Virtual File System server, exporting a local directory on a designated UDP port:

```bash
./cmake-build-debug/CNET fs-server 19003 /path/to/exported/directory
```
- Listens on all interfaces on port `19003` (registered to Virtual Channel `0x3000`).
- Enforces strict path traversal defenses against `..` attacks.
- Services concurrent remote directory listings, chunked file downloads, chunked file uploads, creations, and removals.

### Mode 5: Distributed File Operations (CLI)

The CLI tool enables transparent file operations directly against any remote CNET server (via IP:port or `/net/<node_name>`):

#### 1. Upload a File (`put`)
```bash
./cmake-build-debug/CNET put 127.0.0.1:19003 ./local_data.csv data.csv
```

#### 2. List Remote Directory (`ls`)
```bash
./cmake-build-debug/CNET ls 127.0.0.1:19003 /
```
```text
[CNET FS] Listing '/' on target '127.0.0.1:19003'...
TYPE    SIZE (BYTES)  NAME
----------------------------------------
<FILE>  32            data.csv
----------------------------------------
Total items: 1
```

#### 3. Create a Remote Directory (`mkdir`)
```bash
./cmake-build-debug/CNET mkdir 127.0.0.1:19003 logs
```

#### 4. Create an Empty Remote File (`touch`)
```bash
./cmake-build-debug/CNET touch 127.0.0.1:19003 logs/runtime.log
```

#### 5. Download a Remote File (`get`)
```bash
./cmake-build-debug/CNET get 127.0.0.1:19003 data.csv ./downloaded_data.csv
```

#### 6. Remove a Remote File or Directory (`rm`)
```bash
./cmake-build-debug/CNET rm 127.0.0.1:19003 data.csv
./cmake-build-debug/CNET rm 127.0.0.1:19003 logs/runtime.log
./cmake-build-debug/CNET rm 127.0.0.1:19003 logs
```

---

### Multi-Terminal Interactive Walkthrough

To observe multi-process networking across terminals:

1. **Terminal 1 (Start File System Server):**
   ```bash
   mkdir -p /tmp/cnet_export
   ./cmake-build-debug/CNET fs-server 19003 /tmp/cnet_export
   ```
2. **Terminal 2 (Perform File Client Operations):**
   ```bash
   # Upload a file
   echo "Hello from CNET Node" > ./local_sample.txt
   ./cmake-build-debug/CNET put 127.0.0.1:19003 ./local_sample.txt remote_sample.txt

   # List remote files
   ./cmake-build-debug/CNET ls 127.0.0.1:19003 /

   # Download the file
   ./cmake-build-debug/CNET get 127.0.0.1:19003 remote_sample.txt ./downloaded.txt
   cat ./downloaded.txt

   # Delete remote file
   ./cmake-build-debug/CNET rm 127.0.0.1:19003 remote_sample.txt
   ```
3. Press `Ctrl+C` in Terminal 1 to cleanly stop the server.

---

## 11. Comprehensive Test Suite Matrix

`CNET` is verified across **39 automated unit and integration tests** spanning 6 test suites:

### 1. Protocol Framing Suite (`test_protocol.c`)
- `test_rnp_header_roundtrip`: End-to-end 20-byte LE header serialization and deserialization.
- `test_rnp_all_message_types`: Verification of all 16 wire message types (`0x0` to `0xF`).
- `test_rnp_flags_and_priorities`: Verification of bitmasks, priority levels, and security flags.
- `test_rnp_channel_id_edges`: 48-bit channel ID packing and boundary conditions.
- `test_rnp_corrupt_and_invalid_headers`: Immediate rejection of corrupted magic numbers and malformed lengths.
- `test_rnp_frame_encode_decode`: Full frame payload and boundary verification.
- `test_rnp_discover_payload`: Discovery probe payload builder and string validation.
- `test_rnp_dual_channel_crc`: CRC32 polynomial computation verification.

### 2. UDP Transport Core Suite (`test_udp.c`)
- `test_udp_lifecycle_and_sentinels`: Handle sentinels, double-init protection, and idempotent teardown.
- `test_udp_invalid_arguments`: Defensive NULL-pointer validation and parameter bounds checking.
- `test_udp_unicast_transfer`: Reliable datagram transmission and callback delivery.
- `test_udp_payload_boundaries`: Zero-length and 8090-byte maximum payload boundary testing.
- `test_udp_sequence_mismatch_and_resync`: Ordinal sequence jumping and asynchronous callback resynchronization.
- `test_udp_checksum_corruption`: Rejection of corrupted datagrams at the transport boundary.
- `test_udp_inactivity_timeout`: Timer-based peer disconnect and `UDP_STATE_INACTIVE` transition.
- `test_udp_periodic_transmission`: Background worker thread timer precision and self-pipe wake-up.
- `test_udp_multi_peer_sendto`: Multi-destination transmission via `UdpSendTo`.
- `test_udp_broadcast_and_discovery`: Subnet broadcast probes via `UdpBroadcast`.
- `test_udp_multicast_join_leave`: IGMP multicast group membership join/leave verification.
- `test_udp_diagnostics_and_stats`: Accuracy of SIL 4 anomaly counters.
- `test_udp_buffer_size`: OS socket receive/send buffer tuning via `setsockopt`.
- `test_udp_high_throughput_burst`: 50-packet high-frequency transmission burst without packet drops.

### 3. QNET Synchronous IPC Suite (`test_ipc.c`)
- `test_ipc_lifecycle_and_channel_management`: Handle initialization, channel creation, collision detection, and teardown.
- `test_ipc_synchronous_request_reply`: Blocking `CnetSend` unblocked by server `CnetReply` with matching TID.
- `test_ipc_request_timeout`: Microsecond-accurate timeout expiration when server does not reply.
- `test_ipc_pulse_delivery`: Non-blocking one-way pulse delivery with code and value verification.
- `test_ipc_server_error_propagation`: Propagation of server-defined error codes back to caller.
- `test_ipc_concurrent_transactions`: Concurrent client threads executing simultaneous blocking RPC transactions against a single server.

### 4. Distributed Node Registry Suite (`test_registry.c`)
- `test_registry_lifecycle`: Registry allocation, handle sentinels, and clean teardown.
- `test_registry_mutual_discovery`: Autonomous beacon discovery and `/net/<node_name>` resolution between nodes.
- `test_registry_liveness_timeout`: Transition from `ACTIVE` to `SUSPENDED` upon peer heartbeat cessation.

### 5. Sliding Deduplication Window Suite (`test_dedup.c`)
- `test_dedup_lifecycle`: Window initialization, clearing, and boundary validation.
- `test_dedup_in_order`: In-order sequence progression across 500 packets.
- `test_dedup_immediate_duplicates`: Immediate detection and rejection of duplicate sequence numbers.
- `test_dedup_out_of_order`: In-window out-of-order sequence acceptance and duplicate marking.
- `test_dedup_window_boundaries_and_expiration`: Exact 255-slot window boundary verification and rejection of expired packets ($d \ge 256$).
- `test_dedup_large_jump`: Re-anchoring of the sliding window upon sequence jumps greater than 256 packets.

### 6. Distributed Virtual File System Suite (`test_fs.c`)
- `test_cnet_fs_path_parsing`: Canonical `/net/<node>/<path>` splitting and error boundary checks.
- `test_cnet_fs_end_to_end_operations`: Full end-to-end distributed VFS workflow:
  - Sandboxed server startup on Channel `0x3000`.
  - Remote directory creation (`mkdir`).
  - Remote file touch creation.
  - Multi-chunk 5000-byte upload over pure UDP (`CnetFsUploadFile`).
  - Remote directory listing verification (`CnetFsListDir`).
  - Multi-chunk 5000-byte file fetch/download (`CnetFsFetchFile`) with byte-for-byte MD5/CRC integrity comparison.
  - Remote file and directory removal (`CnetFsRemoveFile`).
  - Path traversal attack detection and rejection (`..`).
  - Server and client clean idempotent teardown.

---

## 12. License & Safety Disclaimer

Copyright (c) 2026. All rights reserved.

Developed for safety-critical, high-availability resilient network architectures.
Compliant with **IEC 61508 SIL 4** architectural principles and **MISRA C:2012** software directives.
