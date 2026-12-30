# CNET v5 Multipath Architecture (revision 4)

Protocol `v5` / Wire `v2` / Plugin ABI `v5`, no `v4` compatibility. This specification replaces earlier drafts.

**Revision history:**
- **rev 3:** added handling for any number and kind of links (§4.1, §6.3), and fixed gaps in rev 2 (6-candidate cap, standby replacement, starvation of working links, bypassed power budget, 3 s LoRa setup timeout, missing lossy-link retransmission).
- **rev 4 (source-verified):** resolved frame-type collision (`HERE = 0x23`, not `0x10`), fixed `cnet_try_before` `last_try == 0` 24.8-day wrap bug, fixed `cnet_plan` hard-limit dial admission to follow priority order instead of array index, added `PATH_BIND_OK` retransmit cache for lossy links, scoped `last_mut` to `(aid, instance)`, distinguished `CNET_ADMIT_CANCELLED` from `CNET_ADMIT_INDETERMINATE`, rejected `call_id == 0`, separated Lane 2 `BULK` (lossless) from `EVT` (drop-oldest), listed new wire status codes for `cnet_status.h`, aligned `LITE` pool sizing (`12 × 512 B` vs `v4`'s `16 × 512 B`), and noted existing ESP32 NimBLE / BLE static buffer allocations.

Timer and size values are starting points to be measured on hardware.

---

## 0. Defects fixed from revisions 2 and 3

| # | Problem | Fix here |
|---|---|---|
| 1 | Phase 1 needs standby paths and grace recovery, but `PATH_BIND` was in Phase 2 | `PATH_BIND` and dedup move to Phase 1 |
| 2 | `resource_mask` rule stops Wi-Fi ever leaving `COLD` while BLE (same 2.4 GHz bit) is `ACTIVE` | Resource conflict only limits standbys, never upgrades or failover (§4) |
| 3 | Once a dedup slot is reused or expires (2 s), a late retry can run `gpio.toggle` again | Sliding `call_id` window (§10) |
| 4 | LTE/LoRa `dial_delay_ms` = 5000 equals the 5000 ms grace, so they can never save a session | Boot delays separated from failover delays; safety and session timers split (§7) |
| 5 | Idle probe is 500 ms in one section and 2 s in another | Per-link `probe_ms` / `dead_ms` (§4) |
| 6 | Brownout Wi-Fi scores 1920 and BLE 1945: a gap of 25 against a margin of 100, so no switch | Health class decides first, score second (§6) |
| 7 | A replayed `PATH_BIND` can occupy a path slot | Bind sequence number and key confirmation (§8) |
| 8 | TX queues live on the path, so queued frames are stranded when it dies | Queues move to the session (§9) |
| 9 | RTT sampled from RPC replies includes handler time, so slow calls look like a bad link | `CALL_ACK` (§10) |
| 10 | `PATH_CTRL` is unacknowledged | Full-state, acknowledged (§8) |
| 11 | Flap penalty lives on the path and is lost when the path is destroyed | Moves to the route candidate |
| 12 | Pre-warm bypasses the power budget | Power budget is never bypassed |
| 13 | "+72 B" RAM figure omits pool blocks | Recalculated vs `v4` `LITE` (`16 × 512 B` pool) (§12) |
| 14 | `HERE = 0x10` collides with `CNET_T_CALL = 0x10` in `cnet_frame.h` | Moved `WHO` / `HERE` to `0x22` / `0x23` (§8) |
| 15 | `cnet_try_before` signed compare against `last_try == 0` breaks when `now_ms > INT32_MAX` (observed on macOS at `~2.966e9 ms`) | Explicit `bool tried` flag (§6.3) |
| 16 | `cnet_plan` hard-limit loop drops dials by raw array index | Admit kept dials by priority (`trans` → `extra` → `standby` by score) (§6.3) |
| 17 | Lost `PATH_BIND_OK` causes retransmit of identical `PATH_BIND` to fail `bind_seq <= last_accepted` | Cache and resend `PATH_BIND_OK` while pending key confirmation (§8.1) |
| 18 | `last_mut` per ability lets `gpio/4` supersede `gpio/2` | Scope `last_mut` to `(aid, instance)` (§10.2) |
| 19 | `CANCEL` overtaking `CALL` reported `INDETERMINATE` instead of definitely not run | Separate `cancelled` bitmask in `cnet_callwin` (§10.2) |
| 20 | Lane 2 mixed non-droppable `BULK` with drop-oldest `EVT` | Split into `BULK` (backpressure) and `EVT` (drop-oldest) sub-queues (§9) |

---

## 1. Invariants

Every module and test must keep these.

1. One `cnet_session` per peer `node_id`. Paths are disposable; session state survives them.
2. A mutating call runs **at most once** per session. If the outcome is unknown, the caller gets `CNET_E_INDETERMINATE`. True exactly-once is not achievable across reboots.
3. An AEAD `(key, nonce)` pair is never reused.
4. Unauthenticated or replayed input never changes session state, evicts a path or extends a hold.
5. Held outputs are released within `hold_ms` of losing authenticated contact.
6. Every table, queue and wait is bounded, with defined full and timeout behaviour.
7. Failover needs no heap allocation.

**Switchover time = detection time + switch time.**

| Case | Target |
|---|---|
| Local link-down event, standby ready | < 50 ms |
| Silent failure, standby ready | ≤ `dead_ms` + 50 ms (about 1.55 s on Wi-Fi/serial) |
| Silent failure, BLE `COLD` | about 3.2 s estimated (1.5 detect + 1.5 connect + bind); measure (~1.8 s margin inside 5 s `hold_ms`) |
| Brownout (lossy but alive) | two missed acks + 300 ms |

---

## 2. Architecture

```mermaid
flowchart TD
    APP[Abilities, RPC, watches] --> S
    subgraph S[cnet_session, one per node_id]
        ID[identity, master_secret, epoch]
        Q[TX lanes: RT, REL, BULK, EVT unsealed frames]
        D[call window, reply slots, holds, watches]
        SCH[path selector]
    end
    SCH --> P0[path ACTIVE: keys, counters, rx, health]
    SCH --> P1[path STANDBY]
    SCH --> P2[transition slot: upgrade or pending bind]
    P0 --> L0[cnet_link]
    P1 --> L1[cnet_link]
    P2 --> L2[cnet_link]
    C[cnet_route_cand: address, flap, backoff, last srtt, proven] -.dial.-> P2
```

| Object | Owns | Lifetime |
|---|---|---|
| `cnet_session` | peer identity and abilities, trust, export/ro masks, `master_secret`, `session_epoch`, TX lanes, call state, holds, watches | until `session_ms` of silence or peer restart |
| `cnet_path` | link, `conn`, `path_sid`, max frame, keys, IVs, counters, rx reassembly, health | one connection |
| `cnet_route_cand` | `(node_id, link, addr)`, flap penalty, backoff level, last RTT, `tried`, `proven`, `pinned` | survives paths |

**Path slots** come from one global pool: `CNET_PATH_SLOTS` = 6 (`LITE`), 128 (`FULL`). Per peer: 1 active, 1 standby (`FULL`: 2) and 1 transition slot. An `ACTIVE` request may evict a standby; nothing evicts an `ACTIVE`.

### 2.1 Link send contract

```c
size_t      (*writable)(void *conn);   /* largest whole frame accepted now */
cnet_status (*send)(void *conn, const uint8_t *frame, size_t len);
/* OK = link copied the whole frame. BUSY = link took nothing. */
```

The core checks `writable()` **before** sealing into the shared `tx_scratch`. After sealing, anything other than `OK` closes the path. Partial socket/UART writes are finished inside the link from its own buffer. This prevents scratch overwrite and half-sent frames.

### 2.2 Threading and plugin lifetime

- One core thread owns all state. Link tasks and callbacks only post events to it.
- Every event carries a `{slot, generation}` handle. A stale generation is dropped, so a late "disconnected" from an old socket cannot kill a new path.
- `blk_alloc` / `blk_free` are thread-safe.
- Plugin unload: stop new dials, close its paths (normal failover), wait for the plugin to confirm no more callbacks (matching `ble_macos_destroy`'s `dispatch_sync` drain), then unload the library.

---

## 3. Discovery and candidates

Discovery is unauthenticated, so treat it as hints.

- Ignore your own `node_id`.
- Candidates come from one global pool: 32 (`LITE`) / 512 (`FULL`). One peer may use up to `CNET_MAX_LINKS` (16 / 64), so every link to it is remembered.
- When the pool is full, evict the unproven entry seen longest ago. Never evict one that is in use, `pinned` or `proven` (has authenticated). Unproven entries may fill at most half.
- Media without discovery (UART, SPI, I2C, CAN, LoRa) send `WHO` and answer `HERE {node_id}` on each configured port or address. This also supplies the `node_id_r` that `PATH_BIND` needs.
- A full peer table rejects new peers. It never evicts a session that has holds.
- `CNET_MAX_LINKS` is independent of the 32-bit ability-owner mask. Use `1ull << i`.

---

## 4. Link profiles

`caps` is mandatory on `cnet_link_ops` ([cnet_plugin.h](../backend/include/cnet/cnet_plugin.h#L186-L197)).

```c
typedef struct cnet_link_caps {
    uint8_t  base_pref, standby_mode, cost_tier, flags;
    uint8_t  fault_domain, power_units;
    uint16_t dial_delay_ms;      /* initial bring-up only */
    uint16_t max_frame_hint;
    uint16_t reserved;
    uint32_t resource_mask;      /* RF / bus contention; not billing */
    uint32_t bw_kbps;
    uint32_t probe_ms, dead_ms;  /* dead_ms >= 3 * probe_ms */
    uint32_t setup_ms;           /* dial, handshake and bind deadline */
} cnet_link_caps;
```

| Link | pref | standby | cost | domain | power | boot delay | probe / dead ms | setup ms |
|---|--:|---|--:|---|--:|--:|---|--:|
| PCIe | 250 | HOT | 0 | PCIE | 1 | 0 | 100 / 300 | 1000 |
| Ethernet | 240 | HOT | 0 | LAN | 1 | 0 | 500 / 1500 | 3000 |
| Wi-Fi TCP | 220 | HOT | 0 | LAN | 3 | 0 | 500 / 1500 | 3000 |
| USB serial | 200 | HOT | 0 | CABLE | 0 | 0 | 500 / 1500 | 3000 |
| SPI | 190 | HOT | 0 | BOARD | 0 | 0 | 100 / 300 | 1000 |
| CAN FD | 170 | HOT | 0 | CAN | 1 | 0 | 200 / 600 | 2000 |
| UART / RS-485 | 160 | HOT | 0 | CABLE | 0 | 0 | 500 / 1500 | 3000 |
| BT Classic | 150 | COLD | 1 | LOCAL_RF | 1 | 500 | 1000 / 3000 | 8000 |
| BLE | 140 | COLD | 1 | LOCAL_RF | 1 | 500 | 1000 / 3000 | 4000 |
| CAN classic | 130 | HOT | 0 | CAN | 1 | 0 | 500 / 1500 | 3000 |
| LTE | 120 | COLD | 3 | WAN | 5 | 5000 | 5000 / 15000 | 10000 |
| I2C | 110 | HOT | 0 | BOARD | 0 | 0 | 500 / 1500 | 3000 |
| LoRa | 80 | COLD | 2 | SUBG | 2 | 5000 | 30000 / 90000 | 30000 |

All values can be overridden in `cnetd.ini`. Links sharing a controller or pins (for example a LoRa module on the same SPI bus as an SPI link) must share a `resource_mask` bit.

- `HOT`: kept as standby. `WARM`: kept only if no `HOT` standby exists. `COLD`: connected only when needed.
- **Resource mask is soft.** It stops two conflicting links being *kept* together. Upgrade, pre-warm and failover may overlap them briefly.
- **Power budget is hard.** If a candidate does not fit, drop standbys first. If it still does not fit, dial only after `ACTIVE` is `DOWN`.
- When choosing a standby, prefer (+200) a `fault_domain` different from `ACTIVE`.
- Each node applies its **own** caps and budget. The peer can refuse a path (§8).

`CNET_LINKF_INITIATOR_ONLY` replaces the `a->kind == 2u` check currently in [cnet_core.c](../backend/src/cnet_core.c#L444).

---

### 4.1 Adding any medium

The core never looks at a link's name. A plugin for a new medium provides `send`, `writable`, connect/close and its `caps`, and the core is unchanged. Each plugin must:

- deliver **whole frames**, doing its own segmentation and reassembly;
- add a length and CRC on raw wires;
- report link up/down wherever the hardware can tell;
- set `RELIABLE_ORDERED` only if it truly guarantees that;
- return `BUSY` when an airtime or duty-cycle limit is reached.

| Medium | What its plugin must handle |
|---|---|
| Ethernet, Wi-Fi | Length framing over TCP, mDNS. A UDP variant is not reliable-ordered |
| USB serial, UART, RS-485 | COBS or SLIP plus CRC, resync after noise, RS-485 turn-taking |
| SPI, I2C | The peripheral cannot start a transfer: use a data-ready line or poll within `probe_ms`. Recover a stuck I2C bus |
| CAN, CAN FD | Segmentation (ISO 15765-2 style) over 8 or 64 byte frames, CAN IDs per peer pair, bus-off reported as link down |
| PCIe | Shared-memory ring with doorbell interrupt, or a virtual network device. Surprise removal reported as link down |
| Bluetooth Classic, BLE | Length framing and MTU segmentation |
| LoRa | Fragmentation with per-fragment retry, duty-cycle budget |

**Links that are not reliable-ordered:** the core retransmits handshake, bind, `PATH_CTRL` and `CALL` frames, doubling the RTO each time. After `CALL_ACK` it keeps retrying slowly until the reply arrives or the call times out. The dedup rules in §10 make this safe. Events are not retransmitted.

---

## 5. Path lifecycle

```mermaid
stateDiagram-v2
    [*] --> IDLE
    IDLE --> DIALING: needed
    DIALING --> BINDING: transport up
    BINDING --> STANDBY: key confirmed
    STANDBY --> ACTIVE: promoted
    ACTIVE --> DRAINING: replaced
    DRAINING --> ACTIVE: replacement failed
    DRAINING --> STANDBY: keepable
    DRAINING --> IDLE: not keepable
    DIALING --> BACKOFF: error or timeout
    BINDING --> BACKOFF: reject or setup_ms
    STANDBY --> BACKOFF: dead
    ACTIVE --> BACKOFF: dead
    BACKOFF --> IDLE: timer or link-up event
```

`DRAINING` ends when no call awaits a reply on it, or after 2 × RTO.

**What to dial** is decided by `cnet_plan` (§6.3). The dialer that carries it out follows these rules:
- A candidate becomes `present` after its `dial_delay_ms` at boot. With no `ACTIVE`, cost 2–3 links wait only 1000 ms.
- At most 2 (`LITE`) / 4 (`FULL`) dials per peer and 4 / 16 per node. Cancel any dial that drops out of the plan, and close it if it completes anyway. Do not start a duplicate dial for a link already marked `dialing`.
- Each dial and handshake has the link's `setup_ms` deadline.

**Backoff** (±25 % jitter): 2, 4, 8, 16, 30 s while an `ACTIVE` exists. With **no** `ACTIVE`: 0.25, 0.5, 1 s (cost 2–3: cap 5 s). Apply it after a failed dial, a dead path, or closing a sick link. A healthy link closed because a better one took over gets **none**. Reset on a local link-up event and after 60 s stable. A link dropped while `DEGRADED` rejoins as `DEGRADED`.

**Who dials.** The side that can (`INITIATOR_ONLY`). If both can, the decision owner dials; the other side dials only after 2 s with no path. If two connections exist for the same pair on one link, keep the one dialled by the lower `node_id`.

**One full handshake per peer at a time.** Other links wait for `READY`, then use `PATH_BIND`. A handshake exceeding `setup_ms` is aborted and the next link tries. On crossed `HELLO`s, the lower `node_id`'s wins.

**Decision owner:** `FULL` over `LITE`, otherwise the lower `node_id`.

**Peer restart or forgotten session.** `PATH_BIND_REJECT` is unauthenticated, so it is only a hint: run a full handshake on that new path, leaving old paths alone. Once it authenticates, replace the old session: release holds, fail unreplied mutating calls with `INDETERMINATE`, then `on_peer_lost` / `on_peer_ready`. Never retransmit a mutating call into a new `session_epoch`. If `peer_inst` alternates between two values 3 times in 60 s, report `CNET_E_DUP_ID` (cloned `node_id`) and stop replacing.

---

## 6. Health and selection

### 6.1 Health class (per path, with hysteresis)

| Class | Enter | Leave |
|---|---|---|
| `GOOD` | default | |
| `DEGRADED` | `R < 600` (two missed acks from start) | `R >= 850` (about 18 clean probes) |
| `DOWN` | link error, no authenticated RX for `dead_ms` on `ACTIVE`, 3 missed probes on standby, or `R < 300` | rebind |

`R` (0..1000, starts at 900): success `R += (1000 - R + 15) >> 4`; failure `R -= (R + 3) >> 2`. The `+15` prevents integer truncation from stalling `R` at 985.

### 6.2 Score (compares paths of the same class)

```c
lat = min(srtt + 2 * rttvar, 600);
score = (base_pref << 3) - cost_tier * 120 - lat - flap;
```

For a link that is not connected, use its last measured latency, or 0 if it was never measured.

| Healthy example | Ethernet | Wi-Fi | Serial | BLE | LTE | LoRa |
|---|--:|---:|---:|---:|---:|---:|
| score | 1919 | 1748 | 1581 | 945 | 510 | -100 |

`flap` (0..1000, on the candidate): +250 per unexpected drop or demotion; decays 4 per second, computed from elapsed time (`max(0, f0 - dt_ms / 250)`), not per tick.

### 6.3 The selector

There are no per-event cases. On every change (link up or down, health, timer) the selector recomputes from the current state, so any number of links failing and appearing in any order goes through the same code.

- `cnet_select` picks which connected path carries traffic. A failed `ACTIVE` is replaced at once. A healthier path takes over after 300 ms. A better-scoring one needs +100 for 1500 ms and 5000 ms on the current path.
- `cnet_plan` picks which links to keep connected: active, standbys and at most one link in transition, within the path-slot and power limits. A better standby is connected before the old one is closed, unless the power budget forces the close first.
- **Intentional power trade-off:** under the hard power budget, a `DEGRADED`-but-alive link (e.g. Wi-Fi = 3) blocks a high-power fallback (e.g. LTE = 5 when `max_power = 6`) until `ACTIVE` transitions to `DOWN`.

```c
enum { CNET_DOWN, CNET_DEGRADED, CNET_GOOD };
enum { CNET_STBY_HOT, CNET_STBY_WARM, CNET_STBY_COLD };

typedef struct {
    uint8_t  standby_mode, fault_domain, power_units;
    uint32_t resource_mask;
    bool     present;          /* link up, peer seen, not backing off */
    bool     connected;        /* authenticated path exists */
    uint8_t  health;           /* valid when connected */
    int32_t  score;            /* measured, or estimated if not connected */
    bool     challenging;
    uint32_t challenge_since;
    bool     dialing;          /* set by the dialer */
    bool     tried;            /* false until first dial attempt (avoids 24.8-day wrap) */
    uint32_t last_try;         /* valid when tried == true */
} cnet_cand;

typedef struct { int active; uint32_t active_since; uint64_t standby; } cnet_sel;
typedef struct { uint64_t dial, close; } cnet_actions;

#define BIT(i) ((uint64_t)1 << (i))

static bool cnet_usable(const cnet_cand *c) {
    return c->present && c->connected && c->health != CNET_DOWN;
}

/* Does a outrank b? Health, then score, then index. */
static bool cnet_above(const cnet_cand *c, int a, int b) {
    if (b < 0) return true;
    if (c[a].health != c[b].health) return c[a].health > c[b].health;
    if (c[a].score != c[b].score) return c[a].score > c[b].score;
    return a < b;
}

/* Which connected path carries traffic. */
static void cnet_select(cnet_cand *c, int n, cnet_sel *s, uint32_t now) {
    int cur = s->active, pick = -1;
    bool failed = cur < 0 || !cnet_usable(&c[cur]);

    for (int i = 0; i < n; i++) {
        if (!cnet_usable(&c[i]) || i == cur) { c[i].challenging = false; continue; }
        if (!failed) {
            bool rescue  = c[i].health > c[cur].health;
            bool upgrade = c[i].health == c[cur].health && c[i].score >= c[cur].score + 100;
            if (!rescue && !upgrade) { c[i].challenging = false; continue; }
            if (!c[i].challenging) { c[i].challenging = true; c[i].challenge_since = now; }
            uint32_t held = now - c[i].challenge_since;
            if (rescue ? held < 300 : held < 1500 || now - s->active_since < 5000) continue;
        }
        if (cnet_above(c, i, pick)) pick = i;
    }
    if (failed || pick >= 0) {                 /* on failure there is no waiting */
        s->active = pick;
        s->active_since = now;
        for (int i = 0; i < n; i++) c[i].challenging = false;
    }
}

/* Search order when something is broken: finish a dial in progress, then
   never-tried links, then the link tried longest ago, then score. */
static bool cnet_try_before(const cnet_cand *c, int a, int b) {
    if (b < 0) return true;
    if (c[a].dialing != c[b].dialing) return c[a].dialing;
    if (c[a].tried != c[b].tried) return !c[a].tried;
    if (c[a].tried && c[a].last_try != c[b].last_try)
        return (int32_t)(c[a].last_try - c[b].last_try) < 0;
    return c[a].score > c[b].score;
}

/* Which links should be connected. */
static cnet_actions cnet_plan(const cnet_cand *c, int n, cnet_sel *s,
                              int n_standby, int max_power) {
    cnet_actions a = {0, 0};
    int act = s->active;

    for (int i = 0; i < n; i++)
        if (c[i].connected && c[i].health == CNET_DOWN) a.close |= BIT(i);

    if (act < 0) {                             /* nothing works: race the two best */
        int used = 0;
        for (int k = 0; k < 2; k++) {
            int best = -1;
            for (int i = 0; i < n; i++)
                if (c[i].present && !c[i].connected && !(a.dial & BIT(i)) &&
                    used + c[i].power_units <= max_power &&
                    cnet_try_before(c, i, best)) best = i;
            if (best >= 0) { a.dial |= BIT(best); used += c[best].power_units; }
        }
        return a;
    }

    uint64_t want = BIT(act);
    int power = c[act].power_units;
    uint32_t res = c[act].resource_mask;

    for (int k = 0; k < n_standby; k++) {
        int best = -1; int32_t best_v = 0;
        for (int i = 0; i < n; i++) {
            if (!c[i].present || (want & BIT(i)) || c[i].standby_mode == CNET_STBY_COLD) continue;
            if ((c[i].resource_mask & res) || power + c[i].power_units > max_power) continue;
            int32_t v = c[i].score
                      + (c[i].fault_domain != c[act].fault_domain ? 200 : 0)
                      + ((s->standby & BIT(i)) ? 100 : 0)          /* incumbent */
                      - (c[i].standby_mode == CNET_STBY_WARM ? 10000 : 0);
            if (best < 0 || v > best_v) { best = i; best_v = v; }
        }
        if (best < 0) break;
        want |= BIT(best); power += c[best].power_units; res |= c[best].resource_mask;
    }
    s->standby = want & ~BIT(act);

    /* transition slot: only ONE non-standby link at a time */
    int trans = -1;
    bool good_backup = false;
    for (int i = 0; i < n; i++) {
        if (c[i].challenging && !(want & BIT(i)) && cnet_above(c, i, trans)) trans = i;
        if (i != act && cnet_usable(&c[i]) && c[i].health == CNET_GOOD) good_backup = true;
    }
    if (trans >= 0) want |= BIT(trans);        /* never close a pending upgrade */

    /* if the slot is free: dial a clearly better link, or any rescue for a sick ACTIVE */
    bool sick = c[act].health == CNET_DEGRADED && !good_backup;
    int extra = -1;
    for (int i = 0; i < n && trans < 0; i++) {
        if (!c[i].present || c[i].connected || (want & BIT(i))) continue;
        if (!sick && c[i].score < c[act].score + 100) continue;
        if (c[act].power_units + c[i].power_units > max_power) continue;
        if (extra < 0 || cnet_try_before(c, i, extra)) extra = i;
    }
    if (extra >= 0) {
        if (power + c[extra].power_units > max_power)    /* drop idle standbys first */
            for (int i = 0; i < n; i++)
                if ((s->standby & BIT(i)) && !c[i].challenging) want &= ~BIT(i);
        want |= BIT(extra);
    }

    bool ready = true;                         /* make before break */
    for (int i = 0; i < n; i++) {
        if ((want & BIT(i)) && !c[i].connected) { a.dial |= BIT(i); ready = false; }
    }
    for (int i = 0; i < n; i++)
        if (ready && c[i].connected && !(want & BIT(i))) a.close |= BIT(i);

    /* power and path slots are hard limits: close unwanted links first,
       then admit dials in priority order (trans -> extra -> standby by score) */
    int max_paths = n_standby + 2;             /* active, standbys, transition */
    int paths = 0, watts = 0;
    for (int i = 0; i < n; i++)
        if (c[i].connected || (a.dial & BIT(i))) { paths++; watts += c[i].power_units; }
    if (paths > max_paths || watts > max_power) {
        paths = 0; watts = 0;
        for (int i = 0; i < n; i++) {
            if (c[i].connected && !(want & BIT(i))) a.close |= BIT(i);
            if (c[i].connected && !(a.close & BIT(i))) { paths++; watts += c[i].power_units; }
        }
        uint64_t pending = a.dial, keep = 0;
        while (pending) {
            int pick = -1, pick_pri = -1;
            for (int i = 0; i < n; i++) {
                if (!(pending & BIT(i))) continue;
                int pri = (i == trans) ? 2 : (i == extra) ? 1 : 0;
                if (pick < 0 || pri > pick_pri ||
                    (pri == pick_pri && c[i].score > c[pick].score)) {
                    pick = i; pick_pri = pri;
                }
            }
            pending &= ~BIT(pick);
            if (paths < max_paths && watts + c[pick].power_units <= max_power) {
                keep |= BIT(pick);
                paths++; watts += c[pick].power_units;
            }
        }
        a.dial = keep;
    }
    return a;
}
```

`cnet_cand` is the selector's view of one peer's `cnet_route_cand` entries plus their live paths. `n_standby` is 1 (`LITE`) / 2 (`FULL`), and `n` is at most 64. A standby in a different fault domain gets +200, so the standby is the best **backup**, which is not always the second-highest score.

When `ACTIVE` goes silent, `PING` every standby at once. If the promoted path does not answer within RTO, mark it `DOWN` and take the next.

### 6.4 Multi-link churn example

| Time | Event | Active | Standby |
|---|---|---|---|
| 0.2 s | 6 links up: Ethernet, Wi-Fi, serial, CAN FD, SPI, BLE | Ethernet | Serial |
| 10.1 s | Ethernet fails | Serial, at once | Wi-Fi |
| 15.1 s | Wi-Fi outscores serial for long enough | Wi-Fi | Serial |
| 21.7 s | PCIe, LTE, LoRa, I2C come up: 9 links | PCIe, after the dwell | Wi-Fi |
| 30.1 s | PCIe fails | Wi-Fi, at once | Serial |

"At once" applies to failures the hardware reports. A silent failure adds `dead_ms` for that link.

### 6.5 RTT and RTO

Sample only from `PONG`, `CALL_ACK` or an immediate `REPLY`, never from a retransmitted call.

```c
/* first sample: srtt8 = s << 3; rttvar4 = s << 1; */
int32_t err = s - (srtt8 >> 3);
srtt8   += err;
rttvar4 += abs(err) - (rttvar4 >> 2);

rto = (srtt8 >> 3) + max(rttvar4, 50) + (len * 8) / bw_kbps;   /* ms */
rto = clamp(rto, 80, dead_ms);
```

---

## 7. Timers: safety is separate from session state

Both count from the last **authenticated** frame received on any path.

| Timer | Default | On expiry |
|---|--:|---|
| `hold_ms` | 5000 | Release held outputs, increment `hold_gen`. Keys and call state remain |
| `session_ms` | 30000 | Destroy the session; full handshake needed. Must exceed `hold_ms` |

- A path whose `dead_ms >= hold_ms` (LTE, LoRa by default) cannot sustain holds: new holds are refused, and switching to it releases existing ones. Raising `hold_ms` is an explicit configuration choice.
- `hold_gen` travels in `PING`/`PONG` and `PATH_BIND_OK`. A changed value tells the other side its holds are gone. Never re-apply them automatically.
- Compare times wrap-safely: `(int32_t)(now - deadline) >= 0`.

---

## 8. Wire protocol

10-byte header as in [cnet_frame.h](../backend/include/cnet/cnet_frame.h#L32-L40), `sid` renamed `path_sid`. **Define every type and field below in Phase 1**, so wire `v2` never changes shape.

Existing frame IDs kept non-overlapping (`CALL=0x10`, `REPLY=0x11`, `EVENT=0x12`, `CANCEL=0x13`, `CLOSE=0x30`, `ERROR=0x7F`):

| Type | Value | Payload |
|---|---|---|
| `PATH_BIND` | 0x09 | `node_id_i, node_id_r, epoch, bind_seq, nonce_i[16], max_frame, mac[32]` |
| `PATH_BIND_OK` | 0x0A | `path_sid, nonce_r[16], max_frame, status, hold_gen, mac[32]` |
| `PATH_CTRL` | 0x0B | `ctrl_seq, active_sid` |
| `PATH_CTRL_ACK` | 0x0C | `ctrl_seq, status` |
| `PATH_BIND_REJECT` | 0x0D | `reason` (unauthenticated) |
| `CALL_ACK` | 0x0E | `call_id` |
| `PING` / `PONG` | 0x20 / 0x21 | `token, rx_high_seq, hold_gen` |
| `WHO` / `HERE` | 0x22 / 0x23 | `node_id` (unauthenticated hint) |

New wire status codes to add to [cnet_status.h](../backend/include/cnet/cnet_status.h) (and widen `cnet_status_to_wire()` below `-11`):
- `CNET_E_INDETERMINATE = -12` (mutating call may have run; outcome unknown)
- `CNET_E_SUPERSEDED = -13` (not run; newer mutating command ran on the same `(aid, instance)`)
- `CNET_E_TOO_BIG = -14` (frame exceeds new path's `max_frame`; for replies, call **did** run)
- `CNET_E_DUP_ID = -15` (duplicate/cloned `node_id` detected)
- `CNET_E_CANCELLED = -16` (cancelled before execution; definitely not run)

### 8.1 Binding a further link (1 RTT)

```
k_bind   = HKDF(master_secret, "cnet-bind")
mac_i    = HMAC(k_bind, "cnet-bind-i" || all preceding PATH_BIND bytes)
mac_r    = HMAC(k_bind, "cnet-bind-r" || whole PATH_BIND || preceding OK bytes)
prk_path = HKDF-Extract(salt = nonce_i || nonce_r, ikm = master_secret)
k, iv    = HKDF-Expand(prk_path, "cnet-p-{key|iv}-{i2r|r2i}" || le16(path_sid))
```

- The MAC covers **every** field, including `max_frame` and `status`.
- `bind_seq` must exceed the last accepted value; update it only after the MAC verifies.
- **Lost `PATH_BIND_OK` recovery:** while a path is still pending key confirmation, if a retransmitted `PATH_BIND` carries the exact `(pending.bind_seq, pending.nonce_i)` and verifies `mac_i`, resend the cached `PATH_BIND_OK` instead of rejecting.
- **Key confirmation:** the responder holds the path as pending until a valid AEAD frame arrives on the new keys. A pending path evicts nothing and stops no timer.
- Before authentication: at most 1 (`LITE`) / 4 (`FULL`) pending connections, a `setup_ms` deadline and a small frame limit.
- `path_sid` is non-zero and unique among live and pending paths.
- `CNET_AUTH_NONE`: no `PATH_BIND`, so one path per peer and **no failover**.
- PSK rotation destroys sessions.

### 8.2 Receiving

- `RELIABLE_ORDERED` links: `seq` must be exactly the next value, else close the path.
- Other links (LoRa, datagram): 64-entry sliding replay window. Drop duplicates.
- Count 8 consecutive authentication failures, then close the path.
- Rebind before the wire `seq` or the AEAD counter can wrap.

### 8.3 Liveness

- Send `PING` on `ACTIVE` when nothing authenticated has been **received** for `probe_ms`, and repeat every `probe_ms` while silent. Outgoing data does not suppress it.
- Standby: probe every 5 s, backing off to 30 s. `DEGRADED`: every `probe_ms`.
- One-way failure: record `tx_seq` at each `PING`. If `PONG`s arrive but `rx_high_seq` has not passed the value from two probes ago, the transmit direction is dead.

### 8.4 Path control

`PATH_CTRL` states which path is active (not a delta). Send it on the new path and retransmit until acknowledged. Apply only a newer `ctrl_seq` (serial-number compare). The non-owner may refuse (`status`), and if its current path dies it moves its own TX immediately without waiting. Both sides accept valid frames on any authenticated path.

---

## 9. TX scheduling

Lanes belong to the **session**. A path is chosen, and the frame sealed, at dequeue. `PING`, `PONG` and bind frames are pinned to their path.

| Lane | Contents | Policy |
|---|---|---|
| 0 | path control, probes, `CALL_ACK`, `CANCEL`, calls flagged `CNET_OPF_URGENT` | strict priority |
| 1 | handshake, updates, `CALL`, `REPLY`, `ERROR`, `CLOSE` | FIFO, 4 frames per 1 of Lane 2 |
| 2 (`BULK`) | bulk transfers | FIFO, lossless backpressure |
| 3 (`EVT`) | events | coalesce per watch, drop oldest, count `missed_events` |

- No promotion by size: it reorders related calls. `CLOSE` stays behind replies.
- `CANCEL` can overtake its `CALL`: mark the id in the call window's `cancelled` mask so the late `CALL` does not run and returns `CNET_ADMIT_CANCELLED`.
- Ordering is promised within a lane on one path only.
- **Backlog cap on every link:** unsent bytes ≤ max(1 frame, 100 ms at `bw_kbps`). Otherwise Lane 0 waits behind the kernel TCP or serial buffer (current `wifi_tcp.c` buffers `65536 B` on `FULL` and `wifi_tcp_lwip.c` buffers `2048 B` on `LITE`, in addition to kernel `SO_SNDBUF`).
- A queued frame too large for the new path fails with `CNET_E_TOO_BIG`. An oversized reply becomes an error reply (`CNET_E_TOO_BIG`) indicating the call **did** run.

---

## 10. Calls, events and holds

### 10.1 Caller

- `call_id` rises by one per call per direction, starting at 1 and skipping 0.
- Hold back new mutating calls while the oldest un-acked mutating call is 32 or more ids behind.
- On path change, retransmit unreplied calls in `call_id` order.
- Timeout: never sealed means **not run**; sealed at least once without a reply means `INDETERMINATE` if mutating.

### 10.2 Receiver

Reject `call_id == 0` at wire decode with `CNET_E_PROTO`. Look up the reply slot first: in flight, attach the new path and send `CALL_ACK`; done, resend the cached reply. Otherwise:

```c
#define CNET_CW_BITS 64

typedef struct {
    uint32_t hi;        /* highest marked call_id */
    uint64_t seen;      /* bit n set: (hi - n) was marked */
    uint64_t cancelled; /* subset of seen cancelled before execution */
} cnet_callwin;

typedef enum {
    CNET_ADMIT_RUN,
    CNET_ADMIT_INDETERMINATE,  /* may have run already: do not run */
    CNET_ADMIT_CANCELLED,      /* cancelled before arriving: definitely not run */
    CNET_ADMIT_SUPERSEDED,     /* not run: a newer command ran on this (aid, inst) */
    CNET_ADMIT_BUSY            /* not run: no reply slot */
} cnet_admit;

static bool cnet_cw_old_or_seen(const cnet_callwin *w, uint32_t id) {
    int32_t d = (int32_t)(id - w->hi);
    if (d > 0) return false;
    if (d <= -CNET_CW_BITS) return true;
    return (w->seen >> -d) & 1u;
}

static void cnet_cw_mark(cnet_callwin *w, uint32_t id, bool is_cancel) {
    int32_t d = (int32_t)(id - w->hi);
    if (d > 0) {
        w->seen      = (d >= CNET_CW_BITS ? 0 : w->seen << d) | 1u;
        w->cancelled = (d >= CNET_CW_BITS ? 0 : w->cancelled << d) | (is_cancel ? 1u : 0u);
        w->hi = id;
    } else if (d > -CNET_CW_BITS) {
        uint64_t bit = (uint64_t)1 << -d;
        if (is_cancel && !(w->seen & bit)) w->cancelled |= bit;
        w->seen |= bit;
    }
}

/* last_mut: newest mutating id run on this (aid, instance), 0 = none */
static cnet_admit cnet_call_admit(cnet_callwin *w, uint32_t *last_mut,
                                  uint32_t id, bool mutating, bool slot_free) {
    if (!mutating) return CNET_ADMIT_RUN;
    if (cnet_cw_old_or_seen(w, id)) {
        int32_t d = (int32_t)(id - w->hi);
        if (d > -CNET_CW_BITS && ((w->cancelled >> -d) & 1u))
            return CNET_ADMIT_CANCELLED;
        return CNET_ADMIT_INDETERMINATE;
    }
    if (*last_mut && (int32_t)(id - *last_mut) < 0) return CNET_ADMIT_SUPERSEDED;
    if (!slot_free) return CNET_ADMIT_BUSY;
    cnet_cw_mark(w, id, false);
    *last_mut = id;
    return CNET_ADMIT_RUN;
}
```

- **`SUPERSEDED` scoped to `(aid, instance)`:** avoids a delayed `gpio/2` write being cancelled by a newer `gpio/4` write, while still stopping a delayed "set high" on pin `#2` from landing after a newer "set low" on pin `#2`. Callers needing every step in order keep one call outstanding; file writes should carry offsets.
- Reply slots: 8 (`LITE`) / 32 (`FULL`). Never evict an in-flight slot. Evict the oldest finished one. Always cache the status; cache results up to 32 B, and report a larger lost result as lost.
- Send `CALL_ACK` if the handler has not replied within 30 ms.
- Reply on the path the latest copy of the request came from, or the active path if that one died.

### 10.3 Hedging (Phase 3)

If neither ack nor reply arrives within RTO, send the same call on a `GOOD` standby with `cost_tier <= 1`. One hedge per call, at most 5 % of calls, so a general slowdown does not double the load.

### 10.4 Watches and events

Each event carries `(watch_id, ev_seq)`; the subscriber drops older sequences. After any path change or `hold_gen` change, the publisher resends current values. Intermediate edges may be lost and are counted; an application that needs every edge must use a counter.

---

## 11. Platform rules

**ESP32**
- Path slots, BLE rings (`s_srv_tx_buf[2048]` / `s_srv_rx_buf[2048]` already static in [ble_nimble_esp.c](../devices/esp32/plugins/com/cnet-plugin-bluetooth/ble_nimble_esp.c#L30-L76)), and 2 control pool blocks (1 TX, 1 RX) are reserved at boot. NimBLE pools (`msys_1 = 24 × 256 B`, `msys_2 = 24 × 320 B` in `sdkconfig`) are reserved at `nimble_port_init()`, so `COLD` may save little heap. Log `free_heap` and `heap_caps_get_largest_free_block`.
- When the Wi-Fi path goes `DOWN`, hold off `esp_wifi_connect()` reconnect scans (`s_reconn_timer` in `wifi_sta_esp.c`) for about 4 s if BLE is a candidate. Do not wait to see a BLE connection: scanning can delay the advertising that leads to it.
- Keep advertising while BLE is `COLD` and restart it after each disconnect. Tune the interval by measuring both reconnect time and Wi-Fi throughput.
- Opening the USB serial port resets many dev boards through DTR/RTS. Verify `configure_port_fd` in `serial_plugin.c` avoids toggling DTR/RTS on your board.
- Serial framing must resynchronise after boot ROM text and log output, or use a dedicated UART (`CONFIG_ESP_CONSOLE_NONE=y`).
- `esp_random()` is only documented as truly random with Wi-Fi/BT RF enabled (or the bootloader entropy source). Seed a DRBG accordingly.
- With Wi-Fi modem sleep on, confirm latency spikes stay well under `dead_ms`.

**macOS / Linux**
- On wake or network change, probe all paths at once before adding any penalty.
- Time holds and sessions with a clock that advances during sleep.
- Use one timer armed for the earliest deadline instead of a fixed 50 ms tick.

---

## 12. LITE memory estimate (verify with `sizeof`)

| Item | Current `v4` `LITE` | Proposed `v5` `LITE` |
|---|---:|---:|
| Inline `rx_buf`/`tx_buf` (`4 × 1024`) / shared `tx_scratch` | 4096 | 512 |
| `cnet_link` (`3` vs `16`) | ~72 | 512 |
| Known peers / candidate pool (`32 × ~32`) | ~288 | 1024 |
| Path slots (`6 × ~144`) | 0 | 864 |
| Session additions (`4 × ~478`, incl. `cancelled` & `last_mut`) | 0 | 1912 |
| Block pool (`16 × 512` in `v4` vs `12 × 512` in `v5`: 10 usable + 2 reserved) | 8192 | 6144 |
| **Total** | **~12,648 B** | **~10,968 B** |

Net core delta is roughly **−1.7 KB** vs current `v4` `LITE` (primarily from removing inline `rx_buf`/`tx_buf` and reducing `CNET_BLK_COUNT` from `16` to `12`; start at `12` rather than `8` to avoid `BUSY`/event drops across 4 sessions + 3 active/standby paths, then tune down only after measuring peak usage). The path figure assumes raw keys only; caching an mbedTLS GCM context per path costs considerably more. This excludes each medium's driver buffers: with 9 media on an ESP32 those are likely the real limit, so enable only the drivers the board uses. Two pool blocks are reserved for control traffic. When the pool is empty, events drop first, then new calls get `BUSY`.

---

## 13. Corner-case matrix (each row is a test)

| Event | Required behaviour |
|---|---|
| 6 links, best fails, 4 more appear, new best fails | As in §6.4 |
| Several links fail together | Best survivor promoted; others retried with backoff |
| Standby is silently dead at promotion | No answer within RTO: take the next |
| Better-ranked links are dead, a lower one works | Least-recently-tried order reaches it |
| Many links change quickly | No switching once changes stop |
| Call lost on a lossy link | Retransmitted; runs at most once |
| `PATH_BIND_OK` lost on a lossy link | Identical `PATH_BIND` retry resends cached `PATH_BIND_OK` |
| CAN bus-off, SPI/I2C peripheral silent | Link down or `dead_ms`, then failover |
| AP powered off, BLE `COLD` | `DOWN` at `dead_ms`, BLE binds; holds survive if within `hold_ms` |
| USB unplugged, Wi-Fi standby | Immediate promotion |
| Edge-of-range flapping | Flap penalty keeps the stable path |
| One-way dead UART | Detected by RX silence or stalled `rx_high_seq` |
| Reply to `toggle` lost in failover | Cached reply, or `INDETERMINATE`; never a second toggle |
| Older command on `gpio/2` arrives after newer on `gpio/2` | `SUPERSEDED` |
| Older command on `gpio/2` arrives after newer on `gpio/4` | Runs (independent instance) |
| `CANCEL` overtakes `CALL` | Mutating call does not run; returns `CANCELLED` |
| `call_id == 0` on wire | Rejected with `CNET_E_PROTO` |
| Peer reboots | Old session replaced only after new authentication |
| Replayed or forged `PATH_BIND` | Rejected; no state change |
| Rogue BLE client stays connected | Dropped at `setup_ms`. A persistent local attacker can still deny the radio |
| Both sides dial, or two boot handshakes | Tie-break leaves one path and one session |
| `PATH_CTRL` lost | Retransmitted; both sides keep receiving on all paths |
| Frame too big for fallback | Explicit `TOO_BIG`, no truncation |
| Bulk transfer saturates link | Probes still pass; no switch |
| Event storm | Coalesce/drop `EVT` only; `BULK` and RPCs continue |
| Late event from the old path | Dropped by `ev_seq` |
| Pool exhausted | Control blocks still available |
| Laptop sleeps | Device releases holds; laptop re-probes on wake |
| Only LTE left | Session survives; holds released by default |
| Outage longer than `session_ms` | Full handshake; unreplied mutations `INDETERMINATE` |
| Stale callback from closed connection | Dropped by generation |
| Plugin unloaded with live path | Failover first, then unload |
| 49-day millisecond wrap / `now_ms > INT32_MAX` | Timers and `cnet_try_before` unaffected |
| Duplicate `node_id` | `CNET_E_DUP_ID`, no endless replacing |

This list is not proof of completeness. Add a randomised `pal_sim` test (loss, delay, duplication, reordering, disconnects) that asserts the invariants in §1 on every step.

---

## 14. Build order

1. **Correct failover with 3 real links** (Wi-Fi, serial, BLE): full wire format (`v2`), status codes (`-12..-16`), session/path split, send contract, generations, `PATH_BIND` (+ cached `PATH_BIND_OK`), call window (`cancelled` + `(aid, inst)` `last_mut`) and `CALL_ACK`, session lanes (`RT`/`REL`/`BULK`/`EVT`), `DOWN` detection, 1 active + 1 standby, BLE `COLD`, both timers, and `cnet_select` / `cnet_plan` with their random-churn test.
2. **Selection and scale:** health classes, score and hysteresis, flap, pre-warm, resource and power admission, candidate pool, watch resync, descriptor cache. Then add further media one plugin at a time.
3. **Optimise, only where measurements justify it:** hedging, per-QoS path splitting, 16/64-media stress tests.

## 15. Decisions

- BLE stays `COLD` by default; `standby_mode` is overridable per node.
- No per-QoS path splitting until Phase 3.
- Measure before tuning: worst-case AP power-off failover, BLE connect time during Wi-Fi scans, heap low-water mark + largest free block, throughput with BLE advertising, and actual `CNET_BLK_COUNT` peak usage.
