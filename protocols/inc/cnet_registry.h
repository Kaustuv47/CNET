/*
 * CNET — Resilient Network Transport (QNX 7.1 QNET Alternative)
 * Distributed Node Registry & Autonomous Peer Discovery Engine (UDP)
 *
 * Implements QNET Distributed Path Space ('/net/<node_name>') over UDP:
 * - Autonomous background beacon broadcasts (RNP_TYPE_DISCOVER)
 * - Dynamic Node Registry mapping Node Name <-> GUID <-> Remote UDP Endpoint
 * - Continuous Liveness Heartbeat Tracking (ACTIVE -> SUSPENDED -> LOST)
 * - Topology Change Callbacks
 *
 * Coding Style:
 * - Single Entry / Single Exit (SESE) per function
 * - Positive-path nesting
 * - Bounded deterministic memory structures
 */

#ifndef CNET_REGISTRY_H
#define CNET_REGISTRY_H

#include "protocol.h"
#include "udp.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef rnet_error_t CnetStatus;

/* ── Registry Constants ──────────────────────────────────────────────────── */

#define CNET_MAX_NODES 64
#define CNET_NODE_NAME_MAX 64
#define CNET_DEFAULT_BEACON_INTERVAL_MS 1000
#define CNET_DEFAULT_NODE_TIMEOUT_MS 3000
#define CNET_REGISTRY_HANDLE_SIZE 256

/* ── Node States ─────────────────────────────────────────────────────────── */

typedef enum {
  CNET_NODE_STATE_UNKNOWN = 0,
  CNET_NODE_STATE_ACTIVE = 1,     /* Actively beaconing / responding */
  CNET_NODE_STATE_SUSPENDED = 2,  /* Missed heartbeats (eligible for resume) */
  CNET_NODE_STATE_LOST = 3        /* Exceeded maximum timeout */
} CnetNodeState;

/* ── Node Information ────────────────────────────────────────────────────── */

typedef struct {
  char nodeName[CNET_NODE_NAME_MAX];
  uint8_t nodeGuid[16];
  char ipString[64];
  unsigned int port;
  CnetNodeState state;
  uint64_t lastSeenTimestampMs;
  uint32_t capabilities;
} CnetNodeInfo;

/* ── Topology Event Callback ─────────────────────────────────────────────── */

typedef void (*CnetNodeEventCallback)(
    const CnetNodeInfo *node, CnetNodeState oldState,
    CnetNodeState newState, void *userContext);

/* ── Concealed Registry Handle ───────────────────────────────────────────── */

typedef struct {
  unsigned char registryReserved[CNET_REGISTRY_HANDLE_SIZE];
  _Bool isInitialized;
} CnetRegistryHandle;

/* ── Registry API ────────────────────────────────────────────────────────── */

/*
 * Initializes the autonomous node discovery engine and background beacon daemon.
 *
 * Parameters:
 *   handle: Pointer to zero-initialized CnetRegistryHandle
 *   localNodeName: String name identifying this node (e.g. "Main-Gateway")
 *   localGuid: Optional 16-byte unique identifier (if NULL, generated from name)
 *   listenIp: IP to bind the receiver (e.g. "0.0.0.0" or "127.0.0.1")
 *   listenPort: UDP port to listen for peer discovery probes (e.g. 9000)
 *   broadcastPort: Target UDP port for discovery broadcasts (e.g. 9000)
 *   beaconIntervalMs: Interval between autonomous outbound discovery probes
 *   nodeTimeoutMs: Inactivity duration before peer is marked SUSPENDED
 *   eventCallback: Callback invoked on peer discovery or state changes
 *   userContext: Opaque pointer passed to eventCallback
 */
CnetStatus InitCnetRegistry(
    CnetRegistryHandle *handle, const char *localNodeName,
    const uint8_t *localGuid, const char *listenIp,
    unsigned int listenPort, unsigned int broadcastPort,
    uint32_t beaconIntervalMs, uint32_t nodeTimeoutMs,
    CnetNodeEventCallback eventCallback, void *userContext);

/*
 * Stops beacon thread, releases peer tables, and tears down sockets.
 */
void DeInitCnetRegistry(CnetRegistryHandle *handle);

/*
 * Resolves a peer node name (e.g. "Edge-Sensor-01") to its current active UDP endpoint.
 */
CnetStatus CnetRegistryResolve(
    CnetRegistryHandle *handle, const char *nodeName, CnetNodeInfo *nodeOut);

/*
 * Returns a snapshot of all discovered nodes in the registry.
 */
CnetStatus CnetRegistryGetNodes(
    CnetRegistryHandle *handle, CnetNodeInfo *nodesOut,
    size_t maxNodes, size_t *actualNodesOut);

/*
 * Forces an immediate outbound discovery probe broadcast.
 */
CnetStatus CnetRegistryAnnounce(CnetRegistryHandle *handle);

#ifdef __cplusplus
}
#endif

#endif /* CNET_REGISTRY_H */
