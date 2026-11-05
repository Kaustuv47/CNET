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

#include "cnet_registry.h"
#include "protocol.h"
#include "udp.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* ── Internal Registry Structure ─────────────────────────────────────────── */

typedef struct {
  UdpHandle udpHandle; /* Must be at offset 0 */
  pthread_mutex_t mutex;
  pthread_t beaconThread;
  int stopPipeFd[2];
  _Bool threadCreated;
  _Bool isRunning;
  _Bool isLoopback;
  CnetNodeInfo nodes[CNET_MAX_NODES];
  char localNodeName[CNET_NODE_NAME_MAX];
  char listenIp[64];
  uint8_t localGuid[16];
  unsigned int broadcastPort;
  unsigned int listenPort;
  uint32_t beaconIntervalMs;
  uint32_t nodeTimeoutMs;
  CnetNodeEventCallback eventCallback;
  void *userContext;
} CnetRegistryStructure;

_Static_assert(offsetof(CnetRegistryStructure, udpHandle) == 0,
               "udpHandle must be at offset 0 of CnetRegistryStructure");

static inline CnetRegistryStructure *GetRegistryInstance(CnetRegistryHandle *handle) {
  CnetRegistryStructure *instance = NULL;
  if (handle != NULL) {
    memcpy(&instance, handle->registryReserved, sizeof(CnetRegistryStructure *));
  }
  return instance;
}

static inline void SetRegistryInstance(CnetRegistryHandle *handle,
                                      CnetRegistryStructure *instance) {
  if (handle != NULL) {
    memcpy(handle->registryReserved, &instance, sizeof(CnetRegistryStructure *));
  }
}

static uint64_t GetCurrentTimeMs(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

/* ── Inbound Discovery Probe Handler ─────────────────────────────────────── */

static void OnRegistryUdpReceived(UdpReceivedStructure *rxData) {
  if (rxData != NULL && rxData->data.bufferPointer != NULL &&
      rxData->data.length >= RNP_HEADER_SIZE) {
    rnp_frame_t frame;
    int rc = rnp_frame_decode(
        (const uint8_t *)rxData->data.bufferPointer,
        (size_t)rxData->data.length, &frame);

    if (rc == RNET_OK && frame.header.magic == RNP_MAGIC &&
        frame.header.msg_type == RNP_TYPE_DISCOVER) {
      CnetRegistryStructure *instance =
          (CnetRegistryStructure *)rxData->receiverHandle;

      if (instance != NULL && instance->isRunning && frame.header.payload_len > 0) {
        /* Parse discovery payload: nodeName (null-terminated), pubkey (32 bytes), services */
        const char *discoveredName = (const char *)frame.payload;
        size_t nameLen = strnlen(discoveredName, frame.header.payload_len);

        /* Ignore self-broadcasts */
        if (nameLen > 0 && nameLen < CNET_NODE_NAME_MAX &&
            strcmp(discoveredName, instance->localNodeName) != 0) {
          uint64_t nowMs = GetCurrentTimeMs();
          _Bool notifyCallback = false;
          CnetNodeInfo snapshot;
          memset(&snapshot, 0, sizeof(snapshot));
          CnetNodeState oldState = CNET_NODE_STATE_UNKNOWN;
          CnetNodeState newState = CNET_NODE_STATE_ACTIVE;
          CnetNodeEventCallback cb = NULL;
          void *uctx = NULL;

          pthread_mutex_lock(&instance->mutex);

          int foundIndex = -1;
          int freeIndex = -1;

          for (size_t i = 0; i < CNET_MAX_NODES; i++) {
            if (instance->nodes[i].state != CNET_NODE_STATE_UNKNOWN) {
              if (strncmp(instance->nodes[i].nodeName, discoveredName,
                          CNET_NODE_NAME_MAX) == 0) {
                foundIndex = (int)i;
                break;
              }
            } else if (freeIndex == -1) {
              freeIndex = (int)i;
            }
          }

          if (foundIndex != -1) {
            /* Existing peer: refresh liveness */
            CnetNodeInfo *node = &instance->nodes[foundIndex];
            oldState = node->state;
            node->lastSeenTimestampMs = nowMs;
            strncpy(node->ipString, rxData->senderEndpoint.ipString,
                    sizeof(node->ipString) - 1);
            node->port = rxData->senderEndpoint.port;

            if (oldState != CNET_NODE_STATE_ACTIVE) {
              node->state = CNET_NODE_STATE_ACTIVE;
              snapshot = *node;
              cb = instance->eventCallback;
              uctx = instance->userContext;
              notifyCallback = true;
            }
          } else if (freeIndex != -1) {
            /* New peer discovered */
            CnetNodeInfo *node = &instance->nodes[freeIndex];
            memset(node, 0, sizeof(*node));
            strncpy(node->nodeName, discoveredName, sizeof(node->nodeName) - 1);
            strncpy(node->ipString, rxData->senderEndpoint.ipString,
                    sizeof(node->ipString) - 1);
            node->port = rxData->senderEndpoint.port;
            node->state = CNET_NODE_STATE_ACTIVE;
            node->lastSeenTimestampMs = nowMs;

            oldState = CNET_NODE_STATE_UNKNOWN;
            snapshot = *node;
            cb = instance->eventCallback;
            uctx = instance->userContext;
            notifyCallback = true;
          }

          pthread_mutex_unlock(&instance->mutex);

          if (notifyCallback && cb != NULL) {
            cb(&snapshot, oldState, newState, uctx);
          }
        }
      }
    }
  }
}

/* ── Outbound Beacon Helper ──────────────────────────────────────────────── */

static void SendDiscoveryBeacon(CnetRegistryStructure *instance) {
  if (instance != NULL && instance->isRunning) {
    uint8_t payloadBuf[128];
    uint8_t dummyPubkey[32] = {0};
    memcpy(dummyPubkey, instance->localGuid, 16);

    size_t payloadLen = rnp_build_discover_payload(
        instance->localNodeName, dummyPubkey, "qnet,ipc,udp", payloadBuf,
        sizeof(payloadBuf));

    if (payloadLen > 0) {
      rnp_header_t hdr;
      memset(&hdr, 0, sizeof(hdr));
      hdr.magic = RNP_MAGIC;
      hdr.version = RNP_VERSION;
      hdr.msg_type = (uint8_t)RNP_TYPE_DISCOVER;
      hdr.flags = 0;
      rnp_channel_id_set(hdr.channel_id, 0);
      hdr.sequence = 0;
      hdr.payload_len = (uint32_t)payloadLen;

      uint8_t frameBuffer[RNP_HEADER_SIZE + sizeof(payloadBuf)];
      size_t frameLen = rnp_frame_encode(&hdr, payloadBuf, frameBuffer,
                                         sizeof(frameBuffer));

      if (frameLen > 0) {
        if (instance->isLoopback) {
          UdpSendTo(&instance->udpHandle, "127.0.0.1", instance->broadcastPort,
                    (unsigned char)RNP_TYPE_DISCOVER, frameBuffer,
                    (unsigned int)frameLen, true);
        } else {
          /* Broadcast to subnet */
          UdpBroadcast(&instance->udpHandle, instance->broadcastPort,
                       (unsigned char)RNP_TYPE_DISCOVER, frameBuffer,
                       (unsigned int)frameLen);
        }
      }
    }
  }
}

/* ── Background Beacon & Liveness Worker Thread ──────────────────────────── */

static void *RegistryWorkerThread(void *arg) {
  CnetRegistryStructure *instance = (CnetRegistryStructure *)arg;
  int stopFd = instance->stopPipeFd[0];

  struct pollfd pfd;
  pfd.fd = stopFd;
  pfd.events = POLLIN;

  /* Immediate initial announce */
  SendDiscoveryBeacon(instance);

  while (instance->isRunning) {
    int timeoutMs = (int)instance->beaconIntervalMs;
    if (timeoutMs <= 0) {
      timeoutMs = 1000;
    }

    int pollRet = poll(&pfd, 1, timeoutMs);
    if (pollRet > 0) {
      if ((pfd.revents & POLLIN) != 0) {
        break; /* Stop signal */
      }
    } else if (pollRet == 0) {
      /* Periodic beacon */
      SendDiscoveryBeacon(instance);

      /* Liveness check across discovered peers */
      uint64_t nowMs = GetCurrentTimeMs();

      pthread_mutex_lock(&instance->mutex);
      for (size_t i = 0; i < CNET_MAX_NODES; i++) {
        CnetNodeInfo *node = &instance->nodes[i];
        if (node->state == CNET_NODE_STATE_ACTIVE) {
          if ((nowMs - node->lastSeenTimestampMs) > instance->nodeTimeoutMs) {
            node->state = CNET_NODE_STATE_SUSPENDED;
            CnetNodeEventCallback cb = instance->eventCallback;
            void *uctx = instance->userContext;
            CnetNodeInfo snapshot = *node;

            pthread_mutex_unlock(&instance->mutex);
            if (cb != NULL) {
              cb(&snapshot, CNET_NODE_STATE_ACTIVE, CNET_NODE_STATE_SUSPENDED,
                 uctx);
            }
            pthread_mutex_lock(&instance->mutex);
          }
        } else if (node->state == CNET_NODE_STATE_SUSPENDED) {
          if ((nowMs - node->lastSeenTimestampMs) >
              (instance->nodeTimeoutMs * 3)) {
            node->state = CNET_NODE_STATE_LOST;
            CnetNodeEventCallback cb = instance->eventCallback;
            void *uctx = instance->userContext;
            CnetNodeInfo snapshot = *node;

            pthread_mutex_unlock(&instance->mutex);
            if (cb != NULL) {
              cb(&snapshot, CNET_NODE_STATE_SUSPENDED, CNET_NODE_STATE_LOST,
                 uctx);
            }
            pthread_mutex_lock(&instance->mutex);
          }
        }
      }
      pthread_mutex_unlock(&instance->mutex);

    } else {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
  }

  return NULL;
}

/* ── Public API Implementation ───────────────────────────────────────────── */

CnetStatus InitCnetRegistry(
    CnetRegistryHandle *handle, const char *localNodeName,
    const uint8_t *localGuid, const char *listenIp,
    unsigned int listenPort, unsigned int broadcastPort,
    uint32_t beaconIntervalMs, uint32_t nodeTimeoutMs,
    CnetNodeEventCallback eventCallback, void *userContext) {
  CnetStatus status = RNET_ERR_GENERIC;

  if (handle != NULL && localNodeName != NULL && strlen(localNodeName) > 0) {
    CnetRegistryStructure *instance =
        (CnetRegistryStructure *)calloc(1, sizeof(CnetRegistryStructure));

    if (instance != NULL) {
      instance->isRunning = true;
      strncpy(instance->localNodeName, localNodeName,
              sizeof(instance->localNodeName) - 1);

      if (localGuid != NULL) {
        memcpy(instance->localGuid, localGuid, 16);
      } else {
        /* Pseudo-random GUID from name */
        for (int i = 0; i < 16; i++) {
          instance->localGuid[i] =
              (uint8_t)(localNodeName[i % strlen(localNodeName)] ^ (i * 17));
        }
      }

      instance->broadcastPort = (broadcastPort > 0) ? broadcastPort : 9000;
      instance->listenPort = listenPort;
      if (listenIp != NULL) {
        strncpy(instance->listenIp, listenIp, sizeof(instance->listenIp) - 1);
        instance->isLoopback = (strcmp(listenIp, "127.0.0.1") == 0);
      } else {
        instance->isLoopback = false;
      }
      instance->beaconIntervalMs =
          (beaconIntervalMs > 0) ? beaconIntervalMs : CNET_DEFAULT_BEACON_INTERVAL_MS;
      instance->nodeTimeoutMs =
          (nodeTimeoutMs > 0) ? nodeTimeoutMs : CNET_DEFAULT_NODE_TIMEOUT_MS;
      instance->eventCallback = eventCallback;
      instance->userContext = userContext;

      pthread_mutex_init(&instance->mutex, NULL);

      if (pipe(instance->stopPipeFd) == 0) {
        SetRegistryInstance(handle, instance);

        /* Start UDP server on discovery listenPort */
        UdpStatus udpStatus = InitUdpServer(
            &instance->udpHandle, listenIp, instance->listenPort,
            OnRegistryUdpReceived, OnRegistryUdpReceived, NULL, 0, NULL);

        if (udpStatus == UDP_STATUS_SUCCESS) {
          /* Start background beacon thread */
          if (pthread_create(&instance->beaconThread, NULL,
                             RegistryWorkerThread, instance) == 0) {
            instance->threadCreated = true;
            handle->isInitialized = true;
            status = RNET_OK;
          } else {
            DeInitUdp(&instance->udpHandle);
            close(instance->stopPipeFd[0]);
            close(instance->stopPipeFd[1]);
            pthread_mutex_destroy(&instance->mutex);
            free(instance);
            SetRegistryInstance(handle, NULL);
            status = RNET_ERR_TRANSPORT;
          }
        } else {
          close(instance->stopPipeFd[0]);
          close(instance->stopPipeFd[1]);
          pthread_mutex_destroy(&instance->mutex);
          free(instance);
          SetRegistryInstance(handle, NULL);
          status = RNET_ERR_TRANSPORT;
        }
      } else {
        pthread_mutex_destroy(&instance->mutex);
        free(instance);
        status = RNET_ERR_GENERIC;
      }
    } else {
      status = RNET_ERR_NOMEM;
    }
  } else {
    status = RNET_ERR_PARAM;
  }

  return status;
}

void DeInitCnetRegistry(CnetRegistryHandle *handle) {
  if (handle != NULL && handle->isInitialized) {
    CnetRegistryStructure *instance = GetRegistryInstance(handle);
    if (instance != NULL) {
      instance->isRunning = false;

      /* Stop beacon thread */
      if (instance->threadCreated) {
        uint8_t stopByte = 0xFF;
        (void)write(instance->stopPipeFd[1], &stopByte, sizeof(stopByte));
        pthread_join(instance->beaconThread, NULL);
        instance->threadCreated = false;
      }

      close(instance->stopPipeFd[0]);
      close(instance->stopPipeFd[1]);

      DeInitUdp(&instance->udpHandle);
      pthread_mutex_destroy(&instance->mutex);

      free(instance);
      SetRegistryInstance(handle, NULL);
    }
    handle->isInitialized = false;
  }
}

CnetStatus CnetRegistryResolve(
    CnetRegistryHandle *handle, const char *nodeName, CnetNodeInfo *nodeOut) {
  CnetStatus status = RNET_ERR_NOTFOUND;

  if (handle != NULL && handle->isInitialized) {
    if (nodeName != NULL && nodeOut != NULL) {
      CnetRegistryStructure *instance = GetRegistryInstance(handle);
      if (instance != NULL) {
        pthread_mutex_lock(&instance->mutex);

        for (size_t i = 0; i < CNET_MAX_NODES; i++) {
          if (instance->nodes[i].state == CNET_NODE_STATE_ACTIVE &&
              strncmp(instance->nodes[i].nodeName, nodeName,
                      CNET_NODE_NAME_MAX) == 0) {
            *nodeOut = instance->nodes[i];
            status = RNET_OK;
            break;
          }
        }

        pthread_mutex_unlock(&instance->mutex);
      } else {
        status = RNET_ERR_STATE;
      }
    } else {
      status = RNET_ERR_PARAM;
    }
  } else {
    status = RNET_ERR_PARAM;
  }

  return status;
}

CnetStatus CnetRegistryGetNodes(
    CnetRegistryHandle *handle, CnetNodeInfo *nodesOut,
    size_t maxNodes, size_t *actualNodesOut) {
  CnetStatus status = RNET_ERR_GENERIC;

  if (handle != NULL && handle->isInitialized) {
    if (nodesOut != NULL && maxNodes > 0 && actualNodesOut != NULL) {
      CnetRegistryStructure *instance = GetRegistryInstance(handle);
      if (instance != NULL) {
        pthread_mutex_lock(&instance->mutex);

        size_t count = 0;
        for (size_t i = 0; i < CNET_MAX_NODES && count < maxNodes; i++) {
          if (instance->nodes[i].state != CNET_NODE_STATE_UNKNOWN) {
            nodesOut[count] = instance->nodes[i];
            count++;
          }
        }

        *actualNodesOut = count;
        pthread_mutex_unlock(&instance->mutex);
        status = RNET_OK;
      } else {
        status = RNET_ERR_STATE;
      }
    } else {
      status = RNET_ERR_PARAM;
    }
  } else {
    status = RNET_ERR_PARAM;
  }

  return status;
}

CnetStatus CnetRegistryAnnounce(CnetRegistryHandle *handle) {
  CnetStatus status = RNET_ERR_GENERIC;

  if (handle != NULL && handle->isInitialized) {
    CnetRegistryStructure *instance = GetRegistryInstance(handle);
    if (instance != NULL) {
      SendDiscoveryBeacon(instance);
      status = RNET_OK;
    } else {
      status = RNET_ERR_STATE;
    }
  } else {
    status = RNET_ERR_PARAM;
  }

  return status;
}
