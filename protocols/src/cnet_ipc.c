/*
 * CNET — Resilient Network Transport (QNX 7.1 QNET Alternative)
 * Distributed IPC & Virtual Channel Transaction Engine (UDP)
 *
 * Implements transparent QNX-like message passing:
 * - Synchronous Request / Reply IPC (MsgSend / MsgReply over UDP)
 * - Non-blocking Asynchronous Pulses (MsgSendPulse over UDP)
 * - Virtual 48-bit Channel Multiplexing
 * - Thread-safe Bounded Transaction Matching Table
 *
 * Coding Style:
 * - Single Entry / Single Exit (SESE) per function
 * - Positive-path nesting
 * - Explicit sentinels and idempotent cleanup
 */

#include "cnet_ipc.h"
#include "cnet_dedup.h"
#include "protocol.h"
#include "udp.h"

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* ── Wire Protocol Payloads (Packed) ─────────────────────────────────────── */

#pragma pack(push, 1)

typedef struct {
  uint64_t transactionId;
  uint32_t payloadLength;
} CnetRpcRequestWire;

typedef struct {
  uint64_t transactionId;
  int32_t returnStatus;
  uint32_t payloadLength;
} CnetRpcResponseWire;

typedef struct {
  int8_t pulseCode;
  int32_t pulseValue;
} CnetPulseWire;

#pragma pack(pop)

/* ── Internal State Structures ───────────────────────────────────────────── */

typedef struct {
  uint64_t transactionId;
  pthread_cond_t cond;
  void *replyBuffer;
  size_t replyBufferSize;
  size_t actualReplyLength;
  int32_t returnStatus;
  _Bool inUse;
  _Bool isCompleted;
} CnetTransactionSlot;

#define CNET_CHANNEL_MAX_PEERS 32

typedef struct {
  char ipString[64];
  unsigned int port;
  CnetDedupWindow dedupWindow;
  _Bool inUse;
} CnetPeerDedupEntry;

typedef struct {
  uint64_t channelId;
  CnetChannelReceiveFunction receiveCallback;
  CnetChannelPulseFunction pulseCallback;
  void *userContext;
  CnetPeerDedupEntry peers[CNET_CHANNEL_MAX_PEERS];
  _Bool inUse;
} CnetChannelEntry;

typedef struct {
  UdpHandle udpHandle;
  atomic_uint_fast64_t nextTid;
  atomic_uint_fast32_t sequence;
  pthread_mutex_t txMutex;
  CnetTransactionSlot transactions[CNET_IPC_MAX_PENDING_TRANSACTIONS];
  pthread_mutex_t channelMutex;
  CnetChannelEntry channels[CNET_IPC_MAX_CHANNELS];
  char listenIp[64];
  unsigned int listenPort;
  _Bool isRunning;
} CnetIpcStructure;

_Static_assert(offsetof(CnetIpcStructure, udpHandle) == 0,
               "udpHandle must be at offset 0 of CnetIpcStructure");

/* Store CnetIpcStructure pointer within CnetIpcHandle's opaque storage */
static inline CnetIpcStructure *GetIpcInstance(CnetIpcHandle *ipcHandle) {
  CnetIpcStructure *instance = NULL;
  if (ipcHandle != NULL) {
    memcpy(&instance, ipcHandle->ipcReserved, sizeof(CnetIpcStructure *));
  }
  return instance;
}

static inline void SetIpcInstance(CnetIpcHandle *ipcHandle,
                                  CnetIpcStructure *instance) {
  if (ipcHandle != NULL) {
    memcpy(ipcHandle->ipcReserved, &instance, sizeof(CnetIpcStructure *));
  }
}

/* ── Peer Deduplication Helper ───────────────────────────────────────────── */

static _Bool CheckPeerDeduplication(CnetChannelEntry *channel,
                                    const UdpEndpoint *endpoint,
                                    uint32_t sequence) {
  _Bool isDuplicate = false;

  if (channel != NULL && endpoint != NULL && sequence > 0) {
    int foundIndex = -1;
    int freeSlot = -1;

    for (size_t i = 0; i < CNET_CHANNEL_MAX_PEERS; i++) {
      if (channel->peers[i].inUse) {
        if (channel->peers[i].port == endpoint->port &&
            strncmp(channel->peers[i].ipString, endpoint->ipString,
                    sizeof(channel->peers[i].ipString)) == 0) {
          foundIndex = (int)i;
          break;
        }
      } else if (freeSlot == -1) {
        freeSlot = (int)i;
      }
    }

    if (foundIndex != -1) {
      CnetDedupResult dedupRes = CnetDedupCheckAndMark(
          &channel->peers[foundIndex].dedupWindow, sequence);
      if (dedupRes == CNET_DEDUP_DUPLICATE) {
        isDuplicate = true;
      }
    } else {
      int targetSlot = (freeSlot != -1) ? freeSlot : 0;
      channel->peers[targetSlot].inUse = true;
      strncpy(channel->peers[targetSlot].ipString, endpoint->ipString,
              sizeof(channel->peers[targetSlot].ipString) - 1);
      channel->peers[targetSlot].ipString[sizeof(channel->peers[targetSlot].ipString) - 1] = '\0';
      channel->peers[targetSlot].port = endpoint->port;
      CnetDedupInit(&channel->peers[targetSlot].dedupWindow);
      (void)CnetDedupCheckAndMark(&channel->peers[targetSlot].dedupWindow, sequence);
    }
  }

  return isDuplicate;
}

/* ── Inbound Packet Demultiplexer ────────────────────────────────────────── */

static void OnIpcUdpReceived(UdpReceivedStructure *rxData) {
  if (rxData != NULL && rxData->data.bufferPointer != NULL &&
      rxData->data.length >= RNP_HEADER_SIZE) {
    rnp_frame_t frame;
    int rc = rnp_frame_decode(
        (const uint8_t *)rxData->data.bufferPointer,
        (size_t)rxData->data.length, &frame);

    if (rc == RNET_OK && frame.header.magic == RNP_MAGIC) {
      CnetIpcStructure *instance = (CnetIpcStructure *)rxData->receiverHandle;

      if (instance != NULL && instance->isRunning) {
        uint64_t channelId = rnp_channel_id_get(frame.header.channel_id);

        if (frame.header.msg_type == RNP_TYPE_RPC_REQUEST) {
          /* 1. Inbound Synchronous RPC Request */
          if (frame.header.payload_len >= sizeof(CnetRpcRequestWire)) {
            CnetRpcRequestWire reqWire;
            memcpy(&reqWire, frame.payload, sizeof(reqWire));

            const uint8_t *userPayload =
                frame.payload + sizeof(CnetRpcRequestWire);
            size_t userPayloadLen =
                frame.header.payload_len - sizeof(CnetRpcRequestWire);

            /* Look up channel callback and check deduplication */
            CnetChannelReceiveFunction rxFunc = NULL;
            void *userCtx = NULL;
            _Bool isDuplicate = false;

            pthread_mutex_lock(&instance->channelMutex);
            for (size_t i = 0; i < CNET_IPC_MAX_CHANNELS; i++) {
              if (instance->channels[i].inUse &&
                  instance->channels[i].channelId == channelId) {
                rxFunc = instance->channels[i].receiveCallback;
                userCtx = instance->channels[i].userContext;
                if (frame.header.sequence > 0) {
                  isDuplicate = CheckPeerDeduplication(
                      &instance->channels[i], &rxData->senderEndpoint,
                      frame.header.sequence);
                }
                break;
              }
            }
            pthread_mutex_unlock(&instance->channelMutex);

            if (!isDuplicate && rxFunc != NULL) {
              rxFunc(reqWire.transactionId, &rxData->senderEndpoint,
                     userPayload, userPayloadLen, userCtx);
            }
          }

        } else if (frame.header.msg_type == RNP_TYPE_RPC_RESPONSE) {
          /* 2. Inbound Synchronous RPC Response matching a pending client CnetSend() */
          if (frame.header.payload_len >= sizeof(CnetRpcResponseWire)) {
            CnetRpcResponseWire respWire;
            memcpy(&respWire, frame.payload, sizeof(respWire));

            const uint8_t *replyData =
                frame.payload + sizeof(CnetRpcResponseWire);
            size_t replyDataLen =
                frame.header.payload_len - sizeof(CnetRpcResponseWire);

            pthread_mutex_lock(&instance->txMutex);
            for (size_t i = 0; i < CNET_IPC_MAX_PENDING_TRANSACTIONS; i++) {
              CnetTransactionSlot *slot = &instance->transactions[i];
              if (slot->inUse &&
                  slot->transactionId == respWire.transactionId) {
                size_t copyBytes =
                    (replyDataLen < slot->replyBufferSize)
                        ? replyDataLen
                        : slot->replyBufferSize;

                if (slot->replyBuffer != NULL && copyBytes > 0) {
                  memcpy(slot->replyBuffer, replyData, copyBytes);
                }
                slot->actualReplyLength = copyBytes;
                slot->returnStatus = respWire.returnStatus;
                slot->isCompleted = true;
                pthread_cond_signal(&slot->cond);
                break;
              }
            }
            pthread_mutex_unlock(&instance->txMutex);
          }

        } else if (frame.header.msg_type == RNP_TYPE_CONTROL) {
          /* 3. Inbound Asynchronous Pulse */
          if (frame.header.payload_len >= sizeof(CnetPulseWire)) {
            CnetPulseWire pulseWire;
            memcpy(&pulseWire, frame.payload, sizeof(pulseWire));

            CnetPulse pulse = {.code = pulseWire.pulseCode,
                               .value = pulseWire.pulseValue};

            CnetChannelPulseFunction pulseFunc = NULL;
            void *userCtx = NULL;
            _Bool isDuplicate = false;

            pthread_mutex_lock(&instance->channelMutex);
            for (size_t i = 0; i < CNET_IPC_MAX_CHANNELS; i++) {
              if (instance->channels[i].inUse &&
                  instance->channels[i].channelId == channelId) {
                pulseFunc = instance->channels[i].pulseCallback;
                userCtx = instance->channels[i].userContext;
                if (frame.header.sequence > 0) {
                  isDuplicate = CheckPeerDeduplication(
                      &instance->channels[i], &rxData->senderEndpoint,
                      frame.header.sequence);
                }
                break;
              }
            }
            pthread_mutex_unlock(&instance->channelMutex);

            if (!isDuplicate && pulseFunc != NULL) {
              pulseFunc(&rxData->senderEndpoint, &pulse, userCtx);
            }
          }
        }
      }
    }
  }
}

/* ── Engine Lifecycle ────────────────────────────────────────────────────── */

CnetIpcStatus InitCnetIpc(CnetIpcHandle *ipcHandle, const char *listenIp,
                          unsigned int listenPort) {
  CnetIpcStatus status = CNET_IPC_FAILURE;

  if (ipcHandle != NULL) {
    CnetIpcStructure *instance = (CnetIpcStructure *)calloc(1, sizeof(CnetIpcStructure));
    if (instance != NULL) {
      instance->isRunning = true;
      instance->nextTid = 1000;
      instance->sequence = 1;
      instance->listenPort = listenPort;

      if (listenIp != NULL && strlen(listenIp) > 0) {
        strncpy(instance->listenIp, listenIp, sizeof(instance->listenIp) - 1);
      } else {
        strncpy(instance->listenIp, "0.0.0.0", sizeof(instance->listenIp) - 1);
      }

      pthread_mutex_init(&instance->txMutex, NULL);
      pthread_mutex_init(&instance->channelMutex, NULL);

      for (size_t i = 0; i < CNET_IPC_MAX_PENDING_TRANSACTIONS; i++) {
        pthread_cond_init(&instance->transactions[i].cond, NULL);
        instance->transactions[i].inUse = false;
        instance->transactions[i].isCompleted = false;
      }

      for (size_t i = 0; i < CNET_IPC_MAX_CHANNELS; i++) {
        instance->channels[i].inUse = false;
      }

      SetIpcInstance(ipcHandle, instance);

      /* Bind underlying UDP server to handle incoming requests, replies, and pulses */
      UdpStatus udpStatus = InitUdpServer(
          &instance->udpHandle, instance->listenIp, instance->listenPort,
          OnIpcUdpReceived, OnIpcUdpReceived, NULL, 0, NULL);

      if (udpStatus == UDP_STATUS_SUCCESS) {
        ipcHandle->isInitialized = true;
        ipcHandle->status = CNET_IPC_SUCCESS;
        status = CNET_IPC_SUCCESS;
      } else {
        free(instance);
        SetIpcInstance(ipcHandle, NULL);
        ipcHandle->isInitialized = false;
        ipcHandle->status = CNET_IPC_FAILURE;
        status = CNET_IPC_FAILURE;
      }
    } else {
      status = CNET_IPC_FAILURE;
    }
  } else {
    status = CNET_IPC_ERR_PARAM;
  }

  return status;
}

void DeInitCnetIpc(CnetIpcHandle *ipcHandle) {
  if (ipcHandle != NULL && ipcHandle->isInitialized) {
    CnetIpcStructure *instance = GetIpcInstance(ipcHandle);
    if (instance != NULL) {
      instance->isRunning = false;

      /* 1. Abort and wake any pending client transactions */
      pthread_mutex_lock(&instance->txMutex);
      for (size_t i = 0; i < CNET_IPC_MAX_PENDING_TRANSACTIONS; i++) {
        if (instance->transactions[i].inUse) {
          instance->transactions[i].isCompleted = true;
          instance->transactions[i].returnStatus = CNET_IPC_FAILURE;
          pthread_cond_broadcast(&instance->transactions[i].cond);
        }
      }
      pthread_mutex_unlock(&instance->txMutex);

      /* 2. Teardown underlying UDP server */
      DeInitUdp(&instance->udpHandle);

      /* 3. Destroy condition variables and mutexes */
      for (size_t i = 0; i < CNET_IPC_MAX_PENDING_TRANSACTIONS; i++) {
        pthread_cond_destroy(&instance->transactions[i].cond);
      }
      pthread_mutex_destroy(&instance->txMutex);
      pthread_mutex_destroy(&instance->channelMutex);

      free(instance);
      SetIpcInstance(ipcHandle, NULL);
    }
    ipcHandle->isInitialized = false;
    ipcHandle->status = CNET_IPC_FAILURE;
  }
}

/* ── Virtual Channel API ─────────────────────────────────────────────────── */

CnetIpcStatus CnetChannelCreate(
    CnetIpcHandle *ipcHandle, uint64_t channelId,
    CnetChannelReceiveFunction receiveCallback,
    CnetChannelPulseFunction pulseCallback, void *userContext) {
  CnetIpcStatus status = CNET_IPC_FAILURE;

  if (ipcHandle != NULL && ipcHandle->isInitialized) {
    CnetIpcStructure *instance = GetIpcInstance(ipcHandle);
    if (instance != NULL) {
      pthread_mutex_lock(&instance->channelMutex);

      /* Check for duplicates */
      _Bool alreadyExists = false;
      int freeSlot = -1;

      for (size_t i = 0; i < CNET_IPC_MAX_CHANNELS; i++) {
        if (instance->channels[i].inUse) {
          if (instance->channels[i].channelId == channelId) {
            alreadyExists = true;
            break;
          }
        } else if (freeSlot == -1) {
          freeSlot = (int)i;
        }
      }

      if (alreadyExists) {
        status = CNET_IPC_ERR_CHANNEL_EXISTS;
      } else if (freeSlot == -1) {
        status = CNET_IPC_ERR_TABLE_FULL;
      } else {
        instance->channels[freeSlot].channelId = channelId;
        instance->channels[freeSlot].receiveCallback = receiveCallback;
        instance->channels[freeSlot].pulseCallback = pulseCallback;
        instance->channels[freeSlot].userContext = userContext;
        for (size_t p = 0; p < CNET_CHANNEL_MAX_PEERS; p++) {
          instance->channels[freeSlot].peers[p].inUse = false;
          CnetDedupInit(&instance->channels[freeSlot].peers[p].dedupWindow);
        }
        instance->channels[freeSlot].inUse = true;
        status = CNET_IPC_SUCCESS;
      }

      pthread_mutex_unlock(&instance->channelMutex);
    } else {
      status = CNET_IPC_ERR_NOT_INITIALIZED;
    }
  } else {
    status = CNET_IPC_ERR_PARAM;
  }

  return status;
}

CnetIpcStatus CnetChannelDestroy(CnetIpcHandle *ipcHandle, uint64_t channelId) {
  CnetIpcStatus status = CNET_IPC_FAILURE;

  if (ipcHandle != NULL && ipcHandle->isInitialized) {
    CnetIpcStructure *instance = GetIpcInstance(ipcHandle);
    if (instance != NULL) {
      pthread_mutex_lock(&instance->channelMutex);

      _Bool found = false;
      for (size_t i = 0; i < CNET_IPC_MAX_CHANNELS; i++) {
        if (instance->channels[i].inUse &&
            instance->channels[i].channelId == channelId) {
          instance->channels[i].inUse = false;
          instance->channels[i].receiveCallback = NULL;
          instance->channels[i].pulseCallback = NULL;
          instance->channels[i].userContext = NULL;
          for (size_t p = 0; p < CNET_CHANNEL_MAX_PEERS; p++) {
            instance->channels[i].peers[p].inUse = false;
            CnetDedupReset(&instance->channels[i].peers[p].dedupWindow);
          }
          found = true;
          break;
        }
      }

      pthread_mutex_unlock(&instance->channelMutex);
      status = found ? CNET_IPC_SUCCESS : CNET_IPC_ERR_CHANNEL_NOT_FOUND;
    } else {
      status = CNET_IPC_ERR_NOT_INITIALIZED;
    }
  } else {
    status = CNET_IPC_ERR_PARAM;
  }

  return status;
}

/* ── Synchronous & Asynchronous IPC Messaging API ────────────────────────── */

CnetIpcStatus CnetSend(
    CnetIpcHandle *ipcHandle, const char *destIp, unsigned int destPort,
    uint64_t channelId, const void *sendBuffer, size_t sendLength,
    void *replyBuffer, size_t replyBufferSize, size_t *actualReplyLength,
    uint32_t timeoutMs) {
  CnetIpcStatus status = CNET_IPC_FAILURE;

  if (ipcHandle != NULL && ipcHandle->isInitialized) {
    if (destIp != NULL && destPort > 0 && sendBuffer != NULL &&
        sendLength <= CNET_IPC_MAX_PAYLOAD_SIZE) {
      CnetIpcStructure *instance = GetIpcInstance(ipcHandle);
      if (instance != NULL && instance->isRunning) {
        uint64_t tid = atomic_fetch_add(&instance->nextTid, 1) + 1;

        /* 1. Allocate a pending transaction slot */
        pthread_mutex_lock(&instance->txMutex);
        int slotIndex = -1;
        for (size_t i = 0; i < CNET_IPC_MAX_PENDING_TRANSACTIONS; i++) {
          if (!instance->transactions[i].inUse) {
            slotIndex = (int)i;
            break;
          }
        }

        if (slotIndex != -1) {
          CnetTransactionSlot *slot = &instance->transactions[slotIndex];
          slot->transactionId = tid;
          slot->replyBuffer = replyBuffer;
          slot->replyBufferSize = replyBufferSize;
          slot->actualReplyLength = 0;
          slot->returnStatus = 0;
          slot->inUse = true;
          slot->isCompleted = false;

          /* 2. Assemble RNP frame: RNP Header + CnetRpcRequestWire + sendBuffer */
          uint8_t payloadScratch[CNET_IPC_MAX_PAYLOAD_SIZE + sizeof(CnetRpcRequestWire)];
          CnetRpcRequestWire reqWire = {
              .transactionId = tid,
              .payloadLength = (uint32_t)sendLength};
          memcpy(payloadScratch, &reqWire, sizeof(reqWire));
          memcpy(payloadScratch + sizeof(reqWire), sendBuffer, sendLength);
          size_t totalPayloadLen = sizeof(reqWire) + sendLength;

          rnp_header_t hdr;
          memset(&hdr, 0, sizeof(hdr));
          hdr.magic = RNP_MAGIC;
          hdr.version = RNP_VERSION;
          hdr.msg_type = (uint8_t)RNP_TYPE_RPC_REQUEST;
          hdr.flags = RNP_FLAG_ACK_REQ;
          rnp_channel_id_set(hdr.channel_id, channelId);
          hdr.sequence = (uint32_t)(atomic_fetch_add(&instance->sequence, 1) + 1);
          hdr.payload_len = (uint32_t)totalPayloadLen;

          uint8_t frameBuffer[RNP_HEADER_SIZE + sizeof(payloadScratch)];
          size_t frameLen = rnp_frame_encode(&hdr, payloadScratch, frameBuffer,
                                             sizeof(frameBuffer));

          if (frameLen > 0) {
            /* 3. Transmit packet over UDP */
            UdpStatus udpStatus = UdpSendTo(
                &instance->udpHandle, destIp, destPort,
                (unsigned char)RNP_TYPE_RPC_REQUEST, frameBuffer,
                (unsigned int)frameLen, true);

            if (udpStatus == UDP_STATUS_SUCCESS) {
              /* 4. Block waiting on server reply */
              if (timeoutMs > 0) {
                struct timespec ts;
                clock_gettime(CLOCK_REALTIME, &ts);
                ts.tv_sec += (time_t)(timeoutMs / 1000);
                ts.tv_nsec += (long)((timeoutMs % 1000) * 1000000L);
                if (ts.tv_nsec >= 1000000000L) {
                  ts.tv_sec += 1;
                  ts.tv_nsec -= 1000000000L;
                }

                while (!slot->isCompleted && instance->isRunning) {
                  int waitRc = pthread_cond_timedwait(&slot->cond,
                                                      &instance->txMutex, &ts);
                  if (waitRc == ETIMEDOUT) {
                    break;
                  }
                }
              } else {
                while (!slot->isCompleted && instance->isRunning) {
                  pthread_cond_wait(&slot->cond, &instance->txMutex);
                }
              }

              /* 5. Evaluate completion */
              if (slot->isCompleted) {
                if (actualReplyLength != NULL) {
                  *actualReplyLength = slot->actualReplyLength;
                }
                status = (slot->returnStatus == 0) ? CNET_IPC_SUCCESS
                                                   : (CnetIpcStatus)slot->returnStatus;
              } else {
                status = CNET_IPC_TIMEOUT;
              }

            } else {
              status = CNET_IPC_FAILURE;
            }
          } else {
            status = CNET_IPC_FAILURE;
          }

          /* Release slot */
          slot->inUse = false;
        } else {
          status = CNET_IPC_ERR_TABLE_FULL;
        }

        pthread_mutex_unlock(&instance->txMutex);
      } else {
        status = CNET_IPC_ERR_NOT_INITIALIZED;
      }
    } else {
      status = CNET_IPC_ERR_PARAM;
    }
  } else {
    status = CNET_IPC_ERR_PARAM;
  }

  return status;
}

CnetIpcStatus CnetReply(
    CnetIpcHandle *ipcHandle, uint64_t transactionId,
    const UdpEndpoint *clientEndpoint, uint64_t channelId,
    const void *replyBuffer, size_t replyLength, int32_t returnStatus) {
  CnetIpcStatus status = CNET_IPC_FAILURE;

  if (ipcHandle != NULL && ipcHandle->isInitialized) {
    if (clientEndpoint != NULL &&
        (replyLength == 0 || replyBuffer != NULL) &&
        replyLength <= CNET_IPC_MAX_PAYLOAD_SIZE) {
      CnetIpcStructure *instance = GetIpcInstance(ipcHandle);
      if (instance != NULL && instance->isRunning) {
        /* Assemble RNP frame: RNP Header + CnetRpcResponseWire + replyBuffer */
        uint8_t payloadScratch[CNET_IPC_MAX_PAYLOAD_SIZE + sizeof(CnetRpcResponseWire)];
        CnetRpcResponseWire respWire = {
            .transactionId = transactionId,
            .returnStatus = returnStatus,
            .payloadLength = (uint32_t)replyLength};
        memcpy(payloadScratch, &respWire, sizeof(respWire));

        if (replyBuffer != NULL && replyLength > 0) {
          memcpy(payloadScratch + sizeof(respWire), replyBuffer, replyLength);
        }
        size_t totalPayloadLen = sizeof(respWire) + replyLength;

        rnp_header_t hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.magic = RNP_MAGIC;
        hdr.version = RNP_VERSION;
        hdr.msg_type = (uint8_t)RNP_TYPE_RPC_RESPONSE;
        hdr.flags = 0;
        rnp_channel_id_set(hdr.channel_id, channelId);
        hdr.sequence = (uint32_t)(atomic_fetch_add(&instance->sequence, 1) + 1);
        hdr.payload_len = (uint32_t)totalPayloadLen;

        uint8_t frameBuffer[RNP_HEADER_SIZE + sizeof(payloadScratch)];
        size_t frameLen = rnp_frame_encode(&hdr, payloadScratch, frameBuffer,
                                           sizeof(frameBuffer));

        if (frameLen > 0) {
          UdpStatus udpStatus = UdpSendTo(
              &instance->udpHandle, clientEndpoint->ipString, clientEndpoint->port,
              (unsigned char)RNP_TYPE_RPC_RESPONSE, frameBuffer,
              (unsigned int)frameLen, true);

          if (udpStatus == UDP_STATUS_SUCCESS) {
            status = CNET_IPC_SUCCESS;
          } else {
            status = CNET_IPC_FAILURE;
          }
        } else {
          status = CNET_IPC_FAILURE;
        }
      } else {
        status = CNET_IPC_ERR_NOT_INITIALIZED;
      }
    } else {
      status = CNET_IPC_ERR_PARAM;
    }
  } else {
    status = CNET_IPC_ERR_PARAM;
  }

  return status;
}

CnetIpcStatus CnetSendPulse(
    CnetIpcHandle *ipcHandle, const char *destIp, unsigned int destPort,
    uint64_t channelId, int8_t pulseCode, int32_t pulseValue) {
  CnetIpcStatus status = CNET_IPC_FAILURE;

  if (ipcHandle != NULL && ipcHandle->isInitialized) {
    if (destIp != NULL && destPort > 0) {
      CnetIpcStructure *instance = GetIpcInstance(ipcHandle);
      if (instance != NULL && instance->isRunning) {
        CnetPulseWire pulseWire = {
            .pulseCode = pulseCode,
            .pulseValue = pulseValue};

        rnp_header_t hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.magic = RNP_MAGIC;
        hdr.version = RNP_VERSION;
        hdr.msg_type = (uint8_t)RNP_TYPE_CONTROL;
        hdr.flags = 0;
        rnp_channel_id_set(hdr.channel_id, channelId);
        hdr.sequence = (uint32_t)(atomic_fetch_add(&instance->sequence, 1) + 1);
        hdr.payload_len = sizeof(pulseWire);

        uint8_t frameBuffer[RNP_HEADER_SIZE + sizeof(pulseWire)];
        size_t frameLen = rnp_frame_encode(&hdr, (const uint8_t *)&pulseWire,
                                           frameBuffer, sizeof(frameBuffer));

        if (frameLen > 0) {
          UdpStatus udpStatus = UdpSendTo(
              &instance->udpHandle, destIp, destPort,
              (unsigned char)RNP_TYPE_CONTROL, frameBuffer,
              (unsigned int)frameLen, true);

          if (udpStatus == UDP_STATUS_SUCCESS) {
            status = CNET_IPC_SUCCESS;
          } else {
            status = CNET_IPC_FAILURE;
          }
        } else {
          status = CNET_IPC_FAILURE;
        }
      } else {
        status = CNET_IPC_ERR_NOT_INITIALIZED;
      }
    } else {
      status = CNET_IPC_ERR_PARAM;
    }
  } else {
    status = CNET_IPC_ERR_PARAM;
  }

  return status;
}
