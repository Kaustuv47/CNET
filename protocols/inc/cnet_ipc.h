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
 * Coding Style Directives:
 * - Single Entry / Single Exit (SESE) per function
 * - Positive-path nesting
 * - Compile-time size and bounded table assertions
 */

#ifndef CNET_IPC_H
#define CNET_IPC_H

#include "protocol.h"
#include "udp.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── Status Codes ────────────────────────────────────────────────────────── */

typedef enum {
  CNET_IPC_SUCCESS = 0,
  CNET_IPC_FAILURE = -1,
  CNET_IPC_TIMEOUT = -2,
  CNET_IPC_ERR_PARAM = -3,
  CNET_IPC_ERR_CHANNEL_NOT_FOUND = -4,
  CNET_IPC_ERR_CHANNEL_EXISTS = -5,
  CNET_IPC_ERR_TABLE_FULL = -6,
  CNET_IPC_ERR_BUFFER_OVERFLOW = -7,
  CNET_IPC_ERR_TRANSACTION_NOT_FOUND = -8,
  CNET_IPC_ERR_NOT_INITIALIZED = -9,
} CnetIpcStatus;

/* ── Configuration Constants ─────────────────────────────────────────────── */

#define CNET_IPC_MAX_CHANNELS 64
#define CNET_IPC_MAX_PENDING_TRANSACTIONS 128
#define CNET_IPC_MAX_PAYLOAD_SIZE (MAX_UDP_PAYLOAD_SIZE - 64)
#define CNET_IPC_HANDLE_SIZE 512

/* ── Pulse Structure ─────────────────────────────────────────────────────── */

typedef struct {
  int8_t code;       /* Pulse code (_PULSE_CODE_MINAVAIL ..) */
  int32_t value;     /* 32-bit payload integer/pointer token */
} CnetPulse;

/* ── Channel Callback Types ──────────────────────────────────────────────── */

/*
 * Invoked on the server when a synchronous request arrives on a channel.
 * The handler MUST either call CnetReply() immediately or retain the
 * transactionId and senderEndpoint to reply asynchronously.
 */
typedef void (*CnetChannelReceiveFunction)(
    uint64_t transactionId, const UdpEndpoint *senderEndpoint,
    const void *payload, size_t length, void *userContext);

/*
 * Invoked on the server when an asynchronous pulse arrives on a channel.
 * Pulses are non-blocking and do not require a reply.
 */
typedef void (*CnetChannelPulseFunction)(
    const UdpEndpoint *senderEndpoint, const CnetPulse *pulse,
    void *userContext);

/* ── Concealed IPC Handle ────────────────────────────────────────────────── */

typedef struct {
  unsigned char ipcReserved[CNET_IPC_HANDLE_SIZE];
  CnetIpcStatus status;
  _Bool isInitialized;
} CnetIpcHandle;

/* ── Engine Lifecycle API ────────────────────────────────────────────────── */

/*
 * Initializes the CNET IPC engine:
 * Binds the underlying UDP server to listenIp:listenPort (or 0.0.0.0 if NULL),
 * starts the receiver worker thread, and initializes internal transaction tables.
 */
CnetIpcStatus InitCnetIpc(CnetIpcHandle *ipcHandle, const char *listenIp,
                          unsigned int listenPort);

/*
 * Gracefully tears down the IPC engine, aborts any pending transactions with
 * CNET_IPC_FAILURE, and releases all internal resources.
 */
void DeInitCnetIpc(CnetIpcHandle *ipcHandle);

/* ── Virtual Channel API ─────────────────────────────────────────────────── */

/*
 * Registers a new virtual channel on this node with specified request and pulse callbacks.
 */
CnetIpcStatus CnetChannelCreate(
    CnetIpcHandle *ipcHandle, uint64_t channelId,
    CnetChannelReceiveFunction receiveCallback,
    CnetChannelPulseFunction pulseCallback, void *userContext);

/*
 * Deregisters a virtual channel.
 */
CnetIpcStatus CnetChannelDestroy(CnetIpcHandle *ipcHandle, uint64_t channelId);

/* ── Synchronous & Asynchronous IPC Messaging API ────────────────────────── */

/*
 * Synchronous Request/Reply IPC (analogous to QNX MsgSend):
 * Sends a request to target destination on channelId, blocks the calling thread
 * until the remote server replies or timeoutMs expires.
 *
 * Parameters:
 *   destIp: Target node IP address string (e.g. "127.0.0.1")
 *   destPort: Target node UDP port (e.g. 9000)
 *   channelId: 48-bit target channel identifier
 *   sendBuffer: Outbound request payload
 *   sendLength: Outbound request length (<= CNET_IPC_MAX_PAYLOAD_SIZE)
 *   replyBuffer: Buffer to store remote server's reply
 *   replyBufferSize: Maximum capacity of replyBuffer
 *   actualReplyLength: Output pointer populated with actual bytes received
 *   timeoutMs: Maximum wait duration in milliseconds (0 = infinite wait)
 */
CnetIpcStatus CnetSend(
    CnetIpcHandle *ipcHandle, const char *destIp, unsigned int destPort,
    uint64_t channelId, const void *sendBuffer, size_t sendLength,
    void *replyBuffer, size_t replyBufferSize, size_t *actualReplyLength,
    uint32_t timeoutMs);

/*
 * Server Reply IPC (analogous to QNX MsgReply):
 * Sends the reply back to the client waiting on transactionId, unblocking the client's
 * CnetSend() call.
 *
 * Parameters:
 *   transactionId: Transaction ID received in CnetChannelReceiveFunction
 *   clientEndpoint: Destination endpoint of the requesting client
 *   channelId: Channel ID the transaction was received on
 *   replyBuffer: Reply payload buffer
 *   replyLength: Length of reply payload
 *   returnStatus: Application-defined return status code (returned to client)
 */
CnetIpcStatus CnetReply(
    CnetIpcHandle *ipcHandle, uint64_t transactionId,
    const UdpEndpoint *clientEndpoint, uint64_t channelId,
    const void *replyBuffer, size_t replyLength, int32_t returnStatus);

/*
 * Asynchronous Pulse IPC (analogous to QNX MsgSendPulse):
 * Sends a non-blocking one-way pulse to target node channel.
 *
 * Parameters:
 *   destIp: Target node IP address string
 *   destPort: Target node UDP port
 *   channelId: 48-bit target channel identifier
 *   pulseCode: 8-bit pulse identifier code
 *   pulseValue: 32-bit pulse integer or token value
 */
CnetIpcStatus CnetSendPulse(
    CnetIpcHandle *ipcHandle, const char *destIp, unsigned int destPort,
    uint64_t channelId, int8_t pulseCode, int32_t pulseValue);

#ifdef __cplusplus
}
#endif

#endif /* CNET_IPC_H */
