/*
 * UDP Communication Library - POSIX BSD Sockets Implementation
 * Client/Server Architecture with Asynchronous/Periodic Transmit,
 * Multi-Peer Addressing, Discovery, Multicast, and SIL 4 Diagnostics
 */

#ifndef CNET_UDP_H
#define CNET_UDP_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── Type Definitions ────────────────────────────────────────────────────── */

typedef enum {
  UDP_STATUS_SUCCESS = 0,
  UDP_STATUS_FAILURE = -1,
  UDP_STATUS_UNINITIALIZED = 1,
  UDP_STATUS_FAILURE_SOCKET_INVALID = -2,
  UDP_STATUS_FAILURE_SOCKET_BIND = -3,        /* Server-side socket bind failure */
  UDP_STATUS_FAILURE_SOCKET_SEND = -4,        /* Socket sendto/sendmsg failure */
  UDP_STATUS_FAILURE_SOCKET_PACKET_SIZE = -5, /* Payload exceeds MAX_UDP_PAYLOAD_SIZE */
  UDP_STATUS_FAILURE_SOCKET_CONNECT = -6,     /* Client-side socket address resolution failure */
  UDP_STATUS_FAILURE_SOCKET_CREATE = -7,      /* socket() creation failure */
  UDP_STATUS_FAILURE_SOCKET_SETOPT = -8,      /* setsockopt() failure */
  UDP_STATUS_FAILURE_THREAD_CREATE = -9,
  UDP_STATUS_FAILURE_THREAD_CREATE_EAGAIN = -10,
  UDP_STATUS_FAILURE_THREAD_CREATE_EINVAL = -11,
  UDP_STATUS_FAILURE_THREAD_CREATE_EPERM = -12,
  UDP_STATUS_FAILURE_PIPE_CREATE = -13,       /* Control pipe creation failure */
  UDP_STATUS_FAILURE_MULTICAST_JOIN = -14,    /* Multicast group join failure */
  UDP_STATUS_FAILURE_NULL_PARAM = -15,        /* Required pointer argument is NULL */
} UdpStatus;

typedef enum {
  UDP_STATE_ACTIVE,
  UDP_STATE_INACTIVE,
  UDP_STATE_INACTIVE_INIT
} UdpState;

#define MAX_UDP_PAYLOAD_SIZE 8090
#define UDP_HANDLE_SIZE 320

/* Diagnostic and Anomaly Counters (SIL 4 Architecture) */
typedef struct {
  uint64_t packetsSent;
  uint64_t packetsReceived;
  uint64_t bytesSent;
  uint64_t bytesReceived;
  uint64_t checksumErrors;   /* Illicit / corrupted packets */
  uint64_t sequenceErrors;   /* Out-of-order / async sequence packets */
  uint64_t timeoutCount;     /* Inactivity timeouts */
  uint64_t sendErrors;       /* Socket transmission errors */
  uint64_t malformedPackets; /* Truncated or invalid frames */
} UdpStats;

/* Endpoint identifier for multi-peer addressing */
typedef struct {
  char ipString[64];
  unsigned int port;
} UdpEndpoint;

/* Concealed storage block first (overlaid by UdpStructure in udp.c),
 * followed by exposed status variables directly accessible to the
 * caller. rxStatus / rxConnectionState — meaningful for Server instances.
 *   txStatus                     — meaningful for Client instances.
 * IMPORTANT: Must be zero-initialized by the caller before first use:
 *   UdpHandle handle = {0}; */
typedef struct {
  unsigned char udpReserved[UDP_HANDLE_SIZE];
  UdpStatus rxStatus;         /* Server: receiver init/runtime status */
  UdpState rxConnectionState; /* Server: ACTIVE / INACTIVE (timeout)  */
  UdpStatus txStatus;         /* Client: transmitter init/runtime status */
} UdpHandle;

typedef struct {
  UdpHandle *receiverHandle;
  UdpEndpoint senderEndpoint; /* Source IP and port of sender */
  struct {
    unsigned char messageIdentifier;
    unsigned int length;
    void *bufferPointer;
  } data;
} UdpReceivedStructure;

typedef void (*UdpTransmitterCallbackFunction)(void);

typedef void (*UdpReceiverCallbackFunction)(
    UdpReceivedStructure *receivedDataStructure);

typedef void (*UdpReceiverAsyncCallbackFunction)(
    UdpReceivedStructure *receivedDataStructure);

typedef void (*UdpReceiverIllicitCallbackFunction)(
    UdpReceivedStructure *receivedDataStructure);

typedef void (*UdpReceiverTimeoutCallbackFunction)(
    UdpHandle *udpHandle);

/* ── API Functions ──────────────────────────────────────────────────────────
 */

/* Server: binds a UDP socket to IP and port, and spawns the receiver thread.
 * receiverInterruptFunctionPointer is called for every received message.
 * receiverTimeOutInMs = 0 disables the connection-timeout indicator.
 * If ipAddressString is NULL or empty (""), binds to INADDR_ANY (0.0.0.0). */
UdpStatus InitUdpServer(
    UdpHandle *udpHandlePointer, const char *ipAddressString,
    unsigned int port,
    UdpReceiverCallbackFunction receiverInterruptFunctionPointer,
    UdpReceiverAsyncCallbackFunction receiverAsyncInterruptFunctionPointer,
    UdpReceiverIllicitCallbackFunction receiverIllicitInterruptFunctionPointer,
    unsigned int receiverTimeOutInMs,
    UdpReceiverTimeoutCallbackFunction receiverTimeoutInterruptFunctionPointer);

/* Client: configures a UDP socket to target a remote IP and port.
 * If transmitterDataBufferPointer != NULL and transmitterPeriodicityInMs > 0
 * a periodic TX thread is started; otherwise the connection is opened for
 * on-demand UdpTransmit() calls only. */
UdpStatus InitUdpClient(
    UdpHandle *udpHandlePointer, const char *ipAddressString,
    unsigned int port,
    unsigned char messageIdentifier, void *transmitterDataBufferPointer,
    unsigned int transmitterDataBufferLength,
    long int transmitterPeriodicityInMs,
    UdpTransmitterCallbackFunction transmitterInterruptFunctionPointer);

/* Transmits a message using client's default destination endpoint */
UdpStatus UdpTransmit(UdpHandle *udpHandlePointer,
                      unsigned char messageIdentifier,
                      void *dataBufferPointer,
                      unsigned int dataBufferLength, _Bool ordinality);

/* Transmits a message to an explicit destination IP and port (Multi-Peer / Mesh) */
UdpStatus UdpSendTo(UdpHandle *udpHandlePointer,
                    const char *destIpString, unsigned int destPort,
                    unsigned char messageIdentifier,
                    void *dataBufferPointer,
                    unsigned int dataBufferLength, _Bool ordinality);

/* Broadcasts a message to the subnet broadcast address on target port */
UdpStatus UdpBroadcast(UdpHandle *udpHandlePointer,
                       unsigned int port,
                       unsigned char messageIdentifier,
                       void *dataBufferPointer,
                       unsigned int dataBufferLength);

/* Broadcasts an RNET discovery probe on broadcastPort */
UdpStatus UdpDiscover(UdpHandle *udpHandlePointer,
                      unsigned int broadcastPort,
                      const char *discoveryPayload,
                      unsigned int discoveryPayloadLength);

/* Joins a multicast group (e.g. "239.255.0.1") */
UdpStatus UdpJoinMulticastGroup(UdpHandle *udpHandlePointer,
                               const char *multicastIpString);

/* Leaves a multicast group */
UdpStatus UdpLeaveMulticastGroup(UdpHandle *udpHandlePointer,
                                const char *multicastIpString);

/* Configures socket OS buffer sizes */
UdpStatus UdpSetBufferSize(UdpHandle *udpHandlePointer,
                           int rxBufferSize, int txBufferSize);

/* Queries diagnostic counters (SIL 4 anomaly detection) */
UdpStatus UdpGetStats(const UdpHandle *udpHandlePointer,
                      UdpStats *statsOutPointer);

/* Resets diagnostic counters to zero */
void UdpResetStats(UdpHandle *udpHandlePointer);

/* Queries whether Server role is active */
_Bool UdpIsServerActive(const UdpHandle *udpHandlePointer);

/* Queries whether Client role is active */
_Bool UdpIsClientActive(const UdpHandle *udpHandlePointer);

/* Tears down any active roles, terminates threads, and closes sockets */
void DeInitUdp(UdpHandle *udpHandlePointer);

#ifdef __cplusplus
}
#endif

#endif // CNET_UDP_H