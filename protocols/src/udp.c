#include "udp.h"
#include "Checksum.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* ── Structure Definitions ───────────────────────────────────────────────── */

/* Application message type identifier */
#define UDP_MSG_TYPE ((uint16_t)0x5544) /* 'U' 'D' */
#define UDP_DISCOVER_MSG_TYPE ((uint16_t)0x5545) /* 'U' 'E' Discover */

#pragma pack(push, 1)
typedef struct {
  uint16_t type; /* Always UDP_MSG_TYPE or UDP_DISCOVER_MSG_TYPE */
  uint16_t dataLength;
  uint32_t checksum;
  unsigned char messageIdentifier;
  unsigned char sequenceNumber;
} UdpPacketHeader;

typedef struct {
  UdpPacketHeader header;
  unsigned char payload[MAX_UDP_PAYLOAD_SIZE];
} UdpPacketMessage;
#pragma pack(pop)

typedef struct {
  struct {
    int isServerActive;
    int socketFd;
    int stopPipeFd[2];
    pthread_t thread;
    int threadCreated;
    atomic_uchar ordinal;
    UdpReceiverCallbackFunction receiverInterruptFunctionPointer;
    UdpReceiverTimeoutCallbackFunction
        receiverTimeoutInterruptFunctionPointer;
    UdpReceiverAsyncCallbackFunction receiverAsyncInterruptFunctionPointer;
    UdpReceiverIllicitCallbackFunction
        receiverIllicitInterruptFunctionPointer;
    uint64_t receiverTimeoutNs;
    struct sockaddr_in bindAddr;
    UdpStats stats;
  } rx;
  struct {
    int isClientActive;
    int socketFd;
    int stopPipeFd[2];
    pthread_t thread;
    int threadCreated;
    long int transmitterPeriodicityInMs;
    UdpTransmitterCallbackFunction transmitterInterruptFunctionPointer;
    atomic_uchar ordinal;
    struct sockaddr_in destAddr;
    struct {
      unsigned char messageIdentifier;
      unsigned int length;
      void *bufferPointer;
    } data;
    UdpStats stats;
  } tx;
} UdpStructure;

_Static_assert(
    sizeof(UdpStructure) <= UDP_HANDLE_SIZE,
    "UDP_HANDLE_SIZE in udp.h is too small for UdpStructure");

/* ── Internal Helper ─────────────────────────────────────────────────────── */

static void UdpResetInstance(UdpHandle *udpHandlePointer) {
  UdpStructure *udpInstancePointer =
      (UdpStructure *)udpHandlePointer;
  memset(udpInstancePointer, 0, sizeof(UdpStructure));
  udpInstancePointer->rx.isServerActive = 0;
  udpInstancePointer->rx.socketFd = -1;
  udpInstancePointer->rx.stopPipeFd[0] = -1;
  udpInstancePointer->rx.stopPipeFd[1] = -1;
  udpInstancePointer->rx.threadCreated = 0;
  udpInstancePointer->rx.receiverInterruptFunctionPointer = NULL;
  udpInstancePointer->rx.receiverTimeoutInterruptFunctionPointer = NULL;
  udpInstancePointer->rx.receiverAsyncInterruptFunctionPointer = NULL;
  udpInstancePointer->rx.receiverIllicitInterruptFunctionPointer = NULL;
  udpInstancePointer->tx.isClientActive = 0;
  udpInstancePointer->tx.socketFd = -1;
  udpInstancePointer->tx.stopPipeFd[0] = -1;
  udpInstancePointer->tx.stopPipeFd[1] = -1;
  udpInstancePointer->tx.threadCreated = 0;
  udpInstancePointer->tx.transmitterInterruptFunctionPointer = NULL;
  udpHandlePointer->rxStatus = UDP_STATUS_UNINITIALIZED;
  udpHandlePointer->txStatus = UDP_STATUS_UNINITIALIZED;
  udpHandlePointer->rxConnectionState = UDP_STATE_INACTIVE;
}

static int ParseIpAndPort(const char *ipAddressString, unsigned int port,
                          struct sockaddr_in *outAddressPointer,
                          _Bool isServer) {
  memset(outAddressPointer, 0, sizeof(struct sockaddr_in));
  outAddressPointer->sin_family = AF_INET;

  unsigned int finalPort = port;
  char hostBuffer[128] = {0};

  if (ipAddressString != NULL && ipAddressString[0] != '\0') {
    const char *colonPointer = strchr(ipAddressString, ':');
    if (colonPointer != NULL) {
      size_t hostLength = (size_t)(colonPointer - ipAddressString);
      if (hostLength < sizeof(hostBuffer)) {
        memcpy(hostBuffer, ipAddressString, hostLength);
        hostBuffer[hostLength] = '\0';
      }
      if (finalPort == 0) {
        finalPort = (unsigned int)atoi(colonPointer + 1);
      }
    } else {
      if (finalPort == 0 && isServer == true) {
        char *endPointer = NULL;
        long parsedPort = strtol(ipAddressString, &endPointer, 10);
        if (endPointer != ipAddressString && *endPointer == '\0' &&
            parsedPort > 0 && parsedPort <= 65535) {
          finalPort = (unsigned int)parsedPort;
          hostBuffer[0] = '\0';
        } else {
          strncpy(hostBuffer, ipAddressString, sizeof(hostBuffer) - 1);
        }
      } else {
        strncpy(hostBuffer, ipAddressString, sizeof(hostBuffer) - 1);
      }
    }
  }

  if (finalPort == 0 || finalPort > 65535) {
    return -1;
  }
  outAddressPointer->sin_port = htons((uint16_t)finalPort);

  if (hostBuffer[0] == '\0') {
    if (isServer == true) {
      outAddressPointer->sin_addr.s_addr = htonl(INADDR_ANY);
      return 0;
    } else {
      return -1;
    }
  }

  if (inet_pton(AF_INET, hostBuffer, &outAddressPointer->sin_addr) != 1) {
    return -1;
  }

  return 0;
}

/* ── Transmit Path ──────────────────────────────────────────────────────── */

UdpStatus UdpTransmit(UdpHandle *udpHandlePointer,
                      unsigned char messageIdentifier,
                      void *dataBufferPointer,
                      unsigned int dataBufferLength, _Bool ordinality) {
  UdpStatus returnStatus =
      UDP_STATUS_FAILURE; /* defensive init — all paths assign before return */

  if (udpHandlePointer != NULL) {
    UdpStructure *udpInstancePointer =
        (UdpStructure *)udpHandlePointer;
    int socketFd = udpInstancePointer->tx.socketFd;

    if (socketFd != -1) {
      if (dataBufferPointer != NULL && dataBufferLength > 0) {
        if (dataBufferLength <= MAX_UDP_PAYLOAD_SIZE) {
          /* Build header on stack and use scatter-gather I/O
           * to send header + payload without copying into a local buffer.
           * The kernel transmits both iov segments in a single datagram. */
          unsigned char sequenceNumber;
          if (ordinality == true) {
            sequenceNumber =
                atomic_fetch_add(&udpInstancePointer->tx.ordinal, 1) + 1;
          } else {
            sequenceNumber =
                atomic_fetch_add(&udpInstancePointer->tx.ordinal, 2) + 2;
          }

          UdpPacketHeader header = {
              .type = UDP_MSG_TYPE,
              .dataLength = (uint16_t)dataBufferLength,
              .checksum = CalculateChecksum(
                  (const uint8_t *)dataBufferPointer, (uint64_t)dataBufferLength),
              .messageIdentifier = messageIdentifier,
              .sequenceNumber = sequenceNumber};

          struct iovec siov[2];
          siov[0].iov_base = &header;
          siov[0].iov_len = sizeof(header);
          siov[1].iov_base = dataBufferPointer;
          siov[1].iov_len = dataBufferLength;

          struct msghdr msg;
          memset(&msg, 0, sizeof(msg));
          msg.msg_name = (struct sockaddr *)&udpInstancePointer->tx.destAddr;
          msg.msg_namelen = sizeof(udpInstancePointer->tx.destAddr);
          msg.msg_iov = siov;
          msg.msg_iovlen = 2;

          if (sendmsg(socketFd, &msg, 0) != -1) {
            udpHandlePointer->txStatus = UDP_STATUS_SUCCESS;
            udpInstancePointer->tx.stats.packetsSent++;
            udpInstancePointer->tx.stats.bytesSent += (sizeof(header) + dataBufferLength);
            returnStatus = UDP_STATUS_SUCCESS;
          } else {
            udpHandlePointer->txStatus = UDP_STATUS_FAILURE_SOCKET_SEND;
            udpInstancePointer->tx.stats.sendErrors++;
            returnStatus = UDP_STATUS_FAILURE_SOCKET_SEND;
          }

        } else {
          returnStatus = UDP_STATUS_FAILURE_SOCKET_PACKET_SIZE;
        }
      } else {
        returnStatus = UDP_STATUS_FAILURE;
      }
    } else {
      returnStatus = UDP_STATUS_FAILURE_SOCKET_INVALID;
    }
  } else {
    returnStatus = UDP_STATUS_FAILURE_SOCKET_INVALID;
  }

  return returnStatus;
}

UdpStatus UdpSendTo(UdpHandle *udpHandlePointer,
                    const char *destIpString, unsigned int destPort,
                    unsigned char messageIdentifier,
                    void *dataBufferPointer,
                    unsigned int dataBufferLength, _Bool ordinality) {
  UdpStatus returnStatus = UDP_STATUS_FAILURE;

  if (udpHandlePointer != NULL) {
    UdpStructure *udpInstancePointer =
        (UdpStructure *)udpHandlePointer;
    int socketFd = (udpInstancePointer->tx.isClientActive)
                       ? udpInstancePointer->tx.socketFd
                       : udpInstancePointer->rx.socketFd;

    if (socketFd != -1) {
      struct sockaddr_in destAddr;
      if (ParseIpAndPort(destIpString, destPort, &destAddr, false) == 0) {
        if (dataBufferPointer != NULL && dataBufferLength > 0) {
          if (dataBufferLength <= MAX_UDP_PAYLOAD_SIZE) {
            unsigned char sequenceNumber;
            if (ordinality == true) {
              sequenceNumber =
                  atomic_fetch_add(&udpInstancePointer->tx.ordinal, 1) + 1;
            } else {
              sequenceNumber =
                  atomic_fetch_add(&udpInstancePointer->tx.ordinal, 2) + 2;
            }

            UdpPacketHeader header = {
                .type = UDP_MSG_TYPE,
                .dataLength = (uint16_t)dataBufferLength,
                .checksum = CalculateChecksum(
                    (const uint8_t *)dataBufferPointer, (uint64_t)dataBufferLength),
                .messageIdentifier = messageIdentifier,
                .sequenceNumber = sequenceNumber};

            struct iovec siov[2];
            siov[0].iov_base = &header;
            siov[0].iov_len = sizeof(header);
            siov[1].iov_base = dataBufferPointer;
            siov[1].iov_len = dataBufferLength;

            struct msghdr msg;
            memset(&msg, 0, sizeof(msg));
            msg.msg_name = (struct sockaddr *)&destAddr;
            msg.msg_namelen = sizeof(destAddr);
            msg.msg_iov = siov;
            msg.msg_iovlen = 2;

            if (sendmsg(socketFd, &msg, 0) != -1) {
              udpHandlePointer->txStatus = UDP_STATUS_SUCCESS;
              udpInstancePointer->tx.stats.packetsSent++;
              udpInstancePointer->tx.stats.bytesSent += (sizeof(header) + dataBufferLength);
              returnStatus = UDP_STATUS_SUCCESS;
            } else {
              udpHandlePointer->txStatus = UDP_STATUS_FAILURE_SOCKET_SEND;
              udpInstancePointer->tx.stats.sendErrors++;
              returnStatus = UDP_STATUS_FAILURE_SOCKET_SEND;
            }
          } else {
            returnStatus = UDP_STATUS_FAILURE_SOCKET_PACKET_SIZE;
          }
        } else {
          returnStatus = UDP_STATUS_FAILURE;
        }
      } else {
        returnStatus = UDP_STATUS_FAILURE_SOCKET_CONNECT;
      }
    } else {
      returnStatus = UDP_STATUS_FAILURE_SOCKET_INVALID;
    }
  } else {
    returnStatus = UDP_STATUS_FAILURE_SOCKET_INVALID;
  }

  return returnStatus;
}

UdpStatus UdpBroadcast(UdpHandle *udpHandlePointer,
                       unsigned int port,
                       unsigned char messageIdentifier,
                       void *dataBufferPointer,
                       unsigned int dataBufferLength) {
  UdpStatus returnStatus = UDP_STATUS_FAILURE;

  if (udpHandlePointer != NULL && port > 0) {
    UdpStructure *udpInstancePointer =
        (UdpStructure *)udpHandlePointer;
    int socketFd = (udpInstancePointer->tx.isClientActive)
                       ? udpInstancePointer->tx.socketFd
                       : udpInstancePointer->rx.socketFd;

    if (socketFd != -1) {
      int broadcastEnable = 1;
      setsockopt(socketFd, SOL_SOCKET, SO_BROADCAST, &broadcastEnable,
                 sizeof(broadcastEnable));

      returnStatus = UdpSendTo(udpHandlePointer, "255.255.255.255", port,
                               messageIdentifier, dataBufferPointer,
                               dataBufferLength, true);
    } else {
      returnStatus = UDP_STATUS_FAILURE_SOCKET_INVALID;
    }
  } else {
    returnStatus = UDP_STATUS_FAILURE_NULL_PARAM;
  }

  return returnStatus;
}

UdpStatus UdpDiscover(UdpHandle *udpHandlePointer,
                      unsigned int broadcastPort,
                      const char *discoveryPayload,
                      unsigned int discoveryPayloadLength) {
  UdpStatus returnStatus = UDP_STATUS_FAILURE;

  if (udpHandlePointer != NULL && broadcastPort > 0) {
    const char *payloadToSend =
        (discoveryPayload != NULL) ? discoveryPayload : "RNET_DISCOVER";
    unsigned int payloadLen =
        (discoveryPayload != NULL)
            ? discoveryPayloadLength
            : (unsigned int)strlen(payloadToSend);

    returnStatus = UdpBroadcast(udpHandlePointer, broadcastPort, 0xC0,
                                (void *)payloadToSend, payloadLen);
  } else {
    returnStatus = UDP_STATUS_FAILURE_NULL_PARAM;
  }

  return returnStatus;
}

UdpStatus UdpJoinMulticastGroup(UdpHandle *udpHandlePointer,
                               const char *multicastIpString) {
  UdpStatus returnStatus = UDP_STATUS_FAILURE;

  if (udpHandlePointer != NULL && multicastIpString != NULL) {
    UdpStructure *udpInstancePointer =
        (UdpStructure *)udpHandlePointer;
    int socketFd = (udpInstancePointer->rx.isServerActive)
                       ? udpInstancePointer->rx.socketFd
                       : udpInstancePointer->tx.socketFd;

    if (socketFd != -1) {
      struct ip_mreq mreq;
      memset(&mreq, 0, sizeof(mreq));
      if (inet_pton(AF_INET, multicastIpString, &mreq.imr_multiaddr) == 1) {
        mreq.imr_interface.s_addr = htonl(INADDR_ANY);
        if (setsockopt(socketFd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq,
                       sizeof(mreq)) == 0) {
          returnStatus = UDP_STATUS_SUCCESS;
        } else {
          returnStatus = UDP_STATUS_FAILURE_MULTICAST_JOIN;
        }
      } else {
        returnStatus = UDP_STATUS_FAILURE_SOCKET_CONNECT;
      }
    } else {
      returnStatus = UDP_STATUS_FAILURE_SOCKET_INVALID;
    }
  } else {
    returnStatus = UDP_STATUS_FAILURE_NULL_PARAM;
  }

  return returnStatus;
}

UdpStatus UdpLeaveMulticastGroup(UdpHandle *udpHandlePointer,
                                const char *multicastIpString) {
  UdpStatus returnStatus = UDP_STATUS_FAILURE;

  if (udpHandlePointer != NULL && multicastIpString != NULL) {
    UdpStructure *udpInstancePointer =
        (UdpStructure *)udpHandlePointer;
    int socketFd = (udpInstancePointer->rx.isServerActive)
                       ? udpInstancePointer->rx.socketFd
                       : udpInstancePointer->tx.socketFd;

    if (socketFd != -1) {
      struct ip_mreq mreq;
      memset(&mreq, 0, sizeof(mreq));
      if (inet_pton(AF_INET, multicastIpString, &mreq.imr_multiaddr) == 1) {
        mreq.imr_interface.s_addr = htonl(INADDR_ANY);
        if (setsockopt(socketFd, IPPROTO_IP, IP_DROP_MEMBERSHIP, &mreq,
                       sizeof(mreq)) == 0) {
          returnStatus = UDP_STATUS_SUCCESS;
        } else {
          returnStatus = UDP_STATUS_FAILURE_SOCKET_SETOPT;
        }
      } else {
        returnStatus = UDP_STATUS_FAILURE_SOCKET_CONNECT;
      }
    } else {
      returnStatus = UDP_STATUS_FAILURE_SOCKET_INVALID;
    }
  } else {
    returnStatus = UDP_STATUS_FAILURE_NULL_PARAM;
  }

  return returnStatus;
}

UdpStatus UdpSetBufferSize(UdpHandle *udpHandlePointer,
                           int rxBufferSize, int txBufferSize) {
  UdpStatus returnStatus = UDP_STATUS_SUCCESS;

  if (udpHandlePointer != NULL) {
    UdpStructure *udpInstancePointer =
        (UdpStructure *)udpHandlePointer;
    int socketFd = (udpInstancePointer->rx.isServerActive)
                       ? udpInstancePointer->rx.socketFd
                       : udpInstancePointer->tx.socketFd;

    if (socketFd != -1) {
      if (rxBufferSize > 0) {
        if (setsockopt(socketFd, SOL_SOCKET, SO_RCVBUF, &rxBufferSize,
                       sizeof(rxBufferSize)) != 0) {
          returnStatus = UDP_STATUS_FAILURE_SOCKET_SETOPT;
        }
      }
      if (txBufferSize > 0 && returnStatus == UDP_STATUS_SUCCESS) {
        if (setsockopt(socketFd, SOL_SOCKET, SO_SNDBUF, &txBufferSize,
                       sizeof(txBufferSize)) != 0) {
          returnStatus = UDP_STATUS_FAILURE_SOCKET_SETOPT;
        }
      }
    } else {
      returnStatus = UDP_STATUS_FAILURE_SOCKET_INVALID;
    }
  } else {
    returnStatus = UDP_STATUS_FAILURE_NULL_PARAM;
  }

  return returnStatus;
}

UdpStatus UdpGetStats(const UdpHandle *udpHandlePointer,
                      UdpStats *statsOutPointer) {
  UdpStatus returnStatus = UDP_STATUS_SUCCESS;

  if (udpHandlePointer != NULL && statsOutPointer != NULL) {
    const UdpStructure *udpInstancePointer =
        (const UdpStructure *)udpHandlePointer;
    statsOutPointer->packetsSent = udpInstancePointer->tx.stats.packetsSent;
    statsOutPointer->bytesSent = udpInstancePointer->tx.stats.bytesSent;
    statsOutPointer->sendErrors = udpInstancePointer->tx.stats.sendErrors;

    statsOutPointer->packetsReceived =
        udpInstancePointer->rx.stats.packetsReceived;
    statsOutPointer->bytesReceived = udpInstancePointer->rx.stats.bytesReceived;
    statsOutPointer->checksumErrors =
        udpInstancePointer->rx.stats.checksumErrors;
    statsOutPointer->sequenceErrors =
        udpInstancePointer->rx.stats.sequenceErrors;
    statsOutPointer->timeoutCount = udpInstancePointer->rx.stats.timeoutCount;
    statsOutPointer->malformedPackets =
        udpInstancePointer->rx.stats.malformedPackets;
  } else {
    returnStatus = UDP_STATUS_FAILURE_NULL_PARAM;
  }

  return returnStatus;
}

void UdpResetStats(UdpHandle *udpHandlePointer) {
  if (udpHandlePointer != NULL) {
    UdpStructure *udpInstancePointer =
        (UdpStructure *)udpHandlePointer;
    memset(&udpInstancePointer->rx.stats, 0, sizeof(UdpStats));
    memset(&udpInstancePointer->tx.stats, 0, sizeof(UdpStats));
  }
}

_Bool UdpIsServerActive(const UdpHandle *udpHandlePointer) {
  _Bool active = false;
  if (udpHandlePointer != NULL) {
    const UdpStructure *udpInstancePointer =
        (const UdpStructure *)udpHandlePointer;
    active = (udpInstancePointer->rx.isServerActive != 0);
  }
  return active;
}

_Bool UdpIsClientActive(const UdpHandle *udpHandlePointer) {
  _Bool active = false;
  if (udpHandlePointer != NULL) {
    const UdpStructure *udpInstancePointer =
        (const UdpStructure *)udpHandlePointer;
    active = (udpInstancePointer->tx.isClientActive != 0);
  }
  return active;
}

static void *UdpTransmitter(void *argPointer) {
  UdpHandle *udpHandlePointer = (UdpHandle *)argPointer;
  UdpStructure *udpInstancePointer =
      (UdpStructure *)udpHandlePointer;
  int stopFd = udpInstancePointer->tx.stopPipeFd[0];
  long int periodicityInMs = udpInstancePointer->tx.transmitterPeriodicityInMs;
  if (periodicityInMs <= 0) {
    periodicityInMs = 1000;
  }

  struct pollfd pfd;
  pfd.fd = stopFd;
  pfd.events = POLLIN;

  /* tx.data.bufferPointer and tx.data.length are plain non-atomic fields.
   * DeInitUdp writes them to NULL/0 only AFTER pthread_join returns,
   * which acts as a full memory barrier (POSIX). Access is safe by ordering. */
  while (1) {
    int pollRet = poll(&pfd, 1, (int)periodicityInMs);
    if (pollRet > 0) {
      if ((pfd.revents & POLLIN) != 0) {
        break;
      }
    } else if (pollRet == 0) {
      if (NULL != udpInstancePointer->tx.transmitterInterruptFunctionPointer) {
        udpInstancePointer->tx.transmitterInterruptFunctionPointer();
      }
      UdpTransmit(udpHandlePointer,
                  udpInstancePointer->tx.data.messageIdentifier,
                  udpInstancePointer->tx.data.bufferPointer,
                  udpInstancePointer->tx.data.length, true);
    } else {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
  }
  return NULL;
}

static void *UdpReceiver(void *argPointer) {
  UdpHandle *udpHandlePointer = (UdpHandle *)argPointer;
  UdpStructure *udpInstancePointer =
      (UdpStructure *)udpHandlePointer;
  udpHandlePointer->rxConnectionState = UDP_STATE_INACTIVE_INIT;
  UdpPacketMessage receiverBuffer;
  int socketFd = udpInstancePointer->rx.socketFd;
  int stopFd = udpInstancePointer->rx.stopPipeFd[0];

  struct pollfd fds[2];
  fds[0].fd = socketFd;
  fds[0].events = POLLIN;
  fds[1].fd = stopFd;
  fds[1].events = POLLIN;

  while (1) {
    uint64_t timeoutNs = udpInstancePointer->rx.receiverTimeoutNs;
    int timeoutMs = -1;

    if (timeoutNs > 0 &&
        udpHandlePointer->rxConnectionState != UDP_STATE_INACTIVE_INIT) {
      timeoutMs = (int)(timeoutNs / 1000000ULL);
      if (timeoutMs <= 0) {
        timeoutMs = 1;
      }
    }

    int pollRet = poll(fds, 2, timeoutMs);

    if (pollRet > 0) {
      /* Check stop notification first */
      if ((fds[1].revents & POLLIN) != 0) {
        break;
      }

      /* Check socket data */
      if ((fds[0].revents & POLLIN) != 0) {
        struct sockaddr_in clientAddr;
        socklen_t clientAddrLen = sizeof(clientAddr);
        ssize_t bytesReceived = recvfrom(
            socketFd, &receiverBuffer, sizeof(receiverBuffer), 0,
            (struct sockaddr *)&clientAddr, &clientAddrLen);

        if (bytesReceived >= (ssize_t)sizeof(UdpPacketHeader)) {
          if ((receiverBuffer.header.type == UDP_MSG_TYPE ||
               receiverBuffer.header.type == UDP_DISCOVER_MSG_TYPE) &&
              receiverBuffer.header.dataLength <= MAX_UDP_PAYLOAD_SIZE &&
              bytesReceived == (ssize_t)(sizeof(UdpPacketHeader) +
                                         receiverBuffer.header.dataLength)) {
            /* UDP application message */
            udpHandlePointer->rxConnectionState = UDP_STATE_ACTIVE;
            udpInstancePointer->rx.stats.packetsReceived++;
            udpInstancePointer->rx.stats.bytesReceived += (uint64_t)bytesReceived;

            UdpReceivedStructure udpReceiverStructure;
            udpReceiverStructure.receiverHandle = udpHandlePointer;
            inet_ntop(AF_INET, &clientAddr.sin_addr,
                      udpReceiverStructure.senderEndpoint.ipString,
                      sizeof(udpReceiverStructure.senderEndpoint.ipString));
            udpReceiverStructure.senderEndpoint.port = ntohs(clientAddr.sin_port);
            udpReceiverStructure.data.messageIdentifier =
                receiverBuffer.header.messageIdentifier;
            udpReceiverStructure.data.bufferPointer = receiverBuffer.payload;
            udpReceiverStructure.data.length =
                receiverBuffer.header.dataLength;

            // Checksum validation
            uint32_t expectedChecksum = CalculateChecksum(
                receiverBuffer.payload, receiverBuffer.header.dataLength);
            if (expectedChecksum == receiverBuffer.header.checksum) {
              // Sequence Number
              atomic_fetch_add(&udpInstancePointer->rx.ordinal, 1);
              if (udpInstancePointer->rx.ordinal ==
                  receiverBuffer.header.sequenceNumber) {
                // Sequence Number Match
                if (NULL !=
                    udpInstancePointer->rx.receiverInterruptFunctionPointer) {
                  udpInstancePointer->rx.receiverInterruptFunctionPointer(
                      &udpReceiverStructure);
                }
              } else {
                // Sequence Number Mismatch
                udpInstancePointer->rx.stats.sequenceErrors++;
                udpInstancePointer->rx.ordinal =
                    receiverBuffer.header.sequenceNumber;
                if (NULL != udpInstancePointer->rx
                                .receiverAsyncInterruptFunctionPointer) {
                  udpInstancePointer->rx.receiverAsyncInterruptFunctionPointer(
                      &udpReceiverStructure);
                }
              }
            } else {
              // Checksum Mismatch
              udpInstancePointer->rx.stats.checksumErrors++;
              if (NULL != udpInstancePointer->rx
                              .receiverIllicitInterruptFunctionPointer) {
                udpInstancePointer->rx.receiverIllicitInterruptFunctionPointer(
                    &udpReceiverStructure);
              }
            }
          } else {
            udpInstancePointer->rx.stats.malformedPackets++;
          }
        } else {
          udpInstancePointer->rx.stats.malformedPackets++;
        }
      }
    } else if (pollRet == 0) {
      /* Timeout expired */
      if (timeoutNs > 0) {
        if (udpHandlePointer->rxConnectionState != UDP_STATE_INACTIVE_INIT) {
          udpHandlePointer->rxConnectionState = UDP_STATE_INACTIVE;
          udpInstancePointer->rx.stats.timeoutCount++;
          if (udpInstancePointer->rx.receiverTimeoutInterruptFunctionPointer !=
              NULL) {
            udpInstancePointer->rx.receiverTimeoutInterruptFunctionPointer(
                udpHandlePointer);
          }
        }
      }
    } else {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
  }

  return NULL;
}

/* ── InitUdpServer ────────────────────────────────────────────────────────── */

/* IMPORTANT: udpHandle must be zero-initialized by the caller before
 * first use to ensure sentinels in the concealed block are in a known state:
 *   UdpHandle handle = {0}; */
UdpStatus InitUdpServer(
    UdpHandle *udpHandlePointer, const char *ipAddressString,
    unsigned int port,
    UdpReceiverCallbackFunction receiverInterruptFunctionPointer,
    UdpReceiverAsyncCallbackFunction receiverAsyncInterruptFunctionPointer,
    UdpReceiverIllicitCallbackFunction receiverIllicitInterruptFunctionPointer,
    unsigned int receiverTimeOutInMs,
    UdpReceiverTimeoutCallbackFunction receiverTimeoutInterruptFunctionPointer) {
  UdpStatus returnStatus = UDP_STATUS_SUCCESS;

  if (udpHandlePointer != NULL) {
    udpHandlePointer->rxConnectionState = UDP_STATE_INACTIVE_INIT;
    UdpStructure *udpInstancePointer =
        (UdpStructure *)udpHandlePointer;

    /* Tear down any existing role cleanly before re-initializing */
    if (udpInstancePointer->rx.isServerActive ||
        udpInstancePointer->tx.isClientActive) {
      DeInitUdp(udpHandlePointer);
    }

    UdpResetInstance(udpHandlePointer);

    struct sockaddr_in bindAddr;
    if (ParseIpAndPort(ipAddressString, port, &bindAddr, true) == 0 &&
        receiverInterruptFunctionPointer != NULL) {
      int socketFd = socket(AF_INET, SOCK_DGRAM, 0);
      if (socketFd != -1) {
        int optVal = 1;
        setsockopt(socketFd, SOL_SOCKET, SO_REUSEADDR, &optVal, sizeof(optVal));
#ifdef SO_REUSEPORT
        setsockopt(socketFd, SOL_SOCKET, SO_REUSEPORT, &optVal, sizeof(optVal));
#endif

        if (bind(socketFd, (struct sockaddr *)&bindAddr, sizeof(bindAddr)) == 0) {
          if (pipe(udpInstancePointer->rx.stopPipeFd) == 0) {
            udpInstancePointer->rx.isServerActive = 1;
            udpInstancePointer->rx.socketFd = socketFd;
            udpInstancePointer->rx.bindAddr = bindAddr;
            udpInstancePointer->rx.receiverInterruptFunctionPointer =
                receiverInterruptFunctionPointer;
            udpInstancePointer->rx.receiverAsyncInterruptFunctionPointer =
                receiverAsyncInterruptFunctionPointer;
            udpInstancePointer->rx.receiverIllicitInterruptFunctionPointer =
                receiverIllicitInterruptFunctionPointer;
            udpInstancePointer->rx.receiverTimeoutInterruptFunctionPointer =
                receiverTimeoutInterruptFunctionPointer != NULL
                    ? receiverTimeoutInterruptFunctionPointer
                    : NULL;

            udpInstancePointer->rx.receiverTimeoutNs =
                (uint64_t)receiverTimeOutInMs * 1000000ULL;

            int ret = pthread_create(&udpInstancePointer->rx.thread, NULL,
                                     UdpReceiver, (void *)udpHandlePointer);
            if (ret == 0) {
              udpInstancePointer->rx.threadCreated = 1;
              udpHandlePointer->rxStatus = UDP_STATUS_SUCCESS;
              returnStatus = UDP_STATUS_SUCCESS;
            } else {
              udpInstancePointer->rx.receiverInterruptFunctionPointer = NULL;
              udpInstancePointer->rx.receiverTimeoutInterruptFunctionPointer =
                  NULL;
              if (ret == EAGAIN)
                udpHandlePointer->rxStatus =
                    UDP_STATUS_FAILURE_THREAD_CREATE_EAGAIN;
              else if (ret == EINVAL)
                udpHandlePointer->rxStatus =
                    UDP_STATUS_FAILURE_THREAD_CREATE_EINVAL;
              else if (ret == EPERM)
                udpHandlePointer->rxStatus =
                    UDP_STATUS_FAILURE_THREAD_CREATE_EPERM;
              else
                udpHandlePointer->rxStatus =
                    UDP_STATUS_FAILURE_THREAD_CREATE;
              DeInitUdp(udpHandlePointer);
              returnStatus = UDP_STATUS_FAILURE;
            }
          } else {
            close(socketFd);
            udpHandlePointer->rxStatus = UDP_STATUS_FAILURE_PIPE_CREATE;
            returnStatus = UDP_STATUS_FAILURE_PIPE_CREATE;
          }
        } else {
          close(socketFd);
          udpHandlePointer->rxStatus = UDP_STATUS_FAILURE_SOCKET_BIND;
          returnStatus = UDP_STATUS_FAILURE_SOCKET_BIND;
        }
      } else {
        udpHandlePointer->rxStatus = UDP_STATUS_FAILURE_SOCKET_CREATE;
        returnStatus = UDP_STATUS_FAILURE_SOCKET_CREATE;
      }
    } else {
      udpHandlePointer->rxStatus = UDP_STATUS_FAILURE;
      returnStatus = UDP_STATUS_FAILURE;
    }
  } else {
    returnStatus = UDP_STATUS_FAILURE_SOCKET_INVALID;
  }

  return returnStatus;
}

/* ── InitUdpClient ────────────────────────────────────────────────────────── */

/* IMPORTANT: udpHandle must be zero-initialized by the caller before
 * first use to ensure sentinels in the concealed block are in a known state:
 *   UdpHandle handle = {0}; */
UdpStatus InitUdpClient(
    UdpHandle *udpHandlePointer, const char *ipAddressString,
    unsigned int port,
    unsigned char messageIdentifier, void *transmitterDataBufferPointer,
    unsigned int transmitterDataBufferLength,
    long int transmitterPeriodicityInMs,
    UdpTransmitterCallbackFunction transmitterInterruptFunctionPointer) {
  UdpStatus returnStatus = UDP_STATUS_SUCCESS;

  if (udpHandlePointer != NULL) {
    UdpStructure *udpInstancePointer =
        (UdpStructure *)udpHandlePointer;

    /* Tear down any existing role cleanly before re-initializing */
    if (udpInstancePointer->rx.isServerActive ||
        udpInstancePointer->tx.isClientActive) {
      DeInitUdp(udpHandlePointer);
    }

    UdpResetInstance(udpHandlePointer);

    struct sockaddr_in destAddr;
    if (ParseIpAndPort(ipAddressString, port, &destAddr, false) == 0) {
      int socketFd = socket(AF_INET, SOCK_DGRAM, 0);
      if (socketFd != -1) {
        int broadcastEnable = 1;
        setsockopt(socketFd, SOL_SOCKET, SO_BROADCAST, &broadcastEnable,
                   sizeof(broadcastEnable));

        udpInstancePointer->tx.isClientActive = 1;
        udpInstancePointer->tx.socketFd = socketFd;
        udpInstancePointer->tx.destAddr = destAddr;
        udpHandlePointer->txStatus = UDP_STATUS_SUCCESS;
        returnStatus = UDP_STATUS_SUCCESS;

        if (transmitterDataBufferPointer != NULL &&
            transmitterDataBufferLength > 0 &&
            transmitterPeriodicityInMs > 0 && 0 != messageIdentifier) {

          udpInstancePointer->tx.data.messageIdentifier = messageIdentifier;
          udpInstancePointer->tx.data.bufferPointer =
              transmitterDataBufferPointer;
          udpInstancePointer->tx.data.length = transmitterDataBufferLength;
          udpInstancePointer->tx.transmitterPeriodicityInMs =
              transmitterPeriodicityInMs;

          if (pipe(udpInstancePointer->tx.stopPipeFd) == 0) {
            udpInstancePointer->tx.transmitterInterruptFunctionPointer =
                transmitterInterruptFunctionPointer != NULL
                    ? transmitterInterruptFunctionPointer
                    : NULL;

            int ret = pthread_create(&udpInstancePointer->tx.thread, NULL,
                                     UdpTransmitter, (void *)udpHandlePointer);
            if (ret == 0) {
              udpInstancePointer->tx.threadCreated = 1;
              returnStatus = UDP_STATUS_SUCCESS;
            } else {
              if (ret == EAGAIN)
                udpHandlePointer->txStatus =
                    UDP_STATUS_FAILURE_THREAD_CREATE_EAGAIN;
              else if (ret == EINVAL)
                udpHandlePointer->txStatus =
                    UDP_STATUS_FAILURE_THREAD_CREATE_EINVAL;
              else if (ret == EPERM)
                udpHandlePointer->txStatus =
                    UDP_STATUS_FAILURE_THREAD_CREATE_EPERM;
              else
                udpHandlePointer->txStatus =
                    UDP_STATUS_FAILURE_THREAD_CREATE;
              DeInitUdp(udpHandlePointer);
              returnStatus = UDP_STATUS_FAILURE;
            }
          } else {
            udpHandlePointer->txStatus = UDP_STATUS_FAILURE_PIPE_CREATE;
            DeInitUdp(udpHandlePointer);
            returnStatus = UDP_STATUS_FAILURE;
          }
        }
      } else {
        udpHandlePointer->txStatus = UDP_STATUS_FAILURE_SOCKET_CREATE;
        returnStatus = UDP_STATUS_FAILURE_SOCKET_CREATE;
      }
    } else {
      udpHandlePointer->txStatus = UDP_STATUS_FAILURE_SOCKET_CONNECT;
      returnStatus = UDP_STATUS_FAILURE_SOCKET_CONNECT;
    }
  } else {
    returnStatus = UDP_STATUS_FAILURE_SOCKET_INVALID;
  }

  return returnStatus;
}

/* ── DeInitUdp ────────────────────────────────────────────────────────────── */

void DeInitUdp(UdpHandle *udpHandlePointer) {
  if (udpHandlePointer != NULL) {
    UdpStructure *udpInstancePointer =
        (UdpStructure *)udpHandlePointer;

    /* Server teardown: discriminated by isServerActive sentinel */
    if (udpInstancePointer->rx.isServerActive) {
      if (udpInstancePointer->rx.stopPipeFd[1] != -1) {
        uint8_t stopSignal = 1;
        (void)write(udpInstancePointer->rx.stopPipeFd[1], &stopSignal,
                    sizeof(stopSignal));
      }
      if (udpInstancePointer->rx.threadCreated) {
        pthread_join(udpInstancePointer->rx.thread, NULL);
      }
      if (udpInstancePointer->rx.stopPipeFd[0] != -1) {
        close(udpInstancePointer->rx.stopPipeFd[0]);
      }
      if (udpInstancePointer->rx.stopPipeFd[1] != -1) {
        close(udpInstancePointer->rx.stopPipeFd[1]);
      }
      if (udpInstancePointer->rx.socketFd >= 0) {
        close(udpInstancePointer->rx.socketFd);
      }
    }

    /* Client teardown: discriminated by isClientActive sentinel */
    if (udpInstancePointer->tx.isClientActive) {
      if (udpInstancePointer->tx.stopPipeFd[1] != -1) {
        uint8_t stopSignal = 1;
        (void)write(udpInstancePointer->tx.stopPipeFd[1], &stopSignal,
                    sizeof(stopSignal));
      }
      if (udpInstancePointer->tx.threadCreated) {
        pthread_join(udpInstancePointer->tx.thread, NULL);
      }
      if (udpInstancePointer->tx.stopPipeFd[0] != -1) {
        close(udpInstancePointer->tx.stopPipeFd[0]);
      }
      if (udpInstancePointer->tx.stopPipeFd[1] != -1) {
        close(udpInstancePointer->tx.stopPipeFd[1]);
      }
      if (udpInstancePointer->tx.socketFd >= 0) {
        close(udpInstancePointer->tx.socketFd);
      }
    }

    UdpResetInstance(udpHandlePointer);
  }
}