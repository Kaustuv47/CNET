#include "udp.h"
#include <arpa/inet.h>
#include <assert.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static atomic_int g_matchCount = 0;
static atomic_int g_asyncCount = 0;
static atomic_int g_illicitCount = 0;
static atomic_int g_timeoutCount = 0;
static atomic_int g_periodicTxCount = 0;
static char g_lastReceivedPayload[MAX_UDP_PAYLOAD_SIZE];
static unsigned int g_lastReceivedLen = 0;

static void ResetTestCounters(void) {
  g_matchCount = 0;
  g_asyncCount = 0;
  g_illicitCount = 0;
  g_timeoutCount = 0;
  g_periodicTxCount = 0;
  g_lastReceivedLen = 0;
  memset(g_lastReceivedPayload, 0, sizeof(g_lastReceivedPayload));
}

static void OnMessageReceived(UdpReceivedStructure *rxData) {
  g_matchCount++;
  g_lastReceivedLen = rxData->data.length;
  if (rxData->data.length <= sizeof(g_lastReceivedPayload)) {
    memcpy(g_lastReceivedPayload, rxData->data.bufferPointer, rxData->data.length);
  }
}

static void OnAsyncReceived(UdpReceivedStructure *rxData) {
  (void)rxData;
  g_asyncCount++;
}

static void OnIllicitReceived(UdpReceivedStructure *rxData) {
  (void)rxData;
  g_illicitCount++;
}

static void OnTimeout(UdpHandle *handle) {
  (void)handle;
  g_timeoutCount++;
}

static void OnPeriodicTx(void) {
  g_periodicTxCount++;
}

/* 1. Initialization and Lifecycle */
static void test_udp_lifecycle_and_sentinels(void) {
  printf("[TEST_UDP] Running test_udp_lifecycle_and_sentinels...\n");
  UdpHandle server = {0};
  UdpHandle client = {0};

  assert(!UdpIsServerActive(&server));
  assert(!UdpIsClientActive(&client));

  UdpStatus rc = InitUdpServer(&server, "127.0.0.1", 17001,
                               OnMessageReceived, OnAsyncReceived,
                               OnIllicitReceived, 0, NULL);
  assert(rc == UDP_STATUS_SUCCESS);
  assert(UdpIsServerActive(&server));

  rc = InitUdpClient(&client, "127.0.0.1", 17001, 0, NULL, 0, 0, NULL);
  assert(rc == UDP_STATUS_SUCCESS);
  assert(UdpIsClientActive(&client));

  /* Re-initialize without prior deinit -> should auto-teardown and succeed */
  rc = InitUdpServer(&server, "127.0.0.1", 17002,
                     OnMessageReceived, OnAsyncReceived,
                     OnIllicitReceived, 0, NULL);
  assert(rc == UDP_STATUS_SUCCESS);

  /* Clean teardown and idempotency */
  DeInitUdp(&server);
  assert(!UdpIsServerActive(&server));
  DeInitUdp(&server); /* Double deinit must be safe */

  DeInitUdp(&client);
  assert(!UdpIsClientActive(&client));
  DeInitUdp(&client);

  printf("[TEST_UDP] test_udp_lifecycle_and_sentinels PASSED\n");
}

/* 2. Invalid Arguments Robustness */
static void test_udp_invalid_arguments(void) {
  printf("[TEST_UDP] Running test_udp_invalid_arguments...\n");
  UdpHandle handle = {0};

  /* NULL handle */
  assert(InitUdpServer(NULL, "127.0.0.1", 17003, OnMessageReceived, NULL, NULL, 0, NULL) ==
         UDP_STATUS_FAILURE_SOCKET_INVALID);
  assert(InitUdpClient(NULL, "127.0.0.1", 17003, 0, NULL, 0, 0, NULL) ==
         UDP_STATUS_FAILURE_SOCKET_INVALID);
  assert(UdpTransmit(NULL, 1, "test", 4, true) == UDP_STATUS_FAILURE_SOCKET_INVALID);

  /* NULL callback */
  assert(InitUdpServer(&handle, "127.0.0.1", 17003, NULL, NULL, NULL, 0, NULL) ==
         UDP_STATUS_FAILURE);

  /* Invalid IP string */
  assert(InitUdpClient(&handle, "invalid.ip.address.format", 17003, 0, NULL, 0, 0, NULL) ==
         UDP_STATUS_FAILURE_SOCKET_CONNECT);

  /* Port 0 */
  assert(InitUdpClient(&handle, "127.0.0.1", 0, 0, NULL, 0, 0, NULL) ==
         UDP_STATUS_FAILURE_SOCKET_CONNECT);

  printf("[TEST_UDP] test_udp_invalid_arguments PASSED\n");
}

/* 3. Unicast Transfer & Endpoint Verification */
static void test_udp_unicast_transfer(void) {
  printf("[TEST_UDP] Running test_udp_unicast_transfer...\n");
  ResetTestCounters();

  UdpHandle server = {0};
  UdpHandle client = {0};

  assert(InitUdpServer(&server, "127.0.0.1", 17004, OnMessageReceived,
                       OnAsyncReceived, OnIllicitReceived, 0, NULL) == UDP_STATUS_SUCCESS);
  assert(InitUdpClient(&client, "127.0.0.1", 17004, 0, NULL, 0, 0, NULL) ==
         UDP_STATUS_SUCCESS);

  char msg[] = "Unicast Payload Test";
  UdpStatus rc = UdpTransmit(&client, 0x11, msg, (unsigned int)strlen(msg) + 1, true);
  assert(rc == UDP_STATUS_SUCCESS);

  usleep(40000);
  assert(g_matchCount == 1);
  assert(strcmp(g_lastReceivedPayload, msg) == 0);

  DeInitUdp(&client);
  DeInitUdp(&server);
  printf("[TEST_UDP] test_udp_unicast_transfer PASSED\n");
}

/* 4. Payload Boundaries (1 byte, medium, max, oversized) */
static void test_udp_payload_boundaries(void) {
  printf("[TEST_UDP] Running test_udp_payload_boundaries...\n");
  ResetTestCounters();

  UdpHandle server = {0};
  UdpHandle client = {0};
  assert(InitUdpServer(&server, "127.0.0.1", 17005, OnMessageReceived,
                       OnAsyncReceived, OnIllicitReceived, 0, NULL) == UDP_STATUS_SUCCESS);
  assert(InitUdpClient(&client, "127.0.0.1", 17005, 0, NULL, 0, 0, NULL) ==
         UDP_STATUS_SUCCESS);

  /* Case A: 1 byte */
  uint8_t oneByte = 0x7F;
  assert(UdpTransmit(&client, 0x01, &oneByte, 1, true) == UDP_STATUS_SUCCESS);
  usleep(30000);
  assert(g_matchCount == 1);
  assert(g_lastReceivedLen == 1);
  assert((uint8_t)g_lastReceivedPayload[0] == 0x7F);

  /* Case B: Medium payload (1024 bytes) */
  uint8_t mediumBuf[1024];
  memset(mediumBuf, 0x42, sizeof(mediumBuf));
  assert(UdpTransmit(&client, 0x02, mediumBuf, sizeof(mediumBuf), true) == UDP_STATUS_SUCCESS);
  usleep(30000);
  assert(g_matchCount == 2);
  assert(g_lastReceivedLen == sizeof(mediumBuf));

  /* Case C: Maximum payload (8090 bytes) */
  uint8_t maxBuf[MAX_UDP_PAYLOAD_SIZE];
  memset(maxBuf, 0xAA, sizeof(maxBuf));
  assert(UdpTransmit(&client, 0x03, maxBuf, sizeof(maxBuf), true) == UDP_STATUS_SUCCESS);
  usleep(30000);
  assert(g_matchCount == 3);
  assert(g_lastReceivedLen == MAX_UDP_PAYLOAD_SIZE);

  /* Case D: Oversized payload -> MUST fail with PACKET_SIZE error */
  uint8_t overBuf[MAX_UDP_PAYLOAD_SIZE + 1];
  assert(UdpTransmit(&client, 0x04, overBuf, sizeof(overBuf), true) ==
         UDP_STATUS_FAILURE_SOCKET_PACKET_SIZE);

  DeInitUdp(&client);
  DeInitUdp(&server);
  printf("[TEST_UDP] test_udp_payload_boundaries PASSED\n");
}

/* 5. Sequence Ordinality Mismatch & Re-Sync */
static void test_udp_sequence_mismatch_and_resync(void) {
  printf("[TEST_UDP] Running test_udp_sequence_mismatch_and_resync...\n");
  ResetTestCounters();

  UdpHandle server = {0};
  UdpHandle client = {0};
  assert(InitUdpServer(&server, "127.0.0.1", 17006, OnMessageReceived,
                       OnAsyncReceived, OnIllicitReceived, 0, NULL) == UDP_STATUS_SUCCESS);
  assert(InitUdpClient(&client, "127.0.0.1", 17006, 0, NULL, 0, 0, NULL) ==
         UDP_STATUS_SUCCESS);

  /* Normal packet: sequence = 1 */
  char p1[] = "Packet 1";
  assert(UdpTransmit(&client, 0x10, p1, (unsigned int)strlen(p1) + 1, true) == UDP_STATUS_SUCCESS);
  usleep(30000);
  assert(g_matchCount == 1);
  assert(g_asyncCount == 0);

  /* Skipped packet: ordinality = false (skips to sequence = 3) */
  char p2[] = "Packet 2 Skipped";
  assert(UdpTransmit(&client, 0x10, p2, (unsigned int)strlen(p2) + 1, false) == UDP_STATUS_SUCCESS);
  usleep(30000);
  assert(g_asyncCount == 1);

  /* Subsequent normal packet: sequence re-synced to 4 -> match! */
  char p3[] = "Packet 3 Normal";
  assert(UdpTransmit(&client, 0x10, p3, (unsigned int)strlen(p3) + 1, true) == UDP_STATUS_SUCCESS);
  usleep(30000);
  assert(g_matchCount == 2);

  DeInitUdp(&client);
  DeInitUdp(&server);
  printf("[TEST_UDP] test_udp_sequence_mismatch_and_resync PASSED\n");
}

/* 6. Checksum Corruption (Illicit) */
static void test_udp_checksum_corruption(void) {
  printf("[TEST_UDP] Running test_udp_checksum_corruption...\n");
  ResetTestCounters();

  UdpHandle server = {0};
  assert(InitUdpServer(&server, "127.0.0.1", 17007, OnMessageReceived,
                       OnAsyncReceived, OnIllicitReceived, 0, NULL) == UDP_STATUS_SUCCESS);

  /* Send malformed datagram with corrupted checksum */
  int rawSock = socket(AF_INET, SOCK_DGRAM, 0);
  assert(rawSock >= 0);
  struct sockaddr_in dest;
  memset(&dest, 0, sizeof(dest));
  dest.sin_family = AF_INET;
  dest.sin_port = htons(17007);
  inet_pton(AF_INET, "127.0.0.1", &dest.sin_addr);

#pragma pack(push, 1)
  struct {
    uint16_t type;
    uint16_t dataLength;
    uint32_t checksum;
    unsigned char messageIdentifier;
    unsigned char sequenceNumber;
    char payload[8];
  } badPkt = {
      .type = 0x5544,
      .dataLength = 8,
      .checksum = 0xBAADF00D, /* Intentionally corrupt */
      .messageIdentifier = 0x55,
      .sequenceNumber = 1,
      .payload = "Corrupt!"
  };
#pragma pack(pop)

  sendto(rawSock, &badPkt, sizeof(badPkt), 0, (struct sockaddr *)&dest, sizeof(dest));
  close(rawSock);

  usleep(40000);
  assert(g_illicitCount == 1);
  assert(g_matchCount == 0);

  DeInitUdp(&server);
  printf("[TEST_UDP] test_udp_checksum_corruption PASSED\n");
}

/* 7. Inactivity Timeout Detection */
static void test_udp_inactivity_timeout(void) {
  printf("[TEST_UDP] Running test_udp_inactivity_timeout...\n");
  ResetTestCounters();

  UdpHandle server = {0};
  UdpHandle client = {0};
  /* 80ms timeout */
  assert(InitUdpServer(&server, "127.0.0.1", 17008, OnMessageReceived,
                       OnAsyncReceived, OnIllicitReceived, 80, OnTimeout) == UDP_STATUS_SUCCESS);
  assert(InitUdpClient(&client, "127.0.0.1", 17008, 0, NULL, 0, 0, NULL) == UDP_STATUS_SUCCESS);

  /* Activate connection with 1 ping */
  char ping[] = "Ping";
  UdpTransmit(&client, 0x01, ping, (unsigned int)strlen(ping) + 1, true);
  usleep(20000);
  assert(server.rxConnectionState == UDP_STATE_ACTIVE);

  /* Wait 120ms without traffic -> timeout must fire */
  usleep(120000);
  assert(g_timeoutCount >= 1);
  assert(server.rxConnectionState == UDP_STATE_INACTIVE);

  DeInitUdp(&client);
  DeInitUdp(&server);
  printf("[TEST_UDP] test_udp_inactivity_timeout PASSED\n");
}

/* 8. Periodic Background Transmission */
static void test_udp_periodic_transmission(void) {
  printf("[TEST_UDP] Running test_udp_periodic_transmission...\n");
  ResetTestCounters();

  UdpHandle server = {0};
  UdpHandle client = {0};
  assert(InitUdpServer(&server, "127.0.0.1", 17009, OnMessageReceived,
                       OnAsyncReceived, OnIllicitReceived, 0, NULL) == UDP_STATUS_SUCCESS);

  char heartbeat[] = "RNET Heartbeat";
  /* 40ms period */
  assert(InitUdpClient(&client, "127.0.0.1", 17009, 0x42, heartbeat,
                       (unsigned int)strlen(heartbeat) + 1, 40, OnPeriodicTx) == UDP_STATUS_SUCCESS);

  /* Wait 250ms -> expect at least 3-4 transmissions (40ms period) */
  usleep(250000);
  assert(g_periodicTxCount >= 3);
  assert(g_matchCount >= 3);

  DeInitUdp(&client);
  DeInitUdp(&server);
  printf("[TEST_UDP] test_udp_periodic_transmission PASSED\n");
}

/* 9. Multi-Peer SendTo */
static void test_udp_multi_peer_sendto(void) {
  printf("[TEST_UDP] Running test_udp_multi_peer_sendto...\n");
  ResetTestCounters();

  UdpHandle server1 = {0};
  UdpHandle server2 = {0};
  UdpHandle client = {0};

  assert(InitUdpServer(&server1, "127.0.0.1", 17010, OnMessageReceived, OnAsyncReceived, NULL, 0, NULL) == UDP_STATUS_SUCCESS);
  assert(InitUdpServer(&server2, "127.0.0.1", 17011, OnMessageReceived, OnAsyncReceived, NULL, 0, NULL) == UDP_STATUS_SUCCESS);
  assert(InitUdpClient(&client, "127.0.0.1", 17010, 0, NULL, 0, 0, NULL) == UDP_STATUS_SUCCESS);

  char msg1[] = "Hello Node 1";
  char msg2[] = "Hello Node 2";

  /* Packet 1 to server1 -> seq 1 (matches server1 initial ordinal 1) */
  assert(UdpSendTo(&client, "127.0.0.1", 17010, 0x01, msg1, (unsigned int)strlen(msg1) + 1, true) == UDP_STATUS_SUCCESS);
  usleep(30000);
  assert(g_matchCount == 1);

  /* Packet 2 to server2 -> seq 2 (from server2 perspective, ordinality skipped -> async mismatch) */
  assert(UdpSendTo(&client, "127.0.0.1", 17011, 0x02, msg2, (unsigned int)strlen(msg2) + 1, true) == UDP_STATUS_SUCCESS);
  usleep(30000);
  assert(g_asyncCount == 1);

  /* Packet 3 to server2 -> seq 3 (server2 re-synced to 2 on mismatch, now matches seq 3!) */
  char msg3[] = "Hello Node 2 Again";
  assert(UdpSendTo(&client, "127.0.0.1", 17011, 0x03, msg3, (unsigned int)strlen(msg3) + 1, true) == UDP_STATUS_SUCCESS);
  usleep(30000);
  assert(g_matchCount == 2);

  DeInitUdp(&client);
  DeInitUdp(&server1);
  DeInitUdp(&server2);
  printf("[TEST_UDP] test_udp_multi_peer_sendto PASSED\n");
}


/* 10. Broadcast and Discovery */
static void test_udp_broadcast_and_discovery(void) {
  printf("[TEST_UDP] Running test_udp_broadcast_and_discovery...\n");
  ResetTestCounters();

  UdpHandle server = {0};
  UdpHandle client = {0};

  assert(InitUdpServer(&server, "127.0.0.1", 17012, OnMessageReceived, NULL, NULL, 0, NULL) == UDP_STATUS_SUCCESS);
  assert(InitUdpClient(&client, "127.0.0.1", 17012, 0, NULL, 0, 0, NULL) == UDP_STATUS_SUCCESS);

  char bcastMsg[] = "Broadcast Data";
  assert(UdpBroadcast(&client, 17012, 0x88, bcastMsg, (unsigned int)strlen(bcastMsg) + 1) == UDP_STATUS_SUCCESS);

  const char discPrompt[] = "DISCOVER_RNET_V3";
  assert(UdpDiscover(&client, 17012, discPrompt, (unsigned int)strlen(discPrompt)) == UDP_STATUS_SUCCESS);

  DeInitUdp(&client);
  DeInitUdp(&server);
  printf("[TEST_UDP] test_udp_broadcast_and_discovery PASSED\n");
}

/* 11. Multicast Group Join and Leave */
static void test_udp_multicast_join_leave(void) {
  printf("[TEST_UDP] Running test_udp_multicast_join_leave...\n");
  UdpHandle server = {0};
  assert(InitUdpServer(&server, "0.0.0.0", 17013, OnMessageReceived, NULL, NULL, 0, NULL) == UDP_STATUS_SUCCESS);

  /* Join local multicast group */
  UdpStatus rc = UdpJoinMulticastGroup(&server, "239.255.0.1");
  assert(rc == UDP_STATUS_SUCCESS);

  /* Leave multicast group */
  rc = UdpLeaveMulticastGroup(&server, "239.255.0.1");
  assert(rc == UDP_STATUS_SUCCESS);

  DeInitUdp(&server);
  printf("[TEST_UDP] test_udp_multicast_join_leave PASSED\n");
}

/* 12. Diagnostics & Anomaly Counters (SIL 4) */
static void test_udp_diagnostics_and_stats(void) {
  printf("[TEST_UDP] Running test_udp_diagnostics_and_stats...\n");
  UdpHandle server = {0};
  UdpHandle client = {0};
  assert(InitUdpServer(&server, "127.0.0.1", 17014, OnMessageReceived,
                       OnAsyncReceived, OnIllicitReceived, 0, NULL) == UDP_STATUS_SUCCESS);
  assert(InitUdpClient(&client, "127.0.0.1", 17014, 0, NULL, 0, 0, NULL) == UDP_STATUS_SUCCESS);

  char data[] = "Stats Test";
  UdpTransmit(&client, 0x01, data, (unsigned int)strlen(data) + 1, true);
  usleep(30000);

  UdpStats stats;
  assert(UdpGetStats(&client, &stats) == UDP_STATUS_SUCCESS);
  assert(stats.packetsSent == 1);
  assert(stats.bytesSent > 0);

  assert(UdpGetStats(&server, &stats) == UDP_STATUS_SUCCESS);
  assert(stats.packetsReceived == 1);
  assert(stats.bytesReceived > 0);

  /* Reset stats */
  UdpResetStats(&server);
  assert(UdpGetStats(&server, &stats) == UDP_STATUS_SUCCESS);
  assert(stats.packetsReceived == 0);

  DeInitUdp(&client);
  DeInitUdp(&server);
  printf("[TEST_UDP] test_udp_diagnostics_and_stats PASSED\n");
}

/* 13. Buffer Size Tuning */
static void test_udp_buffer_size(void) {
  printf("[TEST_UDP] Running test_udp_buffer_size...\n");
  UdpHandle server = {0};
  assert(InitUdpServer(&server, "127.0.0.1", 17015, OnMessageReceived, NULL, NULL, 0, NULL) == UDP_STATUS_SUCCESS);

  assert(UdpSetBufferSize(&server, 65536, 65536) == UDP_STATUS_SUCCESS);

  DeInitUdp(&server);
  printf("[TEST_UDP] test_udp_buffer_size PASSED\n");
}

/* 14. High-Throughput Burst Stress Test */
static void test_udp_high_throughput_burst(void) {
  printf("[TEST_UDP] Running test_udp_high_throughput_burst (50 packets)...\n");
  ResetTestCounters();

  UdpHandle server = {0};
  UdpHandle client = {0};
  assert(InitUdpServer(&server, "127.0.0.1", 17016, OnMessageReceived, NULL, NULL, 0, NULL) == UDP_STATUS_SUCCESS);
  assert(InitUdpClient(&client, "127.0.0.1", 17016, 0, NULL, 0, 0, NULL) == UDP_STATUS_SUCCESS);

  char payload[64];
  for (int i = 0; i < 50; i++) {
    snprintf(payload, sizeof(payload), "Burst packet #%03d", i);
    assert(UdpTransmit(&client, 0x33, payload, (unsigned int)strlen(payload) + 1, true) == UDP_STATUS_SUCCESS);
    usleep(1000); /* 1ms spacing */
  }

  usleep(100000); /* 100ms for all to arrive */
  assert(g_matchCount == 50);

  DeInitUdp(&client);
  DeInitUdp(&server);
  printf("[TEST_UDP] test_udp_high_throughput_burst PASSED\n");
}

int main(void) {
  printf("=========================================\n");
  printf("         RNET UDP TEST SUITE             \n");
  printf("=========================================\n");

  test_udp_lifecycle_and_sentinels();
  test_udp_invalid_arguments();
  test_udp_unicast_transfer();
  test_udp_payload_boundaries();
  test_udp_sequence_mismatch_and_resync();
  test_udp_checksum_corruption();
  test_udp_inactivity_timeout();
  test_udp_periodic_transmission();
  test_udp_multi_peer_sendto();
  test_udp_broadcast_and_discovery();
  test_udp_multicast_join_leave();
  test_udp_diagnostics_and_stats();
  test_udp_buffer_size();
  test_udp_high_throughput_burst();

  printf("\n=== ALL UDP TESTS PASSED! ===\n");
  return 0;
}
