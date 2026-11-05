/*
 * CNET — QNET Distributed IPC Unit & Integration Test Suite
 * Validates Synchronous Request/Reply IPC, Pulses, Channels, and Concurrency
 */

#include "cnet_ipc.h"

#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ── Test Global State ───────────────────────────────────────────────────── */

static CnetIpcHandle g_serverIpc = {0};
static atomic_int g_serverRequestsHandled = 0;
static atomic_int g_serverPulsesHandled = 0;
static atomic_int g_lastPulseCode = 0;
static atomic_int g_lastPulseValue = 0;

/* ── Test Callbacks ──────────────────────────────────────────────────────── */

static void EchoServerReceiveHandler(
    uint64_t transactionId, const UdpEndpoint *senderEndpoint,
    const void *payload, size_t length, void *userContext) {
  (void)userContext;
  atomic_fetch_add(&g_serverRequestsHandled, 1);

  /* Echo the request back with prefix "[REPLY: " */
  char replyBuffer[256];
  snprintf(replyBuffer, sizeof(replyBuffer), "[REPLY: %.*s]", (int)length,
           (const char *)payload);

  CnetReply(&g_serverIpc, transactionId, senderEndpoint, 0x1001,
            replyBuffer, strlen(replyBuffer) + 1, 0);
}

static void ErrorServerReceiveHandler(
    uint64_t transactionId, const UdpEndpoint *senderEndpoint,
    const void *payload, size_t length, void *userContext) {
  (void)payload;
  (void)length;
  (void)userContext;
  atomic_fetch_add(&g_serverRequestsHandled, 1);

  /* Return custom error status -404 */
  char notFoundMsg[] = "Resource Not Found";
  CnetReply(&g_serverIpc, transactionId, senderEndpoint, 0x1004,
            notFoundMsg, strlen(notFoundMsg) + 1, -404);
}

static void PulseServerHandler(
    const UdpEndpoint *senderEndpoint, const CnetPulse *pulse,
    void *userContext) {
  (void)senderEndpoint;
  (void)userContext;
  atomic_fetch_add(&g_serverPulsesHandled, 1);
  atomic_store(&g_lastPulseCode, (int)pulse->code);
  atomic_store(&g_lastPulseValue, (int)pulse->value);
}

static void SilentServerHandler(
    uint64_t transactionId, const UdpEndpoint *senderEndpoint,
    const void *payload, size_t length, void *userContext) {
  (void)transactionId;
  (void)senderEndpoint;
  (void)payload;
  (void)length;
  (void)userContext;
  /* Deliberately ignores request to test client timeout */
  atomic_fetch_add(&g_serverRequestsHandled, 1);
}

/* ── Test Cases ──────────────────────────────────────────────────────────── */

/* 1. Lifecycle and Channel Registration */
static void test_ipc_lifecycle_and_channel_management(void) {
  printf("[TEST_IPC] Running test_ipc_lifecycle_and_channel_management...\n");
  CnetIpcHandle ipc = {0};

  assert(InitCnetIpc(&ipc, "127.0.0.1", 18101) == CNET_IPC_SUCCESS);
  assert(ipc.isInitialized == true);

  /* Create channel */
  assert(CnetChannelCreate(&ipc, 0x100, EchoServerReceiveHandler, NULL, NULL) ==
         CNET_IPC_SUCCESS);

  /* Duplicate channel rejected */
  assert(CnetChannelCreate(&ipc, 0x100, EchoServerReceiveHandler, NULL, NULL) ==
         CNET_IPC_ERR_CHANNEL_EXISTS);

  /* Create second channel */
  assert(CnetChannelCreate(&ipc, 0x200, NULL, PulseServerHandler, NULL) ==
         CNET_IPC_SUCCESS);

  /* Destroy channel */
  assert(CnetChannelDestroy(&ipc, 0x100) == CNET_IPC_SUCCESS);

  /* Destroy non-existent channel fails */
  assert(CnetChannelDestroy(&ipc, 0x100) == CNET_IPC_ERR_CHANNEL_NOT_FOUND);

  DeInitCnetIpc(&ipc);
  assert(ipc.isInitialized == false);
  printf("[TEST_IPC] test_ipc_lifecycle_and_channel_management PASSED\n");
}

/* 2. Synchronous Request/Reply IPC */
static void test_ipc_synchronous_request_reply(void) {
  printf("[TEST_IPC] Running test_ipc_synchronous_request_reply...\n");
  atomic_store(&g_serverRequestsHandled, 0);

  /* Server setup */
  memset(&g_serverIpc, 0, sizeof(g_serverIpc));
  assert(InitCnetIpc(&g_serverIpc, "127.0.0.1", 18102) == CNET_IPC_SUCCESS);
  assert(CnetChannelCreate(&g_serverIpc, 0x1001, EchoServerReceiveHandler,
                           NULL, NULL) == CNET_IPC_SUCCESS);

  /* Client setup */
  CnetIpcHandle clientIpc = {0};
  assert(InitCnetIpc(&clientIpc, "127.0.0.1", 18103) == CNET_IPC_SUCCESS);

  char requestPayload[] = "Hello QNET IPC";
  char replyBuffer[128];
  memset(replyBuffer, 0, sizeof(replyBuffer));
  size_t actualReplyLen = 0;

  CnetIpcStatus status = CnetSend(
      &clientIpc, "127.0.0.1", 18102, 0x1001, requestPayload,
      strlen(requestPayload) + 1, replyBuffer, sizeof(replyBuffer),
      &actualReplyLen, 1000);

  assert(status == CNET_IPC_SUCCESS);
  assert(atomic_load(&g_serverRequestsHandled) == 1);
  assert(strcmp(replyBuffer, "[REPLY: Hello QNET IPC]") == 0);
  assert(actualReplyLen == strlen("[REPLY: Hello QNET IPC]") + 1);

  DeInitCnetIpc(&clientIpc);
  DeInitCnetIpc(&g_serverIpc);
  printf("[TEST_IPC] test_ipc_synchronous_request_reply PASSED\n");
}

/* 3. Request Timeout Detection */
static void test_ipc_request_timeout(void) {
  printf("[TEST_IPC] Running test_ipc_request_timeout...\n");
  atomic_store(&g_serverRequestsHandled, 0);

  memset(&g_serverIpc, 0, sizeof(g_serverIpc));
  assert(InitCnetIpc(&g_serverIpc, "127.0.0.1", 18104) == CNET_IPC_SUCCESS);
  assert(CnetChannelCreate(&g_serverIpc, 0x1002, SilentServerHandler, NULL,
                           NULL) == CNET_IPC_SUCCESS);

  CnetIpcHandle clientIpc = {0};
  assert(InitCnetIpc(&clientIpc, "127.0.0.1", 18105) == CNET_IPC_SUCCESS);

  char pingPayload[] = "PingTimeout";
  char replyBuffer[64];
  size_t actualReplyLen = 0;

  /* Expect timeout after 150ms */
  CnetIpcStatus status = CnetSend(
      &clientIpc, "127.0.0.1", 18104, 0x1002, pingPayload,
      strlen(pingPayload) + 1, replyBuffer, sizeof(replyBuffer),
      &actualReplyLen, 150);

  assert(status == CNET_IPC_TIMEOUT);
  assert(atomic_load(&g_serverRequestsHandled) == 1);

  DeInitCnetIpc(&clientIpc);
  DeInitCnetIpc(&g_serverIpc);
  printf("[TEST_IPC] test_ipc_request_timeout PASSED\n");
}

/* 4. Asynchronous Pulse IPC */
static void test_ipc_pulse_delivery(void) {
  printf("[TEST_IPC] Running test_ipc_pulse_delivery...\n");
  atomic_store(&g_serverPulsesHandled, 0);
  atomic_store(&g_lastPulseCode, 0);
  atomic_store(&g_lastPulseValue, 0);

  memset(&g_serverIpc, 0, sizeof(g_serverIpc));
  assert(InitCnetIpc(&g_serverIpc, "127.0.0.1", 18106) == CNET_IPC_SUCCESS);
  assert(CnetChannelCreate(&g_serverIpc, 0x1003, NULL, PulseServerHandler,
                           NULL) == CNET_IPC_SUCCESS);

  CnetIpcHandle clientIpc = {0};
  assert(InitCnetIpc(&clientIpc, "127.0.0.1", 18107) == CNET_IPC_SUCCESS);

  /* Send pulse with code = 42, value = 987654 */
  CnetIpcStatus status =
      CnetSendPulse(&clientIpc, "127.0.0.1", 18106, 0x1003, 42, 987654);
  assert(status == CNET_IPC_SUCCESS);

  /* Allow receiver thread to process */
  usleep(60000); /* 60 ms */

  assert(atomic_load(&g_serverPulsesHandled) == 1);
  assert(atomic_load(&g_lastPulseCode) == 42);
  assert(atomic_load(&g_lastPulseValue) == 987654);

  DeInitCnetIpc(&clientIpc);
  DeInitCnetIpc(&g_serverIpc);
  printf("[TEST_IPC] test_ipc_pulse_delivery PASSED\n");
}

/* 5. Server Error Status Propagation */
static void test_ipc_server_error_propagation(void) {
  printf("[TEST_IPC] Running test_ipc_server_error_propagation...\n");
  atomic_store(&g_serverRequestsHandled, 0);

  memset(&g_serverIpc, 0, sizeof(g_serverIpc));
  assert(InitCnetIpc(&g_serverIpc, "127.0.0.1", 18108) == CNET_IPC_SUCCESS);
  assert(CnetChannelCreate(&g_serverIpc, 0x1004, ErrorServerReceiveHandler,
                           NULL, NULL) == CNET_IPC_SUCCESS);

  CnetIpcHandle clientIpc = {0};
  assert(InitCnetIpc(&clientIpc, "127.0.0.1", 18109) == CNET_IPC_SUCCESS);

  char reqPayload[] = "GetMissing";
  char replyBuffer[64];
  size_t actualReplyLen = 0;

  CnetIpcStatus status = CnetSend(
      &clientIpc, "127.0.0.1", 18108, 0x1004, reqPayload,
      strlen(reqPayload) + 1, replyBuffer, sizeof(replyBuffer),
      &actualReplyLen, 1000);

  /* Server returned -404 */
  assert((int32_t)status == -404);
  assert(strcmp(replyBuffer, "Resource Not Found") == 0);

  DeInitCnetIpc(&clientIpc);
  DeInitCnetIpc(&g_serverIpc);
  printf("[TEST_IPC] test_ipc_server_error_propagation PASSED\n");
}

/* 6. Concurrent Multi-Threaded Transactions */
#define NUM_CONCURRENT_CLIENTS 4

typedef struct {
  CnetIpcHandle *clientIpc;
  int clientId;
  _Bool success;
} ClientThreadContext;

static void *ConcurrentClientWorker(void *arg) {
  ClientThreadContext *ctx = (ClientThreadContext *)arg;
  char request[64];
  char reply[128];
  size_t replyLen = 0;

  snprintf(request, sizeof(request), "Client #%d Req", ctx->clientId);

  CnetIpcStatus status = CnetSend(
      ctx->clientIpc, "127.0.0.1", 18110, 0x1001, request,
      strlen(request) + 1, reply, sizeof(reply), &replyLen, 1500);

  char expectedPrefix[32];
  snprintf(expectedPrefix, sizeof(expectedPrefix), "[REPLY: Client #%d Req]",
           ctx->clientId);

  if (status == CNET_IPC_SUCCESS && strcmp(reply, expectedPrefix) == 0) {
    ctx->success = true;
  } else {
    ctx->success = false;
  }

  return NULL;
}

static void test_ipc_concurrent_transactions(void) {
  printf("[TEST_IPC] Running test_ipc_concurrent_transactions...\n");
  atomic_store(&g_serverRequestsHandled, 0);

  memset(&g_serverIpc, 0, sizeof(g_serverIpc));
  assert(InitCnetIpc(&g_serverIpc, "127.0.0.1", 18110) == CNET_IPC_SUCCESS);
  assert(CnetChannelCreate(&g_serverIpc, 0x1001, EchoServerReceiveHandler,
                           NULL, NULL) == CNET_IPC_SUCCESS);

  CnetIpcHandle clientIpc = {0};
  assert(InitCnetIpc(&clientIpc, "127.0.0.1", 18111) == CNET_IPC_SUCCESS);

  pthread_t threads[NUM_CONCURRENT_CLIENTS];
  ClientThreadContext threadContexts[NUM_CONCURRENT_CLIENTS];

  for (int i = 0; i < NUM_CONCURRENT_CLIENTS; i++) {
    threadContexts[i].clientIpc = &clientIpc;
    threadContexts[i].clientId = i + 1;
    threadContexts[i].success = false;
    assert(pthread_create(&threads[i], NULL, ConcurrentClientWorker,
                          &threadContexts[i]) == 0);
  }

  for (int i = 0; i < NUM_CONCURRENT_CLIENTS; i++) {
    pthread_join(threads[i], NULL);
    assert(threadContexts[i].success == true);
  }

  assert(atomic_load(&g_serverRequestsHandled) == NUM_CONCURRENT_CLIENTS);

  DeInitCnetIpc(&clientIpc);
  DeInitCnetIpc(&g_serverIpc);
  printf("[TEST_IPC] test_ipc_concurrent_transactions PASSED\n");
}

/* ── Main Runner ─────────────────────────────────────────────────────────── */

int main(void) {
  printf("\n=========================================\n");
  printf("      CNET QNET-IPC TEST SUITE           \n");
  printf("=========================================\n");

  test_ipc_lifecycle_and_channel_management();
  test_ipc_synchronous_request_reply();
  test_ipc_request_timeout();
  test_ipc_pulse_delivery();
  test_ipc_server_error_propagation();
  test_ipc_concurrent_transactions();

  printf("\n=========================================\n");
  printf("  ALL CNET IPC TESTS PASSED (6/6 SUITES) \n");
  printf("=========================================\n\n");
  return 0;
}
