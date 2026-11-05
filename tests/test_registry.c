/*
 * CNET — QNET Distributed Node Registry & Discovery Test Suite
 * Validates Autonomous Beacons, Dynamic Registry, /net/ resolution, and Timeouts
 */

#include "cnet_registry.h"

#include <assert.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ── Test Global State ───────────────────────────────────────────────────── */

static atomic_int g_discoveryEvents = 0;
static atomic_int g_stateChangeEvents = 0;

static void OnNodeEvent(
    const CnetNodeInfo *node, CnetNodeState oldState,
    CnetNodeState newState, void *userContext) {
  (void)node;
  (void)userContext;
  if (oldState == CNET_NODE_STATE_UNKNOWN && newState == CNET_NODE_STATE_ACTIVE) {
    atomic_fetch_add(&g_discoveryEvents, 1);
  } else {
    atomic_fetch_add(&g_stateChangeEvents, 1);
  }
}

/* ── Test Suites ─────────────────────────────────────────────────────────── */

/* 1. Lifecycle */
static void test_registry_lifecycle(void) {
  printf("[TEST_REGISTRY] Running test_registry_lifecycle...\n");
  CnetRegistryHandle handle = {0};

  assert(InitCnetRegistry(&handle, "Local-Node", NULL, "127.0.0.1",
                          18201, 18201, 100, 500, NULL, NULL) == RNET_OK);
  assert(handle.isInitialized == true);

  DeInitCnetRegistry(&handle);
  assert(handle.isInitialized == false);
  printf("[TEST_REGISTRY] test_registry_lifecycle PASSED\n");
}

/* 2. Mutual Node Discovery */
static void test_registry_mutual_discovery(void) {
  printf("[TEST_REGISTRY] Running test_registry_mutual_discovery...\n");
  atomic_store(&g_discoveryEvents, 0);

  CnetRegistryHandle nodeA = {0};
  CnetRegistryHandle nodeB = {0};

  /* Node A listens on 18202, announces to 18203 */
  assert(InitCnetRegistry(&nodeA, "Node-Controller", NULL, "127.0.0.1",
                          18202, 18203, 50, 1000, OnNodeEvent, NULL) == RNET_OK);

  /* Node B listens on 18203, announces to 18202 */
  assert(InitCnetRegistry(&nodeB, "Node-Actuator", NULL, "127.0.0.1",
                          18203, 18202, 50, 1000, OnNodeEvent, NULL) == RNET_OK);

  /* Allow 150ms for beacon exchange */
  usleep(150000);

  /* Node A resolves Node B */
  CnetNodeInfo infoB;
  memset(&infoB, 0, sizeof(infoB));
  assert(CnetRegistryResolve(&nodeA, "Node-Actuator", &infoB) == RNET_OK);
  assert(strcmp(infoB.nodeName, "Node-Actuator") == 0);
  assert(infoB.state == CNET_NODE_STATE_ACTIVE);
  assert(infoB.port == 18203);

  /* Node B resolves Node A */
  CnetNodeInfo infoA;
  memset(&infoA, 0, sizeof(infoA));
  assert(CnetRegistryResolve(&nodeB, "Node-Controller", &infoA) == RNET_OK);
  assert(strcmp(infoA.nodeName, "Node-Controller") == 0);
  assert(infoA.state == CNET_NODE_STATE_ACTIVE);
  assert(infoA.port == 18202);

  /* Verify event callbacks triggered */
  assert(atomic_load(&g_discoveryEvents) >= 2);

  DeInitCnetRegistry(&nodeA);
  DeInitCnetRegistry(&nodeB);
  printf("[TEST_REGISTRY] test_registry_mutual_discovery PASSED\n");
}

/* 3. Liveness Timeout & State Transitions */
static void test_registry_liveness_timeout(void) {
  printf("[TEST_REGISTRY] Running test_registry_liveness_timeout...\n");
  atomic_store(&g_stateChangeEvents, 0);

  CnetRegistryHandle nodeA = {0};
  CnetRegistryHandle nodeB = {0};

  /* Node A timeout = 80ms */
  assert(InitCnetRegistry(&nodeA, "Node-Alpha", NULL, "127.0.0.1",
                          18204, 18205, 40, 80, OnNodeEvent, NULL) == RNET_OK);

  assert(InitCnetRegistry(&nodeB, "Node-Beta", NULL, "127.0.0.1",
                          18205, 18204, 40, 80, NULL, NULL) == RNET_OK);

  /* Allow discovery */
  usleep(80000);

  CnetNodeInfo info;
  assert(CnetRegistryResolve(&nodeA, "Node-Beta", &info) == RNET_OK);
  assert(info.state == CNET_NODE_STATE_ACTIVE);

  /* Tear down Node B -> simulate unexpected offline */
  DeInitCnetRegistry(&nodeB);

  /* Wait > 80ms for Node A to detect timeout */
  usleep(150000);

  /* Verify Node B is now SUSPENDED */
  CnetNodeInfo nodes[4];
  size_t actualNodes = 0;
  assert(CnetRegistryGetNodes(&nodeA, nodes, 4, &actualNodes) == RNET_OK);
  assert(actualNodes == 1);
  assert(nodes[0].state == CNET_NODE_STATE_SUSPENDED);

  DeInitCnetRegistry(&nodeA);
  printf("[TEST_REGISTRY] test_registry_liveness_timeout PASSED\n");
}

/* ── Main Runner ─────────────────────────────────────────────────────────── */

int main(void) {
  printf("\n=========================================\n");
  printf("   CNET QNET-REGISTRY TEST SUITE         \n");
  printf("=========================================\n");

  test_registry_lifecycle();
  test_registry_mutual_discovery();
  test_registry_liveness_timeout();

  printf("\n=========================================\n");
  printf(" ALL REGISTRY TESTS PASSED (3/3 SUITES)  \n");
  printf("=========================================\n\n");
  return 0;
}
