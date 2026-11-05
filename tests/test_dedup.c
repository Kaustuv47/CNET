/*
 * CNET — Sliding Deduplication Window Engine Unit Test Suite
 * Validates O(1) deduplication, out-of-order acceptance, duplicate rejection,
 * expired packet dropping, and window shifting.
 */

#include "cnet_dedup.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

/* ── Test Suites ─────────────────────────────────────────────────────────── */

static void test_dedup_lifecycle(void) {
  printf("[TEST_DEDUP] Running test_dedup_lifecycle...\n");

  CnetDedupWindow window;
  assert(CnetDedupInit(NULL) == CNET_DEDUP_ERR_PARAM);
  assert(CnetDedupReset(NULL) == CNET_DEDUP_ERR_PARAM);
  assert(CnetDedupCheckAndMark(NULL, 100) == CNET_DEDUP_ERROR);

  assert(CnetDedupInit(&window) == CNET_DEDUP_OK);
  assert(window.isInitialized == false);
  assert(CnetDedupGetMaxSequence(&window) == 0);

  assert(CnetDedupCheckAndMark(&window, 42) == CNET_DEDUP_ACCEPTED);
  assert(window.isInitialized == true);
  assert(CnetDedupGetMaxSequence(&window) == 42);

  assert(CnetDedupReset(&window) == CNET_DEDUP_OK);
  assert(window.isInitialized == false);
  assert(CnetDedupGetMaxSequence(&window) == 0);

  printf("[TEST_DEDUP] test_dedup_lifecycle PASSED\n");
}

static void test_dedup_in_order(void) {
  printf("[TEST_DEDUP] Running test_dedup_in_order...\n");

  CnetDedupWindow window;
  assert(CnetDedupInit(&window) == CNET_DEDUP_OK);

  for (uint64_t seq = 1; seq <= 500; seq++) {
    assert(CnetDedupCheckAndMark(&window, seq) == CNET_DEDUP_ACCEPTED);
    assert(CnetDedupGetMaxSequence(&window) == seq);
  }

  printf("[TEST_DEDUP] test_dedup_in_order PASSED\n");
}

static void test_dedup_immediate_duplicates(void) {
  printf("[TEST_DEDUP] Running test_dedup_immediate_duplicates...\n");

  CnetDedupWindow window;
  assert(CnetDedupInit(&window) == CNET_DEDUP_OK);

  assert(CnetDedupCheckAndMark(&window, 1) == CNET_DEDUP_ACCEPTED);
  assert(CnetDedupCheckAndMark(&window, 1) == CNET_DEDUP_DUPLICATE);
  assert(CnetDedupCheckAndMark(&window, 1) == CNET_DEDUP_DUPLICATE);

  assert(CnetDedupCheckAndMark(&window, 2) == CNET_DEDUP_ACCEPTED);
  assert(CnetDedupCheckAndMark(&window, 2) == CNET_DEDUP_DUPLICATE);
  assert(CnetDedupCheckAndMark(&window, 1) == CNET_DEDUP_DUPLICATE);

  printf("[TEST_DEDUP] test_dedup_immediate_duplicates PASSED\n");
}

static void test_dedup_out_of_order(void) {
  printf("[TEST_DEDUP] Running test_dedup_out_of_order...\n");

  CnetDedupWindow window;
  assert(CnetDedupInit(&window) == CNET_DEDUP_OK);

  /* Send sequence 10 */
  assert(CnetDedupCheckAndMark(&window, 10) == CNET_DEDUP_ACCEPTED);

  /* Send older sequence 8 -> should accept */
  assert(CnetDedupCheckAndMark(&window, 8) == CNET_DEDUP_ACCEPTED);

  /* Send older sequence 9 -> should accept */
  assert(CnetDedupCheckAndMark(&window, 9) == CNET_DEDUP_ACCEPTED);

  /* Re-send 8 -> duplicate */
  assert(CnetDedupCheckAndMark(&window, 8) == CNET_DEDUP_DUPLICATE);

  /* Re-send 9 -> duplicate */
  assert(CnetDedupCheckAndMark(&window, 9) == CNET_DEDUP_DUPLICATE);

  /* Re-send 10 -> duplicate */
  assert(CnetDedupCheckAndMark(&window, 10) == CNET_DEDUP_DUPLICATE);

  /* Send new sequence 11 -> accepted */
  assert(CnetDedupCheckAndMark(&window, 11) == CNET_DEDUP_ACCEPTED);

  printf("[TEST_DEDUP] test_dedup_out_of_order PASSED\n");
}

static void test_dedup_window_boundaries_and_expiration(void) {
  printf("[TEST_DEDUP] Running test_dedup_window_boundaries_and_expiration...\n");

  CnetDedupWindow window;
  assert(CnetDedupInit(&window) == CNET_DEDUP_OK);

  assert(CnetDedupCheckAndMark(&window, 1000) == CNET_DEDUP_ACCEPTED);

  /* 1000 - 255 = 745 (exact 256th slot, index 255) */
  assert(CnetDedupCheckAndMark(&window, 745) == CNET_DEDUP_ACCEPTED);
  assert(CnetDedupCheckAndMark(&window, 745) == CNET_DEDUP_DUPLICATE);

  /* 1000 - 256 = 744 (outside 256-bit window) -> expired */
  assert(CnetDedupCheckAndMark(&window, 744) == CNET_DEDUP_EXPIRED);
  assert(CnetDedupCheckAndMark(&window, 500) == CNET_DEDUP_EXPIRED);
  assert(CnetDedupCheckAndMark(&window, 1) == CNET_DEDUP_EXPIRED);

  printf("[TEST_DEDUP] test_dedup_window_boundaries_and_expiration PASSED\n");
}

static void test_dedup_large_jump(void) {
  printf("[TEST_DEDUP] Running test_dedup_large_jump...\n");

  CnetDedupWindow window;
  assert(CnetDedupInit(&window) == CNET_DEDUP_OK);

  assert(CnetDedupCheckAndMark(&window, 100) == CNET_DEDUP_ACCEPTED);

  /* Jump beyond 256-bit window capacity */
  assert(CnetDedupCheckAndMark(&window, 500) == CNET_DEDUP_ACCEPTED);
  assert(CnetDedupGetMaxSequence(&window) == 500);

  /* Duplicate of 500 */
  assert(CnetDedupCheckAndMark(&window, 500) == CNET_DEDUP_DUPLICATE);

  /* Sequence 100 is now expired */
  assert(CnetDedupCheckAndMark(&window, 100) == CNET_DEDUP_EXPIRED);

  /* In-window sequence 400 is accepted */
  assert(CnetDedupCheckAndMark(&window, 400) == CNET_DEDUP_ACCEPTED);
  assert(CnetDedupCheckAndMark(&window, 400) == CNET_DEDUP_DUPLICATE);

  printf("[TEST_DEDUP] test_dedup_large_jump PASSED\n");
}

/* ── Main Runner ─────────────────────────────────────────────────────────── */

int main(void) {
  printf("\n=========================================\n");
  printf("     CNET DEDUPLICATION TEST SUITE       \n");
  printf("=========================================\n");

  test_dedup_lifecycle();
  test_dedup_in_order();
  test_dedup_immediate_duplicates();
  test_dedup_out_of_order();
  test_dedup_window_boundaries_and_expiration();
  test_dedup_large_jump();

  printf("\n=========================================\n");
  printf("  ALL DEDUP TESTS PASSED (6/6 SUITES)    \n");
  printf("=========================================\n\n");
  return 0;
}
