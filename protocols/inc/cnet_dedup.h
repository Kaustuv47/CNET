/*
 * CNET — Resilient Network Transport (QNX 7.1 QNET Alternative)
 * Sliding Deduplication Window Engine
 *
 * Provides deterministic 256-bit sliding bitmap deduplication for UDP
 * packet streams, RPC transactions, and pulses.
 *
 * Compliance:
 * - Single Entry / Single Exit (SESE)
 * - MISRA C:2012 / IEC 61508 SIL 4 compliant
 * - Bounded deterministic memory (zero dynamic heap allocation)
 * - O(1) time complexity
 */

#ifndef CNET_DEDUP_H
#define CNET_DEDUP_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CNET_DEDUP_WINDOW_BITS 256U
#define CNET_DEDUP_WORDS (CNET_DEDUP_WINDOW_BITS / 64U) /* 4 words */

typedef enum {
  CNET_DEDUP_OK = 0,
  CNET_DEDUP_ERR_PARAM = -1
} CnetDedupStatus;

typedef enum {
  CNET_DEDUP_ACCEPTED = 0,   /* New sequence in-window or newer: processed */
  CNET_DEDUP_DUPLICATE = 1,  /* Sequence was already received: drop */
  CNET_DEDUP_EXPIRED = 2,    /* Sequence is older than 256-packet window: drop */
  CNET_DEDUP_ERROR = -1      /* Invalid argument or uninitialized window */
} CnetDedupResult;

typedef struct {
  uint64_t maxSequence;
  uint64_t bitmap[CNET_DEDUP_WORDS];
  _Bool isInitialized;
} CnetDedupWindow;

/**
 * Initialize a deduplication window.
 *
 * @param window Pointer to the window structure.
 * @return CNET_DEDUP_OK on success, or CNET_DEDUP_ERR_PARAM if NULL.
 */
CnetDedupStatus CnetDedupInit(CnetDedupWindow *window);

/**
 * Reset an initialized deduplication window to its empty state.
 *
 * @param window Pointer to the window structure.
 * @return CNET_DEDUP_OK on success, or CNET_DEDUP_ERR_PARAM if NULL.
 */
CnetDedupStatus CnetDedupReset(CnetDedupWindow *window);

/**
 * Check whether a sequence number is new, a duplicate, or expired, and mark it.
 *
 * @param window Pointer to the window structure.
 * @param sequence 64-bit sequence number to inspect.
 * @return CNET_DEDUP_ACCEPTED, CNET_DEDUP_DUPLICATE, CNET_DEDUP_EXPIRED, or CNET_DEDUP_ERROR.
 */
CnetDedupResult CnetDedupCheckAndMark(CnetDedupWindow *window, uint64_t sequence);

/**
 * Retrieve the highest sequence number observed by the window.
 *
 * @param window Pointer to the window structure.
 * @return Highest sequence observed, or 0 if uninitialized.
 */
uint64_t CnetDedupGetMaxSequence(const CnetDedupWindow *window);

#ifdef __cplusplus
}
#endif

#endif /* CNET_DEDUP_H */
