/*
 * CNET — Resilient Network Transport (QNX 7.1 QNET Alternative)
 * Sliding Deduplication Window Engine Implementation
 *
 * Implements 256-bit sliding deduplication bitmap over UDP:
 * - O(1) duplicate detection & marking
 * - Sequence jump re-anchoring
 * - Strict SESE & MISRA C:2012 / SIL 4 alignment
 */

#include "cnet_dedup.h"
#include <string.h>

/* ── Static Helper: In-Place Multi-Word Left Shift ───────────────────────── */

static void ShiftBitmap(uint64_t bitmap[CNET_DEDUP_WORDS], uint64_t shift) {
  if (shift >= CNET_DEDUP_WINDOW_BITS) {
    for (size_t i = 0; i < CNET_DEDUP_WORDS; i++) {
      bitmap[i] = 0;
    }
  } else if (shift > 0) {
    size_t wordShift = (size_t)(shift / 64U);
    unsigned int bitShift = (unsigned int)(shift % 64U);

    if (bitShift == 0U) {
      for (size_t i = CNET_DEDUP_WORDS; i > 0; i--) {
        size_t idx = i - 1;
        if (idx >= wordShift) {
          bitmap[idx] = bitmap[idx - wordShift];
        } else {
          bitmap[idx] = 0;
        }
      }
    } else {
      for (size_t i = CNET_DEDUP_WORDS; i > 0; i--) {
        size_t idx = i - 1;
        uint64_t high = 0;
        uint64_t low = 0;

        if (idx >= wordShift) {
          high = bitmap[idx - wordShift] << bitShift;
          if (idx > wordShift) {
            low = bitmap[idx - wordShift - 1] >> (64U - bitShift);
          }
          bitmap[idx] = high | low;
        } else {
          bitmap[idx] = 0;
        }
      }
    }
  }
}

/* ── Public API Implementation ───────────────────────────────────────────── */

CnetDedupStatus CnetDedupInit(CnetDedupWindow *window) {
  CnetDedupStatus status = CNET_DEDUP_ERR_PARAM;

  if (window != NULL) {
    window->maxSequence = 0;
    memset(window->bitmap, 0, sizeof(window->bitmap));
    window->isInitialized = false;
    status = CNET_DEDUP_OK;
  }

  return status;
}

CnetDedupStatus CnetDedupReset(CnetDedupWindow *window) {
  CnetDedupStatus status = CNET_DEDUP_ERR_PARAM;

  if (window != NULL) {
    window->maxSequence = 0;
    memset(window->bitmap, 0, sizeof(window->bitmap));
    window->isInitialized = false;
    status = CNET_DEDUP_OK;
  }

  return status;
}

CnetDedupResult CnetDedupCheckAndMark(CnetDedupWindow *window, uint64_t sequence) {
  CnetDedupResult result = CNET_DEDUP_ERROR;

  if (window != NULL) {
    if (!window->isInitialized) {
      /* First sequence observed */
      window->maxSequence = sequence;
      memset(window->bitmap, 0, sizeof(window->bitmap));
      window->bitmap[0] = 1ULL;
      window->isInitialized = true;
      result = CNET_DEDUP_ACCEPTED;
    } else {
      if (sequence > window->maxSequence) {
        uint64_t shift = sequence - window->maxSequence;
        ShiftBitmap(window->bitmap, shift);
        window->bitmap[0] |= 1ULL;
        window->maxSequence = sequence;
        result = CNET_DEDUP_ACCEPTED;
      } else {
        uint64_t diff = window->maxSequence - sequence;
        if (diff >= CNET_DEDUP_WINDOW_BITS) {
          result = CNET_DEDUP_EXPIRED;
        } else {
          size_t wordIdx = (size_t)(diff / 64U);
          unsigned int bitIdx = (unsigned int)(diff % 64U);
          uint64_t mask = 1ULL << bitIdx;

          if ((window->bitmap[wordIdx] & mask) != 0U) {
            result = CNET_DEDUP_DUPLICATE;
          } else {
            window->bitmap[wordIdx] |= mask;
            result = CNET_DEDUP_ACCEPTED;
          }
        }
      }
    }
  }

  return result;
}

uint64_t CnetDedupGetMaxSequence(const CnetDedupWindow *window) {
  uint64_t maxSeq = 0;

  if (window != NULL && window->isInitialized) {
    maxSeq = window->maxSequence;
  }

  return maxSeq;
}
