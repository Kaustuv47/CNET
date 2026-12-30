#include "cnet/cnet_pool.h"
#include "cnet/cnet_pal.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static cnet_blk s_blks[CNET_BLK_COUNT];
static uint16_t s_free_stack[CNET_BLK_COUNT];
static bool s_in_use[CNET_BLK_COUNT];
static size_t s_free_top = 0u;
static cnet_mutex *s_pool_mtx = NULL;
static bool s_pool_inited = false;

cnet_status cnet_pool_init(void)
{
    if (s_pool_inited) {
        return CNET_OK;
    }
    s_pool_mtx = cnet_pal_mutex_create();
    if (!s_pool_mtx) {
        return CNET_E_NOMEM;
    }
    for (size_t i = 0u; i < CNET_BLK_COUNT; i++) {
        s_free_stack[i] = (uint16_t)(CNET_BLK_COUNT - 1u - i);
        s_in_use[i] = false;
        s_blks[i].len = 0u;
    }
    s_free_top = CNET_BLK_COUNT;
    s_pool_inited = true;
    return CNET_OK;
}

void cnet_pool_deinit(void)
{
    if (!s_pool_inited) {
        return;
    }
    cnet_mutex *m = s_pool_mtx;
    s_pool_inited = false;
    s_pool_mtx = NULL;
    s_free_top = 0u;
    memset(s_in_use, 0, sizeof(s_in_use));
    if (m) {
        cnet_pal_mutex_destroy(m);
    }
}

static cnet_blk *blk_alloc_internal(bool allow_reserved)
{
    if (!s_pool_inited || !s_pool_mtx) {
        return NULL;
    }
    size_t floor = allow_reserved ? 0u : (size_t)CNET_RESERVED_CTRL_BLKS;
    cnet_blk *out = NULL;
    cnet_pal_mutex_lock(s_pool_mtx);
    if (s_free_top > floor) {
        uint16_t idx = s_free_stack[--s_free_top];
        s_in_use[idx] = true;
        s_blks[idx].len = 0u;
        out = &s_blks[idx];
    }
    cnet_pal_mutex_unlock(s_pool_mtx);
    return out;
}

cnet_blk *cnet_blk_alloc(void)
{
    return blk_alloc_internal(false);
}

cnet_blk *cnet_blk_alloc_ctrl(void)
{
    return blk_alloc_internal(true);
}

void cnet_blk_free(cnet_blk *b)
{
    if (!b || !s_pool_inited || !s_pool_mtx) {
        return;
    }
    const uint8_t *base = (const uint8_t *)s_blks;
    const uint8_t *end = (const uint8_t *)(s_blks + CNET_BLK_COUNT);
    const uint8_t *ptr = (const uint8_t *)b;
    if (ptr < base || ptr >= end) {
        return;
    }
    size_t diff = (size_t)(ptr - base);
    if ((diff % sizeof(cnet_blk)) != 0u) {
        return;
    }
    size_t idx = diff / sizeof(cnet_blk);

    cnet_pal_mutex_lock(s_pool_mtx);
    if (s_in_use[idx]) {
        s_in_use[idx] = false;
        s_blks[idx].len = 0u;
        s_free_stack[s_free_top++] = (uint16_t)idx;
    }
    cnet_pal_mutex_unlock(s_pool_mtx);
}

size_t cnet_pool_available(void)
{
    if (!s_pool_inited || !s_pool_mtx) {
        return 0u;
    }
    cnet_pal_mutex_lock(s_pool_mtx);
    size_t avail = s_free_top;
    cnet_pal_mutex_unlock(s_pool_mtx);
    return avail;
}
