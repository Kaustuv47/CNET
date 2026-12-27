/* cnet_pool.h - fixed-size block pool (thread-safe). Blocks carry data between threads. */
#ifndef CNET_POOL_H
#define CNET_POOL_H

#include <stddef.h>
#include <stdint.h>
#include "cnet_config.h"
#include "cnet_status.h"

typedef struct cnet_blk {
    uint16_t len;                    /* valid bytes in data[] */
    uint8_t  data[CNET_BLK_SIZE];
} cnet_blk;

cnet_status cnet_pool_init(void);          /* idempotent */
void        cnet_pool_deinit(void);
cnet_blk   *cnet_blk_alloc(void);          /* NULL when exhausted; never blocks; thread-safe */
void        cnet_blk_free(cnet_blk *b);    /* thread-safe; NULL is a no-op */
size_t      cnet_pool_available(void);

#endif /* CNET_POOL_H */
