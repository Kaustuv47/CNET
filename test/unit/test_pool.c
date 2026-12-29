#include "unity.h"
#include "cnet/cnet_pool.h"
#include "cnet/cnet_pal.h"

#include <string.h>

void setUp(void)
{
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_pool_init());
}

void tearDown(void)
{
    cnet_pool_deinit();
}

static void test_pool_exhaust_and_free(void)
{
    TEST_ASSERT_EQUAL_size_t(CNET_BLK_COUNT, cnet_pool_available());
    cnet_blk *ptrs[CNET_BLK_COUNT];
    const size_t normal_cap = CNET_BLK_COUNT - CNET_RESERVED_CTRL_BLKS;

    for (size_t i = 0; i < normal_cap; i++) {
        ptrs[i] = cnet_blk_alloc();
        TEST_ASSERT_NOT_NULL(ptrs[i]);
        TEST_ASSERT_EQUAL_UINT16(0, ptrs[i]->len);
        ptrs[i]->len = 123u;
        TEST_ASSERT_EQUAL_size_t(CNET_BLK_COUNT - 1u - i, cnet_pool_available());
    }
    TEST_ASSERT_NULL(cnet_blk_alloc());
    TEST_ASSERT_EQUAL_size_t(CNET_RESERVED_CTRL_BLKS, cnet_pool_available());

    cnet_blk_free(NULL);
    TEST_ASSERT_EQUAL_size_t(CNET_RESERVED_CTRL_BLKS, cnet_pool_available());

    cnet_blk_free(ptrs[0]);
    TEST_ASSERT_EQUAL_size_t(CNET_RESERVED_CTRL_BLKS + 1u, cnet_pool_available());

    cnet_blk *again = cnet_blk_alloc();
    TEST_ASSERT_NOT_NULL(again);
    TEST_ASSERT_EQUAL_UINT16(0, again->len);
    TEST_ASSERT_EQUAL_size_t(CNET_RESERVED_CTRL_BLKS, cnet_pool_available());

    /* Reserved control blocks remain available after normal pool exhaustion */
    cnet_blk *ctrl[CNET_RESERVED_CTRL_BLKS];
    for (size_t k = 0; k < CNET_RESERVED_CTRL_BLKS; k++) {
        ctrl[k] = cnet_blk_alloc_ctrl();
        TEST_ASSERT_NOT_NULL(ctrl[k]);
    }
    TEST_ASSERT_NULL(cnet_blk_alloc_ctrl());
    TEST_ASSERT_EQUAL_size_t(0u, cnet_pool_available());
    for (size_t k = 0; k < CNET_RESERVED_CTRL_BLKS; k++) {
        cnet_blk_free(ctrl[k]);
    }

    cnet_blk_free(again);
    for (size_t i = 1; i < normal_cap; i++) {
        cnet_blk_free(ptrs[i]);
    }
    TEST_ASSERT_EQUAL_size_t(CNET_BLK_COUNT, cnet_pool_available());
}

typedef struct thread_ctx {
    int ok;
} thread_ctx;

static void pool_worker_fn(void *arg)
{
    thread_ctx *tc = (thread_ctx *)arg;
    tc->ok = 1;
    for (int i = 0; i < 10000; i++) {
        cnet_blk *b = cnet_blk_alloc();
        if (b) {
            b->data[0] = (uint8_t)(i & 0xFF);
            b->len = 1u;
            cnet_blk_free(b);
        }
    }
}

static void test_pool_4_threads_10000_iters(void)
{
    cnet_task *tasks[4];
    thread_ctx ctxs[4] = {{0}, {0}, {0}, {0}};
    for (int i = 0; i < 4; i++) {
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_pal_task_create("poolw", pool_worker_fn, &ctxs[i], 65536u, 0, &tasks[i]));
    }
    for (int i = 0; i < 4; i++) {
        cnet_pal_task_join(tasks[i]);
        TEST_ASSERT_EQUAL_INT(1, ctxs[i].ok);
    }
    TEST_ASSERT_EQUAL_size_t(CNET_BLK_COUNT, cnet_pool_available());
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_pool_exhaust_and_free);
    RUN_TEST(test_pool_4_threads_10000_iters);
    return UNITY_END();
}
