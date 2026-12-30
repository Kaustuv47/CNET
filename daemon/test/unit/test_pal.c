#include "unity.h"
#include "cnet/cnet_pal.h"

#include <string.h>

void setUp(void) {}
void tearDown(void) {}

typedef struct prod_arg {
    cnet_queue *q;
    uint32_t    base;
    int         count;
} prod_arg;

static void producer_fn(void *p)
{
    prod_arg *a = (prod_arg *)p;
    for (int i = 0; i < a->count; i++) {
        uint32_t v = a->base + (uint32_t)i;
        while (!cnet_pal_queue_post(a->q, &v, 50u)) {
        }
    }
}

static void test_posix_queue_mpsc(void)
{
    cnet_queue *q = cnet_pal_queue_create(sizeof(uint32_t), 8u);
    TEST_ASSERT_NOT_NULL(q);

    uint32_t dummy = 0;
    TEST_ASSERT_FALSE(cnet_pal_queue_wait(q, &dummy, 0u));

    prod_arg args[3] = {
        {q, 1000u, 200},
        {q, 2000u, 200},
        {q, 3000u, 200},
    };
    cnet_task *t[3];
    for (int i = 0; i < 3; i++) {
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_pal_task_create("prod", producer_fn, &args[i], 65536u, 0, &t[i]));
    }

    int seen[3] = {0, 0, 0};
    for (int n = 0; n < 600; n++) {
        uint32_t v = 0;
        TEST_ASSERT_TRUE(cnet_pal_queue_wait(q, &v, 2000u));
        if (v >= 1000u && v < 1200u) {
            seen[0]++;
        } else if (v >= 2000u && v < 2200u) {
            seen[1]++;
        } else if (v >= 3000u && v < 3200u) {
            seen[2]++;
        } else {
            TEST_FAIL_MESSAGE("unexpected value");
        }
    }
    for (int i = 0; i < 3; i++) {
        cnet_pal_task_join(t[i]);
        TEST_ASSERT_EQUAL_INT(200, seen[i]);
    }
    cnet_pal_queue_destroy(q);
}

static void test_posix_time_and_identity(void)
{
    uint32_t ms1 = cnet_pal_now_ms();
    uint64_t us1 = cnet_pal_now_us();
    uint32_t ms2 = cnet_pal_now_ms();
    uint64_t us2 = cnet_pal_now_us();
    TEST_ASSERT_TRUE((int32_t)(ms2 - ms1) >= 0);
    TEST_ASSERT_TRUE(us2 >= us1);

    uint8_t id1[CNET_NODE_ID_LEN] = {0}, id2[CNET_NODE_ID_LEN] = {0};
    cnet_pal_node_id(id1);
    cnet_pal_node_id(id2);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(id1, id2, CNET_NODE_ID_LEN);

    char name[CNET_NAME_MAX + 1];
    cnet_pal_default_name(name);
    TEST_ASSERT_TRUE(strlen(name) >= 1 && strlen(name) <= CNET_NAME_MAX);
}

typedef struct job_arg {
    cnet_mutex *mtx;
    int        *counter;
} job_arg;

static void worker_job_fn(void *p)
{
    job_arg *ja = (job_arg *)p;
    cnet_pal_mutex_lock(ja->mtx);
    (*ja->counter)++;
    cnet_pal_mutex_unlock(ja->mtx);
}

static void test_posix_workers(void)
{
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_pal_workers_start(2u));
    cnet_mutex *mtx = cnet_pal_mutex_create();
    int counter = 0;
    job_arg ja = {mtx, &counter};
    for (int i = 0; i < 20; i++) {
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_pal_worker_submit(worker_job_fn, &ja));
    }
    cnet_pal_workers_stop();
    TEST_ASSERT_EQUAL_INT(20, counter);
    cnet_pal_mutex_destroy(mtx);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_posix_queue_mpsc);
    RUN_TEST(test_posix_time_and_identity);
    RUN_TEST(test_posix_workers);
    return UNITY_END();
}
