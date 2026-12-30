#include "unity.h"
#include "cnet/cnet_core.h"
#include "cnet_pal_sim.h"

#include <string.h>

static cnet_core s_core;

void setUp(void)
{
    cnet_pal_sim_reset();
    cnet_config cfg = {0};
    cfg.auth_mode = CNET_AUTH_NONE;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&s_core, &cfg));
}

void tearDown(void)
{
    cnet_core_deinit(&s_core);
}

typedef struct order_rec {
    int  seq[8];
    int  n;
    int  val;
} order_rec;

typedef struct order_item {
    order_rec *rec;
    int        val;
} order_item;

static void order_cb(void *u)
{
    order_item *it = (order_item *)u;
    it->rec->seq[it->rec->n++] = it->val;
}

static void test_timer_ordering(void)
{
    order_rec rec = {{0}, 0, 0};
    order_item i1 = {&rec, 1}, i2 = {&rec, 2}, i3 = {&rec, 3};

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_timer_start(&s_core, 30u, false, order_cb, &i3, NULL));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_timer_start(&s_core, 10u, false, order_cb, &i1, NULL));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_timer_start(&s_core, 20u, false, order_cb, &i2, NULL));

    TEST_ASSERT_EQUAL_UINT32(10u, cnet_timer_next_ms(&s_core, 0u));
    cnet_pal_sim_advance(35u);
    TEST_ASSERT_EQUAL_UINT32(0u, cnet_timer_next_ms(&s_core, 35u));

    cnet_timer_run_due(&s_core, cnet_pal_now_ms());
    TEST_ASSERT_EQUAL_INT(3, rec.n);
    TEST_ASSERT_EQUAL_INT(1, rec.seq[0]);
    TEST_ASSERT_EQUAL_INT(2, rec.seq[1]);
    TEST_ASSERT_EQUAL_INT(3, rec.seq[2]);
    TEST_ASSERT_EQUAL_UINT32(UINT32_MAX, cnet_timer_next_ms(&s_core, 35u));
}

static void inc_cb(void *u)
{
    int *cnt = (int *)u;
    (*cnt)++;
}

static void test_timer_periodic_and_late_catchup(void)
{
    int count = 0;
    uint32_t id = 0;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_timer_start(&s_core, 50u, true, inc_cb, &count, &id));

    cnet_pal_sim_advance(50u);
    cnet_timer_run_due(&s_core, cnet_pal_now_ms());
    TEST_ASSERT_EQUAL_INT(1, count);
    TEST_ASSERT_EQUAL_UINT32(50u, cnet_timer_next_ms(&s_core, 50u));

    /* Jump 250ms ahead (>5 periods late): runs once and re-arms to now+50 */
    cnet_pal_sim_advance(250u);
    cnet_timer_run_due(&s_core, cnet_pal_now_ms());
    TEST_ASSERT_EQUAL_INT(2, count);
    TEST_ASSERT_EQUAL_UINT32(50u, cnet_timer_next_ms(&s_core, 300u));
}

typedef struct cancel_ctx {
    cnet_core *c;
    uint32_t   self_id;
    uint32_t   other_id;
    int        self_fired;
    int        other_fired;
} cancel_ctx;

static void cancel_other_cb(void *u)
{
    cancel_ctx *cc = (cancel_ctx *)u;
    cc->self_fired++;
    cnet_timer_cancel(cc->c, cc->other_id);
    cnet_timer_cancel(cc->c, cc->self_id);
}

static void victim_cb(void *u)
{
    cancel_ctx *cc = (cancel_ctx *)u;
    cc->other_fired++;
}

static void test_timer_cancel_inside_callback(void)
{
    cancel_ctx cc = {&s_core, 0, 0, 0, 0};
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_timer_start(&s_core, 10u, true, cancel_other_cb, &cc, &cc.self_id));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_timer_start(&s_core, 20u, false, victim_cb, &cc, &cc.other_id));

    cnet_pal_sim_advance(25u);
    cnet_timer_run_due(&s_core, cnet_pal_now_ms());
    TEST_ASSERT_EQUAL_INT(1, cc.self_fired);
    TEST_ASSERT_EQUAL_INT(0, cc.other_fired);
    TEST_ASSERT_EQUAL_UINT32(UINT32_MAX, cnet_timer_next_ms(&s_core, 25u));
}

static void test_timer_wraparound_at_fffffff00(void)
{
    cnet_pal_sim_advance(0xFFFFFF00u);
    int c1 = 0, c2 = 0;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_timer_start(&s_core, 0x80u, false, inc_cb, &c1, NULL));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_timer_start(&s_core, 0x180u, false, inc_cb, &c2, NULL));

    TEST_ASSERT_EQUAL_UINT32(0x80u, cnet_timer_next_ms(&s_core, cnet_pal_now_ms()));

    cnet_pal_sim_advance(0x90u); /* now = 0xFFFFFF90 */
    cnet_timer_run_due(&s_core, cnet_pal_now_ms());
    TEST_ASSERT_EQUAL_INT(1, c1);
    TEST_ASSERT_EQUAL_INT(0, c2);

    cnet_pal_sim_advance(0x100u); /* now = 0x00000090 (wrapped!) */
    cnet_timer_run_due(&s_core, cnet_pal_now_ms());
    TEST_ASSERT_EQUAL_INT(1, c1);
    TEST_ASSERT_EQUAL_INT(1, c2);
}

static void test_timer_full_table(void)
{
    int dummy = 0;
    uint32_t ids[CNET_MAX_TIMERS];
    for (size_t i = 0; i < CNET_MAX_TIMERS; i++) {
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_timer_start(&s_core, 100u, false, inc_cb, &dummy, &ids[i]));
        TEST_ASSERT_NOT_EQUAL(0u, ids[i]);
    }
    TEST_ASSERT_EQUAL_INT(CNET_E_FULL, cnet_timer_start(&s_core, 100u, false, inc_cb, &dummy, NULL));

    cnet_timer_cancel(&s_core, ids[0]);
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_timer_start(&s_core, 100u, false, inc_cb, &dummy, &ids[0]));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_timer_ordering);
    RUN_TEST(test_timer_periodic_and_late_catchup);
    RUN_TEST(test_timer_cancel_inside_callback);
    RUN_TEST(test_timer_wraparound_at_fffffff00);
    RUN_TEST(test_timer_full_table);
    return UNITY_END();
}
