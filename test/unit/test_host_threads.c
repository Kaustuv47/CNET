#include "unity.h"
#include "cnet/cnet_core.h"

#include <string.h>

void setUp(void) {}
void tearDown(void) {}

typedef struct stop_ctx {
    cnet_core       *core;
    const cnet_host *host;
    cnet_ctx        *pctx;
    int              ran_on_core;
} stop_ctx;

static void on_core_fn(void *u)
{
    stop_ctx *sc = (stop_ctx *)u;
    sc->ran_on_core = 1;
}

static void second_thread_fn(void *u)
{
    stop_ctx *sc = (stop_ctx *)u;
    sc->host->log(CNET_LOG_DEBUG, "test", "from second thread at %u", (unsigned)sc->host->now_ms());
    (void)sc->host->now_us();
    (void)sc->host->cfg_get(sc->pctx, "missing.key");
    TEST_ASSERT_EQUAL_INT(CNET_OK, sc->host->run_on_core(sc->pctx, on_core_fn, sc));
    cnet_core_stop(sc->core);
}

static cnet_ctx *s_pctx = NULL;
static cnet_status p_init(cnet_ctx *ctx, const cnet_host *host, void **st)
{
    (void)host;
    (void)st;
    s_pctx = ctx;
    return CNET_OK;
}

static void test_run_stop_and_host_from_second_thread(void)
{
    static const cnet_plugin p = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_APP, "tplug", "1.0", p_init, NULL, NULL, NULL};
    const cnet_plugin *tbl[] = {&p, NULL};

    s_pctx = NULL;
    cnet_core core;
    cnet_config cfg = {0};
    cfg.auth_mode = CNET_AUTH_NONE;
    cfg.static_app_plugins = tbl;

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&core, &cfg));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&core));
    TEST_ASSERT_NOT_NULL(s_pctx);

    stop_ctx sc = {&core, &core.host_app, s_pctx, 0};
    cnet_task *th = NULL;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_pal_task_create("stopper", second_thread_fn, &sc, 65536u, 0, &th));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_run(&core));
    cnet_pal_task_join(th);

    TEST_ASSERT_EQUAL_INT(1, sc.ran_on_core);
    cnet_core_deinit(&core);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_run_stop_and_host_from_second_thread);
    return UNITY_END();
}
