#include "unity.h"
#include "cnet/cnet_core.h"
#include "cnet_pal_sim.h"
#include "testfix.h"

#include <string.h>

void setUp(void)
{
    cnet_pal_sim_reset();
}

void tearDown(void) {}

static const char *cfg_esp32(void *u, const char *k)
{
    (void)u;
    if (strcmp(k, "testfix.set") == 0) {
        return "esp32";
    }
    return NULL;
}

static const char *cfg_mac(void *u, const char *k)
{
    (void)u;
    if (strcmp(k, "testfix.set") == 0) {
        return "mac";
    }
    return NULL;
}

/* ---- start order spy + quarantine ---- */
static char s_order[16];
static int  s_order_len = 0;

static cnet_status spy1_init(cnet_ctx *ctx, const cnet_host *h, void **st)
{
    (void)ctx;
    (void)h;
    (void)st;
    s_order[s_order_len++] = '1';
    return CNET_OK;
}
static cnet_status spy1_start(void *st)
{
    (void)st;
    s_order[s_order_len++] = 'A';
    return CNET_OK;
}
static void spy1_stop(void *st)
{
    (void)st;
    s_order[s_order_len++] = 'x';
}

static cnet_status spy2_init(cnet_ctx *ctx, const cnet_host *h, void **st)
{
    (void)ctx;
    (void)h;
    (void)st;
    s_order[s_order_len++] = '2';
    return CNET_OK;
}
static cnet_status spy2_start(void *st)
{
    (void)st;
    s_order[s_order_len++] = 'B';
    return CNET_OK;
}
static void spy2_stop(void *st)
{
    (void)st;
    s_order[s_order_len++] = 'y';
}

static cnet_status bad_op(cnet_ctx *c, void *u, const cnet_call *call, cnet_args *a, cnet_reply *r)
{
    (void)c;
    (void)u;
    (void)call;
    (void)a;
    (void)r;
    return CNET_OK;
}
static const cnet_op s_quarantine_ops[] = {{1, "op", "", "", 0, bad_op}};
static const cnet_ability s_quarantine_abil = {"cnet.quarantined", {1, 0, 0, 0}, "Quarantined test capability", s_quarantine_ops, 1, NULL, 0, NULL, 0};

static cnet_status fail_init(cnet_ctx *ctx, const cnet_host *h, void **st)
{
    (void)st;
    (void)h->ability_register(ctx, &s_quarantine_abil, NULL, NULL);
    return CNET_E_IO;
}

static cnet_status link_spy_open(cnet_link *l, void *u)
{
    (void)l;
    (void)u;
    s_order[s_order_len++] = 'L';
    return CNET_OK;
}
static cnet_status link_spy_connect(cnet_link *l, void *u, const cnet_addr *p)
{
    (void)l;
    (void)u;
    (void)p;
    return CNET_OK;
}
static size_t link_spy_writable(void *c) { (void)c; return CNET_MAX_FRAME; }
static cnet_status link_spy_send(void *c, const uint8_t *d, size_t n)
{
    (void)c;
    (void)d;
    (void)n;
    return CNET_OK;
}
static void link_spy_disc(void *c) { (void)c; }

static const cnet_link_ops s_link_spy_ops = {
    sizeof(cnet_link_ops), "spy",
    {.base_pref = 200u, .flags = CNET_LINKF_RELIABLE_ORDERED, .probe_ms = 500u, .dead_ms = 1500u, .setup_ms = 3000u},
    link_spy_open, NULL, link_spy_connect, link_spy_writable, link_spy_send, link_spy_disc, NULL
};

static cnet_status spy_link_init(cnet_ctx *ctx, const cnet_host *h, void **st)
{
    (void)st;
    return h->link_register(ctx, &s_link_spy_ops, NULL, NULL);
}

static void test_start_order_and_quarantine(void)
{
    memset(s_order, 0, sizeof(s_order));
    s_order_len = 0;

    static const cnet_plugin p_spy1 = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_APP, "spy1", "1.0", spy1_init, spy1_start, spy1_stop, NULL};
    static const cnet_plugin p_fail = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_APP, "fail", "1.0", fail_init, NULL, NULL, NULL};
    static const cnet_plugin p_bad_abi = {99u, sizeof(cnet_plugin), CNET_PLUGIN_KIND_APP, "badabi", "1.0", spy1_init, NULL, NULL, NULL};
    static const cnet_plugin p_spy2 = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_APP, "spy2", "1.0", spy2_init, spy2_start, spy2_stop, NULL};
    static const cnet_plugin p_link = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_COM, "linkspy", "1.0", spy_link_init, NULL, NULL, NULL};

    const cnet_plugin *com_tbl[] = {&p_link, NULL};
    const cnet_plugin *app_tbl[] = {&p_spy1, &p_fail, &p_bad_abi, &p_spy2, NULL};

    cnet_core core;
    cnet_config cfg = {0};
    cfg.auth_mode = CNET_AUTH_NONE;
    cfg.static_com_plugins = com_tbl;
    cfg.static_app_plugins = app_tbl;

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&core, &cfg));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&core));
    /* All inits ('1','2'), then all starts ('A','B'), then link.open ('L') */
    TEST_ASSERT_EQUAL_STRING("12ABL", s_order);
    TEST_ASSERT_NULL(cnet_abil_by_name(&core.abil, "cnet.quarantined"));
    TEST_ASSERT_EQUAL_INT(CNET_E_TIMEOUT, cnet_core_step(&core, 0u));

    cnet_core_deinit(&core);
    /* Reverse stop order: y then x */
    TEST_ASSERT_EQUAL_STRING("12ABLyx", s_order);
}

static void test_testfix_freeze_aids(void)
{
    const cnet_plugin *tbl[] = {cnet_app_plugin_entry_testfix(), NULL};
    cnet_core core;
    cnet_config cfg = {0};
    cfg.auth_mode = CNET_AUTH_NONE;
    cfg.static_app_plugins = tbl;
    cfg.cfg_get = cfg_esp32;

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&core, &cfg));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&core));
    TEST_ASSERT_EQUAL_UINT16(1, cnet_abil_by_name(&core.abil, "cnet.bluetooth")->aid);
    TEST_ASSERT_EQUAL_UINT16(2, cnet_abil_by_name(&core.abil, "cnet.gpio")->aid);
    TEST_ASSERT_EQUAL_UINT16(3, cnet_abil_by_name(&core.abil, "cnet.wifi")->aid);
    cnet_core_deinit(&core);

    cfg.cfg_get = cfg_mac;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&core, &cfg));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&core));
    TEST_ASSERT_EQUAL_UINT16(1, cnet_abil_by_name(&core.abil, "cnet.bluetooth")->aid);
    TEST_ASSERT_EQUAL_UINT16(2, cnet_abil_by_name(&core.abil, "cnet.fs")->aid);
    TEST_ASSERT_EQUAL_UINT16(3, cnet_abil_by_name(&core.abil, "cnet.wifi")->aid);
    cnet_core_deinit(&core);
}

static void test_queue_full_and_pool_accounting(void)
{
    cnet_core core;
    cnet_config cfg = {0};
    cfg.auth_mode = CNET_AUTH_NONE;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&core, &cfg));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&core));

    size_t avail_before = cnet_pool_available();
    cnet_link dummy_link = {&core, &s_link_spy_ops, NULL, 0, 0, true};
    int dummy_conn = 1;
    uint8_t byte = 0xAA;

    for (size_t i = 0; i < CNET_EVENT_QUEUE_DEPTH; i++) {
        cnet_status st = core.host_com.link_rx(&dummy_link, &dummy_conn, &byte, 1u);
        if (st == CNET_E_BUSY) {
            break;
        }
        TEST_ASSERT_EQUAL_INT(CNET_OK, st);
    }
    /* Next one must be E_BUSY (either pool or queue full) */
    TEST_ASSERT_EQUAL_INT(CNET_E_BUSY, core.host_com.link_rx(&dummy_link, &dummy_conn, &byte, 1u));
    /* n > CNET_BLK_SIZE -> E_INVAL */
    TEST_ASSERT_EQUAL_INT(CNET_E_INVAL, core.host_com.link_rx(&dummy_link, &dummy_conn, &byte, CNET_BLK_SIZE + 1u));

    cnet_core_deinit(&core);
    TEST_ASSERT_EQUAL_size_t(avail_before, cnet_pool_available());
}

/* ---- backoff + tie-break ---- */
static uint32_t s_connect_times[16];
static int      s_connect_count = 0;

static cnet_status bk_open(cnet_link *l, void *u) { (void)l; (void)u; return CNET_OK; }
static cnet_status bk_connect(cnet_link *l, void *u, const cnet_addr *p)
{
    (void)l;
    (void)u;
    (void)p;
    if (s_connect_count < 16) {
        s_connect_times[s_connect_count++] = cnet_pal_now_ms();
    }
    return CNET_E_BUSY;
}
static const cnet_link_ops s_bk_ops = {
    sizeof(cnet_link_ops), "bk",
    {.base_pref = 200u, .flags = CNET_LINKF_RELIABLE_ORDERED, .probe_ms = 500u, .dead_ms = 1500u, .setup_ms = 3000u},
    bk_open, NULL, bk_connect, link_spy_writable, link_spy_send, link_spy_disc, NULL
};
static cnet_status bk_init(cnet_ctx *ctx, const cnet_host *h, void **st)
{
    (void)st;
    return h->link_register(ctx, &s_bk_ops, NULL, NULL);
}

static void test_known_backoff_and_tiebreak(void)
{
    static const cnet_plugin p_bk = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_COM, "bk", "1.0", bk_init, NULL, NULL, NULL};
    const cnet_plugin *tbl[] = {&p_bk, NULL};

    cnet_core core;
    cnet_config cfg = {0};
    cfg.auth_mode = CNET_AUTH_NONE;
    cfg.static_com_plugins = tbl;
    memset(cfg.node_id, 0x50, CNET_NODE_ID_LEN);

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&core, &cfg));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&core));

    s_connect_count = 0;
    /* Peer with SMALLER node_id -> we must NOT initiate */
    cnet_addr smaller = {0};
    smaller.kind = 1;
    smaller.len = 6;
    smaller.bytes[0] = 1;
    smaller.has_node_id = true;
    memset(smaller.node_id, 0x10, CNET_NODE_ID_LEN);
    core.host_com.link_peer_found(&core.links[0], &smaller);

    /* Peer with SAME node_id -> ignored */
    cnet_addr self_a = smaller;
    self_a.bytes[0] = 2;
    memset(self_a.node_id, 0x50, CNET_NODE_ID_LEN);
    core.host_com.link_peer_found(&core.links[0], &self_a);

    /* Peer with LARGER node_id -> we initiate with backoff 1s, 2s, 4s, 8s, 16s, 30s, 30s */
    cnet_addr larger = smaller;
    larger.bytes[0] = 3;
    memset(larger.node_id, 0x90, CNET_NODE_ID_LEN);
    core.host_com.link_peer_found(&core.links[0], &larger);

    /* Advance 100s in 50ms steps */
    for (int step = 0; step < 2000; step++) {
        (void)cnet_core_step(&core, 0u);
        cnet_pal_sim_advance(50u);
    }

    TEST_ASSERT_TRUE(s_connect_count >= 7);
    /* v5 disconnected backoff (no ACTIVE): 250ms, 500ms, 1000ms, 1000ms... +/- 25% jitter (+50ms tick) */
    TEST_ASSERT_UINT32_WITHIN(150u, 250u, s_connect_times[1] - s_connect_times[0]);
    TEST_ASSERT_UINT32_WITHIN(200u, 500u, s_connect_times[2] - s_connect_times[1]);
    TEST_ASSERT_UINT32_WITHIN(320u, 1000u, s_connect_times[3] - s_connect_times[2]);
    TEST_ASSERT_UINT32_WITHIN(320u, 1000u, s_connect_times[4] - s_connect_times[3]);
    TEST_ASSERT_UINT32_WITHIN(320u, 1000u, s_connect_times[5] - s_connect_times[4]);
    TEST_ASSERT_UINT32_WITHIN(320u, 1000u, s_connect_times[6] - s_connect_times[5]);

    cnet_core_deinit(&core);
}

static void test_known_pinned_survives_mdns_and_lost(void)
{
    static const cnet_plugin p_bk = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_COM, "bk", "1.0", bk_init, NULL, NULL, NULL};
    const cnet_plugin *tbl[] = {&p_bk, NULL};

    cnet_core core;
    cnet_config cfg = {0};
    cfg.auth_mode = CNET_AUTH_NONE;
    cfg.static_com_plugins = tbl;
    memset(cfg.node_id, 0x50, CNET_NODE_ID_LEN);

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&core, &cfg));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&core));

    s_connect_count = 0;
    cnet_addr static_peer = {0};
    static_peer.kind = 1;
    static_peer.len = 6;
    static_peer.bytes[0] = 192;
    static_peer.bytes[1] = 168;
    static_peer.bytes[2] = 1;
    static_peer.bytes[3] = 6;
    static_peer.has_node_id = false;
    core.host_com.link_peer_found(&core.links[0], &static_peer);
    (void)cnet_core_step(&core, 0u);
    cnet_pal_sim_advance(50u);
    (void)cnet_core_step(&core, 0u);
    TEST_ASSERT_EQUAL_INT(1, s_connect_count);

    /* Same IP:port discovered via mDNS with smaller node_id, then lost via mDNS expiry */
    cnet_addr mdns_peer = static_peer;
    mdns_peer.has_node_id = true;
    memset(mdns_peer.node_id, 0x10, CNET_NODE_ID_LEN);
    core.host_com.link_peer_found(&core.links[0], &mdns_peer);
    (void)cnet_core_step(&core, 0u);
    core.host_com.link_peer_lost(&core.links[0], &mdns_peer);
    (void)cnet_core_step(&core, 0u);

    for (int step = 0; step < 100; step++) {
        (void)cnet_core_step(&core, 0u);
        cnet_pal_sim_advance(50u);
    }
    TEST_ASSERT_TRUE(s_connect_count >= 3);

    cnet_core_deinit(&core);
}

static void test_inbound_ephemeral_cands_never_wedge_table(void)
{
    static const cnet_plugin p_bk = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_COM, "bk", "1.0", bk_init, NULL, NULL, NULL};
    const cnet_plugin *tbl[] = {&p_bk, NULL};

    cnet_core core;
    cnet_config cfg = {0};
    cfg.auth_mode = CNET_AUTH_NONE;
    cfg.static_com_plugins = tbl;
    memset(cfg.node_id, 0x50, CNET_NODE_ID_LEN);

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&core, &cfg));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&core));

    s_connect_count = 0;

    /* One real static pinned peer should survive heavy inbound ephemeral churn. */
    cnet_addr static_peer = {0};
    static_peer.kind = 1;
    static_peer.len = 6;
    static_peer.bytes[0] = 192;
    static_peer.bytes[1] = 168;
    static_peer.bytes[2] = 1;
    static_peer.bytes[3] = 99;
    static_peer.bytes[4] = 0x1c;
    static_peer.bytes[5] = 0xfc;
    static_peer.has_node_id = false;
    core.host_com.link_peer_found(&core.links[0], &static_peer);
    (void)cnet_core_step(&core, 0u);
    int base_dials = s_connect_count;

    /* Simulate CNET_MAX_CANDS + 10 completed inbound TCP sockets on distinct ephemeral ports. */
    for (size_t i = 0u; i < (size_t)CNET_MAX_CANDS + 10u; i++) {
        cnet_addr eph = {0};
        eph.kind = 1;
        eph.len = 6;
        eph.bytes[0] = 192;
        eph.bytes[1] = 168;
        eph.bytes[2] = 1;
        eph.bytes[3] = 5;
        uint16_t port = (uint16_t)(50000u + i);
        eph.bytes[4] = (uint8_t)(port >> 8);
        eph.bytes[5] = (uint8_t)(port & 0xFFu);
        eph.has_node_id = false;

        void *conn = (void *)(uintptr_t)(i + 1u);
        TEST_ASSERT_EQUAL_INT(CNET_OK, core.host_com.link_conn_up(&core.links[0], conn, false, &eph));
        (void)cnet_core_step(&core, 0u);

        cnet_route_cand *cd = cnet_cand_find_for_conn(&core, &core.links[0], &eph);
        TEST_ASSERT_NOT_NULL(cd);
        TEST_ASSERT_FALSE(cd->pinned);
        TEST_ASSERT_FALSE(cd->auto_dial);
        cd->proven = true; /* emulate completed handshake */

        core.host_com.link_conn_down(&core.links[0], conn, CNET_E_PEERLOST);
        (void)cnet_core_step(&core, 0u);
        cnet_pal_sim_advance(10u);
    }

    /* Static pinned peer must still be present and pinned. */
    cnet_route_cand *sp = cnet_cand_find_for_conn(&core, &core.links[0], &static_peer);
    TEST_ASSERT_NOT_NULL(sp);
    TEST_ASSERT_TRUE(sp->pinned);

    /* A brand-new mDNS peer (node_id > ours) must still allocate and trigger outbound dial. */
    cnet_addr mdns_peer = {0};
    mdns_peer.kind = 1;
    mdns_peer.len = 6;
    mdns_peer.bytes[0] = 192;
    mdns_peer.bytes[1] = 168;
    mdns_peer.bytes[2] = 1;
    mdns_peer.bytes[3] = 5;
    mdns_peer.bytes[4] = 0xfc;
    mdns_peer.bytes[5] = 0x99;
    mdns_peer.has_node_id = true;
    memset(mdns_peer.node_id, 0x90, CNET_NODE_ID_LEN);

    int before_mdns = s_connect_count;
    core.host_com.link_peer_found(&core.links[0], &mdns_peer);
    for (int step = 0; step < 20 && s_connect_count == before_mdns; step++) {
        cnet_pal_sim_advance(50u);
        (void)cnet_core_step(&core, 0u);
    }
    TEST_ASSERT_NOT_NULL(cnet_cand_find_for_conn(&core, &core.links[0], &mdns_peer));
    TEST_ASSERT_TRUE(base_dials >= 0);
    TEST_ASSERT_TRUE(s_connect_count > before_mdns);

    cnet_core_deinit(&core);
}

/* ---- ABI v6 com/app isolation tests ---- */
static int s_wrong_kind_init_calls = 0;
static int s_com_order_ok = 0;
static cnet_status s_app_link_reg_st = CNET_OK;
static cnet_status s_com_gpio_st = CNET_OK;
static cnet_status s_com_wifi2_st = CNET_OK;
static cnet_status s_com_custom_st = CNET_OK;
static cnet_status s_com_wifi_st = CNET_E_INVAL;
static cnet_status s_com_wifi_sub_st = CNET_E_INVAL;
static bool s_com_started = false;

static cnet_status dummy_op_fn(cnet_ctx *ctx, void *user, const cnet_call *call,
                               cnet_args *args, cnet_reply *reply)
{
    (void)ctx; (void)user; (void)call; (void)args; (void)reply;
    return CNET_OK;
}

static cnet_status wrong_kind_init(cnet_ctx *ctx, const cnet_host *h, void **st)
{
    (void)ctx; (void)h; (void)st;
    s_wrong_kind_init_calls++;
    return CNET_OK;
}

static cnet_status app_tries_link_init(cnet_ctx *ctx, const cnet_host *h, void **st)
{
    (void)st;
    s_app_link_reg_st = h->link_register(ctx, &s_link_spy_ops, NULL, NULL);
    if (s_com_started) {
        s_com_order_ok = 1;
    }
    return CNET_OK;
}

static cnet_status com_no_link_init(cnet_ctx *ctx, const cnet_host *h, void **st)
{
    (void)st;
    static const cnet_op op = {1u, "ping", "", "", 0u, dummy_op_fn};
    static const cnet_ability ab = {"cnet.nolink", {1u, 0u, 0u, 0u}, "No link test ability", &op, 1u, NULL, 0u, NULL, 0u};
    return h->ability_register(ctx, &ab, NULL, NULL);
}

static cnet_status com_wifi_policy_init(cnet_ctx *ctx, const cnet_host *h, void **st)
{
    (void)st;
    static const cnet_op op = {1u, "ping", "", "", 0u, dummy_op_fn};
    static const cnet_ability ab_gpio = {"cnet.gpio", {1u, 0u, 0u, 0u}, "Forbidden gpio ability", &op, 1u, NULL, 0u, NULL, 0u};
    static const cnet_ability ab_w2 = {"cnet.wifi2", {1u, 0u, 0u, 0u}, "Forbidden prefix spoof", &op, 1u, NULL, 0u, NULL, 0u};
    static const cnet_ability ab_cust = {"custom.wifi", {1u, 0u, 0u, 0u}, "Forbidden namespace", &op, 1u, NULL, 0u, NULL, 0u};
    static const cnet_ability ab_wifi = {"cnet.wifi", {1u, 0u, 0u, 0u}, "Allowed own ability", &op, 1u, NULL, 0u, NULL, 0u};
    static const cnet_ability ab_sub = {"cnet.wifi.ap", {1u, 0u, 0u, 0u}, "Allowed sub-ability", &op, 1u, NULL, 0u, NULL, 0u};

    s_com_gpio_st = h->ability_register(ctx, &ab_gpio, NULL, NULL);
    s_com_wifi2_st = h->ability_register(ctx, &ab_w2, NULL, NULL);
    s_com_custom_st = h->ability_register(ctx, &ab_cust, NULL, NULL);
    s_com_wifi_st = h->ability_register(ctx, &ab_wifi, NULL, NULL);
    s_com_wifi_sub_st = h->ability_register(ctx, &ab_sub, NULL, NULL);
    return h->link_register(ctx, &s_link_spy_ops, NULL, NULL);
}

static cnet_status com_wifi_policy_start(void *st)
{
    (void)st;
    s_com_started = true;
    return CNET_OK;
}

static cnet_status noop_app_init(cnet_ctx *ctx, const cnet_host *h, void **st)
{
    (void)ctx; (void)h; (void)st;
    return CNET_OK;
}

static void test_com_app_isolation_and_policies(void)
{
    s_wrong_kind_init_calls = 0;
    s_com_order_ok = 0;
    s_app_link_reg_st = CNET_OK;
    s_com_gpio_st = CNET_OK;
    s_com_wifi2_st = CNET_OK;
    s_com_custom_st = CNET_OK;
    s_com_wifi_st = CNET_E_INVAL;
    s_com_wifi_sub_st = CNET_E_INVAL;
    s_com_started = false;

    static const cnet_plugin p_app_wrong = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_APP, "appwrong", "1.0", wrong_kind_init, NULL, NULL, NULL};
    static const cnet_plugin p_com_wrong = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_COM, "comwrong", "1.0", wrong_kind_init, NULL, NULL, NULL};
    static const cnet_plugin p_com_nolink = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_COM, "nolink", "1.0", com_no_link_init, NULL, NULL, NULL};
    static const cnet_plugin p_com_wifi = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_COM, "wifi", "1.0", com_wifi_policy_init, com_wifi_policy_start, NULL, NULL};
    static const cnet_plugin p_app_link = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_APP, "applink", "1.0", app_tries_link_init, NULL, NULL, NULL};
    static const cnet_plugin p_app_fill1 = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_APP, "af1", "1.0", noop_app_init, NULL, NULL, NULL};
    static const cnet_plugin p_app_fill2 = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_APP, "af2", "1.0", noop_app_init, NULL, NULL, NULL};
    static const cnet_plugin p_app_fill3 = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_APP, "af3", "1.0", noop_app_init, NULL, NULL, NULL};
    static const cnet_plugin p_app_fill4 = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_APP, "af4", "1.0", noop_app_init, NULL, NULL, NULL};
    static const cnet_plugin p_app_fill5 = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_APP, "af5", "1.0", noop_app_init, NULL, NULL, NULL};

    const cnet_plugin *com_tbl[] = {&p_app_wrong, &p_com_nolink, &p_com_wifi, NULL};
    const cnet_plugin *app_tbl[] = {&p_com_wrong, &p_app_link, &p_app_fill1, &p_app_fill2, &p_app_fill3, &p_app_fill4, &p_app_fill5, NULL};

    cnet_core core;
    cnet_config cfg = {0};
    cfg.auth_mode = CNET_AUTH_NONE;
    cfg.static_com_plugins = com_tbl;
    cfg.static_app_plugins = app_tbl;

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&core, &cfg));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&core));

    /* Misplaced plugins never had init() invoked */
    TEST_ASSERT_EQUAL_INT(0, s_wrong_kind_init_calls);
    /* com plugin loaded & started before app plugin */
    TEST_ASSERT_EQUAL_INT(1, s_com_order_ok);
    /* app plugin denied link_register() */
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, s_app_link_reg_st);
    /* com plugin allowed only cnet.<name> and cnet.<name>.* */
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, s_com_gpio_st);
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, s_com_wifi2_st);
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, s_com_custom_st);
    TEST_ASSERT_EQUAL_INT(CNET_OK, s_com_wifi_st);
    TEST_ASSERT_EQUAL_INT(CNET_OK, s_com_wifi_sub_st);
    /* com plugin with 0 links was rejected and its ability rolled back */
    TEST_ASSERT_NULL(cnet_abil_by_name(&core.abil, "cnet.nolink"));
    TEST_ASSERT_NULL(cnet_abil_by_name(&core.abil, "cnet.gpio"));
    TEST_ASSERT_NOT_NULL(cnet_abil_by_name(&core.abil, "cnet.wifi"));
    TEST_ASSERT_NOT_NULL(cnet_abil_by_name(&core.abil, "cnet.wifi.ap"));

    cnet_core_deinit(&core);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_start_order_and_quarantine);
    RUN_TEST(test_testfix_freeze_aids);
    RUN_TEST(test_queue_full_and_pool_accounting);
    RUN_TEST(test_known_backoff_and_tiebreak);
    RUN_TEST(test_known_pinned_survives_mdns_and_lost);
    RUN_TEST(test_inbound_ephemeral_cands_never_wedge_table);
    RUN_TEST(test_com_app_isolation_and_policies);
    return UNITY_END();
}
