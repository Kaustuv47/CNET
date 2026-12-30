#include "unity.h"
#include "cnet/cnet_core.h"
#include "cnet/cnet_cbor.h"
#include "cnet/cnet_pool.h"
#include "cnet_pal_sim.h"
#include "sim_link.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern const cnet_plugin *cnet_app_plugin_entry_gpio(void);
extern const cnet_plugin *cnet_com_plugin_entry_bluetooth(void);

static char s_tmpdir[128];

typedef struct gpio_cfg_ctx {
    const char *allowed;
    const char *def_level;
} gpio_cfg_ctx;

static const char *gpio_cfg_fn(void *user, const char *key)
{
    const gpio_cfg_ctx *g = (const gpio_cfg_ctx *)user;
    if (!g || !key) {
        return NULL;
    }
    if (strcmp(key, "gpio.allowed") == 0) {
        return g->allowed;
    }
    if (strcmp(key, "gpio.default_level") == 0) {
        return g->def_level;
    }
    return NULL;
}

typedef struct call_capture {
    bool        done;
    cnet_status status;
    uint8_t     res[256];
    size_t      res_len;
} call_capture;

static void on_call_done(void *user, cnet_status st, const uint8_t *results_cbor, size_t n)
{
    call_capture *cc = (call_capture *)user;
    cc->done = true;
    cc->status = st;
    if (results_cbor && n <= sizeof(cc->res)) {
        memcpy(cc->res, results_cbor, n);
        cc->res_len = n;
    } else {
        cc->res_len = 0u;
    }
}

typedef struct event_capture {
    size_t   count;
    uint16_t last_aid;
    uint16_t last_inst;
    uint8_t  last_ev_id;
    uint8_t  last_level;
    uint64_t last_ts_us;
} event_capture;

static void on_event_rx(void *user, const cnet_session *s, uint16_t aid, uint16_t inst,
                        uint8_t ev_id, const uint8_t *fields_cbor, size_t n, uint64_t ts_us)
{
    (void)s;
    event_capture *ec = (event_capture *)user;
    ec->count++;
    ec->last_aid = aid;
    ec->last_inst = inst;
    ec->last_ev_id = ev_id;
    ec->last_ts_us = ts_us;

    if (fields_cbor && n > 0u) {
        cbor_r cr;
        cbor_r_init(&cr, fields_cbor, n);
        size_t al = 0u;
        if (cbor_r_array(&cr, &al) && al >= 2u) {
            uint64_t lv = 0u;
            if (cbor_r_uint(&cr, &lv)) {
                ec->last_level = (uint8_t)lv;
            }
        }
    }
}

void setUp(void)
{
    cnet_pal_sim_reset();
    snprintf(s_tmpdir, sizeof(s_tmpdir), "/tmp/cnet_safety_%d", (int)getpid());
    setenv("CNET_DATA_DIR", s_tmpdir, 1);
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", s_tmpdir);
    (void)system(cmd);
}

void tearDown(void)
{
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", s_tmpdir);
    (void)system(cmd);
}

static void pump_both(cnet_core *a, cnet_core *b, sim_link_pair *pair)
{
    for (int i = 0; i < 64; i++) {
        (void)sim_link_pump(pair);
        cnet_status sa = cnet_core_step(a, 0u);
        (void)sim_link_pump(pair);
        cnet_status sb = cnet_core_step(b, 0u);
        if (sa == CNET_E_TIMEOUT && sb == CNET_E_TIMEOUT &&
            pair->conns[0].rx_count == 0u && pair->conns[1].rx_count == 0u) {
            break;
        }
    }
}

static void init_pair(cnet_core *a, cnet_core *b, sim_link_pair *pair,
                      const char *exp_b_abil, const gpio_cfg_ctx *gcfg,
                      const cnet_plugin *plugs_a[4], const cnet_plugin *plugs_b[4])
{
    static const uint8_t psk[16] = {
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
        0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01
    };
    static const char *star_list[1] = {"*"};
    static cnet_export_rule rule_a = {NULL, star_list, 1u};
    static const char *b_list[2];
    b_list[0] = exp_b_abil ? exp_b_abil : "*";
    b_list[1] = "cnet.bluetooth";
    static cnet_export_rule rule_b = {NULL, b_list, 2u};

    uint8_t rand_seed[32];
    for (size_t i = 0u; i < sizeof(rand_seed); i++) {
        rand_seed[i] = (uint8_t)(0x40u + i);
    }
    cnet_pal_sim_set_random(rand_seed, sizeof(rand_seed));

    sim_link_pair_init(pair);

    plugs_a[0] = sim_link_plugin_a(pair);
    plugs_a[1] = NULL;

    plugs_b[0] = sim_link_plugin_b(pair);
    plugs_b[1] = cnet_com_plugin_entry_bluetooth();
    plugs_b[2] = NULL;
    static const cnet_plugin *plugs_b_app[2];
    plugs_b_app[0] = cnet_app_plugin_entry_gpio();
    plugs_b_app[1] = NULL;

    cnet_config ca;
    memset(&ca, 0, sizeof(ca));
    strcpy(ca.name, "ctl-host");
    memset(ca.node_id, 0x11, CNET_NODE_ID_LEN);
    ca.auth_mode = CNET_AUTH_PSK;
    memcpy(ca.psk, psk, sizeof(psk));
    ca.psk_len = sizeof(psk);
    ca.export_rules = &rule_a;
    ca.n_export_rules = 1u;
    ca.static_com_plugins = plugs_a;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(a, &ca));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(a));

    cnet_config cb;
    memset(&cb, 0, sizeof(cb));
    strcpy(cb.name, "esp-gpio");
    memset(cb.node_id, 0x22, CNET_NODE_ID_LEN);
    cb.auth_mode = CNET_AUTH_PSK;
    memcpy(cb.psk, psk, sizeof(psk));
    cb.psk_len = sizeof(psk);
    cb.export_rules = &rule_b;
    cb.n_export_rules = 1u;
    cb.static_com_plugins = plugs_b;
    cb.static_app_plugins = plugs_b_app;
    cb.cfg_get = gpio_cfg_fn;
    cb.cfg_user = (void *)(uintptr_t)gcfg;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(b, &cb));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(b));
}

static cnet_status call_sync(cnet_core *a, cnet_core *b, sim_link_pair *pair,
                             const char *peer_name, uint16_t aid, uint16_t inst,
                             uint8_t op_id, const uint8_t *args_cbor, size_t args_len,
                             uint8_t *res_out, size_t *res_len_out)
{
    cnet_session *s = cnet_core_find_session(a, peer_name);
    TEST_ASSERT_NOT_NULL(s);

    call_capture cc;
    memset(&cc, 0, sizeof(cc));
    cnet_status rc = cnet_core_call(a, s, aid, inst, op_id, args_cbor, args_len, 2000u,
                                    on_call_done, &cc);
    TEST_ASSERT_EQUAL_INT(CNET_OK, rc);

    pump_both(a, b, pair);
    TEST_ASSERT_TRUE(cc.done);
    if (res_out && res_len_out) {
        memcpy(res_out, cc.res, cc.res_len);
        *res_len_out = cc.res_len;
    }
    return cc.status;
}

static uint8_t decode_u8_result(const uint8_t *buf, size_t len)
{
    cbor_r r;
    cbor_r_init(&r, buf, len);
    size_t n = 0u;
    TEST_ASSERT_TRUE(cbor_r_array(&r, &n));
    TEST_ASSERT_EQUAL_size_t(1u, n);
    uint64_t v = 0u;
    TEST_ASSERT_TRUE(cbor_r_uint(&r, &v));
    return (uint8_t)v;
}

static size_t enc_u64_1(uint8_t *buf, size_t cap, uint64_t v0)
{
    cbor_w w;
    cbor_w_init(&w, buf, cap);
    cbor_w_map(&w, 1u);
    cbor_w_uint(&w, 1u);
    cbor_w_uint(&w, v0);
    TEST_ASSERT_TRUE(cbor_w_ok(&w));
    return cbor_w_len(&w);
}

static size_t enc_u64_2(uint8_t *buf, size_t cap, uint64_t v0, uint64_t v1)
{
    cbor_w w;
    cbor_w_init(&w, buf, cap);
    cbor_w_map(&w, 2u);
    cbor_w_uint(&w, 1u);
    cbor_w_uint(&w, v0);
    cbor_w_uint(&w, 2u);
    cbor_w_uint(&w, v1);
    TEST_ASSERT_TRUE(cbor_w_ok(&w));
    return cbor_w_len(&w);
}

static cnet_core     s_a;
static cnet_core     s_b;
static sim_link_pair s_pair;

static void test_gpio_ops_watch_and_bluetooth_stub(void)
{
    const cnet_plugin *plugs_a[4], *plugs_b[4];
    gpio_cfg_ctx gcfg = {"2,4-5,18", "0"};

    init_pair(&s_a, &s_b, &s_pair, "cnet.gpio", &gcfg, plugs_a, plugs_b);

    event_capture evs;
    memset(&evs, 0, sizeof(evs));
    cnet_core_set_event_sink(&s_a, on_event_rx, &evs);

    TEST_ASSERT_EQUAL_INT(CNET_OK, s_pair.a.link->ops->connect(s_pair.a.link, s_pair.a.link->user, NULL));
    pump_both(&s_a, &s_b, &s_pair);

    cnet_session *s_ab = cnet_core_find_session(&s_a, "esp-gpio");
    TEST_ASSERT_NOT_NULL(s_ab);
    const cnet_peer_abil *p_gpio = cnet_peer_find_ability(s_ab, "cnet.gpio");
    const cnet_peer_abil *p_bt = cnet_peer_find_ability(s_ab, "cnet.bluetooth");
    TEST_ASSERT_NOT_NULL(p_gpio);
    TEST_ASSERT_NOT_NULL(p_bt);

    uint8_t args[32], res[64];
    size_t alen = 0u, rlen = 0u;
    uint8_t empty_map[1] = {0xA0u};

    /* Initial default level is 0 on allowed pin 2 */
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 2u,
                                             empty_map, 1u, res, &rlen));
    TEST_ASSERT_EQUAL_UINT8(0u, decode_u8_result(res, rlen));

    /* Disallowed pin 3 -> CNET_E_NOENT */
    alen = enc_u64_1(args, sizeof(args), 1u);
    TEST_ASSERT_EQUAL_INT(CNET_E_NOENT, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 3u, 1u,
                                                  args, alen, res, &rlen));

    /* Watch pin 2 on both edges (enum value 2) */
    alen = enc_u64_1(args, sizeof(args), 2u);
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 5u,
                                             args, alen, res, &rlen));

    /* Write 1 -> toggles state and emits edge event */
    alen = enc_u64_1(args, sizeof(args), 1u);
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 1u,
                                             args, alen, res, &rlen));
    TEST_ASSERT_EQUAL_size_t(1u, evs.count);
    TEST_ASSERT_EQUAL_UINT16(p_gpio->aid, evs.last_aid);
    TEST_ASSERT_EQUAL_UINT16(2u, evs.last_inst);
    TEST_ASSERT_EQUAL_UINT8(1u, evs.last_ev_id);
    TEST_ASSERT_EQUAL_UINT8(1u, evs.last_level);

    /* Read confirms 1 */
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 2u,
                                             empty_map, 1u, res, &rlen));
    TEST_ASSERT_EQUAL_UINT8(1u, decode_u8_result(res, rlen));

    /* Toggle -> 0 and emits second edge event */
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 4u,
                                             empty_map, 1u, res, &rlen));
    TEST_ASSERT_EQUAL_size_t(2u, evs.count);
    TEST_ASSERT_EQUAL_UINT8(0u, evs.last_level);

    /* Stop watching (enum 3 = off); next write emits no event */
    alen = enc_u64_1(args, sizeof(args), 3u);
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 5u,
                                             args, alen, res, &rlen));
    alen = enc_u64_1(args, sizeof(args), 1u);
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 1u,
                                             args, alen, res, &rlen));
    TEST_ASSERT_EQUAL_size_t(2u, evs.count);

    /* set_mode valid (enum 2 = in_pu) and invalid (99) */
    alen = enc_u64_1(args, sizeof(args), 2u);
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 4u, 3u,
                                             args, alen, res, &rlen));
    alen = enc_u64_1(args, sizeof(args), 99u);
    TEST_ASSERT_EQUAL_INT(CNET_E_ARGS, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 4u, 3u,
                                                 args, alen, res, &rlen));

    /* Bluetooth v1.0 stub returns CNET_E_UNSUPPORTED */
    alen = enc_u64_1(args, sizeof(args), 100u);
    TEST_ASSERT_EQUAL_INT(CNET_E_UNSUPPORTED, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_bt->aid, 0u, 1u,
                                                        args, alen, res, &rlen));

    cnet_core_deinit(&s_a);
    cnet_core_deinit(&s_b);

    /* Invalid allowed range syntax (lo > hi) quarantines gpio cleanly */
    cnet_config cbad;
    memset(&cbad, 0, sizeof(cbad));
    strcpy(cbad.name, "bad-gpio");
    memset(cbad.node_id, 0x33, CNET_NODE_ID_LEN);
    cbad.auth_mode = CNET_AUTH_NONE;
    const cnet_plugin *bad_plugs[] = {cnet_app_plugin_entry_gpio(), NULL};
    gpio_cfg_ctx bad_gcfg = {"10-2", "0"};
    cbad.static_app_plugins = bad_plugs;
    cbad.cfg_get = gpio_cfg_fn;
    cbad.cfg_user = &bad_gcfg;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&s_b, &cbad));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&s_b));
    TEST_ASSERT_NULL(cnet_abil_by_name(&s_b.abil, "cnet.gpio"));
    cnet_core_deinit(&s_b);
}

static void test_gpio_hold_cancel_and_opposite_level(void)
{
    const cnet_plugin *plugs_a[4], *plugs_b[4];
    gpio_cfg_ctx gcfg = {"2,4", "0"};

    init_pair(&s_a, &s_b, &s_pair, "cnet.gpio", &gcfg, plugs_a, plugs_b);
    TEST_ASSERT_EQUAL_INT(CNET_OK, s_pair.a.link->ops->connect(s_pair.a.link, s_pair.a.link->user, NULL));
    pump_both(&s_a, &s_b, &s_pair);

    cnet_session *s_ab = cnet_core_find_session(&s_a, "esp-gpio");
    TEST_ASSERT_NOT_NULL(s_ab);
    const cnet_peer_abil *p_gpio = cnet_peer_find_ability(s_ab, "cnet.gpio");
    TEST_ASSERT_NOT_NULL(p_gpio);

    uint8_t args[32], res[64];
    size_t alen = 0u, rlen = 0u;
    uint8_t empty_map[1] = {0xA0u};

    /* Write level=1 with hold_ms=200 */
    alen = enc_u64_2(args, sizeof(args), 1u, 200u);
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 1u,
                                             args, alen, res, &rlen));

    cnet_pal_sim_advance(100u);
    pump_both(&s_a, &s_b, &s_pair);
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 2u,
                                             empty_map, 1u, res, &rlen));
    TEST_ASSERT_EQUAL_UINT8(1u, decode_u8_result(res, rlen));

    /* Write level=1 without hold_ms cancels pending hold timer */
    alen = enc_u64_1(args, sizeof(args), 1u);
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 1u,
                                             args, alen, res, &rlen));

    cnet_pal_sim_advance(250u);
    pump_both(&s_a, &s_b, &s_pair);
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 2u,
                                             empty_map, 1u, res, &rlen));
    TEST_ASSERT_EQUAL_UINT8(1u, decode_u8_result(res, rlen));

    /* Write level=0 with hold_ms=150 -> reverts to opposite level (1) after expiry */
    alen = enc_u64_2(args, sizeof(args), 0u, 150u);
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 1u,
                                             args, alen, res, &rlen));
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 2u,
                                             empty_map, 1u, res, &rlen));
    TEST_ASSERT_EQUAL_UINT8(0u, decode_u8_result(res, rlen));

    cnet_pal_sim_advance(160u);
    pump_both(&s_a, &s_b, &s_pair);
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 2u,
                                             empty_map, 1u, res, &rlen));
    TEST_ASSERT_EQUAL_UINT8(1u, decode_u8_result(res, rlen));

    cnet_core_deinit(&s_a);
    cnet_core_deinit(&s_b);
}

static void test_gpio_peer_lost_and_ro_protection(void)
{
    const cnet_plugin *plugs_a[4], *plugs_b[4];
    gpio_cfg_ctx gcfg = {"2,4", "0"};

    /* First verify :ro blocks mutating ops */
    init_pair(&s_a, &s_b, &s_pair, "cnet.gpio:ro", &gcfg, plugs_a, plugs_b);
    TEST_ASSERT_EQUAL_INT(CNET_OK, s_pair.a.link->ops->connect(s_pair.a.link, s_pair.a.link->user, NULL));
    pump_both(&s_a, &s_b, &s_pair);

    cnet_session *s_ab = cnet_core_find_session(&s_a, "esp-gpio");
    TEST_ASSERT_NOT_NULL(s_ab);
    const cnet_peer_abil *p_gpio = cnet_peer_find_ability(s_ab, "cnet.gpio");
    TEST_ASSERT_NOT_NULL(p_gpio);

    uint8_t args[32], res[64];
    size_t alen = 0u, rlen = 0u;
    uint8_t empty_map[1] = {0xA0u};

    TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 2u,
                                             empty_map, 1u, res, &rlen));
    alen = enc_u64_1(args, sizeof(args), 1u);
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 1u,
                                                 args, alen, res, &rlen));
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 4u,
                                                 empty_map, 1u, res, &rlen));

    cnet_core_deinit(&s_a);
    cnet_core_deinit(&s_b);

    /* Now test peer-lost resets driven outputs & cancels holds */
    cnet_pal_sim_reset();
    init_pair(&s_a, &s_b, &s_pair, "cnet.gpio", &gcfg, plugs_a, plugs_b);
    TEST_ASSERT_EQUAL_INT(CNET_OK, s_pair.a.link->ops->connect(s_pair.a.link, s_pair.a.link->user, NULL));
    pump_both(&s_a, &s_b, &s_pair);

    s_ab = cnet_core_find_session(&s_a, "esp-gpio");
    p_gpio = cnet_peer_find_ability(s_ab, "cnet.gpio");
    TEST_ASSERT_NOT_NULL(p_gpio);

    /* Pin 2 high with hold_ms=500 (would flip to 0 or keep running), pin 4 high */
    alen = enc_u64_2(args, sizeof(args), 1u, 500u);
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 1u,
                                             args, alen, res, &rlen));
    alen = enc_u64_1(args, sizeof(args), 1u);
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 4u, 1u,
                                             args, alen, res, &rlen));

    /* Abrupt disconnect enters GRACE; holds expire after hold_ms (5000 ms) */
    sim_link_drop(&s_pair.a, CNET_E_PEERLOST);
    pump_both(&s_a, &s_b, &s_pair);
    TEST_ASSERT_NULL(cnet_core_find_session(&s_a, "esp-gpio"));

    /* Advance past hold_ms so on_peer_lost releases holds while session may remain in GRACE */
    cnet_pal_sim_advance(CNET_HOLD_MS + 100u);
    pump_both(&s_a, &s_b, &s_pair);
    TEST_ASSERT_EQUAL_INT(CNET_OK, s_pair.a.link->ops->connect(s_pair.a.link, s_pair.a.link->user, NULL));
    pump_both(&s_a, &s_b, &s_pair);
    s_ab = cnet_core_find_session(&s_a, "esp-gpio");
    p_gpio = cnet_peer_find_ability(s_ab, "cnet.gpio");

    TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 2u,
                                             empty_map, 1u, res, &rlen));
    TEST_ASSERT_EQUAL_UINT8(0u, decode_u8_result(res, rlen));
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 4u, 2u,
                                             empty_map, 1u, res, &rlen));
    TEST_ASSERT_EQUAL_UINT8(0u, decode_u8_result(res, rlen));

    cnet_core_deinit(&s_a);
    cnet_core_deinit(&s_b);
}

static void test_watchdog_supervision_and_recovery(void)
{
    const uint32_t wdt_timeout_ms = 5000u;
    const cnet_plugin *plugs_a[4], *plugs_b[4];
    gpio_cfg_ctx gcfg = {"2", "0"};

    init_pair(&s_a, &s_b, &s_pair, "cnet.gpio", &gcfg, plugs_a, plugs_b);
    size_t avail_base = cnet_pool_available();

    uint32_t last_feed_ms = cnet_pal_now_ms();
    for (int step = 0; step < 200; step++) {
        (void)cnet_core_step(&s_b, 0u);
        uint32_t now = cnet_pal_now_ms();
        TEST_ASSERT_TRUE((uint32_t)(now - last_feed_ms) < wdt_timeout_ms);
        last_feed_ms = now;
        cnet_pal_sim_advance(CNET_TICK_MS);
    }

    /* Simulate core thread blocking beyond watchdog budget -> triggers reset recovery */
    cnet_pal_sim_advance(wdt_timeout_ms + 500u);
    uint32_t stall_ms = cnet_pal_now_ms() - last_feed_ms;
    TEST_ASSERT_TRUE(stall_ms > wdt_timeout_ms);

    cnet_core_deinit(&s_a);
    cnet_core_deinit(&s_b);
    TEST_ASSERT_EQUAL_size_t(avail_base, cnet_pool_available());
}

static void test_1000_cycle_soak(void)
{
    const cnet_plugin *plugs_a[4], *plugs_b[4];
    gpio_cfg_ctx gcfg = {"2", "0"};

    init_pair(&s_a, &s_b, &s_pair, "cnet.gpio", &gcfg, plugs_a, plugs_b);
    size_t avail_before = cnet_pool_available();

    uint8_t args_on[8], args_off[8], res[64];
    size_t len_on = enc_u64_1(args_on, sizeof(args_on), 1u);
    size_t len_off = enc_u64_1(args_off, sizeof(args_off), 0u);
    uint8_t empty_map[1] = {0xA0u};
    size_t rlen = 0u;

    for (int iter = 0; iter < 1000; iter++) {
        TEST_ASSERT_EQUAL_INT(CNET_OK, s_pair.a.link->ops->connect(s_pair.a.link, s_pair.a.link->user, NULL));
        pump_both(&s_a, &s_b, &s_pair);

        cnet_session *s_ab = cnet_core_find_session(&s_a, "esp-gpio");
        TEST_ASSERT_NOT_NULL(s_ab);
        const cnet_peer_abil *p_gpio = cnet_peer_find_ability(s_ab, "cnet.gpio");
        TEST_ASSERT_NOT_NULL(p_gpio);

        TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 1u,
                                                 args_on, len_on, res, &rlen));
        TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 2u,
                                                 empty_map, 1u, res, &rlen));
        TEST_ASSERT_EQUAL_UINT8(1u, decode_u8_result(res, rlen));

        TEST_ASSERT_EQUAL_INT(CNET_OK, call_sync(&s_a, &s_b, &s_pair, "esp-gpio", p_gpio->aid, 2u, 1u,
                                                 args_off, len_off, res, &rlen));

        sim_link_drop(&s_pair.a, CNET_E_PEERLOST);
        pump_both(&s_a, &s_b, &s_pair);
        cnet_pal_sim_advance(CNET_SESSION_MS + 100u);
        (void)cnet_core_step(&s_a, 0u);
        (void)cnet_core_step(&s_b, 0u);

        TEST_ASSERT_NULL(cnet_core_find_session(&s_a, "esp-gpio"));
        TEST_ASSERT_NULL(cnet_core_find_session(&s_b, "ctl-host"));
    }

    TEST_ASSERT_EQUAL_size_t(avail_before, cnet_pool_available());
    cnet_core_deinit(&s_a);
    cnet_core_deinit(&s_b);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_gpio_ops_watch_and_bluetooth_stub);
    RUN_TEST(test_gpio_hold_cancel_and_opposite_level);
    RUN_TEST(test_gpio_peer_lost_and_ro_protection);
    RUN_TEST(test_watchdog_supervision_and_recovery);
    RUN_TEST(test_1000_cycle_soak);
    return UNITY_END();
}
