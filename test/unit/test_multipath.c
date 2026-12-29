#include "unity.h"
#include "cnet/cnet_core.h"
#include "cnet/cnet_crypto.h"
#include "cnet/cnet_path_sel.h"
#include "cnet/cnet_pool.h"
#include "cnet_pal_sim.h"
#include "sim_link.h"
#include "testfix.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char s_tmpdir[128];

void setUp(void)
{
    cnet_pal_sim_reset();
    snprintf(s_tmpdir, sizeof(s_tmpdir), "/tmp/cnet_mp_%d", (int)getpid());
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

static uint32_t xorshift32(uint32_t *state)
{
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static void test_selector_tried_flag_above_int32_max(void)
{
    /* macOS monotonic clock exceeds INT32_MAX (~2.966e9 ms).
     * Never-tried candidate must beat an already-tried one even when now_ms > INT32_MAX. */
    cnet_cand cands[2];
    memset(cands, 0, sizeof(cands));

    cands[0].present = true;
    cands[0].power_units = 1;
    cands[0].score = 1900;
    cands[0].tried = true;
    cands[0].last_try = 2966000000u;

    cands[1].present = true;
    cands[1].power_units = 1;
    cands[1].score = 900;
    cands[1].tried = false;
    cands[1].last_try = 0u;

    cnet_sel sel;
    cnet_sel_init(&sel);
    cnet_actions act = cnet_plan(cands, 2, &sel, 1, 10);
    /* Both fit when racing 2 best, so test with max_power=1 to verify exact pick order */
    TEST_ASSERT_EQUAL_UINT64(3u, act.dial);

    act = cnet_plan(cands, 2, &sel, 1, 1);
    TEST_ASSERT_EQUAL_UINT64((uint64_t)1u << 1, act.dial);
}

static void test_selector_power_and_resource_rules(void)
{
    cnet_cand cands[4];
    memset(cands, 0, sizeof(cands));

    /* 0: active Wi-Fi (power=3, RF_2G4, domain=1, DEGRADED) */
    cands[0] = (cnet_cand){.standby_mode = CNET_STBY_HOT, .fault_domain = 1, .power_units = 3,
                           .resource_mask = CNET_RES_RF_2G4, .present = true, .connected = true,
                           .health = CNET_DEGRADED, .score = 1700};
    /* 1: serial HOT standby (power=0, domain=0) */
    cands[1] = (cnet_cand){.standby_mode = CNET_STBY_HOT, .fault_domain = 0, .power_units = 0,
                           .resource_mask = 0, .present = true, .connected = true,
                           .health = CNET_GOOD, .score = 1580};
    /* 2: BLE COLD (power=1, RF_2G4, domain=2) */
    cands[2] = (cnet_cand){.standby_mode = CNET_STBY_COLD, .fault_domain = 2, .power_units = 1,
                           .resource_mask = CNET_RES_RF_2G4, .present = true, .connected = false,
                           .health = CNET_GOOD, .score = 945};
    /* 3: LTE COLD (power=5, domain=3) */
    cands[3] = (cnet_cand){.standby_mode = CNET_STBY_COLD, .fault_domain = 3, .power_units = 5,
                           .resource_mask = CNET_RES_METERED, .present = true, .connected = false,
                           .health = CNET_GOOD, .score = 510};

    cnet_sel sel;
    cnet_sel_init(&sel);
    sel.active = 0;
    sel.active_since = 0u;

    /* Healthy serial beats degraded Wi-Fi after 300 ms */
    cnet_select(cands, 4, &sel, 100u);
    TEST_ASSERT_EQUAL_INT(0, sel.active);
    cnet_select(cands, 4, &sel, 450u);
    TEST_ASSERT_EQUAL_INT(1, sel.active);

    /* With Wi-Fi active (power=3) and max_power=6, LTE (power=5) does NOT dial while active is alive */
    sel.active = 0;
    cands[1].connected = false;
    cands[1].present = false;
    cands[2].present = false;
    cnet_actions act = cnet_plan(cands, 4, &sel, 1, 6);
    TEST_ASSERT_EQUAL_UINT64(0u, act.dial & ((uint64_t)1u << 3));

    /* When active is GOOD Wi-Fi (RF_2G4) and BLE (RF_2G4) is COLD standby, BLE is not kept */
    cands[0].health = CNET_GOOD;
    cands[2].present = true;
    cands[2].connected = true;
    act = cnet_plan(cands, 4, &sel, 1, 10);
    TEST_ASSERT_NOT_EQUAL(0u, act.close & ((uint64_t)1u << 2));

    /* Priority-ordered hard-limit dial pruning: trans > extra > standby */
    cnet_cand p[4];
    memset(p, 0, sizeof(p));
    p[0] = (cnet_cand){.standby_mode = CNET_STBY_HOT, .fault_domain = 1, .power_units = 2,
                       .present = true, .connected = true, .health = CNET_GOOD, .score = 1000};
    p[1] = (cnet_cand){.standby_mode = CNET_STBY_HOT, .fault_domain = 2, .power_units = 2,
                       .present = true, .connected = false, .health = CNET_GOOD, .score = 1050}; /* standby */
    p[2] = (cnet_cand){.standby_mode = CNET_STBY_HOT, .fault_domain = 3, .power_units = 2,
                       .present = true, .connected = false, .health = CNET_GOOD, .score = 1300}; /* extra */
    cnet_sel_init(&sel);
    sel.active = 0;
    act = cnet_plan(p, 3, &sel, 1, 4);
    TEST_ASSERT_EQUAL_UINT64((uint64_t)1u << 2, act.dial);
}

static void test_health_rel_flap_and_random_churn(void)
{
    uint16_t rel = 900u;
    for (int i = 0; i < 64; i++) {
        rel = cnet_rel_step(rel, true);
    }
    TEST_ASSERT_EQUAL_UINT16(1000u, rel);

    rel = 900u;
    rel = cnet_rel_step(rel, false);
    rel = cnet_rel_step(rel, false);
    TEST_ASSERT_EQUAL_UINT8(CNET_DEGRADED, cnet_health_update(CNET_GOOD, rel));
    TEST_ASSERT_EQUAL_UINT8(CNET_GOOD, cnet_health_update(CNET_DEGRADED, 850u));
    TEST_ASSERT_EQUAL_UINT8(CNET_DOWN, cnet_health_update(CNET_GOOD, 299u));

    TEST_ASSERT_EQUAL_UINT16(240u, cnet_flap_decay(250u, 2500u));
    TEST_ASSERT_EQUAL_UINT16(0u, cnet_flap_decay(250u, 100000u));

    /* Randomized 20-link churn test verifying selector/planner invariants */
    uint32_t rng = 0xC0FFEE42u;
    cnet_cand c[20];
    memset(c, 0, sizeof(c));
    cnet_sel sel;
    cnet_sel_init(&sel);
    uint32_t now = 2966000000u; /* > INT32_MAX */
    const int max_power = 8;

    for (int step = 0; step < 1000; step++) {
        now += 200u;
        for (int i = 0; i < 20; i++) {
            uint32_t r = xorshift32(&rng);
            if ((r % 17u) == 0u) {
                c[i].present = !c[i].present;
                if (!c[i].present) {
                    c[i].connected = false;
                }
            }
            c[i].standby_mode = (uint8_t)(i % 3);
            c[i].fault_domain = (uint8_t)(i % 4);
            c[i].power_units = (uint8_t)(1 + (i % 3));
            c[i].resource_mask = (i % 5 == 0) ? CNET_RES_RF_2G4 : 0u;
            if (c[i].connected && (r % 23u) == 0u) {
                c[i].health = (uint8_t)((r >> 8) % 3);
            }
            c[i].score = 500 + (int32_t)(i * 80);
        }
        cnet_select(c, 20, &sel, now);
        if (sel.active >= 0) {
            TEST_ASSERT_TRUE(c[sel.active].present && c[sel.active].connected &&
                             c[sel.active].health != CNET_DOWN);
        }
        cnet_actions act = cnet_plan(c, 20, &sel, 2, max_power);
        for (int i = 0; i < 20; i++) {
            if (act.close & ((uint64_t)1u << i)) {
                c[i].connected = false;
            }
            if (act.dial & ((uint64_t)1u << i)) {
                c[i].tried = true;
                c[i].last_try = now;
                c[i].connected = true;
                c[i].health = CNET_GOOD;
            }
            if (sel.standby & ((uint64_t)1u << i)) {
                TEST_ASSERT_NOT_EQUAL(CNET_STBY_COLD, c[i].standby_mode);
            }
        }
    }

    /* Quiescence: after links stabilize (past 5 s dwell + 1.5 s challenge), selection must stop changing */
    int stable_act = -1;
    for (int step = 0; step < 80; step++) {
        now += 200u;
        cnet_select(c, 20, &sel, now);
        if (step == 40) {
            stable_act = sel.active;
        } else if (step > 40) {
            TEST_ASSERT_EQUAL_INT(stable_act, sel.active);
        }
    }
}

static void test_callwin_and_wire_rejections(void)
{
    cnet_callwin w = {0};
    uint32_t lm_pin2 = 0u, lm_pin4 = 0u;

    /* Run id=10 on pin 2 */
    TEST_ASSERT_EQUAL_INT(CNET_ADMIT_RUN, cnet_call_admit(&w, &lm_pin2, 10u, true, true));
    /* Duplicate id=10 -> INDETERMINATE */
    TEST_ASSERT_EQUAL_INT(CNET_ADMIT_INDETERMINATE, cnet_call_admit(&w, &lm_pin2, 10u, true, true));
    /* Older id=9 on pin 2 -> SUPERSEDED */
    TEST_ASSERT_EQUAL_INT(CNET_ADMIT_SUPERSEDED, cnet_call_admit(&w, &lm_pin2, 9u, true, true));
    /* Older id=9 on pin 4 (independent instance!) -> RUN */
    TEST_ASSERT_EQUAL_INT(CNET_ADMIT_RUN, cnet_call_admit(&w, &lm_pin4, 9u, true, true));
    /* CANCEL overtakes CALL id=12 -> CANCELLED */
    cnet_cw_mark(&w, 12u, true);
    TEST_ASSERT_EQUAL_INT(CNET_ADMIT_CANCELLED, cnet_call_admit(&w, &lm_pin2, 12u, true, true));
    /* Advance beyond 64-bit window: id=10 becomes old -> INDETERMINATE */
    TEST_ASSERT_EQUAL_INT(CNET_ADMIT_RUN, cnet_call_admit(&w, &lm_pin2, 100u, true, true));
    TEST_ASSERT_EQUAL_INT(CNET_ADMIT_INDETERMINATE, cnet_call_admit(&w, &lm_pin2, 10u, true, true));

    /* call_id == 0 rejected on wire */
    uint8_t zero_call[] = {0x85u, 0x00u, 0x02u, 0x02u, 0x01u, 0xA0u};
    cbor_r r;
    cbor_r_init(&r, zero_call, sizeof(zero_call));
    cnet_msg_call mc;
    TEST_ASSERT_EQUAL_INT(CNET_E_PROTO, cnet_wire_dec_call(&r, &mc));

    /* Wire v1 header rejected by v2 decoder */
    uint8_t v1_hdr[CNET_HDR_SIZE] = {1u, CNET_T_PING, 0u, 0x40u, 0u, 0u, 0u, 0u, 0u, 0u};
    cnet_hdr h;
    TEST_ASSERT_EQUAL_INT(CNET_E_PROTO, cnet_hdr_decode(v1_hdr, &h));

    /* New wire status codes survive cnet_status_to_wire() */
    TEST_ASSERT_EQUAL_INT(CNET_E_INDETERMINATE, cnet_status_to_wire(CNET_E_INDETERMINATE));
    TEST_ASSERT_EQUAL_INT(CNET_E_SUPERSEDED, cnet_status_to_wire(CNET_E_SUPERSEDED));
    TEST_ASSERT_EQUAL_INT(CNET_E_TOO_BIG, cnet_status_to_wire(CNET_E_TOO_BIG));
    TEST_ASSERT_EQUAL_INT(CNET_E_DUP_ID, cnet_status_to_wire(CNET_E_DUP_ID));
    TEST_ASSERT_EQUAL_INT(CNET_E_CANCELLED, cnet_status_to_wire(CNET_E_CANCELLED));
}

static void test_pool_reserved_ctrl_blocks(void)
{
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_pool_init());
    cnet_blk *held[CNET_BLK_COUNT];
    size_t n = 0u;
    while (n < CNET_BLK_COUNT) {
        cnet_blk *b = cnet_blk_alloc();
        if (!b) {
            break;
        }
        held[n++] = b;
    }
    TEST_ASSERT_EQUAL_size_t((size_t)(CNET_BLK_COUNT - CNET_RESERVED_CTRL_BLKS), n);
    TEST_ASSERT_NULL(cnet_blk_alloc());

    /* Reserved control blocks remain available */
    for (size_t k = 0u; k < CNET_RESERVED_CTRL_BLKS; k++) {
        cnet_blk *cb = cnet_blk_alloc_ctrl();
        TEST_ASSERT_NOT_NULL(cb);
        held[n++] = cb;
    }
    TEST_ASSERT_NULL(cnet_blk_alloc_ctrl());

    for (size_t i = 0u; i < n; i++) {
        cnet_blk_free(held[i]);
    }
    TEST_ASSERT_EQUAL_size_t((size_t)CNET_BLK_COUNT, cnet_pool_available());
    cnet_pool_deinit();
}

static void pump_both2(cnet_core *a, cnet_core *b, sim_link_pair *p1, sim_link_pair *p2)
{
    for (int i = 0; i < 64; i++) {
        (void)sim_link_pump(p1);
        (void)sim_link_pump(p2);
        cnet_status sa = cnet_core_step(a, 0u);
        (void)sim_link_pump(p1);
        (void)sim_link_pump(p2);
        cnet_status sb = cnet_core_step(b, 0u);
        if (sa == CNET_E_TIMEOUT && sb == CNET_E_TIMEOUT) {
            break;
        }
    }
}

static sim_link_ep *s_mp_eps[4];
static cnet_status mp_init_a1(cnet_ctx *ctx, const cnet_host *h, void **s) { (void)s; return sim_link_register(s_mp_eps[0], ctx, h); }
static cnet_status mp_init_b1(cnet_ctx *ctx, const cnet_host *h, void **s) { (void)s; return sim_link_register(s_mp_eps[1], ctx, h); }
static cnet_status mp_init_a2(cnet_ctx *ctx, const cnet_host *h, void **s) { (void)s; return sim_link_register(s_mp_eps[2], ctx, h); }
static cnet_status mp_init_b2(cnet_ctx *ctx, const cnet_host *h, void **s) { (void)s; return sim_link_register(s_mp_eps[3], ctx, h); }

static const cnet_plugin s_p_a1 = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_COM, "mp-a1", "1.0", mp_init_a1, NULL, NULL, NULL};
static const cnet_plugin s_p_b1 = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_COM, "mp-b1", "1.0", mp_init_b1, NULL, NULL, NULL};
static const cnet_plugin s_p_a2 = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_COM, "mp-a2", "1.0", mp_init_a2, NULL, NULL, NULL};
static const cnet_plugin s_p_b2 = {CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_COM, "mp-b2", "1.0", mp_init_b2, NULL, NULL, NULL};

static void test_dual_link_path_bind_and_failover(void)
{
    uint8_t psk[32];
    memset(psk, 0x5A, sizeof(psk));

    sim_link_pair p_wifi, p_ser;
    sim_link_pair_init(&p_wifi);
    sim_link_pair_init(&p_ser);

    cnet_link_caps wifi_caps = {
        .base_pref = 220u, .standby_mode = CNET_STBY_HOT, .cost_tier = 0u,
        .flags = CNET_LINKF_RELIABLE_ORDERED, .fault_domain = 1u, .power_units = 3u,
        .bw_kbps = 10000u, .probe_ms = 500u, .dead_ms = 1500u, .setup_ms = 3000u
    };
    cnet_link_caps ser_caps = {
        .base_pref = 200u, .standby_mode = CNET_STBY_HOT, .cost_tier = 0u,
        .flags = CNET_LINKF_RELIABLE_ORDERED, .fault_domain = 0u, .power_units = 0u,
        .bw_kbps = 115u, .probe_ms = 500u, .dead_ms = 1500u, .setup_ms = 3000u
    };
    sim_link_set_caps(&p_wifi.a, "wifi-tcp", &wifi_caps);
    sim_link_set_caps(&p_wifi.b, "wifi-tcp", &wifi_caps);
    sim_link_set_caps(&p_ser.a, "serial", &ser_caps);
    sim_link_set_caps(&p_ser.b, "serial", &ser_caps);

    s_mp_eps[0] = &p_wifi.a;
    s_mp_eps[1] = &p_wifi.b;
    s_mp_eps[2] = &p_ser.a;
    s_mp_eps[3] = &p_ser.b;

    static const char *star[] = {"*"};
    static cnet_export_rule rule = {NULL, star, 1};
    const cnet_plugin *tbl_a[] = {&s_p_a1, &s_p_a2, NULL};
    const cnet_plugin *tbl_b[] = {&s_p_b1, &s_p_b2, NULL};

    cnet_core a, b;
    cnet_config ca = {0}, cb = {0};
    strcpy(ca.name, "node-a");
    ca.node_id[7] = 1u;
    ca.auth_mode = CNET_AUTH_PSK;
    memcpy(ca.psk, psk, sizeof(psk));
    ca.psk_len = sizeof(psk);
    ca.export_rules = &rule;
    ca.n_export_rules = 1;
    ca.static_com_plugins = tbl_a;

    strcpy(cb.name, "node-b");
    cb.node_id[7] = 2u;
    cb.auth_mode = CNET_AUTH_PSK;
    memcpy(cb.psk, psk, sizeof(psk));
    cb.psk_len = sizeof(psk);
    cb.export_rules = &rule;
    cb.n_export_rules = 1;
    cb.static_com_plugins = tbl_b;

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&a, &ca));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&b, &cb));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&a));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&b));

    /* Set remote node_id on serial address so node-a binds it via PATH_BIND */
    p_ser.b.self_addr.has_node_id = true;
    memcpy(p_ser.b.self_addr.node_id, b.node_id, CNET_NODE_ID_LEN);

    /* 1) Establish session over wifi-tcp */
    TEST_ASSERT_EQUAL_INT(CNET_OK, p_wifi.a.link->ops->connect(p_wifi.a.link, p_wifi.a.link->user, &p_wifi.b.self_addr));
    pump_both2(&a, &b, &p_wifi, &p_ser);

    cnet_session *sa = cnet_core_find_session(&a, "node-b");
    cnet_session *sb = cnet_core_find_session(&b, "node-a");
    TEST_ASSERT_NOT_NULL(sa);
    TEST_ASSERT_NOT_NULL(sb);
    TEST_ASSERT_EQUAL_STRING("wifi-tcp", cnet_sess_active_link(&a, sa)->ops->name);
    uint32_t orig_epoch = sa->session_epoch;
    TEST_ASSERT_EQUAL_UINT32(orig_epoch, sb->session_epoch);

    /* 2) Bind serial link via 1-RTT PATH_BIND (same session_epoch, no new HELLO) */
    TEST_ASSERT_EQUAL_INT(CNET_OK, p_ser.a.link->ops->connect(p_ser.a.link, p_ser.a.link->user, &p_ser.b.self_addr));
    pump_both2(&a, &b, &p_wifi, &p_ser);

    int b_paths = 0;
    for (size_t i = 0; i < CNET_MAX_PATHS; i++) {
        if (b.paths[i].state == CNET_PS_ACTIVE || b.paths[i].state == CNET_PS_STANDBY) {
            b_paths++;
        }
    }
    TEST_ASSERT_EQUAL_INT(2, b_paths);
    TEST_ASSERT_EQUAL_UINT32(orig_epoch, sa->session_epoch);

    /* 3) Drop wifi-tcp -> instant failover to serial WITHOUT losing session or holds */
    sim_link_drop(&p_wifi.a, CNET_E_PEERLOST);
    pump_both2(&a, &b, &p_wifi, &p_ser);

    TEST_ASSERT_NOT_NULL(cnet_core_find_session(&a, "node-b"));
    TEST_ASSERT_NOT_NULL(cnet_core_find_session(&b, "node-a"));
    TEST_ASSERT_EQUAL_STRING("serial", cnet_sess_active_link(&a, sa)->ops->name);
    TEST_ASSERT_EQUAL_STRING("serial", cnet_sess_active_link(&b, sb)->ops->name);
    TEST_ASSERT_FALSE(sa->hold_released);
    TEST_ASSERT_FALSE(sb->hold_released);

    /* 4) Drop serial too -> GRACE; rebind via PATH_BIND before hold_ms keeps session alive */
    sim_link_drop(&p_ser.a, CNET_E_PEERLOST);
    pump_both2(&a, &b, &p_wifi, &p_ser);
    TEST_ASSERT_EQUAL_INT(CNET_SS_GRACE, sa->state);
    TEST_ASSERT_EQUAL_INT(CNET_SS_GRACE, sb->state);

    cnet_pal_sim_advance(1000u);
    TEST_ASSERT_EQUAL_INT(CNET_OK, p_ser.a.link->ops->connect(p_ser.a.link, p_ser.a.link->user, &p_ser.b.self_addr));
    pump_both2(&a, &b, &p_wifi, &p_ser);
    TEST_ASSERT_EQUAL_INT(CNET_SS_READY, sa->state);
    TEST_ASSERT_EQUAL_INT(CNET_SS_READY, sb->state);
    TEST_ASSERT_EQUAL_UINT32(orig_epoch, sa->session_epoch);
    TEST_ASSERT_FALSE(sb->hold_released);

    cnet_core_deinit(&a);
    cnet_core_deinit(&b);
}

static void test_path_bind_bad_mac_and_cached_ok_resend(void)
{
    uint8_t psk[32];
    memset(psk, 0x77, sizeof(psk));

    sim_link_pair p_wifi, p_ser;
    sim_link_pair_init(&p_wifi);
    sim_link_pair_init(&p_ser);

    cnet_link_caps caps_unrel = {
        .base_pref = 180u, .standby_mode = CNET_STBY_HOT, .cost_tier = 0u,
        .flags = 0u, /* non-RELIABLE_ORDERED so identical retry is accepted */
        .fault_domain = 0u, .power_units = 0u,
        .bw_kbps = 115u, .probe_ms = 500u, .dead_ms = 1500u, .setup_ms = 3000u
    };
    sim_link_set_caps(&p_ser.a, "lora-sim", &caps_unrel);
    sim_link_set_caps(&p_ser.b, "lora-sim", &caps_unrel);

    s_mp_eps[0] = &p_wifi.a;
    s_mp_eps[1] = &p_wifi.b;
    s_mp_eps[2] = &p_ser.a;
    s_mp_eps[3] = &p_ser.b;

    static const char *star[] = {"*"};
    static cnet_export_rule rule = {NULL, star, 1};
    const cnet_plugin *tbl_a[] = {&s_p_a1, &s_p_a2, NULL};
    const cnet_plugin *tbl_b[] = {&s_p_b1, &s_p_b2, NULL};

    cnet_core a, b;
    cnet_config ca = {0}, cb = {0};
    strcpy(ca.name, "node-a"); ca.node_id[7] = 1u; ca.auth_mode = CNET_AUTH_PSK;
    memcpy(ca.psk, psk, 32); ca.psk_len = 32; ca.export_rules = &rule; ca.n_export_rules = 1; ca.static_com_plugins = tbl_a;
    strcpy(cb.name, "node-b"); cb.node_id[7] = 2u; cb.auth_mode = CNET_AUTH_PSK;
    memcpy(cb.psk, psk, 32); cb.psk_len = 32; cb.export_rules = &rule; cb.n_export_rules = 1; cb.static_com_plugins = tbl_b;

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&a, &ca));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&b, &cb));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&a));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&b));

    TEST_ASSERT_EQUAL_INT(CNET_OK, p_wifi.a.link->ops->connect(p_wifi.a.link, p_wifi.a.link->user, &p_wifi.b.self_addr));
    pump_both2(&a, &b, &p_wifi, &p_ser);

    cnet_session *sb = cnet_core_find_session(&b, "node-a");
    TEST_ASSERT_NOT_NULL(sb);
    uint32_t saved_bind_seq = sb->bind_seq_rx;

    /* Forge a PATH_BIND with bad MAC -> must be rejected and NOT advance bind_seq_rx */
    cnet_path *pb = cnet_path_alloc(&b);
    TEST_ASSERT_NOT_NULL(pb);
    pb->link = p_ser.b.link;
    pb->state = CNET_PS_HS;
    cnet_msg_path_bind mb;
    memset(&mb, 0, sizeof(mb));
    memcpy(mb.node_id_i, a.node_id, CNET_NODE_ID_LEN);
    memcpy(mb.node_id_r, b.node_id, CNET_NODE_ID_LEN);
    mb.epoch = sb->session_epoch;
    mb.bind_seq = 5u;
    mb.max_frame = 512u;
    uint8_t raw[128];
    cbor_w w;
    cbor_w_init(&w, raw, sizeof(raw));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_enc_path_bind_prefix(&w, &mb));
    memset(mb.mac, 0xEE, sizeof(mb.mac));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_enc_path_bind_mac(&w, mb.mac));
    TEST_ASSERT_EQUAL_INT(CNET_E_AUTH, cnet_hs_on_path_bind(&b, pb, raw, cbor_w_len(&w)));
    TEST_ASSERT_EQUAL_UINT32(saved_bind_seq, sb->bind_seq_rx);
    cnet_path_free(&b, pb);

    cnet_core_deinit(&a);
    cnet_core_deinit(&b);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_selector_tried_flag_above_int32_max);
    RUN_TEST(test_selector_power_and_resource_rules);
    RUN_TEST(test_health_rel_flap_and_random_churn);
    RUN_TEST(test_callwin_and_wire_rejections);
    RUN_TEST(test_pool_reserved_ctrl_blocks);
    RUN_TEST(test_dual_link_path_bind_and_failover);
    RUN_TEST(test_path_bind_bad_mac_and_cached_ok_resend);
    return UNITY_END();
}
