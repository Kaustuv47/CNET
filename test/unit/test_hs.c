#include "unity.h"
#include "golden.h"
#include "cnet/cnet_core.h"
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
    snprintf(s_tmpdir, sizeof(s_tmpdir), "/tmp/cnet_hs_%d", (int)getpid());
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

static const char *cfg_mac_fn(void *u, const char *k)
{
    (void)u;
    if (strcmp(k, "testfix.set") == 0) {
        return "mac";
    }
    return NULL;
}

static const char *cfg_esp_fn(void *u, const char *k)
{
    (void)u;
    if (strcmp(k, "testfix.set") == 0) {
        return "esp32";
    }
    return NULL;
}

typedef struct tap_log {
    uint8_t a_frames[16][1024];
    size_t  a_lens[16];
    size_t  n_a;
    uint8_t b_frames[16][1024];
    size_t  b_lens[16];
    size_t  n_b;
    uint8_t last_offer_full;
    int     offer_count;
} tap_log;

static void tap_cb(void *u, bool from_a, const uint8_t *frame, size_t n)
{
    tap_log *tl = (tap_log *)u;
    if (from_a && tl->n_a < 16u && n <= 1024u) {
        memcpy(tl->a_frames[tl->n_a], frame, n);
        tl->a_lens[tl->n_a++] = n;
    } else if (!from_a && tl->n_b < 16u && n <= 1024u) {
        memcpy(tl->b_frames[tl->n_b], frame, n);
        tl->b_lens[tl->n_b++] = n;
    }
    if (n >= CNET_HDR_SIZE && frame[1] == CNET_T_OFFER) {
        tl->offer_count++;
    }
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

#if CNET_MAX_FRAME >= 16384u
static void test_psk_transcript_byte_exact(void)
{
    uint8_t psk[32], id_i[8], id_r[8], n_i[16], n_r[16];
    size_t len = 0;
    TEST_ASSERT_TRUE(golden_get("psk", psk, sizeof(psk), &len) && len == 32);
    TEST_ASSERT_TRUE(golden_get("node_id_initiator", id_i, sizeof(id_i), &len) && len == 8);
    TEST_ASSERT_TRUE(golden_get("node_id_responder", id_r, sizeof(id_r), &len) && len == 8);
    TEST_ASSERT_TRUE(golden_get("nonce_initiator", n_i, sizeof(n_i), &len) && len == 16);
    TEST_ASSERT_TRUE(golden_get("nonce_responder", n_r, sizeof(n_r), &len) && len == 16);

    uint8_t rand_script[32];
    memcpy(rand_script, n_i, 16);
    memcpy(rand_script + 16, n_r, 16);
    cnet_pal_sim_set_random(rand_script, sizeof(rand_script));

    sim_link_pair pair;
    sim_link_pair_init(&pair);
    tap_log tap;
    memset(&tap, 0, sizeof(tap));
    sim_link_set_tap(&pair, tap_cb, &tap);

    const char *all_star[] = {"*"};
    cnet_export_rule rule = {NULL, all_star, 1};

    const cnet_plugin *tbl_a[] = {sim_link_plugin_a(&pair), NULL};
    const cnet_plugin *tbl_app_a[] = {cnet_app_plugin_entry_testfix(), NULL};
    cnet_core a;
    cnet_config ca = {0};
    strcpy(ca.name, "mac-dev");
    memcpy(ca.node_id, id_i, 8);
    ca.auth_mode = CNET_AUTH_NONE | CNET_AUTH_PSK;
    memcpy(ca.psk, psk, 32);
    ca.psk_len = 32;
    ca.max_frame = 16384;
    ca.profile_set = true;
    ca.profile = CNET_PROFILE_ID_FULL;
    ca.export_rules = &rule;
    ca.n_export_rules = 1;
    ca.static_com_plugins = tbl_a;
    ca.static_app_plugins = tbl_app_a;
    ca.cfg_get = cfg_mac_fn;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&a, &ca));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&a));

    const cnet_plugin *tbl_b[] = {sim_link_plugin_b(&pair), NULL};
    const cnet_plugin *tbl_app_b[] = {cnet_app_plugin_entry_testfix(), NULL};
    cnet_core b;
    cnet_config cb = {0};
    strcpy(cb.name, "esp32-a1b2");
    memcpy(cb.node_id, id_r, 8);
    cb.auth_mode = CNET_AUTH_NONE | CNET_AUTH_PSK;
    memcpy(cb.psk, psk, 32);
    cb.psk_len = 32;
    cb.max_frame = 512;
    cb.profile_set = true;
    cb.profile = CNET_PROFILE_ID_LITE;
    cb.export_rules = &rule;
    cb.n_export_rules = 1;
    cb.static_com_plugins = tbl_b;
    cb.static_app_plugins = tbl_app_b;
    cb.cfg_get = cfg_esp_fn;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&b, &cb));
    b.next_sid = 3u;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&b));

    TEST_ASSERT_EQUAL_INT(CNET_OK, pair.a.link->ops->connect(pair.a.link, pair.a.link->user, NULL));
    pump_both(&a, &b, &pair);

    TEST_ASSERT_NOT_NULL(cnet_core_find_session(&a, "esp32-a1b2"));
    TEST_ASSERT_NOT_NULL(cnet_core_find_session(&b, "mac-dev"));
    TEST_ASSERT_EQUAL_size_t(5u, tap.n_a);
    TEST_ASSERT_EQUAL_size_t(6u, tap.n_b);

    const char *i_names[5] = {
        "frame_I_0_HELLO", "frame_I_1_AUTH", "frame_I_2_OFFER", "frame_I_3_OFFER_ACK", "frame_I_4_READY"
    };
    const char *r_names[6] = {
        "frame_R_0_HELLO_R", "frame_R_1_AUTH_OK", "frame_R_2_OFFER", "frame_R_3_OFFER",
        "frame_R_4_OFFER_ACK", "frame_R_5_READY"
    };
    for (size_t k = 0; k < 5; k++) {
        uint8_t exp[1024];
        size_t elen = 0;
        TEST_ASSERT_TRUE(golden_get(i_names[k], exp, sizeof(exp), &elen));
        TEST_ASSERT_EQUAL_size_t(elen, tap.a_lens[k]);
        TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, tap.a_frames[k], elen);
    }
    for (size_t k = 0; k < 6; k++) {
        uint8_t exp[1024];
        size_t elen = 0;
        TEST_ASSERT_TRUE(golden_get(r_names[k], exp, sizeof(exp), &elen));
        TEST_ASSERT_EQUAL_size_t(elen, tap.b_lens[k]);
        TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, tap.b_frames[k], elen);
    }

    cnet_core_deinit(&a);
    cnet_core_deinit(&b);
}
#endif

static void setup_pair(cnet_core *a, cnet_core *b, sim_link_pair *pair,
                       uint8_t auth_a, uint8_t auth_b, const uint8_t psk_a[32], const uint8_t psk_b[32],
                       uint16_t mf_a, uint16_t mf_b)
{
    sim_link_pair_init(pair);
    static const char *all_star[] = {"*"};
    static cnet_export_rule rule = {NULL, all_star, 1};
    static const cnet_plugin *tbl_a[2];
    static const cnet_plugin *tbl_b[2];
    static const cnet_plugin *tbl_app_a[2];
    static const cnet_plugin *tbl_app_b[2];
    tbl_a[0] = sim_link_plugin_a(pair);
    tbl_a[1] = NULL;
    tbl_app_a[0] = cnet_app_plugin_entry_testfix();
    tbl_app_a[1] = NULL;
    tbl_b[0] = sim_link_plugin_b(pair);
    tbl_b[1] = NULL;
    tbl_app_b[0] = cnet_app_plugin_entry_testfix();
    tbl_app_b[1] = NULL;

    cnet_config ca = {0};
    strcpy(ca.name, "node-a");
    ca.node_id[7] = 1u;
    ca.auth_mode = auth_a;
    if (psk_a) {
        memcpy(ca.psk, psk_a, 32);
        ca.psk_len = 32;
    }
    ca.max_frame = (mf_a > CNET_MAX_FRAME) ? (uint16_t)CNET_MAX_FRAME : mf_a;
    ca.profile_set = true;
    ca.profile = CNET_PROFILE_ID_FULL;
    ca.export_rules = &rule;
    ca.n_export_rules = 1;
    ca.dev_export_all = true;
    ca.static_com_plugins = tbl_a;
    ca.static_app_plugins = tbl_app_a;
    ca.cfg_get = cfg_mac_fn;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(a, &ca));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(a));

    cnet_config cb = {0};
    strcpy(cb.name, "node-b");
    cb.node_id[7] = 2u;
    cb.auth_mode = auth_b;
    if (psk_b) {
        memcpy(cb.psk, psk_b, 32);
        cb.psk_len = 32;
    }
    cb.max_frame = (mf_b > CNET_MAX_FRAME) ? (uint16_t)CNET_MAX_FRAME : mf_b;
    cb.profile_set = true;
    cb.profile = CNET_PROFILE_ID_LITE;
    cb.export_rules = &rule;
    cb.n_export_rules = 1;
    cb.dev_export_all = true;
    cb.static_com_plugins = tbl_b;
    cb.static_app_plugins = tbl_app_b;
    cb.cfg_get = cfg_esp_fn;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(b, &cb));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(b));
}

static void test_none_mode_and_one_byte_delivery(void)
{
    cnet_core a, b;
    sim_link_pair pair;
    setup_pair(&a, &b, &pair, CNET_AUTH_NONE, CNET_AUTH_NONE, NULL, NULL, 16384, 512);
    sim_link_set_chunk_size(&pair, 1u);

    TEST_ASSERT_EQUAL_INT(CNET_OK, pair.a.link->ops->connect(pair.a.link, pair.a.link->user, NULL));
    for (int i = 0; i < 4096; i++) {
        (void)sim_link_pump(&pair);
        (void)cnet_core_step(&a, 0u);
        (void)sim_link_pump(&pair);
        (void)cnet_core_step(&b, 0u);
        if (cnet_core_find_session(&a, "node-b") && cnet_core_find_session(&b, "node-a")) {
            break;
        }
    }
    cnet_session *sa = cnet_core_find_session(&a, "node-b");
    TEST_ASSERT_NOT_NULL(sa);
    TEST_ASSERT_EQUAL_UINT8(0u, sa->trust);
    TEST_ASSERT_NOT_NULL(cnet_sess_active_path(&a, sa));
    TEST_ASSERT_FALSE(cnet_sess_active_path(&a, sa)->enc);
    TEST_ASSERT_EQUAL_UINT8(3u, sa->n_peer_abil);

    cnet_core_deinit(&a);
    cnet_core_deinit(&b);
}

static void test_wrong_psk_and_mode_mismatch(void)
{
    uint8_t psk1[32], psk2[32];
    memset(psk1, 0x11, 32);
    memset(psk2, 0x22, 32);

    cnet_core a, b;
    sim_link_pair pair;
    setup_pair(&a, &b, &pair, CNET_AUTH_PSK, CNET_AUTH_PSK, psk1, psk2, 16384, 512);
    tap_log tap = {0};
    sim_link_set_tap(&pair, tap_cb, &tap);

    TEST_ASSERT_EQUAL_INT(CNET_OK, pair.a.link->ops->connect(pair.a.link, pair.a.link->user, NULL));
    pump_both(&a, &b, &pair);

    TEST_ASSERT_NULL(cnet_core_find_session(&a, "node-b"));
    TEST_ASSERT_NULL(cnet_core_find_session(&b, "node-a"));
    TEST_ASSERT_EQUAL_INT(0, tap.offer_count);
    TEST_ASSERT_EQUAL_INT(CNET_SS_FREE, a.sessions[0].state);
    TEST_ASSERT_EQUAL_INT(CNET_SS_FREE, b.sessions[0].state);
    cnet_core_deinit(&a);
    cnet_core_deinit(&b);

    /* Mode mismatch: PSK vs NONE */
    setup_pair(&a, &b, &pair, CNET_AUTH_PSK, CNET_AUTH_NONE, psk1, NULL, 16384, 512);
    TEST_ASSERT_EQUAL_INT(CNET_OK, pair.a.link->ops->connect(pair.a.link, pair.a.link->user, NULL));
    pump_both(&a, &b, &pair);
    TEST_ASSERT_NULL(cnet_core_find_session(&a, "node-b"));
    TEST_ASSERT_EQUAL_INT(CNET_SS_FREE, a.sessions[0].state);
    TEST_ASSERT_EQUAL_INT(CNET_SS_FREE, b.sessions[0].state);
    cnet_core_deinit(&a);
    cnet_core_deinit(&b);
}

static void test_security_tamper_replay_plain_after_keys(void)
{
    uint8_t psk[32];
    memset(psk, 0x33, 32);
    cnet_core a, b;
    sim_link_pair pair;
    setup_pair(&a, &b, &pair, CNET_AUTH_PSK, CNET_AUTH_PSK, psk, psk, 16384, 512);
    tap_log tap = {0};
    sim_link_set_tap(&pair, tap_cb, &tap);

    TEST_ASSERT_EQUAL_INT(CNET_OK, pair.a.link->ops->connect(pair.a.link, pair.a.link->user, NULL));
    pump_both(&a, &b, &pair);
    cnet_session *sa = cnet_core_find_session(&a, "node-b");
    cnet_session *sb = cnet_core_find_session(&b, "node-a");
    TEST_ASSERT_NOT_NULL(sa);
    TEST_ASSERT_NOT_NULL(sb);

    /* Replay last encrypted frame from A to B -> bad seq -> B closes path (session enters GRACE) */
    const uint8_t *last_a = tap.a_frames[tap.n_a - 1u];
    size_t last_len = tap.a_lens[tap.n_a - 1u];
    cnet_path *pb = cnet_sess_active_path(&b, sb);
    TEST_ASSERT_NOT_NULL(pb);
    TEST_ASSERT_EQUAL_INT(CNET_OK, pair.b.host->link_rx(pair.b.link, pb->conn, last_a, last_len));
    (void)cnet_core_step(&b, 0u);
    TEST_ASSERT_NULL(cnet_core_find_session(&b, "node-a"));
    TEST_ASSERT_EQUAL_INT(CNET_SS_GRACE, b.sessions[0].state);
    cnet_core_deinit(&a);
    cnet_core_deinit(&b);

    /* Corrupted tag mid-session -> close path (session enters GRACE) */
    setup_pair(&a, &b, &pair, CNET_AUTH_PSK, CNET_AUTH_PSK, psk, psk, 16384, 512);
    TEST_ASSERT_EQUAL_INT(CNET_OK, pair.a.link->ops->connect(pair.a.link, pair.a.link->user, NULL));
    pump_both(&a, &b, &pair);
    sb = cnet_core_find_session(&b, "node-a");
    TEST_ASSERT_NOT_NULL(sb);
    pb = cnet_sess_active_path(&b, sb);
    TEST_ASSERT_NOT_NULL(pb);
    uint8_t bad_frame[CNET_HDR_SIZE + CNET_TAG_SIZE];
    cnet_hdr h = {CNET_WIRE_VERSION, CNET_T_PING, CNET_FLAG_ENC, 0x40, pb->path_sid, (uint16_t)pb->ctr_rx, 0};
    cnet_hdr_encode(&h, bad_frame);
    memset(bad_frame + CNET_HDR_SIZE, 0xAA, CNET_TAG_SIZE);
    TEST_ASSERT_EQUAL_INT(CNET_OK, pair.b.host->link_rx(pair.b.link, pb->conn, bad_frame, sizeof(bad_frame)));
    (void)cnet_core_step(&b, 0u);
    TEST_ASSERT_NULL(cnet_core_find_session(&b, "node-a"));
    TEST_ASSERT_EQUAL_INT(CNET_SS_GRACE, b.sessions[0].state);
    cnet_core_deinit(&a);
    cnet_core_deinit(&b);

    /* Plain frame after keys -> E_PROTO -> close path (session enters GRACE) */
    setup_pair(&a, &b, &pair, CNET_AUTH_PSK, CNET_AUTH_PSK, psk, psk, 16384, 512);
    TEST_ASSERT_EQUAL_INT(CNET_OK, pair.a.link->ops->connect(pair.a.link, pair.a.link->user, NULL));
    pump_both(&a, &b, &pair);
    sb = cnet_core_find_session(&b, "node-a");
    TEST_ASSERT_NOT_NULL(sb);
    pb = cnet_sess_active_path(&b, sb);
    TEST_ASSERT_NOT_NULL(pb);
    uint8_t plain_ping[14];
    cnet_hdr hp = {CNET_WIRE_VERSION, CNET_T_PING, 0u, 0x40, pb->path_sid, (uint16_t)pb->ctr_rx, 4};
    cnet_hdr_encode(&hp, plain_ping);
    plain_ping[10] = 0x83;
    plain_ping[11] = 0x01;
    plain_ping[12] = 0x00;
    plain_ping[13] = 0x00;
    TEST_ASSERT_EQUAL_INT(CNET_OK, pair.b.host->link_rx(pair.b.link, pb->conn, plain_ping, sizeof(plain_ping)));
    (void)cnet_core_step(&b, 0u);
    TEST_ASSERT_NULL(cnet_core_find_session(&b, "node-a"));
    TEST_ASSERT_EQUAL_INT(CNET_SS_GRACE, b.sessions[0].state);
    cnet_core_deinit(&a);
    cnet_core_deinit(&b);
}

static void test_chunking_max200_oversize_and_cache(void)
{
    uint8_t psk[32];
    memset(psk, 0x44, 32);

    /* Peer max_frame=200 causes B (esp32) to send 4 OFFER chunks */
    cnet_core a, b;
    sim_link_pair pair;
    setup_pair(&a, &b, &pair, CNET_AUTH_PSK, CNET_AUTH_PSK, psk, psk, 200, 512);
    tap_log tap = {0};
    sim_link_set_tap(&pair, tap_cb, &tap);

    TEST_ASSERT_EQUAL_INT(CNET_OK, pair.a.link->ops->connect(pair.a.link, pair.a.link->user, NULL));
    pump_both(&a, &b, &pair);
    TEST_ASSERT_NOT_NULL(cnet_core_find_session(&a, "node-b"));
    TEST_ASSERT_NOT_NULL(cnet_core_find_session(&b, "node-a"));
    TEST_ASSERT_EQUAL_UINT8(4u, b.sessions[0].own_chunks_total);
    cnet_session *sa200 = cnet_core_find_session(&a, "node-b");
    TEST_ASSERT_NOT_NULL(sa200);
    TEST_ASSERT_EQUAL_UINT8(7u, sa200->n_peer_inst);
    TEST_ASSERT_NOT_NULL(cnet_peer_find_instance(sa200, 2u));
    cnet_core_deinit(&a);
    cnet_core_deinit(&b);

    /* Second connection (FULL A, max_frame=16384): A cached B's descriptors so B sends full=false (1 OFFER)! */
    if (CNET_KEEP_PEER_DESC) {
        setup_pair(&a, &b, &pair, CNET_AUTH_PSK, CNET_AUTH_PSK, psk, psk, 16384, 512);
        memset(&tap, 0, sizeof(tap));
        sim_link_set_tap(&pair, tap_cb, &tap);
        TEST_ASSERT_EQUAL_INT(CNET_OK, pair.a.link->ops->connect(pair.a.link, pair.a.link->user, NULL));
        pump_both(&a, &b, &pair);
        cnet_session *sa = cnet_core_find_session(&a, "node-b");
        TEST_ASSERT_NOT_NULL(sa);
        TEST_ASSERT_TRUE(b.sessions[0].peer_cache_hit);
        TEST_ASSERT_EQUAL_UINT8(1u, b.sessions[0].own_chunks_total);
        TEST_ASSERT_EQUAL_UINT8(3u, sa->n_peer_abil);
        TEST_ASSERT_EQUAL_UINT8(7u, sa->n_peer_inst);
        const cnet_peer_inst *pi2 = cnet_peer_find_instance(sa, 2u);
        TEST_ASSERT_NOT_NULL(pi2);
        TEST_ASSERT_EQUAL_STRING("gpio2", pi2->name);
        TEST_ASSERT_TRUE(cnet_peer_inst_has_ability(pi2, cnet_peer_find_ability(sa, "cnet.gpio")->aid));
        cnet_core_deinit(&a);
        cnet_core_deinit(&b);
    }

    /* Single oversized descriptor on cold cache (max_frame = 128 -> limit = 102 < gpio 148 B) -> close E_UNSUPPORTED */
    {
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "rm -rf %s", s_tmpdir);
        (void)system(cmd);
    }
    setup_pair(&a, &b, &pair, CNET_AUTH_PSK, CNET_AUTH_PSK, psk, psk, 128, 512);
    TEST_ASSERT_EQUAL_INT(CNET_OK, pair.a.link->ops->connect(pair.a.link, pair.a.link->user, NULL));
    pump_both(&a, &b, &pair);
    TEST_ASSERT_NULL(cnet_core_find_session(&a, "node-b"));
    TEST_ASSERT_EQUAL_INT(CNET_SS_FREE, a.sessions[0].state);
    TEST_ASSERT_EQUAL_INT(CNET_SS_FREE, b.sessions[0].state);
    cnet_core_deinit(&a);
    cnet_core_deinit(&b);
}

static void test_timeouts_keepalive_and_tiebreak(void)
{
    uint8_t psk[32];
    memset(psk, 0x55, 32);
    cnet_core a, b;
    sim_link_pair pair;

    /* 1) Handshake timeout */
    setup_pair(&a, &b, &pair, CNET_AUTH_PSK, CNET_AUTH_PSK, psk, psk, 16384, 512);
    TEST_ASSERT_EQUAL_INT(CNET_OK, pair.a.link->ops->connect(pair.a.link, pair.a.link->user, NULL));
    (void)cnet_core_step(&a, 0u);
    TEST_ASSERT_EQUAL_INT(CNET_SS_I_WAIT_HELLO_R, a.sessions[0].state);
    /* Advance past 5000ms handshake timeout without pumping B's HELLO_R */
    for (int i = 0; i < 110; i++) {
        cnet_pal_sim_advance(50u);
        (void)cnet_core_step(&a, 0u);
    }
    TEST_ASSERT_EQUAL_INT(CNET_SS_FREE, a.sessions[0].state);
    cnet_core_deinit(&a);
    cnet_core_deinit(&b);

    /* 2) Keepalive loss after 3 missed periods */
    setup_pair(&a, &b, &pair, CNET_AUTH_PSK, CNET_AUTH_PSK, psk, psk, 16384, 512);
    TEST_ASSERT_EQUAL_INT(CNET_OK, pair.a.link->ops->connect(pair.a.link, pair.a.link->user, NULL));
    pump_both(&a, &b, &pair);
    TEST_ASSERT_NOT_NULL(cnet_core_find_session(&a, "node-b"));
    /* Advance A without pumping B's PONG replies -> past hold_ms (5s): GRACE + holds released */
    for (int i = 0; i < 170; i++) {
        cnet_pal_sim_advance(50u);
        (void)cnet_core_step(&a, 0u);
    }
    TEST_ASSERT_EQUAL_INT(CNET_SS_GRACE, a.sessions[0].state);
    TEST_ASSERT_TRUE(a.sessions[0].hold_released);
    /* Advance past session_ms (30s) -> session destroyed */
    for (int i = 0; i < 460; i++) {
        cnet_pal_sim_advance(50u);
        (void)cnet_core_step(&a, 0u);
    }
    TEST_ASSERT_EQUAL_INT(CNET_SS_FREE, a.sessions[0].state);
    cnet_core_deinit(&a);
    cnet_core_deinit(&b);

    /* 3) Simultaneous duplicate-session tie-break: A (id 1) and B (id 2) both connect */
    setup_pair(&a, &b, &pair, CNET_AUTH_PSK, CNET_AUTH_PSK, psk, psk, 16384, 512);
    TEST_ASSERT_EQUAL_INT(CNET_OK, pair.a.link->ops->connect(pair.a.link, pair.a.link->user, NULL));
    TEST_ASSERT_EQUAL_INT(CNET_OK, pair.b.link->ops->connect(pair.b.link, pair.b.link->user, NULL));
    pump_both(&a, &b, &pair);
    TEST_ASSERT_NOT_NULL(cnet_core_find_session(&a, "node-b"));
    TEST_ASSERT_NOT_NULL(cnet_core_find_session(&b, "node-a"));
    /* Only ONE session survives on each side, and it's the one A initiated */
    int a_ready = 0, b_ready = 0;
    for (size_t i = 0; i < CNET_MAX_SESSIONS; i++) {
        if (a.sessions[i].state == CNET_SS_READY) {
            a_ready++;
            TEST_ASSERT_TRUE(a.sessions[i].initiator);
        }
        if (b.sessions[i].state == CNET_SS_READY) {
            b_ready++;
            TEST_ASSERT_FALSE(b.sessions[i].initiator);
        }
    }
    TEST_ASSERT_EQUAL_INT(1, a_ready);
    TEST_ASSERT_EQUAL_INT(1, b_ready);
    cnet_core_deinit(&a);
    cnet_core_deinit(&b);
}

int main(void)
{
    UNITY_BEGIN();
#if CNET_MAX_FRAME >= 16384u
    RUN_TEST(test_psk_transcript_byte_exact);
#endif
    RUN_TEST(test_none_mode_and_one_byte_delivery);
    RUN_TEST(test_wrong_psk_and_mode_mismatch);
    RUN_TEST(test_security_tamper_replay_plain_after_keys);
    RUN_TEST(test_chunking_max200_oversize_and_cache);
    RUN_TEST(test_timeouts_keepalive_and_tiebreak);
    return UNITY_END();
}
