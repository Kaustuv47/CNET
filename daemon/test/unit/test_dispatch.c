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
    snprintf(s_tmpdir, sizeof(s_tmpdir), "/tmp/cnet_disp_%d", (int)getpid());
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

/* ---------------- helper callbacks & fixture plugin ---------------- */

typedef struct call_rec {
    bool        done;
    cnet_status st;
    uint8_t     res[CNET_MAX_PAYLOAD];
    size_t      res_len;
    int         count;
} call_rec;

static void on_call_res(void *user, cnet_status st, const uint8_t *results, size_t n)
{
    call_rec *r = (call_rec *)user;
    r->done = true;
    r->st = st;
    r->count++;
    if (results && n > 0u && n <= sizeof(r->res)) {
        memcpy(r->res, results, n);
        r->res_len = n;
    } else {
        r->res_len = 0u;
    }
}

typedef struct ev_rec {
    int      count;
    uint16_t aid;
    uint16_t inst;
    uint8_t  ev_id;
    uint8_t  fields[128];
    size_t   fields_len;
    uint64_t ts_us;
} ev_rec;

static void on_event_rx(void *user, const cnet_session *s, uint16_t aid, uint16_t inst,
                        uint8_t ev_id, const uint8_t *fields, size_t n, uint64_t ts_us)
{
    (void)s;
    ev_rec *er = (ev_rec *)user;
    er->count++;
    er->aid = aid;
    er->inst = inst;
    er->ev_id = ev_id;
    er->ts_us = ts_us;
    if (fields && n > 0u && n <= sizeof(er->fields)) {
        memcpy(er->fields, fields, n);
        er->fields_len = n;
    }
}

typedef struct tap_frames {
    uint8_t a_frames[16][1024];
    size_t  a_lens[16];
    size_t  n_a;
    uint8_t b_frames[16][1024];
    size_t  b_lens[16];
    size_t  n_b;
    int     reply_count;
} tap_frames;

static void tap_cb(void *u, bool from_a, const uint8_t *frame, size_t n)
{
    tap_frames *tf = (tap_frames *)u;
    if (from_a && tf->n_a < 16u && n <= 1024u) {
        memcpy(tf->a_frames[tf->n_a], frame, n);
        tf->a_lens[tf->n_a++] = n;
    } else if (!from_a && tf->n_b < 16u && n <= 1024u) {
        memcpy(tf->b_frames[tf->n_b], frame, n);
        tf->b_lens[tf->n_b++] = n;
    }
    if (n >= CNET_HDR_SIZE &&
        (frame[1] == CNET_T_REPLY ||
         (frame[1] == CNET_T_SREL && (frame[2] & CNET_FLAG_ENC) == 0u &&
          n >= CNET_HDR_SIZE + CNET_SREL_HDR_SIZE && frame[CNET_HDR_SIZE + 4u] == CNET_T_REPLY))) {
        tf->reply_count++;
    }
}

typedef struct disp_state {
    cnet_ctx        *ctx;
    const cnet_host *host;
    cnet_abil_h     *abil;
    cnet_abil_h     *gone_abil;
    int              blocking_runs;
    bool             should_unregister;
} disp_state;

static disp_state *s_last_disp = NULL;

static cnet_status op_echo_types(cnet_ctx *ctx, void *user, const cnet_call *call,
                                 cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    uint64_t u64 = 0;
    int32_t i32 = 0;
    bool bv = false;
    double dv = 0.0;
    const char *sv = NULL;
    size_t sn = 0;
    const uint8_t *bp = NULL;
    size_t bn = 0;
    uint16_t opt = 77u;

    if (cnet_arg_u64(args, &u64) != CNET_OK ||
        cnet_arg_i32(args, &i32) != CNET_OK ||
        cnet_arg_bool(args, &bv) != CNET_OK ||
        cnet_arg_f64(args, &dv) != CNET_OK ||
        cnet_arg_str(args, &sv, &sn) != CNET_OK ||
        cnet_arg_bytes(args, &bp, &bn) != CNET_OK ||
        cnet_arg_u16_opt(args, &opt) != CNET_OK) {
        return CNET_E_ARGS;
    }
    if (cnet_args_remaining(args) != 0u) {
        return CNET_E_ARGS;
    }

    (void)cnet_reply_u64(reply, u64);
    (void)cnet_reply_i32(reply, i32);
    (void)cnet_reply_bool(reply, bv);
    (void)cnet_reply_f64(reply, dv);
    (void)cnet_reply_str(reply, sv, sn);
    (void)cnet_reply_bytes(reply, bp, bn);
    return cnet_reply_u16(reply, opt);
}

static cnet_status op_skip_opt(cnet_ctx *ctx, void *user, const cnet_call *call,
                               cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    uint8_t a = 0u;
    uint16_t b = 55u;
    uint32_t c = 99u;
    if (cnet_arg_u8(args, &a) != CNET_OK ||
        cnet_arg_u16_opt(args, &b) != CNET_OK ||
        cnet_arg_u32_opt(args, &c) != CNET_OK ||
        cnet_args_remaining(args) != 0u) {
        return CNET_E_ARGS;
    }
    (void)cnet_reply_u8(reply, a);
    (void)cnet_reply_u16(reply, b);
    return cnet_reply_u32(reply, c);
}

static cnet_status op_return_status(cnet_ctx *ctx, void *user, const cnet_call *call,
                                    cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    (void)reply;
    int32_t code = 0;
    if (cnet_arg_i32(args, &code) != CNET_OK) {
        return CNET_E_ARGS;
    }
    return (cnet_status)code;
}

static cnet_status op_slow_overrun(cnet_ctx *ctx, void *user, const cnet_call *call,
                                   cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)args;
    cnet_pal_sim_advance(call->op_timeout_ms + 50u);
    return cnet_reply_u8(reply, 1u);
}

static cnet_status op_overflow_reply(cnet_ctx *ctx, void *user, const cnet_call *call,
                                     cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    uint8_t mode = 0u;
    if (cnet_arg_u8(args, &mode) != CNET_OK) {
        return CNET_E_ARGS;
    }
    size_t sp = cnet_reply_space(reply);
    static uint8_t blob[20000];
    memset(blob, 0x5Au, sizeof(blob));
    if (mode == 0u) {
        size_t over = (sp + 64u < sizeof(blob)) ? (sp + 64u) : sizeof(blob);
        cnet_status st = cnet_reply_bytes(reply, blob, over);
        return st;
    }
    /* Exact space() fits! */
    return cnet_reply_bytes(reply, blob, sp);
}

static cnet_status op_blocking_echo(cnet_ctx *ctx, void *user, const cnet_call *call,
                                    cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)call;
    disp_state *ds = (disp_state *)user;
    if (ds) {
        ds->blocking_runs++;
    }
    uint32_t val = 0u;
    if (cnet_arg_u32(args, &val) != CNET_OK) {
        return CNET_E_ARGS;
    }
    return cnet_reply_u32(reply, val + 100u);
}

static cnet_status op_emit_ev(cnet_ctx *ctx, void *user, const cnet_call *call,
                              cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)reply;
    disp_state *ds = (disp_state *)user;
    uint16_t target_sess = 0u;
    if (cnet_arg_u16(args, &target_sess) != CNET_OK) {
        return CNET_E_ARGS;
    }
    uint8_t fields[4] = {0x81u, 0x18u, 0x2Au}; /* [42] */
    return ds->host->emit_event(ds->ctx, ds->abil, target_sess, call->instance,
                                1u, fields, 3u, ds->host->now_us());
}

static cnet_status op_gone_noop(cnet_ctx *ctx, void *user, const cnet_call *call,
                                cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    (void)args;
    (void)reply;
    return CNET_OK;
}

static const cnet_op s_disp_ops[] = {
    {1u, "echo_types", "u:u64,i:i32,b:bool,f:f64,s:str,p:bytes,o:u16?", "", 0u, op_echo_types},
    {2u, "ret_status", "code:i32", "", 0u, op_return_status},
    {3u, "overrun", "", "v:u8", 0u, op_slow_overrun},
    {4u, "overflow", "mode:u8", "b:bytes", 0u, op_overflow_reply},
    {5u, "blk_echo", "v:u32", "v:u32", CNET_OPF_BLOCKING, op_blocking_echo},
    {6u, "mutate", "code:i32", "", CNET_OPF_MUTATING, op_return_status},
    {7u, "emit", "sess:u16", "", 0u, op_emit_ev},
    {8u, "skip_opt", "a:u8,b:u16?,c:u32?", "a:u8,b:u16,c:u32", 0u, op_skip_opt},
};

static const cnet_evdef s_disp_evs[] = {
    {1u, "ping_ev", "v:u8"},
};

static const cnet_ability s_disp_abil = {
    "test.disp", {1u, 2u, 3u, 4u}, "Dispatch test capability", s_disp_ops, 8u, s_disp_evs, 1u, NULL, 0u
};

static const cnet_op s_gone_ops[] = {
    {1u, "noop", "", "", 0u, op_gone_noop},
};
static const cnet_ability s_gone_abil = {
    "test.gone", {1u, 0u, 0u, 0u}, "Transient test capability", s_gone_ops, 1u, NULL, 0u, NULL, 0u
};

static cnet_status disp_plug_init(cnet_ctx *ctx, const cnet_host *host, void **state)
{
    disp_state *ds = (disp_state *)calloc(1u, sizeof(*ds));
    if (!ds) {
        return CNET_E_NOMEM;
    }
    ds->ctx = ctx;
    ds->host = host;
    cnet_status st = host->ability_register(ctx, &s_disp_abil, ds, &ds->abil);
    if (st == CNET_OK) {
        for (uint16_t iid = 1u; iid <= 3u && st == CNET_OK; iid++) {
            cnet_inst_h *ih = NULL;
            cnet_instance_def def = {iid, NULL, NULL, 0u};
            st = host->instance_register(ctx, &def, &ih);
            if (st == CNET_OK) {
                st = host->instance_bind(ctx, ih, ds->abil);
            }
        }
    }
    if (st == CNET_OK) {
        st = host->ability_register(ctx, &s_gone_abil, ds, &ds->gone_abil);
        if (st == CNET_OK) {
            cnet_inst_h *ih0 = NULL;
            cnet_instance_def def0 = {0u, "node", NULL, 0u};
            st = host->instance_register(ctx, &def0, &ih0);
            if (st == CNET_OK) {
                st = host->instance_bind(ctx, ih0, ds->gone_abil);
            }
        }
    }
    if (st != CNET_OK) {
        free(ds);
        return st;
    }
    s_last_disp = ds;
    *state = ds;
    return CNET_OK;
}

static void disp_plug_stop(void *state)
{
    if (s_last_disp == state) {
        s_last_disp = NULL;
    }
    free(state);
}

static const cnet_plugin s_disp_plugin = {
    CNET_ABI_VERSION,
    sizeof(cnet_plugin),
    CNET_PLUGIN_KIND_APP,
    "disp_test",
    "1.0.0",
    disp_plug_init,
    NULL,
    disp_plug_stop,
    NULL
};

/* ---------------- helpers ---------------- */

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

static void pump_all(cnet_core *a, cnet_core *b, sim_link_pair *pair)
{
    for (int i = 0; i < 64; i++) {
        cnet_pal_sim_run_workers();
        bool p = sim_link_pump(pair);
        cnet_status sa = cnet_core_step(a, 0u);
        p |= sim_link_pump(pair);
        cnet_status sb = cnet_core_step(b, 0u);
        if (!p && sa == CNET_E_TIMEOUT && sb == CNET_E_TIMEOUT &&
            pair->conns[0].rx_count == 0u && pair->conns[1].rx_count == 0u) {
            break;
        }
    }
}

static void pump_steps_no_workers(cnet_core *a, cnet_core *b, sim_link_pair *pair)
{
    for (int i = 0; i < 32; i++) {
        (void)sim_link_pump(pair);
        (void)cnet_core_step(a, 0u);
        (void)sim_link_pump(pair);
        (void)cnet_core_step(b, 0u);
    }
}

/* ---------------- tests ---------------- */

#if CNET_MAX_FRAME >= 16384u
static void test_call_reply_golden_transcript_exact(void)
{
    uint8_t psk[32], id_i[8], id_r[8], n_i[16], n_r[16];
    size_t len = 0u;
    TEST_ASSERT_TRUE(golden_get("psk", psk, sizeof(psk), &len) && len == 32u);
    TEST_ASSERT_TRUE(golden_get("node_id_initiator", id_i, sizeof(id_i), &len) && len == 8u);
    TEST_ASSERT_TRUE(golden_get("node_id_responder", id_r, sizeof(id_r), &len) && len == 8u);
    TEST_ASSERT_TRUE(golden_get("nonce_initiator", n_i, sizeof(n_i), &len) && len == 16u);
    TEST_ASSERT_TRUE(golden_get("nonce_responder", n_r, sizeof(n_r), &len) && len == 16u);

    uint8_t rand_script[32];
    memcpy(rand_script, n_i, 16u);
    memcpy(rand_script + 16u, n_r, 16u);
    cnet_pal_sim_set_random(rand_script, sizeof(rand_script));

    sim_link_pair pair;
    sim_link_pair_init(&pair);
    tap_frames tap = {0};
    sim_link_set_tap(&pair, tap_cb, &tap);

    static const char *all_star[] = {"*"};
    static cnet_export_rule rule = {NULL, all_star, 1u};

    const cnet_plugin *tbl_a[] = {sim_link_plugin_a(&pair), NULL};
    const cnet_plugin *tbl_app_a[] = {cnet_app_plugin_entry_testfix(), NULL};
    cnet_core a;
    cnet_config ca = {0};
    strcpy(ca.name, "mac-dev");
    memcpy(ca.node_id, id_i, 8u);
    ca.auth_mode = CNET_AUTH_NONE | CNET_AUTH_PSK;
    memcpy(ca.psk, psk, 32u);
    ca.psk_len = 32u;
    ca.max_frame = 16384u;
    ca.profile_set = true;
    ca.profile = CNET_PROFILE_ID_FULL;
    ca.export_rules = &rule;
    ca.n_export_rules = 1u;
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
    memcpy(cb.node_id, id_r, 8u);
    cb.auth_mode = CNET_AUTH_NONE | CNET_AUTH_PSK;
    memcpy(cb.psk, psk, 32u);
    cb.psk_len = 32u;
    cb.max_frame = 512u;
    cb.profile_set = true;
    cb.profile = CNET_PROFILE_ID_LITE;
    cb.export_rules = &rule;
    cb.n_export_rules = 1u;
    cb.static_com_plugins = tbl_b;
    cb.static_app_plugins = tbl_app_b;
    cb.cfg_get = cfg_esp_fn;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&b, &cb));
    b.next_sid = 3u;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&b));

    TEST_ASSERT_EQUAL_INT(CNET_OK, pair.a.link->ops->connect(pair.a.link, pair.a.link->user, NULL));
    pump_all(&a, &b, &pair);

    cnet_session *sa = cnet_core_find_session(&a, "esp32-a1b2");
    TEST_ASSERT_NOT_NULL(sa);
    sa->next_call_id = 7u;

    /* Call gpio(aid=2).write(op=1) inst=1 op_timeout=100ms args={1: 1} */
    uint8_t args_cbor[3] = {0xA1u, 0x01u, 0x01u};
    call_rec rec = {0};
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, 2u, 1u, 1u, args_cbor, sizeof(args_cbor),
                                                  100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);

    TEST_ASSERT_TRUE(rec.done);
    TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);
    TEST_ASSERT_EQUAL_size_t(1u, rec.res_len);
    TEST_ASSERT_EQUAL_UINT8(0x80u, rec.res[0]);

    TEST_ASSERT_EQUAL_size_t(6u, tap.n_a);
    TEST_ASSERT_EQUAL_size_t(7u, tap.n_b);

    uint8_t exp[512];
    size_t elen = 0u;
    TEST_ASSERT_TRUE(golden_get("frame_I_5_CALL", exp, sizeof(exp), &elen));
    TEST_ASSERT_EQUAL_size_t(elen, tap.a_lens[5]);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, tap.a_frames[5], elen);

    TEST_ASSERT_TRUE(golden_get("frame_R_6_REPLY", exp, sizeof(exp), &elen));
    TEST_ASSERT_EQUAL_size_t(elen, tap.b_lens[6]);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, tap.b_frames[6], elen);

    cnet_core_deinit(&a);
    cnet_core_deinit(&b);
}
#endif

static void setup_disp_pair(cnet_core *a, cnet_core *b, sim_link_pair *pair,
                            const cnet_export_rule *b_rules, size_t n_b_rules,
                            disp_state **ds_out)
{
    sim_link_pair_init(pair);
    static const char *all_star[] = {"*"};
    static cnet_export_rule all_rule = {NULL, all_star, 1u};
    static const cnet_plugin *tbl_a[2];
    static const cnet_plugin *tbl_b[2];
    static const cnet_plugin *tbl_app_a[2];
    static const cnet_plugin *tbl_app_b[3];
    tbl_a[0] = sim_link_plugin_a(pair);
    tbl_a[1] = NULL;
    tbl_app_a[0] = cnet_app_plugin_entry_testfix();
    tbl_app_a[1] = NULL;
    tbl_b[0] = sim_link_plugin_b(pair);
    tbl_b[1] = NULL;
    tbl_app_b[0] = &s_disp_plugin;
    tbl_app_b[1] = cnet_app_plugin_entry_testfix();
    tbl_app_b[2] = NULL;

    uint8_t psk[32];
    memset(psk, 0x77, sizeof(psk));

    cnet_config ca = {0};
    strcpy(ca.name, "node-a");
    ca.node_id[7] = 1u;
    ca.auth_mode = CNET_AUTH_PSK;
    memcpy(ca.psk, psk, 32u);
    ca.psk_len = 32u;
    ca.export_rules = &all_rule;
    ca.n_export_rules = 1u;
    ca.static_com_plugins = tbl_a;
    ca.static_app_plugins = tbl_app_a;
    ca.cfg_get = cfg_mac_fn;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(a, &ca));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(a));

    cnet_config cb = {0};
    strcpy(cb.name, "node-b");
    cb.node_id[7] = 2u;
    cb.auth_mode = CNET_AUTH_PSK;
    memcpy(cb.psk, psk, 32u);
    cb.psk_len = 32u;
    cb.export_rules = b_rules ? b_rules : &all_rule;
    cb.n_export_rules = b_rules ? n_b_rules : 1u;
    cb.static_com_plugins = tbl_b;
    cb.static_app_plugins = tbl_app_b;
    cb.cfg_get = cfg_esp_fn;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(b, &cb));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(b));

    if (ds_out) {
        *ds_out = s_last_disp;
    }

    TEST_ASSERT_EQUAL_INT(CNET_OK, pair->a.link->ops->connect(pair->a.link, pair->a.link->user, NULL));
    pump_all(a, b, pair);
}

static void test_dispatch_steps_1_to_10_and_errors(void)
{
    cnet_core a, b;
    sim_link_pair pair;
    disp_state *ds = NULL;
    static const char *ro_entries[] = {"test.disp:ro", "cnet.gpio"};
    static cnet_export_rule ro_rule = {"node-a", ro_entries, 2u};
    setup_disp_pair(&a, &b, &pair, &ro_rule, 1u, &ds);
    TEST_ASSERT_NOT_NULL(ds);

    cnet_session *sa = cnet_core_find_session(&a, "node-b");
    cnet_session *sb = cnet_core_find_session(&b, "node-a");
    TEST_ASSERT_NOT_NULL(sa);
    TEST_ASSERT_NOT_NULL(sb);

    const cnet_peer_abil *pa_disp = cnet_peer_find_ability(sa, "test.disp");
    TEST_ASSERT_NOT_NULL(pa_disp);
    uint16_t disp_aid = pa_disp->aid;

    /* Find unknown/unexported aid on B for test.gone */
    cnet_local_abil *gone_local = cnet_abil_by_name(&b.abil, "test.gone");
    TEST_ASSERT_NOT_NULL(gone_local);

    /* Inject raw CALL to test steps 1..8 directly on dispatcher */
    call_rec rec = {0};

    /* Inject test.gone into sa peer_abil temporarily to send wire CALL for unexported ability -> E_PERM */
    sa->peer_abil[sa->n_peer_abil].aid = gone_local->aid;
    strcpy(sa->peer_abil[sa->n_peer_abil].name, "test.gone");
    sa->n_peer_abil++;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, gone_local->aid, 0u, 1u, NULL, 0u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_TRUE(rec.done);
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, rec.st);

    /* Unregister test.gone -> E_GONE */
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_abil_unregister(&b.abil, gone_local));
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, gone_local->aid, 0u, 1u, NULL, 0u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_TRUE(rec.done);
    TEST_ASSERT_EQUAL_INT(CNET_E_GONE, rec.st);

    /* Unknown aid via call on unused aid 99 -> local E_NOENT; inject to test remote step 4 E_NOENT */
    TEST_ASSERT_EQUAL_INT(CNET_E_NOENT, cnet_core_call(&a, sa, 99u, 0u, 1u, NULL, 0u, 100u, on_call_res, &rec));
    sa->peer_abil[sa->n_peer_abil].aid = 99u;
    strcpy(sa->peer_abil[sa->n_peer_abil].name, "fake");
    sa->n_peer_abil++;
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, 99u, 0u, 1u, NULL, 0u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_E_NOENT, rec.st);

    /* Step 1: drop CALL when session state != READY */
    {
        cnet_sstate saved_state = sb->state;
        sb->state = CNET_SS_OFFERING;
        uint8_t empty[1] = {0xA0u};
        cnet_msg_call mc = {900u, disp_aid, 1u, 3u, empty, sizeof(empty), 100u};
        cnet_dispatch_call(&b, sb, cnet_sess_active_path(&b, sb), &mc); /* must safely drop */
        sb->state = saved_state;
    }

    /* Step 5: bad instance (9 outside 1-3) -> E_NOENT */
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, disp_aid, 9u, 2u, (const uint8_t *)"\xA1\x01\x00", 3u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_E_NOENT, rec.st);

    /* Step 6: bad op_id -> E_NOENT */
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, disp_aid, 1u, 99u, NULL, 0u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_E_NOENT, rec.st);

    /* Step 6: :ro export blocks MUTATING op -> E_PERM */
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, disp_aid, 1u, 6u, (const uint8_t *)"\xA1\x01\x00", 3u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, rec.st);

    /* Step 7: bad args -> E_ARGS */
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, disp_aid, 1u, 2u, NULL, 0u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_E_ARGS, rec.st);

    /* Step 9/10: return each status including internal CNET_E_NOMEM mapped to CNET_E_IO */
    const cnet_status in_codes[] = {CNET_OK, CNET_E_PERM, CNET_E_NOENT, CNET_E_ARGS, CNET_E_BUSY, CNET_E_IO, CNET_E_UNSUPPORTED, CNET_E_NOMEM};
    const cnet_status exp_codes[] = {CNET_OK, CNET_E_PERM, CNET_E_NOENT, CNET_E_ARGS, CNET_E_BUSY, CNET_E_IO, CNET_E_UNSUPPORTED, CNET_E_IO};
    for (size_t i = 0u; i < sizeof(in_codes) / sizeof(in_codes[0]); i++) {
        uint8_t abuf[16];
        cbor_w aw;
        cbor_w_init(&aw, abuf, sizeof(abuf));
        cbor_w_map(&aw, 1u);
        cbor_w_uint(&aw, 1u);
        cbor_w_int(&aw, in_codes[i]);
        memset(&rec, 0, sizeof(rec));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, disp_aid, 1u, 2u, abuf, cbor_w_len(&aw), 100u, on_call_res, &rec));
        pump_all(&a, &b, &pair);
        TEST_ASSERT_TRUE(rec.done);
        TEST_ASSERT_EQUAL_INT(exp_codes[i], rec.st);
    }

    /* Typed arg/reply round-trip with optional arg omitted (keeps default 77) and integer passed to f64 */
    {
        uint8_t abuf[96];
        cbor_w aw;
        cbor_w_init(&aw, abuf, sizeof(abuf));
        cbor_w_map(&aw, 6u);
        cbor_w_uint(&aw, 1u);
        cbor_w_uint(&aw, 123456789012ull);
        cbor_w_uint(&aw, 2u);
        cbor_w_int(&aw, -42);
        cbor_w_uint(&aw, 3u);
        cbor_w_bool(&aw, true);
        cbor_w_uint(&aw, 4u);
        cbor_w_int(&aw, -5); /* integer accepted by f64 arg reader */
        cbor_w_uint(&aw, 5u);
        cbor_w_cstr(&aw, "hi");
        const uint8_t rawb[3] = {0xAAu, 0xBBu, 0xCCu};
        cbor_w_uint(&aw, 6u);
        cbor_w_bstr(&aw, rawb, sizeof(rawb));

        memset(&rec, 0, sizeof(rec));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, disp_aid, 2u, 1u, abuf, cbor_w_len(&aw), 200u, on_call_res, &rec));
        pump_all(&a, &b, &pair);
        TEST_ASSERT_TRUE(rec.done);
        TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);

        cbor_r rr;
        cbor_r_init(&rr, rec.res, rec.res_len);
        size_t n = 0u;
        uint64_t u64 = 0u, uopt = 0u;
        int64_t i32 = 0;
        bool bv = false;
        double dv = 0.0;
        const char *sp = NULL;
        size_t sn = 0u;
        const uint8_t *bp = NULL;
        size_t bn = 0u;
        TEST_ASSERT_TRUE(cbor_r_array(&rr, &n) && n == 7u);
        TEST_ASSERT_TRUE(cbor_r_uint(&rr, &u64) && u64 == 123456789012ull);
        TEST_ASSERT_TRUE(cbor_r_int(&rr, &i32) && i32 == -42);
        TEST_ASSERT_TRUE(cbor_r_bool(&rr, &bv) && bv);
        TEST_ASSERT_TRUE(cbor_r_f64(&rr, &dv));
        TEST_ASSERT_DOUBLE_WITHIN(0.001, -5.0, dv);
        TEST_ASSERT_TRUE(cbor_r_tstr(&rr, &sp, &sn) && sn == 2u && memcmp(sp, "hi", 2u) == 0);
        TEST_ASSERT_TRUE(cbor_r_bstr(&rr, &bp, &bn) && bn == 3u && memcmp(bp, rawb, 3u) == 0);
        TEST_ASSERT_TRUE(cbor_r_uint(&rr, &uopt) && uopt == 77u);
    }

    /* Keyed optional skipping: pass {1: 9, 3: 500}, skipping key 2 -> b keeps default 55, c becomes 500! */
    {
        uint8_t abuf[32];
        cbor_w aw;
        cbor_w_init(&aw, abuf, sizeof(abuf));
        cbor_w_map(&aw, 2u);
        cbor_w_uint(&aw, 1u);
        cbor_w_uint(&aw, 9u);
        cbor_w_uint(&aw, 3u);
        cbor_w_uint(&aw, 500u);
        memset(&rec, 0, sizeof(rec));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, disp_aid, 1u, 8u, abuf, cbor_w_len(&aw), 0u, on_call_res, &rec));
        pump_all(&a, &b, &pair);
        TEST_ASSERT_TRUE(rec.done);
        TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);
        cbor_r rr;
        cbor_r_init(&rr, rec.res, rec.res_len);
        size_t n = 0u;
        uint64_t a_out = 0u, b_out = 0u, c_out = 0u;
        TEST_ASSERT_TRUE(cbor_r_array(&rr, &n) && n == 3u);
        TEST_ASSERT_TRUE(cbor_r_uint(&rr, &a_out) && a_out == 9u);
        TEST_ASSERT_TRUE(cbor_r_uint(&rr, &b_out) && b_out == 55u);
        TEST_ASSERT_TRUE(cbor_r_uint(&rr, &c_out) && c_out == 500u);
    }

    /* Deadline overrun -> E_TIMEOUT */
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, disp_aid, 1u, 3u, NULL, 0u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_TRUE(rec.done);
    TEST_ASSERT_EQUAL_INT(CNET_E_TIMEOUT, rec.st);

    /* Results overflow -> CNET_E_OVERFLOW mapped to CNET_E_IO */
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, disp_aid, 1u, 4u, (const uint8_t *)"\xA1\x01\x00", 3u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_TRUE(rec.done);
    TEST_ASSERT_EQUAL_INT(CNET_E_IO, rec.st);

    /* Results exact space() fits -> CNET_OK */
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, disp_aid, 1u, 4u, (const uint8_t *)"\xA1\x01\x01", 3u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_TRUE(rec.done);
    TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);

    cnet_core_deinit(&a);
    cnet_core_deinit(&b);
}

static void test_blocking_cancel_timeout_close_and_concurrent(void)
{
    cnet_core a, b;
    sim_link_pair pair;
    disp_state *ds = NULL;
    setup_disp_pair(&a, &b, &pair, NULL, 0u, &ds);

    cnet_session *sa = cnet_core_find_session(&a, "node-b");
    cnet_session *sb = cnet_core_find_session(&b, "node-a");
    TEST_ASSERT_NOT_NULL(sa);
    TEST_ASSERT_NOT_NULL(sb);
    uint16_t disp_aid = cnet_peer_find_ability(sa, "test.disp")->aid;

    /* 1) BLOCKING op completes asynchronously via worker -> CALL_DONE */
    call_rec rec = {0};
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, disp_aid, 1u, 5u, (const uint8_t *)"\xA1\x01\x07", 3u, 500u, on_call_res, &rec));
    pump_steps_no_workers(&a, &b, &pair);
    TEST_ASSERT_FALSE(rec.done);
    TEST_ASSERT_EQUAL_INT(0, ds->blocking_runs);
    cnet_pal_sim_run_workers();
    pump_steps_no_workers(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(1, ds->blocking_runs);
    TEST_ASSERT_TRUE(rec.done);
    TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);
    {
        cbor_r rr;
        cbor_r_init(&rr, rec.res, rec.res_len);
        size_t n = 0u;
        uint64_t v = 0u;
        TEST_ASSERT_TRUE(cbor_r_array(&rr, &n) && n == 1u);
        TEST_ASSERT_TRUE(cbor_r_uint(&rr, &v) && v == 107u);
    }

    /* 2) CANCEL before worker completes -> reply suppressed */
    tap_frames tap = {0};
    sim_link_set_tap(&pair, tap_cb, &tap);
    uint32_t cancel_cid = sa->next_call_id;
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, disp_aid, 1u, 5u, (const uint8_t *)"\xA1\x01\x08", 3u, 500u, on_call_res, &rec));
    uint8_t cbuf[16];
    cbor_w cw;
    cbor_w_init(&cw, cbuf, sizeof(cbuf));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_enc_u32(&cw, cancel_cid));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_sess_send(&a, sa, CNET_T_CANCEL, CNET_QOS(CNET_QOS_REL, 0u), cbuf, cbor_w_len(&cw)));
    pump_steps_no_workers(&a, &b, &pair);
    cnet_pal_sim_run_workers();
    pump_steps_no_workers(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(0, tap.reply_count);
    TEST_ASSERT_FALSE(rec.done);
    /* Clean up cancelled caller slot manually or let timeout expire */
    cnet_pal_sim_advance(600u);
    pump_all(&a, &b, &pair);
    TEST_ASSERT_TRUE(rec.done);
    TEST_ASSERT_EQUAL_INT(CNET_E_TIMEOUT, rec.st);

    /* 3) Unknown call_id REPLY & late REPLY after timeout ignored cleanly */
    {
        uint8_t rpay[16];
        cbor_w rw;
        cbor_w_init(&rw, rpay, sizeof(rpay));
        cnet_msg_reply fake = {0x9999u, CNET_OK, (const uint8_t *)"\x80", 1u};
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_enc_reply(&rw, &fake));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_sess_send(&b, sb, CNET_T_REPLY, CNET_QOS(CNET_QOS_REL, 0u), rpay, cbor_w_len(&rw)));
        fake.call_id = cancel_cid; /* already timed out */
        cbor_w_init(&rw, rpay, sizeof(rpay));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_enc_reply(&rw, &fake));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_sess_send(&b, sb, CNET_T_REPLY, CNET_QOS(CNET_QOS_REL, 0u), rpay, cbor_w_len(&rw)));
        pump_all(&a, &b, &pair);
    }

    /* 4) CNET_MAX_CALLS concurrent calls + overflow on (CNET_MAX_CALLS + 1) */
    {
        static call_rec many[CNET_MAX_CALLS + 1];
        memset(many, 0, sizeof(many));
        for (size_t i = 0u; i < CNET_MAX_CALLS; i++) {
            TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, disp_aid, 1u, 5u,
                                                          (const uint8_t *)"\xA1\x01\x01", 3u, 2000u,
                                                          on_call_res, &many[i]));
        }
        TEST_ASSERT_EQUAL_INT(CNET_E_BUSY, cnet_core_call(&a, sa, disp_aid, 1u, 5u,
                                                          (const uint8_t *)"\xA1\x01\x01", 3u, 2000u,
                                                          on_call_res, &many[CNET_MAX_CALLS]));
        pump_all(&a, &b, &pair);
        for (size_t i = 0u; i < CNET_MAX_CALLS; i++) {
            TEST_ASSERT_TRUE(many[i].done);
            TEST_ASSERT_EQUAL_INT(CNET_OK, many[i].st);
        }
    }

    /* 5) Oversize CALL exceeding peer_max_frame -> CNET_E_OVERFLOW */
    {
        static uint8_t big_args[CNET_MAX_PAYLOAD];
        big_args[0] = 0xA1u;
        big_args[1] = 0x01u;
        big_args[2] = 0x59u;
        big_args[3] = 0x02u;
        big_args[4] = 0x00u; /* {1: 512B} */
        size_t need = (sa->peer_max_frame > 10u) ? sa->peer_max_frame : CNET_MAX_FRAME;
        if (need + 10u < sizeof(big_args)) {
            big_args[3] = (uint8_t)(need >> 8);
            big_args[4] = (uint8_t)(need & 0xFFu);
            TEST_ASSERT_EQUAL_INT(CNET_E_OVERFLOW,
                                  cnet_core_call(&a, sa, disp_aid, 1u, 1u, big_args, need + 5u, 100u, on_call_res, &rec));
        }
    }

    /* 6) Session closed BEFORE CALL_DONE arrives -> dropped without crash; caller enters GRACE then times out */
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, disp_aid, 1u, 5u, (const uint8_t *)"\xA1\x01\x09", 3u, 500u, on_call_res, &rec));
    pump_steps_no_workers(&a, &b, &pair);
    cnet_sess_close(&b, sb, CNET_E_PEERLOST, true);
    cnet_pal_sim_run_workers();
    pump_steps_no_workers(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_SS_GRACE, sa->state);
    cnet_pal_sim_advance(550u);
    pump_steps_no_workers(&a, &b, &pair);
    TEST_ASSERT_TRUE(rec.done);
    TEST_ASSERT_EQUAL_INT(CNET_E_TIMEOUT, rec.st);
    TEST_ASSERT_EQUAL_INT(CNET_SS_FREE, b.sessions[0].state);

    cnet_core_deinit(&a);
    cnet_core_deinit(&b);
}

static void test_core_ability_and_call_by_name(void)
{
    cnet_core a, b;
    sim_link_pair pair;
    setup_disp_pair(&a, &b, &pair, NULL, 0u, NULL);

    cnet_session *sa = cnet_core_find_session(&a, "node-b");
    TEST_ASSERT_NOT_NULL(sa);

    /* core.ping (aid 0, op 2) */
    call_rec rec = {0};
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, 0u, 0u, 2u, NULL, 0u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_TRUE(rec.done);
    TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);
    TEST_ASSERT_EQUAL_size_t(1u, rec.res_len);
    TEST_ASSERT_EQUAL_UINT8(0x80u, rec.res[0]);

    /* core.info (aid 0, op 1) */
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, 0u, 0u, 1u, NULL, 0u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);
    {
        cbor_r rr;
        cbor_r_init(&rr, rec.res, rec.res_len);
        size_t n = 0u;
        const char *nm = NULL, *ver = NULL;
        size_t nml = 0u, verl = 0u;
        uint64_t prof = 0u, up = 0u, heap = 0u;
        TEST_ASSERT_TRUE(cbor_r_array(&rr, &n) && n == 5u);
        TEST_ASSERT_TRUE(cbor_r_tstr(&rr, &nm, &nml) && nml == 6u && memcmp(nm, "node-b", 6u) == 0);
        TEST_ASSERT_TRUE(cbor_r_uint(&rr, &prof) && prof == CNET_PROFILE_ID);
        TEST_ASSERT_TRUE(cbor_r_tstr(&rr, &ver, &verl) && verl == 5u && memcmp(ver, "0.1.0", 5u) == 0);
        TEST_ASSERT_TRUE(cbor_r_uint(&rr, &up));
        TEST_ASSERT_TRUE(cbor_r_uint(&rr, &heap));
    }

    /* core.time (aid 0, op 4) */
    cnet_pal_sim_advance(250u);
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, 0u, 0u, 4u, NULL, 0u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);

    /* core.list_abilities (aid 0, op 3) */
    for (uint8_t idx = 0u; idx < sa->n_peer_abil; idx++) {
        uint8_t abuf[3] = {0xA1u, 0x01u, idx};
        memset(&rec, 0, sizeof(rec));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, 0u, 0u, 3u, abuf, sizeof(abuf), 100u, on_call_res, &rec));
        pump_all(&a, &b, &pair);
        TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);

        cbor_r rr;
        cbor_r_init(&rr, rec.res, rec.res_len);
        size_t n = 0u;
        uint64_t total = 0u;
        cnet_peer_abil decoded;
        TEST_ASSERT_TRUE(cbor_r_array(&rr, &n) && n == 2u);
        TEST_ASSERT_TRUE(cbor_r_uint(&rr, &total) && total == sa->n_peer_abil);
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_peer_abil_decode(&rr, &decoded));
        TEST_ASSERT_EQUAL_UINT16(sa->peer_abil[idx].aid, decoded.aid);
        TEST_ASSERT_EQUAL_STRING(sa->peer_abil[idx].name, decoded.name);
    }
    /* One past end -> CNET_E_NOENT */
    {
        uint8_t abuf[3] = {0xA1u, 0x01u, sa->n_peer_abil};
        memset(&rec, 0, sizeof(rec));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, 0u, 0u, 3u, abuf, sizeof(abuf), 100u, on_call_res, &rec));
        pump_all(&a, &b, &pair);
        TEST_ASSERT_EQUAL_INT(CNET_E_NOENT, rec.st);
    }

    /* Unknown op / nonzero inst on core -> E_NOENT */
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, 0u, 1u, 2u, NULL, 0u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_E_NOENT, rec.st);

    /* cnet_core_call_by_name: FULL vs LITE */
    memset(&rec, 0, sizeof(rec));
    const char *kv[2] = {"level=1", "hold_ms=500"};
    cnet_status bst = cnet_core_call_by_name(&a, "node-b", "cnet.gpio", 1u, "write", kv, 2u, 200u, on_call_res, &rec);
#if CNET_KEEP_PEER_DESC
    TEST_ASSERT_EQUAL_INT(CNET_OK, bst);
    pump_all(&a, &b, &pair);
    TEST_ASSERT_TRUE(rec.done);
    TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);

    /* Verify via cnet.core ping by name */
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call_by_name(&a, "node-b", "cnet.core", 0u, "ping", NULL, 0u, 200u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_TRUE(rec.done);
    TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);
#else
    TEST_ASSERT_EQUAL_INT(CNET_E_UNSUPPORTED, bst);
#endif

    cnet_core_deinit(&a);
    cnet_core_deinit(&b);
}

static void test_events_and_sim_scenarios(void)
{
    cnet_core a, b;
    sim_link_pair pair;
    setup_disp_pair(&a, &b, &pair, NULL, 0u, NULL);

    ev_rec er = {0};
    cnet_core_set_event_sink(&a, on_event_rx, &er);

    cnet_session *sa = cnet_core_find_session(&a, "node-b");
    cnet_session *sb = cnet_core_find_session(&b, "node-a");
    TEST_ASSERT_NOT_NULL(sa);
    TEST_ASSERT_NOT_NULL(sb);
    uint16_t disp_aid = cnet_peer_find_ability(sa, "test.disp")->aid;
    uint16_t gpio_aid = cnet_peer_find_ability(sa, "cnet.gpio")->aid;

    /* S7: emit_event to specific session and CNET_SESSION_ALL */
    uint8_t s_arg[3] = {0xA1u, 0x01u, (uint8_t)sb->index};
    call_rec rec = {0};
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, disp_aid, 2u, 7u, s_arg, sizeof(s_arg), 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);
    TEST_ASSERT_EQUAL_INT(1, er.count);
    TEST_ASSERT_EQUAL_UINT16(disp_aid, er.aid);
    TEST_ASSERT_EQUAL_UINT16(2u, er.inst);
    TEST_ASSERT_EQUAL_UINT8(1u, er.ev_id);

    uint8_t all_arg[5] = {0xA1u, 0x01u, 0x19u, 0xFFu, 0xFFu}; /* {1: 0xFFFF} */
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, disp_aid, 3u, 7u, all_arg, sizeof(all_arg), 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(2, er.count);

    /* S4: gpio.write(level=1, hold_ms=500) -> read 1 -> advance 600ms -> read 0 */
    uint8_t wargs[7] = {0xA2u, 0x01u, 0x01u, 0x02u, 0x19u, 0x01u, 0xF4u}; /* {1: 1, 2: 500} */
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, gpio_aid, 1u, 1u, wargs, sizeof(wargs), 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);

    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, gpio_aid, 1u, 2u, NULL, 0u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_EQUAL_UINT8(0x81u, rec.res[0]);
    TEST_ASSERT_EQUAL_UINT8(1u, rec.res[1]);

    cnet_pal_sim_advance(600u);
    pump_all(&a, &b, &pair);
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, gpio_aid, 1u, 2u, NULL, 0u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_EQUAL_UINT8(0u, rec.res[1]);

    /* S5: gpio.write(level=1) then drop connection -> on_peer_lost resets pin 2 to 0 */
    testfix_reset_stats();
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, gpio_aid, 2u, 1u, (const uint8_t *)"\xA1\x01\x01", 3u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);
    testfix_stats_t view = testfix_stats();
    TEST_ASSERT_EQUAL_UINT8(1u, view.gpio_levels[2]);

    cnet_sess_close(&a, sa, CNET_E_PEERLOST, true);
    pump_all(&a, &b, &pair);
    /* v5 split timers: holds release after hold_ms while session stays in GRACE */
    cnet_pal_sim_advance(CNET_HOLD_MS + 100u);
    pump_all(&a, &b, &pair);
    view = testfix_stats();
    TEST_ASSERT_EQUAL_UINT8(0u, view.gpio_levels[2]);
    TEST_ASSERT_TRUE(view.peer_lost_count >= 1u);

    cnet_core_deinit(&a);
    cnet_core_deinit(&b);

    /* S2: NONE mode without dev_export_all exports ZERO non-core abilities */
    {
        sim_link_pair_init(&pair);
        static const cnet_plugin *ta[2];
        static const cnet_plugin *tb[2];
        static const cnet_plugin *taa[2];
        static const cnet_plugin *tba[2];
        ta[0] = sim_link_plugin_a(&pair);
        ta[1] = NULL;
        taa[0] = cnet_app_plugin_entry_testfix();
        taa[1] = NULL;
        tb[0] = sim_link_plugin_b(&pair);
        tb[1] = NULL;
        tba[0] = cnet_app_plugin_entry_testfix();
        tba[1] = NULL;
        cnet_config ca = {0}, cb = {0};
        strcpy(ca.name, "u1");
        ca.node_id[7] = 1u;
        ca.auth_mode = CNET_AUTH_NONE;
        ca.static_com_plugins = ta;
        ca.static_app_plugins = taa;
        ca.cfg_get = cfg_mac_fn;
        strcpy(cb.name, "u2");
        cb.node_id[7] = 2u;
        cb.auth_mode = CNET_AUTH_NONE;
        cb.static_com_plugins = tb;
        cb.static_app_plugins = tba;
        cb.cfg_get = cfg_esp_fn;
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&a, &ca));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&a));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&b, &cb));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&b));
        TEST_ASSERT_EQUAL_INT(CNET_OK, pair.a.link->ops->connect(pair.a.link, pair.a.link->user, NULL));
        pump_all(&a, &b, &pair);
        cnet_session *s2 = cnet_core_find_session(&a, "u2");
        TEST_ASSERT_NOT_NULL(s2);
        TEST_ASSERT_EQUAL_UINT8(0u, s2->n_peer_abil);
        /* core.ping still works on unpaired! */
        memset(&rec, 0, sizeof(rec));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, s2, 0u, 0u, 2u, NULL, 0u, 100u, on_call_res, &rec));
        pump_all(&a, &b, &pair);
        TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);
        cnet_core_deinit(&a);
        cnet_core_deinit(&b);
    }
}

static cnet_status op_hetero_ping(cnet_ctx *ctx, void *user, const cnet_call *call,
                                  cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)args;
    return cnet_reply_u16(reply, call->instance);
}

static cnet_status hetero_plug_init(cnet_ctx *ctx, const cnet_host *host, void **state)
{
    (void)state;
    static const cnet_op basic_ops[2] = {
        {1u, "op1", "", "inst:u16", 0u, op_hetero_ping},
        {2u, "op2", "", "inst:u16", 0u, op_hetero_ping},
    };
    static const cnet_op ext_ops[8] = {
        {1u, "ext1", "", "inst:u16", 0u, op_hetero_ping},
        {2u, "ext2", "", "inst:u16", 0u, op_hetero_ping},
        {3u, "ext3", "", "inst:u16", 0u, op_hetero_ping},
        {4u, "ext4", "", "inst:u16", 0u, op_hetero_ping},
        {5u, "ext5", "", "inst:u16", 0u, op_hetero_ping},
        {6u, "ext6", "", "inst:u16", 0u, op_hetero_ping},
        {7u, "ext7", "", "inst:u16", 0u, op_hetero_ping},
        {8u, "ext8", "", "inst:u16", 0u, op_hetero_ping},
    };
    static const cnet_ability ab_basic = {"custom.basic", {1u, 0u, 0u, 0u}, "Basic test operations", basic_ops, 2u, NULL, 0u, NULL, 0u};
    static const cnet_ability ab_ext = {"custom.ext", {1u, 0u, 0u, 0u}, "Extended test operations", ext_ops, 8u, NULL, 0u, NULL, 0u};

    cnet_abil_h *h_basic = NULL, *h_ext = NULL;
    cnet_inst_h *i1 = NULL, *i2 = NULL;
    cnet_instance_def d1 = {1u, "inst1", NULL, 0u};
    cnet_instance_def d2 = {2u, "inst2", NULL, 0u};

    cnet_status rc = host->ability_register(ctx, &ab_basic, NULL, &h_basic);
    if (rc == CNET_OK) rc = host->ability_register(ctx, &ab_ext, NULL, &h_ext);
    if (rc == CNET_OK) rc = host->instance_register(ctx, &d1, &i1);
    if (rc == CNET_OK) rc = host->instance_register(ctx, &d2, &i2);
    if (rc == CNET_OK) rc = host->instance_bind(ctx, i1, h_basic);
    if (rc == CNET_OK) rc = host->instance_bind(ctx, i2, h_basic);
    if (rc == CNET_OK) rc = host->instance_bind(ctx, i2, h_ext);
    return rc;
}

static void test_heterogeneous_instance_dispatch(void)
{
    static const cnet_plugin p_het = {
        CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_APP, "het", "1.0", hetero_plug_init, NULL, NULL, NULL
    };
    sim_link_pair pair;
    sim_link_pair_init(&pair);
    static const char *all_star[] = {"*"};
    static cnet_export_rule rule = {NULL, all_star, 1u};
    const cnet_plugin *ta[] = {sim_link_plugin_a(&pair), NULL};
    const cnet_plugin *tb[] = {sim_link_plugin_b(&pair), NULL};
    const cnet_plugin *tba[] = {&p_het, NULL};

    cnet_core a, b;
    cnet_config ca = {0}, cb = {0};
    strcpy(ca.name, "client");
    ca.node_id[7] = 10u;
    ca.auth_mode = CNET_AUTH_PSK;
    memset(ca.psk, 0x66, 32u);
    ca.psk_len = 32u;
    ca.static_com_plugins = ta;

    strcpy(cb.name, "server");
    cb.node_id[7] = 11u;
    cb.auth_mode = CNET_AUTH_PSK;
    memset(cb.psk, 0x66, 32u);
    cb.psk_len = 32u;
    cb.export_rules = &rule;
    cb.n_export_rules = 1u;
    cb.static_com_plugins = tb;
    cb.static_app_plugins = tba;

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&a, &ca));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&a));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&b, &cb));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&b));

    TEST_ASSERT_EQUAL_INT(CNET_OK, pair.a.link->ops->connect(pair.a.link, pair.a.link->user, NULL));
    pump_all(&a, &b, &pair);

    cnet_session *sa = cnet_core_find_session(&a, "server");
    TEST_ASSERT_NOT_NULL(sa);
    const cnet_peer_abil *p_basic = cnet_peer_find_ability(sa, "custom.basic");
    const cnet_peer_abil *p_ext = cnet_peer_find_ability(sa, "custom.ext");
    TEST_ASSERT_NOT_NULL(p_basic);
    TEST_ASSERT_NOT_NULL(p_ext);
    const cnet_peer_inst *pi1 = cnet_peer_find_instance(sa, 1u);
    const cnet_peer_inst *pi2 = cnet_peer_find_instance(sa, 2u);
    TEST_ASSERT_NOT_NULL(pi1);
    TEST_ASSERT_NOT_NULL(pi2);
    TEST_ASSERT_EQUAL_UINT8(1u, pi1->n_aids);
    TEST_ASSERT_TRUE(cnet_peer_inst_has_ability(pi1, p_basic->aid));
    TEST_ASSERT_FALSE(cnet_peer_inst_has_ability(pi1, p_ext->aid));
    TEST_ASSERT_EQUAL_UINT8(2u, pi2->n_aids);
    TEST_ASSERT_TRUE(cnet_peer_inst_has_ability(pi2, p_basic->aid));
    TEST_ASSERT_TRUE(cnet_peer_inst_has_ability(pi2, p_ext->aid));

    /* Calling custom.basic/1 works, calling custom.ext/1 returns E_NOENT cleanly */
    call_rec rec = {0};
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, p_basic->aid, 1u, 2u, NULL, 0u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);

    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, p_ext->aid, 1u, 8u, NULL, 0u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_E_NOENT, rec.st);

    /* Calling custom.ext op 8 on instance 2 works! */
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, p_ext->aid, 2u, 8u, NULL, 0u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);
    TEST_ASSERT_EQUAL_UINT8(0x81u, rec.res[0]);
    TEST_ASSERT_EQUAL_UINT8(2u, rec.res[1]);

#if CNET_KEEP_PEER_DESC
    /* call_by_name rejects custom.ext on instance 1 directly, succeeds on instance 2 */
    TEST_ASSERT_EQUAL_INT(CNET_E_NOENT,
                          cnet_core_call_by_name(&a, "server", "custom.ext", 1u, "ext8", NULL, 0u, 100u, on_call_res, &rec));
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK,
                          cnet_core_call_by_name(&a, "server", "custom.ext", 2u, "ext8", NULL, 0u, 100u, on_call_res, &rec));
    pump_all(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);
#endif

    cnet_core_deinit(&a);
    cnet_core_deinit(&b);
}

int main(void)
{
    UNITY_BEGIN();
#if CNET_MAX_FRAME >= 16384u
    RUN_TEST(test_call_reply_golden_transcript_exact);
#endif
    RUN_TEST(test_dispatch_steps_1_to_10_and_errors);
    RUN_TEST(test_blocking_cancel_timeout_close_and_concurrent);
    RUN_TEST(test_core_ability_and_call_by_name);
    RUN_TEST(test_events_and_sim_scenarios);
    RUN_TEST(test_heterogeneous_instance_dispatch);
    return UNITY_END();
}
