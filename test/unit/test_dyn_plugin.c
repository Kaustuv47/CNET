#include "unity.h"
#include "cnet/cnet_core.h"
#include "cnet_pal_sim.h"
#include "sim_link.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>

#ifndef CNET_TESTFIX_MODULE_PATH
#  error "CNET_TESTFIX_MODULE_PATH must be defined"
#endif
#ifndef CNET_WIFI_MODULE_PATH
#  error "CNET_WIFI_MODULE_PATH must be defined"
#endif

static char s_datadir[128];
static char s_plugdir[128];
static char s_comdir[160];
static char s_appdir[160];

static const char *plug_ext(const char *path)
{
    const char *dot = strrchr(path, '.');
    return dot ? dot : ".so";
}

static bool copy_plugin_file(const char *src, const char *dst, time_t mtime_sec)
{
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%s.tmp", dst);
    FILE *fin = fopen(src, "rb");
    if (!fin) {
        return false;
    }
    FILE *fout = fopen(tmp, "wb");
    if (!fout) {
        fclose(fin);
        return false;
    }
    uint8_t buf[4096];
    size_t n = 0u;
    bool ok = true;
    while ((n = fread(buf, 1u, sizeof(buf), fin)) > 0u) {
        if (fwrite(buf, 1u, n, fout) != n) {
            ok = false;
            break;
        }
    }
    fclose(fin);
    if (fclose(fout) != 0) {
        ok = false;
    }
    if (!ok) {
        (void)unlink(tmp);
        return false;
    }
    if (mtime_sec > 0) {
        struct utimbuf tb;
        tb.actime = mtime_sec;
        tb.modtime = mtime_sec;
        (void)utime(tmp, &tb);
    }
    if (rename(tmp, dst) != 0) {
        (void)unlink(tmp);
        return false;
    }
    return true;
}

void setUp(void)
{
    cnet_pal_sim_reset();
    int pid = (int)getpid();
    snprintf(s_datadir, sizeof(s_datadir), "/tmp/cnet_dyn_data_%d", pid);
    snprintf(s_plugdir, sizeof(s_plugdir), "/tmp/cnet_dyn_plug_%d", pid);
    snprintf(s_comdir, sizeof(s_comdir), "%s/com", s_plugdir);
    snprintf(s_appdir, sizeof(s_appdir), "%s/app", s_plugdir);
    char cmd[320];
    snprintf(cmd, sizeof(cmd), "rm -rf %s %s", s_datadir, s_plugdir);
    (void)system(cmd);
    TEST_ASSERT_EQUAL_INT(0, mkdir(s_plugdir, 0700));
    TEST_ASSERT_EQUAL_INT(0, mkdir(s_comdir, 0700));
    TEST_ASSERT_EQUAL_INT(0, mkdir(s_appdir, 0700));
    setenv("CNET_DATA_DIR", s_datadir, 1);
}

void tearDown(void)
{
    char cmd[320];
    snprintf(cmd, sizeof(cmd), "rm -rf %s %s", s_datadir, s_plugdir);
    (void)system(cmd);
}

static const char *cfg_esp_fn(void *u, const char *k)
{
    (void)u;
    if (strcmp(k, "testfix.set") == 0) {
        return "esp32";
    }
    if (strcmp(k, "wifi.port") == 0 || strcmp(k, "wifi.mdns") == 0) {
        return "0";
    }
    return NULL;
}

typedef struct call_rec {
    bool        done;
    cnet_status st;
    uint8_t     res[CNET_MAX_PAYLOAD];
    size_t      res_len;
} call_rec;

static void on_call_res(void *user, cnet_status st, const uint8_t *results, size_t n)
{
    call_rec *r = (call_rec *)user;
    r->done = true;
    r->st = st;
    if (results && n > 0u && n <= sizeof(r->res)) {
        memcpy(r->res, results, n);
        r->res_len = n;
    } else {
        r->res_len = 0u;
    }
}

static void pump_both(cnet_core *a, cnet_core *b, sim_link_pair *pair)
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

static void advance_and_pump(cnet_core *a, cnet_core *b, sim_link_pair *pair, uint32_t total_ms)
{
    uint32_t step = 50u;
    for (uint32_t elapsed = 0u; elapsed < total_ms; elapsed += step) {
        cnet_pal_sim_advance(step);
        pump_both(a, b, pair);
    }
}

static void test_dyn_load_at_start_and_duplicate_reject(void)
{
    char p1[256], pdup[256], pbad[256];
    snprintf(p1, sizeof(p1), "%s/cnet_testfix%s", s_appdir, plug_ext(CNET_TESTFIX_MODULE_PATH));
    snprintf(pdup, sizeof(pdup), "%s/cnet_testfix_dup%s", s_appdir, plug_ext(CNET_TESTFIX_MODULE_PATH));
    snprintf(pbad, sizeof(pbad), "%s/ignored_plugin%s", s_appdir, plug_ext(CNET_TESTFIX_MODULE_PATH));

    time_t base_t = 1700000000;
    TEST_ASSERT_TRUE(copy_plugin_file(CNET_TESTFIX_MODULE_PATH, p1, base_t));
    TEST_ASSERT_TRUE(copy_plugin_file(CNET_TESTFIX_MODULE_PATH, pdup, base_t));
    TEST_ASSERT_TRUE(copy_plugin_file(CNET_TESTFIX_MODULE_PATH, pbad, base_t));

    sim_link_pair pair;
    sim_link_pair_init(&pair);

    static const char *all_star[] = {"*"};
    static cnet_export_rule rule = {NULL, all_star, 1u};

    const cnet_plugin *ta[] = {sim_link_plugin_a(&pair), NULL};
    const cnet_plugin *tb[] = {sim_link_plugin_b(&pair), NULL};

    cnet_core a, b;
    cnet_config ca = {0}, cb = {0};
    strcpy(ca.name, "node-a");
    ca.node_id[7] = 1u;
    ca.auth_mode = CNET_AUTH_PSK;
    memset(ca.psk, 0x22, 32u);
    ca.psk_len = 32u;
    ca.static_com_plugins = ta;

    strcpy(cb.name, "node-b");
    cb.node_id[7] = 2u;
    cb.auth_mode = CNET_AUTH_PSK;
    memset(cb.psk, 0x22, 32u);
    cb.psk_len = 32u;
    cb.export_rules = &rule;
    cb.n_export_rules = 1u;
    cb.plugin_dir = s_plugdir;
    cb.static_com_plugins = tb;
    cb.cfg_get = cfg_esp_fn;

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&a, &ca));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&a));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&b, &cb));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&b));

    TEST_ASSERT_EQUAL_INT(CNET_OK, pair.a.link->ops->connect(pair.a.link, pair.a.link->user, NULL));
    pump_both(&a, &b, &pair);

    cnet_session *sa = cnet_core_find_session(&a, "node-b");
    TEST_ASSERT_NOT_NULL(sa);
    TEST_ASSERT_EQUAL_UINT8(3u, sa->n_peer_abil);
    TEST_ASSERT_NOT_NULL(cnet_peer_find_ability(sa, "cnet.gpio"));

    call_rec rec = {0};
    const char *kv[1] = {"level=1"};
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call_by_name(&a, "node-b", "cnet.gpio", 1u,
                                                          "write", kv, 1u, 200u, on_call_res, &rec));
    pump_both(&a, &b, &pair);
    TEST_ASSERT_TRUE(rec.done);
    TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);

    cnet_core_deinit(&a);
    cnet_core_deinit(&b);
}

static void test_dyn_drop_reload_delete_update_and_partial(void)
{
    sim_link_pair pair;
    sim_link_pair_init(&pair);

    static const char *all_star[] = {"*"};
    static cnet_export_rule rule = {NULL, all_star, 1u};

    const cnet_plugin *ta[] = {sim_link_plugin_a(&pair), NULL};
    const cnet_plugin *tb[] = {sim_link_plugin_b(&pair), NULL};

    cnet_core a, b;
    cnet_config ca = {0}, cb = {0};
    strcpy(ca.name, "node-a");
    ca.node_id[7] = 1u;
    ca.auth_mode = CNET_AUTH_PSK;
    memset(ca.psk, 0x33, 32u);
    ca.psk_len = 32u;
    ca.static_com_plugins = ta;

    strcpy(cb.name, "node-b");
    cb.node_id[7] = 2u;
    cb.auth_mode = CNET_AUTH_PSK;
    memset(cb.psk, 0x33, 32u);
    cb.psk_len = 32u;
    cb.export_rules = &rule;
    cb.n_export_rules = 1u;
    cb.plugin_dir = s_plugdir;
    cb.static_com_plugins = tb;
    cb.cfg_get = cfg_esp_fn;

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&a, &ca));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&a));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&b, &cb));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&b));

    TEST_ASSERT_EQUAL_INT(CNET_OK, pair.a.link->ops->connect(pair.a.link, pair.a.link->user, NULL));
    pump_both(&a, &b, &pair);

    cnet_session *sa = cnet_core_find_session(&a, "node-b");
    TEST_ASSERT_NOT_NULL(sa);
    TEST_ASSERT_EQUAL_UINT8(0u, sa->n_peer_abil);

    /* 1) Partial file: mtime changes between scan 1 and scan 2 -> still not loaded */
    char p1[256];
    snprintf(p1, sizeof(p1), "%s/cnet_testfix%s", s_appdir, plug_ext(CNET_TESTFIX_MODULE_PATH));
    time_t t0 = 1700001000;
    TEST_ASSERT_TRUE(copy_plugin_file(CNET_TESTFIX_MODULE_PATH, p1, t0));
    advance_and_pump(&a, &b, &pair, 2100u); /* scan 1 sees t0 -> pending */
    TEST_ASSERT_EQUAL_UINT8(0u, sa->n_peer_abil);

    struct utimbuf tb1 = {t0 + 2, t0 + 2};
    TEST_ASSERT_EQUAL_INT(0, utime(p1, &tb1));
    advance_and_pump(&a, &b, &pair, 2100u); /* scan 2 sees t0+2 != t0 -> still pending */
    TEST_ASSERT_EQUAL_UINT8(0u, sa->n_peer_abil);

    /* Next scan sees t0+2 unchanged across 2 consecutive scans -> LOADED + UPDATE sent! */
    advance_and_pump(&a, &b, &pair, 2100u);
    TEST_ASSERT_EQUAL_UINT8(3u, sa->n_peer_abil);
    const cnet_peer_abil *pa_gpio = cnet_peer_find_ability(sa, "cnet.gpio");
    TEST_ASSERT_NOT_NULL(pa_gpio);
    uint16_t old_gpio_aid = pa_gpio->aid;

    call_rec rec = {0};
    const char *kv[1] = {"level=1"};
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call_by_name(&a, "node-b", "cnet.gpio", 2u,
                                                          "write", kv, 1u, 200u, on_call_res, &rec));
    pump_both(&a, &b, &pair);
    TEST_ASSERT_TRUE(rec.done);
    TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);

    /* 2) Replace plugin (changed mtime -> reload, new monotonically higher aids, UPDATE sent) */
    TEST_ASSERT_TRUE(copy_plugin_file(CNET_TESTFIX_MODULE_PATH, p1, t0 + 10));
    advance_and_pump(&a, &b, &pair, 2100u);
    TEST_ASSERT_EQUAL_UINT8(3u, sa->n_peer_abil);
    pa_gpio = cnet_peer_find_ability(sa, "cnet.gpio");
    TEST_ASSERT_NOT_NULL(pa_gpio);
    uint16_t new_gpio_aid = pa_gpio->aid;
    TEST_ASSERT_TRUE(new_gpio_aid > old_gpio_aid);

    /* Old aid injected back into sa to verify responder returns CNET_E_GONE */
    sa->peer_abil[sa->n_peer_abil].aid = old_gpio_aid;
    strcpy(sa->peer_abil[sa->n_peer_abil].name, "old_gpio");
    sa->n_peer_abil++;
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, old_gpio_aid, 2u, 2u, NULL, 0u, 200u, on_call_res, &rec));
    pump_both(&a, &b, &pair);
    TEST_ASSERT_TRUE(rec.done);
    TEST_ASSERT_EQUAL_INT(CNET_E_GONE, rec.st);
    sa->n_peer_abil--;

    /* New aid works cleanly via call_by_name */
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call_by_name(&a, "node-b", "cnet.gpio", 2u,
                                                          "read", NULL, 0u, 200u, on_call_res, &rec));
    pump_both(&a, &b, &pair);
    TEST_ASSERT_TRUE(rec.done);
    TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);

    /* 3) Delete file -> unloaded + UPDATE removes abilities -> E_GONE */
    TEST_ASSERT_EQUAL_INT(0, unlink(p1));
    advance_and_pump(&a, &b, &pair, 2100u);
    TEST_ASSERT_EQUAL_UINT8(0u, sa->n_peer_abil);

    sa->peer_abil[0].aid = new_gpio_aid;
    strcpy(sa->peer_abil[0].name, "gone_gpio");
    sa->n_peer_abil = 1u;
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, new_gpio_aid, 2u, 2u, NULL, 0u, 200u, on_call_res, &rec));
    pump_both(&a, &b, &pair);
    TEST_ASSERT_TRUE(rec.done);
    TEST_ASSERT_EQUAL_INT(CNET_E_GONE, rec.st);

    cnet_core_deinit(&a);
    cnet_core_deinit(&b);
}

static void test_dyn_com_app_dir_isolation(void)
{
    char app_in_com[256], com_in_app[256], app_in_root[256], ok_wifi_com[256];
    snprintf(app_in_com, sizeof(app_in_com), "%s/cnet_testfix%s", s_comdir, plug_ext(CNET_TESTFIX_MODULE_PATH));
    snprintf(com_in_app, sizeof(com_in_app), "%s/cnet_wifi%s", s_appdir, plug_ext(CNET_WIFI_MODULE_PATH));
    snprintf(app_in_root, sizeof(app_in_root), "%s/cnet_testfix%s", s_plugdir, plug_ext(CNET_TESTFIX_MODULE_PATH));
    time_t t0 = 1700002000;

    TEST_ASSERT_TRUE(copy_plugin_file(CNET_TESTFIX_MODULE_PATH, app_in_com, t0));
    TEST_ASSERT_TRUE(copy_plugin_file(CNET_WIFI_MODULE_PATH, com_in_app, t0));
    TEST_ASSERT_TRUE(copy_plugin_file(CNET_TESTFIX_MODULE_PATH, app_in_root, t0));

    cnet_core c;
    cnet_config cfg = {0};
    strcpy(cfg.name, "iso-node");
    cfg.node_id[7] = 7u;
    cfg.auth_mode = CNET_AUTH_NONE;
    cfg.plugin_dir = s_plugdir;
    cfg.cfg_get = cfg_esp_fn;

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&c, &cfg));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&c));

    /* None of the misplaced/root modules may be loaded */
    TEST_ASSERT_NULL(cnet_abil_by_name(&c.abil, "cnet.gpio"));
    TEST_ASSERT_NULL(cnet_abil_by_name(&c.abil, "cnet.wifi"));
    TEST_ASSERT_EQUAL_UINT8(0u, c.n_links);
    cnet_core_deinit(&c);

    /* Placing com module cnet_wifi in com/ succeeds and registers both its link and cnet.wifi */
    TEST_ASSERT_EQUAL_INT(0, unlink(app_in_com));
    TEST_ASSERT_EQUAL_INT(0, unlink(com_in_app));
    snprintf(ok_wifi_com, sizeof(ok_wifi_com), "%s/cnet_wifi%s", s_comdir, plug_ext(CNET_WIFI_MODULE_PATH));
    TEST_ASSERT_TRUE(copy_plugin_file(CNET_WIFI_MODULE_PATH, ok_wifi_com, t0));

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&c, &cfg));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&c));
    TEST_ASSERT_NOT_NULL(cnet_abil_by_name(&c.abil, "cnet.wifi"));
    TEST_ASSERT_TRUE(c.n_links >= 1u);
    TEST_ASSERT_TRUE(c.plugins[0].def != NULL && strcmp(c.plugins[0].def->name, "wifi") == 0);
    cnet_core_deinit(&c);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_dyn_load_at_start_and_duplicate_reject);
    RUN_TEST(test_dyn_drop_reload_delete_update_and_partial);
    RUN_TEST(test_dyn_com_app_dir_isolation);
    return UNITY_END();
}
