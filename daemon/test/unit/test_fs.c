#if defined(__APPLE__)
#  define _DARWIN_C_SOURCE
#else
#  define _POSIX_C_SOURCE 200809L
#endif

#include "unity.h"
#include "cnet/cnet_core.h"
#include "cnet_pal_sim.h"
#include "sim_link.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern const cnet_plugin *cnet_app_plugin_entry_fs(void);

static char s_root0[128];
static char s_root1[128];
static char s_outside[128];
static char s_roots_cfg[512];
static char s_datadir[128];

void setUp(void)
{
    cnet_pal_sim_reset();
    int pid = (int)getpid();
    snprintf(s_root0, sizeof(s_root0), "/tmp/cnet_fs0_%d", pid);
    snprintf(s_root1, sizeof(s_root1), "/tmp/cnet_fs1_%d", pid);
    snprintf(s_outside, sizeof(s_outside), "/tmp/cnet_fsout_%d", pid);
    snprintf(s_datadir, sizeof(s_datadir), "/tmp/cnet_fsdata_%d", pid);
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf %s %s %s %s", s_root0, s_root1, s_outside, s_datadir);
    (void)system(cmd);

    TEST_ASSERT_EQUAL_INT(0, mkdir(s_root0, 0700));
    TEST_ASSERT_EQUAL_INT(0, mkdir(s_root1, 0700));
    TEST_ASSERT_EQUAL_INT(0, mkdir(s_outside, 0700));
    snprintf(s_roots_cfg, sizeof(s_roots_cfg), "main=%s;extra=%s", s_root0, s_root1);
    setenv("CNET_DATA_DIR", s_datadir, 1);

    /* Create outside secret + symlink escape + dangling symlink escape inside root0 */
    char sec[256], esc_link[256], dang_link[256], out_target[256];
    snprintf(sec, sizeof(sec), "%s/secret.txt", s_outside);
    FILE *f = fopen(sec, "w");
    TEST_ASSERT_NOT_NULL(f);
    fputs("TOP_SECRET", f);
    fclose(f);

    snprintf(esc_link, sizeof(esc_link), "%s/escape_link", s_root0);
    TEST_ASSERT_EQUAL_INT(0, symlink(sec, esc_link));

    snprintf(out_target, sizeof(out_target), "%s/would_create.txt", s_outside);
    snprintf(dang_link, sizeof(dang_link), "%s/dangling_link", s_root0);
    TEST_ASSERT_EQUAL_INT(0, symlink(out_target, dang_link));
}

void tearDown(void)
{
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf %s %s %s %s", s_root0, s_root1, s_outside, s_datadir);
    (void)system(cmd);
}

static const char *fs_cfg_get(void *u, const char *k)
{
    (void)u;
    if (strcmp(k, "fs.roots") == 0) {
        return s_roots_cfg;
    }
    return NULL;
}

typedef struct fs_rec {
    bool        done;
    cnet_status st;
    uint8_t     res[CNET_MAX_PAYLOAD];
    size_t      res_len;
} fs_rec;

static void on_fs_res(void *u, cnet_status st, const uint8_t *results, size_t n)
{
    fs_rec *r = (fs_rec *)u;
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

static void setup_fs_pair(cnet_core *a, cnet_core *b, sim_link_pair *pair, bool read_only, uint16_t mf_a)
{
    sim_link_pair_init(pair);
    static const char *rw_ents[] = {"*"};
    static const char *ro_ents[] = {"cnet.fs:ro"};
    static cnet_export_rule rw_rule = {NULL, rw_ents, 1u};
    static cnet_export_rule ro_rule = {"client", ro_ents, 1u};

    const cnet_plugin *ta[] = {sim_link_plugin_a(pair), NULL};
    const cnet_plugin *tb[] = {sim_link_plugin_b(pair), NULL};
    const cnet_plugin *tb_app[] = {cnet_app_plugin_entry_fs(), NULL};

    uint8_t psk[32];
    memset(psk, 0x99, 32u);

    cnet_config ca = {0}, cb = {0};
    strcpy(ca.name, "client");
    ca.node_id[7] = 1u;
    ca.auth_mode = CNET_AUTH_PSK;
    memcpy(ca.psk, psk, 32u);
    ca.psk_len = 32u;
    ca.max_frame = mf_a;
    ca.static_com_plugins = ta;

    strcpy(cb.name, "server");
    cb.node_id[7] = 2u;
    cb.auth_mode = CNET_AUTH_PSK;
    memcpy(cb.psk, psk, 32u);
    cb.psk_len = 32u;
    cb.export_rules = read_only ? &ro_rule : &rw_rule;
    cb.n_export_rules = 1u;
    cb.static_com_plugins = tb;
    cb.static_app_plugins = tb_app;
    cb.cfg_get = fs_cfg_get;

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(a, &ca));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(a));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(b, &cb));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(b));
    TEST_ASSERT_EQUAL_INT(CNET_OK, pair->a.link->ops->connect(pair->a.link, pair->a.link->user, NULL));
    pump_both(a, b, pair);
}

static cnet_status call_str(cnet_core *a, cnet_core *b, sim_link_pair *pair, cnet_session *sa,
                            uint16_t aid, uint16_t inst, uint8_t op, const char *s, size_t slen, fs_rec *rec)
{
    uint8_t args[2048];
    cbor_w w;
    cbor_w_init(&w, args, sizeof(args));
    cbor_w_map(&w, 1u);
    cbor_w_uint(&w, 1u);
    cbor_w_tstr(&w, s, slen);
    TEST_ASSERT_TRUE(cbor_w_ok(&w));
    memset(rec, 0, sizeof(*rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(a, sa, aid, inst, op, args, cbor_w_len(&w), 500u, on_fs_res, rec));
    pump_both(a, b, pair);
    TEST_ASSERT_TRUE(rec->done);
    return rec->st;
}

static void test_fs_ops_and_security_sanitation(void)
{
    cnet_core a, b;
    sim_link_pair pair;
    setup_fs_pair(&a, &b, &pair, false, 0u);

    cnet_session *sa = cnet_core_find_session(&a, "server");
    TEST_ASSERT_NOT_NULL(sa);
    const cnet_peer_abil *pa = cnet_peer_find_ability(sa, "cnet.fs");
    TEST_ASSERT_NOT_NULL(pa);
    uint16_t fs_aid = pa->aid;
    fs_rec rec;

    /* Bad paths on stat (op 2) -> CNET_E_PERM */
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, call_str(&a, &b, &pair, sa, fs_aid, 0u, 2u, "", 0u, &rec));
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, call_str(&a, &b, &pair, sa, fs_aid, 0u, 2u, "../secret", 9u, &rec));
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, call_str(&a, &b, &pair, sa, fs_aid, 0u, 2u, "sub/../../x", 11u, &rec));
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, call_str(&a, &b, &pair, sa, fs_aid, 0u, 2u, "/etc/passwd", 11u, &rec));
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, call_str(&a, &b, &pair, sa, fs_aid, 0u, 2u, "bad\\path", 8u, &rec));
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, call_str(&a, &b, &pair, sa, fs_aid, 0u, 2u, "nul\0byte", 8u, &rec));
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, call_str(&a, &b, &pair, sa, fs_aid, 0u, 2u, "escape_link", 11u, &rec));

    /* Very long path -> E_PERM */
    char longp[1200];
    memset(longp, 'a', sizeof(longp) - 1u);
    longp[sizeof(longp) - 1u] = '\0';
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, call_str(&a, &b, &pair, sa, fs_aid, 0u, 2u, longp, sizeof(longp) - 1u, &rec));

    /* Dangling symlink write -> E_PERM (cannot escape root!) */
    {
        uint8_t args[64];
        cbor_w w;
        cbor_w_init(&w, args, sizeof(args));
        cbor_w_map(&w, 3u);
        cbor_w_uint(&w, 1u);
        cbor_w_cstr(&w, "dangling_link");
        cbor_w_uint(&w, 2u);
        cbor_w_uint(&w, 0u);
        cbor_w_uint(&w, 3u);
        cbor_w_bstr(&w, (const uint8_t *)"x", 1u);
        memset(&rec, 0, sizeof(rec));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&a, sa, fs_aid, 0u, 4u, args, cbor_w_len(&w), 500u, on_fs_res, &rec));
        pump_both(&a, &b, &pair);
        TEST_ASSERT_EQUAL_INT(CNET_E_PERM, rec.st);
    }

    /* Missing file -> E_NOENT; out-of-range root instance 2 -> E_NOENT */
    TEST_ASSERT_EQUAL_INT(CNET_E_NOENT, call_str(&a, &b, &pair, sa, fs_aid, 0u, 2u, "missing.txt", 11u, &rec));
    TEST_ASSERT_EQUAL_INT(CNET_E_NOENT, call_str(&a, &b, &pair, sa, fs_aid, 2u, 2u, ".", 1u, &rec));

    /* mkdir + write + append + stat + read + EOF + remove across both root 0 and root 1 */
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_str(&a, &b, &pair, sa, fs_aid, 0u, 7u, "dir1", 4u, &rec));

    {
        const char *kv[3] = {"path=dir1/f.txt", "offset=0", "data=68656c6c6f"}; /* "hello" */
        memset(&rec, 0, sizeof(rec));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call_by_name(&a, "server", "cnet.fs", 0u, "write",
                                                              kv, 3u, 500u, on_fs_res, &rec));
        pump_both(&a, &b, &pair);
        TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);
    }
    {
        const char *kv[2] = {"path=dir1/f.txt", "data=20776f726c64"}; /* " world" */
        memset(&rec, 0, sizeof(rec));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call_by_name(&a, "server", "cnet.fs", 0u, "append",
                                                              kv, 2u, 500u, on_fs_res, &rec));
        pump_both(&a, &b, &pair);
        TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);
    }

    /* stat -> [11, false, mtime] */
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_str(&a, &b, &pair, sa, fs_aid, 0u, 2u, "dir1/f.txt", 10u, &rec));
    {
        cbor_r rr;
        cbor_r_init(&rr, rec.res, rec.res_len);
        size_t n = 0u;
        uint64_t sz = 0u, mt = 0u;
        bool is_d = true;
        TEST_ASSERT_TRUE(cbor_r_array(&rr, &n) && n == 3u);
        TEST_ASSERT_TRUE(cbor_r_uint(&rr, &sz) && sz == 11u);
        TEST_ASSERT_TRUE(cbor_r_bool(&rr, &is_d) && !is_d);
        TEST_ASSERT_TRUE(cbor_r_uint(&rr, &mt));
    }

    /* read -> "hello world", then read past EOF -> empty bytes */
    {
        const char *kv[3] = {"path=dir1/f.txt", "offset=0", "len=100"};
        memset(&rec, 0, sizeof(rec));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call_by_name(&a, "server", "cnet.fs", 0u, "read",
                                                              kv, 3u, 500u, on_fs_res, &rec));
        pump_both(&a, &b, &pair);
        TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);
        cbor_r rr;
        cbor_r_init(&rr, rec.res, rec.res_len);
        size_t n = 0u, bn = 0u;
        const uint8_t *bp = NULL;
        TEST_ASSERT_TRUE(cbor_r_array(&rr, &n) && n == 1u);
        TEST_ASSERT_TRUE(cbor_r_bstr(&rr, &bp, &bn) && bn == 11u && memcmp(bp, "hello world", 11u) == 0);
    }
    {
        const char *kv[3] = {"path=dir1/f.txt", "offset=99", "len=100"};
        memset(&rec, 0, sizeof(rec));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call_by_name(&a, "server", "cnet.fs", 0u, "read",
                                                              kv, 3u, 500u, on_fs_res, &rec));
        pump_both(&a, &b, &pair);
        TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);
        cbor_r rr;
        cbor_r_init(&rr, rec.res, rec.res_len);
        size_t n = 0u, bn = 1u;
        const uint8_t *bp = NULL;
        TEST_ASSERT_TRUE(cbor_r_array(&rr, &n) && n == 1u);
        TEST_ASSERT_TRUE(cbor_r_bstr(&rr, &bp, &bn) && bn == 0u);
    }

    /* remove file and dir */
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_str(&a, &b, &pair, sa, fs_aid, 0u, 6u, "dir1/f.txt", 10u, &rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, call_str(&a, &b, &pair, sa, fs_aid, 0u, 6u, "dir1", 4u, &rec));
    TEST_ASSERT_EQUAL_INT(CNET_E_NOENT, call_str(&a, &b, &pair, sa, fs_aid, 0u, 2u, "dir1", 4u, &rec));

    /* Cannot remove root "." itself -> E_PERM */
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, call_str(&a, &b, &pair, sa, fs_aid, 0u, 6u, ".", 1u, &rec));

    cnet_core_deinit(&a);
    cnet_core_deinit(&b);
}

static void test_fs_list_pagination_and_ro_enforcement(void)
{
    /* Create 25 files in s_root1 so max_frame=420 paginates across multiple list calls */
    for (int i = 0; i < 25; i++) {
        char fp[256];
        snprintf(fp, sizeof(fp), "%s/file_entry_%02d.dat", s_root1, i);
        FILE *f = fopen(fp, "w");
        TEST_ASSERT_NOT_NULL(f);
        fprintf(f, "entry%d", i);
        fclose(f);
    }

    cnet_core a, b;
    sim_link_pair pair;
    setup_fs_pair(&a, &b, &pair, true /* ro-enforced for "client" */, 420u);

    cnet_session *sa = cnet_core_find_session(&a, "server");
    TEST_ASSERT_NOT_NULL(sa);
    fs_rec rec;

    /* Paginate list(".", start) across small frames until count == 0 */
    uint32_t start = 0u;
    uint32_t total_seen = 0u;
    int pages = 0;
    for (;;) {
        char sarg[32];
        snprintf(sarg, sizeof(sarg), "start=%u", (unsigned)start);
        const char *kv[2] = {"path=.", sarg};
        memset(&rec, 0, sizeof(rec));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call_by_name(&a, "server", "cnet.fs", 1u, "list",
                                                              kv, 2u, 500u, on_fs_res, &rec));
        pump_both(&a, &b, &pair);
        TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);

        cbor_r rr;
        cbor_r_init(&rr, rec.res, rec.res_len);
        size_t arr_n = 0u;
        uint64_t cnt = 0u;
        TEST_ASSERT_TRUE(cbor_r_array(&rr, &arr_n) && arr_n >= 1u);
        TEST_ASSERT_TRUE(cbor_r_uint(&rr, &cnt));
        if (cnt == 0u) {
            break;
        }
        TEST_ASSERT_EQUAL_size_t(1u + (size_t)cnt * 3u, arr_n);
        total_seen += (uint32_t)cnt;
        start += (uint32_t)cnt;
        pages++;
        TEST_ASSERT_TRUE(pages < 30);
    }
    TEST_ASSERT_EQUAL_UINT32(25u, total_seen);
    TEST_ASSERT_TRUE(pages >= 2);

    /* :ro enforcement -> stat works, write/append/remove/mkdir all fail with CNET_E_PERM! */
    const char *skv[1] = {"path=file_entry_00.dat"};
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call_by_name(&a, "server", "cnet.fs", 1u, "stat",
                                                          skv, 1u, 500u, on_fs_res, &rec));
    pump_both(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);

    const char *wkv[3] = {"path=file_entry_00.dat", "offset=0", "data=61"};
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call_by_name(&a, "server", "cnet.fs", 1u, "write",
                                                          wkv, 3u, 500u, on_fs_res, &rec));
    pump_both(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, rec.st);

    const char *akv[2] = {"path=file_entry_00.dat", "data=61"};
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call_by_name(&a, "server", "cnet.fs", 1u, "append",
                                                          akv, 2u, 500u, on_fs_res, &rec));
    pump_both(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, rec.st);

    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call_by_name(&a, "server", "cnet.fs", 1u, "remove",
                                                          skv, 1u, 500u, on_fs_res, &rec));
    pump_both(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, rec.st);

    const char *mkkv[1] = {"path=newdir"};
    memset(&rec, 0, sizeof(rec));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call_by_name(&a, "server", "cnet.fs", 1u, "mkdir",
                                                          mkkv, 1u, 500u, on_fs_res, &rec));
    pump_both(&a, &b, &pair);
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, rec.st);

    cnet_core_deinit(&a);
    cnet_core_deinit(&b);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_fs_ops_and_security_sanitation);
    RUN_TEST(test_fs_list_pagination_and_ro_enforcement);
    return UNITY_END();
}
