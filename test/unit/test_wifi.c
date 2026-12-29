#if defined(__APPLE__)
#  define _DARWIN_C_SOURCE
#else
#  define _POSIX_C_SOURCE 200809L
#endif

#include "unity.h"
#include "cnet/cnet_core.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

extern const cnet_plugin *cnet_com_plugin_entry_wifi(void);

static int count_open_fds(void)
{
    int cnt = 0;
    for (int fd = 0; fd < 1024; fd++) {
        if (fcntl(fd, F_GETFD) != -1 || errno != EBADF) {
            cnt++;
        }
    }
    return cnt;
}

static uint16_t pick_free_tcp_port(void)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT_TRUE(fd >= 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    TEST_ASSERT_EQUAL_INT(0, bind(fd, (const struct sockaddr *)&sa, (socklen_t)sizeof(sa)));
    socklen_t sl = (socklen_t)sizeof(sa);
    TEST_ASSERT_EQUAL_INT(0, getsockname(fd, (struct sockaddr *)&sa, &sl));
    uint16_t port = ntohs(sa.sin_port);
    close(fd);
    return port;
}

static cnet_core g_core_a;
static cnet_core g_core_b;
static bool      g_inited_a = false;
static bool      g_inited_b = false;

void setUp(void)
{
    g_inited_a = false;
    g_inited_b = false;
    setenv("CNET_DATA_DIR", "/tmp/cnet_wifi_test_cache", 1);
    (void)system("rm -rf /tmp/cnet_wifi_test_cache");
}

void tearDown(void)
{
    if (g_inited_a) {
        cnet_core_deinit(&g_core_a);
        g_inited_a = false;
    }
    if (g_inited_b) {
        cnet_core_deinit(&g_core_b);
        g_inited_b = false;
    }
    (void)system("rm -rf /tmp/cnet_wifi_test_cache");
}

typedef struct wifi_cfg_ctx {
    char port_str[16];
    char peers_str[64];
    char node_id_hex[17];
    char node_name[32];
} wifi_cfg_ctx;

static const char *wifi_cfg_get(void *u, const char *k)
{
    const wifi_cfg_ctx *wc = (const wifi_cfg_ctx *)u;
    if (strcmp(k, "wifi.port") == 0) {
        return wc->port_str;
    }
    if (strcmp(k, "wifi.static_peers") == 0 && wc->peers_str[0] != '\0') {
        return wc->peers_str;
    }
    if (strcmp(k, "wifi.mdns") == 0) {
        return "0";
    }
    if (strcmp(k, "node.id") == 0 && wc->node_id_hex[0] != '\0') {
        return wc->node_id_hex;
    }
    if (strcmp(k, "node.name") == 0 && wc->node_name[0] != '\0') {
        return wc->node_name;
    }
    return NULL;
}

typedef struct ping_rec {
    pthread_mutex_t mtx;
    pthread_cond_t  cv;
    bool            done;
    cnet_status     st;
    uint8_t         res[256];
    size_t          res_len;
} ping_rec;

static void on_ping_cb(void *u, cnet_status st, const uint8_t *results, size_t n)
{
    ping_rec *pr = (ping_rec *)u;
    pthread_mutex_lock(&pr->mtx);
    pr->done = true;
    pr->st = st;
    if (results && n > 0u && n <= sizeof(pr->res)) {
        memcpy(pr->res, results, n);
        pr->res_len = n;
    }
    pthread_cond_broadcast(&pr->cv);
    pthread_mutex_unlock(&pr->mtx);
}

typedef struct step_rec {
    bool        done;
    cnet_status st;
} step_rec;

static void on_step_cb(void *u, cnet_status st, const uint8_t *results, size_t n)
{
    (void)results;
    (void)n;
    step_rec *sr = (step_rec *)u;
    sr->done = true;
    sr->st = st;
}

typedef struct core_run_arg {
    cnet_core *core;
} core_run_arg;

static void *run_core_thread(void *p)
{
    core_run_arg *a = (core_run_arg *)p;
    (void)cnet_core_run(a->core);
    return NULL;
}

typedef struct sync_check_ctx {
    cnet_core      *core;
    const char     *peer;
    pthread_mutex_t mtx;
    pthread_cond_t  cv;
    bool            finished;
    bool            found;
} sync_check_ctx;

static void sync_check_cb(void *u)
{
    sync_check_ctx *sc = (sync_check_ctx *)u;
    cnet_session *s = cnet_core_find_session(sc->core, sc->peer);
    pthread_mutex_lock(&sc->mtx);
    sc->found = (s != NULL);
    sc->finished = true;
    pthread_cond_signal(&sc->cv);
    pthread_mutex_unlock(&sc->mtx);
}

static bool core_has_session_tsafe(cnet_core *c, const char *peer)
{
    sync_check_ctx sc;
    sc.core = c;
    sc.peer = peer;
    pthread_mutex_init(&sc.mtx, NULL);
    pthread_cond_init(&sc.cv, NULL);
    sc.finished = false;
    sc.found = false;

    if (cnet_core_run_on_core(c, sync_check_cb, &sc) == CNET_OK) {
        pthread_mutex_lock(&sc.mtx);
        while (!sc.finished) {
            pthread_cond_wait(&sc.cv, &sc.mtx);
        }
        pthread_mutex_unlock(&sc.mtx);
    }
    pthread_mutex_destroy(&sc.mtx);
    pthread_cond_destroy(&sc.cv);
    return sc.found;
}

static bool wait_session_ready(cnet_core *c, const char *peer, uint32_t max_ms)
{
    for (uint32_t ms = 0u; ms < max_ms; ms += 10u) {
        if (core_has_session_tsafe(c, peer)) {
            return true;
        }
        usleep(10000);
    }
    return false;
}

typedef struct run_call_ctx {
    cnet_core      *core;
    const char     *peer;
    uint16_t        aid;
    uint8_t         op;
    ping_rec       *rec;
    pthread_mutex_t mtx;
    pthread_cond_t  cv;
    bool            submitted;
    cnet_status     st;
} run_call_ctx;

static void run_call_cb(void *u)
{
    run_call_ctx *rc = (run_call_ctx *)u;
    cnet_session *s = cnet_core_find_session(rc->core, rc->peer);
    cnet_status st = CNET_E_PEERLOST;
    if (s) {
        st = cnet_core_call(rc->core, s, rc->aid, 0u, rc->op, NULL, 0u, 2000u,
                            on_ping_cb, rc->rec);
    }
    pthread_mutex_lock(&rc->mtx);
    rc->st = st;
    rc->submitted = true;
    pthread_cond_signal(&rc->cv);
    pthread_mutex_unlock(&rc->mtx);
}

static cnet_status call_and_wait(cnet_core *c, const char *peer, uint16_t aid, uint8_t op, ping_rec *rec)
{
    memset(rec, 0, sizeof(*rec));
    pthread_mutex_init(&rec->mtx, NULL);
    pthread_cond_init(&rec->cv, NULL);

    run_call_ctx rc;
    rc.core = c;
    rc.peer = peer;
    rc.aid = aid;
    rc.op = op;
    rc.rec = rec;
    rc.submitted = false;
    rc.st = CNET_OK;
    pthread_mutex_init(&rc.mtx, NULL);
    pthread_cond_init(&rc.cv, NULL);

    if (cnet_core_run_on_core(c, run_call_cb, &rc) != CNET_OK) {
        pthread_mutex_destroy(&rc.mtx);
        pthread_cond_destroy(&rc.cv);
        pthread_mutex_destroy(&rec->mtx);
        pthread_cond_destroy(&rec->cv);
        return CNET_E_BUSY;
    }
    pthread_mutex_lock(&rc.mtx);
    while (!rc.submitted) {
        pthread_cond_wait(&rc.cv, &rc.mtx);
    }
    pthread_mutex_unlock(&rc.mtx);
    cnet_status sst = rc.st;
    pthread_mutex_destroy(&rc.mtx);
    pthread_cond_destroy(&rc.cv);

    if (sst == CNET_OK) {
        pthread_mutex_lock(&rec->mtx);
        while (!rec->done) {
            pthread_cond_wait(&rec->cv, &rec->mtx);
        }
        pthread_mutex_unlock(&rec->mtx);
        sst = rec->st;
    }

    pthread_mutex_destroy(&rec->mtx);
    pthread_cond_destroy(&rec->cv);
    return sst;
}

static void test_wifi_handshake_ping_and_status(void)
{
    uint16_t p_a = pick_free_tcp_port();
    uint16_t p_b = pick_free_tcp_port();

    wifi_cfg_ctx wca = {0}, wcb = {0};
    snprintf(wca.port_str, sizeof(wca.port_str), "%u", (unsigned)p_a);
    snprintf(wca.peers_str, sizeof(wca.peers_str), "127.0.0.1:%u", (unsigned)p_b);
    strcpy(wca.node_name, "wifi-a");
    strcpy(wca.node_id_hex, "0102030405060708");

    snprintf(wcb.port_str, sizeof(wcb.port_str), "%u", (unsigned)p_b);
    strcpy(wcb.node_name, "wifi-b");
    strcpy(wcb.node_id_hex, "a1a2a3a4a5a6a7a8");

    static const char *all_star[] = {"*"};
    static cnet_export_rule rule = {NULL, all_star, 1u};
    const cnet_plugin *plugs[] = {cnet_com_plugin_entry_wifi(), NULL};
    uint8_t psk[32];
    memset(psk, 0xAB, 32u);

    cnet_config ca = {0}, cb = {0};
    strcpy(ca.name, "wifi-a");
    ca.node_id[7] = 1u;
    ca.auth_mode = CNET_AUTH_PSK;
    memcpy(ca.psk, psk, 32u);
    ca.psk_len = 32u;
    ca.export_rules = &rule;
    ca.n_export_rules = 1u;
    ca.static_com_plugins = plugs;
    ca.cfg_get = wifi_cfg_get;
    ca.cfg_user = &wca;

    strcpy(cb.name, "wifi-b");
    cb.node_id[7] = 2u;
    cb.auth_mode = CNET_AUTH_PSK;
    memcpy(cb.psk, psk, 32u);
    cb.psk_len = 32u;
    cb.export_rules = &rule;
    cb.n_export_rules = 1u;
    cb.static_com_plugins = plugs;
    cb.cfg_get = wifi_cfg_get;
    cb.cfg_user = &wcb;

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&g_core_a, &ca));
    g_inited_a = true;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&g_core_b, &cb));
    g_inited_b = true;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&g_core_a));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&g_core_b));

    pthread_t ta, tb;
    core_run_arg ra = {&g_core_a}, rb = {&g_core_b};
    TEST_ASSERT_EQUAL_INT(0, pthread_create(&ta, NULL, run_core_thread, &ra));
    TEST_ASSERT_EQUAL_INT(0, pthread_create(&tb, NULL, run_core_thread, &rb));

    bool ready_a = wait_session_ready(&g_core_a, "wifi-b", 3000u);
    bool ready_b = ready_a ? wait_session_ready(&g_core_b, "wifi-a", 3000u) : false;

    cnet_status ping_st = CNET_E_STATE, wifi_st = CNET_E_STATE, scan_st = CNET_OK, rssi_st = CNET_OK;
    size_t wifi_res_len = 0u;
    if (ready_a && ready_b) {
        ping_rec pr;
        ping_st = call_and_wait(&g_core_a, "wifi-b", 0u, 2u, &pr);
        wifi_st = call_and_wait(&g_core_a, "wifi-b", 1u, 2u, &pr);
        wifi_res_len = pr.res_len;
        scan_st = call_and_wait(&g_core_a, "wifi-b", 1u, 1u, &pr);
        rssi_st = call_and_wait(&g_core_a, "wifi-b", 1u, 3u, &pr);
    }

    cnet_core_stop(&g_core_a);
    cnet_core_stop(&g_core_b);
    pthread_join(ta, NULL);
    pthread_join(tb, NULL);

    cnet_core_deinit(&g_core_a);
    g_inited_a = false;
    cnet_core_deinit(&g_core_b);
    g_inited_b = false;

    TEST_ASSERT_TRUE(ready_a);
    TEST_ASSERT_TRUE(ready_b);
    TEST_ASSERT_EQUAL_INT(CNET_OK, ping_st);
    TEST_ASSERT_EQUAL_INT(CNET_OK, wifi_st);
    TEST_ASSERT_TRUE(wifi_res_len > 1u);
    TEST_ASSERT_EQUAL_INT(CNET_E_UNSUPPORTED, scan_st);
    TEST_ASSERT_EQUAL_INT(CNET_E_UNSUPPORTED, rssi_st);
}

static void test_wifi_slow_reader_backpressure(void)
{
    uint16_t p_a = pick_free_tcp_port();
    uint16_t p_b = pick_free_tcp_port();

    wifi_cfg_ctx wca = {0}, wcb = {0};
    snprintf(wca.port_str, sizeof(wca.port_str), "%u", (unsigned)p_a);
    snprintf(wca.peers_str, sizeof(wca.peers_str), "127.0.0.1:%u", (unsigned)p_b);
    snprintf(wcb.port_str, sizeof(wcb.port_str), "%u", (unsigned)p_b);

    static const char *all_star[] = {"*"};
    static cnet_export_rule rule = {NULL, all_star, 1u};
    const cnet_plugin *plugs[] = {cnet_com_plugin_entry_wifi(), NULL};
    uint8_t psk[32];
    memset(psk, 0xCD, 32u);

    cnet_config ca = {0}, cb = {0};
    strcpy(ca.name, "bp-a");
    ca.node_id[7] = 1u;
    ca.auth_mode = CNET_AUTH_PSK;
    memcpy(ca.psk, psk, 32u);
    ca.psk_len = 32u;
    ca.export_rules = &rule;
    ca.n_export_rules = 1u;
    ca.static_com_plugins = plugs;
    ca.cfg_get = wifi_cfg_get;
    ca.cfg_user = &wca;

    strcpy(cb.name, "bp-b");
    cb.node_id[7] = 2u;
    cb.auth_mode = CNET_AUTH_PSK;
    memcpy(cb.psk, psk, 32u);
    cb.psk_len = 32u;
    cb.export_rules = &rule;
    cb.n_export_rules = 1u;
    cb.static_com_plugins = plugs;
    cb.cfg_get = wifi_cfg_get;
    cb.cfg_user = &wcb;

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&g_core_a, &ca));
    g_inited_a = true;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&g_core_b, &cb));
    g_inited_b = true;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&g_core_a));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&g_core_b));

    for (int i = 0; i < 200; i++) {
        (void)cnet_core_step(&g_core_a, 10u);
        (void)cnet_core_step(&g_core_b, 10u);
        if (cnet_core_find_session(&g_core_a, "bp-b") && cnet_core_find_session(&g_core_b, "bp-a")) {
            break;
        }
    }
    cnet_session *sa = cnet_core_find_session(&g_core_a, "bp-b");
    TEST_ASSERT_NOT_NULL(sa);

    /* Temporarily exhaust the block pool so wifi_tcp's I/O thread hits link_rx -> CNET_E_BUSY */
    static cnet_blk *held[CNET_BLK_COUNT];
    size_t n_held = 0u;
    while (n_held < CNET_BLK_COUNT) {
        cnet_blk *blk = cnet_blk_alloc();
        if (!blk) {
            break;
        }
        held[n_held++] = blk;
    }

    static step_rec recs[CNET_MAX_CALLS];
    memset(recs, 0, sizeof(recs));
    for (size_t i = 0u; i < CNET_MAX_CALLS; i++) {
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&g_core_a, sa, 0u, 0u, 2u, NULL, 0u, 5000u,
                                                      on_step_cb, &recs[i]));
    }

    /* Let I/O threads experience CNET_E_BUSY and enter 10ms retry pause */
    usleep(35000);

    /* Release pool blocks so wifi_tcp retries SAME pending chunk without corruption or loss */
    for (size_t i = 0u; i < n_held; i++) {
        cnet_blk_free(held[i]);
    }

    for (int i = 0; i < 200; i++) {
        (void)cnet_core_step(&g_core_b, 10u);
        (void)cnet_core_step(&g_core_a, 10u);
        bool all_done = true;
        for (size_t k = 0u; k < CNET_MAX_CALLS; k++) {
            if (!recs[k].done) {
                all_done = false;
                break;
            }
        }
        if (all_done) {
            break;
        }
    }

    for (size_t k = 0u; k < CNET_MAX_CALLS; k++) {
        TEST_ASSERT_TRUE(recs[k].done);
        TEST_ASSERT_EQUAL_INT(CNET_OK, recs[k].st);
    }
    TEST_ASSERT_NOT_NULL(cnet_core_find_session(&g_core_a, "bp-b"));

    cnet_core_deinit(&g_core_a);
    g_inited_a = false;
    cnet_core_deinit(&g_core_b);
    g_inited_b = false;
}

static void test_wifi_100_cycles_no_fd_leaks(void)
{
    int fds_before = count_open_fds();

    for (int iter = 0; iter < 100; iter++) {
        uint16_t p_a = pick_free_tcp_port();
        uint16_t p_b = pick_free_tcp_port();

        wifi_cfg_ctx wca = {0}, wcb = {0};
        snprintf(wca.port_str, sizeof(wca.port_str), "%u", (unsigned)p_a);
        snprintf(wca.peers_str, sizeof(wca.peers_str), "127.0.0.1:%u", (unsigned)p_b);
        snprintf(wcb.port_str, sizeof(wcb.port_str), "%u", (unsigned)p_b);

        static const char *all_star[] = {"*"};
        static cnet_export_rule rule = {NULL, all_star, 1u};
        const cnet_plugin *plugs[] = {cnet_com_plugin_entry_wifi(), NULL};
        uint8_t psk[32];
        memset(psk, 0x55, 32u);

        cnet_config ca = {0}, cb = {0};
        strcpy(ca.name, "cyc-a");
        ca.node_id[7] = 1u;
        ca.auth_mode = CNET_AUTH_PSK;
        memcpy(ca.psk, psk, 32u);
        ca.psk_len = 32u;
        ca.export_rules = &rule;
        ca.n_export_rules = 1u;
        ca.static_com_plugins = plugs;
        ca.cfg_get = wifi_cfg_get;
        ca.cfg_user = &wca;

        strcpy(cb.name, "cyc-b");
        cb.node_id[7] = 2u;
        cb.auth_mode = CNET_AUTH_PSK;
        memcpy(cb.psk, psk, 32u);
        cb.psk_len = 32u;
        cb.export_rules = &rule;
        cb.n_export_rules = 1u;
        cb.static_com_plugins = plugs;
        cb.cfg_get = wifi_cfg_get;
        cb.cfg_user = &wcb;

        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&g_core_a, &ca));
        g_inited_a = true;
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&g_core_b, &cb));
        g_inited_b = true;
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&g_core_a));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&g_core_b));

        cnet_session *sa = NULL;
        for (int s = 0; s < 200; s++) {
            (void)cnet_core_step(&g_core_a, 10u);
            (void)cnet_core_step(&g_core_b, 10u);
            sa = cnet_core_find_session(&g_core_a, "cyc-b");
            if (sa && cnet_core_find_session(&g_core_b, "cyc-a")) {
                break;
            }
        }
        TEST_ASSERT_NOT_NULL(sa);

        step_rec rec = {0};
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&g_core_a, sa, 0u, 0u, 2u, NULL, 0u, 2000u, on_step_cb, &rec));
        for (int s = 0; s < 100 && !rec.done; s++) {
            (void)cnet_core_step(&g_core_b, 10u);
            (void)cnet_core_step(&g_core_a, 10u);
        }
        TEST_ASSERT_TRUE(rec.done);
        TEST_ASSERT_EQUAL_INT(CNET_OK, rec.st);

        cnet_core_deinit(&g_core_a);
        g_inited_a = false;
        cnet_core_deinit(&g_core_b);
        g_inited_b = false;
    }

    int fds_after = count_open_fds();
    TEST_ASSERT_EQUAL_INT(fds_before, fds_after);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_wifi_handshake_ping_and_status);
    RUN_TEST(test_wifi_slow_reader_backpressure);
    RUN_TEST(test_wifi_100_cycles_no_fd_leaks);
    return UNITY_END();
}
