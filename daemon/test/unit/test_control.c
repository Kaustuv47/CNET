#if defined(__APPLE__)
#  define _DARWIN_C_SOURCE
#else
#  define _POSIX_C_SOURCE 200809L
#endif

#include "unity.h"
#include "cnet/libcnet.h"
#include "cnet/cnet_cbor.h"
#include "../../devices/macos/backend/cnetd/cnetd_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef CNET_CNETD_BIN
#  error "CNET_CNETD_BIN must be defined"
#endif
#ifndef CNET_CLI_BIN
#  error "CNET_CLI_BIN must be defined"
#endif
#ifndef CNET_TESTFIX_MODULE_PATH
#  error "CNET_TESTFIX_MODULE_PATH must be defined"
#endif

static char  s_root[128];
static pid_t g_pids[2] = {-1, -1};

static uint16_t pick_free_port(void)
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

static bool copy_file(const char *src, const char *dst)
{
    FILE *fi = fopen(src, "rb");
    if (!fi) {
        return false;
    }
    FILE *fo = fopen(dst, "wb");
    if (!fo) {
        fclose(fi);
        return false;
    }
    uint8_t buf[4096];
    size_t n = 0u;
    while ((n = fread(buf, 1u, sizeof(buf), fi)) > 0u) {
        if (fwrite(buf, 1u, n, fo) != n) {
            fclose(fi);
            fclose(fo);
            return false;
        }
    }
    fclose(fi);
    return fclose(fo) == 0;
}

void setUp(void)
{
    snprintf(s_root, sizeof(s_root), "/tmp/cnet_ctrl_%d", (int)getpid());
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", s_root);
    (void)system(cmd);
    TEST_ASSERT_EQUAL_INT(0, mkdir(s_root, 0700));
}

void tearDown(void)
{
    for (int i = 0; i < 2; i++) {
        if (g_pids[i] > 0) {
            (void)kill(g_pids[i], SIGTERM);
            (void)waitpid(g_pids[i], NULL, 0);
            g_pids[i] = -1;
        }
    }
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", s_root);
    (void)system(cmd);
}

static void test_cbor_diag_and_cfg_parser(void)
{
    uint8_t cbor[128];
    cbor_w w;
    cbor_w_init(&w, cbor, sizeof(cbor));
    cbor_w_map(&w, 3u);
    cbor_w_cstr(&w, "a");
    cbor_w_uint(&w, 42u);
    cbor_w_cstr(&w, "b");
    cbor_w_array(&w, 3u);
    cbor_w_int(&w, -7);
    cbor_w_bool(&w, true);
    const uint8_t raw[2] = {0xDEu, 0xADu};
    cbor_w_bstr(&w, raw, 2u);
    cbor_w_cstr(&w, "c");
    cbor_w_null(&w);
    TEST_ASSERT_TRUE(cbor_w_ok(&w));

    char out[256];
    size_t len = cnet_cbor_diag(cbor, cbor_w_len(&w), out, sizeof(out));
    TEST_ASSERT_TRUE(len > 0u);
    TEST_ASSERT_EQUAL_STRING("{\"a\": 42, \"b\": [-7, true, h'dead'], \"c\": null}", out);

    /* Config file parsing */
    char cfgp[256];
    snprintf(cfgp, sizeof(cfgp), "%s/test.toml", s_root);
    FILE *f = fopen(cfgp, "w");
    TEST_ASSERT_NOT_NULL(f);
    fprintf(f,
            "# sample comment\n"
            "[node]\n"
            "name = \"mac-ctl\"\n"
            "node_id = \"0102030405060708\"\n"
            "max_frame = 4096\n"
            "[security]\n"
            "auth_mode = \"psk\"\n"
            "psk = \"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\"\n"
            "[export.default]\n"
            "abilities = [\"cnet.fs:ro\"]\n"
            "[export.peer.\"esp-node\"]\n"
            "abilities = [\"*\"]\n"
            "[plugins.gpio]\n"
            "allowed = \"1-2\"\n");
    fclose(f);

    cnetd_parsed_cfg pcfg;
    char err[128] = "";
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnetd_cfg_load(&pcfg, cfgp, err, sizeof(err)));
    TEST_ASSERT_EQUAL_STRING("mac-ctl", pcfg.core_cfg.name);
    TEST_ASSERT_EQUAL_UINT16(4096u, pcfg.core_cfg.max_frame);
    TEST_ASSERT_EQUAL_UINT8(CNET_AUTH_PSK, pcfg.core_cfg.auth_mode);
    TEST_ASSERT_EQUAL_UINT8(32u, pcfg.core_cfg.psk_len);
    TEST_ASSERT_EQUAL_size_t(2u, pcfg.core_cfg.n_export_rules);
    TEST_ASSERT_EQUAL_STRING("esp-node", pcfg.core_cfg.export_rules[0].peer);
    TEST_ASSERT_NULL(pcfg.core_cfg.export_rules[1].peer);
    TEST_ASSERT_EQUAL_STRING("1-2", pcfg.core_cfg.cfg_get(pcfg.core_cfg.cfg_user, "gpio.allowed"));
    cnetd_cfg_free(&pcfg);
}

static bool run_cli_cmd(const char *sock, const char *args, char *out, size_t out_cap, int *exit_code)
{
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "%s --sock %s %s 2>&1", CNET_CLI_BIN, sock, args);
    FILE *pp = popen(cmd, "r");
    if (!pp) {
        return false;
    }
    size_t pos = 0u;
    while (pos + 1u < out_cap) {
        size_t n = fread(out + pos, 1u, out_cap - 1u - pos, pp);
        if (n == 0u) {
            break;
        }
        pos += n;
    }
    out[pos] = '\0';
    int st = pclose(pp);
    *exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    return true;
}

static void send_malformed_packets(const char *sock_path)
{
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path);

    /* 1) Zero-length frame */
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    TEST_ASSERT_TRUE(fd >= 0);
    TEST_ASSERT_EQUAL_INT(0, connect(fd, (const struct sockaddr *)&sa, (socklen_t)sizeof(sa)));
    uint8_t z4[4] = {0, 0, 0, 0};
    (void)send(fd, z4, 4u, 0);
    close(fd);

    /* 2) Oversized length > 65536 */
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    TEST_ASSERT_TRUE(fd >= 0);
    TEST_ASSERT_EQUAL_INT(0, connect(fd, (const struct sockaddr *)&sa, (socklen_t)sizeof(sa)));
    uint8_t big4[4] = {0xFF, 0xFF, 0xFF, 0x7F};
    (void)send(fd, big4, 4u, 0);
    close(fd);

    /* 3) Garbage CBOR payload */
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    TEST_ASSERT_TRUE(fd >= 0);
    TEST_ASSERT_EQUAL_INT(0, connect(fd, (const struct sockaddr *)&sa, (socklen_t)sizeof(sa)));
    uint8_t bad[9] = {5u, 0, 0, 0, 0xFFu, 0x9Fu, 0xBFu, 0x01u, 0x02u};
    (void)send(fd, bad, sizeof(bad), 0);
    uint8_t reply[64];
    (void)recv(fd, reply, sizeof(reply), 0);
    close(fd);
}

static void test_two_cnetd_cli_and_libcnet_e2e(void)
{
    uint16_t p_a = pick_free_port();
    uint16_t p_b = pick_free_port();

    char plug_a[256], plug_b[256], data_a[256], data_b[256];
    char cfg_a[256], cfg_b[256], sock_a[256], sock_b[256];
    snprintf(plug_a, sizeof(plug_a), "%s/plug_a", s_root);
    snprintf(plug_b, sizeof(plug_b), "%s/plug_b", s_root);
    snprintf(data_a, sizeof(data_a), "%s/data_a", s_root);
    snprintf(data_b, sizeof(data_b), "%s/data_b", s_root);
    snprintf(cfg_a, sizeof(cfg_a), "%s/a.toml", s_root);
    snprintf(cfg_b, sizeof(cfg_b), "%s/b.toml", s_root);
    snprintf(sock_a, sizeof(sock_a), "%s/a.sock", s_root);
    snprintf(sock_b, sizeof(sock_b), "%s/b.sock", s_root);

    TEST_ASSERT_EQUAL_INT(0, mkdir(plug_a, 0700));
    TEST_ASSERT_EQUAL_INT(0, mkdir(plug_b, 0700));
    char plug_b_app[280];
    snprintf(plug_b_app, sizeof(plug_b_app), "%s/app", plug_b);
    TEST_ASSERT_EQUAL_INT(0, mkdir(plug_b_app, 0700));

    /* Copy compiled testfix plugin into node B's app plugin directory */
    const char *ext = strrchr(CNET_TESTFIX_MODULE_PATH, '.');
    char dst_plug[320];
    snprintf(dst_plug, sizeof(dst_plug), "%s/cnet_testfix%s", plug_b_app, ext ? ext : ".so");
    TEST_ASSERT_TRUE(copy_file(CNET_TESTFIX_MODULE_PATH, dst_plug));

    FILE *fa = fopen(cfg_a, "w");
    TEST_ASSERT_NOT_NULL(fa);
    fprintf(fa,
            "[node]\n"
            "name = \"mac-ctl\"\n"
            "node_id = \"0102030405060708\"\n"
            "plugin_dir = \"%s\"\n"
            "data_dir = \"%s\"\n"
            "socket = \"%s\"\n"
            "[security]\n"
            "auth_mode = \"psk\"\n"
            "psk = \"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\"\n"
            "[export.default]\n"
            "abilities = [\"*\"]\n"
            "[plugins.wifi]\n"
            "port = \"%u\"\n"
            "mdns = \"0\"\n"
            "static_peers = \"127.0.0.1:%u\"\n",
            plug_a, data_a, sock_a, (unsigned)p_a, (unsigned)p_b);
    fclose(fa);

    FILE *fb = fopen(cfg_b, "w");
    TEST_ASSERT_NOT_NULL(fb);
    fprintf(fb,
            "[node]\n"
            "name = \"esp-dev\"\n"
            "node_id = \"a1a2a3a4a5a6a7a8\"\n"
            "plugin_dir = \"%s\"\n"
            "data_dir = \"%s\"\n"
            "socket = \"%s\"\n"
            "[security]\n"
            "auth_mode = \"psk\"\n"
            "psk = \"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\"\n"
            "[export.default]\n"
            "abilities = [\"*\"]\n"
            "[plugins.wifi]\n"
            "port = \"%u\"\n"
            "mdns = \"0\"\n"
            "ability = \"0\"\n"
            "[plugins.testfix]\n"
            "set = \"esp32\"\n",
            plug_b, data_b, sock_b, (unsigned)p_b);
    fclose(fb);

    pid_t pid_b = fork();
    TEST_ASSERT_TRUE(pid_b >= 0);
    if (pid_b == 0) {
        execl(CNET_CNETD_BIN, CNET_CNETD_BIN, "--config", cfg_b, "--foreground", (char *)NULL);
        _exit(127);
    }
    g_pids[1] = pid_b;

    pid_t pid_a = fork();
    TEST_ASSERT_TRUE(pid_a >= 0);
    if (pid_a == 0) {
        execl(CNET_CNETD_BIN, CNET_CNETD_BIN, "--config", cfg_a, "--foreground", (char *)NULL);
        _exit(127);
    }
    g_pids[0] = pid_a;

    /* Wait for sockets + handshake to complete */
    cnet_client *cli_a = NULL;
    for (int i = 0; i < 60; i++) {
        if (cnet_client_connect(&cli_a, sock_a) == CNET_OK) {
            break;
        }
        usleep(50000);
    }
    TEST_ASSERT_NOT_NULL(cli_a);

    /* Verify socket permissions 0600 */
    struct stat sst;
    TEST_ASSERT_EQUAL_INT(0, stat(sock_a, &sst));
    TEST_ASSERT_EQUAL_UINT((unsigned)0600, (unsigned)(sst.st_mode & 0777));

    /* Wait until peer "esp-dev" is READY */
    bool peer_ready = false;
    for (int i = 0; i < 60; i++) {
        uint8_t rbuf[4096];
        size_t rlen = 0u;
        if (cnet_client_request(cli_a, "peers", NULL, 0u, rbuf, sizeof(rbuf), &rlen, 1000u) == CNET_OK) {
            char diag[4096];
            (void)cnet_cbor_diag(rbuf, rlen, diag, sizeof(diag));
            if (strstr(diag, "\"esp-dev\"") != NULL && strstr(diag, "\"ready\"") != NULL) {
                peer_ready = true;
                break;
            }
        }
        usleep(50000);
    }
    TEST_ASSERT_TRUE(peer_ready);

    /* Malformed frames must not crash cnetd */
    send_malformed_packets(sock_a);

    /* Exercise CLI subcommands */
    char out[8192];
    int rc = -1;

    TEST_ASSERT_TRUE(run_cli_cmd(sock_a, "status", out, sizeof(out), &rc));
    TEST_ASSERT_EQUAL_INT(0, rc);
    TEST_ASSERT_NOT_NULL(strstr(out, "\"mac-ctl\""));

    TEST_ASSERT_TRUE(run_cli_cmd(sock_a, "peers", out, sizeof(out), &rc));
    TEST_ASSERT_EQUAL_INT(0, rc);
    TEST_ASSERT_NOT_NULL(strstr(out, "\"esp-dev\""));

    TEST_ASSERT_TRUE(run_cli_cmd(sock_a, "abilities esp-dev", out, sizeof(out), &rc));
    TEST_ASSERT_EQUAL_INT(0, rc);
    TEST_ASSERT_NOT_NULL(strstr(out, "\"cnet.gpio\""));

    TEST_ASSERT_TRUE(run_cli_cmd(sock_a, "instances esp-dev", out, sizeof(out), &rc));
    TEST_ASSERT_EQUAL_INT(0, rc);
    TEST_ASSERT_NOT_NULL(strstr(out, "\"gpio1\""));

    TEST_ASSERT_TRUE(run_cli_cmd(sock_a, "describe esp-dev cnet.gpio", out, sizeof(out), &rc));
    TEST_ASSERT_EQUAL_INT(0, rc);
    TEST_ASSERT_NOT_NULL(strstr(out, "\"write\""));

    TEST_ASSERT_TRUE(run_cli_cmd(sock_a, "call esp-dev gpio/1 write level=1", out, sizeof(out), &rc));
    TEST_ASSERT_EQUAL_INT(0, rc);
    TEST_ASSERT_NOT_NULL(strstr(out, "status=0"));

    TEST_ASSERT_TRUE(run_cli_cmd(sock_a, "--raw call esp-dev cnet.gpio/1 read", out, sizeof(out), &rc));
    TEST_ASSERT_EQUAL_INT(0, rc);
    TEST_ASSERT_EQUAL_STRING("[1]\n", out);

    TEST_ASSERT_TRUE(run_cli_cmd(sock_a, "plugins", out, sizeof(out), &rc));
    TEST_ASSERT_EQUAL_INT(0, rc);
    TEST_ASSERT_NOT_NULL(strstr(out, "\"wifi\""));

    /* Direct libcnet cnet_client_call check */
    {
        uint8_t res[256];
        size_t res_len = 0u;
        const char *kv[1] = {"level=0"};
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_client_call(cli_a, "esp-dev", "cnet.gpio", 1u, "write",
                                                        kv, 1u, 1000u, res, sizeof(res), &res_len));
        TEST_ASSERT_EQUAL_size_t(1u, res_len);
        TEST_ASSERT_EQUAL_UINT8(0x80u, res[0]);
    }

    /* Clean shutdown via control command on both daemons */
    TEST_ASSERT_TRUE(run_cli_cmd(sock_a, "shutdown", out, sizeof(out), &rc));
    TEST_ASSERT_EQUAL_INT(0, rc);
    cnet_client_close(cli_a);

    TEST_ASSERT_TRUE(run_cli_cmd(sock_b, "shutdown", out, sizeof(out), &rc));
    TEST_ASSERT_EQUAL_INT(0, rc);

    int st_a = 0, st_b = 0;
    (void)waitpid(pid_a, &st_a, 0);
    (void)waitpid(pid_b, &st_b, 0);
    g_pids[0] = -1;
    g_pids[1] = -1;
    TEST_ASSERT_TRUE(WIFEXITED(st_a) && WEXITSTATUS(st_a) == 0);
    TEST_ASSERT_TRUE(WIFEXITED(st_b) && WEXITSTATUS(st_b) == 0);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_cbor_diag_and_cfg_parser);
    RUN_TEST(test_two_cnetd_cli_and_libcnet_e2e);
    return UNITY_END();
}
