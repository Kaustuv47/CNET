#if defined(__APPLE__)
#  define _DARWIN_C_SOURCE
#else
#  define _POSIX_C_SOURCE 200809L
#endif

#include "unity.h"
#include "term_backend.h"
#include "cnet/cnet_cbor.h"
#include "cnet/cnet_core.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef CNET_CNETD_BIN
#  error "CNET_CNETD_BIN must be defined"
#endif
#ifndef CNET_TERMINAL_BIN
#  error "CNET_TERMINAL_BIN must be defined"
#endif
#ifndef CNET_GPIO_MODULE_PATH
#  error "CNET_GPIO_MODULE_PATH must be defined"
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
    snprintf(s_root, sizeof(s_root), "/tmp/cnet_term_%d", (int)getpid());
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

static void test_term_sig_and_abil_parsing(void)
{
    term_sig_param params[TERM_MAX_PARAMS];
    size_t n = 0u;

    TEST_ASSERT_EQUAL_INT(CNET_OK, term_parse_sig_params("", params, TERM_MAX_PARAMS, &n));
    TEST_ASSERT_EQUAL_size_t(0u, n);

    TEST_ASSERT_EQUAL_INT(CNET_OK,
                          term_parse_sig_params("level:u8,hold_ms:u32?", params, TERM_MAX_PARAMS, &n));
    TEST_ASSERT_EQUAL_size_t(2u, n);
    TEST_ASSERT_EQUAL_STRING("level", params[0].name);
    TEST_ASSERT_EQUAL_STRING("u8", params[0].type_desc);
    TEST_ASSERT_FALSE(params[0].optional);
    TEST_ASSERT_EQUAL_STRING("hold_ms", params[1].name);
    TEST_ASSERT_EQUAL_STRING("u32", params[1].type_desc);
    TEST_ASSERT_TRUE(params[1].optional);

    TEST_ASSERT_EQUAL_INT(CNET_OK,
                          term_parse_sig_params("mode:enum(in,out,in_pu,in_pd)",
                                                params, TERM_MAX_PARAMS, &n));
    TEST_ASSERT_EQUAL_size_t(1u, n);
    TEST_ASSERT_EQUAL_STRING("mode", params[0].name);
    TEST_ASSERT_TRUE(params[0].is_enum);
    TEST_ASSERT_EQUAL_size_t(4u, params[0].n_enums);
    TEST_ASSERT_EQUAL_STRING("in", params[0].enums[0]);
    TEST_ASSERT_EQUAL_STRING("out", params[0].enums[1]);
    TEST_ASSERT_EQUAL_STRING("in_pu", params[0].enums[2]);
    TEST_ASSERT_EQUAL_STRING("in_pd", params[0].enums[3]);

    char abil[64];
    uint16_t inst = 0u;
    bool has_inst = false;
    TEST_ASSERT_TRUE(term_parse_abil_inst("gpio/18", abil, sizeof(abil), &inst, &has_inst));
    TEST_ASSERT_EQUAL_STRING("cnet.gpio", abil);
    TEST_ASSERT_EQUAL_UINT16(18u, inst);
    TEST_ASSERT_TRUE(has_inst);

    TEST_ASSERT_TRUE(term_parse_abil_inst("wifi", abil, sizeof(abil), &inst, &has_inst));
    TEST_ASSERT_EQUAL_STRING("cnet.wifi", abil);
    TEST_ASSERT_EQUAL_UINT16(0u, inst);
    TEST_ASSERT_FALSE(has_inst);

    TEST_ASSERT_TRUE(term_parse_abil_inst("relay/3", abil, sizeof(abil), &inst, &has_inst));
    TEST_ASSERT_EQUAL_STRING("cnet.relay", abil);
    TEST_ASSERT_EQUAL_UINT16(3u, inst);
    TEST_ASSERT_TRUE(has_inst);

    TEST_ASSERT_TRUE(term_parse_abil_inst("acme.motor/7", abil, sizeof(abil), &inst, &has_inst));
    TEST_ASSERT_EQUAL_STRING("acme.motor", abil);
    TEST_ASSERT_EQUAL_UINT16(7u, inst);
    TEST_ASSERT_TRUE(has_inst);
}

static void test_term_universal_custom_device_schema(void)
{
    /* Verify arbitrary non-ESP32 vendor capabilities, floats, bools, bytes, attrs, events */
    uint8_t buf[1024];
    cbor_w w;
    cbor_w_init(&w, buf, sizeof(buf));
    const uint8_t therm_ver[4] = {2u, 1u, 0u, 3u};
    cbor_w_array(&w, 1u);
    cbor_w_map(&w, 8u);
    cbor_w_uint(&w, 0u);
    cbor_w_uint(&w, 1u);
    cbor_w_uint(&w, 1u);
    cbor_w_uint(&w, 9u);
    cbor_w_uint(&w, 2u);
    cbor_w_cstr(&w, "acme.thermostat");
    cbor_w_uint(&w, 3u);
    cbor_w_bstr(&w, therm_ver, 4u);
    cbor_w_uint(&w, 4u);
    cbor_w_cstr(&w, "Smart thermostat target setpoint and ambient measurement");
    cbor_w_uint(&w, 5u);
    cbor_w_array(&w, 2u);
    cbor_w_map(&w, 4u);
    cbor_w_uint(&w, 1u);
    cbor_w_uint(&w, 1u);
    cbor_w_uint(&w, 2u);
    cbor_w_cstr(&w, "set_target");
    cbor_w_uint(&w, 3u);
    cbor_w_cstr(&w, "temp:f32,eco:bool,mode:enum(heat,cool,auto),tag:str?");
    cbor_w_uint(&w, 4u);
    cbor_w_cstr(&w, "");
    cbor_w_map(&w, 4u);
    cbor_w_uint(&w, 1u);
    cbor_w_uint(&w, 2u);
    cbor_w_uint(&w, 2u);
    cbor_w_cstr(&w, "measure");
    cbor_w_uint(&w, 3u);
    cbor_w_cstr(&w, "");
    cbor_w_uint(&w, 4u);
    cbor_w_cstr(&w, "temp:f32");
    cbor_w_uint(&w, 6u);
    cbor_w_array(&w, 1u);
    cbor_w_map(&w, 3u);
    cbor_w_uint(&w, 1u);
    cbor_w_uint(&w, 1u);
    cbor_w_uint(&w, 2u);
    cbor_w_cstr(&w, "overtemp");
    cbor_w_uint(&w, 3u);
    cbor_w_cstr(&w, "temp:f32,raw:bytes");
    cbor_w_uint(&w, 7u);
    cbor_w_map(&w, 1u);
    cbor_w_cstr(&w, "unit");
    cbor_w_cstr(&w, "C");
    TEST_ASSERT_TRUE(cbor_w_ok(&w));

    term_abil abils[4];
    size_t n_abils = 0u;
    TEST_ASSERT_EQUAL_INT(CNET_OK, term_decode_abilities(buf, cbor_w_len(&w), abils, 4u, &n_abils, true));
    TEST_ASSERT_EQUAL_size_t(2u, n_abils);
    TEST_ASSERT_EQUAL_STRING("acme.thermostat", abils[1].name);
    TEST_ASSERT_EQUAL_UINT8(2u, abils[1].version[0]);
    TEST_ASSERT_EQUAL_UINT8(1u, abils[1].version[1]);
    TEST_ASSERT_EQUAL_UINT8(0u, abils[1].version[2]);
    TEST_ASSERT_EQUAL_UINT8(3u, abils[1].version[3]);
    TEST_ASSERT_EQUAL_STRING("Smart thermostat target setpoint and ambient measurement", abils[1].description);
    TEST_ASSERT_EQUAL_size_t(1u, abils[1].n_attrs);
    TEST_ASSERT_EQUAL_STRING("unit", abils[1].attrs[0].key);
    TEST_ASSERT_EQUAL_size_t(1u, abils[1].n_evs);
    TEST_ASSERT_EQUAL_STRING("overtemp", abils[1].evs[0].name);
    TEST_ASSERT_EQUAL_STRING("temp:f32,raw:bytes", abils[1].evs[0].fields_sig);

    char resolved[64];
    uint16_t inst = 0u;
    bool has_inst = false;
    TEST_ASSERT_TRUE(term_resolve_ability_name(abils, n_abils, "thermostat", resolved, sizeof(resolved)));
    TEST_ASSERT_EQUAL_STRING("acme.thermostat", resolved);
    TEST_ASSERT_TRUE(term_parse_abil_inst_for(abils, n_abils, "thermostat/11",
                                              resolved, sizeof(resolved), &inst, &has_inst));
    TEST_ASSERT_EQUAL_STRING("acme.thermostat", resolved);
    TEST_ASSERT_EQUAL_UINT16(11u, inst);
    TEST_ASSERT_TRUE(has_inst);

    term_sig_param params[TERM_MAX_PARAMS];
    size_t n_params = 0u;
    TEST_ASSERT_EQUAL_INT(CNET_OK, term_parse_sig_params(abils[1].ops[0].args_sig,
                                                         params, TERM_MAX_PARAMS, &n_params));
    TEST_ASSERT_EQUAL_size_t(4u, n_params);
    TEST_ASSERT_EQUAL_STRING("f32", params[0].type_desc);
    TEST_ASSERT_EQUAL_STRING("bool", params[1].type_desc);
    TEST_ASSERT_TRUE(params[2].is_enum);
    TEST_ASSERT_TRUE(params[3].optional);
}

static void test_term_cbor_decode_peers_and_abilities(void)
{
    uint8_t buf[512];
    cbor_w w;
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_array(&w, 1u);
    cbor_w_map(&w, 7u);
    cbor_w_cstr(&w, "name");
    cbor_w_cstr(&w, "esp32-d9c4");
    cbor_w_cstr(&w, "node_id");
    cbor_w_cstr(&w, "582abd60d9c4ce01");
    cbor_w_cstr(&w, "profile");
    cbor_w_uint(&w, 0u);
    cbor_w_cstr(&w, "state");
    cbor_w_cstr(&w, "ready");
    cbor_w_cstr(&w, "trust");
    cbor_w_uint(&w, 1u);
    cbor_w_cstr(&w, "link");
    cbor_w_cstr(&w, "wifi-tcp");
    cbor_w_cstr(&w, "rtt_ms");
    cbor_w_uint(&w, 2u);
    TEST_ASSERT_TRUE(cbor_w_ok(&w));

    term_peer peers[4];
    size_t n_peers = 0u;
    TEST_ASSERT_EQUAL_INT(CNET_OK, term_decode_peers(buf, cbor_w_len(&w), peers, 4u, &n_peers));
    TEST_ASSERT_EQUAL_size_t(1u, n_peers);
    TEST_ASSERT_EQUAL_STRING("esp32-d9c4", peers[0].name);
    TEST_ASSERT_EQUAL_STRING("ready", peers[0].state);
    TEST_ASSERT_EQUAL_UINT8(0u, peers[0].profile);

    const uint8_t gpio_ver[4] = {1u, 0u, 0u, 0u};
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_array(&w, 1u);
    cbor_w_map(&w, 6u);
    cbor_w_uint(&w, 0u);
    cbor_w_uint(&w, 1u);
    cbor_w_uint(&w, 1u);
    cbor_w_uint(&w, 2u);
    cbor_w_uint(&w, 2u);
    cbor_w_cstr(&w, "cnet.gpio");
    cbor_w_uint(&w, 3u);
    cbor_w_bstr(&w, gpio_ver, 4u);
    cbor_w_uint(&w, 4u);
    cbor_w_cstr(&w, "Digital GPIO pin control");
    cbor_w_uint(&w, 5u);
    cbor_w_array(&w, 1u);
    cbor_w_map(&w, 4u);
    cbor_w_uint(&w, 1u);
    cbor_w_uint(&w, 1u);
    cbor_w_uint(&w, 2u);
    cbor_w_cstr(&w, "write");
    cbor_w_uint(&w, 3u);
    cbor_w_cstr(&w, "level:u8,hold_ms:u32?");
    cbor_w_uint(&w, 4u);
    cbor_w_cstr(&w, "");
    TEST_ASSERT_TRUE(cbor_w_ok(&w));

    term_abil abils[4];
    size_t n_abils = 0u;
    TEST_ASSERT_EQUAL_INT(CNET_OK, term_decode_abilities(buf, cbor_w_len(&w), abils, 4u, &n_abils, true));
    TEST_ASSERT_EQUAL_size_t(2u, n_abils);
    TEST_ASSERT_EQUAL_STRING("cnet.core", abils[0].name);
    TEST_ASSERT_EQUAL_STRING("cnet.gpio", abils[1].name);

    /* Decode heterogeneous independent instances: #1 has 2 ops (aid 1), #2 has 10 ops (aids 1 + 2) */
    uint8_t ibuf[256];
    cbor_w iw;
    cbor_w_init(&iw, ibuf, sizeof(ibuf));
    cbor_w_array(&iw, 2u);
    cbor_w_map(&iw, 4u);
    cbor_w_uint(&iw, 0u);
    cbor_w_uint(&iw, 2u);
    cbor_w_uint(&iw, 1u);
    cbor_w_uint(&iw, 1u);
    cbor_w_uint(&iw, 2u);
    cbor_w_cstr(&iw, "ep_basic");
    cbor_w_uint(&iw, 3u);
    cbor_w_array(&iw, 1u);
    cbor_w_uint(&iw, 1u);
    cbor_w_map(&iw, 4u);
    cbor_w_uint(&iw, 0u);
    cbor_w_uint(&iw, 2u);
    cbor_w_uint(&iw, 1u);
    cbor_w_uint(&iw, 2u);
    cbor_w_uint(&iw, 2u);
    cbor_w_cstr(&iw, "ep_full");
    cbor_w_uint(&iw, 3u);
    cbor_w_array(&iw, 2u);
    cbor_w_uint(&iw, 1u);
    cbor_w_uint(&iw, 2u);
    TEST_ASSERT_TRUE(cbor_w_ok(&iw));

    term_inst tinsts[8];
    size_t n_tinsts = 0u;
    TEST_ASSERT_EQUAL_INT(CNET_OK, term_decode_instances(ibuf, cbor_w_len(&iw), tinsts, 8u, &n_tinsts, true));
    TEST_ASSERT_EQUAL_size_t(3u, n_tinsts); /* #0 (core) + #1 + #2 */
    TEST_ASSERT_EQUAL_UINT16(0u, tinsts[0].id);
    TEST_ASSERT_EQUAL_UINT16(1u, tinsts[1].id);
    TEST_ASSERT_EQUAL_STRING("ep_basic", tinsts[1].name);
    TEST_ASSERT_EQUAL_size_t(1u, tinsts[1].n_aids);
    TEST_ASSERT_EQUAL_UINT16(2u, tinsts[2].id);
    TEST_ASSERT_EQUAL_STRING("ep_full", tinsts[2].name);
    TEST_ASSERT_EQUAL_size_t(2u, tinsts[2].n_aids);

    uint16_t bound[8];
    size_t n_bound = term_instances_for_ability(tinsts, n_tinsts, 2u, bound, 8u);
    TEST_ASSERT_EQUAL_size_t(1u, n_bound);
    TEST_ASSERT_EQUAL_UINT16(2u, bound[0]);
    n_bound = term_instances_for_ability(tinsts, n_tinsts, 1u, bound, 8u);
    TEST_ASSERT_EQUAL_size_t(2u, n_bound);
    TEST_ASSERT_EQUAL_UINT16(1u, bound[0]);
    TEST_ASSERT_EQUAL_UINT16(2u, bound[1]);
}

static void test_term_live_discover_and_change_value(void)
{
    uint16_t p_a = pick_free_port();
    uint16_t p_b = pick_free_port();

    char plug_a[256], plug_b[256], data_a[256], data_b[256];
    char cfg_a[256], cfg_b[256], sock_a[256], sock_b[256];
    snprintf(plug_a, sizeof(plug_a), "%s/plug_a", s_root);
    snprintf(plug_b, sizeof(plug_b), "%s/plug_b", s_root);
    snprintf(data_a, sizeof(data_a), "%s/data_a", s_root);
    snprintf(data_b, sizeof(data_b), "%s/data_b", s_root);
    snprintf(cfg_a, sizeof(cfg_a), "%s/a.ini", s_root);
    snprintf(cfg_b, sizeof(cfg_b), "%s/b.ini", s_root);
    snprintf(sock_a, sizeof(sock_a), "%s/a.sock", s_root);
    snprintf(sock_b, sizeof(sock_b), "%s/b.sock", s_root);

    TEST_ASSERT_EQUAL_INT(0, mkdir(plug_a, 0700));
    TEST_ASSERT_EQUAL_INT(0, mkdir(plug_b, 0700));
    char plug_b_app[280];
    snprintf(plug_b_app, sizeof(plug_b_app), "%s/app", plug_b);
    TEST_ASSERT_EQUAL_INT(0, mkdir(plug_b_app, 0700));

    const char *ext = strrchr(CNET_GPIO_MODULE_PATH, '.');
    char dst_plug[320];
    snprintf(dst_plug, sizeof(dst_plug), "%s/cnet_gpio%s", plug_b_app, ext ? ext : ".so");
    TEST_ASSERT_TRUE(copy_file(CNET_GPIO_MODULE_PATH, dst_plug));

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
            "name = \"esp-sim\"\n"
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
            "[plugins.gpio]\n"
            "allowed = \"2,4\"\n"
            "default_level = \"0\"\n",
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

    /* Wait until both cnetd control sockets exist and handshake finishes */
    cnet_client *cli = NULL;
    bool ready = false;
    for (int i = 0; i < 60; i++) {
        if (!cli) {
            (void)cnet_client_connect(&cli, sock_a);
        }
        if (cli) {
            term_peer peers[4];
            size_t np = 0u;
            if (term_fetch_peers(cli, peers, 4u, &np) == CNET_OK && np == 1u &&
                strcmp(peers[0].name, "esp-sim") == 0 && strcmp(peers[0].state, "ready") == 0) {
                ready = true;
                break;
            }
        }
        usleep(100000);
    }
    if (cli) {
        cnet_client_close(cli);
    }
    TEST_ASSERT_TRUE_MESSAGE(ready, "cnetd daemons did not complete handshake");

    char script_path[256];
    char out_path[256];
    snprintf(script_path, sizeof(script_path), "%s/in.txt", s_root);
    snprintf(out_path, sizeof(out_path), "%s/out.txt", s_root);

    /* Navigate Capabilities -> Choose Instance -> Locked Operations Loop (plus back/insts) */
    FILE *fs = fopen(script_path, "w");
    TEST_ASSERT_NOT_NULL(fs);
    fprintf(fs,
            "1\n"
            "gpio\n"
            "1\n"
            "1\n"
            "1\n"
            "\n"
            "4\n"
            "b\n"
            "2\n"
            "1\n"
            "1\n"
            "\n"
            "b\n"
            "b\n"
            "insts\n"
            "get gpio/4 read\n"
            "q\n");
    fclose(fs);

    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "%s --no-color --sock %s < %s > %s 2>&1",
             CNET_TERMINAL_BIN, sock_a, script_path, out_path);
    int rc = system(cmd);
    TEST_ASSERT_TRUE(WIFEXITED(rc) && WEXITSTATUS(rc) == 0);

    FILE *fo = fopen(out_path, "rb");
    TEST_ASSERT_NOT_NULL(fo);
    char out_buf[16384];
    size_t got = fread(out_buf, 1u, sizeof(out_buf) - 1u, fo);
    fclose(fo);
    out_buf[got] = '\0';

    TEST_ASSERT_NOT_NULL_MESSAGE(strstr(out_buf, "esp-sim"), out_buf);
    const char *caps_hdr = strstr(out_buf, ":: Capabilities");
    const char *choose_hdr = strstr(out_buf, ":: Choose Instance");
    TEST_ASSERT_NOT_NULL_MESSAGE(caps_hdr, out_buf);
    TEST_ASSERT_NOT_NULL_MESSAGE(choose_hdr, out_buf);
    TEST_ASSERT_TRUE(choose_hdr > caps_hdr);
    /* Capabilities screen shows only capability names & versions, not full operations/values */
    size_t caps_len = (size_t)(choose_hdr - caps_hdr);
    char caps_sec[2048];
    TEST_ASSERT_TRUE(caps_len < sizeof(caps_sec));
    memcpy(caps_sec, caps_hdr, caps_len);
    caps_sec[caps_len] = '\0';
    TEST_ASSERT_NOT_NULL(strstr(caps_sec, "cnet.gpio"));
    TEST_ASSERT_NOT_NULL(strstr(caps_sec, "v1.0.0.0"));
    TEST_ASSERT_NOT_NULL(strstr(caps_sec, "Digital GPIO pin control"));
    TEST_ASSERT_NULL_MESSAGE(strstr(caps_sec, "write, read"), caps_sec);
    TEST_ASSERT_NULL_MESSAGE(strstr(caps_sec, "values:"), caps_sec);

    TEST_ASSERT_NOT_NULL_MESSAGE(strstr(out_buf, "Operations (looping on #2):"), out_buf);
    TEST_ASSERT_NOT_NULL_MESSAGE(strstr(out_buf, "OK cnet.gpio/2.write -> status=0"), out_buf);
    TEST_ASSERT_NOT_NULL_MESSAGE(strstr(out_buf, "OK cnet.gpio/2.toggle -> status=0"), out_buf);
    TEST_ASSERT_NOT_NULL_MESSAGE(strstr(out_buf, "Operations (looping on #4):"), out_buf);
    TEST_ASSERT_NOT_NULL_MESSAGE(strstr(out_buf, "OK cnet.gpio/4.write -> status=0"), out_buf);
    TEST_ASSERT_NOT_NULL_MESSAGE(strstr(out_buf, ":: Instances"), out_buf);
    TEST_ASSERT_NOT_NULL_MESSAGE(strstr(out_buf, "OK cnet.gpio/4.read -> status=0 results=[1]"), out_buf);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_term_sig_and_abil_parsing);
    RUN_TEST(test_term_cbor_decode_peers_and_abilities);
    RUN_TEST(test_term_universal_custom_device_schema);
    RUN_TEST(test_term_live_discover_and_change_value);
    return UNITY_END();
}
