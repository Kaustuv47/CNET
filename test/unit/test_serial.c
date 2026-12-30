#if defined(__APPLE__)
#  define _DARWIN_C_SOURCE
#  include <util.h>
#else
#  define _POSIX_C_SOURCE 200809L
#  include <pty.h>
#endif

#include "unity.h"
#include "cnet/cnet_core.h"
#include "cnet/cnet_cbor.h"
#include "cnet_serial_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

extern const cnet_plugin *cnet_com_plugin_entry_serial(void);
extern const cnet_plugin *cnet_app_plugin_entry_gpio(void);

static const uint8_t TEST_PSK[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};

void setUp(void) {}
void tearDown(void) {}

static void test_slip_framing_crc_and_noise_recovery(void)
{
    uint8_t msg[300];
    for (size_t i = 0u; i < sizeof(msg); i++) {
        msg[i] = (uint8_t)((i * 37u) & 0xFFu);
    }
    msg[0] = CNET_SER_SLIP_END;
    msg[1] = CNET_SER_SLIP_ESC;
    msg[2] = CNET_SER_SLIP_ESC_END;
    msg[3] = CNET_SER_SLIP_ESC_ESC;

    uint8_t wire[CNET_SER_WIRE_MAX];
    size_t wlen = 0u;
    TEST_ASSERT_TRUE(cnet_ser_encode_packet(CNET_SER_PKT_DATA, msg, sizeof(msg), wire, sizeof(wire), &wlen));
    TEST_ASSERT_EQUAL_UINT(cnet_ser_encoded_size(CNET_SER_PKT_DATA, msg, sizeof(msg)), wlen);
    TEST_ASSERT_EQUAL_UINT8(CNET_SER_SLIP_END, wire[0]);
    TEST_ASSERT_EQUAL_UINT8(CNET_SER_SLIP_END, wire[wlen - 1u]);

    cnet_ser_rx rx;
    cnet_ser_rx_init(&rx);

    /* Simulate ESP32 ROM bootloader / log ASCII noise prior to valid packet */
    const char *noise = "ets Jul 29 2019 12:21:46\r\nrst:0x1 (POWERON_RESET)\r\n";
    for (size_t i = 0u; noise[i] != '\0'; i++) {
        uint8_t pt = 0u;
        const uint8_t *pp = NULL;
        size_t pl = 0u;
        TEST_ASSERT_EQUAL_INT(CNET_SER_RX_NONE,
                              cnet_ser_rx_feed_byte(&rx, (uint8_t)noise[i], &pt, &pp, &pl));
    }

    uint8_t got_type = 0u;
    const uint8_t *got_p = NULL;
    size_t got_len = 0u;
    cnet_ser_rx_res res = CNET_SER_RX_NONE;
    for (size_t i = 0u; i < wlen; i++) {
        res = cnet_ser_rx_feed_byte(&rx, wire[i], &got_type, &got_p, &got_len);
        if (i + 1u < wlen) {
            TEST_ASSERT_NOT_EQUAL_INT(CNET_SER_RX_PACKET, res);
        }
    }
    TEST_ASSERT_EQUAL_INT(CNET_SER_RX_PACKET, res);
    TEST_ASSERT_EQUAL_UINT8(CNET_SER_PKT_DATA, got_type);
    TEST_ASSERT_EQUAL_UINT(sizeof(msg), got_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(msg, got_p, sizeof(msg));

    /* Single-bit corruption must be caught by CRC-16 */
    wire[5] ^= 0x04u;
    res = CNET_SER_RX_NONE;
    for (size_t i = 0u; i < wlen; i++) {
        res = cnet_ser_rx_feed_byte(&rx, wire[i], &got_type, &got_p, &got_len);
    }
    TEST_ASSERT_EQUAL_INT(CNET_SER_RX_BAD, res);
    TEST_ASSERT_TRUE(rx.crc_errors > 0u);
}

static void test_serial_link_handshake_and_reboot_resync(void)
{
    cnet_ser_link a, b;
    cnet_ser_link_init(&a, CNET_SER_ROLE_INITIATOR, 0x11112222u, 0u);
    cnet_ser_link_init(&b, CNET_SER_ROLE_RESPONDER, 0x33334444u, 0u);

    uint8_t pkt[CNET_SER_WIRE_MAX];
    size_t plen = 0u;
    cnet_ser_rx rx_a, rx_b;
    cnet_ser_rx_init(&rx_a);
    cnet_ser_rx_init(&rx_b);

    uint32_t act_a = cnet_ser_link_tick(&a, 0u);
    TEST_ASSERT_TRUE((act_a & CNET_SER_ACT_SEND_HELLO) != 0u);

    /* Pump up to 10 turns between A and B */
    bool pend_a_to_b = true;
    bool pend_b_to_a = false;
    for (int step = 0; step < 10 && !(a.up && b.up); step++) {
        if (pend_a_to_b) {
            pend_a_to_b = false;
            TEST_ASSERT_TRUE(cnet_ser_link_encode_hello(&a, pkt, sizeof(pkt), &plen));
            for (size_t i = 0u; i < plen; i++) {
                uint8_t pt = 0u;
                const uint8_t *pp = NULL;
                size_t pl = 0u;
                if (cnet_ser_rx_feed_byte(&rx_b, pkt[i], &pt, &pp, &pl) == CNET_SER_RX_PACKET) {
                    TEST_ASSERT_EQUAL_UINT8(CNET_SER_PKT_HELLO, pt);
                    uint32_t rb = cnet_ser_link_on_hello(&b, pp, pl, 0x55556666u, 10u);
                    if ((rb & CNET_SER_ACT_SEND_HELLO) != 0u) {
                        pend_b_to_a = true;
                    }
                }
            }
        }
        if (pend_b_to_a) {
            pend_b_to_a = false;
            TEST_ASSERT_TRUE(cnet_ser_link_encode_hello(&b, pkt, sizeof(pkt), &plen));
            for (size_t i = 0u; i < plen; i++) {
                uint8_t pt = 0u;
                const uint8_t *pp = NULL;
                size_t pl = 0u;
                if (cnet_ser_rx_feed_byte(&rx_a, pkt[i], &pt, &pp, &pl) == CNET_SER_RX_PACKET) {
                    TEST_ASSERT_EQUAL_UINT8(CNET_SER_PKT_HELLO, pt);
                    uint32_t ra = cnet_ser_link_on_hello(&a, pp, pl, 0x77778888u, 10u);
                    if ((ra & CNET_SER_ACT_SEND_HELLO) != 0u) {
                        pend_a_to_b = true;
                    }
                }
            }
        }
    }

    TEST_ASSERT_TRUE(a.up);
    TEST_ASSERT_TRUE(b.up);
    TEST_ASSERT_TRUE(a.initiator);
    TEST_ASSERT_FALSE(b.initiator);

    /* Simulate B rebooting silently with a brand new epoch */
    cnet_ser_link_init(&b, CNET_SER_ROLE_RESPONDER, 0x9999AAAAu, 100u);
    TEST_ASSERT_TRUE(cnet_ser_link_encode_hello(&b, pkt, sizeof(pkt), &plen));
    uint32_t ra = 0u;
    for (size_t i = 0u; i < plen; i++) {
        uint8_t pt = 0u;
        const uint8_t *pp = NULL;
        size_t pl = 0u;
        if (cnet_ser_rx_feed_byte(&rx_a, pkt[i], &pt, &pp, &pl) == CNET_SER_RX_PACKET) {
            ra = cnet_ser_link_on_hello(&a, pp, pl, 0xBBBBCCCCu, 100u);
        }
    }
    TEST_ASSERT_TRUE((ra & CNET_SER_ACT_DOWN) != 0u);
    TEST_ASSERT_TRUE((ra & CNET_SER_ACT_SEND_HELLO) != 0u);
    TEST_ASSERT_FALSE(a.up);
}

/* ---- Live PTY + CNET core end-to-end test ---- */

typedef struct mock_pty_node {
    cnet_core       core;
    const char     *cfg_path;
    int             master_fd;
    pthread_t       thr;
    atomic_bool     stop;
    cnet_link      *link;
    const cnet_host *host;
    cnet_ser_link   link_st;
    cnet_ser_rx     rx;
} mock_pty_node;

static cnet_status mock_open(cnet_link *l, void *user)
{
    mock_pty_node *m = (mock_pty_node *)user;
    m->link = l;
    return CNET_OK;
}

static void mock_close(cnet_link *l, void *user)
{
    (void)l;
    (void)user;
}

static cnet_status mock_connect(cnet_link *l, void *user, const cnet_addr *peer)
{
    (void)l;
    (void)user;
    (void)peer;
    return CNET_E_UNSUPPORTED;
}

static cnet_status mock_send(void *conn, const uint8_t *data, size_t n)
{
    mock_pty_node *m = (mock_pty_node *)conn;
    size_t off = 0u;
    while (off < n) {
        size_t chunk = n - off;
        if (chunk > CNET_SER_DATA_MAX) {
            chunk = CNET_SER_DATA_MAX;
        }
        uint8_t wire[CNET_SER_WIRE_MAX];
        size_t wlen = 0u;
        if (!cnet_ser_encode_packet(CNET_SER_PKT_DATA, data + off, chunk, wire, sizeof(wire), &wlen)) {
            return CNET_E_IO;
        }
        size_t wo = 0u;
        while (wo < wlen) {
            ssize_t wr = write(m->master_fd, wire + wo, wlen - wo);
            if (wr > 0) {
                wo += (size_t)wr;
            } else if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                usleep(1000);
            } else {
                return CNET_E_PEERLOST;
            }
        }
        off += chunk;
    }
    return CNET_OK;
}

static void mock_disconnect(void *conn)
{
    (void)conn;
}

static size_t mock_writable(void *conn)
{
    (void)conn;
    return CNET_MAX_FRAME;
}

static uint16_t mock_max_chunk(void *conn)
{
    (void)conn;
    return 0u;
}

static const cnet_link_ops s_mock_ops = {
    sizeof(cnet_link_ops),
    "serial",
    {
        .base_pref = 200u,
        .standby_mode = CNET_STBY_HOT,
        .cost_tier = 0u,
        .flags = CNET_LINKF_RELIABLE_ORDERED,
        .fault_domain = 0u,
        .power_units = 0u,
        .probe_ms = 500u,
        .dead_ms = 1500u,
        .setup_ms = 3000u,
    },
    mock_open,
    mock_close,
    mock_connect,
    mock_writable,
    mock_send,
    mock_disconnect,
    mock_max_chunk
};

static cnet_status mock_plug_init(cnet_ctx *ctx, const cnet_host *host, void **state)
{
    mock_pty_node *m = (mock_pty_node *)host->cfg_get(ctx, "mock.ptr");
    if (!m) {
        return CNET_E_INVAL;
    }
    m->host = host;
    *state = m;
    return host->link_register(ctx, &s_mock_ops, m, &m->link);
}

static const cnet_plugin s_mock_plug = {
    CNET_ABI_VERSION,
    sizeof(cnet_plugin),
    CNET_PLUGIN_KIND_COM,
    "mock_serial",
    "1.0.0",
    mock_plug_init,
    NULL,
    NULL,
    NULL
};

static void write_full_fd(int fd, const uint8_t *buf, size_t n)
{
    size_t off = 0u;
    while (off < n) {
        ssize_t wr = write(fd, buf + off, n - off);
        if (wr > 0) {
            off += (size_t)wr;
        } else if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
            usleep(1000);
        } else {
            break;
        }
    }
}

static void *mock_pty_thread(void *arg)
{
    mock_pty_node *m = (mock_pty_node *)arg;
    cnet_ser_rx_init(&m->rx);
    cnet_ser_link_init(&m->link_st, CNET_SER_ROLE_RESPONDER, 0xCAFE1234u, m->host->now_ms());

    uint8_t rbuf[256];
    while (!atomic_load(&m->stop)) {
        uint32_t act = cnet_ser_link_tick(&m->link_st, m->host->now_ms());
        if ((act & CNET_SER_ACT_SEND_HELLO) != 0u) {
            uint8_t wire[CNET_SER_WIRE_MAX];
            size_t wlen = 0u;
            if (cnet_ser_link_encode_hello(&m->link_st, wire, sizeof(wire), &wlen)) {
                write_full_fd(m->master_fd, wire, wlen);
            }
        }

        ssize_t rd = read(m->master_fd, rbuf, sizeof(rbuf));
        if (rd > 0) {
            for (ssize_t i = 0; i < rd; i++) {
                uint8_t pt = 0u;
                const uint8_t *pp = NULL;
                size_t pl = 0u;
                if (cnet_ser_rx_feed_byte(&m->rx, rbuf[i], &pt, &pp, &pl) == CNET_SER_RX_PACKET) {
                    if (pt == CNET_SER_PKT_HELLO) {
                        uint32_t ha = cnet_ser_link_on_hello(&m->link_st, pp, pl,
                                                             0xBEEF5678u, m->host->now_ms());
                        if ((ha & CNET_SER_ACT_DOWN) != 0u && m->link) {
                            m->host->link_conn_down(m->link, m, CNET_E_PEERLOST);
                        }
                        if ((ha & CNET_SER_ACT_UP) != 0u && m->link) {
                            cnet_addr ra;
                            memset(&ra, 0, sizeof(ra));
                            ra.kind = 4u;
                            m->host->link_conn_up(m->link, m, m->link_st.initiator, &ra);
                        }
                        if ((ha & CNET_SER_ACT_SEND_HELLO) != 0u) {
                            uint8_t wire[CNET_SER_WIRE_MAX];
                            size_t wlen = 0u;
                            if (cnet_ser_link_encode_hello(&m->link_st, wire, sizeof(wire), &wlen)) {
                                write_full_fd(m->master_fd, wire, wlen);
                            }
                        }
                    } else if (pt == CNET_SER_PKT_RESET) {
                        uint32_t ra = cnet_ser_link_on_reset(&m->link_st, pp, pl,
                                                             0xDEAD0001u, m->host->now_ms());
                        if ((ra & CNET_SER_ACT_DOWN) != 0u && m->link) {
                            m->host->link_conn_down(m->link, m, CNET_E_PEERLOST);
                        }
                    } else if (pt == CNET_SER_PKT_DATA && pl > 0u && m->link_st.up && m->link) {
                        while (m->host->link_rx(m->link, m, pp, pl) == CNET_E_BUSY && !atomic_load(&m->stop)) {
                            usleep(2000);
                        }
                    }
                }
            }
        } else {
            usleep(5000);
        }
    }
    return NULL;
}

static const char *pty_cfg_get_host(void *user, const char *key)
{
    const char *slave_path = (const char *)user;
    if (strcmp(key, "serial.port") == 0) {
        return slave_path;
    }
    if (strcmp(key, "serial.baud") == 0) {
        return "115200";
    }
    if (strcmp(key, "serial.role") == 0) {
        return "initiator";
    }
    return NULL;
}

static const char *pty_cfg_get_mock(void *user, const char *key)
{
    if (strcmp(key, "mock.ptr") == 0) {
        return (const char *)user;
    }
    if (strcmp(key, "gpio.allowed") == 0) {
        return "2,4";
    }
    if (strcmp(key, "gpio.default_level") == 0) {
        return "0";
    }
    return NULL;
}

typedef struct call_wait {
    bool        done;
    cnet_status status;
    uint8_t     res[128];
    size_t      res_len;
} call_wait;

static void on_call_done(void *user, cnet_status st, const uint8_t *results_cbor, size_t n)
{
    call_wait *w = (call_wait *)user;
    w->status = st;
    if (n <= sizeof(w->res) && results_cbor && n > 0u) {
        memcpy(w->res, results_cbor, n);
        w->res_len = n;
    } else {
        w->res_len = 0u;
    }
    w->done = true;
}

static void test_serial_plugin_pty_cnet_v4_e2e(void)
{
    int mfd = -1, sfd = -1;
    char sname[128] = "";
    TEST_ASSERT_EQUAL_INT(0, openpty(&mfd, &sfd, sname, NULL, NULL));

    struct termios tio;
    if (tcgetattr(sfd, &tio) == 0) {
        cfmakeraw(&tio);
        tcsetattr(sfd, TCSANOW, &tio);
    }
    int fl = fcntl(mfd, F_GETFL, 0);
    TEST_ASSERT_TRUE(fl >= 0);
    TEST_ASSERT_EQUAL_INT(0, fcntl(mfd, F_SETFL, fl | O_NONBLOCK));

    mock_pty_node *mock = (mock_pty_node *)calloc(1u, sizeof(*mock));
    TEST_ASSERT_NOT_NULL(mock);
    mock->master_fd = mfd;

    static const cnet_plugin *host_plugs[2];
    host_plugs[0] = cnet_com_plugin_entry_serial();
    host_plugs[1] = NULL;

    static const char *all_export[1] = {"*"};
    cnet_export_rule erule = {NULL, all_export, 1u};

    cnet_core host_core;
    cnet_config hcfg;
    memset(&hcfg, 0, sizeof(hcfg));
    snprintf(hcfg.name, sizeof(hcfg.name), "mac-serial-test");
    memcpy(hcfg.node_id, "\x01\x02\x03\x04\x05\x06\x07\x08", 8u);
    hcfg.auth_mode = CNET_AUTH_PSK;
    memcpy(hcfg.psk, TEST_PSK, 32u);
    hcfg.psk_len = 32u;
    hcfg.export_rules = &erule;
    hcfg.n_export_rules = 1u;
    hcfg.static_com_plugins = host_plugs;
    hcfg.cfg_get = pty_cfg_get_host;
    hcfg.cfg_user = sname;

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&host_core, &hcfg));

    static const cnet_plugin *mock_plugs[2];
    static const cnet_plugin *mock_app_plugs[2];
    mock_plugs[0] = &s_mock_plug;
    mock_plugs[1] = NULL;
    mock_app_plugs[0] = cnet_app_plugin_entry_gpio();
    mock_app_plugs[1] = NULL;

    cnet_config mcfg;
    memset(&mcfg, 0, sizeof(mcfg));
    snprintf(mcfg.name, sizeof(mcfg.name), "esp-serial-sim");
    memcpy(mcfg.node_id, "\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8", 8u);
    mcfg.auth_mode = CNET_AUTH_PSK;
    memcpy(mcfg.psk, TEST_PSK, 32u);
    mcfg.psk_len = 32u;
    mcfg.profile_set = true;
    mcfg.profile = CNET_PROFILE_ID_LITE;
    mcfg.max_frame = 512u;
    mcfg.export_rules = &erule;
    mcfg.n_export_rules = 1u;
    mcfg.static_com_plugins = mock_plugs;
    mcfg.static_app_plugins = mock_app_plugs;
    mcfg.cfg_get = pty_cfg_get_mock;
    mcfg.cfg_user = mock;

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_init(&mock->core, &mcfg));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&mock->core));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_start(&host_core));
    TEST_ASSERT_EQUAL_INT(0, pthread_create(&mock->thr, NULL, mock_pty_thread, mock));

    cnet_session *hs = NULL;
    for (int i = 0; i < 200; i++) {
        (void)cnet_core_step(&host_core, 10u);
        (void)cnet_core_step(&mock->core, 10u);
        hs = cnet_core_find_session(&host_core, "esp-serial-sim");
        if (hs && cnet_core_find_session(&mock->core, "mac-serial-test")) {
            break;
        }
    }
    TEST_ASSERT_NOT_NULL(hs);

    /* Call remote cnet.gpio/2 write(1) and read() over serial PTY with PSK encryption */
    const cnet_peer_abil *gpio = cnet_peer_find_ability(hs, "cnet.gpio");
    TEST_ASSERT_NOT_NULL(gpio);
    const cnet_peer_op *op_write = cnet_peer_find_op(gpio, "write");
    const cnet_peer_op *op_read = cnet_peer_find_op(gpio, "read");
    TEST_ASSERT_NOT_NULL(op_write);
    TEST_ASSERT_NOT_NULL(op_read);

    uint8_t args_w[16];
    cbor_w cw;
    cbor_w_init(&cw, args_w, sizeof(args_w));
    cbor_w_map(&cw, 1u);
    cbor_w_uint(&cw, 1u);
    cbor_w_uint(&cw, 1u);

    call_wait cw_w;
    memset(&cw_w, 0, sizeof(cw_w));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&host_core, hs, gpio->aid, 2u, op_write->id,
                                                  args_w, cbor_w_len(&cw), 2000u,
                                                  on_call_done, &cw_w));
    for (int i = 0; i < 100 && !cw_w.done; i++) {
        (void)cnet_core_step(&host_core, 10u);
        (void)cnet_core_step(&mock->core, 10u);
    }
    TEST_ASSERT_TRUE(cw_w.done);
    TEST_ASSERT_EQUAL_INT(CNET_OK, cw_w.status);

    uint8_t empty_map[1] = {0xA0u};
    call_wait cw_r;
    memset(&cw_r, 0, sizeof(cw_r));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_core_call(&host_core, hs, gpio->aid, 2u, op_read->id,
                                                  empty_map, sizeof(empty_map), 2000u,
                                                  on_call_done, &cw_r));
    for (int i = 0; i < 100 && !cw_r.done; i++) {
        (void)cnet_core_step(&host_core, 10u);
        (void)cnet_core_step(&mock->core, 10u);
    }
    TEST_ASSERT_TRUE(cw_r.done);
    TEST_ASSERT_EQUAL_INT(CNET_OK, cw_r.status);

    cbor_r cr;
    cbor_r_init(&cr, cw_r.res, cw_r.res_len);
    size_t rn = 0u;
    uint64_t lv = 0u;
    TEST_ASSERT_TRUE(cbor_r_array(&cr, &rn) && rn == 1u);
    TEST_ASSERT_TRUE(cbor_r_uint(&cr, &lv) && lv == 1u);

    atomic_store(&mock->stop, true);
    pthread_join(mock->thr, NULL);
    cnet_core_deinit(&host_core);
    cnet_core_deinit(&mock->core);
    close(sfd);
    close(mfd);
    free(mock);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_slip_framing_crc_and_noise_recovery);
    RUN_TEST(test_serial_link_handshake_and_reboot_resync);
    RUN_TEST(test_serial_plugin_pty_cnet_v4_e2e);
    return UNITY_END();
}
