#include "cnet/cnet_plugin.h"
#ifdef __APPLE__
#  include "ble_macos.h"
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct bt_mac_state {
    cnet_ctx        *ctx;
    const cnet_host *host;
    cnet_link       *link;
    cnet_abil_h     *abil;
    bool             enabled;
    bool             link_enabled;
#ifdef __APPLE__
    ble_macos_ctx   *ble;
#endif
} bt_mac_state;

#ifndef CNET_PROFILE_FULL
#  define CNET_LITE_BT_MAX 4u
static bt_mac_state s_lite_bt_states[CNET_LITE_BT_MAX];
static bool         s_lite_bt_used[CNET_LITE_BT_MAX];
#endif

#ifdef __APPLE__
static void on_ble_peer_found(void *user, const cnet_addr *addr)
{
    bt_mac_state *st = (bt_mac_state *)user;
    if (st && st->host && st->link && addr) {
        st->host->link_peer_found(st->link, addr);
    }
}

static cnet_status on_ble_conn_up(void *user, void *conn, bool initiator, const cnet_addr *remote)
{
    bt_mac_state *st = (bt_mac_state *)user;
    if (!st || !st->host || !st->link) {
        return CNET_E_STATE;
    }
    return st->host->link_conn_up(st->link, conn, initiator, remote);
}

static cnet_status on_ble_rx(void *user, void *conn, const uint8_t *data, size_t n)
{
    bt_mac_state *st = (bt_mac_state *)user;
    if (!st || !st->host || !st->link) {
        return CNET_E_STATE;
    }
    return st->host->link_rx(st->link, conn, data, n);
}

static void on_ble_conn_down(void *user, void *conn, cnet_status reason)
{
    bt_mac_state *st = (bt_mac_state *)user;
    if (st && st->host && st->link) {
        st->host->link_conn_down(st->link, conn, reason);
    }
}

static void on_ble_log(void *user, int level, const char *msg)
{
    bt_mac_state *st = (bt_mac_state *)user;
    if (st && st->host && st->host->log && msg) {
        st->host->log(level, "ble", "%s", msg);
    }
}

static cnet_status ble_link_open(cnet_link *l, void *user)
{
    (void)l;
    bt_mac_state *st = (bt_mac_state *)user;
    if (!st || !st->link_enabled || !st->ble) {
        return CNET_E_UNSUPPORTED;
    }
    return ble_macos_start_link(st->ble);
}

static void ble_link_close(cnet_link *l, void *user)
{
    (void)l;
    bt_mac_state *st = (bt_mac_state *)user;
    if (st && st->ble) {
        ble_macos_stop_link(st->ble);
    }
}

static cnet_status ble_link_connect(cnet_link *l, void *user, const cnet_addr *peer)
{
    (void)l;
    bt_mac_state *st = (bt_mac_state *)user;
    if (!st || !st->link_enabled || !st->ble) {
        return CNET_E_UNSUPPORTED;
    }
    return ble_macos_connect(st->ble, peer);
}

static size_t ble_link_writable(void *conn)
{
    return ble_macos_writable(conn);
}

static cnet_status ble_link_send(void *conn, const uint8_t *data, size_t n)
{
    return ble_macos_send(conn, data, n);
}

static void ble_link_disconnect(void *conn)
{
    ble_macos_disconnect(conn);
}
#else
static cnet_status ble_link_open(cnet_link *l, void *user) { (void)l; (void)user; return CNET_E_UNSUPPORTED; }
static void ble_link_close(cnet_link *l, void *user) { (void)l; (void)user; }
static cnet_status ble_link_connect(cnet_link *l, void *user, const cnet_addr *peer) { (void)l; (void)user; (void)peer; return CNET_E_UNSUPPORTED; }
static size_t ble_link_writable(void *conn) { (void)conn; return 0u; }
static cnet_status ble_link_send(void *conn, const uint8_t *data, size_t n) { (void)conn; (void)data; (void)n; return CNET_E_UNSUPPORTED; }
static void ble_link_disconnect(void *conn) { (void)conn; }
#endif

static uint16_t ble_link_max_chunk(void *conn)
{
    (void)conn;
    return 0u;
}

static const cnet_link_ops s_ble_link_ops = {
    sizeof(cnet_link_ops),
    "ble",
    {
        .base_pref = 140u,
        .standby_mode = CNET_STBY_COLD,
        .cost_tier = 1u,
        .flags = CNET_LINKF_INITIATOR_ONLY | CNET_LINKF_RELIABLE_ORDERED,
        .fault_domain = 2u,
        .power_units = 1u,
        .dial_delay_ms = 500u,
        .max_frame_hint = 0u,
        .reserved = 0u,
        .resource_mask = CNET_RES_RF_2G4,
        .bw_kbps = 100u,
        .probe_ms = 1000u,
        .dead_ms = 3000u,
        .setup_ms = 4000u,
    },
    ble_link_open,
    ble_link_close,
    ble_link_connect,
    ble_link_writable,
    ble_link_send,
    ble_link_disconnect,
    ble_link_max_chunk
};

static cnet_status bt_scan(cnet_ctx *ctx, void *user, const cnet_call *call,
                           cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    bt_mac_state *st = (bt_mac_state *)user;
    if (!st || !st->enabled) {
        return CNET_E_UNSUPPORTED;
    }
#ifdef __APPLE__
    if (!st->ble) {
        return CNET_E_UNSUPPORTED;
    }
    uint16_t duration_ms = 1500u;
    cnet_status ast = cnet_arg_u16_opt(args, &duration_ms);
    if (ast != CNET_OK) {
        return ast;
    }
    if (call && call->op_timeout_ms > 500u && duration_ms >= call->op_timeout_ms) {
        duration_ms = (uint16_t)(call->op_timeout_ms - 500u);
    }

    char addr_str[64] = "";
    char name_str[64] = "";
    int8_t rssi = -127;
    cnet_status rst = ble_macos_scan(st->ble, duration_ms, addr_str, sizeof(addr_str),
                                     &rssi, name_str, sizeof(name_str), NULL);
    if (rst != CNET_OK) {
        return rst;
    }
    if (cnet_reply_str(reply, addr_str, strlen(addr_str)) != CNET_OK ||
        cnet_reply_i32(reply, (int32_t)rssi) != CNET_OK ||
        cnet_reply_str(reply, name_str, strlen(name_str)) != CNET_OK) {
        return CNET_E_OVERFLOW;
    }
    return CNET_OK;
#else
    (void)call;
    (void)args;
    (void)reply;
    return CNET_E_UNSUPPORTED;
#endif
}

static const cnet_op s_bt_ops_stub[] = {
    {1u, "scan", "duration_ms:u16", "addr:str,rssi:i8,name:str", 0u, bt_scan},
};

static const cnet_ability s_bt_abil_stub = {
    "cnet.bluetooth", {1u, 0u, 0u, 0u}, "Bluetooth Low Energy scan and discovery",
    s_bt_ops_stub, 1u, NULL, 0u, NULL, 0u
};

static const cnet_op s_bt_ops_live[] = {
    {1u, "scan", "duration_ms:u16", "addr:str,rssi:i8,name:str", CNET_OPF_BLOCKING, bt_scan},
};

static const cnet_ability s_bt_abil_live = {
    "cnet.bluetooth", {1u, 0u, 0u, 0u}, "Bluetooth Low Energy scan and link transport",
    s_bt_ops_live, 1u, NULL, 0u, NULL, 0u
};

static cnet_status bt_init(cnet_ctx *ctx, const cnet_host *host, void **state)
{
    if (!ctx || !host || !state) {
        return CNET_E_INVAL;
    }
    bt_mac_state *st = NULL;
#ifdef CNET_PROFILE_FULL
    st = (bt_mac_state *)calloc(1u, sizeof(*st));
    if (!st) {
        return CNET_E_NOMEM;
    }
#else
    for (size_t i = 0u; i < CNET_LITE_BT_MAX; i++) {
        if (!s_lite_bt_used[i]) {
            s_lite_bt_used[i] = true;
            st = &s_lite_bt_states[i];
            memset(st, 0, sizeof(*st));
            break;
        }
    }
    if (!st) {
        return CNET_E_BUSY;
    }
#endif
    st->ctx = ctx;
    st->host = host;

    const char *en = host->cfg_get(ctx, "bluetooth.enable");
    st->enabled = (en && strcmp(en, "1") == 0);
    const char *lnk = host->cfg_get(ctx, "bluetooth.link");
    st->link_enabled = st->enabled && (!lnk || strcmp(lnk, "0") != 0);

    cnet_status rc = CNET_OK;
#ifdef __APPLE__
    if (st->enabled) {
        ble_macos_cbs cbs = {
            on_ble_peer_found,
            on_ble_conn_up,
            on_ble_rx,
            on_ble_conn_down,
            on_ble_log
        };
        st->ble = ble_macos_create(&cbs, st);
        if (!st->ble) {
            rc = CNET_E_IO;
            goto fail;
        }
    }
#endif
    rc = host->link_register(ctx, &s_ble_link_ops, st, &st->link);
    if (rc != CNET_OK) {
        goto fail;
    }

    cnet_instance_def idef = {0u, "node", NULL, 0u};
    cnet_inst_h *inst0 = NULL;
    const cnet_ability *ab = st->enabled ? &s_bt_abil_live : &s_bt_abil_stub;
    rc = host->ability_register(ctx, ab, st, &st->abil);
    if (rc == CNET_OK) {
        rc = host->instance_register(ctx, &idef, &inst0);
    }
    if (rc == CNET_OK) {
        rc = host->instance_bind(ctx, inst0, st->abil);
    }
    if (rc != CNET_OK) {
        goto fail;
    }

    *state = st;
    return CNET_OK;

fail:
#ifdef __APPLE__
    if (st->ble) {
        ble_macos_destroy(st->ble);
        st->ble = NULL;
    }
#endif
#ifdef CNET_PROFILE_FULL
    free(st);
#else
    for (size_t i = 0u; i < CNET_LITE_BT_MAX; i++) {
        if (&s_lite_bt_states[i] == st) {
            s_lite_bt_used[i] = false;
        }
    }
#endif
    return rc;
}

static void bt_stop(void *state)
{
    bt_mac_state *st = (bt_mac_state *)state;
    if (!st) {
        return;
    }
#ifdef __APPLE__
    if (st->ble) {
        ble_macos_destroy(st->ble);
        st->ble = NULL;
    }
#endif
#ifdef CNET_PROFILE_FULL
    free(st);
#else
    for (size_t i = 0u; i < CNET_LITE_BT_MAX; i++) {
        if (&s_lite_bt_states[i] == st) {
            s_lite_bt_used[i] = false;
        }
    }
#endif
}

static const cnet_plugin s_bluetooth_plugin = {
    CNET_ABI_VERSION,
    sizeof(cnet_plugin),
    CNET_PLUGIN_KIND_COM,
    "bluetooth",
    "1.1.0",
    bt_init,
    NULL,
    bt_stop,
    NULL
};

CNET_COM_PLUGIN(bluetooth, s_bluetooth_plugin)
