#include "ble_internal.h"

#include <string.h>

typedef struct bt_esp_state {
    cnet_ctx        *ctx;
    const cnet_host *host;
    cnet_link       *link;
    cnet_abil_h     *abil;
} bt_esp_state;

static bt_esp_state s_bt_state;

static const cnet_op s_bt_ops[] = {
    {1u, "scan",       "duration_ms:u16?",          "addr:str,rssi:i8,name:str,addr_type:u8", CNET_OPF_BLOCKING,                     ble_ability_scan},
    {2u, "status",     "",                          "connected:bool,addr:str",                0u,                                    ble_ability_status},
    {3u, "connect",    "addr:str,addr_type:u8?",    "",                                       CNET_OPF_MUTATING | CNET_OPF_BLOCKING, ble_ability_connect},
    {4u, "disconnect", "",                          "",                                       CNET_OPF_MUTATING | CNET_OPF_BLOCKING, ble_ability_disconnect},
    {5u, "gatt_read",  "svc:str,chr:str",           "val:bytes",                              CNET_OPF_BLOCKING,                     ble_ability_gatt_read},
    {6u, "gatt_write", "svc:str,chr:str,val:bytes", "",                                       CNET_OPF_MUTATING | CNET_OPF_BLOCKING, ble_ability_gatt_write},
};

static const cnet_evdef s_bt_events[] = {
    {1u, "state", "connected:bool,addr:str"},
};

static const cnet_ability s_bt_abil = {
    "cnet.bluetooth", {1u, 0u, 0u, 0u}, "ESP32 BLE scan, GATT client/server, and link",
    s_bt_ops, 6u, s_bt_events, 1u, NULL, 0u
};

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
    ble_nimble_link_open,
    ble_nimble_link_close,
    ble_nimble_link_connect,
    ble_nimble_link_writable,
    ble_nimble_link_send,
    ble_nimble_link_disconnect,
    ble_nimble_link_max_chunk
};

static cnet_status bt_init(cnet_ctx *ctx, const cnet_host *host, void **state)
{
    if (!ctx || !host || !state) {
        return CNET_E_INVAL;
    }
    memset(&s_bt_state, 0, sizeof(s_bt_state));
    s_bt_state.ctx = ctx;
    s_bt_state.host = host;

    cnet_status rc = host->link_register(ctx, &s_ble_link_ops, &s_bt_state, &s_bt_state.link);
    if (rc != CNET_OK) {
        return rc;
    }

    cnet_instance_def idef = {0u, "node", NULL, 0u};
    cnet_inst_h *inst0 = NULL;
    rc = host->ability_register(ctx, &s_bt_abil, &s_bt_state, &s_bt_state.abil);
    if (rc == CNET_OK) {
        rc = host->instance_register(ctx, &idef, &inst0);
    }
    if (rc == CNET_OK) {
        rc = host->instance_bind(ctx, inst0, s_bt_state.abil);
    }
    if (rc != CNET_OK) {
        return rc;
    }

    *state = &s_bt_state;
    return CNET_OK;
}

static cnet_status bt_start(void *state)
{
    bt_esp_state *st = (bt_esp_state *)state;
    if (!st) {
        return CNET_E_INVAL;
    }
    return ble_nimble_esp_start(st->ctx, st->host, st->link, st->abil);
}

static void bt_stop(void *state)
{
    (void)state;
    ble_nimble_esp_stop();
}

static void bt_on_peer_lost(void *state, uint16_t session, const char *peer_name)
{
    (void)state;
    (void)peer_name;
    ble_nimble_on_peer_lost(session);
}

static const cnet_plugin s_bt_plugin = {
    CNET_ABI_VERSION,
    sizeof(cnet_plugin),
    CNET_PLUGIN_KIND_COM,
    "bluetooth",
    "1.1.0",
    bt_init,
    bt_start,
    bt_stop,
    bt_on_peer_lost
};

CNET_COM_PLUGIN(bluetooth, s_bt_plugin)
