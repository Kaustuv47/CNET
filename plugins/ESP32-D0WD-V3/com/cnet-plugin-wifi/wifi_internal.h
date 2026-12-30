#ifndef CNET_WIFI_INTERNAL_H
#define CNET_WIFI_INTERNAL_H

#include "cnet/cnet_plugin.h"

#ifdef CNET_PROFILE_FULL
#  define CNET_WIFI_TX_CAP   65536u
#  define CNET_WIFI_MAX_CONN CNET_MAX_SESSIONS
#else
#  define CNET_WIFI_TX_CAP   2048u
#  define CNET_WIFI_MAX_CONN CNET_MAX_SESSIONS
#endif

#define CNET_WIFI_LINK_CAPS                 \
    {                                       \
        .base_pref = 220u,                  \
        .standby_mode = CNET_STBY_HOT,      \
        .cost_tier = 0u,                    \
        .flags = CNET_LINKF_RELIABLE_ORDERED, \
        .fault_domain = 1u,                 \
        .power_units = 3u,                  \
        .dial_delay_ms = 0u,                \
        .max_frame_hint = 0u,               \
        .reserved = 0u,                     \
        .resource_mask = CNET_RES_RF_2G4,   \
        .bw_kbps = 10000u,                  \
        .probe_ms = 500u,                   \
        .dead_ms = 1500u,                   \
        .setup_ms = 3000u,                  \
    }

typedef struct wifi_tcp_state wifi_tcp_state;
typedef struct wifi_mdns_state wifi_mdns_state;

typedef struct wifi_plugin_state {
    cnet_ctx        *ctx;
    const cnet_host *host;
    cnet_link       *link;
    cnet_abil_h     *abil;
    wifi_tcp_state  *tcp;
    wifi_mdns_state *mdns;
} wifi_plugin_state;

cnet_status wifi_tcp_create(cnet_ctx *ctx, const cnet_host *host, wifi_tcp_state **out);
void        wifi_tcp_destroy(wifi_tcp_state *st);
const cnet_link_ops *wifi_tcp_link_ops(void);
uint16_t    wifi_tcp_bound_port(const wifi_tcp_state *st);
void        wifi_tcp_set_link(wifi_tcp_state *st, cnet_link *link);

cnet_status wifi_mdns_start(cnet_ctx *ctx, const cnet_host *host, cnet_link *link,
                            uint16_t port, wifi_mdns_state **out);
void        wifi_mdns_stop(wifi_mdns_state *ms);

cnet_status wifi_ability_scan(cnet_ctx *ctx, void *user, const cnet_call *call,
                              cnet_args *args, cnet_reply *reply);
cnet_status wifi_ability_status(cnet_ctx *ctx, void *user, const cnet_call *call,
                                cnet_args *args, cnet_reply *reply);
cnet_status wifi_ability_rssi(cnet_ctx *ctx, void *user, const cnet_call *call,
                              cnet_args *args, cnet_reply *reply);
cnet_status wifi_ability_connect(cnet_ctx *ctx, void *user, const cnet_call *call,
                                 cnet_args *args, cnet_reply *reply);
cnet_status wifi_ability_disconnect(cnet_ctx *ctx, void *user, const cnet_call *call,
                                    cnet_args *args, cnet_reply *reply);

cnet_status wifi_sta_esp_init(void);
cnet_status wifi_sta_esp_connect(const char *ssid, const char *pass, uint32_t timeout_ms);
cnet_status wifi_sta_esp_connect_saved(uint32_t timeout_ms);
void        wifi_sta_esp_set_abil(cnet_ctx *ctx, const cnet_host *host, cnet_abil_h *abil);

#endif /* CNET_WIFI_INTERNAL_H */
