#if defined(__APPLE__)
#  define _DARWIN_C_SOURCE
#else
#  define _POSIX_C_SOURCE 200809L
#endif

#include "wifi_internal.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

cnet_status wifi_ability_scan(cnet_ctx *ctx, void *user, const cnet_call *call,
                              cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    (void)args;
    (void)reply;
    return CNET_E_UNSUPPORTED;
}

cnet_status wifi_ability_status(cnet_ctx *ctx, void *user, const cnet_call *call,
                                cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    (void)args;

    bool connected = false;
    char ip_str[INET_ADDRSTRLEN] = "";

    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) == 0 && ifap) {
        for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) {
                continue;
            }
            if ((ifa->ifa_flags & IFF_UP) == 0u || (ifa->ifa_flags & IFF_LOOPBACK) != 0u) {
                continue;
            }
            const struct sockaddr_in *sa = (const struct sockaddr_in *)ifa->ifa_addr;
            if (inet_ntop(AF_INET, &sa->sin_addr, ip_str, (socklen_t)sizeof(ip_str)) != NULL) {
                connected = true;
                break;
            }
        }
        freeifaddrs(ifap);
    }

    const char *ssid = "";
    if (cnet_reply_bool(reply, connected) != CNET_OK ||
        cnet_reply_str(reply, ssid, strlen(ssid)) != CNET_OK ||
        cnet_reply_str(reply, ip_str, strlen(ip_str)) != CNET_OK) {
        return CNET_E_OVERFLOW;
    }
    return CNET_OK;
}

cnet_status wifi_ability_rssi(cnet_ctx *ctx, void *user, const cnet_call *call,
                              cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    (void)args;
    (void)reply;
    return CNET_E_UNSUPPORTED;
}

static const cnet_op s_wifi_ops[] = {
    {1u, "scan", "", "ssid:str,rssi:i8,chan:u8", CNET_OPF_BLOCKING, wifi_ability_scan},
    {2u, "status", "", "connected:bool,ssid:str,ip:str", 0u, wifi_ability_status},
    {3u, "rssi", "", "rssi:i8", 0u, wifi_ability_rssi},
};

static const cnet_ability s_wifi_ability = {
    "cnet.wifi", {1u, 0u, 0u, 0u}, "Wi-Fi scan, link status, and signal RSSI", s_wifi_ops, 3u, NULL, 0u, NULL, 0u
};

#ifndef CNET_PROFILE_FULL
#  define CNET_LITE_WIFI_PLUGIN_MAX 4u
static wifi_plugin_state s_lite_plug_states[CNET_LITE_WIFI_PLUGIN_MAX];
static bool              s_lite_plug_used[CNET_LITE_WIFI_PLUGIN_MAX];
#endif

static cnet_status wrapped_open(cnet_link *l, void *user)
{
    wifi_plugin_state *ps = (wifi_plugin_state *)user;
    if (!ps || !ps->tcp) {
        return CNET_E_INVAL;
    }
    const cnet_link_ops *base = wifi_tcp_link_ops();
    cnet_status st = base->open(l, ps->tcp);
    if (st != CNET_OK) {
        return st;
    }
    (void)wifi_mdns_start(ps->ctx, ps->host, l, wifi_tcp_bound_port(ps->tcp), &ps->mdns);
    return CNET_OK;
}

static void wrapped_close(cnet_link *l, void *user)
{
    wifi_plugin_state *ps = (wifi_plugin_state *)user;
    if (!ps) {
        return;
    }
    if (ps->mdns) {
        wifi_mdns_stop(ps->mdns);
        ps->mdns = NULL;
    }
    if (ps->tcp) {
        wifi_tcp_link_ops()->close(l, ps->tcp);
    }
}

static cnet_status wrapped_connect(cnet_link *l, void *user, const cnet_addr *peer)
{
    wifi_plugin_state *ps = (wifi_plugin_state *)user;
    return (ps && ps->tcp) ? wifi_tcp_link_ops()->connect(l, ps->tcp, peer) : CNET_E_INVAL;
}

static size_t wrapped_writable(void *conn)
{
    return wifi_tcp_link_ops()->writable(conn);
}

static cnet_status wrapped_send(void *conn, const uint8_t *data, size_t n)
{
    return wifi_tcp_link_ops()->send(conn, data, n);
}

static void wrapped_disconnect(void *conn)
{
    wifi_tcp_link_ops()->disconnect(conn);
}

static uint16_t wrapped_max_chunk(void *conn)
{
    return wifi_tcp_link_ops()->max_chunk(conn);
}

static const cnet_link_ops s_wrapped_ops = {
    sizeof(cnet_link_ops),
    "wifi-tcp",
    {
        .base_pref = 220u,
        .standby_mode = CNET_STBY_HOT,
        .cost_tier = 0u,
        .flags = CNET_LINKF_RELIABLE_ORDERED,
        .fault_domain = 1u,
        .power_units = 3u,
        .dial_delay_ms = 0u,
        .max_frame_hint = 0u,
        .reserved = 0u,
        .resource_mask = CNET_RES_RF_2G4,
        .bw_kbps = 10000u,
        .probe_ms = 500u,
        .dead_ms = 1500u,
        .setup_ms = 3000u,
    },
    wrapped_open,
    wrapped_close,
    wrapped_connect,
    wrapped_writable,
    wrapped_send,
    wrapped_disconnect,
    wrapped_max_chunk
};

static cnet_status wifi_plugin_init(cnet_ctx *ctx, const cnet_host *host, void **state)
{
    if (!ctx || !host || !state) {
        return CNET_E_INVAL;
    }
    wifi_plugin_state *ps = NULL;
#ifdef CNET_PROFILE_FULL
    ps = (wifi_plugin_state *)calloc(1u, sizeof(*ps));
    if (!ps) {
        return CNET_E_NOMEM;
    }
#else
    for (size_t i = 0u; i < CNET_LITE_WIFI_PLUGIN_MAX; i++) {
        if (!s_lite_plug_used[i]) {
            s_lite_plug_used[i] = true;
            ps = &s_lite_plug_states[i];
            memset(ps, 0, sizeof(*ps));
            break;
        }
    }
    if (!ps) {
        return CNET_E_BUSY;
    }
#endif
    ps->ctx = ctx;
    ps->host = host;

    cnet_status st = wifi_tcp_create(ctx, host, &ps->tcp);
    if (st != CNET_OK) {
        goto fail;
    }
    st = host->link_register(ctx, &s_wrapped_ops, ps, &ps->link);
    if (st != CNET_OK) {
        goto fail;
    }
    wifi_tcp_set_link(ps->tcp, ps->link);

    const char *ab_en = host->cfg_get(ctx, "wifi.ability");
    if (!ab_en || strcmp(ab_en, "0") != 0) {
        cnet_instance_def idef = {0u, "node", NULL, 0u};
        cnet_inst_h *inst0 = NULL;
        st = host->ability_register(ctx, &s_wifi_ability, ps, &ps->abil);
        if (st == CNET_OK) {
            st = host->instance_register(ctx, &idef, &inst0);
        }
        if (st == CNET_OK) {
            st = host->instance_bind(ctx, inst0, ps->abil);
        }
        if (st != CNET_OK) {
            goto fail;
        }
    }

    *state = ps;
    return CNET_OK;

fail:
    if (ps->tcp) {
        wifi_tcp_destroy(ps->tcp);
        ps->tcp = NULL;
    }
#ifdef CNET_PROFILE_FULL
    free(ps);
#else
    for (size_t i = 0u; i < CNET_LITE_WIFI_PLUGIN_MAX; i++) {
        if (&s_lite_plug_states[i] == ps) {
            s_lite_plug_used[i] = false;
        }
    }
#endif
    return st;
}

static void wifi_plugin_stop(void *state)
{
    wifi_plugin_state *ps = (wifi_plugin_state *)state;
    if (!ps) {
        return;
    }
    if (ps->mdns) {
        wifi_mdns_stop(ps->mdns);
        ps->mdns = NULL;
    }
    if (ps->tcp) {
        wifi_tcp_destroy(ps->tcp);
        ps->tcp = NULL;
    }
#ifdef CNET_PROFILE_FULL
    free(ps);
#else
    for (size_t i = 0u; i < CNET_LITE_WIFI_PLUGIN_MAX; i++) {
        if (&s_lite_plug_states[i] == ps) {
            s_lite_plug_used[i] = false;
        }
    }
#endif
}

static const cnet_plugin s_wifi_plugin = {
    CNET_ABI_VERSION,
    sizeof(cnet_plugin),
    CNET_PLUGIN_KIND_COM,
    "wifi",
    "1.0.0",
    wifi_plugin_init,
    NULL,
    wifi_plugin_stop,
    NULL
};

CNET_COM_PLUGIN(wifi, s_wifi_plugin)
