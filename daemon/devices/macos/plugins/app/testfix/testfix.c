#include "cnet/cnet_plugin.h"
#include "testfix.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

typedef struct gpio_hold_ctx {
    struct testfix_state *st;
    uint16_t              pin;
    uint32_t              timer_id;
} gpio_hold_ctx;

typedef struct testfix_state {
    cnet_ctx        *ctx;
    const cnet_host *host;
    cnet_abil_h     *h_bt;
    cnet_abil_h     *h_wifi;
    cnet_abil_h     *h_gpio;
    cnet_abil_h     *h_fs;
    uint8_t          levels[64];
    uint16_t         last_writer[64];
    uint32_t         hold_timers[64];
    uint32_t         peer_lost_count;
    uint32_t         write_count;
    uint32_t         read_count;
    uint32_t         fs_read_count;
    gpio_hold_ctx    hold_ctxs[64];
} testfix_state;

#ifdef CNET_BUILD_STATIC
static testfix_state *s_last_state = NULL;
#endif

static void hold_expire_cb(void *arg)
{
    gpio_hold_ctx *hc = (gpio_hold_ctx *)arg;
    if (!hc || !hc->st || hc->pin >= 64u) {
        return;
    }
    hc->st->levels[hc->pin] = 0u;
    hc->st->hold_timers[hc->pin] = 0u;
}

static cnet_status bt_scan(cnet_ctx *ctx, void *user, const cnet_call *call,
                           cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    uint16_t dur = 0u;
    if (cnet_arg_u16(args, &dur) != CNET_OK) {
        return CNET_E_ARGS;
    }
    const char *addr = "AA:BB:CC:DD:EE:FF";
    const char *tag = "tag";
    if (cnet_reply_str(reply, addr, strlen(addr)) != CNET_OK ||
        cnet_reply_i32(reply, -60) != CNET_OK ||
        cnet_reply_str(reply, tag, strlen(tag)) != CNET_OK) {
        return CNET_E_OVERFLOW;
    }
    return CNET_OK;
}

static cnet_status wifi_scan(cnet_ctx *ctx, void *user, const cnet_call *call,
                             cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    (void)args;
    const char *ssid = "lab-ap";
    if (cnet_reply_str(reply, ssid, strlen(ssid)) != CNET_OK ||
        cnet_reply_i32(reply, -48) != CNET_OK ||
        cnet_reply_u8(reply, 6u) != CNET_OK) {
        return CNET_E_OVERFLOW;
    }
    return CNET_OK;
}

static cnet_status wifi_status(cnet_ctx *ctx, void *user, const cnet_call *call,
                               cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    (void)args;
    const char *ssid = "lab-ap";
    const char *ip = "192.168.1.50";
    if (cnet_reply_bool(reply, true) != CNET_OK ||
        cnet_reply_str(reply, ssid, strlen(ssid)) != CNET_OK ||
        cnet_reply_str(reply, ip, strlen(ip)) != CNET_OK) {
        return CNET_E_OVERFLOW;
    }
    return CNET_OK;
}

static cnet_status gpio_write(cnet_ctx *ctx, void *user, const cnet_call *call,
                              cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)reply;
    testfix_state *st = (testfix_state *)user;
    if (!st || call->instance >= 64u) {
        return CNET_E_NOENT;
    }
    uint8_t level = 0u;
    uint32_t hold_ms = 0u;
    if (cnet_arg_u8(args, &level) != CNET_OK) {
        return CNET_E_ARGS;
    }
    if (cnet_arg_u32_opt(args, &hold_ms) != CNET_OK) {
        return CNET_E_ARGS;
    }

    uint16_t pin = call->instance;
    if (st->hold_timers[pin] != 0u) {
        st->host->timer_cancel(st->ctx, st->hold_timers[pin]);
        st->hold_timers[pin] = 0u;
    }

    st->levels[pin] = (level != 0u) ? 1u : 0u;
    st->last_writer[pin] = call->session;
    st->write_count++;

    if (hold_ms > 0u) {
        st->hold_ctxs[pin].st = st;
        st->hold_ctxs[pin].pin = pin;
        uint32_t tid = 0u;
        if (st->host->timer_start(st->ctx, hold_ms, false, hold_expire_cb, &st->hold_ctxs[pin], &tid) == CNET_OK) {
            st->hold_timers[pin] = tid;
        }
    }
    return CNET_OK;
}

static cnet_status gpio_read(cnet_ctx *ctx, void *user, const cnet_call *call,
                             cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)args;
    testfix_state *st = (testfix_state *)user;
    if (!st || call->instance >= 64u) {
        return CNET_E_NOENT;
    }
    st->read_count++;
    return cnet_reply_u8(reply, st->levels[call->instance]);
}

static cnet_status fs_list(cnet_ctx *ctx, void *user, const cnet_call *call,
                           cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    const char *path = NULL;
    size_t plen = 0u;
    uint32_t start = 0u;
    if (cnet_arg_str(args, &path, &plen) != CNET_OK ||
        cnet_arg_u32(args, &start) != CNET_OK) {
        return CNET_E_ARGS;
    }
    return cnet_reply_u32(reply, 1u);
}

static cnet_status fs_read(cnet_ctx *ctx, void *user, const cnet_call *call,
                           cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)call;
    testfix_state *st = (testfix_state *)user;
    const char *path = NULL;
    size_t plen = 0u;
    uint64_t offset = 0u;
    uint32_t len = 0u;
    if (cnet_arg_str(args, &path, &plen) != CNET_OK ||
        cnet_arg_u64(args, &offset) != CNET_OK ||
        cnet_arg_u32(args, &len) != CNET_OK) {
        return CNET_E_ARGS;
    }
    if (st) {
        st->fs_read_count++;
    }
    static const uint8_t hello[5] = {'h', 'e', 'l', 'l', 'o'};
    return cnet_reply_bytes(reply, hello, sizeof(hello));
}

static const cnet_op s_bt_ops[] = {
    {1u, "scan", "duration_ms:u16", "addr:str,rssi:i8,name:str", 0u, bt_scan},
};
static const cnet_ability s_bt_abil = {
    "cnet.bluetooth", {1u, 0u, 0u, 0u}, "BLE device scan", s_bt_ops, 1u, NULL, 0u, NULL, 0u
};

static const cnet_op s_wifi_ops[] = {
    {1u, "scan", "", "ssid:str,rssi:i8,chan:u8", 0u, wifi_scan},
    {2u, "status", "", "connected:bool,ssid:str,ip:str", 0u, wifi_status},
};
static const cnet_ability s_wifi_abil = {
    "cnet.wifi", {1u, 0u, 0u, 0u}, "Wi-Fi scan and status", s_wifi_ops, 2u, NULL, 0u, NULL, 0u
};

static const cnet_op s_gpio_ops[] = {
    {1u, "write", "level:u8,hold_ms:u32?", "", CNET_OPF_MUTATING, gpio_write},
    {2u, "read", "", "level:u8", 0u, gpio_read},
};
static const cnet_evdef s_gpio_evs[] = {
    {1u, "edge", "level:u8,ts_us:u64"},
};
static const cnet_attr s_gpio_attrs[] = {
    {"voltage_mv", CNET_ATTR_UINT, 3300u, NULL},
};
static const cnet_ability s_gpio_abil = {
    "cnet.gpio", {1u, 0u, 0u, 0u}, "GPIO pin I/O and edges", s_gpio_ops, 2u, s_gpio_evs, 1u, s_gpio_attrs, 1u
};

static const cnet_op s_fs_ops[] = {
    {1u, "list", "path:str,start:u32", "count:u32", 0u, fs_list},
    {2u, "read", "path:str,offset:u64,len:u32", "data:bytes", CNET_OPF_BLOCKING, fs_read},
};
static const cnet_ability s_fs_abil = {
    "cnet.fs", {1u, 0u, 0u, 0u}, "Filesystem directory and file read", s_fs_ops, 2u, NULL, 0u, NULL, 0u
};

static cnet_status testfix_init(cnet_ctx *ctx, const cnet_host *host, void **state)
{
    testfix_state *st = (testfix_state *)calloc(1u, sizeof(*st));
    if (!st) {
        return CNET_E_NOMEM;
    }
    st->ctx = ctx;
    st->host = host;
    for (size_t i = 0u; i < 64u; i++) {
        st->last_writer[i] = 0xFFFFu;
    }

    const char *set_name = host->cfg_get(ctx, "testfix.set");
    bool is_mac = (set_name && strcmp(set_name, "mac") == 0);

    cnet_inst_h *inst0 = NULL;
    cnet_instance_def def0 = {0u, "node", NULL, 0u};
    cnet_status rc = host->ability_register(ctx, &s_bt_abil, st, &st->h_bt);
    if (rc == CNET_OK) {
        rc = host->instance_register(ctx, &def0, &inst0);
    }
    if (rc == CNET_OK) {
        rc = host->instance_bind(ctx, inst0, st->h_bt);
    }
    if (rc == CNET_OK) {
        rc = host->ability_register(ctx, &s_wifi_abil, st, &st->h_wifi);
    }
    if (rc == CNET_OK) {
        rc = host->instance_bind(ctx, inst0, st->h_wifi);
    }
    if (rc == CNET_OK) {
        if (is_mac) {
            rc = host->ability_register(ctx, &s_fs_abil, st, &st->h_fs);
            if (rc == CNET_OK) {
                rc = host->instance_bind(ctx, inst0, st->h_fs);
            }
            if (rc == CNET_OK) {
                cnet_instance_def def1 = {1u, "root1", NULL, 0u};
                cnet_inst_h *inst1 = NULL;
                rc = host->instance_register(ctx, &def1, &inst1);
                if (rc == CNET_OK) {
                    rc = host->instance_bind(ctx, inst1, st->h_fs);
                }
            }
        } else {
            static const uint16_t k_gpio_pins[6] = {1u, 2u, 4u, 5u, 18u, 19u};
            rc = host->ability_register(ctx, &s_gpio_abil, st, &st->h_gpio);
            for (size_t i = 0u; i < 6u && rc == CNET_OK; i++) {
                char iname[16];
                snprintf(iname, sizeof(iname), "gpio%u", (unsigned)k_gpio_pins[i]);
                cnet_instance_def gdef = {k_gpio_pins[i], iname, NULL, 0u};
                cnet_inst_h *gh = NULL;
                rc = host->instance_register(ctx, &gdef, &gh);
                if (rc == CNET_OK) {
                    rc = host->instance_bind(ctx, gh, st->h_gpio);
                }
            }
        }
    }
    if (rc != CNET_OK) {
        free(st);
        return rc;
    }

    *state = st;
#ifdef CNET_BUILD_STATIC
    s_last_state = st;
#endif
    return CNET_OK;
}

static void testfix_stop(void *state)
{
    testfix_state *st = (testfix_state *)state;
    if (!st) {
        return;
    }
    for (size_t i = 0u; i < 64u; i++) {
        if (st->hold_timers[i] != 0u) {
            st->host->timer_cancel(st->ctx, st->hold_timers[i]);
            st->hold_timers[i] = 0u;
        }
    }
#ifdef CNET_BUILD_STATIC
    if (s_last_state == st) {
        s_last_state = NULL;
    }
#endif
    free(st);
}

static void testfix_on_peer_lost(void *state, uint16_t session, const char *peer_name)
{
    (void)session;
    (void)peer_name;
    testfix_state *st = (testfix_state *)state;
    if (!st) {
        return;
    }
    for (size_t i = 0u; i < 64u; i++) {
        if (st->hold_timers[i] != 0u) {
            st->host->timer_cancel(st->ctx, st->hold_timers[i]);
            st->hold_timers[i] = 0u;
        }
        st->levels[i] = 0u;
    }
    st->peer_lost_count++;
}

static const cnet_plugin s_testfix_plugin = {
    .abi = CNET_ABI_VERSION,
    .struct_size = sizeof(cnet_plugin),
    .kind = CNET_PLUGIN_KIND_APP,
    .name = "testfix",
    .version = "0.1.0",
    .init = testfix_init,
    .start = NULL,
    .stop = testfix_stop,
    .on_peer_lost = testfix_on_peer_lost,
};

CNET_APP_PLUGIN(testfix, s_testfix_plugin)

#ifdef CNET_BUILD_STATIC
testfix_stats_t testfix_stats(void)
{
    testfix_stats_t out;
    memset(&out, 0, sizeof(out));
    if (s_last_state) {
        out.peer_lost_count = s_last_state->peer_lost_count;
        out.write_count = s_last_state->write_count;
        out.read_count = s_last_state->read_count;
        out.fs_read_count = s_last_state->fs_read_count;
        memcpy(out.gpio_levels, s_last_state->levels, sizeof(out.gpio_levels));
    }
    return out;
}

void testfix_reset_stats(void)
{
    if (s_last_state) {
        s_last_state->peer_lost_count = 0u;
        s_last_state->write_count = 0u;
        s_last_state->read_count = 0u;
        s_last_state->fs_read_count = 0u;
        memset(s_last_state->levels, 0, sizeof(s_last_state->levels));
    }
}
#endif
