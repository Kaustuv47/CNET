#include "cnet/cnet_plugin.h"

static cnet_status bt_op_scan(cnet_ctx *ctx, void *user, const cnet_call *call,
                              cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    (void)args;
    (void)reply;
    return CNET_E_UNSUPPORTED;
}

static const cnet_op s_bt_ops[] = {
    {1u, "scan", "duration_ms:u16", "addr:str,rssi:i8,name:str", 0u, bt_op_scan},
};

static const cnet_ability s_bt_abil = {
    "cnet.bluetooth", 1u, 0u, "", s_bt_ops, 1u, NULL, 0u, NULL, 0u
};

static cnet_status bt_init(cnet_ctx *ctx, const cnet_host *host, void **state)
{
    if (!ctx || !host || !state) {
        return CNET_E_INVAL;
    }
    *state = NULL;
    return host->ability_register(ctx, &s_bt_abil, NULL, NULL);
}

static const cnet_plugin s_bt_plugin = {
    CNET_ABI_VERSION,
    sizeof(cnet_plugin),
    "bluetooth",
    "0.1.0",
    bt_init,
    NULL,
    NULL,
    NULL
};

CNET_PLUGIN(bluetooth, s_bt_plugin)
