#include "cnet_config.h"
#include "cnet_status.h"
#include "cnet_cbor.h"
#include "cnet_frame.h"
#include "cnet_crypto.h"
#include "cnet_sig.h"
#include "cnet_pool.h"
#include "cnet_pal.h"
#include "cnet_plugin.h"
#include "cnet_wire.h"
#include "cnet_abil.h"
#include "cnet_session.h"
#include "cnet_core.h"
#ifdef CNET_PROFILE_FULL
#include "libcnet.h"
#endif

/* a minimal plugin using the ABI exactly as documented */
static cnet_status op_write(cnet_ctx *c, void *u, const cnet_call *call, cnet_args *a, cnet_reply *r)
{
    uint8_t level; uint32_t hold = 0;
    (void)c; (void)u; (void)call; (void)r;
    if (cnet_arg_u8(a, &level) != CNET_OK) return CNET_E_ARGS;
    if (cnet_arg_u32_opt(a, &hold) != CNET_OK) return CNET_E_ARGS;
    return CNET_OK;
}
static const cnet_op ops[] = { { 1, "write", "level:u8,hold_ms:u32?", "", CNET_OPF_MUTATING, op_write } };
static const cnet_ability ab = { "cnet.test", { 1, 0, 0, 0 }, "Test GPIO capability", ops, 1, 0, 0, 0, 0 };
static cnet_status p_init(cnet_ctx *c, const cnet_host *h, void **st)
{
    cnet_abil_h *ah = 0;
    cnet_inst_h *ih = 0;
    cnet_instance_def id = { 1, "p1", 0, 0 };
    (void)st;
    cnet_status rc = h->ability_register(c, &ab, 0, &ah);
    if (rc == CNET_OK) rc = h->instance_register(c, &id, &ih);
    if (rc == CNET_OK) rc = h->instance_bind(c, ih, ah);
    return rc;
}
static const cnet_plugin pl = { CNET_ABI_VERSION, sizeof(cnet_plugin), CNET_PLUGIN_KIND_APP, "test", "1.0.0", p_init, 0, 0, 0 };
CNET_APP_PLUGIN(test, pl)

int main(void) { return (int)sizeof(cnet_core) & 0; }
