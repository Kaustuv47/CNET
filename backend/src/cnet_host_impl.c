#include "cnet/cnet_core.h"

#include <stddef.h>
#include <string.h>

static bool com_ability_name_allowed(const char *plugin_name, const char *abil_name)
{
    if (!plugin_name || !abil_name || strncmp(abil_name, "cnet.", 5u) != 0) {
        return false;
    }
    const char *rest = abil_name + 5u;
    size_t plen = strlen(plugin_name);
    if (plen == 0u || strncmp(rest, plugin_name, plen) != 0) {
        return false;
    }
    return rest[plen] == '\0' || rest[plen] == '.';
}

static cnet_status host_ability_register(cnet_ctx *ctx, const cnet_ability *def,
                                         void *user, cnet_abil_h **out)
{
    if (!ctx || !ctx->core || !def) {
        return CNET_E_INVAL;
    }
    if (ctx->plugin_idx < CNET_MAX_PLUGINS) {
        const cnet_plugin_slot *slot = &ctx->core->plugins[ctx->plugin_idx];
        if (slot->def && slot->def->kind == CNET_PLUGIN_KIND_COM &&
            !com_ability_name_allowed(slot->def->name, def->name)) {
            CNET_LOGE("plug", "com plugin %s rejected ability '%s' (must be cnet.%s or cnet.%s.*)",
                      slot->def->name ? slot->def->name : "?",
                      def->name ? def->name : "?",
                      slot->def->name ? slot->def->name : "?",
                      slot->def->name ? slot->def->name : "?");
            return CNET_E_PERM;
        }
    }
    cnet_local_abil *a = NULL;
    cnet_status st = cnet_abil_register(&ctx->core->abil, ctx->plugin_idx, def, user, &a);
    if (st == CNET_OK && out) {
        *out = a;
    }
    return st;
}

static cnet_status host_ability_unregister(cnet_ctx *ctx, cnet_abil_h *h)
{
    if (!ctx || !ctx->core || !h) {
        return CNET_E_INVAL;
    }
    return cnet_abil_unregister(&ctx->core->abil, h);
}

static cnet_status host_instance_register(cnet_ctx *ctx, const cnet_instance_def *def, cnet_inst_h **out)
{
    if (!ctx || !ctx->core || !def) {
        return CNET_E_INVAL;
    }
    return cnet_inst_register(&ctx->core->abil, ctx->plugin_idx, def, out);
}

static cnet_status host_instance_unregister(cnet_ctx *ctx, cnet_inst_h *inst)
{
    if (!ctx || !ctx->core || !inst) {
        return CNET_E_INVAL;
    }
    return cnet_inst_unregister(&ctx->core->abil, ctx->plugin_idx, inst);
}

static cnet_status host_instance_bind(cnet_ctx *ctx, cnet_inst_h *inst, cnet_abil_h *abil)
{
    if (!ctx || !ctx->core || !inst || !abil) {
        return CNET_E_INVAL;
    }
    return cnet_inst_bind(&ctx->core->abil, ctx->plugin_idx, inst, abil);
}

static cnet_status host_instance_unbind(cnet_ctx *ctx, cnet_inst_h *inst, cnet_abil_h *abil)
{
    if (!ctx || !ctx->core || !inst || !abil) {
        return CNET_E_INVAL;
    }
    return cnet_inst_unbind(&ctx->core->abil, ctx->plugin_idx, inst, abil);
}

static cnet_status host_link_register(cnet_ctx *ctx, const cnet_link_ops *ops,
                                      void *user, cnet_link **out)
{
    if (!ctx || !ctx->core || !ops || ops->struct_size < sizeof(cnet_link_ops) ||
        !ops->open || !ops->connect || !ops->writable || !ops->send || !ops->disconnect) {
        return CNET_E_INVAL;
    }
    cnet_core *c = ctx->core;
    size_t slot = CNET_MAX_LINKS;
    for (size_t i = 0u; i < CNET_MAX_LINKS; i++) {
        if (c->links[i].ops == NULL) {
            slot = i;
            break;
        }
    }
    if (slot == CNET_MAX_LINKS) {
        return CNET_E_FULL;
    }
    struct cnet_link *l = &c->links[slot];
    memset(l, 0, sizeof(*l));
    l->core = c;
    l->ops = ops;
    l->user = user;
    l->plugin_idx = ctx->plugin_idx;
    l->index = (uint8_t)slot;
    l->opened = false;
    if (slot >= c->n_links) {
        c->n_links = (uint8_t)(slot + 1u);
    }
    if (out) {
        *out = l;
    }
    return CNET_OK;
}

static cnet_status host_timer_start(cnet_ctx *ctx, uint32_t ms, bool periodic,
                                    void (*cb)(void *), void *user, uint32_t *id_out)
{
    if (!ctx || !ctx->core) {
        return CNET_E_INVAL;
    }
    return cnet_timer_start(ctx->core, ms, periodic, cb, user, id_out);
}

static void host_timer_cancel(cnet_ctx *ctx, uint32_t id)
{
    if (ctx && ctx->core) {
        cnet_timer_cancel(ctx->core, id);
    }
}

static cnet_status host_run_on_core(cnet_ctx *ctx, void (*fn)(void *), void *user)
{
    if (!ctx || !ctx->core) {
        return CNET_E_INVAL;
    }
    return cnet_core_run_on_core(ctx->core, fn, user);
}

static cnet_status host_emit_event(cnet_ctx *ctx, cnet_abil_h *h, uint16_t session,
                                   uint16_t instance, uint8_t ev_id,
                                   const uint8_t *fields_cbor, size_t n, uint64_t ts_us)
{
    if (!ctx || !ctx->core || !ctx->core->queue || !h || (!fields_cbor && n > 0u)) {
        return CNET_E_INVAL;
    }
    if (n > CNET_BLK_SIZE) {
        return CNET_E_OVERFLOW;
    }
    cnet_blk *blk = cnet_blk_alloc();
    if (!blk) {
        return CNET_E_BUSY;
    }
    if (n > 0u) {
        memcpy(blk->data, fields_cbor, n);
        blk->len = (uint16_t)n;
    } else {
        blk->data[0] = 0x80u;
        blk->len = 1u;
    }

    cnet_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = CNET_EV_EMIT;
    ev.u.emit.abil = h;
    ev.u.emit.session = session;
    ev.u.emit.inst = instance;
    ev.u.emit.ev_id = ev_id;
    ev.u.emit.ts_us = ts_us;
    ev.u.emit.fields = blk;

    if (!cnet_pal_queue_post(ctx->core->queue, &ev, 0u)) {
        cnet_blk_free(blk);
        return CNET_E_BUSY;
    }
    return CNET_OK;
}

static void host_link_peer_found(cnet_link *l, const cnet_addr *addr)
{
    if (!l || !l->core || !l->core->queue || !addr) {
        return;
    }
    cnet_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = CNET_EV_PEER_FOUND;
    ev.link = l;
    ev.u.found.addr = *addr;
    (void)cnet_pal_queue_post(l->core->queue, &ev, 0u);
}

static void host_link_peer_lost(cnet_link *l, const cnet_addr *addr)
{
    if (!l || !l->core || !l->core->queue || !addr) {
        return;
    }
    cnet_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = CNET_EV_PEER_LOST;
    ev.link = l;
    ev.u.found.addr = *addr;
    (void)cnet_pal_queue_post(l->core->queue, &ev, 0u);
}

static cnet_status host_link_conn_up(cnet_link *l, void *conn, bool initiator, const cnet_addr *remote)
{
    if (!l || !l->core || !l->core->queue || !conn) {
        return CNET_E_INVAL;
    }
    cnet_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = CNET_EV_CONN_UP;
    ev.link = l;
    ev.conn = conn;
    ev.u.up.initiator = initiator;
    if (remote) {
        ev.u.up.addr = *remote;
    }
    if (!cnet_pal_queue_post(l->core->queue, &ev, 0u)) {
        return CNET_E_BUSY;
    }
    return CNET_OK;
}

static cnet_status host_link_rx(cnet_link *l, void *conn, const uint8_t *data, size_t n)
{
    if (!l || !l->core || !l->core->queue || !conn || (!data && n > 0u)) {
        return CNET_E_INVAL;
    }
    if (n > CNET_BLK_SIZE) {
        return CNET_E_INVAL;
    }
    cnet_blk *blk = cnet_blk_alloc();
    if (!blk) {
        return CNET_E_BUSY;
    }
    if (n > 0u) {
        memcpy(blk->data, data, n);
    }
    blk->len = (uint16_t)n;

    cnet_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = CNET_EV_RX;
    ev.link = l;
    ev.conn = conn;
    ev.u.rx.blk = blk;

    if (!cnet_pal_queue_post(l->core->queue, &ev, 0u)) {
        cnet_blk_free(blk);
        return CNET_E_BUSY;
    }
    return CNET_OK;
}

static void host_link_conn_down(cnet_link *l, void *conn, cnet_status reason)
{
    if (!l || !l->core || !l->core->queue || !conn) {
        return;
    }
    cnet_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = CNET_EV_CONN_DOWN;
    ev.link = l;
    ev.conn = conn;
    ev.u.down.reason = reason;
    (void)cnet_pal_queue_post(l->core->queue, &ev, 0u);
}

static const char *host_cfg_get(cnet_ctx *ctx, const char *key)
{
    if (!ctx || !ctx->core || !ctx->core->cfg.cfg_get || !key) {
        return NULL;
    }
    return ctx->core->cfg.cfg_get(ctx->core->cfg.cfg_user, key);
}

static cnet_status host_app_link_register(cnet_ctx *ctx, const cnet_link_ops *ops,
                                          void *user, cnet_link **out)
{
    (void)ops;
    (void)user;
    if (out) {
        *out = NULL;
    }
    if (ctx && ctx->core && ctx->plugin_idx < CNET_MAX_PLUGINS) {
        const cnet_plugin_slot *slot = &ctx->core->plugins[ctx->plugin_idx];
        CNET_LOGE("plug", "app plugin %s denied link_register()",
                  (slot->def && slot->def->name) ? slot->def->name : "?");
    }
    return CNET_E_PERM;
}

void cnet_host_fill(cnet_core *c)
{
    if (!c) {
        return;
    }
    memset(&c->host_com, 0, sizeof(c->host_com));
    c->host_com.struct_size = sizeof(cnet_host);
    c->host_com.abi = CNET_ABI_VERSION;
    c->host_com.ability_register = host_ability_register;
    c->host_com.ability_unregister = host_ability_unregister;
    c->host_com.instance_register = host_instance_register;
    c->host_com.instance_unregister = host_instance_unregister;
    c->host_com.instance_bind = host_instance_bind;
    c->host_com.instance_unbind = host_instance_unbind;
    c->host_com.link_register = host_link_register;
    c->host_com.timer_start = host_timer_start;
    c->host_com.timer_cancel = host_timer_cancel;
    c->host_com.run_on_core = host_run_on_core;
    c->host_com.emit_event = host_emit_event;
    c->host_com.link_peer_found = host_link_peer_found;
    c->host_com.link_peer_lost = host_link_peer_lost;
    c->host_com.link_conn_up = host_link_conn_up;
    c->host_com.link_rx = host_link_rx;
    c->host_com.link_conn_down = host_link_conn_down;
    c->host_com.blk_alloc = cnet_blk_alloc;
    c->host_com.blk_alloc_ctrl = cnet_blk_alloc_ctrl;
    c->host_com.blk_free = cnet_blk_free;
    c->host_com.log = cnet_pal_log;
    c->host_com.cfg_get = host_cfg_get;
    c->host_com.now_ms = cnet_pal_now_ms;
    c->host_com.now_us = cnet_pal_now_us;

    c->host_app = c->host_com;
    c->host_app.link_register = host_app_link_register;
}
