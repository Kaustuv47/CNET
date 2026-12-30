#include "sim_link.h"

#include <string.h>

static sim_link_ep *peer_ep(sim_link_ep *ep)
{
    return (ep == &ep->pair->a) ? &ep->pair->b : &ep->pair->a;
}

static sim_conn *alloc_conn(sim_link_pair *pair, sim_link_ep *ep)
{
    for (size_t i = 0u; i < SIM_LINK_MAX_CONNS; i++) {
        if (!pair->conns[i].used) {
            memset(&pair->conns[i], 0, sizeof(pair->conns[i]));
            pair->conns[i].used = true;
            pair->conns[i].ep = ep;
            return &pair->conns[i];
        }
    }
    return NULL;
}

static cnet_status sim_open(cnet_link *l, void *user)
{
    sim_link_ep *ep = (sim_link_ep *)user;
    if (!ep) {
        return CNET_E_INVAL;
    }
    ep->link = l;
    ep->opened = true;
    return CNET_OK;
}

static void sim_close(cnet_link *l, void *user)
{
    (void)l;
    sim_link_ep *ep = (sim_link_ep *)user;
    if (!ep) {
        return;
    }
    ep->opened = false;
    sim_link_pair *pair = ep->pair;
    for (size_t i = 0u; i < SIM_LINK_MAX_CONNS; i++) {
        sim_conn *c = &pair->conns[i];
        if (c->used && c->ep == ep) {
            if (c->peer) {
                c->peer->up = false;
                c->peer->peer = NULL;
            }
            c->used = false;
            c->up = false;
            c->peer = NULL;
        }
    }
}

static cnet_status sim_connect(cnet_link *l, void *user, const cnet_addr *peer)
{
    sim_link_ep *ep = (sim_link_ep *)user;
    if (!ep || !ep->pair || !ep->opened || !ep->host) {
        return CNET_E_STATE;
    }
    sim_link_ep *pep = peer_ep(ep);
    if (!pep->opened || !pep->host || !pep->link) {
        return CNET_E_NOENT;
    }

    sim_conn *ca = alloc_conn(ep->pair, ep);
    sim_conn *cb = alloc_conn(ep->pair, pep);
    if (!ca || !cb) {
        if (ca) {
            ca->used = false;
        }
        if (cb) {
            cb->used = false;
        }
        return CNET_E_BUSY;
    }

    ca->up = true;
    ca->peer = cb;
    cb->up = true;
    cb->peer = ca;

    cnet_addr remote_for_a = pep->self_addr;
    if (peer) {
        remote_for_a = *peer;
    }
    cnet_addr remote_for_b = ep->self_addr;

    cnet_status st_a = ep->host->link_conn_up(l, ca, true, &remote_for_a);
    cnet_status st_b = pep->host->link_conn_up(pep->link, cb, false, &remote_for_b);
    if (st_a != CNET_OK || st_b != CNET_OK) {
        ca->used = false;
        cb->used = false;
        return CNET_E_BUSY;
    }
    return CNET_OK;
}

static cnet_status sim_send(void *conn, const uint8_t *data, size_t n)
{
    sim_conn *c = (sim_conn *)conn;
    if (!c || !c->used || !c->up || !c->peer || !c->peer->used || !c->peer->up) {
        return CNET_E_PEERLOST;
    }
    if (!data && n > 0u) {
        return CNET_E_INVAL;
    }
    sim_link_ep *ep = c->ep;
    if (ep->tx_busy_remaining > 0u) {
        ep->tx_busy_remaining--;
        ep->pair->tx_busy_dropped++;
        return CNET_E_BUSY;
    }
    sim_conn *dst = c->peer;
    if (n > SIM_LINK_BUF_CAP - dst->rx_count) {
        return CNET_E_BUSY;
    }
    if (ep->pair->tap_fn) {
        ep->pair->tap_fn(ep->pair->tap_user, ep == &ep->pair->a, data, n);
    }
    for (size_t i = 0u; i < n; i++) {
        dst->rx_buf[dst->rx_tail] = data[i];
        dst->rx_tail = (dst->rx_tail + 1u) % SIM_LINK_BUF_CAP;
    }
    dst->rx_count += n;
    return CNET_OK;
}

static void sim_disconnect(void *conn)
{
    sim_conn *c = (sim_conn *)conn;
    if (!c || !c->used) {
        return;
    }
    sim_conn *p = c->peer;
    c->up = false;
    c->peer = NULL;
    c->used = false;
    c->rx_head = 0u;
    c->rx_tail = 0u;
    c->rx_count = 0u;
    if (p && p->used) {
        p->up = false;
        p->peer = NULL;
        if (p->ep && p->ep->host && p->ep->link) {
            p->ep->host->link_conn_down(p->ep->link, p, CNET_E_PEERLOST);
        }
    }
}

static size_t sim_writable(void *conn)
{
    sim_conn *c = (sim_conn *)conn;
    if (!c || !c->used || !c->up || !c->peer || !c->peer->used || !c->peer->up) {
        return 0u;
    }
    return (c->peer->rx_count < SIM_LINK_BUF_CAP) ? (SIM_LINK_BUF_CAP - c->peer->rx_count) : 0u;
}

static uint16_t sim_max_chunk(void *conn)
{
    (void)conn;
    return 0u;
}

static const cnet_link_ops s_sim_link_ops = {
    .struct_size = sizeof(cnet_link_ops),
    .name = "sim-link",
    .caps = {
        .base_pref = 220u,
        .standby_mode = CNET_STBY_HOT,
        .cost_tier = 0u,
        .flags = CNET_LINKF_RELIABLE_ORDERED,
        .fault_domain = 1u,
        .power_units = 1u,
        .dial_delay_ms = 0u,
        .max_frame_hint = 0u,
        .reserved = 0u,
        .resource_mask = 0u,
        .bw_kbps = 10000u,
        .probe_ms = 500u,
        .dead_ms = 1500u,
        .setup_ms = 3000u,
    },
    .open = sim_open,
    .close = sim_close,
    .connect = sim_connect,
    .writable = sim_writable,
    .send = sim_send,
    .disconnect = sim_disconnect,
    .max_chunk = sim_max_chunk,
};

const cnet_link_ops *sim_link_get_ops(void)
{
    return &s_sim_link_ops;
}

void sim_link_pair_init(sim_link_pair *pair)
{
    if (!pair) {
        return;
    }
    memset(pair, 0, sizeof(*pair));
    pair->a.pair = pair;
    pair->b.pair = pair;
    pair->a.ops = s_sim_link_ops;
    pair->b.ops = s_sim_link_ops;
    pair->a.self_addr.kind = 1u;
    pair->a.self_addr.len = 6u;
    pair->a.self_addr.bytes[0] = 10u;
    pair->a.self_addr.bytes[3] = 1u;
    pair->b.self_addr.kind = 1u;
    pair->b.self_addr.len = 6u;
    pair->b.self_addr.bytes[0] = 10u;
    pair->b.self_addr.bytes[3] = 2u;
}

void sim_link_set_caps(sim_link_ep *ep, const char *name, const cnet_link_caps *caps)
{
    if (!ep) {
        return;
    }
    ep->ops = s_sim_link_ops;
    if (name) {
        ep->ops.name = name;
    }
    if (caps) {
        ep->ops.caps = *caps;
    }
    ep->has_custom_ops = true;
}

void sim_link_set_chunk_size(sim_link_pair *pair, size_t chunk_sz)
{
    if (pair) {
        pair->chunk_size = chunk_sz;
    }
}

void sim_link_set_tx_busy(sim_link_ep *ep, size_t count)
{
    if (ep) {
        ep->tx_busy_remaining = count;
    }
}

void sim_link_set_tap(sim_link_pair *pair, sim_link_tap_fn fn, void *user)
{
    if (pair) {
        pair->tap_fn = fn;
        pair->tap_user = user;
    }
}

cnet_status sim_link_register(sim_link_ep *ep, cnet_ctx *ctx, const cnet_host *host)
{
    if (!ep || !host) {
        return CNET_E_INVAL;
    }
    ep->host = host;
    const cnet_link_ops *ops = ep->has_custom_ops ? &ep->ops : &s_sim_link_ops;
    return host->link_register(ctx, ops, ep, &ep->link);
}

size_t sim_link_pump(sim_link_pair *pair)
{
    if (!pair) {
        return 0u;
    }
    size_t delivered = 0u;
    for (size_t i = 0u; i < SIM_LINK_MAX_CONNS; i++) {
        sim_conn *c = &pair->conns[i];
        if (!c->used || !c->up || c->rx_count == 0u || !c->ep || !c->ep->host || !c->ep->link) {
            continue;
        }
        while (c->rx_count > 0u && c->used && c->up) {
            size_t want = c->rx_count;
            if (pair->chunk_size > 0u && want > pair->chunk_size) {
                want = pair->chunk_size;
            }
            if (want > CNET_BLK_SIZE) {
                want = CNET_BLK_SIZE;
            }
            uint8_t tmp[CNET_BLK_SIZE];
            for (size_t k = 0u; k < want; k++) {
                tmp[k] = c->rx_buf[(c->rx_head + k) % SIM_LINK_BUF_CAP];
            }
            cnet_status st = c->ep->host->link_rx(c->ep->link, c, tmp, want);
            if (st == CNET_E_BUSY) {
                pair->rx_busy_retries++;
                break;
            }
            c->rx_head = (c->rx_head + want) % SIM_LINK_BUF_CAP;
            c->rx_count -= want;
            delivered++;
            if (pair->chunk_size > 0u) {
                break;
            }
        }
    }
    return delivered;
}

void sim_link_drop(sim_link_ep *ep, cnet_status reason)
{
    if (!ep || !ep->pair) {
        return;
    }
    sim_link_pair *pair = ep->pair;
    for (size_t i = 0u; i < SIM_LINK_MAX_CONNS; i++) {
        sim_conn *c = &pair->conns[i];
        if (c->used && c->ep == ep && c->up) {
            c->up = false;
            sim_conn *p = c->peer;
            c->peer = NULL;
            if (ep->host && ep->link) {
                ep->host->link_conn_down(ep->link, c, reason);
            }
            if (p && p->used && p->up) {
                p->up = false;
                p->peer = NULL;
                if (p->ep && p->ep->host && p->ep->link) {
                    p->ep->host->link_conn_down(p->ep->link, p, reason);
                }
            }
        }
    }
}

/* Optional plugin wrappers for tests using static_plugins */
static sim_link_ep *s_bound_a = NULL;
static sim_link_ep *s_bound_b = NULL;

static cnet_status sim_p_init_a(cnet_ctx *ctx, const cnet_host *host, void **state)
{
    (void)state;
    return s_bound_a ? sim_link_register(s_bound_a, ctx, host) : CNET_E_INVAL;
}

static cnet_status sim_p_init_b(cnet_ctx *ctx, const cnet_host *host, void **state)
{
    (void)state;
    return s_bound_b ? sim_link_register(s_bound_b, ctx, host) : CNET_E_INVAL;
}

static const cnet_plugin s_sim_plugin_a = {
    .abi = CNET_ABI_VERSION,
    .struct_size = sizeof(cnet_plugin),
    .kind = CNET_PLUGIN_KIND_COM,
    .name = "sim-link-a",
    .version = "0.1.0",
    .init = sim_p_init_a,
    .start = NULL,
    .stop = NULL,
    .on_peer_lost = NULL,
};

static const cnet_plugin s_sim_plugin_b = {
    .abi = CNET_ABI_VERSION,
    .struct_size = sizeof(cnet_plugin),
    .kind = CNET_PLUGIN_KIND_COM,
    .name = "sim-link-b",
    .version = "0.1.0",
    .init = sim_p_init_b,
    .start = NULL,
    .stop = NULL,
    .on_peer_lost = NULL,
};

const cnet_plugin *sim_link_plugin_a(sim_link_pair *pair)
{
    s_bound_a = pair ? &pair->a : NULL;
    return &s_sim_plugin_a;
}

const cnet_plugin *sim_link_plugin_b(sim_link_pair *pair)
{
    s_bound_b = pair ? &pair->b : NULL;
    return &s_sim_plugin_b;
}
