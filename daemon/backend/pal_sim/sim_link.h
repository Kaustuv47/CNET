#ifndef CNET_SIM_LINK_H
#define CNET_SIM_LINK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "cnet/cnet_plugin.h"

#define SIM_LINK_MAX_CONNS 8u
#define SIM_LINK_BUF_CAP   32768u

typedef struct sim_link_pair sim_link_pair;
typedef struct sim_link_ep sim_link_ep;

typedef struct sim_conn {
    bool            used;
    bool            up;
    sim_link_ep    *ep;
    struct sim_conn *peer;
    uint8_t         rx_buf[SIM_LINK_BUF_CAP];
    size_t          rx_head;
    size_t          rx_tail;
    size_t          rx_count;
} sim_conn;

struct sim_link_ep {
    sim_link_pair   *pair;
    const cnet_host *host;
    cnet_link       *link;
    cnet_link_ops    ops;
    bool             has_custom_ops;
    bool             opened;
    size_t           tx_busy_remaining;
    cnet_addr        self_addr;
};

typedef void (*sim_link_tap_fn)(void *user, bool from_a, const uint8_t *frame, size_t n);

struct sim_link_pair {
    sim_link_ep     a;
    sim_link_ep     b;
    size_t          chunk_size; /* 0 = deliver all available at once; >0 = max bytes per rx chunk */
    sim_conn        conns[SIM_LINK_MAX_CONNS];
    uint32_t        tx_busy_dropped;
    uint32_t        rx_busy_retries;
    sim_link_tap_fn tap_fn;
    void           *tap_user;
};

void sim_link_pair_init(sim_link_pair *pair);
void sim_link_set_caps(sim_link_ep *ep, const char *name, const cnet_link_caps *caps);
void sim_link_set_chunk_size(sim_link_pair *pair, size_t chunk_sz);
void sim_link_set_tx_busy(sim_link_ep *ep, size_t count);
void sim_link_set_tap(sim_link_pair *pair, sim_link_tap_fn fn, void *user);

/* Returns the static plugin descriptor to pass to core A (ep_a) and core B (ep_b).
 * Use sim_link_bind_ep() or pass &pair->a / &pair->b via cfg_get or register directly via sim_link_register(). */
cnet_status sim_link_register(sim_link_ep *ep, cnet_ctx *ctx, const cnet_host *host);
const cnet_link_ops *sim_link_get_ops(void);

/* Deliver pending bytes in both directions (honoring chunk_size and backpressure).
 * Returns number of chunks delivered (or attempted). */
size_t sim_link_pump(sim_link_pair *pair);

/* Drop all active connections on `ep` (calls link_conn_down on both sides). */
void sim_link_drop(sim_link_ep *ep, cnet_status reason);

/* Convenience helper for plugin wrappers: binds pair->a to first core and pair->b to second via cfg_user or table. */
const cnet_plugin *sim_link_plugin_a(sim_link_pair *pair);
const cnet_plugin *sim_link_plugin_b(sim_link_pair *pair);

#endif /* CNET_SIM_LINK_H */
