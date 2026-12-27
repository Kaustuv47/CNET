/* cnet_core.h - the backbone object: event loop, timers, plugin host, dispatcher. */
#ifndef CNET_CORE_H
#define CNET_CORE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "cnet_config.h"
#include "cnet_status.h"
#include "cnet_plugin.h"
#include "cnet_abil.h"
#include "cnet_session.h"
#include "cnet_pool.h"
#include "cnet_pal.h"

/* ---------------------------------------------------------------- configuration */
typedef struct cnet_config {
    char     name[CNET_NAME_MAX + 1];            /* empty => cnet_pal_default_name() */
    uint8_t  node_id[CNET_NODE_ID_LEN];          /* all zero => cnet_pal_node_id() */
    uint8_t  auth_mode;                          /* CNET_AUTH_NONE (bench only) or CNET_AUTH_PSK */
    uint8_t  psk[CNET_PSK_MAX];
    uint8_t  psk_len;
    uint32_t handshake_timeout_ms;               /* 0 => default */
    uint32_t keepalive_ms;                       /* 0 => default */
    const cnet_export_rule *export_rules;
    size_t   n_export_rules;
    bool     dev_export_all;                     /* with auth none: export every ability (bench only) */
    uint16_t max_frame;                          /* advertised in HELLO; 0 => CNET_MAX_FRAME; 128..CNET_MAX_FRAME */
    bool     profile_set;                        /* tests/simulation only: override the advertised profile */
    uint8_t  profile;                            /* CNET_PROFILE_ID_* when profile_set */
    const char *plugin_dir;                      /* FULL: folder scanned for cnet_*.dylib|so|dll; NULL = none */
    const cnet_plugin *const *static_plugins;    /* NULL-terminated table (generated); may be NULL */
    const char *(*cfg_get)(void *user, const char *key);   /* plugin settings, e.g. "gpio.allowed" */
    void       *cfg_user;
} cnet_config;

/* ---------------------------------------------------------------- internal records */
typedef struct cnet_plugin_slot {
    const cnet_plugin *def;
    void              *state;
    void              *dl_handle;      /* FULL: dynamic plugins */
    cnet_ctx          *ctx;
    char               path[128];      /* FULL: source file, for hot-reload bookkeeping */
    uint64_t           mtime_s;
    uint8_t            lifecycle;      /* 0 free, 1 loaded, 2 init, 3 running, 4 failed, 5 stopped */
} cnet_plugin_slot;

struct cnet_ctx  { cnet_core *core; uint8_t plugin_idx; };
struct cnet_link { cnet_core *core; const cnet_link_ops *ops; void *user; uint8_t plugin_idx; bool opened; };

typedef struct cnet_known_peer {           /* peers seen by discovery, with reconnect state */
    bool      used;
    bool      pinned;                      /* true for static peers without node_id; preserved across mDNS updates */
    cnet_addr addr;
    cnet_link *link;
    int16_t   session;                     /* -1 = none */
    uint32_t  next_try_ms;
    uint32_t  backoff_ms;                  /* 1000 -> 2000 -> ... -> 30000 */
} cnet_known_peer;

typedef struct cnet_timer {
    bool     used;
    bool     periodic;
    uint32_t id, due_ms, period_ms;
    void   (*cb)(void *);
    void    *user;
} cnet_timer;

typedef enum {
    CNET_EV_STOP = 1, CNET_EV_PEER_FOUND, CNET_EV_PEER_LOST, CNET_EV_CONN_UP, CNET_EV_RX, CNET_EV_CONN_DOWN,
    CNET_EV_RUN, CNET_EV_CALL_DONE, CNET_EV_EMIT
} cnet_evtype;

typedef struct cnet_event {                /* copied through the queue; payload bytes travel in pool blocks */
    cnet_evtype type;
    cnet_link  *link;
    void       *conn;
    union {
        struct { cnet_addr addr; }                  found;   /* PEER_FOUND, PEER_LOST */
        struct { bool initiator; cnet_addr addr; }  up;      /* CONN_UP */
        struct { cnet_blk *blk; }                   rx;      /* RX */
        struct { cnet_status reason; }              down;    /* CONN_DOWN */
        struct { void (*fn)(void *); void *user; }  run;     /* RUN */
        struct { uint16_t session; uint32_t gen; uint32_t call_id; cnet_status status; cnet_blk *results; } done;
        struct { cnet_abil_h *abil; uint16_t session; uint16_t inst; uint8_t ev_id; uint64_t ts_us; cnet_blk *fields; } emit;
    } u;
} cnet_event;

/* application-level sink for EVENT frames from peers */
typedef void (*cnet_event_cb)(void *user, const cnet_session *s, uint16_t aid, uint16_t inst, uint8_t ev_id,
                              const uint8_t *fields_cbor, size_t n, uint64_t ts_us);

struct cnet_core {
    cnet_config       cfg;
    uint8_t           node_id[CNET_NODE_ID_LEN];
    char              name[CNET_NAME_MAX + 1];
    uint16_t          max_frame;            /* resolved: what we advertise and enforce on receive */
    uint8_t           profile;              /* resolved: advertised profile id */
    cnet_abil_table   abil;
    cnet_plugin_slot  plugins[CNET_MAX_PLUGINS];
    uint8_t           n_plugins;
    struct cnet_link  links[CNET_MAX_LINKS];
    uint8_t           n_links;
    cnet_session      sessions[CNET_MAX_SESSIONS];
    cnet_known_peer   known[CNET_MAX_KNOWN_PEERS];
    cnet_timer        timers[CNET_MAX_TIMERS];
    uint32_t          next_timer_id;
    cnet_queue       *queue;
    cnet_host         host;                 /* the table handed to plugins */
    cnet_event_cb     ev_cb;
    void             *ev_user;
    uint16_t          next_sid;
    bool              started, running;
};

/* ---------------------------------------------------------------- public core API */
cnet_status cnet_core_init(cnet_core *c, const cnet_config *cfg);     /* no I/O, no threads */
/* Registers the built-in core ability, loads static then dynamic plugins (init+start), freezes the ability table,
 * opens link plugins, schedules the housekeeping tick. A failing plugin is quarantined; start still succeeds. */
cnet_status cnet_core_start(cnet_core *c);
cnet_status cnet_core_run(cnet_core *c);                              /* blocks until cnet_core_stop() */
/* Processes queued events for at most max_wait_ms (0 = only what is queued now) and runs due timers. Returns
 * CNET_OK if anything was processed, CNET_E_TIMEOUT if idle. Tests drive the core with this. */
cnet_status cnet_core_step(cnet_core *c, uint32_t max_wait_ms);
void        cnet_core_stop(cnet_core *c);                             /* thread-safe */
void        cnet_core_deinit(cnet_core *c);                           /* stops plugins, closes sessions, frees */

cnet_status cnet_core_run_on_core(cnet_core *c, void (*fn)(void *), void *user);       /* thread-safe */
void        cnet_core_set_event_sink(cnet_core *c, cnet_event_cb cb, void *user);

/* ---- calls (core thread) ---- */
cnet_session *cnet_core_find_session(cnet_core *c, const char *peer_name);
cnet_status   cnet_core_call(cnet_core *c, cnet_session *s, uint16_t aid, uint16_t inst, uint8_t op_id,
                             const uint8_t *args_cbor, size_t args_len, uint32_t op_timeout_ms,
                             cnet_call_cb cb, void *user);
/* By name: resolves the ability/op in the peer table; FULL profile encodes "name=value" args from the stored
 * descriptor signature (cnet_sig_encode_kv). LITE returns CNET_E_UNSUPPORTED (callers use ids). */
cnet_status   cnet_core_call_by_name(cnet_core *c, const char *peer, const char *ability, uint16_t inst,
                                     const char *op, const char *const *kv, size_t n_kv, uint32_t op_timeout_ms,
                                     cnet_call_cb cb, void *user);

/* ---------------------------------------------------------------- internal API (module boundaries) */
/* timers (cnet_timer.c) */
cnet_status cnet_timer_start(cnet_core *c, uint32_t ms, bool periodic, void (*cb)(void *), void *user, uint32_t *id);
void        cnet_timer_cancel(cnet_core *c, uint32_t id);
uint32_t    cnet_timer_next_ms(const cnet_core *c, uint32_t now_ms);        /* ms until the next due timer, or UINT32_MAX */
void        cnet_timer_run_due(cnet_core *c, uint32_t now_ms);

/* host table (cnet_host_impl.c) */
void        cnet_host_fill(cnet_core *c);                                    /* fills c->host with the implementations */

/* plugin host (cnet_plugin_host.c) */
cnet_status cnet_plugins_load_static(cnet_core *c);
cnet_status cnet_plugins_scan_dir(cnet_core *c);                             /* FULL: load new, reload changed, unload removed */
void        cnet_plugins_stop_all(cnet_core *c);
void        cnet_plugins_notify_peer_lost(cnet_core *c, uint16_t session, const char *peer_name);

/* core ability, aid 0 (cnet_core_ability.c). Ops: 1 info, 2 ping, 3 list_abilities, 4 time. */
cnet_status cnet_core_ability_call(cnet_core *c, cnet_session *s, const cnet_msg_call *m,
                                   cbor_w *results /* writes the results array */);

/* dispatcher (cnet_dispatch.c) */
void        cnet_dispatch_call(cnet_core *c, cnet_session *s, const cnet_msg_call *m);
void        cnet_dispatch_reply(cnet_core *c, cnet_session *s, const cnet_msg_reply *m);
void        cnet_dispatch_event(cnet_core *c, cnet_session *s, const cnet_msg_event *m);
void        cnet_dispatch_cancel(cnet_core *c, cnet_session *s, uint32_t call_id);
void        cnet_dispatch_call_done(cnet_core *c, const cnet_event *ev);     /* worker completion */
void        cnet_dispatch_fail_all(cnet_core *c, cnet_session *s, cnet_status st);

/* discovery & connection management (cnet_core.c) */
void        cnet_known_on_found(cnet_core *c, cnet_link *l, const cnet_addr *a);
void        cnet_known_on_lost(cnet_core *c, cnet_link *l, const cnet_addr *a);
void        cnet_known_tick(cnet_core *c, uint32_t now_ms);                  /* (re)connect with backoff */

#endif /* CNET_CORE_H */
