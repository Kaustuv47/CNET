/* cnet_core.h - the backbone object: event loop, timers, plugin host, dispatcher (CNET v5). */
#ifndef CNET_CORE_H
#define CNET_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cnet_abil.h"
#include "cnet_config.h"
#include "cnet_pal.h"
#include "cnet_plugin.h"
#include "cnet_pool.h"
#include "cnet_session.h"
#include "cnet_status.h"

/* ---------------------------------------------------------------- configuration */
typedef struct cnet_config {
    char     name[CNET_NAME_MAX + 1];            /* empty => cnet_pal_default_name() */
    uint8_t  node_id[CNET_NODE_ID_LEN];          /* all zero => cnet_pal_node_id() */
    uint8_t  auth_mode;                          /* CNET_AUTH_NONE (bench only) or CNET_AUTH_PSK */
    uint8_t  psk[CNET_PSK_MAX];
    uint8_t  psk_len;
    uint32_t handshake_timeout_ms;               /* 0 => default */
    uint32_t keepalive_ms;                       /* 0 => default */
    uint32_t hold_ms;                            /* 0 => CNET_HOLD_MS */
    uint32_t session_ms;                         /* 0 => CNET_SESSION_MS */
    uint8_t  max_power_units;                    /* 0 => 255 (unlimited) */
    bool     disable_lane_split;                 /* false => Phase 2 per-lane path splitting enabled */
    const cnet_export_rule *export_rules;
    size_t   n_export_rules;
    bool     dev_export_all;                     /* with auth none: export every ability (bench only) */
    uint16_t max_frame;                          /* advertised in HELLO; 0 => CNET_MAX_FRAME; 128..CNET_MAX_FRAME */
    bool     profile_set;                        /* tests/simulation only: override advertised profile */
    uint8_t  profile;                            /* CNET_PROFILE_ID_* when profile_set */
    const char *plugin_dir;                      /* FULL: root folder containing com/ and app/ subdirs; NULL = none */
    const cnet_plugin *const *static_com_plugins; /* NULL-terminated com plugin table (loaded first into reserved slots) */
    const cnet_plugin *const *static_app_plugins; /* NULL-terminated app plugin table */
    const char *(*cfg_get)(void *user, const char *key);   /* plugin settings */
    void       *cfg_user;
} cnet_config;

/* ---------------------------------------------------------------- internal records */
typedef struct cnet_plugin_slot {
    const cnet_plugin *def;
    void              *state;
    void              *dl_handle;
    cnet_ctx          *ctx;
    char               path[160];
    uint64_t           mtime_s;
    uint8_t            kind;
    uint8_t            lifecycle;
} cnet_plugin_slot;

struct cnet_ctx  { cnet_core *core; uint8_t plugin_idx; };
struct cnet_link { cnet_core *core; const cnet_link_ops *ops; void *user; uint8_t plugin_idx; uint8_t index; bool opened; };

typedef struct cnet_route_cand {
    bool       used;
    bool       pinned;          /* static address without node_id */
    bool       auto_dial;       /* true = from discovery/static_peers; false = passive/direct conn */
    bool       proven;          /* has completed auth at least once */
    bool       tried;           /* false until first dial attempt */
    bool       dialing;
    uint8_t    backoff_lvl;     /* 0..4 */
    uint16_t   flap_base;       /* 0..1000 */
    uint32_t   flap_at_ms;
    uint32_t   last_try_ms;
    uint32_t   next_try_ms;
    uint32_t   first_seen_ms;
    uint32_t   last_seen_ms;
    uint32_t   stable_since_ms;
    int32_t    last_srtt_ms;
    int32_t    last_rttvar_ms;
    bool       challenging;
    uint32_t   challenge_since;
    bool       rejoin_degraded;
    int16_t    path_idx;        /* -1 if disconnected */
    uint32_t   path_gen;
    cnet_link *link;
    cnet_addr  addr;
} cnet_route_cand;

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

typedef struct cnet_event {
    cnet_evtype type;
    cnet_link  *link;
    void       *conn;
    union {
        struct { cnet_addr addr; }                  found;
        struct { bool initiator; cnet_addr addr; }  up;
        struct { cnet_blk *blk; }                   rx;
        struct { cnet_status reason; }              down;
        struct { void (*fn)(void *); void *user; }  run;
        struct { uint16_t session; uint32_t gen; uint32_t call_id; cnet_status status; cnet_blk *results; } done;
        struct { cnet_abil_h *abil; uint16_t session; uint16_t inst; uint8_t ev_id; uint64_t ts_us; cnet_blk *fields; } emit;
    } u;
} cnet_event;

typedef void (*cnet_event_cb)(void *user, const cnet_session *s, uint16_t aid, uint16_t inst, uint8_t ev_id,
                              const uint8_t *fields_cbor, size_t n, uint64_t ts_us);
typedef void (*cnet_bulk_cb)(void *user, const cnet_session *s, const uint8_t *data, size_t n);

struct cnet_core {
    cnet_config       cfg;
    uint8_t           node_id[CNET_NODE_ID_LEN];
    char              name[CNET_NAME_MAX + 1];
    uint16_t          max_frame;
    uint8_t           profile;
    uint32_t          hold_ms;
    uint32_t          session_ms;
    uint8_t           max_power_units;
    uint32_t          boot_ms;
    cnet_abil_table   abil;
    cnet_plugin_slot  plugins[CNET_MAX_PLUGINS];
    uint8_t           n_plugins;
    struct cnet_link  links[CNET_MAX_LINKS];
    uint8_t           n_links;
    cnet_session      sessions[CNET_MAX_SESSIONS];
    cnet_path         paths[CNET_MAX_PATHS];
    cnet_route_cand   cands[CNET_MAX_CANDS];
    cnet_timer        timers[CNET_MAX_TIMERS];
    uint32_t          next_timer_id;
    cnet_queue       *queue;
    cnet_host         host_com;
    cnet_host         host_app;
    cnet_event_cb     ev_cb;
    void             *ev_user;
    cnet_bulk_cb      bulk_cb;
    void             *bulk_user;
    uint16_t          next_sid;
    uint32_t          next_epoch;
    uint8_t           tx_scratch[CNET_MAX_FRAME];
    bool              started, running;
};

/* ---------------------------------------------------------------- public core API */
cnet_status cnet_core_init(cnet_core *c, const cnet_config *cfg);
cnet_status cnet_core_start(cnet_core *c);
cnet_status cnet_core_run(cnet_core *c);
cnet_status cnet_core_step(cnet_core *c, uint32_t max_wait_ms);
void        cnet_core_stop(cnet_core *c);
void        cnet_core_deinit(cnet_core *c);

cnet_status cnet_core_run_on_core(cnet_core *c, void (*fn)(void *), void *user);
void        cnet_core_set_event_sink(cnet_core *c, cnet_event_cb cb, void *user);
void        cnet_core_set_bulk_sink(cnet_core *c, cnet_bulk_cb cb, void *user);
cnet_status cnet_core_send_bulk(cnet_core *c, cnet_session *s, const uint8_t *data, size_t len);

/* ---- calls (core thread) ---- */
cnet_session *cnet_core_find_session(cnet_core *c, const char *peer_name);
cnet_status   cnet_core_call(cnet_core *c, cnet_session *s, uint16_t aid, uint16_t inst, uint8_t op_id,
                             const uint8_t *args_cbor, size_t args_len, uint32_t op_timeout_ms,
                             cnet_call_cb cb, void *user);
cnet_status   cnet_core_call_ex(cnet_core *c, cnet_session *s, uint16_t aid, uint16_t inst, uint8_t op_id,
                                const uint8_t *args_cbor, size_t args_len, uint32_t op_timeout_ms,
                                uint8_t op_flags, cnet_call_cb cb, void *user);
cnet_status   cnet_core_call_by_name(cnet_core *c, const char *peer, const char *ability, uint16_t inst,
                                     const char *op, const char *const *kv, size_t n_kv, uint32_t op_timeout_ms,
                                     cnet_call_cb cb, void *user);

/* ---------------------------------------------------------------- internal API */
cnet_status cnet_timer_start(cnet_core *c, uint32_t ms, bool periodic, void (*cb)(void *), void *user, uint32_t *id);
void        cnet_timer_cancel(cnet_core *c, uint32_t id);
uint32_t    cnet_timer_next_ms(const cnet_core *c, uint32_t now_ms);
void        cnet_timer_run_due(cnet_core *c, uint32_t now_ms);

void        cnet_host_fill(cnet_core *c);

cnet_status cnet_plugins_load_static(cnet_core *c);
cnet_status cnet_plugins_scan_dir(cnet_core *c);
void        cnet_plugins_stop_all(cnet_core *c);
void        cnet_plugins_notify_peer_lost(cnet_core *c, uint16_t session, const char *peer_name);

cnet_status cnet_core_ability_call(cnet_core *c, cnet_session *s, const cnet_msg_call *m, cbor_w *results);

void        cnet_dispatch_call(cnet_core *c, cnet_session *s, cnet_path *src_path, const cnet_msg_call *m);
void        cnet_dispatch_reply(cnet_core *c, cnet_session *s, cnet_path *src_path, const cnet_msg_reply *m);
void        cnet_dispatch_call_ack(cnet_core *c, cnet_session *s, cnet_path *src_path, uint32_t call_id);
void        cnet_dispatch_event(cnet_core *c, cnet_session *s, const cnet_msg_event *m);
void        cnet_dispatch_cancel(cnet_core *c, cnet_session *s, uint32_t call_id);
void        cnet_dispatch_call_done(cnet_core *c, const cnet_event *ev);
void        cnet_dispatch_fail_all(cnet_core *c, cnet_session *s, cnet_status st);
void        cnet_dispatch_on_path_change(cnet_core *c, cnet_session *s);

void        cnet_known_on_found(cnet_core *c, cnet_link *l, const cnet_addr *a);
void        cnet_known_on_lost(cnet_core *c, cnet_link *l, const cnet_addr *a);
void        cnet_known_tick(cnet_core *c, uint32_t now_ms);
cnet_route_cand *cnet_cand_find_for_conn(cnet_core *c, cnet_link *l, const cnet_addr *addr);

#endif /* CNET_CORE_H */
