/* cnet_plugin.h - THE plugin ABI. The only header a plugin includes (plus cnet_status.h / cnet_config.h).
 *
 * Rules:
 *  - A plugin never links against core symbols. Everything it needs arrives through function-pointer tables
 *    (cnet_host, cnet_arg_ops, cnet_reply_ops). This is what makes one source build as .dylib/.so AND as a static
 *    library inside ESP32 firmware.
 *  - Op handlers run on the core thread unless the op has CNET_OPF_BLOCKING (then on a worker thread).
 *  - Structs passed to the host (cnet_ability, cnet_op, ...) must stay valid until the plugin's stop().
 *  - Every struct that crosses the boundary begins with (or carries) struct_size/abi for forward compatibility.
 */
#ifndef CNET_PLUGIN_H
#define CNET_PLUGIN_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "cnet_config.h"
#include "cnet_status.h"

#if defined(_WIN32)
#  define CNET_EXPORT __declspec(dllexport)
#else
#  define CNET_EXPORT __attribute__((visibility("default")))
#endif

typedef struct cnet_ctx    cnet_ctx;     /* per-plugin context, owned by the core */
typedef struct cnet_link   cnet_link;    /* a registered link, owned by the core */
typedef struct cnet_abil_h cnet_abil_h;  /* a registered ability, owned by the core */
struct cnet_blk;                         /* opaque pool block for host blk_alloc/blk_free */

#define CNET_SESSION_ALL 0xFFFFu

/* ------------------------------------------------------------------ arguments & replies */
typedef struct cnet_arg_ops {
    cnet_status (*get_uint) (void *impl, uint64_t *v);
    cnet_status (*get_int)  (void *impl, int64_t *v);
    cnet_status (*get_bool) (void *impl, bool *v);
    cnet_status (*get_f64)  (void *impl, double *v);
    cnet_status (*get_str)  (void *impl, const char **s, size_t *n);      /* not NUL-terminated */
    cnet_status (*get_bytes)(void *impl, const uint8_t **p, size_t *n);
    size_t      (*remaining)(void *impl);                                 /* unread arguments left */
    bool        (*try_next) (void *impl);                                 /* true if next arg_id present; else advances */
    void        (*seek)     (void *impl, uint16_t arg_id);                /* position at explicit 1-based arg_id */
} cnet_arg_ops;

typedef struct cnet_args { const cnet_arg_ops *ops; void *impl; } cnet_args;

static inline size_t cnet_args_remaining(cnet_args *a) { return a->ops->remaining(a->impl); }
static inline bool   cnet_arg_next_present(cnet_args *a) { return a->ops->try_next(a->impl); }
static inline void   cnet_arg_seek(cnet_args *a, uint16_t arg_id) { a->ops->seek(a->impl, arg_id); }
static inline cnet_status cnet_arg_u64(cnet_args *a, uint64_t *v) { return a->ops->get_uint(a->impl, v); }
static inline cnet_status cnet_arg_u32(cnet_args *a, uint32_t *v)
{
    uint64_t t; cnet_status s = a->ops->get_uint(a->impl, &t);
    if (s != CNET_OK) return s;
    if (t > 0xFFFFFFFFull) return CNET_E_ARGS;
    *v = (uint32_t)t; return CNET_OK;
}
static inline cnet_status cnet_arg_u16(cnet_args *a, uint16_t *v)
{
    uint64_t t; cnet_status s = a->ops->get_uint(a->impl, &t);
    if (s != CNET_OK) return s;
    if (t > 0xFFFFu) return CNET_E_ARGS;
    *v = (uint16_t)t; return CNET_OK;
}
static inline cnet_status cnet_arg_u8(cnet_args *a, uint8_t *v)
{
    uint64_t t; cnet_status s = a->ops->get_uint(a->impl, &t);
    if (s != CNET_OK) return s;
    if (t > 0xFFu) return CNET_E_ARGS;
    *v = (uint8_t)t; return CNET_OK;
}
static inline cnet_status cnet_arg_i32(cnet_args *a, int32_t *v)
{
    int64_t t; cnet_status s = a->ops->get_int(a->impl, &t);
    if (s != CNET_OK) return s;
    if (t < INT32_MIN || t > INT32_MAX) return CNET_E_ARGS;
    *v = (int32_t)t; return CNET_OK;
}
static inline cnet_status cnet_arg_bool(cnet_args *a, bool *v) { return a->ops->get_bool(a->impl, v); }
static inline cnet_status cnet_arg_f64(cnet_args *a, double *v) { return a->ops->get_f64(a->impl, v); }
static inline cnet_status cnet_arg_str(cnet_args *a, const char **s, size_t *n) { return a->ops->get_str(a->impl, s, n); }
static inline cnet_status cnet_arg_bytes(cnet_args *a, const uint8_t **p, size_t *n) { return a->ops->get_bytes(a->impl, p, n); }
/* optional arguments: leave *v untouched (keep your default) if that arg_id was omitted */
static inline cnet_status cnet_arg_u8_opt   (cnet_args *a, uint8_t *v)  { return cnet_arg_next_present(a) ? cnet_arg_u8(a, v)   : CNET_OK; }
static inline cnet_status cnet_arg_u16_opt  (cnet_args *a, uint16_t *v) { return cnet_arg_next_present(a) ? cnet_arg_u16(a, v)  : CNET_OK; }
static inline cnet_status cnet_arg_u32_opt  (cnet_args *a, uint32_t *v) { return cnet_arg_next_present(a) ? cnet_arg_u32(a, v)  : CNET_OK; }
static inline cnet_status cnet_arg_u64_opt  (cnet_args *a, uint64_t *v) { return cnet_arg_next_present(a) ? cnet_arg_u64(a, v)  : CNET_OK; }
static inline cnet_status cnet_arg_i32_opt  (cnet_args *a, int32_t *v)  { return cnet_arg_next_present(a) ? cnet_arg_i32(a, v)  : CNET_OK; }
static inline cnet_status cnet_arg_bool_opt (cnet_args *a, bool *v)     { return cnet_arg_next_present(a) ? cnet_arg_bool(a, v) : CNET_OK; }
static inline cnet_status cnet_arg_f64_opt  (cnet_args *a, double *v)   { return cnet_arg_next_present(a) ? cnet_arg_f64(a, v)  : CNET_OK; }
static inline cnet_status cnet_arg_str_opt  (cnet_args *a, const char **s, size_t *n)     { return cnet_arg_next_present(a) ? cnet_arg_str(a, s, n)   : CNET_OK; }
static inline cnet_status cnet_arg_bytes_opt(cnet_args *a, const uint8_t **p, size_t *n)  { return cnet_arg_next_present(a) ? cnet_arg_bytes(a, p, n) : CNET_OK; }

typedef struct cnet_reply_ops {
    cnet_status (*put_uint) (void *impl, uint64_t v);
    cnet_status (*put_int)  (void *impl, int64_t v);
    cnet_status (*put_bool) (void *impl, bool v);
    cnet_status (*put_f64)  (void *impl, double v);
    cnet_status (*put_str)  (void *impl, const char *s, size_t n);
    cnet_status (*put_bytes)(void *impl, const uint8_t *p, size_t n);
    size_t      (*space)    (void *impl);   /* bytes still available for results */
} cnet_reply_ops;

typedef struct cnet_reply { const cnet_reply_ops *ops; void *impl; } cnet_reply;

static inline cnet_status cnet_reply_u64(cnet_reply *r, uint64_t v) { return r->ops->put_uint(r->impl, v); }
static inline cnet_status cnet_reply_u32(cnet_reply *r, uint32_t v) { return r->ops->put_uint(r->impl, v); }
static inline cnet_status cnet_reply_u16(cnet_reply *r, uint16_t v) { return r->ops->put_uint(r->impl, v); }
static inline cnet_status cnet_reply_u8 (cnet_reply *r, uint8_t v)  { return r->ops->put_uint(r->impl, v); }
static inline cnet_status cnet_reply_i32(cnet_reply *r, int32_t v)  { return r->ops->put_int(r->impl, v); }
static inline cnet_status cnet_reply_bool(cnet_reply *r, bool v)    { return r->ops->put_bool(r->impl, v); }
static inline cnet_status cnet_reply_f64(cnet_reply *r, double v)   { return r->ops->put_f64(r->impl, v); }
static inline cnet_status cnet_reply_str(cnet_reply *r, const char *s, size_t n) { return r->ops->put_str(r->impl, s, n); }
static inline cnet_status cnet_reply_bytes(cnet_reply *r, const uint8_t *p, size_t n) { return r->ops->put_bytes(r->impl, p, n); }
static inline size_t      cnet_reply_space(cnet_reply *r) { return r->ops->space(r->impl); }

/* ------------------------------------------------------------------ abilities */
typedef struct cnet_call {
    uint16_t    session;        /* core-local session index; stable while the session lives */
    uint16_t    ability_id;     /* aid on the wire */
    uint16_t    instance;       /* e.g. the GPIO pin; 0 for singleton abilities */
    uint8_t     op_id;
    uint32_t    call_id;
    uint32_t    op_timeout_ms;  /* RPC execution/reply timeout budget at dispatch */
    const char *peer_name;      /* valid only during the handler call */
} cnet_call;

typedef cnet_status (*cnet_op_fn)(cnet_ctx *ctx, void *user, const cnet_call *call,
                                  cnet_args *args, cnet_reply *reply);

#define CNET_OPF_MUTATING  0x01u  /* changes state: refused for ":ro" exports */
#define CNET_OPF_BLOCKING  0x02u  /* may block: run on a worker thread, not on the core thread */
#define CNET_OPF_STREAMS   0x04u  /* starts an event stream for the calling session (informational) */
#define CNET_OPF_URGENT    0x08u  /* schedule on Lane 0 (express) */

typedef struct cnet_op {
    uint8_t     id;           /* stable numeric id used on the wire (1..255; 0 is reserved) */
    const char *name;         /* "write" (<= CNET_OP_NAME_MAX) */
    const char *args;         /* signature, see cnet_sig.h: "level:u8,hold_ms:u32?" */
    const char *ret;          /* result signature, informational: "level:u8" */
    uint8_t     flags;        /* CNET_OPF_* */
    cnet_op_fn  fn;
} cnet_op;

typedef struct cnet_evdef {
    uint8_t     id;           /* 1..255 */
    const char *name;         /* "edge" */
    const char *fields;       /* "level:u8,ts_us:u64" */
} cnet_evdef;

typedef enum { CNET_ATTR_UINT = 0, CNET_ATTR_STR = 1, CNET_ATTR_BOOL = 2 } cnet_attr_kind;
typedef struct cnet_attr {
    const char    *key;       /* attrs MUST be sorted by key, bytewise ascending */
    cnet_attr_kind kind;
    uint32_t       u;         /* UINT value, or BOOL (u != 0) */
    const char    *s;         /* STR value */
} cnet_attr;

typedef struct cnet_inst_h cnet_inst_h;

typedef struct cnet_instance_def {
    uint16_t         id;                    /* 0..65535 (0 = node/system root endpoint) */
    const char      *name;                  /* NULL or "" => unnamed; <= CNET_INST_NAME_MAX */
    const cnet_attr *attrs;                 /* optional metadata sorted by key */
    uint8_t          n_attrs;
} cnet_instance_def;

typedef struct cnet_ability {
    const char       *name;                        /* "cnet.gpio": [a-z0-9_.]+, <= CNET_ABIL_NAME_MAX */
    uint8_t           version[CNET_ABIL_VER_LEN];  /* 4-byte version: {major, minor, patch, build} */
    const char       *description;                 /* required 1..CNET_ABIL_DESC_MAX (128) bytes */
    const cnet_op    *ops;     uint8_t n_ops;
    const cnet_evdef *events;  uint8_t n_events;
    const cnet_attr  *attrs;   uint8_t n_attrs;
} cnet_ability;

/* ------------------------------------------------------------------ links */
typedef struct cnet_addr {
    uint8_t kind;             /* 1 = IPv4 (4 bytes ip + 2 bytes port), 2 = BLE (6 bytes), 3 = IPv6 (16 + 2) */
    uint8_t len;
    uint8_t bytes[18];
    bool    has_node_id;
    uint8_t node_id[CNET_NODE_ID_LEN];
    char    name[CNET_NAME_MAX + 1];   /* hint from discovery, may be empty */
} cnet_addr;

typedef enum {
    CNET_STBY_HOT  = 0,  /* stay authenticated as silent standby backup */
    CNET_STBY_WARM = 1,  /* keep only if no HOT standby exists */
    CNET_STBY_COLD = 2   /* disconnect when a higher-ranked link is healthy */
} cnet_standby_mode;

#define CNET_LINKF_INITIATOR_ONLY   0x01u  /* e.g. BLE peripheral cannot dial central */
#define CNET_LINKF_RELIABLE_ORDERED 0x02u  /* link delivers whole frames reliably in order */
#define CNET_LINKF_HALF_DUPLEX      0x04u

#define CNET_RES_RF_2G4   (1u << 0)
#define CNET_RES_RF_SUBG  (1u << 1)
#define CNET_RES_METERED  (1u << 2)

typedef struct cnet_link_caps {
    uint8_t  base_pref;      /* 0..255 static tier preference */
    uint8_t  standby_mode;   /* cnet_standby_mode */
    uint8_t  cost_tier;      /* 0 free/local, 1 local RF, 2 duty-cycled, 3 metered */
    uint8_t  flags;          /* CNET_LINKF_* */
    uint8_t  fault_domain;   /* 0=cable, 1=LAN, 2=local-RF, 3=WAN, 4=sub-GHz, ... */
    uint8_t  power_units;    /* relative active peak-current draw */
    uint16_t dial_delay_ms;  /* initial bring-up stagger */
    uint16_t max_frame_hint; /* 0 => CNET_MAX_FRAME */
    uint16_t reserved;
    uint32_t resource_mask;  /* contention domains (RF / bus / pins) */
    uint32_t bw_kbps;        /* nominal bandwidth hint */
    uint32_t probe_ms;       /* active silent-link probe interval */
    uint32_t dead_ms;        /* active dead detection (>= 3 * probe_ms) */
    uint32_t setup_ms;       /* dial, handshake, and bind deadline */
} cnet_link_caps;

typedef struct cnet_link_ops {
    uint32_t       struct_size;
    const char    *name;                                                /* "wifi-tcp" */
    cnet_link_caps caps;                                                /* mandatory in ABI v5 */
    cnet_status  (*open)(cnet_link *l, void *user);                     /* start listening / discovery */
    void         (*close)(cnet_link *l, void *user);
    /* Asynchronous: return CNET_OK, then later call host->link_conn_up(initiator=true) or host->link_conn_down. */
    cnet_status  (*connect)(cnet_link *l, void *user, const cnet_addr *peer);
    /* Largest whole frame currently accepted without blocking (0 = full right now). */
    size_t       (*writable)(void *conn);
    /* Reliable-ordered copy. Core checks writable() first; OK = copied whole frame, BUSY = took nothing. */
    cnet_status  (*send)(void *conn, const uint8_t *data, size_t n);
    void         (*disconnect)(void *conn);
    uint16_t     (*max_chunk)(void *conn);                              /* 0 = unlimited (stream) */
} cnet_link_ops;

/* ------------------------------------------------------------------ host services */
typedef struct cnet_host {
    uint32_t struct_size;
    uint32_t abi;                                             /* CNET_ABI_VERSION */

    /* --- core thread only (call from init/start/handlers/timer callbacks; elsewhere use run_on_core) --- */
    cnet_status (*ability_register)(cnet_ctx *ctx, const cnet_ability *def, void *user, cnet_abil_h **out);
    cnet_status (*ability_unregister)(cnet_ctx *ctx, cnet_abil_h *h);
    cnet_status (*instance_register)(cnet_ctx *ctx, const cnet_instance_def *def, cnet_inst_h **out);
    cnet_status (*instance_unregister)(cnet_ctx *ctx, cnet_inst_h *inst);
    cnet_status (*instance_bind)(cnet_ctx *ctx, cnet_inst_h *inst, cnet_abil_h *abil);
    cnet_status (*instance_unbind)(cnet_ctx *ctx, cnet_inst_h *inst, cnet_abil_h *abil);
    cnet_status (*link_register)(cnet_ctx *ctx, const cnet_link_ops *ops, void *user, cnet_link **out);
    cnet_status (*timer_start)(cnet_ctx *ctx, uint32_t ms, bool periodic, void (*cb)(void *), void *user, uint32_t *id_out);
    void        (*timer_cancel)(cnet_ctx *ctx, uint32_t id);

    /* --- any thread --- */
    cnet_status (*run_on_core)(cnet_ctx *ctx, void (*fn)(void *), void *user);
    cnet_status (*emit_event)(cnet_ctx *ctx, cnet_abil_h *h, uint16_t session /* or CNET_SESSION_ALL */,
                              uint16_t instance, uint8_t ev_id, const uint8_t *fields_cbor, size_t n, uint64_t ts_us);
    void        (*link_peer_found)(cnet_link *l, const cnet_addr *addr);
    void        (*link_peer_lost)(cnet_link *l, const cnet_addr *addr);
    cnet_status (*link_conn_up)(cnet_link *l, void *conn, bool initiator, const cnet_addr *remote);
    /* May return CNET_E_BUSY (pool or queue full): the link must retry the SAME chunk later (backpressure). */
    cnet_status (*link_rx)(cnet_link *l, void *conn, const uint8_t *data, size_t n);
    void        (*link_conn_down)(cnet_link *l, void *conn, cnet_status reason);
    struct cnet_blk *(*blk_alloc)(void);
    struct cnet_blk *(*blk_alloc_ctrl)(void);
    void        (*blk_free)(struct cnet_blk *b);
    void        (*log)(int level, const char *tag, const char *fmt, ...);
    const char *(*cfg_get)(cnet_ctx *ctx, const char *key);   /* NULL if absent; read-only after init */
    uint32_t    (*now_ms)(void);
    uint64_t    (*now_us)(void);
} cnet_host;

/* ------------------------------------------------------------------ the plugin descriptor */
typedef enum {
    CNET_PLUGIN_KIND_COM = 1,   /* communication plugin (lives in com/; must register >=1 link) */
    CNET_PLUGIN_KIND_APP = 2    /* application plugin (lives in app/; cannot register links) */
} cnet_plugin_kind;

typedef struct cnet_plugin {
    uint32_t    abi;            /* MUST equal CNET_ABI_VERSION */
    uint32_t    struct_size;    /* sizeof(cnet_plugin) at plugin build time */
    uint8_t     kind;           /* CNET_PLUGIN_KIND_COM or CNET_PLUGIN_KIND_APP */
    const char *name;           /* "wifi", "gpio", ... */
    const char *version;        /* "1.0.0" */
    /* init: register abilities/links; allocate *state. No hardware activity that can fail slowly. */
    cnet_status (*init)(cnet_ctx *ctx, const cnet_host *host, void **state);
    cnet_status (*start)(void *state);                      /* may be NULL */
    void        (*stop)(void *state);                       /* release EVERYTHING incl. *state; may be NULL */
    /* Called on the core thread when a session dies: drive outputs this peer controlled to a safe state. */
    void        (*on_peer_lost)(void *state, uint16_t session, const char *peer_name);   /* may be NULL */
} cnet_plugin;

/* Separate entry symbols enforce com/ vs app/ placement before init() ever runs. */
#ifdef CNET_BUILD_STATIC
#  define CNET_COM_PLUGIN(NAME, DESC)                                      \
     const cnet_plugin *cnet_com_plugin_entry_##NAME(void);                \
     const cnet_plugin *cnet_com_plugin_entry_##NAME(void) { return &(DESC); }
#  define CNET_APP_PLUGIN(NAME, DESC)                                      \
     const cnet_plugin *cnet_app_plugin_entry_##NAME(void);                \
     const cnet_plugin *cnet_app_plugin_entry_##NAME(void) { return &(DESC); }
#else
#  define CNET_COM_PLUGIN(NAME, DESC)                                      \
     CNET_EXPORT const cnet_plugin *cnet_com_plugin_entry(void);           \
     CNET_EXPORT const cnet_plugin *cnet_com_plugin_entry(void) { return &(DESC); }
#  define CNET_APP_PLUGIN(NAME, DESC)                                      \
     CNET_EXPORT const cnet_plugin *cnet_app_plugin_entry(void);           \
     CNET_EXPORT const cnet_plugin *cnet_app_plugin_entry(void) { return &(DESC); }
#endif

#endif /* CNET_PLUGIN_H */
