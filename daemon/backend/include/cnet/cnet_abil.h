/* cnet_abil.h - local ability & instance registry, descriptor codecs, hashing, export policy, peer tables. */
#ifndef CNET_ABIL_H
#define CNET_ABIL_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "cnet_config.h"
#include "cnet_status.h"
#include "cnet_cbor.h"
#include "cnet_sig.h"
#include "cnet_plugin.h"

#define CNET_NO_OWNER_PLUGIN 0xFFu

/* ---------------- local abilities & instances ---------------- */
struct cnet_inst_h {                      /* == cnet_local_inst; plugins only see the opaque pointer */
    uint16_t         id;
    char             name[CNET_INST_NAME_MAX + 1];
    const cnet_attr *attrs;
    uint8_t          n_attrs;
    uint8_t          attrs_plugin_idx;    /* plugin_idx owning attrs pointer, or CNET_NO_OWNER_PLUGIN */
    uint32_t         owner_mask;          /* bit i = plugin i called instance_register */
    uint32_t         last_ver;            /* cnet_abil_table.version when this inst changed */
    bool             in_use;
};
typedef struct cnet_inst_h cnet_local_inst;

struct cnet_abil_h {                      /* == cnet_local_abil; plugins only see the opaque pointer */
    const cnet_ability *def;
    void               *user;             /* passed back to op handlers */
    uint16_t            aid;              /* 0 until the table is frozen */
    uint8_t             index;            /* slot index = bit position in export masks */
    uint8_t             plugin_idx;
    bool                in_use;
    bool                alive;
};
typedef struct cnet_abil_h cnet_local_abil;

typedef struct cnet_abil_table {
    cnet_local_abil items[CNET_MAX_LOCAL_ABILITIES];
    cnet_local_inst insts[CNET_MAX_LOCAL_INSTANCES];
    uint32_t        inst_abil_mask[CNET_MAX_LOCAL_INSTANCES];                   /* union of plugin bindings */
    uint32_t        inst_plug_abil[CNET_MAX_LOCAL_INSTANCES][CNET_MAX_PLUGINS]; /* per-plugin binding mask */
    uint8_t         count;                /* in-use ability slots */
    uint8_t         n_insts;              /* active local instances */
    uint16_t        next_aid;             /* next aid to hand out after freeze (>= 1) */
    uint32_t        version;              /* monotonic counter incremented on table/binding mutations */
    bool            frozen;
} cnet_abil_table;

void        cnet_abil_table_init(cnet_abil_table *t);
/* Validates def (names, 1..128 byte description, op ids unique and non-zero, event ids unique,
 * signatures well-formed via cnet_sig_syntax_check, attrs sorted, op fn non-NULL). */
cnet_status cnet_abil_validate_def(const cnet_ability *def);
cnet_status cnet_abil_register(cnet_abil_table *t, uint8_t plugin_idx, const cnet_ability *def,
                               void *user, cnet_local_abil **out);
cnet_status cnet_abil_unregister(cnet_abil_table *t, cnet_local_abil *a);    /* marks alive=false & unbinds; aid never reused */
/* Instance registration & binding (per plugin ownership). */
cnet_status cnet_inst_validate_def(const cnet_instance_def *def);
cnet_status cnet_inst_register(cnet_abil_table *t, uint8_t plugin_idx,
                               const cnet_instance_def *def, cnet_local_inst **out);
cnet_status cnet_inst_unregister(cnet_abil_table *t, uint8_t plugin_idx, cnet_local_inst *inst);
cnet_status cnet_inst_bind(cnet_abil_table *t, uint8_t plugin_idx,
                           cnet_local_inst *inst, cnet_local_abil *abil);
cnet_status cnet_inst_unbind(cnet_abil_table *t, uint8_t plugin_idx,
                             cnet_local_inst *inst, cnet_local_abil *abil);
void        cnet_abil_unregister_plugin(cnet_abil_table *t, uint8_t plugin_idx);

/* Assigns aids 1..N in ascending alphabetical order of ability name (bytewise) to every ability registered so
 * far. Abilities registered after freeze get next_aid++ (append-only). aid 0 is the implicit cnet.core. */
void        cnet_abil_freeze(cnet_abil_table *t);
cnet_local_abil *cnet_abil_by_aid(cnet_abil_table *t, uint16_t aid);
cnet_local_abil *cnet_abil_by_name(cnet_abil_table *t, const char *name);
const cnet_op   *cnet_abil_find_op(const cnet_local_abil *a, uint8_t op_id);
const cnet_local_inst *cnet_inst_by_id(const cnet_abil_table *t, uint16_t inst_id);
bool             cnet_inst_has_ability(const cnet_abil_table *t, uint16_t inst_id, uint8_t abil_index);
uint32_t         cnet_inst_exported_mask(const cnet_abil_table *t, size_t inst_slot, uint32_t export_mask);

/* Canonical descriptors (v2 Instance-First). Writes ONE map with key 0 = CNET_DESC_ABILITY (1) or
 * CNET_DESC_INSTANCE (2). */
cnet_status cnet_abil_encode_descriptor(const cnet_local_abil *a, cbor_w *w);
cnet_status cnet_inst_encode_descriptor(const cnet_abil_table *t, size_t inst_slot,
                                        uint32_t export_mask, cbor_w *w);
/* hash = first 8 bytes of SHA-256( array(n_abils + n_insts) || abil_1..n || inst_1..m ) over exported
 * abilities ordered by ascending aid followed by exported instances (non-empty filtered aid set) by ascending id. */
cnet_status cnet_abil_compute_hash(const cnet_abil_table *t, uint32_t export_mask, uint8_t out[CNET_HASH_LEN]);

/* ---------------- export policy ---------------- */
typedef struct cnet_export_rule {
    const char        *peer;              /* peer node name, or NULL = rule for every paired peer */
    const char *const *abilities;         /* "cnet.fs", "cnet.fs:ro", or "*" (all abilities) */
    size_t             n;
} cnet_export_rule;
/* trust 0 (unpaired): exports nothing but the implicit core ability (mask 0), unless dev_export_all.
 * trust 1 (paired): first matching rule wins (peer-specific rules before the NULL-peer rule).
 * ":ro" sets the ability's bit in *ro_mask_out: operations flagged CNET_OPF_MUTATING are refused (E_PERM). */
uint32_t cnet_export_compute_mask(const cnet_abil_table *t, const cnet_export_rule *rules, size_t n_rules,
                                  const char *peer_name, uint8_t trust, bool dev_export_all, uint32_t *ro_mask_out);

/* ---------------- peer abilities & instances (what the other side offered) ---------------- */
typedef enum {
    CNET_DESC_ABILITY  = 1,
    CNET_DESC_INSTANCE = 2
} cnet_desc_kind;

typedef struct cnet_peer_op { uint8_t id; char name[CNET_OP_NAME_MAX + 1]; } cnet_peer_op;
typedef struct cnet_peer_abil {
    uint16_t     aid;
    char         name[CNET_ABIL_NAME_MAX + 1];
    uint8_t      version[CNET_ABIL_VER_LEN];
    char         description[CNET_ABIL_DESC_MAX + 1];
    uint8_t      n_ops;
    cnet_peer_op ops[CNET_MAX_PEER_OPS];
} cnet_peer_abil;

typedef struct cnet_peer_inst {
    uint16_t id;
    char     name[CNET_INST_NAME_MAX + 1];
    uint8_t  n_aids;
    uint16_t aids[CNET_MAX_PEER_ABILITIES];
} cnet_peer_inst;

typedef struct cnet_peer_desc_item {
    uint8_t kind; /* CNET_DESC_ABILITY or CNET_DESC_INSTANCE */
    union {
        cnet_peer_abil abil;
        cnet_peer_inst inst;
    } u;
} cnet_peer_desc_item;

/* Consume ONE descriptor map from r. Unknown keys are skipped; excess ops/aids are safely ignored. */
cnet_status cnet_peer_abil_decode(cbor_r *r, cnet_peer_abil *out);
cnet_status cnet_peer_inst_decode(cbor_r *r, cnet_peer_inst *out);
cnet_status cnet_peer_desc_decode(cbor_r *r, cnet_peer_desc_item *out);

#endif /* CNET_ABIL_H */
