/* cnet_abil.h - local ability table, descriptor codec, hashing, export policy, peer ability table. */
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

/* ---------------- local abilities ---------------- */
struct cnet_abil_h {                      /* == cnet_local_abil; plugins only see the opaque pointer */
    const cnet_ability *def;
    void               *user;             /* passed back to op handlers */
    uint16_t            aid;              /* 0 until the table is frozen */
    uint8_t             index;            /* slot index = bit position in export masks */
    uint8_t             plugin_idx;
    bool                in_use;
    bool                alive;
    cnet_inst_set       insts;
};
typedef struct cnet_abil_h cnet_local_abil;

typedef struct cnet_abil_table {
    cnet_local_abil items[CNET_MAX_LOCAL_ABILITIES];
    uint8_t         count;                /* in-use slots */
    uint16_t        next_aid;             /* next aid to hand out after freeze (>= 1) */
    bool            frozen;
} cnet_abil_table;

void        cnet_abil_table_init(cnet_abil_table *t);
/* Validates def (names, op ids unique and non-zero, event ids unique, signatures well-formed via
 * cnet_sig_syntax_check, instance spec parseable, attrs sorted, op fn non-NULL). */
cnet_status cnet_abil_validate_def(const cnet_ability *def);
cnet_status cnet_abil_register(cnet_abil_table *t, uint8_t plugin_idx, const cnet_ability *def,
                               void *user, cnet_local_abil **out);
cnet_status cnet_abil_unregister(cnet_abil_table *t, cnet_local_abil *a);    /* marks alive=false; aid is never reused */
/* Assigns aids 1..N in ascending alphabetical order of ability name (bytewise) to every ability registered so
 * far. Abilities registered after freeze get next_aid++ (append-only). aid 0 is the implicit cnet.core. */
void        cnet_abil_freeze(cnet_abil_table *t);
cnet_local_abil *cnet_abil_by_aid(cnet_abil_table *t, uint16_t aid);
cnet_local_abil *cnet_abil_by_name(cnet_abil_table *t, const char *name);
const cnet_op   *cnet_abil_find_op(const cnet_local_abil *a, uint8_t op_id);

/* Canonical descriptor (SDS 5.3). Writes ONE map. */
cnet_status cnet_abil_encode_descriptor(const cnet_local_abil *a, cbor_w *w);
/* hash = first 8 bytes of SHA-256( 0x80+n array header || descriptor_1 || ... || descriptor_n ) over the
 * abilities whose bit is set in export_mask and alive, ordered by ascending aid. n = their count (core excluded). */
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

/* ---------------- peer abilities (what the other side offered) ---------------- */
typedef struct cnet_peer_op { uint8_t id; char name[CNET_OP_NAME_MAX + 1]; } cnet_peer_op;
typedef struct cnet_peer_abil {
    uint16_t     aid;
    char         name[CNET_ABIL_NAME_MAX + 1];
    uint8_t      ver_major, ver_minor;
    uint8_t      n_ops;
    cnet_peer_op ops[CNET_MAX_PEER_OPS];
} cnet_peer_abil;
/* Consumes ONE descriptor map from r. Unknown keys are skipped; ops beyond CNET_MAX_PEER_OPS are dropped
 * (not an error). Returns CNET_E_PROTO on malformed input. */
cnet_status cnet_peer_abil_decode(cbor_r *r, cnet_peer_abil *out);

#endif /* CNET_ABIL_H */
