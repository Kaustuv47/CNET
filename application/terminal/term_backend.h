/* term_backend.h - Client discovery, descriptor decoding, signature parsing, and call helpers
 * for the CNET interactive terminal application (`cnet_terminal`). Built directly on top of
 * `libcnet` and the shared CNET `backend/` CBOR & signature libraries. */
#ifndef TERM_BACKEND_H
#define TERM_BACKEND_H

#include "cnet/libcnet.h"
#include "cnet/cnet_config.h"
#include "cnet/cnet_sig.h"
#include "cnet/cnet_status.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define TERM_MAX_PEERS     32u
#define TERM_MAX_ABILS     32u
#define TERM_MAX_INSTS     64u
#define TERM_MAX_OPS       32u
#define TERM_MAX_EVS       16u
#define TERM_MAX_ATTRS     16u
#define TERM_MAX_PARAMS    16u
#define TERM_MAX_ENUMS     24u
#define TERM_MAX_LIVE_VALS 256u

typedef struct term_host_status {
    char     name[CNET_NAME_MAX + 1];
    char     node_id[CNET_NODE_ID_LEN * 2u + 1u];
    uint8_t  profile;
    char     version[32];
    uint64_t uptime_s;
    char     plugins[256];
    char     links[128];
    uint64_t sessions;
} term_host_status;

typedef struct term_peer {
    char     name[CNET_NAME_MAX + 1];
    char     node_id[CNET_NODE_ID_LEN * 2u + 1u];
    uint8_t  profile;
    char     state[32];
    uint64_t trust;
    char     link[32];
    uint64_t rtt_ms;
} term_peer;

typedef struct term_op {
    uint8_t id;
    char    name[CNET_OP_NAME_MAX + 1];
    char    args_sig[256];
    char    ret_sig[256];
} term_op;

typedef struct term_ev {
    uint8_t id;
    char    name[CNET_OP_NAME_MAX + 1];
    char    fields_sig[256];
} term_ev;

typedef struct term_attr {
    char key[32];
    char val[64];
} term_attr;

typedef struct term_abil {
    uint16_t  aid;
    char      name[CNET_ABIL_NAME_MAX + 1];
    uint8_t   version[CNET_ABIL_VER_LEN];
    char      description[CNET_ABIL_DESC_MAX + 1];
    term_op   ops[TERM_MAX_OPS];
    size_t    n_ops;
    term_ev   evs[TERM_MAX_EVS];
    size_t    n_evs;
    term_attr attrs[TERM_MAX_ATTRS];
    size_t    n_attrs;
} term_abil;

typedef struct term_inst {
    uint16_t  id;
    char      name[CNET_INST_NAME_MAX + 1];
    uint16_t  aids[TERM_MAX_ABILS];
    size_t    n_aids;
    term_attr attrs[TERM_MAX_ATTRS];
    size_t    n_attrs;
} term_inst;

typedef struct term_sig_param {
    char   name[32];
    char   type_desc[64];
    bool   optional;
    bool   is_enum;
    char   enums[TERM_MAX_ENUMS][24];
    size_t n_enums;
} term_sig_param;

typedef struct term_live_val {
    bool        valid;
    char        ability[CNET_ABIL_NAME_MAX + 1];
    uint16_t    inst;
    char        op[CNET_OP_NAME_MAX + 1];
    cnet_status status;
    char        value[256];
} term_live_val;

/* Resolves the cnetd control socket path from CLI, env, standard user/system paths, or dev builds. */
const char *term_resolve_socket(const char *cli_sock, char *buf, size_t cap);

/* Connects or reconnects to the daemon socket. */
cnet_status term_connect(cnet_client **cli, const char *sock_path);

/* Fetches local host daemon status. */
cnet_status term_fetch_status(cnet_client *cli, term_host_status *out);

/* Decodes a CBOR `peers` response array into structured records. */
cnet_status term_decode_peers(const uint8_t *cbor, size_t len,
                              term_peer *out, size_t max_out, size_t *count_out);

/* Queries connected peers from the daemon. */
cnet_status term_fetch_peers(cnet_client *cli, term_peer *out, size_t max_out, size_t *count_out);

/* Decodes a CBOR `abilities` descriptor array; optionally prepends implicit `cnet.core`. */
cnet_status term_decode_abilities(const uint8_t *cbor, size_t len,
                                  term_abil *out, size_t max_out, size_t *count_out,
                                  bool include_core);

/* Fetches exported capabilities for a connected peer. */
cnet_status term_fetch_abilities(cnet_client *cli, const char *peer,
                                 term_abil *out, size_t max_out, size_t *count_out,
                                 bool include_core);

/* Decodes a CBOR `instances` descriptor array; optionally ensures inst 0 carries implicit aid 0. */
cnet_status term_decode_instances(const uint8_t *cbor, size_t len,
                                  term_inst *out, size_t max_out, size_t *count_out,
                                  bool ensure_core_inst0);

/* Fetches exported instances and bound capability IDs for a connected peer. */
cnet_status term_fetch_instances(cnet_client *cli, const char *peer,
                                 term_inst *out, size_t max_out, size_t *count_out,
                                 bool ensure_core_inst0);

/* Lookup helpers linking instances and capabilities cleanly. */
const term_abil *term_find_abil_by_aid(const term_abil *abils, size_t n_abils, uint16_t aid);
const term_inst *term_find_inst_by_id(const term_inst *insts, size_t n_insts, uint16_t id);
bool             term_inst_has_aid(const term_inst *inst, uint16_t aid);
size_t           term_instances_for_ability(const term_inst *insts, size_t n_insts, uint16_t aid,
                                            uint16_t *out, size_t max_out);

/* Parses CNET signature grammar (e.g. `level:u8,hold_ms:u32?`) into prompt descriptors. */
cnet_status term_parse_sig_params(const char *sig, term_sig_param *out, size_t max_out, size_t *count_out);

/* Executes a remote ability call and formats the CBOR reply diagnostic string. */
cnet_status term_call_op(cnet_client *cli, const char *peer, const char *ability, uint16_t inst,
                         const char *op, const char *const *kv, size_t n_kv, uint32_t op_timeout_ms,
                         cnet_status *op_status_out, char *diag_out, size_t diag_cap);

/* Probes safe parameterless read/status operations across discovered instances and bound capabilities. */
void term_probe_live_values(cnet_client *cli, const char *peer,
                            const term_abil *abils, size_t n_abils,
                            const term_inst *insts, size_t n_insts,
                            term_live_val *vals, size_t max_vals, size_t *n_vals);

/* Expands unqualified ability names (`gpio` -> `cnet.gpio`) while preserving qualified names (`vendor.cap`). */
const char *term_normalize_ability(const char *s, char *buf, size_t cap);

/* Resolves an ability token (exact name, `cnet.<tok>`, or unique `.suffix`) against discovered capabilities. */
bool term_resolve_ability_name(const term_abil *abils, size_t n_abils,
                               const char *tok, char *out, size_t cap);

/* Parses `<ability>[/<inst>]` into normalized ability name and optional instance id. */
bool term_parse_abil_inst(const char *arg, char *abil_out, size_t abil_cap,
                          uint16_t *inst_out, bool *has_inst_out);

/* Parses `<ability>[/<inst>]` resolving shorthands against `abils` when available. */
bool term_parse_abil_inst_for(const term_abil *abils, size_t n_abils, const char *arg,
                              char *abil_out, size_t abil_cap,
                              uint16_t *inst_out, bool *has_inst_out);

#endif /* TERM_BACKEND_H */
