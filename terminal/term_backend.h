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

#define TERM_MAX_PEERS     16u
#define TERM_MAX_ABILS     32u
#define TERM_MAX_OPS       24u
#define TERM_MAX_EVS       16u
#define TERM_MAX_ATTRS     16u
#define TERM_MAX_PARAMS    16u
#define TERM_MAX_ENUMS     16u
#define TERM_MAX_LIVE_VALS 32u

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
    char    args_sig[128];
    char    ret_sig[128];
} term_op;

typedef struct term_ev {
    uint8_t id;
    char    name[CNET_OP_NAME_MAX + 1];
    char    fields_sig[128];
} term_ev;

typedef struct term_attr {
    char key[32];
    char val[64];
} term_attr;

typedef struct term_abil {
    uint16_t      aid;
    char          name[CNET_ABIL_NAME_MAX + 1];
    uint8_t       ver_major;
    uint8_t       ver_minor;
    char          instances_spec[128];
    cnet_inst_set insts;
    term_op       ops[TERM_MAX_OPS];
    size_t        n_ops;
    term_ev       evs[TERM_MAX_EVS];
    size_t        n_evs;
    term_attr     attrs[TERM_MAX_ATTRS];
    size_t        n_attrs;
} term_abil;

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

/* Resolves the cnetd Unix socket path from explicit arg, $CNET_SOCK, workspace build paths, or $HOME. */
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

/* Enumerates concrete instance numbers contained in `set`, up to `max_out`. */
size_t term_enumerate_instances(const cnet_inst_set *set, uint16_t *out, size_t max_out);

/* Parses CNET signature grammar (e.g. `level:u8,hold_ms:u32?`) into prompt descriptors. */
cnet_status term_parse_sig_params(const char *sig, term_sig_param *out, size_t max_out, size_t *count_out);

/* Executes a remote ability call and formats the CBOR reply diagnostic string. */
cnet_status term_call_op(cnet_client *cli, const char *peer, const char *ability, uint16_t inst,
                         const char *op, const char *const *kv, size_t n_kv, uint32_t deadline_ms,
                         cnet_status *op_status_out, char *diag_out, size_t diag_cap);

/* Probes safe parameterless read/status operations on a peer's capabilities to show live values. */
void term_probe_live_values(cnet_client *cli, const char *peer,
                            const term_abil *abils, size_t n_abils,
                            term_live_val *vals, size_t max_vals, size_t *n_vals);

/* Expands short ability aliases (core, gpio, wifi, fs, bluetooth -> cnet.<name>). */
const char *term_normalize_ability(const char *s, char *buf, size_t cap);

/* Parses `<ability>[/<inst>]` into normalized ability name and optional instance id. */
bool term_parse_abil_inst(const char *arg, char *abil_out, size_t abil_cap,
                          uint16_t *inst_out, bool *has_inst_out);

#endif /* TERM_BACKEND_H */
