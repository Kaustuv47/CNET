/* cnet_wire.h - payload encoders/decoders for every frame type. Byte-exact layouts are in SDS section 5.
 * All maps use unsigned-integer keys in ASCENDING order (deterministic encoding). Decoders accept keys in
 * any order, ignore unknown keys (skip), and reject missing mandatory keys with CNET_E_PROTO. */
#ifndef CNET_WIRE_H
#define CNET_WIRE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "cnet_config.h"
#include "cnet_status.h"
#include "cnet_cbor.h"

/* ---- HELLO (0x01) and HELLO_R (0x02) ---- */
typedef struct cnet_msg_hello {
    uint8_t  proto_ver;                         /* key 1 */
    uint8_t  node_id[CNET_NODE_ID_LEN];         /* key 2 (bstr 8) */
    char     name[CNET_NAME_MAX + 1];           /* key 3 (tstr) */
    uint8_t  profile;                           /* key 4: CNET_PROFILE_ID_* */
    uint16_t max_frame;                         /* key 5 */
    uint32_t features;                          /* key 6 */
    uint8_t  abil_hash[CNET_HASH_LEN];          /* key 7 (bstr 8): ADVISORY hash of the set the sender exports to a
                                                   PAIRED peer under the default (peer-independent) rule; cache hint only */
    uint8_t  auth_modes;                        /* key 8: bitmap */
    uint8_t  nonce[CNET_NONCE_LEN];             /* key 9 (bstr 16) */
    bool     cache_hit;                         /* key 10, HELLO_R only */
    uint16_t path_sid;                          /* key 11, HELLO_R only: per-path id (1..65535) */
} cnet_msg_hello;
cnet_status cnet_wire_enc_hello(cbor_w *w, const cnet_msg_hello *m, bool is_reply);
cnet_status cnet_wire_dec_hello(cbor_r *r, cnet_msg_hello *m, bool is_reply);

/* ---- AUTH (0x03, initiator) and AUTH_OK (0x04, responder) ---- */
typedef struct cnet_msg_auth {
    uint8_t mode;                  /* key 1: CNET_AUTH_NONE or CNET_AUTH_PSK */
    uint8_t mac[CNET_MAC_LEN];     /* key 2 (bstr 32), present only when mode == PSK */
    bool    cache_hit;             /* key 3, AUTH only: initiator already holds the responder's descriptor set */
    uint8_t trust;                 /* key 3, AUTH_OK only: 0 = unpaired, 1 = paired */
} cnet_msg_auth;
cnet_status cnet_wire_enc_auth(cbor_w *w, const cnet_msg_auth *m, bool is_ok);
cnet_status cnet_wire_dec_auth(cbor_r *r, cnet_msg_auth *m, bool is_ok);

/* ---- OFFER (0x05) ---- keys: 1 hash, 2 full, 3 chunk_idx, 4 chunk_count, 5 descriptors (only when full) */
typedef struct cnet_msg_offer {
    uint8_t hash[CNET_HASH_LEN];
    bool    full;
    uint8_t chunk_idx, chunk_count;
    size_t  n_desc;                 /* descriptors in THIS frame */
} cnet_msg_offer;
/* Writes the map header, keys 1..4, and (if full) key 5 with the array header of n_desc items.
 * The caller then appends exactly n_desc encoded descriptors (cnet_abil_encode_descriptor). */
cnet_status cnet_wire_enc_offer_begin(cbor_w *w, const cnet_msg_offer *m);
/* Leaves the reader positioned at the first descriptor (n_desc items follow). */
cnet_status cnet_wire_dec_offer(cbor_r *r, cnet_msg_offer *m);

/* ---- OFFER_ACK (0x06): {1: hash of the offer being acknowledged, 2: status} ---- */
cnet_status cnet_wire_enc_offer_ack(cbor_w *w, const uint8_t hash[CNET_HASH_LEN], cnet_status status);
cnet_status cnet_wire_dec_offer_ack(cbor_r *r, uint8_t hash[CNET_HASH_LEN], cnet_status *status);

/* ---- UPDATE (0x08): {1: new_hash, 2: [removed_aids], 3?: [removed_insts], 4: [added/changed descriptors]} ---- */
typedef struct cnet_msg_update {
    uint8_t  hash[CNET_HASH_LEN];
    uint16_t removed[CNET_MAX_PEER_ABILITIES];
    uint8_t  n_removed;
    uint16_t removed_insts[CNET_MAX_PEER_INSTANCES];
    uint8_t  n_removed_insts;
    size_t   n_desc;
} cnet_msg_update;
cnet_status cnet_wire_enc_update_begin(cbor_w *w, const cnet_msg_update *m);   /* caller appends n_desc descriptors */
cnet_status cnet_wire_dec_update(cbor_r *r, cnet_msg_update *m);               /* reader left at first descriptor */

/* ---- CALL (0x10): array[call_id, aid, instance, op_id, args_map, op_timeout_ms?] ---- */
typedef struct cnet_msg_call {
    uint32_t       call_id;
    uint16_t       aid;
    uint16_t       instance;
    uint8_t        op_id;
    const uint8_t *args;          /* one complete encoded CBOR map item {arg_id: val, ...} (including header) */
    size_t         args_len;
    uint32_t       op_timeout_ms; /* 0 = CNET_DEFAULT_OP_TIMEOUT_MS (omitted on wire when 0 or default) */
} cnet_msg_call;
cnet_status cnet_wire_enc_call(cbor_w *w, const cnet_msg_call *m);
cnet_status cnet_wire_dec_call(cbor_r *r, cnet_msg_call *m);       /* args points into the input buffer */

/* ---- REPLY (0x11): array[call_id, status, results_array] ---- */
typedef struct cnet_msg_reply {
    uint32_t       call_id;
    cnet_status    status;
    const uint8_t *results;   /* one complete encoded CBOR array item */
    size_t         results_len;
} cnet_msg_reply;
cnet_status cnet_wire_enc_reply(cbor_w *w, const cnet_msg_reply *m);
cnet_status cnet_wire_dec_reply(cbor_r *r, cnet_msg_reply *m);

/* ---- EVENT (0x12): array[aid, instance, ev_id, fields_array, ts_us] ---- */
typedef struct cnet_msg_event {
    uint16_t       aid, instance;
    uint8_t        ev_id;
    const uint8_t *fields;    /* one complete encoded CBOR array item */
    size_t         fields_len;
    uint64_t       ts_us;
} cnet_msg_event;
cnet_status cnet_wire_enc_event(cbor_w *w, const cnet_msg_event *m);
cnet_status cnet_wire_dec_event(cbor_r *r, cnet_msg_event *m);

/* ---- small messages: CANCEL/CALL_ACK array[u32]; PING/PONG array[token, rx_high_seq, hold_gen];
 *      WHO/HERE array[node_id(8B)]; PATH_BIND/OK; PATH_CTRL/ACK; PATH_BIND_REJECT; CLOSE; ERROR ---- */
typedef struct cnet_msg_ping {
    uint32_t token;
    uint32_t rx_high_seq;
    uint32_t hold_gen;
} cnet_msg_ping;

typedef struct cnet_msg_path_bind {
    uint8_t  node_id_i[CNET_NODE_ID_LEN];
    uint8_t  node_id_r[CNET_NODE_ID_LEN];
    uint32_t epoch;
    uint32_t bind_seq;
    uint8_t  nonce_i[CNET_NONCE_LEN];
    uint16_t max_frame;
    uint8_t  mac[CNET_MAC_LEN];
    size_t   prefix_len;        /* bytes before mac inside encoded payload */
} cnet_msg_path_bind;

typedef struct cnet_msg_path_bind_ok {
    uint16_t    path_sid;
    uint8_t     nonce_r[CNET_NONCE_LEN];
    uint16_t    max_frame;
    cnet_status status;
    uint32_t    hold_gen;
    uint8_t     mac[CNET_MAC_LEN];
    size_t      prefix_len;     /* bytes before mac inside encoded payload */
} cnet_msg_path_bind_ok;

typedef struct cnet_msg_path_ctrl {
    uint32_t ctrl_seq;
    uint16_t active_sid;
} cnet_msg_path_ctrl;

typedef struct cnet_msg_path_ctrl_ack {
    uint32_t    ctrl_seq;
    cnet_status status;
} cnet_msg_path_ctrl_ack;

cnet_status cnet_wire_enc_path_bind_prefix(cbor_w *w, const cnet_msg_path_bind *m);
cnet_status cnet_wire_enc_path_bind_mac(cbor_w *w, const uint8_t mac[CNET_MAC_LEN]);
cnet_status cnet_wire_dec_path_bind(cbor_r *r, cnet_msg_path_bind *m);
cnet_status cnet_wire_enc_path_bind_ok_prefix(cbor_w *w, const cnet_msg_path_bind_ok *m);
cnet_status cnet_wire_dec_path_bind_ok(cbor_r *r, cnet_msg_path_bind_ok *m);
cnet_status cnet_wire_enc_path_ctrl(cbor_w *w, const cnet_msg_path_ctrl *m);
cnet_status cnet_wire_dec_path_ctrl(cbor_r *r, cnet_msg_path_ctrl *m);
cnet_status cnet_wire_enc_path_ctrl_ack(cbor_w *w, const cnet_msg_path_ctrl_ack *m);
cnet_status cnet_wire_dec_path_ctrl_ack(cbor_r *r, cnet_msg_path_ctrl_ack *m);
cnet_status cnet_wire_enc_ping(cbor_w *w, const cnet_msg_ping *m);
cnet_status cnet_wire_dec_ping(cbor_r *r, cnet_msg_ping *m);
cnet_status cnet_wire_enc_who(cbor_w *w, const uint8_t node_id[CNET_NODE_ID_LEN]);
cnet_status cnet_wire_dec_who(cbor_r *r, uint8_t node_id[CNET_NODE_ID_LEN]);
cnet_status cnet_wire_enc_u32(cbor_w *w, uint32_t v);                 /* CANCEL, CALL_ACK */
cnet_status cnet_wire_dec_u32(cbor_r *r, uint32_t *v);
cnet_status cnet_wire_enc_close(cbor_w *w, cnet_status reason);       /* CLOSE, PATH_BIND_REJECT */
cnet_status cnet_wire_dec_close(cbor_r *r, cnet_status *reason);
cnet_status cnet_wire_enc_error(cbor_w *w, cnet_status code, const char *text);   /* text truncated to 32 bytes */
cnet_status cnet_wire_dec_error(cbor_r *r, cnet_status *code, char text[33]);

#endif /* CNET_WIRE_H */
