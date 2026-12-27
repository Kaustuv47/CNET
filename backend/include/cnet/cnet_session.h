/* cnet_session.h - per-peer session: handshake, framing, encryption, calls, keepalive.
 * ALL functions here run on the core thread only. State machine: SDS section 6. */
#ifndef CNET_SESSION_H
#define CNET_SESSION_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "cnet_config.h"
#include "cnet_status.h"
#include "cnet_frame.h"
#include "cnet_abil.h"
#include "cnet_wire.h"

typedef struct cnet_core cnet_core;

typedef enum {
    CNET_SS_FREE = 0,
    CNET_SS_I_WAIT_HELLO_R,    /* initiator sent HELLO */
    CNET_SS_R_WAIT_HELLO,      /* responder accepted a connection */
    CNET_SS_R_WAIT_AUTH,       /* responder sent HELLO_R */
    CNET_SS_I_WAIT_AUTH_OK,    /* initiator sent AUTH */
    CNET_SS_OFFERING,          /* keys derived; exchanging OFFER / OFFER_ACK / READY */
    CNET_SS_READY,             /* both READY frames exchanged; CALL/EVENT allowed */
    CNET_SS_CLOSING
} cnet_sstate;

/* result callback for outgoing calls; results_cbor is one encoded array, valid only during the callback */
typedef void (*cnet_call_cb)(void *user, cnet_status st, const uint8_t *results_cbor, size_t n);

typedef struct cnet_call_out {
    bool         used;
    uint32_t     call_id;
    uint32_t     deadline_abs_ms;
    cnet_call_cb cb;
    void        *user;
} cnet_call_out;

typedef struct cnet_call_in {
    bool     used;
    uint32_t call_id;
    uint32_t deadline_abs_ms;
    bool     blocking;          /* executing on a worker; completion arrives as CNET_EV_CALL_DONE */
} cnet_call_in;

typedef struct cnet_sent_inst {
    uint16_t id;
    uint32_t abil_mask;
} cnet_sent_inst;

typedef struct cnet_session {
    /* identity of the slot */
    cnet_sstate  state;
    uint16_t     index;         /* slot index (the 'session' value plugins see) */
    uint32_t     gen;           /* incremented every time the slot is reused */
    bool         initiator;
    cnet_link   *link;
    void        *conn;
    uint16_t     sid;           /* chosen by the responder */
    uint32_t     hs_deadline_ms;

    /* peer identity (from HELLO / HELLO_R) */
    uint8_t      peer_id[CNET_NODE_ID_LEN];
    char         peer_name[CNET_NAME_MAX + 1];
    uint8_t      peer_profile;
    uint16_t     peer_max_frame;
    uint32_t     peer_features;
    uint8_t      peer_hash[CNET_HASH_LEN];
    uint8_t      peer_auth_modes;
    uint8_t      nonce_local[CNET_NONCE_LEN];
    uint8_t      nonce_peer[CNET_NONCE_LEN];
    bool         peer_cache_hit;        /* peer already holds a set matching our advertised hash (HELLO_R/AUTH) */

    /* crypto and counters (one 64-bit counter per direction counts EVERY frame, plain or encrypted) */
    uint8_t      auth_mode;             /* negotiated: CNET_AUTH_NONE or CNET_AUTH_PSK */
    bool         enc;
    uint8_t      k_tx[CNET_AEAD_KEY_LEN], k_rx[CNET_AEAD_KEY_LEN];
    uint8_t      iv_tx[CNET_AEAD_IV_LEN], iv_rx[CNET_AEAD_IV_LEN];
    uint64_t     ctr_tx, ctr_rx;
    uint8_t      trust;                 /* 0 unpaired, 1 paired */

    /* handshake progress (see SDS 6.3) */
    uint8_t      own_chunks_total;      /* OFFER frames we must send */
    uint8_t      peer_chunks_seen, peer_chunks_total;
    bool         rx_offer_done, tx_offer_acked, sent_ready, got_ready;

    /* what we export to this peer */
    uint32_t       exported_mask;         /* bit i = local ability slot i is visible to the peer */
    uint32_t       ro_mask;               /* bit i = that ability is read-only for this peer */
    uint8_t        own_hash[CNET_HASH_LEN];     /* hash of the set exported to THIS peer (goes in OFFER) */
    uint8_t        adv_hash[CNET_HASH_LEN];     /* advisory hash we put in HELLO / HELLO_R */
    cnet_sent_inst sent_insts[CNET_MAX_LOCAL_INSTANCES];
    uint8_t        n_sent_insts;
    uint32_t       sent_abil_ver;

    /* what the peer exports to us */
    cnet_peer_abil peer_abil[CNET_MAX_PEER_ABILITIES];
    uint8_t        n_peer_abil;
    cnet_peer_inst peer_inst[CNET_MAX_PEER_INSTANCES];
    uint8_t        n_peer_inst;
#if CNET_KEEP_PEER_DESC
    uint8_t     *peer_desc;             /* heap copy of the concatenated raw descriptors (FULL only) */
    size_t       peer_desc_len;
#endif

    /* calls */
    cnet_call_out out_calls[CNET_MAX_CALLS];
    cnet_call_in  in_calls[CNET_MAX_CALLS];
    uint32_t      next_call_id;

    /* liveness */
    uint32_t     last_rx_ms, last_tx_ms;
    uint8_t      missed_pongs;
    uint32_t     ping_token;

    /* framing buffers */
    cnet_rx      rx;
    uint8_t      rx_buf[CNET_MAX_FRAME];
    uint8_t      tx_buf[CNET_MAX_FRAME];
} cnet_session;

/* ---- lifecycle ---- */
cnet_session *cnet_sess_alloc(cnet_core *c);                 /* NULL if CNET_MAX_SESSIONS reached */
/* Called on CNET_EV_CONN_UP. Initiator: sends HELLO. Responder: waits for HELLO. */
cnet_status   cnet_sess_open(cnet_core *c, cnet_link *link, void *conn, bool initiator, const cnet_addr *remote);
/* Feed bytes from the link (CNET_EV_RX). Reassembles, decrypts, checks counters, dispatches to the handlers. */
void          cnet_sess_on_bytes(cnet_core *c, cnet_session *s, const uint8_t *d, size_t n);
/* Fails outgoing calls with CNET_E_PEERLOST, calls plugin on_peer_lost hooks, closes the connection, frees the slot.
 * If notify_peer, first sends CLOSE(reason) (best effort). Idempotent. */
void          cnet_sess_close(cnet_core *c, cnet_session *s, cnet_status reason, bool notify_peer);
/* Housekeeping every CNET_TICK_MS: handshake timeout, keepalive PING, missed-PONG detection, call deadlines. */
void          cnet_sess_tick(cnet_core *c, cnet_session *s, uint32_t now_ms);
cnet_session *cnet_sess_find_by_name(cnet_core *c, const char *peer_name);   /* READY sessions only */

/* ---- framing ---- */
/* Builds header + payload (+ tag if s->enc), increments ctr_tx, and sends through the link.
 * CNET_E_OVERFLOW if the frame exceeds peer_max_frame; CNET_E_BUSY if the link refuses. */
cnet_status   cnet_sess_send(cnet_core *c, cnet_session *s, uint8_t type, uint8_t qos,
                             const uint8_t *payload, size_t len);

/* ---- handshake (cnet_hs.c) ---- */
cnet_status   cnet_hs_send_hello(cnet_core *c, cnet_session *s);
cnet_status   cnet_hs_on_frame(cnet_core *c, cnet_session *s, const cnet_hdr *h, const uint8_t *payload, size_t len);
/* psk path: mac = HMAC(psk, "cnet-auth-<i|r>" || nonce_i || nonce_r || id_i || id_r) */
void          cnet_hs_compute_mac(const cnet_session *s, const uint8_t *psk, size_t psk_len, bool for_initiator,
                                  const uint8_t self_id[CNET_NODE_ID_LEN], uint8_t out[CNET_MAC_LEN]);
/* HKDF-Extract(salt = nonce_i || nonce_r, ikm = psk); Expand with infos "cnet-key-i2r","cnet-key-r2i" (16 B),
 * "cnet-iv-i2r","cnet-iv-r2i" (4 B). Fills k_tx/k_rx/iv_tx/iv_rx according to s->initiator. */
cnet_status   cnet_hs_derive_keys(cnet_session *s, const uint8_t *psk, size_t psk_len);
cnet_status   cnet_hs_send_offer(cnet_core *c, cnet_session *s);   /* plans chunks for peer_max_frame, sends all */
void          cnet_hs_maybe_ready(cnet_core *c, cnet_session *s);  /* sends READY / opens the session when conditions hold */

/* ---- peer table helpers ---- */
const cnet_peer_abil *cnet_peer_find_ability(const cnet_session *s, const char *name);
const cnet_peer_op   *cnet_peer_find_op(const cnet_peer_abil *a, const char *op_name);
const cnet_peer_inst *cnet_peer_find_instance(const cnet_session *s, uint16_t inst_id);
bool                  cnet_peer_inst_has_ability(const cnet_peer_inst *inst, uint16_t aid);

#endif /* CNET_SESSION_H */
