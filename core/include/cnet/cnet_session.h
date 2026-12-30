/* cnet_session.h - logical per-peer session decoupled from disposable transport paths (CNET v5).
 * ALL functions here run on the core thread only. Spec: docs/MULTIPATH_V5.md (revision 4). */
#ifndef CNET_SESSION_H
#define CNET_SESSION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cnet_abil.h"
#include "cnet_config.h"
#include "cnet_frame.h"
#include "cnet_path_sel.h"
#include "cnet_pool.h"
#include "cnet_status.h"
#include "cnet_wire.h"

typedef struct cnet_core cnet_core;

typedef enum {
    CNET_SS_FREE = 0,
    CNET_SS_I_WAIT_HELLO_R,
    CNET_SS_R_WAIT_HELLO,
    CNET_SS_R_WAIT_AUTH,
    CNET_SS_I_WAIT_AUTH_OK,
    CNET_SS_OFFERING,
    CNET_SS_READY,
    CNET_SS_GRACE,             /* all paths down; keys/calls retained until session_ms */
    CNET_SS_CLOSING
} cnet_sstate;

typedef enum {
    CNET_PS_IDLE = 0,
    CNET_PS_DIALING,
    CNET_PS_WHO_WAIT,
    CNET_PS_BIND_WAIT_OK,
    CNET_PS_BIND_PENDING_CONFIRM,
    CNET_PS_HS,
    CNET_PS_STANDBY,
    CNET_PS_ACTIVE,
    CNET_PS_DRAINING,
    CNET_PS_BACKOFF
} cnet_pstate;

/* result callback for outgoing calls; results_cbor is one encoded array, valid only during the callback */
typedef void (*cnet_call_cb)(void *user, cnet_status st, const uint8_t *results_cbor, size_t n);

typedef struct cnet_call_out {
    bool         used;
    bool         mutating;
    bool         urgent;
    bool         sealed_once;
    bool         acked;
    uint16_t     aid;
    uint16_t     inst;
    uint8_t      op_id;
    uint32_t     call_id;
    uint32_t     deadline_abs_ms;
    uint32_t     sent_ms;
    uint32_t     rto_due_ms;
    uint16_t     sent_path_idx;
    uint32_t     sent_path_gen;
    cnet_blk    *retx_blk;      /* encoded CALL payload kept for failover retransmit */
    cnet_call_cb cb;
    void        *user;
} cnet_call_out;

typedef struct cnet_call_in {
    bool     used;
    bool     blocking;
    bool     mutating;
    bool     ack_sent;
    uint32_t call_id;
    uint32_t start_ms;
    uint32_t deadline_abs_ms;
    int16_t  reply_path_idx;
    uint32_t reply_path_gen;
} cnet_call_in;

typedef struct cnet_reply_slot {
    bool        used;
    bool        in_flight;
    uint32_t    call_id;
    uint32_t    done_ms;
    cnet_status status;
    uint8_t     inline_len;
    bool        result_truncated;
    uint8_t     inline_res[32];
} cnet_reply_slot;

typedef struct cnet_last_mut {
    bool     used;
    uint16_t aid;
    uint16_t inst;
    uint32_t call_id;
} cnet_last_mut;

typedef struct cnet_sent_inst {
    uint16_t id;
    uint32_t abil_mask;
} cnet_sent_inst;

#define CNET_TX_LANE_RT   0u
#define CNET_TX_LANE_REL  1u
#define CNET_TX_LANE_BULK 2u
#define CNET_TX_LANE_EVT  3u
#define CNET_TX_NUM_LANES 4u

#define CNET_SREL_CH_REL  0u
#define CNET_SREL_CH_BULK 1u

#ifdef CNET_PROFILE_LITE
#  define CNET_TXQ_CAP 4u
#else
#  define CNET_TXQ_CAP 16u
#endif

typedef struct cnet_srel_slot {
    uint32_t  sseq;
    uint16_t  sent_path_idx;
    uint32_t  sent_path_gen;
    uint32_t  last_send_ms;
    uint32_t  rto_due_ms;
    uint8_t   qos;
    cnet_blk *blk;              /* full CNET_T_SREL payload: [sseq:4][inner_type:1][inner...] */
} cnet_srel_slot;

typedef struct cnet_tx_item {
    uint8_t   type;
    uint8_t   qos;
    bool      srel;             /* true => blk holds [0,0,0,0][inner_type][inner...], path_pin is hint only */
    int16_t   path_pin;         /* -1 = lane-selected path; >= 0 = pinned (or hint if srel) path index */
    uint32_t  path_pin_gen;
    uint32_t  call_id;
    uint16_t  out_call_slot;    /* 0xFFFF = not tied to out_calls */
    cnet_blk *blk;
} cnet_tx_item;

typedef struct cnet_tx_lane {
    cnet_tx_item items[CNET_TXQ_CAP];
    uint8_t      head;
    uint8_t      tail;
    uint8_t      len;
} cnet_tx_lane;

typedef struct cnet_path {
    cnet_pstate state;
    uint16_t    index;
    uint32_t    gen;
    int16_t     session_idx;    /* -1 if unattached */
    int16_t     cand_idx;       /* -1 if inbound unknown */
    cnet_link  *link;
    void       *conn;
    bool        initiator;
    uint16_t    path_sid;
    uint16_t    path_max_frame;
    bool        enc;
    uint8_t     k_tx[CNET_AEAD_KEY_LEN], k_rx[CNET_AEAD_KEY_LEN];
    uint8_t     iv_tx[CNET_AEAD_IV_LEN], iv_rx[CNET_AEAD_IV_LEN];
    uint64_t    ctr_tx, ctr_rx;
    uint64_t    rx_replay_hi;
    uint64_t    rx_replay_mask;
    uint8_t     auth_fail_cnt;

    /* PATH_BIND state */
    uint32_t    bind_seq;
    uint8_t     bind_nonce_i[CNET_NONCE_LEN];
    uint8_t     bind_req_raw[128];
    uint16_t    bind_req_len;
    uint8_t     bind_ok_cache[128];
    uint16_t    bind_ok_len;
    bool        bind_confirmed;
    uint32_t    bind_due_ms;

    /* liveness & health */
    uint32_t    deadline_ms;
    uint32_t    last_rx_ms;
    uint32_t    last_ping_ms;
    uint32_t    ping_sent_ms;
    uint32_t    standby_probe_ms;
    uint8_t     missed_pongs;
    uint32_t    ping_token;
    uint32_t    ping_tx_seq[2];
    uint32_t    peer_rx_high_seq;
    uint8_t     stalled_probes;
    uint32_t    stable_since_ms;
    uint8_t     health;
    uint16_t    reliability;
    bool        rtt_inited;
    int32_t     srtt8;
    int32_t     rttvar4;

    /* reassembly buffer borrowed from cnet_pool */
    cnet_blk   *rx_blk;
    cnet_rx     rx;
} cnet_path;

typedef struct cnet_session {
    /* identity of the slot */
    cnet_sstate    state;
    uint16_t       index;
    uint32_t       gen;
    uint32_t       session_epoch;
    bool           initiator;
    uint32_t       hs_deadline_ms;
    int16_t        active_path_idx;
    cnet_sel       sel;

    /* peer identity (from HELLO / HELLO_R) */
    uint8_t        peer_id[CNET_NODE_ID_LEN];
    char           peer_name[CNET_NAME_MAX + 1];
    uint8_t        peer_profile;
    uint16_t       peer_max_frame;
    uint32_t       peer_features;
    uint8_t        peer_hash[CNET_HASH_LEN];
    uint8_t        peer_auth_modes;
    uint8_t        nonce_local[CNET_NONCE_LEN];
    uint8_t        nonce_peer[CNET_NONCE_LEN];
    bool           peer_cache_hit;

    /* session-level crypto (master secret for PATH_BIND) */
    uint8_t        auth_mode;
    uint8_t        trust;
    uint8_t        master_secret[32];
    uint8_t        k_bind[32];
    uint32_t       bind_seq_tx;
    uint32_t       bind_seq_rx;

    /* path control */
    uint32_t       ctrl_seq_tx;
    uint32_t       ctrl_seq_rx;
    uint32_t       ctrl_pending_seq;
    uint16_t       ctrl_pending_sid;
    uint32_t       ctrl_due_ms;
    bool           ctrl_pending;

    /* safety vs session liveness timers */
    uint32_t       last_auth_rx_ms;
    uint32_t       hold_deadline_ms;
    uint32_t       session_deadline_ms;
    uint32_t       hold_gen;
    uint32_t       peer_hold_gen;
    bool           hold_released;
    bool           peer_hold_gen_set;

    /* handshake progress */
    uint8_t        own_chunks_total;
    uint8_t        peer_chunks_seen, peer_chunks_total;
    bool           rx_offer_done, tx_offer_acked, sent_ready, got_ready;

    /* what we export to this peer */
    uint32_t       exported_mask;
    uint32_t       ro_mask;
    uint8_t        own_hash[CNET_HASH_LEN];
    uint8_t        adv_hash[CNET_HASH_LEN];
    cnet_sent_inst sent_insts[CNET_MAX_LOCAL_INSTANCES];
    uint8_t        n_sent_insts;
    uint32_t       sent_abil_ver;

    /* what the peer exports to us */
    cnet_peer_abil peer_abil[CNET_MAX_PEER_ABILITIES];
    uint8_t        n_peer_abil;
    cnet_peer_inst peer_inst[CNET_MAX_PEER_INSTANCES];
    uint8_t        n_peer_inst;
#if CNET_KEEP_PEER_DESC
    uint8_t       *peer_desc;
    size_t         peer_desc_len;
#endif

    /* calls & exactly-once window */
    cnet_call_out   out_calls[CNET_MAX_CALLS];
    cnet_call_in    in_calls[CNET_MAX_CALLS];
    cnet_reply_slot reply_slots[CNET_DEDUP_SLOTS];
    cnet_callwin    cw;
    cnet_last_mut   last_mut[CNET_MAX_LAST_MUT];
    uint32_t        next_call_id;

    /* session TX lanes (unsealed) */
    cnet_tx_lane    lanes[CNET_TX_NUM_LANES];
    uint8_t         lane1_burst;
    uint32_t        missed_events;

    /* session-level reliable replay rings (non-CALL REL & BULK) */
    cnet_srel_slot  srel_tx[CNET_SREL_NUM_CH][CNET_SREL_WIN];
    uint8_t         srel_tx_head[CNET_SREL_NUM_CH];
    uint8_t         srel_tx_cnt[CNET_SREL_NUM_CH];
    uint32_t        srel_tx_next[CNET_SREL_NUM_CH];
    uint32_t        srel_rx_next[CNET_SREL_NUM_CH];
    bool            srel_sack_dirty[CNET_SREL_NUM_CH];
    int16_t         srel_last_path_idx[CNET_SREL_NUM_CH];
    uint32_t        srel_last_path_gen[CNET_SREL_NUM_CH];

    /* duplicate node_id detection */
    uint32_t        dup_epoch_times[3];
    uint8_t         dup_epoch_cnt;
} cnet_session;

/* ---- path helpers ---- */
cnet_path    *cnet_path_alloc(cnet_core *c);
void          cnet_path_free(cnet_core *c, cnet_path *p);
cnet_path    *cnet_path_by_conn(cnet_core *c, cnet_link *l, void *conn);
cnet_path    *cnet_path_by_sid(cnet_core *c, const cnet_session *s, uint16_t sid);
cnet_path    *cnet_sess_active_path(cnet_core *c, const cnet_session *s);
const cnet_link *cnet_sess_active_link(cnet_core *c, const cnet_session *s);
uint16_t      cnet_sess_path_max_frame(const cnet_core *c, const cnet_session *s, const cnet_path *p);
void          cnet_path_close(cnet_core *c, cnet_path *p, cnet_status reason, bool notify_peer);
bool          cnet_sess_is_owner(const cnet_core *c, const cnet_session *s);
uint16_t      cnet_alloc_path_sid(const cnet_core *c, const cnet_session *s);

/* ---- session lifecycle ---- */
cnet_session *cnet_sess_alloc(cnet_core *c);
cnet_status   cnet_sess_open(cnet_core *c, cnet_link *link, void *conn, bool initiator, const cnet_addr *remote);
void          cnet_path_on_bytes(cnet_core *c, cnet_path *p, const uint8_t *d, size_t n);
void          cnet_sess_close(cnet_core *c, cnet_session *s, cnet_status reason, bool notify_peer);
void          cnet_sess_release_holds(cnet_core *c, cnet_session *s);
void          cnet_sess_tick(cnet_core *c, cnet_session *s, uint32_t now_ms);
cnet_session *cnet_sess_find_by_name(cnet_core *c, const char *peer_name);
cnet_session *cnet_sess_find_by_id(cnet_core *c, const uint8_t peer_id[CNET_NODE_ID_LEN]);
void          cnet_sess_attach_path(cnet_core *c, cnet_session *s, cnet_path *p, bool make_active);
void          cnet_sess_reconcile_paths(cnet_core *c, cnet_session *s, uint32_t now_ms);
cnet_path    *cnet_sess_select_lane_path(cnet_core *c, const cnet_session *s, uint8_t lane);
bool          cnet_sess_path_carries_traffic(cnet_core *c, const cnet_session *s, const cnet_path *p);
void          cnet_sess_replay_srel(cnet_core *c, cnet_session *s, uint8_t ch, uint32_t now_ms, bool force_all);
void          cnet_sess_flush_tx(cnet_core *c, cnet_session *s);

/* ---- framing ---- */
cnet_status   cnet_path_send_raw(cnet_core *c, cnet_path *p, uint8_t type, uint8_t qos,
                                 const uint8_t *payload, size_t len);
cnet_status   cnet_sess_send(cnet_core *c, cnet_session *s, uint8_t type, uint8_t qos,
                             const uint8_t *payload, size_t len);
cnet_status   cnet_sess_send_on(cnet_core *c, cnet_session *s, cnet_path *pin,
                                uint8_t type, uint8_t qos, const uint8_t *payload, size_t len);
cnet_status   cnet_sess_send_call(cnet_core *c, cnet_session *s, cnet_path *pin, uint8_t qos,
                                  uint32_t call_id, uint16_t out_call_slot,
                                  const uint8_t *payload, size_t len);

/* ---- handshake & PATH_BIND (cnet_hs.c) ---- */
cnet_status   cnet_hs_send_hello(cnet_core *c, cnet_session *s, cnet_path *p);
cnet_status   cnet_hs_send_path_bind(cnet_core *c, cnet_session *s, cnet_path *p);
cnet_status   cnet_hs_on_path_bind(cnet_core *c, cnet_path *p, const uint8_t *payload, size_t len);
cnet_status   cnet_hs_on_path_bind_ok(cnet_core *c, cnet_session *s, cnet_path *p,
                                      const uint8_t *payload, size_t len);
cnet_status   cnet_hs_on_path_bind_reject(cnet_core *c, cnet_path *p, const uint8_t *payload, size_t len);
cnet_status   cnet_hs_on_frame(cnet_core *c, cnet_session *s, cnet_path *p,
                               const cnet_hdr *h, const uint8_t *payload, size_t len);
void          cnet_hs_compute_mac(const cnet_session *s, const uint8_t *psk, size_t psk_len, bool for_initiator,
                                  const uint8_t self_id[CNET_NODE_ID_LEN], uint8_t out[CNET_MAC_LEN]);
cnet_status   cnet_hs_derive_keys(cnet_session *s, cnet_path *p, const uint8_t *psk, size_t psk_len);
cnet_status   cnet_path_derive_keys(cnet_path *p, const uint8_t master_secret[32],
                                    const uint8_t nonce_i[CNET_NONCE_LEN],
                                    const uint8_t nonce_r[CNET_NONCE_LEN]);
cnet_status   cnet_hs_send_offer(cnet_core *c, cnet_session *s);
void          cnet_hs_maybe_ready(cnet_core *c, cnet_session *s);

/* ---- peer table helpers ---- */
const cnet_peer_abil *cnet_peer_find_ability(const cnet_session *s, const char *name);
const cnet_peer_op   *cnet_peer_find_op(const cnet_peer_abil *a, const char *op_name);
const cnet_peer_inst *cnet_peer_find_instance(const cnet_session *s, uint16_t inst_id);
bool                  cnet_peer_inst_has_ability(const cnet_peer_inst *inst, uint16_t aid);

#endif /* CNET_SESSION_H */
