#include "cnet/cnet_core.h"
#include "cnet/cnet_crypto.h"
#include "cnet_internal.h"

#include <stdlib.h>
#include <string.h>

static void zero_vol(void *p, size_t n)
{
    volatile uint8_t *vp = (volatile uint8_t *)p;
    for (size_t i = 0u; i < n; i++) {
        vp[i] = 0u;
    }
}

static void build_nonce(const uint8_t iv[CNET_AEAD_IV_LEN], uint64_t ctr, uint8_t nonce[CNET_AEAD_NONCE_LEN])
{
    memcpy(nonce, iv, CNET_AEAD_IV_LEN);
    nonce[4] = (uint8_t)(ctr >> 56);
    nonce[5] = (uint8_t)(ctr >> 48);
    nonce[6] = (uint8_t)(ctr >> 40);
    nonce[7] = (uint8_t)(ctr >> 32);
    nonce[8] = (uint8_t)(ctr >> 24);
    nonce[9] = (uint8_t)(ctr >> 16);
    nonce[10] = (uint8_t)(ctr >> 8);
    nonce[11] = (uint8_t)ctr;
}

static void send_best_effort_error(cnet_core *c, cnet_session *s, cnet_status code)
{
    uint8_t payload[64];
    cbor_w w;
    cbor_w_init(&w, payload, sizeof(payload));
    cnet_status wcode = cnet_status_to_wire(code);
    if (cnet_wire_enc_error(&w, wcode, cnet_status_str(code)) == CNET_OK) {
        (void)cnet_sess_send(c, s, CNET_T_ERROR, CNET_QOS(CNET_QOS_REL, 0u), payload, cbor_w_len(&w));
    }
}

cnet_session *cnet_sess_alloc(cnet_core *c)
{
    if (!c) {
        return NULL;
    }
    for (size_t i = 0u; i < CNET_MAX_SESSIONS; i++) {
        cnet_session *s = &c->sessions[i];
        if (s->state == CNET_SS_FREE) {
            uint32_t gen = s->gen;
            memset(s, 0, sizeof(*s));
            s->index = (uint16_t)i;
            s->gen = gen;
            s->next_call_id = 1u;
            cnet_rx_init(&s->rx, s->rx_buf, sizeof(s->rx_buf));
            return s;
        }
    }
    return NULL;
}

cnet_status cnet_sess_open(cnet_core *c, cnet_link *link, void *conn, bool initiator, const cnet_addr *remote)
{
    if (!c || !link || !conn) {
        return CNET_E_INVAL;
    }
    cnet_session *s = cnet_sess_alloc(c);
    if (!s) {
        if (link->ops && link->ops->disconnect) {
            link->ops->disconnect(conn);
        }
        return CNET_E_FULL;
    }

    s->link = link;
    s->conn = conn;
    s->initiator = initiator;
    if (remote && remote->has_node_id) {
        memcpy(s->peer_id, remote->node_id, CNET_NODE_ID_LEN);
    }

    uint32_t now = cnet_pal_now_ms();
    s->last_rx_ms = now;
    s->last_tx_ms = now;
    uint32_t hs_to = c->cfg.handshake_timeout_ms ? c->cfg.handshake_timeout_ms : CNET_HANDSHAKE_TIMEOUT_MS;
    s->hs_deadline_ms = now + hs_to;

    /* Associate with matching known peer entry if any */
    if (remote) {
        for (size_t i = 0u; i < CNET_MAX_KNOWN_PEERS; i++) {
            cnet_known_peer *kp = &c->known[i];
            if (kp->used && kp->link == link &&
                ((remote->has_node_id && kp->addr.has_node_id &&
                  memcmp(kp->addr.node_id, remote->node_id, CNET_NODE_ID_LEN) == 0) ||
                 (kp->addr.kind == remote->kind && kp->addr.len == remote->len &&
                  memcmp(kp->addr.bytes, remote->bytes, remote->len) == 0))) {
                kp->session = (int16_t)s->index;
                break;
            }
        }
    }

    if (initiator) {
        s->state = CNET_SS_I_WAIT_HELLO_R;
        cnet_status st = cnet_hs_send_hello(c, s);
        if (st != CNET_OK) {
            cnet_sess_close(c, s, st, false);
            return st;
        }
    } else {
        s->state = CNET_SS_R_WAIT_HELLO;
    }
    return CNET_OK;
}

cnet_status cnet_sess_send(cnet_core *c, cnet_session *s, uint8_t type, uint8_t qos,
                           const uint8_t *payload, size_t len)
{
    if (!c || !s || s->state == CNET_SS_FREE || s->state == CNET_SS_CLOSING ||
        !s->link || !s->link->ops || !s->link->ops->send) {
        return CNET_E_STATE;
    }
    if ((len > 0u && !payload) || len > CNET_MAX_PAYLOAD) {
        return CNET_E_OVERFLOW;
    }
    size_t wire_len = (size_t)CNET_HDR_SIZE + len + (s->enc ? (size_t)CNET_TAG_SIZE : 0u);
    if (wire_len > sizeof(s->tx_buf)) {
        return CNET_E_OVERFLOW;
    }
    if (s->peer_max_frame != 0u && wire_len > s->peer_max_frame) {
        return CNET_E_OVERFLOW;
    }

    cnet_hdr h;
    h.ver = CNET_WIRE_VERSION;
    h.type = type;
    h.flags = s->enc ? CNET_FLAG_ENC : 0u;
    h.qos = qos;
    h.sid = (type == CNET_T_HELLO || type == CNET_T_HELLO_R) ? 0u : s->sid;
    h.seq = (uint16_t)(s->ctr_tx & 0xFFFFu);
    h.len = (uint16_t)len;
    if (!cnet_hdr_encode(&h, s->tx_buf)) {
        return CNET_E_INVAL;
    }

    if (s->enc) {
        uint8_t nonce[CNET_AEAD_NONCE_LEN];
        build_nonce(s->iv_tx, s->ctr_tx, nonce);
        cnet_status ast = cnet_aead_seal(s->k_tx, nonce, s->tx_buf, CNET_HDR_SIZE,
                                         payload, len, s->tx_buf + CNET_HDR_SIZE);
        zero_vol(nonce, sizeof(nonce));
        if (ast != CNET_OK) {
            return ast;
        }
    } else if (len > 0u) {
        memcpy(s->tx_buf + CNET_HDR_SIZE, payload, len);
    }

    cnet_status st = s->link->ops->send(s->conn, s->tx_buf, wire_len);
    if (st == CNET_OK) {
        s->ctr_tx++;
        s->last_tx_ms = cnet_pal_now_ms();
    }
    return st;
}

static cnet_status handle_ready_frame(cnet_core *c, cnet_session *s, const cnet_hdr *h,
                                      const uint8_t *payload, size_t len)
{
    cbor_r r;
    cbor_r_init(&r, payload, len);

    switch (h->type) {
    case CNET_T_CALL: {
        cnet_msg_call mc;
        cnet_status st = cnet_wire_dec_call(&r, &mc);
        if (st != CNET_OK) {
            return st;
        }
        cnet_dispatch_call(c, s, &mc);
        return CNET_OK;
    }
    case CNET_T_REPLY: {
        cnet_msg_reply mr;
        cnet_status st = cnet_wire_dec_reply(&r, &mr);
        if (st != CNET_OK) {
            return st;
        }
        cnet_dispatch_reply(c, s, &mr);
        return CNET_OK;
    }
    case CNET_T_EVENT: {
        cnet_msg_event me;
        cnet_status st = cnet_wire_dec_event(&r, &me);
        if (st != CNET_OK) {
            return st;
        }
        cnet_dispatch_event(c, s, &me);
        return CNET_OK;
    }
    case CNET_T_CANCEL: {
        uint32_t cid = 0u;
        cnet_status st = cnet_wire_dec_u32(&r, &cid);
        if (st != CNET_OK) {
            return st;
        }
        cnet_dispatch_cancel(c, s, cid);
        return CNET_OK;
    }
    case CNET_T_OFFER_ACK: {
        uint8_t hash[CNET_HASH_LEN];
        cnet_status ack_st = 0;
        return cnet_wire_dec_offer_ack(&r, hash, &ack_st);
    }
    case CNET_T_UPDATE:
        return cnet_hs_on_update(c, s, &r);
    default:
        return CNET_E_PROTO;
    }
}

void cnet_sess_on_bytes(cnet_core *c, cnet_session *s, const uint8_t *d, size_t n)
{
    if (!c || !s || (!d && n > 0u)) {
        return;
    }
    uint32_t guard_gen = s->gen;

    while (n > 0u && s->state != CNET_SS_FREE && s->state != CNET_SS_CLOSING && s->gen == guard_gen) {
        cnet_rx_result res = cnet_rx_feed(&s->rx, &d, &n);
        if (res == CNET_RX_MORE) {
            break;
        }
        if (res == CNET_RX_ERROR) {
            cnet_status dec_st = CNET_E_PROTO;
            if (s->rx.have >= CNET_HDR_SIZE) {
                cnet_hdr tmp;
                dec_st = cnet_hdr_decode(s->rx.buf, &tmp);
                if (dec_st == CNET_OK) {
                    dec_st = CNET_E_PROTO;
                }
            }
            send_best_effort_error(c, s, dec_st);
            cnet_sess_close(c, s, dec_st, false);
            return;
        }

        cnet_hdr h = s->rx.hdr;
        size_t wire_len = cnet_frame_wire_len(&h);
        if (wire_len > c->max_frame) {
            send_best_effort_error(c, s, CNET_E_PROTO);
            cnet_sess_close(c, s, CNET_E_PROTO, false);
            return;
        }

        /* Check sid */
        if (h.type == CNET_T_HELLO || h.type == CNET_T_HELLO_R) {
            if (h.sid != 0u) {
                send_best_effort_error(c, s, CNET_E_PROTO);
                cnet_sess_close(c, s, CNET_E_PROTO, false);
                return;
            }
        } else if (s->sid == 0u && (h.type == CNET_T_ERROR || h.type == CNET_T_CLOSE)) {
            if (h.sid != 0u) {
                send_best_effort_error(c, s, CNET_E_PROTO);
                cnet_sess_close(c, s, CNET_E_PROTO, false);
                return;
            }
        } else {
            if (s->sid == 0u || h.sid != s->sid) {
                send_best_effort_error(c, s, CNET_E_PROTO);
                cnet_sess_close(c, s, CNET_E_PROTO, false);
                return;
            }
        }

        /* Check seq */
        if (h.seq != (uint16_t)(s->ctr_rx & 0xFFFFu)) {
            send_best_effort_error(c, s, CNET_E_PROTO);
            cnet_sess_close(c, s, CNET_E_PROTO, false);
            return;
        }

        /* Check ENC flag vs state/auth mode */
        bool has_enc = (h.flags & CNET_FLAG_ENC) != 0u;
        bool keys_exist = (s->state == CNET_SS_OFFERING || s->state == CNET_SS_READY);
        if (!keys_exist) {
            if (has_enc) {
                send_best_effort_error(c, s, CNET_E_PROTO);
                cnet_sess_close(c, s, CNET_E_PROTO, false);
                return;
            }
        } else {
            bool expect_enc = (s->auth_mode == CNET_AUTH_PSK);
            if (has_enc != expect_enc) {
                send_best_effort_error(c, s, CNET_E_PROTO);
                cnet_sess_close(c, s, CNET_E_PROTO, false);
                return;
            }
        }

        uint8_t *payload = s->rx.buf + CNET_HDR_SIZE;
        if (has_enc) {
            uint8_t nonce[CNET_AEAD_NONCE_LEN];
            build_nonce(s->iv_rx, s->ctr_rx, nonce);
            cnet_status ast = cnet_aead_open(s->k_rx, nonce, s->rx.buf, CNET_HDR_SIZE,
                                             payload, (size_t)h.len + CNET_TAG_SIZE, payload);
            zero_vol(nonce, sizeof(nonce));
            if (ast != CNET_OK) {
                send_best_effort_error(c, s, CNET_E_AUTH);
                cnet_sess_close(c, s, CNET_E_AUTH, false);
                return;
            }
        }

        s->ctr_rx++;
        s->last_rx_ms = cnet_pal_now_ms();
        s->missed_pongs = 0u;
        s->ping_token = 0u;

        cnet_status hst = CNET_OK;
        if (h.type == CNET_T_CLOSE) {
            cbor_r r;
            cbor_r_init(&r, payload, h.len);
            cnet_status reason = CNET_E_PEERLOST;
            if (cnet_wire_dec_close(&r, &reason) != CNET_OK) {
                reason = CNET_E_PROTO;
            }
            cnet_sess_close(c, s, reason, false);
            return;
        } else if (h.type == CNET_T_ERROR) {
            cbor_r r;
            cbor_r_init(&r, payload, h.len);
            cnet_status code = CNET_E_PROTO;
            char text[33] = {0};
            (void)cnet_wire_dec_error(&r, &code, text);
            CNET_LOGW("sess", "session %u peer error %s: %s",
                      (unsigned)s->index, cnet_status_str(code), text);
            cnet_sess_close(c, s, code, false);
            return;
        } else if (h.type == CNET_T_PING) {
            if (s->state != CNET_SS_OFFERING && s->state != CNET_SS_READY) {
                hst = CNET_E_PROTO;
            } else {
                cbor_r r;
                cbor_r_init(&r, payload, h.len);
                uint32_t tok = 0u;
                hst = cnet_wire_dec_u32(&r, &tok);
                if (hst == CNET_OK) {
                    uint8_t pbuf[16];
                    cbor_w pw;
                    cbor_w_init(&pw, pbuf, sizeof(pbuf));
                    if (cnet_wire_enc_u32(&pw, tok) == CNET_OK) {
                        (void)cnet_sess_send(c, s, CNET_T_PONG, CNET_QOS(CNET_QOS_REL, 0u),
                                             pbuf, cbor_w_len(&pw));
                    }
                }
            }
        } else if (h.type == CNET_T_PONG) {
            if (s->state != CNET_SS_OFFERING && s->state != CNET_SS_READY) {
                hst = CNET_E_PROTO;
            } else {
                cbor_r r;
                cbor_r_init(&r, payload, h.len);
                uint32_t tok = 0u;
                hst = cnet_wire_dec_u32(&r, &tok);
            }
        } else if (s->state != CNET_SS_READY) {
            hst = cnet_hs_on_frame(c, s, &h, payload, h.len);
        } else {
            hst = handle_ready_frame(c, s, &h, payload, h.len);
        }

        if (s->state == CNET_SS_FREE || s->state == CNET_SS_CLOSING || s->gen != guard_gen) {
            return;
        }
        if (hst != CNET_OK) {
            send_best_effort_error(c, s, hst);
            cnet_sess_close(c, s, hst, false);
            return;
        }

        cnet_rx_reset(&s->rx);
    }
}

void cnet_sess_close(cnet_core *c, cnet_session *s, cnet_status reason, bool notify_peer)
{
    if (!c || !s || s->state == CNET_SS_FREE || s->state == CNET_SS_CLOSING) {
        return;
    }

    cnet_sstate prev_state = s->state;
    if (notify_peer && s->link && s->conn) {
        uint8_t cbuf[16];
        cbor_w cw;
        cbor_w_init(&cw, cbuf, sizeof(cbuf));
        if (cnet_wire_enc_close(&cw, cnet_status_to_wire(reason)) == CNET_OK) {
            (void)cnet_sess_send(c, s, CNET_T_CLOSE, CNET_QOS(CNET_QOS_REL, 0u), cbuf, cbor_w_len(&cw));
        }
    }

    s->state = CNET_SS_CLOSING;

    cnet_dispatch_fail_all(c, s, CNET_E_PEERLOST);
    for (size_t i = 0u; i < CNET_MAX_CALLS; i++) {
        s->in_calls[i].used = false;
    }

    if (prev_state == CNET_SS_OFFERING || prev_state == CNET_SS_READY) {
        cnet_plugins_notify_peer_lost(c, s->index, s->peer_name);
    }

    if (s->link && s->link->ops && s->link->ops->disconnect && s->conn) {
        s->link->ops->disconnect(s->conn);
    }

    for (size_t i = 0u; i < CNET_MAX_KNOWN_PEERS; i++) {
        cnet_known_peer *kp = &c->known[i];
        if (kp->used && kp->session == (int16_t)s->index) {
            kp->session = -1;
            if (kp->backoff_ms > 0u) {
                kp->next_try_ms = cnet_pal_now_ms() + kp->backoff_ms;
            }
        }
    }

#if CNET_KEEP_PEER_DESC
    if (s->peer_desc) {
        free(s->peer_desc);
        s->peer_desc = NULL;
        s->peer_desc_len = 0u;
    }
#endif

    zero_vol(s->k_tx, sizeof(s->k_tx));
    zero_vol(s->k_rx, sizeof(s->k_rx));
    zero_vol(s->iv_tx, sizeof(s->iv_tx));
    zero_vol(s->iv_rx, sizeof(s->iv_rx));
    zero_vol(s->nonce_local, sizeof(s->nonce_local));
    zero_vol(s->nonce_peer, sizeof(s->nonce_peer));

    uint16_t idx = s->index;
    uint32_t next_gen = s->gen + 1u;
    memset(s, 0, sizeof(*s));
    s->index = idx;
    s->gen = next_gen;
    s->state = CNET_SS_FREE;
}

void cnet_sess_tick(cnet_core *c, cnet_session *s, uint32_t now_ms)
{
    if (!c || !s || s->state == CNET_SS_FREE || s->state == CNET_SS_CLOSING) {
        return;
    }

    if (s->state != CNET_SS_READY) {
        if ((int32_t)(now_ms - s->hs_deadline_ms) >= 0) {
            send_best_effort_error(c, s, CNET_E_TIMEOUT);
            cnet_sess_close(c, s, CNET_E_TIMEOUT, false);
            return;
        }
    }

    if (s->state == CNET_SS_OFFERING || s->state == CNET_SS_READY) {
        uint32_t ka = c->cfg.keepalive_ms ? c->cfg.keepalive_ms : CNET_KEEPALIVE_MS;
        uint32_t idle = now_ms - s->last_rx_ms;

        if (s->ping_token == 0u) {
            if (idle >= ka) {
                s->ping_token = 1u;
                uint8_t pbuf[16];
                cbor_w pw;
                cbor_w_init(&pw, pbuf, sizeof(pbuf));
                if (cnet_wire_enc_u32(&pw, s->ping_token) == CNET_OK) {
                    (void)cnet_sess_send(c, s, CNET_T_PING, CNET_QOS(CNET_QOS_REL, 0u),
                                         pbuf, cbor_w_len(&pw));
                }
            }
        } else {
            uint32_t next_thresh = ka * (uint32_t)(s->missed_pongs + 2u);
            if (idle >= next_thresh) {
                s->missed_pongs++;
                if (s->missed_pongs >= CNET_MISSED_PONGS_MAX) {
                    cnet_sess_close(c, s, CNET_E_PEERLOST, false);
                    return;
                }
                s->ping_token++;
                uint8_t pbuf[16];
                cbor_w pw;
                cbor_w_init(&pw, pbuf, sizeof(pbuf));
                if (cnet_wire_enc_u32(&pw, s->ping_token) == CNET_OK) {
                    (void)cnet_sess_send(c, s, CNET_T_PING, CNET_QOS(CNET_QOS_REL, 0u),
                                         pbuf, cbor_w_len(&pw));
                }
            }
        }
    }

    if (s->state == CNET_SS_READY) {
        uint32_t guard_gen = s->gen;
        for (size_t i = 0u; i < CNET_MAX_CALLS; i++) {
            if (s->state != CNET_SS_READY || s->gen != guard_gen) {
                break;
            }
            if (s->out_calls[i].used && (int32_t)(now_ms - s->out_calls[i].deadline_abs_ms) >= 0) {
                cnet_call_cb cb = s->out_calls[i].cb;
                void *user = s->out_calls[i].user;
                s->out_calls[i].used = false;
                if (cb) {
                    cb(user, CNET_E_TIMEOUT, NULL, 0u);
                }
            }
        }
    }
}

cnet_session *cnet_sess_find_by_name(cnet_core *c, const char *peer_name)
{
    if (!c || !peer_name) {
        return NULL;
    }
    for (size_t i = 0u; i < CNET_MAX_SESSIONS; i++) {
        cnet_session *s = &c->sessions[i];
        if (s->state == CNET_SS_READY && strcmp(s->peer_name, peer_name) == 0) {
            return s;
        }
    }
    return NULL;
}

const cnet_peer_abil *cnet_peer_find_ability(const cnet_session *s, const char *name)
{
    if (!s || !name) {
        return NULL;
    }
    for (uint8_t i = 0u; i < s->n_peer_abil; i++) {
        if (strcmp(s->peer_abil[i].name, name) == 0) {
            return &s->peer_abil[i];
        }
    }
    return NULL;
}

const cnet_peer_op *cnet_peer_find_op(const cnet_peer_abil *a, const char *op_name)
{
    if (!a || !op_name) {
        return NULL;
    }
    for (uint8_t i = 0u; i < a->n_ops; i++) {
        if (strcmp(a->ops[i].name, op_name) == 0) {
            return &a->ops[i];
        }
    }
    return NULL;
}

const cnet_peer_inst *cnet_peer_find_instance(const cnet_session *s, uint16_t inst_id)
{
    if (!s) {
        return NULL;
    }
    for (uint8_t i = 0u; i < s->n_peer_inst; i++) {
        if (s->peer_inst[i].id == inst_id) {
            return &s->peer_inst[i];
        }
    }
    return NULL;
}

bool cnet_peer_inst_has_ability(const cnet_peer_inst *inst, uint16_t aid)
{
    if (!inst) {
        return false;
    }
    if (aid == 0u) {
        return inst->id == 0u;
    }
    for (uint8_t i = 0u; i < inst->n_aids; i++) {
        if (inst->aids[i] == aid) {
            return true;
        }
    }
    return false;
}
