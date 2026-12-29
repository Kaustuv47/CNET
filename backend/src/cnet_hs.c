#include "cnet/cnet_core.h"
#include "cnet/cnet_crypto.h"
#include "cnet_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef CNET_PROFILE_FULL
#  include <sys/stat.h>
#endif

static void zero_vol(void *p, size_t n)
{
    volatile uint8_t *vp = (volatile uint8_t *)p;
    for (size_t i = 0u; i < n; i++) {
        vp[i] = 0u;
    }
}

static uint32_t local_features(void)
{
    return CNET_FEAT_ENC | CNET_FEAT_UPDATE | CNET_FEAT_EVENTS;
}

static void compute_advisory_hash(const cnet_core *c, uint8_t out[CNET_HASH_LEN])
{
    uint32_t ro = 0u;
    uint8_t trust = (c->cfg.auth_mode == CNET_AUTH_NONE) ? 0u : 1u;
    uint32_t mask = cnet_export_compute_mask(&c->abil, c->cfg.export_rules, c->cfg.n_export_rules,
                                             NULL, trust, c->cfg.dev_export_all, &ro);
    if (cnet_abil_compute_hash(&c->abil, mask, out) != CNET_OK) {
        memset(out, 0, CNET_HASH_LEN);
    }
}

static const uint8_t *session_initiator_id(const cnet_core *c, const cnet_session *s)
{
    return s->initiator ? c->node_id : s->peer_id;
}

static cnet_status handle_duplicate_handshake(cnet_core *c, cnet_session *s)
{
    for (size_t i = 0u; i < CNET_MAX_SESSIONS; i++) {
        cnet_session *other = &c->sessions[i];
        if (other == s || other->state == CNET_SS_FREE || other->state == CNET_SS_CLOSING) {
            continue;
        }
        if (other->state == CNET_SS_R_WAIT_HELLO) {
            continue;
        }
        if (memcmp(other->peer_id, s->peer_id, CNET_NODE_ID_LEN) != 0) {
            continue;
        }
        if (other->state == CNET_SS_READY || other->state == CNET_SS_GRACE) {
            /* With PSK, allow handshake to proceed and replace ONLY after MAC authenticates. */
            if ((c->cfg.auth_mode & CNET_AUTH_PSK) != 0u && (s->peer_auth_modes & CNET_AUTH_PSK) != 0u) {
                continue;
            }
            return CNET_E_BUSY;
        }
        const uint8_t *id_s = session_initiator_id(c, s);
        const uint8_t *id_o = session_initiator_id(c, other);
        if (memcmp(id_s, id_o, CNET_NODE_ID_LEN) < 0) {
            cnet_sess_close(c, other, CNET_E_BUSY, true);
        } else {
            return CNET_E_BUSY;
        }
    }
    return CNET_OK;
}

static cnet_status replace_authenticated_old_sessions(cnet_core *c, cnet_session *s)
{
    uint32_t now = cnet_pal_now_ms();
    for (size_t i = 0u; i < CNET_MAX_SESSIONS; i++) {
        cnet_session *other = &c->sessions[i];
        if (other == s || other->state == CNET_SS_FREE || other->state == CNET_SS_CLOSING) {
            continue;
        }
        if (memcmp(other->peer_id, s->peer_id, CNET_NODE_ID_LEN) != 0) {
            continue;
        }
        if (other->state == CNET_SS_READY || other->state == CNET_SS_GRACE) {
            if (other->state == CNET_SS_READY) {
                /* Duplicate node_id detection: 3 live replacements in 60 s -> E_DUP_ID */
                uint8_t recent = 0u;
                for (uint8_t k = 0u; k < other->dup_epoch_cnt && k < 3u; k++) {
                    if ((now - other->dup_epoch_times[k]) <= 60000u) {
                        recent++;
                    }
                }
                if (recent >= 3u) {
                    return CNET_E_DUP_ID;
                }
                memcpy(s->dup_epoch_times, other->dup_epoch_times, sizeof(s->dup_epoch_times));
                s->dup_epoch_cnt = other->dup_epoch_cnt;
                if (s->dup_epoch_cnt < 3u) {
                    s->dup_epoch_times[s->dup_epoch_cnt++] = now;
                } else {
                    s->dup_epoch_times[0] = s->dup_epoch_times[1];
                    s->dup_epoch_times[1] = s->dup_epoch_times[2];
                    s->dup_epoch_times[2] = now;
                }
            }

            /* Release holds and fail unreplied mutating calls with INDETERMINATE */
            cnet_sess_release_holds(c, other);
            cnet_dispatch_fail_all(c, other, CNET_E_INDETERMINATE);
            cnet_sess_close(c, other, CNET_E_PEERLOST, false);
        }
    }
    return CNET_OK;
}

static void peer_abil_upsert(cnet_session *s, const cnet_peer_abil *pa)
{
    for (uint8_t i = 0u; i < s->n_peer_abil; i++) {
        if (s->peer_abil[i].aid == pa->aid) {
            s->peer_abil[i] = *pa;
            return;
        }
    }
    if (s->n_peer_abil < CNET_MAX_PEER_ABILITIES) {
        s->peer_abil[s->n_peer_abil++] = *pa;
    }
}

static void peer_inst_upsert(cnet_session *s, const cnet_peer_inst *pi)
{
    for (uint8_t i = 0u; i < s->n_peer_inst; i++) {
        if (s->peer_inst[i].id == pi->id) {
            s->peer_inst[i] = *pi;
            return;
        }
    }
    if (s->n_peer_inst < CNET_MAX_PEER_INSTANCES) {
        s->peer_inst[s->n_peer_inst++] = *pi;
    }
}

static cnet_status decode_descriptors_into_session(cbor_r *r, size_t n_items, cnet_session *s,
                                                 uint16_t *added_aids, size_t *n_added_aids,
                                                 uint16_t *added_insts, size_t *n_added_insts)
{
    for (size_t i = 0u; i < n_items; i++) {
        cnet_peer_desc_item item;
        cnet_status st = cnet_peer_desc_decode(r, &item);
        if (st != CNET_OK) {
            return st;
        }
        if (item.kind == CNET_DESC_ABILITY) {
            peer_abil_upsert(s, &item.u.abil);
            if (added_aids && n_added_aids && *n_added_aids < CNET_MAX_PEER_ABILITIES) {
                added_aids[(*n_added_aids)++] = item.u.abil.aid;
            }
        } else if (item.kind == CNET_DESC_INSTANCE) {
            peer_inst_upsert(s, &item.u.inst);
            if (added_insts && n_added_insts && *n_added_insts < CNET_MAX_PEER_INSTANCES) {
                added_insts[(*n_added_insts)++] = item.u.inst.id;
            }
        } else {
            return CNET_E_PROTO;
        }
    }
    return CNET_OK;
}

#if CNET_KEEP_PEER_DESC
static void cache_path(const uint8_t hash[CNET_HASH_LEN], char *out, size_t cap, bool ensure_dir)
{
    const char *base = cnet_pal_data_dir();
    if (ensure_dir) {
        char pdir[576];
        snprintf(pdir, sizeof(pdir), "%s/peers", base);
        (void)mkdir(pdir, 0700);
    }
    char hex[17];
    for (size_t i = 0u; i < CNET_HASH_LEN; i++) {
        snprintf(hex + i * 2u, 3u, "%02x", (unsigned)hash[i]);
    }
    snprintf(out, cap, "%s/peers/%s.cbor", base, hex);
}

static bool cache_exists(const cnet_core *c, const uint8_t hash[CNET_HASH_LEN])
{
    if (c->profile != CNET_PROFILE_ID_FULL) {
        return false;
    }
    char path[600];
    cache_path(hash, path, sizeof(path), false);
    FILE *f = fopen(path, "rb");
    if (!f) {
        return false;
    }
    fclose(f);
    return true;
}

static void cache_store(const cnet_core *c, const uint8_t hash[CNET_HASH_LEN], const uint8_t *buf, size_t len)
{
    if (c->profile != CNET_PROFILE_ID_FULL) {
        return;
    }
    char path[600];
    cache_path(hash, path, sizeof(path), true);
    FILE *f = fopen(path, "wb");
    if (!f) {
        return;
    }
    if (len > 0u && buf) {
        (void)fwrite(buf, 1u, len, f);
    }
    fclose(f);
}

static cnet_status cache_load_into_session(const cnet_core *c, cnet_session *s, const uint8_t hash[CNET_HASH_LEN])
{
    if (c->profile != CNET_PROFILE_ID_FULL) {
        return CNET_E_PROTO;
    }
    char path[600];
    cache_path(hash, path, sizeof(path), false);
    FILE *f = fopen(path, "rb");
    if (!f) {
        return CNET_E_PROTO;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return CNET_E_PROTO;
    }
    long sz = ftell(f);
    if (sz < 0 || sz > 1024L * 1024L || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return CNET_E_PROTO;
    }
    size_t len = (size_t)sz;
    uint8_t *buf = NULL;
    if (len > 0u) {
        buf = (uint8_t *)malloc(len);
        if (!buf) {
            fclose(f);
            return CNET_E_NOMEM;
        }
        if (fread(buf, 1u, len, f) != len) {
            free(buf);
            fclose(f);
            return CNET_E_PROTO;
        }
    }
    fclose(f);

    if (s->peer_desc) {
        free(s->peer_desc);
        s->peer_desc = NULL;
        s->peer_desc_len = 0u;
    }
    s->n_peer_abil = 0u;
    s->n_peer_inst = 0u;

    cbor_r r;
    cbor_r_init(&r, buf, len);
    while (!cbor_r_at_end(&r)) {
        if (decode_descriptors_into_session(&r, 1u, s, NULL, NULL, NULL, NULL) != CNET_OK) {
            free(buf);
            return CNET_E_PROTO;
        }
    }

    s->peer_desc = buf;
    s->peer_desc_len = len;
    return CNET_OK;
}

static void append_peer_desc(cnet_session *s, const uint8_t *raw, size_t n)
{
    if (n == 0u || !raw) {
        return;
    }
    uint8_t *nb = (uint8_t *)realloc(s->peer_desc, s->peer_desc_len + n);
    if (!nb) {
        return;
    }
    memcpy(nb + s->peer_desc_len, raw, n);
    s->peer_desc = nb;
    s->peer_desc_len += n;
}
#endif

static uint8_t choose_auth_mode(uint8_t local_modes, uint8_t peer_modes)
{
    uint8_t common = (uint8_t)(local_modes & peer_modes);
    if ((common & CNET_AUTH_PSK) != 0u) {
        return CNET_AUTH_PSK;
    }
    if ((common & CNET_AUTH_NONE) != 0u) {
        return CNET_AUTH_NONE;
    }
    return 0u;
}

cnet_status cnet_hs_send_hello(cnet_core *c, cnet_session *s, cnet_path *p)
{
    if (!c || !s || !p) {
        return CNET_E_INVAL;
    }
    cnet_pal_random(s->nonce_local, CNET_NONCE_LEN);
    compute_advisory_hash(c, s->adv_hash);

    cnet_msg_hello m;
    memset(&m, 0, sizeof(m));
    m.proto_ver = CNET_PROTO_VERSION;
    memcpy(m.node_id, c->node_id, CNET_NODE_ID_LEN);
    memcpy(m.name, c->name, sizeof(m.name));
    m.profile = c->profile;
    m.max_frame = c->max_frame;
    m.features = local_features();
    memcpy(m.abil_hash, s->adv_hash, CNET_HASH_LEN);
    m.auth_modes = c->cfg.auth_mode;
    memcpy(m.nonce, s->nonce_local, CNET_NONCE_LEN);

    uint8_t payload[256];
    cbor_w w;
    cbor_w_init(&w, payload, sizeof(payload));
    cnet_status st = cnet_wire_enc_hello(&w, &m, false);
    if (st != CNET_OK) {
        return st;
    }
    return cnet_sess_send_on(c, s, p, CNET_T_HELLO, CNET_QOS(CNET_QOS_REL, 0u), payload, cbor_w_len(&w));
}

void cnet_hs_compute_mac(const cnet_session *s, const uint8_t *psk, size_t psk_len, bool for_initiator,
                         const uint8_t self_id[CNET_NODE_ID_LEN], uint8_t out[CNET_MAC_LEN])
{
    const char *label = for_initiator ? "cnet-auth-i" : "cnet-auth-r";
    const uint8_t *n_i = s->initiator ? s->nonce_local : s->nonce_peer;
    const uint8_t *n_r = s->initiator ? s->nonce_peer : s->nonce_local;
    const uint8_t *id_i = s->initiator ? self_id : s->peer_id;
    const uint8_t *id_r = s->initiator ? s->peer_id : self_id;

    cnet_iov iov[5] = {
        {label, 11u},
        {n_i, CNET_NONCE_LEN},
        {n_r, CNET_NONCE_LEN},
        {id_i, CNET_NODE_ID_LEN},
        {id_r, CNET_NODE_ID_LEN},
    };
    (void)cnet_hmac_sha256(psk, psk_len, iov, 5u, out);
}

cnet_status cnet_path_derive_keys(cnet_path *p, const uint8_t master_secret[32],
                                  const uint8_t nonce_i[CNET_NONCE_LEN],
                                  const uint8_t nonce_r[CNET_NONCE_LEN])
{
    if (!p || !master_secret || !nonce_i || !nonce_r || p->path_sid == 0u) {
        return CNET_E_INVAL;
    }
    uint8_t salt[CNET_NONCE_LEN * 2u];
    memcpy(salt, nonce_i, CNET_NONCE_LEN);
    memcpy(salt + CNET_NONCE_LEN, nonce_r, CNET_NONCE_LEN);

    uint8_t prk[32];
    cnet_status st = cnet_hkdf_extract(salt, sizeof(salt), master_secret, 32u, prk);
    if (st != CNET_OK) {
        return st;
    }

    uint8_t info_ki[16] = "cnet-p-key-i2r";
    uint8_t info_kr[16] = "cnet-p-key-r2i";
    uint8_t info_ii[15] = "cnet-p-iv-i2r";
    uint8_t info_ir[15] = "cnet-p-iv-r2i";
    uint8_t lo = (uint8_t)(p->path_sid & 0xFFu);
    uint8_t hi = (uint8_t)((p->path_sid >> 8) & 0xFFu);
    info_ki[14] = lo; info_ki[15] = hi;
    info_kr[14] = lo; info_kr[15] = hi;
    info_ii[13] = lo; info_ii[14] = hi;
    info_ir[13] = lo; info_ir[14] = hi;

    uint8_t k_i2r[CNET_AEAD_KEY_LEN], k_r2i[CNET_AEAD_KEY_LEN];
    uint8_t iv_i2r[CNET_AEAD_IV_LEN], iv_r2i[CNET_AEAD_IV_LEN];

    st = cnet_hkdf_expand(prk, info_ki, sizeof(info_ki), k_i2r, sizeof(k_i2r));
    if (st == CNET_OK) {
        st = cnet_hkdf_expand(prk, info_kr, sizeof(info_kr), k_r2i, sizeof(k_r2i));
    }
    if (st == CNET_OK) {
        st = cnet_hkdf_expand(prk, info_ii, sizeof(info_ii), iv_i2r, sizeof(iv_i2r));
    }
    if (st == CNET_OK) {
        st = cnet_hkdf_expand(prk, info_ir, sizeof(info_ir), iv_r2i, sizeof(iv_r2i));
    }

    if (st == CNET_OK) {
        if (p->initiator) {
            memcpy(p->k_tx, k_i2r, CNET_AEAD_KEY_LEN);
            memcpy(p->k_rx, k_r2i, CNET_AEAD_KEY_LEN);
            memcpy(p->iv_tx, iv_i2r, CNET_AEAD_IV_LEN);
            memcpy(p->iv_rx, iv_r2i, CNET_AEAD_IV_LEN);
        } else {
            memcpy(p->k_tx, k_r2i, CNET_AEAD_KEY_LEN);
            memcpy(p->k_rx, k_i2r, CNET_AEAD_KEY_LEN);
            memcpy(p->iv_tx, iv_r2i, CNET_AEAD_IV_LEN);
            memcpy(p->iv_rx, iv_i2r, CNET_AEAD_IV_LEN);
        }
        /* Do NOT reset ctr_tx/ctr_rx: wire seq stays monotonic across plaintext->AEAD switch. */
        p->rx_replay_hi = p->ctr_rx;
        p->rx_replay_mask = (p->ctr_rx > 0u) ? 1u : 0u;
        p->auth_fail_cnt = 0u;
    }

    zero_vol(prk, sizeof(prk));
    zero_vol(k_i2r, sizeof(k_i2r));
    zero_vol(k_r2i, sizeof(k_r2i));
    return st;
}

cnet_status cnet_hs_derive_keys(cnet_session *s, cnet_path *p, const uint8_t *psk, size_t psk_len)
{
    if (!s || !p || !psk || psk_len == 0u) {
        return CNET_E_INVAL;
    }
    uint8_t salt[CNET_NONCE_LEN * 2u];
    const uint8_t *n_i = s->initiator ? s->nonce_local : s->nonce_peer;
    const uint8_t *n_r = s->initiator ? s->nonce_peer : s->nonce_local;
    memcpy(salt, n_i, CNET_NONCE_LEN);
    memcpy(salt + CNET_NONCE_LEN, n_r, CNET_NONCE_LEN);

    cnet_status st = cnet_hkdf_extract(salt, sizeof(salt), psk, psk_len, s->master_secret);
    if (st != CNET_OK) {
        return st;
    }
    st = cnet_hkdf_expand(s->master_secret, (const uint8_t *)"cnet-bind", 9u, s->k_bind, sizeof(s->k_bind));
    if (st != CNET_OK) {
        return st;
    }
    uint8_t ep[4];
    st = cnet_hkdf_expand(s->master_secret, (const uint8_t *)"cnet-epoch", 10u, ep, sizeof(ep));
    if (st != CNET_OK) {
        return st;
    }
    uint32_t epoch = (uint32_t)ep[0] | ((uint32_t)ep[1] << 8) | ((uint32_t)ep[2] << 16) | ((uint32_t)ep[3] << 24);
    s->session_epoch = (epoch == 0u) ? 1u : epoch;

    return cnet_path_derive_keys(p, s->master_secret, n_i, n_r);
}

/* ---- PATH_BIND (1-RTT multipath link binding) ---- */

static void send_bind_reject(cnet_core *c, cnet_path *p, cnet_status reason)
{
    uint8_t buf[16];
    cbor_w w;
    cbor_w_init(&w, buf, sizeof(buf));
    if (cnet_wire_enc_close(&w, cnet_status_to_wire(reason)) == CNET_OK) {
        (void)cnet_path_send_raw(c, p, CNET_T_PATH_BIND_REJECT, CNET_QOS(CNET_QOS_RT, 0u), buf, cbor_w_len(&w));
    }
}

static size_t count_pending_binds(const cnet_core *c)
{
    size_t n = 0u;
    for (size_t i = 0u; i < CNET_MAX_PATHS; i++) {
        if (c->paths[i].state == CNET_PS_BIND_PENDING_CONFIRM) {
            n++;
        }
    }
    return n;
}

cnet_status cnet_hs_send_path_bind(cnet_core *c, cnet_session *s, cnet_path *p)
{
    if (!c || !s || !p || s->auth_mode != CNET_AUTH_PSK || s->session_epoch == 0u) {
        return CNET_E_STATE;
    }
    uint32_t now = cnet_pal_now_ms();
    s->bind_seq_tx++;
    if (s->bind_seq_tx == 0u) {
        s->bind_seq_tx = 1u;
    }

    cnet_msg_path_bind mb;
    memset(&mb, 0, sizeof(mb));
    memcpy(mb.node_id_i, c->node_id, CNET_NODE_ID_LEN);
    memcpy(mb.node_id_r, s->peer_id, CNET_NODE_ID_LEN);
    mb.epoch = s->session_epoch;
    mb.bind_seq = s->bind_seq_tx;
    cnet_pal_random(mb.nonce_i, CNET_NONCE_LEN);
    mb.max_frame = p->path_max_frame ? p->path_max_frame : c->max_frame;

    cbor_w w;
    cbor_w_init(&w, p->bind_req_raw, sizeof(p->bind_req_raw));
    cnet_status st = cnet_wire_enc_path_bind_prefix(&w, &mb);
    if (st != CNET_OK) {
        return st;
    }
    size_t prefix_len = cbor_w_len(&w);
    cnet_iov iov[2] = {
        {"cnet-bind-i", 11u},
        {p->bind_req_raw, prefix_len},
    };
    st = cnet_hmac_sha256(s->k_bind, sizeof(s->k_bind), iov, 2u, mb.mac);
    if (st != CNET_OK) {
        return st;
    }
    st = cnet_wire_enc_path_bind_mac(&w, mb.mac);
    if (st != CNET_OK) {
        return st;
    }

    p->bind_req_len = (uint16_t)cbor_w_len(&w);
    p->bind_seq = mb.bind_seq;
    memcpy(p->bind_nonce_i, mb.nonce_i, CNET_NONCE_LEN);
    p->session_idx = (int16_t)s->index;
    p->initiator = true;
    p->enc = false;
    p->path_sid = 0u;
    p->state = CNET_PS_BIND_WAIT_OK;
    uint32_t setup_ms = (p->link && p->link->ops && p->link->ops->caps.setup_ms)
        ? p->link->ops->caps.setup_ms : CNET_HANDSHAKE_TIMEOUT_MS;
    p->deadline_ms = now + setup_ms;
    p->bind_due_ms = now + 500u;

    return cnet_path_send_raw(c, p, CNET_T_PATH_BIND, CNET_QOS(CNET_QOS_RT, 0u),
                              p->bind_req_raw, p->bind_req_len);
}

cnet_status cnet_hs_on_path_bind(cnet_core *c, cnet_path *p, const uint8_t *payload, size_t len)
{
    if (!c || !p || !payload || len > sizeof(p->bind_req_raw)) {
        return CNET_E_PROTO;
    }
    cbor_r r;
    cbor_r_init(&r, payload, len);
    cnet_msg_path_bind mb;
    cnet_status st = cnet_wire_dec_path_bind(&r, &mb);
    if (st != CNET_OK) {
        return st;
    }
    if (memcmp(mb.node_id_r, c->node_id, CNET_NODE_ID_LEN) != 0) {
        send_bind_reject(c, p, CNET_E_NOENT);
        return CNET_E_NOENT;
    }
    cnet_session *s = cnet_sess_find_by_id(c, mb.node_id_i);
    if (!s || (s->state != CNET_SS_READY && s->state != CNET_SS_GRACE) ||
        s->auth_mode != CNET_AUTH_PSK || mb.epoch != s->session_epoch) {
        send_bind_reject(c, p, CNET_E_STATE);
        return CNET_E_STATE;
    }

    /* Verify MAC_i BEFORE touching bind_seq_rx or path state */
    uint8_t exp_mac[CNET_MAC_LEN];
    cnet_iov iov[2] = {
        {"cnet-bind-i", 11u},
        {payload, mb.prefix_len},
    };
    (void)cnet_hmac_sha256(s->k_bind, sizeof(s->k_bind), iov, 2u, exp_mac);
    bool ok = cnet_ct_equal(mb.mac, exp_mac, CNET_MAC_LEN);
    zero_vol(exp_mac, sizeof(exp_mac));
    if (!ok) {
        /* Silent drop on bad MAC (invariant #4) */
        return CNET_E_AUTH;
    }

    /* Lost PATH_BIND_OK recovery: resend cached reply if exact match pending confirmation */
    if (p->state == CNET_PS_BIND_PENDING_CONFIRM && p->session_idx == (int16_t)s->index &&
        p->bind_seq == mb.bind_seq && memcmp(p->bind_nonce_i, mb.nonce_i, CNET_NONCE_LEN) == 0 &&
        p->bind_ok_len > 0u) {
        bool was_enc = p->enc;
        p->enc = false;
        (void)cnet_path_send_raw(c, p, CNET_T_PATH_BIND_OK, CNET_QOS(CNET_QOS_RT, 0u),
                                 p->bind_ok_cache, p->bind_ok_len);
        p->enc = was_enc;
        return CNET_OK;
    }

    /* Strict monotonic bind_seq */
    if ((int32_t)(mb.bind_seq - s->bind_seq_rx) <= 0) {
        return CNET_E_AUTH;
    }
    if (p->state != CNET_PS_BIND_PENDING_CONFIRM && count_pending_binds(c) >= CNET_MAX_PENDING_BIND) {
        send_bind_reject(c, p, CNET_E_BUSY);
        return CNET_E_BUSY;
    }

    uint16_t sid = cnet_alloc_path_sid(c, s);
    if (sid == 0u) {
        send_bind_reject(c, p, CNET_E_FULL);
        return CNET_E_FULL;
    }

    s->bind_seq_rx = mb.bind_seq;
    p->bind_seq = mb.bind_seq;
    memcpy(p->bind_nonce_i, mb.nonce_i, CNET_NONCE_LEN);
    memcpy(p->bind_req_raw, payload, len);
    p->bind_req_len = (uint16_t)len;
    p->session_idx = (int16_t)s->index;
    p->initiator = false;
    p->path_sid = sid;

    uint16_t eff_mf = c->max_frame;
    if (p->link && p->link->ops && p->link->ops->caps.max_frame_hint > 0u &&
        p->link->ops->caps.max_frame_hint < eff_mf) {
        eff_mf = p->link->ops->caps.max_frame_hint;
    }
    if (mb.max_frame < eff_mf) {
        eff_mf = mb.max_frame;
    }
    p->path_max_frame = eff_mf;

    cnet_msg_path_bind_ok okm;
    memset(&okm, 0, sizeof(okm));
    okm.path_sid = sid;
    cnet_pal_random(okm.nonce_r, CNET_NONCE_LEN);
    okm.max_frame = eff_mf;
    okm.status = CNET_OK;
    okm.hold_gen = s->hold_gen;

    cbor_w w;
    cbor_w_init(&w, p->bind_ok_cache, sizeof(p->bind_ok_cache));
    st = cnet_wire_enc_path_bind_ok_prefix(&w, &okm);
    if (st != CNET_OK) {
        return st;
    }
    size_t ok_prefix_len = cbor_w_len(&w);
    cnet_iov riov[3] = {
        {"cnet-bind-r", 11u},
        {payload, len},
        {p->bind_ok_cache, ok_prefix_len},
    };
    st = cnet_hmac_sha256(s->k_bind, sizeof(s->k_bind), riov, 3u, okm.mac);
    if (st != CNET_OK) {
        return st;
    }
    st = cnet_wire_enc_path_bind_mac(&w, okm.mac);
    if (st != CNET_OK) {
        return st;
    }
    p->bind_ok_len = (uint16_t)cbor_w_len(&w);

    st = cnet_path_derive_keys(p, s->master_secret, mb.nonce_i, okm.nonce_r);
    if (st != CNET_OK) {
        return st;
    }

    p->enc = false;
    (void)cnet_path_send_raw(c, p, CNET_T_PATH_BIND_OK, CNET_QOS(CNET_QOS_RT, 0u),
                             p->bind_ok_cache, p->bind_ok_len);

    /* Enable AEAD RX/TX for key confirmation, but DO NOT attach/stop timers yet. */
    p->enc = true;
    p->bind_confirmed = false;
    p->state = CNET_PS_BIND_PENDING_CONFIRM;
    uint32_t setup_ms = (p->link && p->link->ops && p->link->ops->caps.setup_ms)
        ? p->link->ops->caps.setup_ms : CNET_HANDSHAKE_TIMEOUT_MS;
    p->deadline_ms = cnet_pal_now_ms() + setup_ms;
    return CNET_OK;
}

cnet_status cnet_hs_on_path_bind_ok(cnet_core *c, cnet_session *s, cnet_path *p,
                                    const uint8_t *payload, size_t len)
{
    if (!c || !s || !p || !payload) {
        return CNET_E_INVAL;
    }
    cbor_r r;
    cbor_r_init(&r, payload, len);
    cnet_msg_path_bind_ok okm;
    cnet_status st = cnet_wire_dec_path_bind_ok(&r, &okm);
    if (st != CNET_OK) {
        return st;
    }

    uint8_t exp_mac[CNET_MAC_LEN];
    cnet_iov riov[3] = {
        {"cnet-bind-r", 11u},
        {p->bind_req_raw, p->bind_req_len},
        {payload, okm.prefix_len},
    };
    (void)cnet_hmac_sha256(s->k_bind, sizeof(s->k_bind), riov, 3u, exp_mac);
    bool ok = cnet_ct_equal(okm.mac, exp_mac, CNET_MAC_LEN);
    zero_vol(exp_mac, sizeof(exp_mac));
    if (!ok) {
        return CNET_E_AUTH;
    }
    if (okm.status != CNET_OK) {
        return okm.status;
    }

    if (s->peer_hold_gen_set && okm.hold_gen != s->peer_hold_gen) {
        s->peer_hold_gen = okm.hold_gen;
    } else if (!s->peer_hold_gen_set) {
        s->peer_hold_gen_set = true;
        s->peer_hold_gen = okm.hold_gen;
    }

    p->path_sid = okm.path_sid;
    if (okm.max_frame < p->path_max_frame) {
        p->path_max_frame = okm.max_frame;
    }
    st = cnet_path_derive_keys(p, s->master_secret, p->bind_nonce_i, okm.nonce_r);
    if (st != CNET_OK) {
        return st;
    }
    p->enc = true;
    p->bind_confirmed = true;
    p->bind_req_len = 0u;
    zero_vol(p->bind_req_raw, sizeof(p->bind_req_raw));

    uint32_t now = cnet_pal_now_ms();
    bool make_active = (s->active_path_idx < 0);
    cnet_sess_attach_path(c, s, p, make_active);

    /* Send an immediate authenticated PING so the responder confirms keys within 1 RTT. */
    p->ping_token++;
    if (p->ping_token == 0u) {
        p->ping_token = 1u;
    }
    p->ping_sent_ms = now;
    p->last_ping_ms = now;
    cnet_msg_ping mp = {p->ping_token, (uint32_t)(p->ctr_rx & 0xFFFFFFFFu), s->hold_gen};
    uint8_t pbuf[24];
    cbor_w pw;
    cbor_w_init(&pw, pbuf, sizeof(pbuf));
    if (cnet_wire_enc_ping(&pw, &mp) == CNET_OK) {
        (void)cnet_sess_send_on(c, s, p, CNET_T_PING, CNET_QOS(CNET_QOS_RT, 0u), pbuf, cbor_w_len(&pw));
    }
    return CNET_OK;
}

cnet_status cnet_hs_on_path_bind_reject(cnet_core *c, cnet_path *p, const uint8_t *payload, size_t len)
{
    if (!c || !p || !payload) {
        return CNET_E_INVAL;
    }
    cbor_r r;
    cbor_r_init(&r, payload, len);
    cnet_status reason = CNET_E_STATE;
    (void)cnet_wire_dec_close(&r, &reason);
    CNET_LOGW("hs", "PATH_BIND_REJECT hint (%s) on path %u; trying full handshake",
              cnet_status_str(reason), (unsigned)p->index);

    /* Spec §5: unauthenticated hint only -> run a fresh full handshake WITHOUT touching existing session/paths */
    cnet_session *ns = cnet_sess_alloc(c);
    if (!ns) {
        cnet_path_close(c, p, CNET_E_FULL, false);
        return CNET_OK;
    }
    uint32_t now = cnet_pal_now_ms();
    uint32_t setup_ms = (p->link && p->link->ops && p->link->ops->caps.setup_ms)
        ? p->link->ops->caps.setup_ms : CNET_HANDSHAKE_TIMEOUT_MS;
    ns->initiator = true;
    ns->state = CNET_SS_I_WAIT_HELLO_R;
    ns->hs_deadline_ms = now + (c->cfg.handshake_timeout_ms ? c->cfg.handshake_timeout_ms : setup_ms);
    ns->last_auth_rx_ms = now;
    ns->hold_deadline_ms = now + c->hold_ms;
    ns->session_deadline_ms = now + c->session_ms;
    ns->active_path_idx = (int16_t)p->index;

    p->session_idx = (int16_t)ns->index;
    p->state = CNET_PS_HS;
    p->enc = false;
    p->path_sid = 0u;
    p->bind_req_len = 0u;
    p->deadline_ms = now + setup_ms;

    cnet_status st = cnet_hs_send_hello(c, ns, p);
    if (st != CNET_OK) {
        cnet_path_close(c, p, st, false);
    }
    return CNET_OK;
}

/* ---- OFFER / UPDATE / handshake ---- */

static size_t offer_header_len(size_t group_count)
{
    uint8_t tmp[48];
    cbor_w w;
    cbor_w_init(&w, tmp, sizeof(tmp));
    cnet_msg_offer m;
    memset(&m, 0, sizeof(m));
    m.full = true;
    m.chunk_idx = 0u;
    m.chunk_count = 1u;
    m.n_desc = group_count;
    (void)cnet_wire_enc_offer_begin(&w, &m);
    return cbor_w_len(&w);
}

#define CNET_MAX_OFFER_ITEMS (CNET_MAX_LOCAL_ABILITIES + CNET_MAX_LOCAL_INSTANCES)

typedef struct hs_offer_item {
    uint8_t  kind;
    uint16_t slot;
} hs_offer_item;

static void snapshot_sent_insts(const cnet_core *c, uint32_t export_mask,
                                cnet_sent_inst *out, uint8_t *n_out,
                                size_t *slots_out)
{
    size_t idx[CNET_MAX_LOCAL_INSTANCES];
    size_t n = 0u;
    for (size_t s = 0u; s < CNET_MAX_LOCAL_INSTANCES; s++) {
        if (c->abil.insts[s].in_use &&
            cnet_inst_exported_mask(&c->abil, s, export_mask) != 0u) {
            idx[n++] = s;
        }
    }
    for (size_t i = 1u; i < n; i++) {
        size_t key = idx[i];
        size_t j = i;
        while (j > 0u && c->abil.insts[idx[j - 1u]].id > c->abil.insts[key].id) {
            idx[j] = idx[j - 1u];
            j--;
        }
        idx[j] = key;
    }
    for (size_t i = 0u; i < n; i++) {
        size_t s = idx[i];
        out[i].id = c->abil.insts[s].id;
        out[i].abil_mask = cnet_inst_exported_mask(&c->abil, s, export_mask);
        if (slots_out) {
            slots_out[i] = s;
        }
    }
    *n_out = (uint8_t)n;
}

static cnet_status encode_offer_item(const cnet_abil_table *t, const hs_offer_item *it,
                                     uint32_t export_mask, cbor_w *w)
{
    if (it->kind == CNET_DESC_ABILITY) {
        return cnet_abil_encode_descriptor(&t->items[it->slot], w);
    }
    return cnet_inst_encode_descriptor(t, it->slot, export_mask, w);
}

cnet_status cnet_hs_send_offer(cnet_core *c, cnet_session *s)
{
    if (!c || !s) {
        return CNET_E_INVAL;
    }
    s->exported_mask = cnet_export_compute_mask(&c->abil, c->cfg.export_rules, c->cfg.n_export_rules,
                                                s->peer_name, s->trust, c->cfg.dev_export_all, &s->ro_mask);
    cnet_status st = cnet_abil_compute_hash(&c->abil, s->exported_mask, s->own_hash);
    if (st != CNET_OK) {
        return st;
    }

    size_t inst_slots[CNET_MAX_LOCAL_INSTANCES];
    snapshot_sent_insts(c, s->exported_mask, s->sent_insts, &s->n_sent_insts, inst_slots);
    s->sent_abil_ver = c->abil.version;

    if (s->peer_cache_hit && memcmp(s->own_hash, s->adv_hash, CNET_HASH_LEN) == 0) {
        s->own_chunks_total = 1u;
        cnet_msg_offer mo;
        memcpy(mo.hash, s->own_hash, CNET_HASH_LEN);
        mo.full = false;
        mo.chunk_idx = 0u;
        mo.chunk_count = 1u;
        mo.n_desc = 0u;
        uint8_t payload[64];
        cbor_w w;
        cbor_w_init(&w, payload, sizeof(payload));
        st = cnet_wire_enc_offer_begin(&w, &mo);
        if (st != CNET_OK) {
            return st;
        }
        return cnet_sess_send(c, s, CNET_T_OFFER, CNET_QOS(CNET_QOS_REL, 0u), payload, cbor_w_len(&w));
    }

    const cnet_local_abil *sel[CNET_MAX_LOCAL_ABILITIES];
    size_t n_abils = 0u;
    for (size_t i = 0u; i < CNET_MAX_LOCAL_ABILITIES; i++) {
        const cnet_local_abil *a = &c->abil.items[i];
        if (a->in_use && a->alive && (s->exported_mask & (1u << a->index)) != 0u) {
            sel[n_abils++] = a;
        }
    }
    for (size_t i = 1u; i < n_abils; i++) {
        const cnet_local_abil *key = sel[i];
        size_t j = i;
        while (j > 0u && sel[j - 1u]->aid > key->aid) {
            sel[j] = sel[j - 1u];
            j--;
        }
        sel[j] = key;
    }

    hs_offer_item items[CNET_MAX_OFFER_ITEMS];
    size_t n = 0u;
    for (size_t i = 0u; i < n_abils; i++) {
        items[n].kind = CNET_DESC_ABILITY;
        items[n].slot = sel[i]->index;
        n++;
    }
    for (size_t i = 0u; i < s->n_sent_insts; i++) {
        items[n].kind = CNET_DESC_INSTANCE;
        items[n].slot = (uint16_t)inst_slots[i];
        n++;
    }

    if (n == 0u) {
        s->own_chunks_total = 1u;
        cnet_msg_offer mo;
        memcpy(mo.hash, s->own_hash, CNET_HASH_LEN);
        mo.full = true;
        mo.chunk_idx = 0u;
        mo.chunk_count = 1u;
        mo.n_desc = 0u;
        uint8_t payload[64];
        cbor_w w;
        cbor_w_init(&w, payload, sizeof(payload));
        st = cnet_wire_enc_offer_begin(&w, &mo);
        if (st != CNET_OK) {
            return st;
        }
        return cnet_sess_send(c, s, CNET_T_OFFER, CNET_QOS(CNET_QOS_REL, 0u), payload, cbor_w_len(&w));
    }

    cnet_path *ap = cnet_sess_active_path(c, s);
    uint16_t eff_mf = cnet_sess_path_max_frame(c, s, ap);
    if (eff_mf <= CNET_HDR_SIZE + CNET_TAG_SIZE) {
        return CNET_E_UNSUPPORTED;
    }
    size_t limit = (size_t)eff_mf - CNET_HDR_SIZE - CNET_TAG_SIZE;
    if (limit > CNET_MAX_PAYLOAD) {
        limit = CNET_MAX_PAYLOAD;
    }

    size_t desc_lens[CNET_MAX_OFFER_ITEMS];
    for (size_t i = 0u; i < n; i++) {
        uint8_t tmp[1024];
        cbor_w tw;
        cbor_w_init(&tw, tmp, sizeof(tmp));
        st = encode_offer_item(&c->abil, &items[i], s->exported_mask, &tw);
        if (st != CNET_OK) {
            return st;
        }
        desc_lens[i] = cbor_w_len(&tw);
        if (offer_header_len(1u) + desc_lens[i] > limit) {
            return CNET_E_UNSUPPORTED;
        }
    }

    uint8_t chunk_start[CNET_MAX_OFFER_ITEMS];
    uint8_t chunk_len[CNET_MAX_OFFER_ITEMS];
    uint8_t n_chunks = 0u;

    size_t cur_start = 0u;
    size_t cur_count = 0u;
    size_t cur_bytes = 0u;
    for (size_t i = 0u; i < n; i++) {
        if (cur_count > 0u &&
            offer_header_len(cur_count + 1u) + cur_bytes + desc_lens[i] > limit) {
            chunk_start[n_chunks] = (uint8_t)cur_start;
            chunk_len[n_chunks] = (uint8_t)cur_count;
            n_chunks++;
            cur_start = i;
            cur_count = 0u;
            cur_bytes = 0u;
        }
        cur_count++;
        cur_bytes += desc_lens[i];
    }
    chunk_start[n_chunks] = (uint8_t)cur_start;
    chunk_len[n_chunks] = (uint8_t)cur_count;
    n_chunks++;

    s->own_chunks_total = n_chunks;

    uint8_t payload[CNET_MAX_PAYLOAD];
    for (uint8_t ci = 0u; ci < n_chunks; ci++) {
        cnet_msg_offer mo;
        memcpy(mo.hash, s->own_hash, CNET_HASH_LEN);
        mo.full = true;
        mo.chunk_idx = ci;
        mo.chunk_count = n_chunks;
        mo.n_desc = chunk_len[ci];

        cbor_w w;
        cbor_w_init(&w, payload, sizeof(payload));
        st = cnet_wire_enc_offer_begin(&w, &mo);
        if (st != CNET_OK) {
            return st;
        }
        for (size_t k = 0u; k < chunk_len[ci]; k++) {
            st = encode_offer_item(&c->abil, &items[chunk_start[ci] + k], s->exported_mask, &w);
            if (st != CNET_OK) {
                return st;
            }
        }
        if (!cbor_w_ok(&w)) {
            return CNET_E_OVERFLOW;
        }
        st = cnet_sess_send(c, s, CNET_T_OFFER, CNET_QOS(CNET_QOS_REL, 0u), payload, cbor_w_len(&w));
        if (st != CNET_OK) {
            return st;
        }
    }
    return CNET_OK;
}

void cnet_hs_maybe_ready(cnet_core *c, cnet_session *s)
{
    if (!c || !s) {
        return;
    }
    if (s->rx_offer_done && s->tx_offer_acked && !s->sent_ready) {
        if (cnet_sess_send(c, s, CNET_T_READY, CNET_QOS(CNET_QOS_REL, 0u), NULL, 0u) == CNET_OK) {
            s->sent_ready = true;
        }
    }
    if (s->sent_ready && s->got_ready) {
        uint32_t now = cnet_pal_now_ms();
        s->state = CNET_SS_READY;
        s->hold_released = false;
        s->last_auth_rx_ms = now;
        s->hold_deadline_ms = now + c->hold_ms;
        s->session_deadline_ms = now + c->session_ms;
        cnet_path *ap = cnet_sess_active_path(c, s);
        if (ap) {
            ap->state = CNET_PS_ACTIVE;
            ap->stable_since_ms = now;
            s->sel.active_since = now;
            if (ap->cand_idx >= 0 && ap->cand_idx < CNET_MAX_CANDS) {
                cnet_route_cand *cd = &c->cands[ap->cand_idx];
                cd->proven = true;
                cd->backoff_lvl = 0u;
                cd->addr.has_node_id = true;
                memcpy(cd->addr.node_id, s->peer_id, CNET_NODE_ID_LEN);
            }
        }
        CNET_LOGI("hs", "session %u ready (%s, epoch=%u)",
                  (unsigned)s->index, s->peer_name, (unsigned)s->session_epoch);
    }
}

static void store_peer_hello(cnet_session *s, cnet_path *p, const cnet_msg_hello *m)
{
    memcpy(s->peer_id, m->node_id, CNET_NODE_ID_LEN);
    memcpy(s->peer_name, m->name, sizeof(s->peer_name));
    s->peer_profile = m->profile;
    s->peer_max_frame = m->max_frame;
    s->peer_features = m->features;
    memcpy(s->peer_hash, m->abil_hash, CNET_HASH_LEN);
    s->peer_auth_modes = m->auth_modes;
    memcpy(s->nonce_peer, m->nonce, CNET_NONCE_LEN);
    if (p && m->max_frame < p->path_max_frame) {
        p->path_max_frame = m->max_frame;
    }
}

cnet_status cnet_hs_on_frame(cnet_core *c, cnet_session *s, cnet_path *p,
                             const cnet_hdr *h, const uint8_t *payload, size_t len)
{
    if (!c || !p || !h) {
        return CNET_E_INVAL;
    }

    cbor_r r;
    cbor_r_init(&r, payload, len);

    /* Inbound HELLO on an unattached responder path */
    if (!s) {
        if (h->type != CNET_T_HELLO) {
            return CNET_E_PROTO;
        }
        cnet_msg_hello m;
        cnet_status st = cnet_wire_dec_hello(&r, &m, false);
        if (st != CNET_OK) {
            return st;
        }
        if (m.proto_ver != CNET_PROTO_VERSION) {
            return CNET_E_VERSION;
        }
        if (memcmp(m.node_id, c->node_id, CNET_NODE_ID_LEN) == 0) {
            return CNET_E_PROTO;
        }

        s = cnet_sess_alloc(c);
        if (!s) {
            return CNET_E_FULL;
        }
        uint32_t now = cnet_pal_now_ms();
        uint32_t setup_ms = (p->link && p->link->ops && p->link->ops->caps.setup_ms)
            ? p->link->ops->caps.setup_ms : CNET_HANDSHAKE_TIMEOUT_MS;
        s->initiator = false;
        s->state = CNET_SS_R_WAIT_HELLO;
        s->hs_deadline_ms = now + (c->cfg.handshake_timeout_ms ? c->cfg.handshake_timeout_ms : setup_ms);
        s->last_auth_rx_ms = now;
        s->hold_deadline_ms = now + c->hold_ms;
        s->session_deadline_ms = now + c->session_ms;
        s->active_path_idx = (int16_t)p->index;
        p->session_idx = (int16_t)s->index;

        store_peer_hello(s, p, &m);
        st = handle_duplicate_handshake(c, s);
        if (st != CNET_OK) {
            return st;
        }

        uint8_t mode = choose_auth_mode(c->cfg.auth_mode, m.auth_modes);
        if (mode == 0u) {
            return CNET_E_AUTH;
        }
        s->auth_mode = mode;

        p->path_sid = cnet_alloc_path_sid(c, s);
        if (p->path_sid == 0u) {
            return CNET_E_FULL;
        }

        cnet_pal_random(s->nonce_local, CNET_NONCE_LEN);
        compute_advisory_hash(c, s->adv_hash);

        bool rx_cache_hit = false;
#if CNET_KEEP_PEER_DESC
        rx_cache_hit = cache_exists(c, s->peer_hash);
#endif

        cnet_msg_hello hr;
        memset(&hr, 0, sizeof(hr));
        hr.proto_ver = CNET_PROTO_VERSION;
        memcpy(hr.node_id, c->node_id, CNET_NODE_ID_LEN);
        memcpy(hr.name, c->name, sizeof(hr.name));
        hr.profile = c->profile;
        hr.max_frame = c->max_frame;
        hr.features = local_features();
        memcpy(hr.abil_hash, s->adv_hash, CNET_HASH_LEN);
        hr.auth_modes = c->cfg.auth_mode;
        memcpy(hr.nonce, s->nonce_local, CNET_NONCE_LEN);
        hr.cache_hit = rx_cache_hit;
        hr.path_sid = p->path_sid;

        uint8_t out[256];
        cbor_w w;
        cbor_w_init(&w, out, sizeof(out));
        st = cnet_wire_enc_hello(&w, &hr, true);
        if (st != CNET_OK) {
            return st;
        }
        st = cnet_sess_send_on(c, s, p, CNET_T_HELLO_R, CNET_QOS(CNET_QOS_REL, 0u), out, cbor_w_len(&w));
        if (st != CNET_OK) {
            return st;
        }
        s->state = CNET_SS_R_WAIT_AUTH;
        return CNET_OK;
    }

    switch (s->state) {
    case CNET_SS_I_WAIT_HELLO_R: {
        if (h->type != CNET_T_HELLO_R) {
            return CNET_E_PROTO;
        }
        cnet_msg_hello m;
        cnet_status st = cnet_wire_dec_hello(&r, &m, true);
        if (st != CNET_OK) {
            return st;
        }
        if (m.proto_ver != CNET_PROTO_VERSION) {
            return CNET_E_VERSION;
        }
        if (memcmp(m.node_id, c->node_id, CNET_NODE_ID_LEN) == 0) {
            return CNET_E_PROTO;
        }
        store_peer_hello(s, p, &m);
        p->path_sid = m.path_sid;
        s->peer_cache_hit = m.cache_hit;

        st = handle_duplicate_handshake(c, s);
        if (st != CNET_OK) {
            return st;
        }

        uint8_t mode = choose_auth_mode(c->cfg.auth_mode, m.auth_modes);
        if (mode == 0u) {
            return CNET_E_AUTH;
        }
        s->auth_mode = mode;

        cnet_msg_auth auth;
        memset(&auth, 0, sizeof(auth));
        auth.mode = mode;
        if (mode == CNET_AUTH_PSK) {
            cnet_hs_compute_mac(s, c->cfg.psk, c->cfg.psk_len, true, c->node_id, auth.mac);
        }
#if CNET_KEEP_PEER_DESC
        auth.cache_hit = cache_exists(c, s->peer_hash);
#else
        auth.cache_hit = false;
#endif

        uint8_t out[128];
        cbor_w w;
        cbor_w_init(&w, out, sizeof(out));
        st = cnet_wire_enc_auth(&w, &auth, false);
        if (st != CNET_OK) {
            return st;
        }
        st = cnet_sess_send_on(c, s, p, CNET_T_AUTH, CNET_QOS(CNET_QOS_REL, 0u), out, cbor_w_len(&w));
        if (st != CNET_OK) {
            return st;
        }
        s->state = CNET_SS_I_WAIT_AUTH_OK;
        return CNET_OK;
    }

    case CNET_SS_R_WAIT_AUTH: {
        if (h->type != CNET_T_AUTH) {
            return CNET_E_PROTO;
        }
        cnet_msg_auth m;
        cnet_status st = cnet_wire_dec_auth(&r, &m, false);
        if (st != CNET_OK) {
            return st;
        }
        if (m.mode != s->auth_mode) {
            return CNET_E_AUTH;
        }
        s->peer_cache_hit = m.cache_hit;

        cnet_msg_auth aok;
        memset(&aok, 0, sizeof(aok));
        aok.mode = s->auth_mode;
        if (s->auth_mode == CNET_AUTH_PSK) {
            uint8_t exp_mac[CNET_MAC_LEN];
            cnet_hs_compute_mac(s, c->cfg.psk, c->cfg.psk_len, true, c->node_id, exp_mac);
            bool ok = cnet_ct_equal(m.mac, exp_mac, CNET_MAC_LEN);
            zero_vol(exp_mac, sizeof(exp_mac));
            if (!ok) {
                return CNET_E_AUTH;
            }
            st = replace_authenticated_old_sessions(c, s);
            if (st != CNET_OK) {
                return st;
            }
            s->trust = 1u;
            cnet_hs_compute_mac(s, c->cfg.psk, c->cfg.psk_len, false, c->node_id, aok.mac);
            st = cnet_hs_derive_keys(s, p, c->cfg.psk, c->cfg.psk_len);
            if (st != CNET_OK) {
                return st;
            }
        } else {
            s->trust = 0u;
        }
        aok.trust = s->trust;

        uint8_t out[128];
        cbor_w w;
        cbor_w_init(&w, out, sizeof(out));
        st = cnet_wire_enc_auth(&w, &aok, true);
        if (st != CNET_OK) {
            return st;
        }
        st = cnet_sess_send_on(c, s, p, CNET_T_AUTH_OK, CNET_QOS(CNET_QOS_REL, 0u), out, cbor_w_len(&w));
        if (st != CNET_OK) {
            return st;
        }

        p->enc = (s->auth_mode == CNET_AUTH_PSK);
        s->state = CNET_SS_OFFERING;
        return cnet_hs_send_offer(c, s);
    }

    case CNET_SS_I_WAIT_AUTH_OK: {
        if (h->type != CNET_T_AUTH_OK) {
            return CNET_E_PROTO;
        }
        cnet_msg_auth m;
        cnet_status st = cnet_wire_dec_auth(&r, &m, true);
        if (st != CNET_OK) {
            return st;
        }
        if (m.mode != s->auth_mode) {
            return CNET_E_AUTH;
        }
        if (s->auth_mode == CNET_AUTH_PSK) {
            uint8_t exp_mac[CNET_MAC_LEN];
            cnet_hs_compute_mac(s, c->cfg.psk, c->cfg.psk_len, false, c->node_id, exp_mac);
            bool ok = cnet_ct_equal(m.mac, exp_mac, CNET_MAC_LEN);
            zero_vol(exp_mac, sizeof(exp_mac));
            if (!ok) {
                return CNET_E_AUTH;
            }
            st = replace_authenticated_old_sessions(c, s);
            if (st != CNET_OK) {
                return st;
            }
            st = cnet_hs_derive_keys(s, p, c->cfg.psk, c->cfg.psk_len);
            if (st != CNET_OK) {
                return st;
            }
            p->enc = true;
        }
        s->trust = m.trust;
        s->state = CNET_SS_OFFERING;
        return cnet_hs_send_offer(c, s);
    }

    case CNET_SS_OFFERING: {
        if (h->type == CNET_T_OFFER) {
            if (s->rx_offer_done) {
                return CNET_E_PROTO;
            }
            cnet_msg_offer mo;
            cnet_status st = cnet_wire_dec_offer(&r, &mo);
            if (st != CNET_OK) {
                return st;
            }
            if (mo.chunk_idx != s->peer_chunks_seen) {
                return CNET_E_PROTO;
            }
            if (mo.chunk_idx == 0u) {
                s->peer_chunks_total = mo.chunk_count;
                s->n_peer_abil = 0u;
                s->n_peer_inst = 0u;
#if CNET_KEEP_PEER_DESC
                if (s->peer_desc) {
                    free(s->peer_desc);
                    s->peer_desc = NULL;
                    s->peer_desc_len = 0u;
                }
#endif
            } else if (mo.chunk_count != s->peer_chunks_total) {
                return CNET_E_PROTO;
            }

            if (!mo.full) {
#if CNET_KEEP_PEER_DESC
                st = cache_load_into_session(c, s, mo.hash);
                if (st != CNET_OK) {
                    return st;
                }
#else
                return CNET_E_PROTO;
#endif
            } else {
                const uint8_t *desc_start = r.p;
                st = decode_descriptors_into_session(&r, mo.n_desc, s, NULL, NULL, NULL, NULL);
                if (st != CNET_OK) {
                    return st;
                }
                const uint8_t *desc_end = r.p;
                if (!cbor_r_at_end(&r)) {
                    return CNET_E_PROTO;
                }
#if CNET_KEEP_PEER_DESC
                if (c->profile == CNET_PROFILE_ID_FULL && desc_end > desc_start) {
                    append_peer_desc(s, desc_start, (size_t)(desc_end - desc_start));
                }
#else
                (void)desc_start;
                (void)desc_end;
#endif
            }

            s->peer_chunks_seen++;
            if (s->peer_chunks_seen == s->peer_chunks_total) {
#if CNET_KEEP_PEER_DESC
                if (mo.full && c->profile == CNET_PROFILE_ID_FULL) {
                    cache_store(c, mo.hash, s->peer_desc, s->peer_desc_len);
                }
#endif
                s->rx_offer_done = true;

                uint8_t ack[32];
                cbor_w aw;
                cbor_w_init(&aw, ack, sizeof(ack));
                st = cnet_wire_enc_offer_ack(&aw, mo.hash, CNET_OK);
                if (st != CNET_OK) {
                    return st;
                }
                st = cnet_sess_send_on(c, s, p, CNET_T_OFFER_ACK, CNET_QOS(CNET_QOS_REL, 0u),
                                       ack, cbor_w_len(&aw));
                if (st != CNET_OK) {
                    return st;
                }
                cnet_hs_maybe_ready(c, s);
            }
            return CNET_OK;
        }
        if (h->type == CNET_T_OFFER_ACK) {
            uint8_t ack_hash[CNET_HASH_LEN];
            cnet_status ack_st = 0;
            cnet_status st = cnet_wire_dec_offer_ack(&r, ack_hash, &ack_st);
            if (st != CNET_OK) {
                return st;
            }
            if (ack_st != CNET_OK || memcmp(ack_hash, s->own_hash, CNET_HASH_LEN) != 0) {
                return CNET_E_PROTO;
            }
            s->tx_offer_acked = true;
            cnet_hs_maybe_ready(c, s);
            return CNET_OK;
        }
        if (h->type == CNET_T_READY) {
            if (len != 0u || !s->rx_offer_done || !s->tx_offer_acked) {
                return CNET_E_PROTO;
            }
            s->got_ready = true;
            cnet_hs_maybe_ready(c, s);
            return CNET_OK;
        }
        return CNET_E_PROTO;
    }

    default:
        return CNET_E_PROTO;
    }
}

#if CNET_KEEP_PEER_DESC
static bool id_in_list(uint16_t id, const uint16_t *list, size_t n)
{
    for (size_t i = 0u; i < n; i++) {
        if (list[i] == id) {
            return true;
        }
    }
    return false;
}

static bool desc_extract_kind_id(const uint8_t *map_p, size_t map_n, uint8_t *kind_out, uint16_t *id_out)
{
    cbor_r r;
    cbor_r_init(&r, map_p, map_n);
    size_t npairs = 0u;
    if (!cbor_r_map(&r, &npairs)) {
        return false;
    }
    bool got_k = false, got_id = false;
    for (size_t i = 0u; i < npairs; i++) {
        uint64_t k = 0u;
        if (!cbor_r_uint(&r, &k)) {
            return false;
        }
        if (k == 0u) {
            uint64_t v = 0u;
            if (!cbor_r_uint(&r, &v) || v > 0xFFu) {
                return false;
            }
            *kind_out = (uint8_t)v;
            got_k = true;
        } else if (k == 1u) {
            uint64_t v = 0u;
            if (!cbor_r_uint(&r, &v) || v > 0xFFFFu) {
                return false;
            }
            *id_out = (uint16_t)v;
            got_id = true;
        } else if (!cbor_r_skip(&r)) {
            return false;
        }
        if (got_k && got_id) {
            return true;
        }
    }
    return false;
}

static cnet_status update_peer_desc_set(cnet_session *s,
                                        const uint16_t *rem_aids, size_t n_rem_aids,
                                        const uint16_t *rem_insts, size_t n_rem_insts,
                                        const uint16_t *added_aids, size_t n_added_aids,
                                        const uint16_t *added_insts, size_t n_added_insts,
                                        const uint8_t *added_raw, size_t added_raw_len)
{
    size_t max_len = s->peer_desc_len + added_raw_len;
    uint8_t *nbuf = (uint8_t *)malloc(max_len + 1u);
    if (!nbuf) {
        return CNET_E_NOMEM;
    }
    size_t out_len = 0u;

    if (s->peer_desc && s->peer_desc_len > 0u) {
        cbor_r r;
        cbor_r_init(&r, s->peer_desc, s->peer_desc_len);
        while (!cbor_r_at_end(&r)) {
            const uint8_t *mp = NULL;
            size_t mn = 0u;
            if (!cbor_r_item_raw(&r, &mp, &mn)) {
                free(nbuf);
                return CNET_E_PROTO;
            }
            uint8_t kind = 0u;
            uint16_t id = 0u;
            bool drop = false;
            if (desc_extract_kind_id(mp, mn, &kind, &id)) {
                if (kind == CNET_DESC_ABILITY) {
                    drop = id_in_list(id, rem_aids, n_rem_aids) || id_in_list(id, added_aids, n_added_aids);
                } else if (kind == CNET_DESC_INSTANCE) {
                    drop = id_in_list(id, rem_insts, n_rem_insts) || id_in_list(id, added_insts, n_added_insts);
                }
            }
            if (!drop) {
                memcpy(nbuf + out_len, mp, mn);
                out_len += mn;
            }
        }
    }
    if (added_raw && added_raw_len > 0u) {
        memcpy(nbuf + out_len, added_raw, added_raw_len);
        out_len += added_raw_len;
    }

    free(s->peer_desc);
    if (out_len > 0u) {
        s->peer_desc = nbuf;
        s->peer_desc_len = out_len;
    } else {
        free(nbuf);
        s->peer_desc = NULL;
        s->peer_desc_len = 0u;
    }
    return CNET_OK;
}
#endif

cnet_status cnet_hs_on_update(cnet_core *c, cnet_session *s, cbor_r *r)
{
    if (!c || !s || !r) {
        return CNET_E_INVAL;
    }
    cnet_msg_update mu;
    cnet_status st = cnet_wire_dec_update(r, &mu);
    if (st != CNET_OK) {
        return st;
    }

    for (uint8_t ri = 0u; ri < mu.n_removed; ri++) {
        uint16_t r_aid = mu.removed[ri];
        for (uint8_t pi = 0u; pi < s->n_peer_abil;) {
            if (s->peer_abil[pi].aid == r_aid) {
                for (uint8_t k = pi; (size_t)k + 1u < s->n_peer_abil; k++) {
                    s->peer_abil[k] = s->peer_abil[k + 1u];
                }
                s->n_peer_abil--;
            } else {
                pi++;
            }
        }
        for (uint8_t ii = 0u; ii < s->n_peer_inst; ii++) {
            cnet_peer_inst *inst = &s->peer_inst[ii];
            for (uint8_t ai = 0u; ai < inst->n_aids;) {
                if (inst->aids[ai] == r_aid) {
                    for (uint8_t k = ai; (size_t)k + 1u < inst->n_aids; k++) {
                        inst->aids[k] = inst->aids[k + 1u];
                    }
                    inst->n_aids--;
                } else {
                    ai++;
                }
            }
        }
    }

    for (uint8_t ri = 0u; ri < mu.n_removed_insts; ri++) {
        uint16_t r_id = mu.removed_insts[ri];
        for (uint8_t ii = 0u; ii < s->n_peer_inst;) {
            if (s->peer_inst[ii].id == r_id) {
                for (uint8_t k = ii; (size_t)k + 1u < s->n_peer_inst; k++) {
                    s->peer_inst[k] = s->peer_inst[k + 1u];
                }
                s->n_peer_inst--;
            } else {
                ii++;
            }
        }
    }

    const uint8_t *desc_start = r->p;
    uint16_t added_aids[CNET_MAX_PEER_ABILITIES];
    size_t n_added_aids = 0u;
    uint16_t added_insts[CNET_MAX_PEER_INSTANCES];
    size_t n_added_insts = 0u;

    st = decode_descriptors_into_session(r, mu.n_desc, s,
                                         added_aids, &n_added_aids,
                                         added_insts, &n_added_insts);
    if (st != CNET_OK) {
        return st;
    }
    const uint8_t *desc_end = r->p;
    if (!cbor_r_at_end(r)) {
        return CNET_E_PROTO;
    }

#if CNET_KEEP_PEER_DESC
    if (c->profile == CNET_PROFILE_ID_FULL) {
        st = update_peer_desc_set(s,
                                  mu.removed, mu.n_removed,
                                  mu.removed_insts, mu.n_removed_insts,
                                  added_aids, n_added_aids,
                                  added_insts, n_added_insts,
                                  desc_start, (size_t)(desc_end - desc_start));
        if (st != CNET_OK) {
            return st;
        }
        cache_store(c, mu.hash, s->peer_desc, s->peer_desc_len);
    }
#else
    (void)added_aids;
    (void)added_insts;
    (void)desc_start;
    (void)desc_end;
#endif

    memcpy(s->peer_hash, mu.hash, CNET_HASH_LEN);

    uint8_t ack[32];
    cbor_w aw;
    cbor_w_init(&aw, ack, sizeof(ack));
    st = cnet_wire_enc_offer_ack(&aw, mu.hash, CNET_OK);
    if (st != CNET_OK) {
        return st;
    }
    return cnet_sess_send(c, s, CNET_T_OFFER_ACK, CNET_QOS(CNET_QOS_REL, 0u),
                          ack, cbor_w_len(&aw));
}

static bool find_sent_inst(const cnet_sent_inst *arr, uint8_t n, uint16_t id, uint32_t *mask_out)
{
    for (uint8_t i = 0u; i < n; i++) {
        if (arr[i].id == id) {
            if (mask_out) {
                *mask_out = arr[i].abil_mask;
            }
            return true;
        }
    }
    return false;
}

cnet_status cnet_hs_send_update_all(cnet_core *c)
{
    if (!c || !c->abil.frozen) {
        return CNET_OK;
    }
    for (size_t si = 0u; si < CNET_MAX_SESSIONS; si++) {
        cnet_session *s = &c->sessions[si];
        if (s->state != CNET_SS_READY || s->sent_abil_ver == c->abil.version) {
            continue;
        }

        uint32_t new_ro = 0u;
        uint32_t new_mask = cnet_export_compute_mask(&c->abil, c->cfg.export_rules, c->cfg.n_export_rules,
                                                     s->peer_name, s->trust, c->cfg.dev_export_all, &new_ro);
        uint8_t new_hash[CNET_HASH_LEN];
        if (cnet_abil_compute_hash(&c->abil, new_mask, new_hash) != CNET_OK) {
            continue;
        }

        cnet_sent_inst new_sent[CNET_MAX_LOCAL_INSTANCES];
        uint8_t n_new_sent = 0u;
        size_t new_inst_slots[CNET_MAX_LOCAL_INSTANCES];
        snapshot_sent_insts(c, new_mask, new_sent, &n_new_sent, new_inst_slots);

        if (memcmp(new_hash, s->own_hash, CNET_HASH_LEN) == 0 &&
            new_mask == s->exported_mask && new_ro == s->ro_mask &&
            n_new_sent == s->n_sent_insts &&
            (n_new_sent == 0u || memcmp(new_sent, s->sent_insts, n_new_sent * sizeof(new_sent[0])) == 0)) {
            s->sent_abil_ver = c->abil.version;
            continue;
        }

        cnet_msg_update mu;
        memset(&mu, 0, sizeof(mu));
        memcpy(mu.hash, new_hash, CNET_HASH_LEN);

        const cnet_local_abil *added_abils[CNET_MAX_LOCAL_ABILITIES];
        size_t n_added_abils = 0u;

        for (size_t i = 0u; i < CNET_MAX_LOCAL_ABILITIES; i++) {
            const cnet_local_abil *a = &c->abil.items[i];
            uint32_t bit = 1u << (uint32_t)a->index;
            bool old_exp = (s->exported_mask & bit) != 0u;
            bool new_exp = (a->in_use && a->alive && (new_mask & bit) != 0u);
            if (old_exp && !new_exp && a->aid != 0u) {
                if (mu.n_removed < CNET_MAX_PEER_ABILITIES) {
                    mu.removed[mu.n_removed++] = a->aid;
                }
            } else if (!old_exp && new_exp) {
                added_abils[n_added_abils++] = a;
            }
        }

        for (size_t i = 1u; i < n_added_abils; i++) {
            const cnet_local_abil *key = added_abils[i];
            size_t j = i;
            while (j > 0u && added_abils[j - 1u]->aid > key->aid) {
                added_abils[j] = added_abils[j - 1u];
                j--;
            }
            added_abils[j] = key;
        }

        for (uint8_t i = 0u; i < s->n_sent_insts; i++) {
            if (!find_sent_inst(new_sent, n_new_sent, s->sent_insts[i].id, NULL)) {
                if (mu.n_removed_insts < CNET_MAX_PEER_INSTANCES) {
                    mu.removed_insts[mu.n_removed_insts++] = s->sent_insts[i].id;
                }
            }
        }

        size_t added_inst_slots[CNET_MAX_LOCAL_INSTANCES];
        size_t n_added_insts = 0u;
        for (uint8_t i = 0u; i < n_new_sent; i++) {
            uint32_t old_mask = 0u;
            bool existed = find_sent_inst(s->sent_insts, s->n_sent_insts, new_sent[i].id, &old_mask);
            if (!existed || old_mask != new_sent[i].abil_mask ||
                c->abil.insts[new_inst_slots[i]].last_ver > s->sent_abil_ver) {
                added_inst_slots[n_added_insts++] = new_inst_slots[i];
            }
        }

        mu.n_desc = n_added_abils + n_added_insts;

        uint8_t payload[CNET_MAX_PAYLOAD];
        cbor_w w;
        cbor_w_init(&w, payload, sizeof(payload));
        cnet_status st = cnet_wire_enc_update_begin(&w, &mu);
        for (size_t k = 0u; k < n_added_abils && st == CNET_OK; k++) {
            st = cnet_abil_encode_descriptor(added_abils[k], &w);
        }
        for (size_t k = 0u; k < n_added_insts && st == CNET_OK; k++) {
            st = cnet_inst_encode_descriptor(&c->abil, added_inst_slots[k], new_mask, &w);
        }

        cnet_path *ap = cnet_sess_active_path(c, s);
        bool is_enc = ap ? ap->enc : (s->auth_mode == CNET_AUTH_PSK);
        size_t wire_len = cbor_w_len(&w) + CNET_HDR_SIZE + (is_enc ? CNET_TAG_SIZE : 0u);
        size_t peer_lim = cnet_sess_path_max_frame(c, s, ap);
        if (st != CNET_OK || !cbor_w_ok(&w) || wire_len > peer_lim) {
            cnet_sess_close(c, s, CNET_E_UNSUPPORTED, true);
            continue;
        }

        st = cnet_sess_send(c, s, CNET_T_UPDATE, CNET_QOS(CNET_QOS_REL, 0u), payload, cbor_w_len(&w));
        if (st == CNET_OK) {
            s->exported_mask = new_mask;
            s->ro_mask = new_ro;
            memcpy(s->own_hash, new_hash, CNET_HASH_LEN);
            s->n_sent_insts = n_new_sent;
            if (n_new_sent > 0u) {
                memcpy(s->sent_insts, new_sent, n_new_sent * sizeof(s->sent_insts[0]));
            }
            s->sent_abil_ver = c->abil.version;
        }
    }
    return CNET_OK;
}
