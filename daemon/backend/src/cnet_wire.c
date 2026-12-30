#include "cnet/cnet_wire.h"

#include <limits.h>
#include <string.h>

static cnet_status finish_w(const cbor_w *w)
{
    return cbor_w_ok(w) ? CNET_OK : CNET_E_OVERFLOW;
}

static bool valid_node_name_char(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
}

static bool valid_node_name(const char *s, size_t n)
{
    if (!s || n < 1u || n > CNET_NAME_MAX) {
        return false;
    }
    for (size_t i = 0u; i < n; i++) {
        if (!valid_node_name_char(s[i])) {
            return false;
        }
    }
    return true;
}

static bool read_fixed_bstr(cbor_r *r, uint8_t *dst, size_t expected_len)
{
    const uint8_t *p = NULL;
    size_t n = 0u;
    if (!cbor_r_bstr(r, &p, &n) || n != expected_len) {
        return false;
    }
    memcpy(dst, p, expected_len);
    return true;
}

/* ---- HELLO / HELLO_R ---- */

cnet_status cnet_wire_enc_hello(cbor_w *w, const cnet_msg_hello *m, bool is_reply)
{
    if (!w || !m) {
        return CNET_E_INVAL;
    }
    cbor_w_map(w, is_reply ? 11u : 9u);
    cbor_w_uint(w, 1u);
    cbor_w_uint(w, m->proto_ver);
    cbor_w_uint(w, 2u);
    cbor_w_bstr(w, m->node_id, CNET_NODE_ID_LEN);
    cbor_w_uint(w, 3u);
    cbor_w_cstr(w, m->name);
    cbor_w_uint(w, 4u);
    cbor_w_uint(w, m->profile);
    cbor_w_uint(w, 5u);
    cbor_w_uint(w, m->max_frame);
    cbor_w_uint(w, 6u);
    cbor_w_uint(w, m->features);
    cbor_w_uint(w, 7u);
    cbor_w_bstr(w, m->abil_hash, CNET_HASH_LEN);
    cbor_w_uint(w, 8u);
    cbor_w_uint(w, m->auth_modes);
    cbor_w_uint(w, 9u);
    cbor_w_bstr(w, m->nonce, CNET_NONCE_LEN);
    if (is_reply) {
        cbor_w_uint(w, 10u);
        cbor_w_bool(w, m->cache_hit);
        cbor_w_uint(w, 11u);
        cbor_w_uint(w, m->path_sid);
    }
    return finish_w(w);
}

cnet_status cnet_wire_dec_hello(cbor_r *r, cnet_msg_hello *m, bool is_reply)
{
    if (!r || !m) {
        return CNET_E_INVAL;
    }
    memset(m, 0, sizeof(*m));

    size_t n_pairs = 0u;
    if (!cbor_r_map(r, &n_pairs)) {
        return CNET_E_PROTO;
    }

    uint32_t seen = 0u;
    for (size_t i = 0u; i < n_pairs; i++) {
        uint64_t key = 0u;
        if (!cbor_r_uint(r, &key)) {
            return CNET_E_PROTO;
        }
        if (key >= 1u && key <= (is_reply ? 11u : 9u)) {
            uint32_t bit = 1u << (uint32_t)key;
            if ((seen & bit) != 0u) {
                return CNET_E_PROTO;
            }
            seen |= bit;
        }
        switch (key) {
        case 1u: {
            uint64_t v = 0u;
            if (!cbor_r_uint(r, &v) || v == 0u || v > 255u) {
                return CNET_E_PROTO;
            }
            m->proto_ver = (uint8_t)v;
            break;
        }
        case 2u:
            if (!read_fixed_bstr(r, m->node_id, CNET_NODE_ID_LEN)) {
                return CNET_E_PROTO;
            }
            break;
        case 3u: {
            const char *s = NULL;
            size_t n = 0u;
            if (!cbor_r_tstr(r, &s, &n) || !valid_node_name(s, n)) {
                return CNET_E_PROTO;
            }
            memcpy(m->name, s, n);
            m->name[n] = '\0';
            break;
        }
        case 4u: {
            uint64_t v = 0u;
            if (!cbor_r_uint(r, &v) || v > 1u) {
                return CNET_E_PROTO;
            }
            m->profile = (uint8_t)v;
            break;
        }
        case 5u: {
            uint64_t v = 0u;
            if (!cbor_r_uint(r, &v) || v < 128u || v > 65535u) {
                return CNET_E_PROTO;
            }
            m->max_frame = (uint16_t)v;
            break;
        }
        case 6u: {
            uint64_t v = 0u;
            if (!cbor_r_uint(r, &v) || v > 0xFFFFFFFFull) {
                return CNET_E_PROTO;
            }
            m->features = (uint32_t)v;
            break;
        }
        case 7u:
            if (!read_fixed_bstr(r, m->abil_hash, CNET_HASH_LEN)) {
                return CNET_E_PROTO;
            }
            break;
        case 8u: {
            uint64_t v = 0u;
            if (!cbor_r_uint(r, &v) || v > 0xFFu) {
                return CNET_E_PROTO;
            }
            m->auth_modes = (uint8_t)v;
            break;
        }
        case 9u:
            if (!read_fixed_bstr(r, m->nonce, CNET_NONCE_LEN)) {
                return CNET_E_PROTO;
            }
            break;
        case 10u:
            if (!is_reply) {
                if (!cbor_r_skip(r)) {
                    return CNET_E_PROTO;
                }
            } else {
                if (!cbor_r_bool(r, &m->cache_hit)) {
                    return CNET_E_PROTO;
                }
            }
            break;
        case 11u:
            if (!is_reply) {
                if (!cbor_r_skip(r)) {
                    return CNET_E_PROTO;
                }
            } else {
                uint64_t v = 0u;
                if (!cbor_r_uint(r, &v) || v == 0u || v > 65535u) {
                    return CNET_E_PROTO;
                }
                m->path_sid = (uint16_t)v;
            }
            break;
        default:
            if (!cbor_r_skip(r)) {
                return CNET_E_PROTO;
            }
            break;
        }
    }

    uint32_t req = is_reply ? 0x0FFEu : 0x03FEu; /* bits 1..11 or bits 1..9 */
    if ((seen & req) != req || !cbor_r_at_end(r)) {
        return CNET_E_PROTO;
    }
    return CNET_OK;
}

/* ---- AUTH / AUTH_OK ---- */

cnet_status cnet_wire_enc_auth(cbor_w *w, const cnet_msg_auth *m, bool is_ok)
{
    if (!w || !m) {
        return CNET_E_INVAL;
    }
    bool has_mac = (m->mode == CNET_AUTH_PSK);
    cbor_w_map(w, has_mac ? 3u : 2u);
    cbor_w_uint(w, 1u);
    cbor_w_uint(w, m->mode);
    if (has_mac) {
        cbor_w_uint(w, 2u);
        cbor_w_bstr(w, m->mac, CNET_MAC_LEN);
    }
    cbor_w_uint(w, 3u);
    if (is_ok) {
        cbor_w_uint(w, m->trust);
    } else {
        cbor_w_bool(w, m->cache_hit);
    }
    return finish_w(w);
}

cnet_status cnet_wire_dec_auth(cbor_r *r, cnet_msg_auth *m, bool is_ok)
{
    if (!r || !m) {
        return CNET_E_INVAL;
    }
    memset(m, 0, sizeof(*m));

    size_t n_pairs = 0u;
    if (!cbor_r_map(r, &n_pairs)) {
        return CNET_E_PROTO;
    }

    uint32_t seen = 0u;
    for (size_t i = 0u; i < n_pairs; i++) {
        uint64_t key = 0u;
        if (!cbor_r_uint(r, &key)) {
            return CNET_E_PROTO;
        }
        if (key >= 1u && key <= 3u) {
            uint32_t bit = 1u << (uint32_t)key;
            if ((seen & bit) != 0u) {
                return CNET_E_PROTO;
            }
            seen |= bit;
        }
        switch (key) {
        case 1u: {
            uint64_t v = 0u;
            if (!cbor_r_uint(r, &v) || (v != CNET_AUTH_NONE && v != CNET_AUTH_PSK)) {
                return CNET_E_PROTO;
            }
            m->mode = (uint8_t)v;
            break;
        }
        case 2u:
            if (!read_fixed_bstr(r, m->mac, CNET_MAC_LEN)) {
                return CNET_E_PROTO;
            }
            break;
        case 3u:
            if (is_ok) {
                uint64_t v = 0u;
                if (!cbor_r_uint(r, &v) || v > 1u) {
                    return CNET_E_PROTO;
                }
                m->trust = (uint8_t)v;
            } else {
                if (!cbor_r_bool(r, &m->cache_hit)) {
                    return CNET_E_PROTO;
                }
            }
            break;
        default:
            if (!cbor_r_skip(r)) {
                return CNET_E_PROTO;
            }
            break;
        }
    }

    if ((seen & 0x0Au) != 0x0Au || !cbor_r_at_end(r)) { /* keys 1 and 3 mandatory */
        return CNET_E_PROTO;
    }
    bool has_mac = (seen & 0x04u) != 0u; /* key 2 */
    if ((m->mode == CNET_AUTH_PSK && !has_mac) || (m->mode == CNET_AUTH_NONE && has_mac)) {
        return CNET_E_PROTO;
    }
    return CNET_OK;
}

/* ---- OFFER ---- */

cnet_status cnet_wire_enc_offer_begin(cbor_w *w, const cnet_msg_offer *m)
{
    if (!w || !m) {
        return CNET_E_INVAL;
    }
    cbor_w_map(w, m->full ? 5u : 4u);
    cbor_w_uint(w, 1u);
    cbor_w_bstr(w, m->hash, CNET_HASH_LEN);
    cbor_w_uint(w, 2u);
    cbor_w_bool(w, m->full);
    cbor_w_uint(w, 3u);
    cbor_w_uint(w, m->chunk_idx);
    cbor_w_uint(w, 4u);
    cbor_w_uint(w, m->chunk_count);
    if (m->full) {
        cbor_w_uint(w, 5u);
        cbor_w_array(w, m->n_desc);
    }
    return finish_w(w);
}

cnet_status cnet_wire_dec_offer(cbor_r *r, cnet_msg_offer *m)
{
    if (!r || !m) {
        return CNET_E_INVAL;
    }
    memset(m, 0, sizeof(*m));

    size_t n_pairs = 0u;
    if (!cbor_r_map(r, &n_pairs)) {
        return CNET_E_PROTO;
    }

    uint32_t seen = 0u;
    const uint8_t *desc_start = NULL;
    bool paused_at_desc = false;

    for (size_t i = 0u; i < n_pairs; i++) {
        uint64_t key = 0u;
        if (!cbor_r_uint(r, &key)) {
            return CNET_E_PROTO;
        }
        if (key >= 1u && key <= 5u) {
            uint32_t bit = 1u << (uint32_t)key;
            if ((seen & bit) != 0u) {
                return CNET_E_PROTO;
            }
            seen |= bit;
        }
        switch (key) {
        case 1u:
            if (!read_fixed_bstr(r, m->hash, CNET_HASH_LEN)) {
                return CNET_E_PROTO;
            }
            break;
        case 2u:
            if (!cbor_r_bool(r, &m->full)) {
                return CNET_E_PROTO;
            }
            break;
        case 3u: {
            uint64_t v = 0u;
            if (!cbor_r_uint(r, &v) || v > 255u) {
                return CNET_E_PROTO;
            }
            m->chunk_idx = (uint8_t)v;
            break;
        }
        case 4u: {
            uint64_t v = 0u;
            if (!cbor_r_uint(r, &v) || v == 0u || v > 255u) {
                return CNET_E_PROTO;
            }
            m->chunk_count = (uint8_t)v;
            break;
        }
        case 5u: {
            size_t nd = 0u;
            if (!cbor_r_array(r, &nd)) {
                return CNET_E_PROTO;
            }
            m->n_desc = nd;
            desc_start = r->p;
            if (i + 1u == n_pairs) {
                paused_at_desc = true;
            } else {
                for (size_t k = 0u; k < nd; k++) {
                    if (!cbor_r_skip(r)) {
                        return CNET_E_PROTO;
                    }
                }
            }
            break;
        }
        default:
            if (!cbor_r_skip(r)) {
                return CNET_E_PROTO;
            }
            break;
        }
    }

    if ((seen & 0x1Eu) != 0x1Eu) { /* keys 1..4 required */
        return CNET_E_PROTO;
    }
    if (m->chunk_idx >= m->chunk_count) {
        return CNET_E_PROTO;
    }
    if (m->full) {
        if ((seen & 0x20u) == 0u || !desc_start) {
            return CNET_E_PROTO;
        }
        if (!paused_at_desc) {
            if (!cbor_r_at_end(r)) {
                return CNET_E_PROTO;
            }
            r->p = desc_start;
        }
    } else {
        if ((seen & 0x20u) != 0u || m->chunk_idx != 0u || m->chunk_count != 1u || !cbor_r_at_end(r)) {
            return CNET_E_PROTO;
        }
        m->n_desc = 0u;
    }
    return CNET_OK;
}

/* ---- OFFER_ACK ---- */

cnet_status cnet_wire_enc_offer_ack(cbor_w *w, const uint8_t hash[CNET_HASH_LEN], cnet_status status)
{
    if (!w || !hash) {
        return CNET_E_INVAL;
    }
    cbor_w_map(w, 2u);
    cbor_w_uint(w, 1u);
    cbor_w_bstr(w, hash, CNET_HASH_LEN);
    cbor_w_uint(w, 2u);
    cbor_w_int(w, status);
    return finish_w(w);
}

cnet_status cnet_wire_dec_offer_ack(cbor_r *r, uint8_t hash[CNET_HASH_LEN], cnet_status *status)
{
    if (!r || !hash || !status) {
        return CNET_E_INVAL;
    }
    size_t n_pairs = 0u;
    if (!cbor_r_map(r, &n_pairs)) {
        return CNET_E_PROTO;
    }

    uint32_t seen = 0u;
    for (size_t i = 0u; i < n_pairs; i++) {
        uint64_t key = 0u;
        if (!cbor_r_uint(r, &key)) {
            return CNET_E_PROTO;
        }
        if (key == 1u || key == 2u) {
            uint32_t bit = 1u << (uint32_t)key;
            if ((seen & bit) != 0u) {
                return CNET_E_PROTO;
            }
            seen |= bit;
        }
        if (key == 1u) {
            if (!read_fixed_bstr(r, hash, CNET_HASH_LEN)) {
                return CNET_E_PROTO;
            }
        } else if (key == 2u) {
            int64_t st = 0;
            if (!cbor_r_int(r, &st) || st < INT32_MIN || st > INT32_MAX) {
                return CNET_E_PROTO;
            }
            *status = (cnet_status)st;
        } else {
            if (!cbor_r_skip(r)) {
                return CNET_E_PROTO;
            }
        }
    }

    return ((seen & 0x06u) == 0x06u && cbor_r_at_end(r)) ? CNET_OK : CNET_E_PROTO;
}

/* ---- UPDATE ---- */

cnet_status cnet_wire_enc_update_begin(cbor_w *w, const cnet_msg_update *m)
{
    if (!w || !m) {
        return CNET_E_INVAL;
    }
    bool has_ri = (m->n_removed_insts > 0u);
    cbor_w_map(w, has_ri ? 4u : 3u);
    cbor_w_uint(w, 1u);
    cbor_w_bstr(w, m->hash, CNET_HASH_LEN);
    cbor_w_uint(w, 2u);
    cbor_w_array(w, m->n_removed);
    for (uint8_t i = 0u; i < m->n_removed; i++) {
        cbor_w_uint(w, m->removed[i]);
    }
    if (has_ri) {
        cbor_w_uint(w, 3u);
        cbor_w_array(w, m->n_removed_insts);
        for (uint8_t i = 0u; i < m->n_removed_insts; i++) {
            cbor_w_uint(w, m->removed_insts[i]);
        }
    }
    cbor_w_uint(w, 4u);
    cbor_w_array(w, m->n_desc);
    return finish_w(w);
}

cnet_status cnet_wire_dec_update(cbor_r *r, cnet_msg_update *m)
{
    if (!r || !m) {
        return CNET_E_INVAL;
    }
    memset(m, 0, sizeof(*m));

    size_t n_pairs = 0u;
    if (!cbor_r_map(r, &n_pairs)) {
        return CNET_E_PROTO;
    }

    uint32_t seen = 0u;
    const uint8_t *desc_start = NULL;
    bool paused_at_desc = false;

    for (size_t i = 0u; i < n_pairs; i++) {
        uint64_t key = 0u;
        if (!cbor_r_uint(r, &key)) {
            return CNET_E_PROTO;
        }
        if (key >= 1u && key <= 4u) {
            uint32_t bit = 1u << (uint32_t)key;
            if ((seen & bit) != 0u) {
                return CNET_E_PROTO;
            }
            seen |= bit;
        }
        switch (key) {
        case 1u:
            if (!read_fixed_bstr(r, m->hash, CNET_HASH_LEN)) {
                return CNET_E_PROTO;
            }
            break;
        case 2u: {
            size_t nrem = 0u;
            if (!cbor_r_array(r, &nrem) || nrem > CNET_MAX_PEER_ABILITIES) {
                return CNET_E_PROTO;
            }
            m->n_removed = (uint8_t)nrem;
            for (size_t k = 0u; k < nrem; k++) {
                uint64_t aid = 0u;
                if (!cbor_r_uint(r, &aid) || aid > 0xFFFFu) {
                    return CNET_E_PROTO;
                }
                m->removed[k] = (uint16_t)aid;
            }
            break;
        }
        case 3u: {
            size_t nrem = 0u;
            if (!cbor_r_array(r, &nrem) || nrem > CNET_MAX_PEER_INSTANCES) {
                return CNET_E_PROTO;
            }
            m->n_removed_insts = (uint8_t)nrem;
            for (size_t k = 0u; k < nrem; k++) {
                uint64_t iid = 0u;
                if (!cbor_r_uint(r, &iid) || iid > 0xFFFFu) {
                    return CNET_E_PROTO;
                }
                m->removed_insts[k] = (uint16_t)iid;
            }
            break;
        }
        case 4u: {
            size_t nd = 0u;
            if (!cbor_r_array(r, &nd)) {
                return CNET_E_PROTO;
            }
            m->n_desc = nd;
            desc_start = r->p;
            if (i + 1u == n_pairs) {
                paused_at_desc = true;
            } else {
                for (size_t k = 0u; k < nd; k++) {
                    if (!cbor_r_skip(r)) {
                        return CNET_E_PROTO;
                    }
                }
            }
            break;
        }
        default:
            if (!cbor_r_skip(r)) {
                return CNET_E_PROTO;
            }
            break;
        }
    }

    uint32_t req = (1u << 1) | (1u << 2) | (1u << 4);
    if ((seen & req) != req || !desc_start) {
        return CNET_E_PROTO;
    }
    if (!paused_at_desc) {
        if (!cbor_r_at_end(r)) {
            return CNET_E_PROTO;
        }
        r->p = desc_start;
    }
    return CNET_OK;
}

/* ---- CALL / REPLY / EVENT ---- */

cnet_status cnet_wire_enc_call(cbor_w *w, const cnet_msg_call *m)
{
    if (!w || !m || !m->args || m->args_len == 0u) {
        return CNET_E_INVAL;
    }
    bool has_timeout = (m->op_timeout_ms != 0u && m->op_timeout_ms != CNET_DEFAULT_OP_TIMEOUT_MS);
    cbor_w_array(w, has_timeout ? 6u : 5u);
    cbor_w_uint(w, m->call_id);
    cbor_w_uint(w, m->aid);
    cbor_w_uint(w, m->instance);
    cbor_w_uint(w, m->op_id);
    cbor_w_raw(w, m->args, m->args_len);
    if (has_timeout) {
        cbor_w_uint(w, m->op_timeout_ms);
    }
    return finish_w(w);
}

cnet_status cnet_wire_dec_call(cbor_r *r, cnet_msg_call *m)
{
    if (!r || !m) {
        return CNET_E_INVAL;
    }
    memset(m, 0, sizeof(*m));

    size_t n = 0u;
    if (!cbor_r_array(r, &n) || (n != 5u && n != 6u)) {
        return CNET_E_PROTO;
    }
    uint64_t call_id = 0u, aid = 0u, inst = 0u, op_id = 0u, op_timeout = 0u;
    if (!cbor_r_uint(r, &call_id) || call_id == 0u || call_id > 0xFFFFFFFFull ||
        !cbor_r_uint(r, &aid) || aid > 0xFFFFu ||
        !cbor_r_uint(r, &inst) || inst > 0xFFFFu ||
        !cbor_r_uint(r, &op_id) || op_id > 0xFFu) {
        return CNET_E_PROTO;
    }
    if (cbor_r_peek(r) != CBOR_T_MAP) {
        return CNET_E_PROTO;
    }
    if (!cbor_r_item_raw(r, &m->args, &m->args_len)) {
        return CNET_E_PROTO;
    }
    if (n == 6u) {
        if (!cbor_r_uint(r, &op_timeout) || op_timeout > 0xFFFFFFFFull) {
            return CNET_E_PROTO;
        }
    }
    if (!cbor_r_at_end(r)) {
        return CNET_E_PROTO;
    }
    m->call_id = (uint32_t)call_id;
    m->aid = (uint16_t)aid;
    m->instance = (uint16_t)inst;
    m->op_id = (uint8_t)op_id;
    m->op_timeout_ms = (uint32_t)op_timeout;
    return CNET_OK;
}

cnet_status cnet_wire_enc_reply(cbor_w *w, const cnet_msg_reply *m)
{
    if (!w || !m) {
        return CNET_E_INVAL;
    }
    cbor_w_array(w, 3u);
    cbor_w_uint(w, m->call_id);
    cbor_w_int(w, m->status);
    if (m->status == CNET_OK && m->results && m->results_len > 0u) {
        cbor_w_raw(w, m->results, m->results_len);
    } else {
        cbor_w_array(w, 0u);
    }
    return finish_w(w);
}

cnet_status cnet_wire_dec_reply(cbor_r *r, cnet_msg_reply *m)
{
    if (!r || !m) {
        return CNET_E_INVAL;
    }
    memset(m, 0, sizeof(*m));

    size_t n = 0u;
    if (!cbor_r_array(r, &n) || n != 3u) {
        return CNET_E_PROTO;
    }
    uint64_t call_id = 0u;
    int64_t st = 0;
    if (!cbor_r_uint(r, &call_id) || call_id == 0u || call_id > 0xFFFFFFFFull ||
        !cbor_r_int(r, &st) || st < INT32_MIN || st > INT32_MAX) {
        return CNET_E_PROTO;
    }
    if (cbor_r_peek(r) != CBOR_T_ARRAY) {
        return CNET_E_PROTO;
    }
    if (!cbor_r_item_raw(r, &m->results, &m->results_len) || !cbor_r_at_end(r)) {
        return CNET_E_PROTO;
    }
    m->call_id = (uint32_t)call_id;
    m->status = (cnet_status)st;
    return CNET_OK;
}

cnet_status cnet_wire_enc_event(cbor_w *w, const cnet_msg_event *m)
{
    if (!w || !m || !m->fields || m->fields_len == 0u) {
        return CNET_E_INVAL;
    }
    cbor_w_array(w, 5u);
    cbor_w_uint(w, m->aid);
    cbor_w_uint(w, m->instance);
    cbor_w_uint(w, m->ev_id);
    cbor_w_raw(w, m->fields, m->fields_len);
    cbor_w_uint(w, m->ts_us);
    return finish_w(w);
}

cnet_status cnet_wire_dec_event(cbor_r *r, cnet_msg_event *m)
{
    if (!r || !m) {
        return CNET_E_INVAL;
    }
    memset(m, 0, sizeof(*m));

    size_t n = 0u;
    if (!cbor_r_array(r, &n) || n != 5u) {
        return CNET_E_PROTO;
    }
    uint64_t aid = 0u, inst = 0u, ev_id = 0u, ts = 0u;
    if (!cbor_r_uint(r, &aid) || aid > 0xFFFFu ||
        !cbor_r_uint(r, &inst) || inst > 0xFFFFu ||
        !cbor_r_uint(r, &ev_id) || ev_id > 0xFFu) {
        return CNET_E_PROTO;
    }
    if (cbor_r_peek(r) != CBOR_T_ARRAY) {
        return CNET_E_PROTO;
    }
    if (!cbor_r_item_raw(r, &m->fields, &m->fields_len)) {
        return CNET_E_PROTO;
    }
    if (!cbor_r_uint(r, &ts) || !cbor_r_at_end(r)) {
        return CNET_E_PROTO;
    }
    m->aid = (uint16_t)aid;
    m->instance = (uint16_t)inst;
    m->ev_id = (uint8_t)ev_id;
    m->ts_us = ts;
    return CNET_OK;
}

/* ---- small messages ---- */

cnet_status cnet_wire_enc_path_bind_prefix(cbor_w *w, const cnet_msg_path_bind *m)
{
    if (!w || !m) {
        return CNET_E_INVAL;
    }
    cbor_w_array(w, 7u);
    cbor_w_bstr(w, m->node_id_i, CNET_NODE_ID_LEN);
    cbor_w_bstr(w, m->node_id_r, CNET_NODE_ID_LEN);
    cbor_w_uint(w, m->epoch);
    cbor_w_uint(w, m->bind_seq);
    cbor_w_bstr(w, m->nonce_i, CNET_NONCE_LEN);
    cbor_w_uint(w, m->max_frame);
    return finish_w(w);
}

cnet_status cnet_wire_enc_path_bind_mac(cbor_w *w, const uint8_t mac[CNET_MAC_LEN])
{
    if (!w || !mac) {
        return CNET_E_INVAL;
    }
    cbor_w_bstr(w, mac, CNET_MAC_LEN);
    return finish_w(w);
}

cnet_status cnet_wire_dec_path_bind(cbor_r *r, cnet_msg_path_bind *m)
{
    if (!r || !m) {
        return CNET_E_INVAL;
    }
    memset(m, 0, sizeof(*m));
    const uint8_t *start = r->p;
    size_t n = 0u;
    uint64_t epoch = 0u, bind_seq = 0u, max_frame = 0u;
    if (!cbor_r_array(r, &n) || n != 7u ||
        !read_fixed_bstr(r, m->node_id_i, CNET_NODE_ID_LEN) ||
        !read_fixed_bstr(r, m->node_id_r, CNET_NODE_ID_LEN) ||
        !cbor_r_uint(r, &epoch) || epoch > 0xFFFFFFFFull ||
        !cbor_r_uint(r, &bind_seq) || bind_seq == 0u || bind_seq > 0xFFFFFFFFull ||
        !read_fixed_bstr(r, m->nonce_i, CNET_NONCE_LEN) ||
        !cbor_r_uint(r, &max_frame) || max_frame < 128u || max_frame > 65535u) {
        return CNET_E_PROTO;
    }
    m->prefix_len = (size_t)(r->p - start);
    if (!read_fixed_bstr(r, m->mac, CNET_MAC_LEN) || !cbor_r_at_end(r)) {
        return CNET_E_PROTO;
    }
    m->epoch = (uint32_t)epoch;
    m->bind_seq = (uint32_t)bind_seq;
    m->max_frame = (uint16_t)max_frame;
    return CNET_OK;
}

cnet_status cnet_wire_enc_path_bind_ok_prefix(cbor_w *w, const cnet_msg_path_bind_ok *m)
{
    if (!w || !m) {
        return CNET_E_INVAL;
    }
    cbor_w_array(w, 6u);
    cbor_w_uint(w, m->path_sid);
    cbor_w_bstr(w, m->nonce_r, CNET_NONCE_LEN);
    cbor_w_uint(w, m->max_frame);
    cbor_w_int(w, m->status);
    cbor_w_uint(w, m->hold_gen);
    return finish_w(w);
}

cnet_status cnet_wire_dec_path_bind_ok(cbor_r *r, cnet_msg_path_bind_ok *m)
{
    if (!r || !m) {
        return CNET_E_INVAL;
    }
    memset(m, 0, sizeof(*m));
    const uint8_t *start = r->p;
    size_t n = 0u;
    uint64_t sid = 0u, max_frame = 0u, hold_gen = 0u;
    int64_t st = 0;
    if (!cbor_r_array(r, &n) || n != 6u ||
        !cbor_r_uint(r, &sid) || sid == 0u || sid > 65535u ||
        !read_fixed_bstr(r, m->nonce_r, CNET_NONCE_LEN) ||
        !cbor_r_uint(r, &max_frame) || max_frame < 128u || max_frame > 65535u ||
        !cbor_r_int(r, &st) || st < INT32_MIN || st > INT32_MAX ||
        !cbor_r_uint(r, &hold_gen) || hold_gen > 0xFFFFFFFFull) {
        return CNET_E_PROTO;
    }
    m->prefix_len = (size_t)(r->p - start);
    if (!read_fixed_bstr(r, m->mac, CNET_MAC_LEN) || !cbor_r_at_end(r)) {
        return CNET_E_PROTO;
    }
    m->path_sid = (uint16_t)sid;
    m->max_frame = (uint16_t)max_frame;
    m->status = (cnet_status)st;
    m->hold_gen = (uint32_t)hold_gen;
    return CNET_OK;
}

cnet_status cnet_wire_enc_path_ctrl(cbor_w *w, const cnet_msg_path_ctrl *m)
{
    if (!w || !m) {
        return CNET_E_INVAL;
    }
    cbor_w_array(w, 2u);
    cbor_w_uint(w, m->ctrl_seq);
    cbor_w_uint(w, m->active_sid);
    return finish_w(w);
}

cnet_status cnet_wire_dec_path_ctrl(cbor_r *r, cnet_msg_path_ctrl *m)
{
    if (!r || !m) {
        return CNET_E_INVAL;
    }
    size_t n = 0u;
    uint64_t seq = 0u, sid = 0u;
    if (!cbor_r_array(r, &n) || n != 2u ||
        !cbor_r_uint(r, &seq) || seq > 0xFFFFFFFFull ||
        !cbor_r_uint(r, &sid) || sid > 65535u || !cbor_r_at_end(r)) {
        return CNET_E_PROTO;
    }
    m->ctrl_seq = (uint32_t)seq;
    m->active_sid = (uint16_t)sid;
    return CNET_OK;
}

cnet_status cnet_wire_enc_path_ctrl_ack(cbor_w *w, const cnet_msg_path_ctrl_ack *m)
{
    if (!w || !m) {
        return CNET_E_INVAL;
    }
    cbor_w_array(w, 2u);
    cbor_w_uint(w, m->ctrl_seq);
    cbor_w_int(w, m->status);
    return finish_w(w);
}

cnet_status cnet_wire_dec_path_ctrl_ack(cbor_r *r, cnet_msg_path_ctrl_ack *m)
{
    if (!r || !m) {
        return CNET_E_INVAL;
    }
    size_t n = 0u;
    uint64_t seq = 0u;
    int64_t st = 0;
    if (!cbor_r_array(r, &n) || n != 2u ||
        !cbor_r_uint(r, &seq) || seq > 0xFFFFFFFFull ||
        !cbor_r_int(r, &st) || st < INT32_MIN || st > INT32_MAX || !cbor_r_at_end(r)) {
        return CNET_E_PROTO;
    }
    m->ctrl_seq = (uint32_t)seq;
    m->status = (cnet_status)st;
    return CNET_OK;
}

cnet_status cnet_wire_enc_ping(cbor_w *w, const cnet_msg_ping *m)
{
    if (!w || !m) {
        return CNET_E_INVAL;
    }
    cbor_w_array(w, 3u);
    cbor_w_uint(w, m->token);
    cbor_w_uint(w, m->rx_high_seq);
    cbor_w_uint(w, m->hold_gen);
    return finish_w(w);
}

cnet_status cnet_wire_dec_ping(cbor_r *r, cnet_msg_ping *m)
{
    if (!r || !m) {
        return CNET_E_INVAL;
    }
    size_t n = 0u;
    uint64_t tok = 0u, rx = 0u, hgen = 0u;
    if (!cbor_r_array(r, &n) || n != 3u ||
        !cbor_r_uint(r, &tok) || tok > 0xFFFFFFFFull ||
        !cbor_r_uint(r, &rx) || rx > 0xFFFFFFFFull ||
        !cbor_r_uint(r, &hgen) || hgen > 0xFFFFFFFFull || !cbor_r_at_end(r)) {
        return CNET_E_PROTO;
    }
    m->token = (uint32_t)tok;
    m->rx_high_seq = (uint32_t)rx;
    m->hold_gen = (uint32_t)hgen;
    return CNET_OK;
}

cnet_status cnet_wire_enc_who(cbor_w *w, const uint8_t node_id[CNET_NODE_ID_LEN])
{
    if (!w || !node_id) {
        return CNET_E_INVAL;
    }
    cbor_w_array(w, 1u);
    cbor_w_bstr(w, node_id, CNET_NODE_ID_LEN);
    return finish_w(w);
}

cnet_status cnet_wire_dec_who(cbor_r *r, uint8_t node_id[CNET_NODE_ID_LEN])
{
    if (!r || !node_id) {
        return CNET_E_INVAL;
    }
    size_t n = 0u;
    if (!cbor_r_array(r, &n) || n != 1u ||
        !read_fixed_bstr(r, node_id, CNET_NODE_ID_LEN) || !cbor_r_at_end(r)) {
        return CNET_E_PROTO;
    }
    return CNET_OK;
}

cnet_status cnet_wire_enc_u32(cbor_w *w, uint32_t v)
{
    if (!w) {
        return CNET_E_INVAL;
    }
    cbor_w_array(w, 1u);
    cbor_w_uint(w, v);
    return finish_w(w);
}

cnet_status cnet_wire_dec_u32(cbor_r *r, uint32_t *v)
{
    if (!r || !v) {
        return CNET_E_INVAL;
    }
    size_t n = 0u;
    uint64_t u = 0u;
    if (!cbor_r_array(r, &n) || n != 1u || !cbor_r_uint(r, &u) || u > 0xFFFFFFFFull || !cbor_r_at_end(r)) {
        return CNET_E_PROTO;
    }
    *v = (uint32_t)u;
    return CNET_OK;
}

cnet_status cnet_wire_enc_close(cbor_w *w, cnet_status reason)
{
    if (!w) {
        return CNET_E_INVAL;
    }
    cbor_w_array(w, 1u);
    cbor_w_int(w, reason);
    return finish_w(w);
}

cnet_status cnet_wire_dec_close(cbor_r *r, cnet_status *reason)
{
    if (!r || !reason) {
        return CNET_E_INVAL;
    }
    size_t n = 0u;
    int64_t v = 0;
    if (!cbor_r_array(r, &n) || n != 1u || !cbor_r_int(r, &v) ||
        v < INT32_MIN || v > INT32_MAX || !cbor_r_at_end(r)) {
        return CNET_E_PROTO;
    }
    *reason = (cnet_status)v;
    return CNET_OK;
}

cnet_status cnet_wire_enc_error(cbor_w *w, cnet_status code, const char *text)
{
    if (!w) {
        return CNET_E_INVAL;
    }
    const char *msg = text ? text : "";
    size_t len = strlen(msg);
    if (len > 32u) {
        len = 32u;
    }
    cbor_w_array(w, 2u);
    cbor_w_int(w, code);
    cbor_w_tstr(w, msg, len);
    return finish_w(w);
}

cnet_status cnet_wire_dec_error(cbor_r *r, cnet_status *code, char text[33])
{
    if (!r || !code || !text) {
        return CNET_E_INVAL;
    }
    size_t n = 0u;
    int64_t v = 0;
    const char *s = NULL;
    size_t slen = 0u;
    if (!cbor_r_array(r, &n) || n != 2u ||
        !cbor_r_int(r, &v) || v < INT32_MIN || v > INT32_MAX ||
        !cbor_r_tstr(r, &s, &slen) || slen > 32u || !cbor_r_at_end(r)) {
        return CNET_E_PROTO;
    }
    *code = (cnet_status)v;
    if (slen > 0u) {
        memcpy(text, s, slen);
    }
    text[slen] = '\0';
    return CNET_OK;
}
