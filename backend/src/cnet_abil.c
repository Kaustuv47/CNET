#include "cnet/cnet_abil.h"
#include "cnet/cnet_crypto.h"

#include <stdlib.h>
#include <string.h>

static bool valid_abil_name(const char *name)
{
    if (!name || name[0] == '\0') {
        return false;
    }
    size_t len = strlen(name);
    if (len > CNET_ABIL_NAME_MAX) {
        return false;
    }
    for (size_t i = 0u; i < len; i++) {
        char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.')) {
            return false;
        }
    }
    return true;
}

void cnet_abil_table_init(cnet_abil_table *t)
{
    if (!t) {
        return;
    }
    memset(t, 0, sizeof(*t));
    t->next_aid = 1u;
}

cnet_status cnet_abil_validate_def(const cnet_ability *def)
{
    if (!def || !valid_abil_name(def->name) || !def->instances) {
        return CNET_E_INVAL;
    }
    cnet_inst_set insts;
    if (cnet_inst_parse(def->instances, &insts) != CNET_OK) {
        return CNET_E_INVAL;
    }
    if (def->n_ops > 0u && !def->ops) {
        return CNET_E_INVAL;
    }
    for (uint8_t i = 0u; i < def->n_ops; i++) {
        const cnet_op *op = &def->ops[i];
        if (op->id == 0u || !op->name || op->name[0] == '\0' || strlen(op->name) > CNET_OP_NAME_MAX ||
            !op->fn || !op->args || !op->ret) {
            return CNET_E_INVAL;
        }
        if (cnet_sig_syntax_check(op->args) != CNET_OK || cnet_sig_syntax_check(op->ret) != CNET_OK) {
            return CNET_E_INVAL;
        }
        for (uint8_t j = 0u; j < i; j++) {
            if (def->ops[j].id == op->id || strcmp(def->ops[j].name, op->name) == 0) {
                return CNET_E_INVAL;
            }
        }
    }

    if (def->n_events > 0u && !def->events) {
        return CNET_E_INVAL;
    }
    for (uint8_t i = 0u; i < def->n_events; i++) {
        const cnet_evdef *ev = &def->events[i];
        if (ev->id == 0u || !ev->name || ev->name[0] == '\0' || strlen(ev->name) > CNET_OP_NAME_MAX || !ev->fields) {
            return CNET_E_INVAL;
        }
        if (cnet_sig_syntax_check(ev->fields) != CNET_OK) {
            return CNET_E_INVAL;
        }
        for (uint8_t j = 0u; j < i; j++) {
            if (def->events[j].id == ev->id || strcmp(def->events[j].name, ev->name) == 0) {
                return CNET_E_INVAL;
            }
        }
    }

    if (def->n_attrs > 0u && !def->attrs) {
        return CNET_E_INVAL;
    }
    for (uint8_t i = 0u; i < def->n_attrs; i++) {
        const cnet_attr *at = &def->attrs[i];
        if (!at->key || at->key[0] == '\0') {
            return CNET_E_INVAL;
        }
        if (at->kind == CNET_ATTR_STR && !at->s) {
            return CNET_E_INVAL;
        }
        if (at->kind != CNET_ATTR_UINT && at->kind != CNET_ATTR_STR && at->kind != CNET_ATTR_BOOL) {
            return CNET_E_INVAL;
        }
        if (i > 0u && strcmp(def->attrs[i - 1u].key, at->key) >= 0) {
            return CNET_E_INVAL;
        }
    }

    return CNET_OK;
}

cnet_status cnet_abil_register(cnet_abil_table *t, uint8_t plugin_idx, const cnet_ability *def,
                               void *user, cnet_local_abil **out)
{
    if (!t || !def) {
        return CNET_E_INVAL;
    }
    cnet_status st = cnet_abil_validate_def(def);
    if (st != CNET_OK) {
        return st;
    }

    for (size_t i = 0u; i < CNET_MAX_LOCAL_ABILITIES; i++) {
        if (t->items[i].in_use && t->items[i].alive &&
            strcmp(t->items[i].def->name, def->name) == 0) {
            return CNET_E_BUSY;
        }
    }

    size_t slot = CNET_MAX_LOCAL_ABILITIES;
    for (size_t i = 0u; i < CNET_MAX_LOCAL_ABILITIES; i++) {
        if (!t->items[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot == CNET_MAX_LOCAL_ABILITIES) {
        return CNET_E_FULL;
    }

    cnet_local_abil *a = &t->items[slot];
    memset(a, 0, sizeof(*a));
    a->def = def;
    a->user = user;
    a->index = (uint8_t)slot;
    a->plugin_idx = plugin_idx;
    a->in_use = true;
    a->alive = true;
    (void)cnet_inst_parse(def->instances, &a->insts);

    if (t->frozen) {
        if (t->next_aid == 0u) {
            t->next_aid = 1u;
        }
        a->aid = t->next_aid++;
    } else {
        a->aid = 0u;
    }
    t->count++;

    if (out) {
        *out = a;
    }
    return CNET_OK;
}

cnet_status cnet_abil_unregister(cnet_abil_table *t, cnet_local_abil *a)
{
    if (!t || !a) {
        return CNET_E_INVAL;
    }
    if (a < t->items || a >= t->items + CNET_MAX_LOCAL_ABILITIES || !a->in_use) {
        return CNET_E_NOENT;
    }
    a->alive = false;
    return CNET_OK;
}

void cnet_abil_freeze(cnet_abil_table *t)
{
    if (!t || t->frozen) {
        return;
    }
    uint8_t order[CNET_MAX_LOCAL_ABILITIES];
    size_t n = 0u;
    for (size_t i = 0u; i < CNET_MAX_LOCAL_ABILITIES; i++) {
        if (t->items[i].in_use && t->items[i].alive) {
            order[n++] = (uint8_t)i;
        }
    }
    for (size_t i = 1u; i < n; i++) {
        uint8_t key = order[i];
        size_t j = i;
        while (j > 0u && strcmp(t->items[order[j - 1u]].def->name, t->items[key].def->name) > 0) {
            order[j] = order[j - 1u];
            j--;
        }
        order[j] = key;
    }
    for (size_t i = 0u; i < n; i++) {
        t->items[order[i]].aid = (uint16_t)(i + 1u);
    }
    t->next_aid = (uint16_t)(n + 1u);
    t->frozen = true;
}

cnet_local_abil *cnet_abil_by_aid(cnet_abil_table *t, uint16_t aid)
{
    if (!t || aid == 0u) {
        return NULL;
    }
    cnet_local_abil *dead_match = NULL;
    for (size_t i = 0u; i < CNET_MAX_LOCAL_ABILITIES; i++) {
        if (t->items[i].in_use && t->items[i].aid == aid) {
            if (t->items[i].alive) {
                return &t->items[i];
            }
            dead_match = &t->items[i];
        }
    }
    return dead_match;
}

cnet_local_abil *cnet_abil_by_name(cnet_abil_table *t, const char *name)
{
    if (!t || !name) {
        return NULL;
    }
    for (size_t i = 0u; i < CNET_MAX_LOCAL_ABILITIES; i++) {
        if (t->items[i].in_use && t->items[i].alive &&
            strcmp(t->items[i].def->name, name) == 0) {
            return &t->items[i];
        }
    }
    return NULL;
}

const cnet_op *cnet_abil_find_op(const cnet_local_abil *a, uint8_t op_id)
{
    if (!a || !a->def || op_id == 0u) {
        return NULL;
    }
    for (uint8_t i = 0u; i < a->def->n_ops; i++) {
        if (a->def->ops[i].id == op_id) {
            return &a->def->ops[i];
        }
    }
    return NULL;
}

cnet_status cnet_abil_encode_descriptor(const cnet_local_abil *a, cbor_w *w)
{
    if (!a || !a->def || !w) {
        return CNET_E_INVAL;
    }
    const cnet_ability *d = a->def;
    bool has_inst = (d->instances && d->instances[0] != '\0');
    bool has_evs = (d->n_events > 0u);
    bool has_attrs = (d->n_attrs > 0u);
    size_t n_pairs = 4u + (has_inst ? 1u : 0u) + (has_evs ? 1u : 0u) + (has_attrs ? 1u : 0u);

    cbor_w_map(w, n_pairs);
    cbor_w_uint(w, 1u);
    cbor_w_uint(w, a->aid);
    cbor_w_uint(w, 2u);
    cbor_w_cstr(w, d->name);
    cbor_w_uint(w, 3u);
    cbor_w_array(w, 2u);
    cbor_w_uint(w, d->ver_major);
    cbor_w_uint(w, d->ver_minor);

    if (has_inst) {
        cbor_w_uint(w, 4u);
        cbor_w_cstr(w, d->instances);
    }

    cbor_w_uint(w, 5u);
    cbor_w_array(w, d->n_ops);
    for (uint8_t i = 0u; i < d->n_ops; i++) {
        const cnet_op *op = &d->ops[i];
        cbor_w_map(w, 4u);
        cbor_w_uint(w, 1u);
        cbor_w_uint(w, op->id);
        cbor_w_uint(w, 2u);
        cbor_w_cstr(w, op->name);
        cbor_w_uint(w, 3u);
        cbor_w_cstr(w, op->args);
        cbor_w_uint(w, 4u);
        cbor_w_cstr(w, op->ret);
    }

    if (has_evs) {
        cbor_w_uint(w, 6u);
        cbor_w_array(w, d->n_events);
        for (uint8_t i = 0u; i < d->n_events; i++) {
            const cnet_evdef *ev = &d->events[i];
            cbor_w_map(w, 3u);
            cbor_w_uint(w, 1u);
            cbor_w_uint(w, ev->id);
            cbor_w_uint(w, 2u);
            cbor_w_cstr(w, ev->name);
            cbor_w_uint(w, 3u);
            cbor_w_cstr(w, ev->fields);
        }
    }

    if (has_attrs) {
        cbor_w_uint(w, 7u);
        cbor_w_map(w, d->n_attrs);
        for (uint8_t i = 0u; i < d->n_attrs; i++) {
            const cnet_attr *at = &d->attrs[i];
            cbor_w_cstr(w, at->key);
            if (at->kind == CNET_ATTR_UINT) {
                cbor_w_uint(w, at->u);
            } else if (at->kind == CNET_ATTR_BOOL) {
                cbor_w_bool(w, at->u != 0u);
            } else {
                cbor_w_cstr(w, at->s);
            }
        }
    }

    return cbor_w_ok(w) ? CNET_OK : CNET_E_OVERFLOW;
}

cnet_status cnet_abil_compute_hash(const cnet_abil_table *t, uint32_t export_mask, uint8_t out[CNET_HASH_LEN])
{
    if (!t || !out) {
        return CNET_E_INVAL;
    }

    const cnet_local_abil *sel[CNET_MAX_LOCAL_ABILITIES];
    size_t n = 0u;
    for (size_t i = 0u; i < CNET_MAX_LOCAL_ABILITIES; i++) {
        const cnet_local_abil *a = &t->items[i];
        if (a->in_use && a->alive && (export_mask & (1u << a->index)) != 0u) {
            sel[n++] = a;
        }
    }

    for (size_t i = 1u; i < n; i++) {
        const cnet_local_abil *key = sel[i];
        size_t j = i;
        while (j > 0u && sel[j - 1u]->aid > key->aid) {
            sel[j] = sel[j - 1u];
            j--;
        }
        sel[j] = key;
    }

    uint8_t stack_buf[2048];
    uint8_t *buf = stack_buf;
    size_t cap = sizeof(stack_buf);
    bool heap_used = false;

#ifdef CNET_PROFILE_FULL
    size_t want_cap = 32768u;
    uint8_t *heap_buf = (uint8_t *)malloc(want_cap);
    if (heap_buf) {
        buf = heap_buf;
        cap = want_cap;
        heap_used = true;
    }
#endif

    cbor_w w;
    cbor_w_init(&w, buf, cap);
    cbor_w_array(&w, n);
    for (size_t i = 0u; i < n; i++) {
        cnet_status st = cnet_abil_encode_descriptor(sel[i], &w);
        if (st != CNET_OK) {
            if (heap_used) {
                free(buf);
            }
            return st;
        }
    }
    if (!cbor_w_ok(&w)) {
        if (heap_used) {
            free(buf);
        }
        return CNET_E_OVERFLOW;
    }

    uint8_t digest[32];
    cnet_iov iov = {buf, cbor_w_len(&w)};
    cnet_status st = cnet_sha256(&iov, 1u, digest);
    if (heap_used) {
        free(buf);
    }
    if (st != CNET_OK) {
        return st;
    }
    memcpy(out, digest, CNET_HASH_LEN);
    return CNET_OK;
}

uint32_t cnet_export_compute_mask(const cnet_abil_table *t, const cnet_export_rule *rules, size_t n_rules,
                                  const char *peer_name, uint8_t trust, bool dev_export_all, uint32_t *ro_mask_out)
{
    uint32_t ro = 0u;
    uint32_t mask = 0u;
    if (ro_mask_out) {
        *ro_mask_out = 0u;
    }
    if (!t) {
        return 0u;
    }

    uint32_t all_alive = 0u;
    for (size_t i = 0u; i < CNET_MAX_LOCAL_ABILITIES; i++) {
        if (t->items[i].in_use && t->items[i].alive) {
            all_alive |= (1u << t->items[i].index);
        }
    }

    if (trust == 0u) {
        return dev_export_all ? all_alive : 0u;
    }
    if (!rules || n_rules == 0u) {
        return 0u;
    }

    const cnet_export_rule *chosen = NULL;
    if (peer_name && peer_name[0] != '\0') {
        for (size_t i = 0u; i < n_rules; i++) {
            if (rules[i].peer && strcmp(rules[i].peer, peer_name) == 0) {
                chosen = &rules[i];
                break;
            }
        }
    }
    if (!chosen) {
        for (size_t i = 0u; i < n_rules; i++) {
            if (rules[i].peer == NULL) {
                chosen = &rules[i];
                break;
            }
        }
    }
    if (!chosen || !chosen->abilities) {
        return 0u;
    }

    for (size_t k = 0u; k < chosen->n; k++) {
        const char *entry = chosen->abilities[k];
        if (!entry) {
            continue;
        }
        size_t len = strlen(entry);
        bool is_ro = (len > 3u && strcmp(entry + len - 3u, ":ro") == 0);
        size_t name_len = is_ro ? (len - 3u) : len;

        if (name_len == 1u && entry[0] == '*') {
            mask |= all_alive;
            if (is_ro) {
                ro |= all_alive;
            }
            continue;
        }
        for (size_t i = 0u; i < CNET_MAX_LOCAL_ABILITIES; i++) {
            if (t->items[i].in_use && t->items[i].alive) {
                const char *aname = t->items[i].def->name;
                if (strlen(aname) == name_len && memcmp(aname, entry, name_len) == 0) {
                    uint32_t bit = 1u << t->items[i].index;
                    mask |= bit;
                    if (is_ro) {
                        ro |= bit;
                    }
                    break;
                }
            }
        }
    }

    if (ro_mask_out) {
        *ro_mask_out = ro;
    }
    return mask;
}

static cnet_status decode_peer_op(cbor_r *r, cnet_peer_op *op, bool keep)
{
    size_t np = 0u;
    if (!cbor_r_map(r, &np)) {
        return CNET_E_PROTO;
    }
    cnet_peer_op tmp;
    memset(&tmp, 0, sizeof(tmp));
    uint32_t seen = 0u;

    for (size_t i = 0u; i < np; i++) {
        uint64_t k = 0u;
        if (!cbor_r_uint(r, &k)) {
            return CNET_E_PROTO;
        }
        if (k == 1u) {
            uint64_t id = 0u;
            if ((seen & 1u) != 0u || !cbor_r_uint(r, &id) || id == 0u || id > 255u) {
                return CNET_E_PROTO;
            }
            tmp.id = (uint8_t)id;
            seen |= 1u;
        } else if (k == 2u) {
            const char *s = NULL;
            size_t slen = 0u;
            if ((seen & 2u) != 0u || !cbor_r_tstr(r, &s, &slen) || slen == 0u) {
                return CNET_E_PROTO;
            }
            size_t copy = (slen > CNET_OP_NAME_MAX) ? CNET_OP_NAME_MAX : slen;
            memcpy(tmp.name, s, copy);
            tmp.name[copy] = '\0';
            seen |= 2u;
        } else {
            if (!cbor_r_skip(r)) {
                return CNET_E_PROTO;
            }
        }
    }

    if (seen != 3u) {
        return CNET_E_PROTO;
    }
    if (keep && op) {
        *op = tmp;
    }
    return CNET_OK;
}

cnet_status cnet_peer_abil_decode(cbor_r *r, cnet_peer_abil *out)
{
    if (!r || !out) {
        return CNET_E_INVAL;
    }
    memset(out, 0, sizeof(*out));

    size_t np = 0u;
    if (!cbor_r_map(r, &np)) {
        return CNET_E_PROTO;
    }

    uint32_t seen = 0u;
    for (size_t i = 0u; i < np; i++) {
        uint64_t key = 0u;
        if (!cbor_r_uint(r, &key)) {
            return CNET_E_PROTO;
        }
        switch (key) {
        case 1u: {
            uint64_t aid = 0u;
            if ((seen & (1u << 1)) != 0u || !cbor_r_uint(r, &aid) || aid == 0u || aid > 0xFFFFu) {
                return CNET_E_PROTO;
            }
            out->aid = (uint16_t)aid;
            seen |= (1u << 1);
            break;
        }
        case 2u: {
            const char *s = NULL;
            size_t slen = 0u;
            if ((seen & (1u << 2)) != 0u || !cbor_r_tstr(r, &s, &slen) ||
                slen == 0u || slen > CNET_ABIL_NAME_MAX) {
                return CNET_E_PROTO;
            }
            memcpy(out->name, s, slen);
            out->name[slen] = '\0';
            seen |= (1u << 2);
            break;
        }
        case 3u: {
            size_t vn = 0u;
            uint64_t maj = 0u, minv = 0u;
            if ((seen & (1u << 3)) != 0u || !cbor_r_array(r, &vn) || vn != 2u ||
                !cbor_r_uint(r, &maj) || maj > 255u ||
                !cbor_r_uint(r, &minv) || minv > 255u) {
                return CNET_E_PROTO;
            }
            out->ver_major = (uint8_t)maj;
            out->ver_minor = (uint8_t)minv;
            seen |= (1u << 3);
            break;
        }
        case 5u: {
            size_t n_ops = 0u;
            if ((seen & (1u << 5)) != 0u || !cbor_r_array(r, &n_ops)) {
                return CNET_E_PROTO;
            }
            for (size_t k = 0u; k < n_ops; k++) {
                bool keep = (out->n_ops < CNET_MAX_PEER_OPS);
                cnet_peer_op *dst = keep ? &out->ops[out->n_ops] : NULL;
                cnet_status st = decode_peer_op(r, dst, keep);
                if (st != CNET_OK) {
                    return st;
                }
                if (keep) {
                    out->n_ops++;
                }
            }
            seen |= (1u << 5);
            break;
        }
        default:
            if (!cbor_r_skip(r)) {
                return CNET_E_PROTO;
            }
            break;
        }
    }

    uint32_t req = (1u << 1) | (1u << 2) | (1u << 3) | (1u << 5);
    return ((seen & req) == req) ? CNET_OK : CNET_E_PROTO;
}
