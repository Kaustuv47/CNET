#include "cnet/cnet_core.h"

#include <string.h>

static cnet_status core_op_info(const cnet_core *c, const cnet_msg_call *m, cbor_w *results)
{
    cbor_r r;
    cbor_r_init(&r, m->args, m->args_len);
    size_t n = 0u;
    if (!cbor_r_array(&r, &n) || n != 0u || !cbor_r_at_end(&r)) {
        return CNET_E_ARGS;
    }

    cbor_w_array(results, 5u);
    cbor_w_cstr(results, c->name);
    cbor_w_uint(results, c->profile);
    cbor_w_cstr(results, "0.1.0");
    cbor_w_uint(results, cnet_pal_now_ms() / 1000u);
    cbor_w_uint(results, cnet_pal_free_heap());
    return cbor_w_ok(results) ? CNET_OK : CNET_E_OVERFLOW;
}

static cnet_status core_op_ping(const cnet_msg_call *m, cbor_w *results)
{
    cbor_r r;
    cbor_r_init(&r, m->args, m->args_len);
    size_t n = 0u;
    if (!cbor_r_array(&r, &n) || n != 0u || !cbor_r_at_end(&r)) {
        return CNET_E_ARGS;
    }

    cbor_w_array(results, 0u);
    return cbor_w_ok(results) ? CNET_OK : CNET_E_OVERFLOW;
}

static cnet_status core_op_list_abilities(const cnet_core *c, const cnet_session *s,
                                          const cnet_msg_call *m, cbor_w *results)
{
    if (cnet_sig_check_args("index:u8", m->args, m->args_len) != CNET_OK) {
        return CNET_E_ARGS;
    }
    cbor_r r;
    cbor_r_init(&r, m->args, m->args_len);
    size_t n = 0u;
    uint64_t idx = 0u;
    (void)cbor_r_array(&r, &n);
    (void)cbor_r_uint(&r, &idx);

    const cnet_local_abil *exported[CNET_MAX_LOCAL_ABILITIES];
    size_t total = 0u;
    for (size_t i = 0u; i < CNET_MAX_LOCAL_ABILITIES; i++) {
        const cnet_local_abil *a = &c->abil.items[i];
        if (a->in_use && a->alive && (s->exported_mask & (1u << a->index)) != 0u) {
            exported[total++] = a;
        }
    }
    for (size_t i = 1u; i < total; i++) {
        const cnet_local_abil *key = exported[i];
        size_t j = i;
        while (j > 0u && exported[j - 1u]->aid > key->aid) {
            exported[j] = exported[j - 1u];
            j--;
        }
        exported[j] = key;
    }

    if (idx >= total) {
        return CNET_E_NOENT;
    }

    cbor_w_array(results, 2u);
    cbor_w_uint(results, (uint64_t)total);
    cnet_status st = cnet_abil_encode_descriptor(exported[idx], results);
    if (st != CNET_OK) {
        return st;
    }
    return cbor_w_ok(results) ? CNET_OK : CNET_E_OVERFLOW;
}

static cnet_status core_op_time(const cnet_msg_call *m, cbor_w *results)
{
    cbor_r r;
    cbor_r_init(&r, m->args, m->args_len);
    size_t n = 0u;
    if (!cbor_r_array(&r, &n) || n != 0u || !cbor_r_at_end(&r)) {
        return CNET_E_ARGS;
    }

    cbor_w_array(results, 1u);
    cbor_w_uint(results, cnet_pal_now_us());
    return cbor_w_ok(results) ? CNET_OK : CNET_E_OVERFLOW;
}

cnet_status cnet_core_ability_call(cnet_core *c, cnet_session *s, const cnet_msg_call *m, cbor_w *results)
{
    if (!c || !s || !m || !results) {
        return CNET_E_INVAL;
    }
    if (m->instance != 0u) {
        return CNET_E_NOENT;
    }
    switch (m->op_id) {
    case 1u:
        return core_op_info(c, m, results);
    case 2u:
        return core_op_ping(m, results);
    case 3u:
        return core_op_list_abilities(c, s, m, results);
    case 4u:
        return core_op_time(m, results);
    default:
        return CNET_E_NOENT;
    }
}
