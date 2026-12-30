#include "cnet/cnet_core.h"
#include "cnet_internal.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* ---------------- argument cursor ---------------- */

typedef struct arg_cursor {
    const uint8_t *buf;
    size_t         len;
    size_t         rem;
    uint16_t       next_id;
} arg_cursor;

static void arg_cursor_init(arg_cursor *cur, const uint8_t *args_cbor, size_t args_len)
{
    memset(cur, 0, sizeof(*cur));
    cur->buf = args_cbor;
    cur->len = args_len;
    cur->next_id = 1u;
    cbor_r r;
    cbor_r_init(&r, args_cbor, args_len);
    size_t map_n = 0u;
    if (cbor_r_map(&r, &map_n)) {
        cur->rem = map_n;
    } else {
        cur->rem = 0u;
    }
}

static bool arg_find_key(const arg_cursor *cur, uint16_t key_id, cbor_r *val_r_out)
{
    if (!cur || !cur->buf || cur->len == 0u || key_id == 0u) {
        return false;
    }
    cbor_r r;
    cbor_r_init(&r, cur->buf, cur->len);
    size_t np = 0u;
    if (!cbor_r_map(&r, &np)) {
        return false;
    }
    for (size_t i = 0u; i < np; i++) {
        uint64_t k = 0u;
        if (!cbor_r_uint(&r, &k)) {
            return false;
        }
        if (k == (uint64_t)key_id) {
            if (val_r_out) {
                *val_r_out = r;
            }
            return true;
        }
        if (!cbor_r_skip(&r)) {
            return false;
        }
    }
    return false;
}

static cnet_status arg_get_uint(void *impl, uint64_t *v)
{
    arg_cursor *cur = (arg_cursor *)impl;
    cbor_r r;
    if (!cur || !v || !arg_find_key(cur, cur->next_id, &r) || !cbor_r_uint(&r, v)) {
        return CNET_E_ARGS;
    }
    cur->next_id++;
    if (cur->rem > 0u) {
        cur->rem--;
    }
    return CNET_OK;
}

static cnet_status arg_get_int(void *impl, int64_t *v)
{
    arg_cursor *cur = (arg_cursor *)impl;
    cbor_r r;
    if (!cur || !v || !arg_find_key(cur, cur->next_id, &r) || !cbor_r_int(&r, v)) {
        return CNET_E_ARGS;
    }
    cur->next_id++;
    if (cur->rem > 0u) {
        cur->rem--;
    }
    return CNET_OK;
}

static cnet_status arg_get_bool(void *impl, bool *v)
{
    arg_cursor *cur = (arg_cursor *)impl;
    cbor_r r;
    if (!cur || !v || !arg_find_key(cur, cur->next_id, &r) || !cbor_r_bool(&r, v)) {
        return CNET_E_ARGS;
    }
    cur->next_id++;
    if (cur->rem > 0u) {
        cur->rem--;
    }
    return CNET_OK;
}

static cnet_status arg_get_f64(void *impl, double *v)
{
    arg_cursor *cur = (arg_cursor *)impl;
    cbor_r r;
    if (!cur || !v || !arg_find_key(cur, cur->next_id, &r)) {
        return CNET_E_ARGS;
    }
    cbor_type t = cbor_r_peek(&r);
    if (t == CBOR_T_UINT) {
        uint64_t u = 0u;
        if (!cbor_r_uint(&r, &u)) {
            return CNET_E_ARGS;
        }
        *v = (double)u;
    } else if (t == CBOR_T_NINT) {
        int64_t iv = 0;
        if (!cbor_r_int(&r, &iv)) {
            return CNET_E_ARGS;
        }
        *v = (double)iv;
    } else if (!cbor_r_f64(&r, v)) {
        return CNET_E_ARGS;
    }
    cur->next_id++;
    if (cur->rem > 0u) {
        cur->rem--;
    }
    return CNET_OK;
}

static cnet_status arg_get_str(void *impl, const char **s, size_t *n)
{
    arg_cursor *cur = (arg_cursor *)impl;
    cbor_r r;
    if (!cur || !s || !n || !arg_find_key(cur, cur->next_id, &r) || !cbor_r_tstr(&r, s, n)) {
        return CNET_E_ARGS;
    }
    cur->next_id++;
    if (cur->rem > 0u) {
        cur->rem--;
    }
    return CNET_OK;
}

static cnet_status arg_get_bytes(void *impl, const uint8_t **p, size_t *n)
{
    arg_cursor *cur = (arg_cursor *)impl;
    cbor_r r;
    if (!cur || !p || !n || !arg_find_key(cur, cur->next_id, &r) || !cbor_r_bstr(&r, p, n)) {
        return CNET_E_ARGS;
    }
    cur->next_id++;
    if (cur->rem > 0u) {
        cur->rem--;
    }
    return CNET_OK;
}

static size_t arg_remaining(void *impl)
{
    const arg_cursor *cur = (const arg_cursor *)impl;
    return cur ? cur->rem : 0u;
}

static bool arg_try_next(void *impl)
{
    arg_cursor *cur = (arg_cursor *)impl;
    if (!cur) {
        return false;
    }
    if (arg_find_key(cur, cur->next_id, NULL)) {
        return true;
    }
    cur->next_id++;
    return false;
}

static void arg_seek(void *impl, uint16_t arg_id)
{
    arg_cursor *cur = (arg_cursor *)impl;
    if (cur && arg_id > 0u) {
        cur->next_id = arg_id;
    }
}

static const cnet_arg_ops s_arg_ops = {
    arg_get_uint,
    arg_get_int,
    arg_get_bool,
    arg_get_f64,
    arg_get_str,
    arg_get_bytes,
    arg_remaining,
    arg_try_next,
    arg_seek
};

/* ---------------- reply builder ---------------- */

#define REPLY_ENVELOPE_MAX 10u
#define REPLY_SPACE_MARGIN 16u

typedef struct reply_builder {
    uint8_t *buf;
    size_t   payload_cap;
    size_t   items_cap;
    cbor_w   w;
    size_t   count;
} reply_builder;

static void reply_builder_init(reply_builder *rb, uint8_t *buf, size_t payload_cap)
{
    memset(rb, 0, sizeof(*rb));
    rb->buf = buf;
    rb->payload_cap = payload_cap;
    rb->items_cap = (payload_cap > REPLY_ENVELOPE_MAX) ? (payload_cap - REPLY_ENVELOPE_MAX) : 0u;
    cbor_w_init(&rb->w, buf, rb->items_cap);
}

static cnet_status reply_commit(reply_builder *rb, size_t saved_len)
{
    if (!cbor_w_ok(&rb->w) || rb->w.len > rb->items_cap) {
        rb->w.len = saved_len;
        rb->w.ok = true;
        return CNET_E_OVERFLOW;
    }
    rb->count++;
    return CNET_OK;
}

static cnet_status reply_put_uint(void *impl, uint64_t v)
{
    reply_builder *rb = (reply_builder *)impl;
    if (!rb) {
        return CNET_E_INVAL;
    }
    size_t saved = rb->w.len;
    cbor_w_uint(&rb->w, v);
    return reply_commit(rb, saved);
}

static cnet_status reply_put_int(void *impl, int64_t v)
{
    reply_builder *rb = (reply_builder *)impl;
    if (!rb) {
        return CNET_E_INVAL;
    }
    size_t saved = rb->w.len;
    cbor_w_int(&rb->w, v);
    return reply_commit(rb, saved);
}

static cnet_status reply_put_bool(void *impl, bool v)
{
    reply_builder *rb = (reply_builder *)impl;
    if (!rb) {
        return CNET_E_INVAL;
    }
    size_t saved = rb->w.len;
    cbor_w_bool(&rb->w, v);
    return reply_commit(rb, saved);
}

static cnet_status reply_put_f64(void *impl, double v)
{
    reply_builder *rb = (reply_builder *)impl;
    if (!rb) {
        return CNET_E_INVAL;
    }
    size_t saved = rb->w.len;
    cbor_w_f64(&rb->w, v);
    return reply_commit(rb, saved);
}

static cnet_status reply_put_str(void *impl, const char *s, size_t n)
{
    reply_builder *rb = (reply_builder *)impl;
    if (!rb || (!s && n > 0u)) {
        return CNET_E_INVAL;
    }
    size_t saved = rb->w.len;
    cbor_w_tstr(&rb->w, s ? s : "", n);
    return reply_commit(rb, saved);
}

static cnet_status reply_put_bytes(void *impl, const uint8_t *p, size_t n)
{
    reply_builder *rb = (reply_builder *)impl;
    if (!rb || (!p && n > 0u)) {
        return CNET_E_INVAL;
    }
    size_t saved = rb->w.len;
    cbor_w_bstr(&rb->w, p ? p : (const uint8_t *)"", n);
    return reply_commit(rb, saved);
}

static size_t reply_space(void *impl)
{
    const reply_builder *rb = (const reply_builder *)impl;
    if (!rb || rb->payload_cap <= rb->w.len + REPLY_SPACE_MARGIN) {
        return 0u;
    }
    return rb->payload_cap - REPLY_SPACE_MARGIN - rb->w.len;
}

static const cnet_reply_ops s_reply_ops = {
    reply_put_uint,
    reply_put_int,
    reply_put_bool,
    reply_put_f64,
    reply_put_str,
    reply_put_bytes,
    reply_space
};

static cnet_status reply_builder_finalize(reply_builder *rb, size_t *out_len)
{
    uint8_t hdr[8];
    cbor_w hw;
    cbor_w_init(&hw, hdr, sizeof(hdr));
    cbor_w_array(&hw, rb->count);
    if (!cbor_w_ok(&hw)) {
        return CNET_E_OVERFLOW;
    }
    size_t hlen = cbor_w_len(&hw);
    size_t items_len = rb->w.len;
    if (hlen + items_len > rb->payload_cap) {
        return CNET_E_OVERFLOW;
    }
    if (items_len > 0u) {
        memmove(rb->buf + hlen, rb->buf, items_len);
    }
    memcpy(rb->buf, hdr, hlen);
    *out_len = hlen + items_len;
    return CNET_OK;
}

/* ---------------- reply & dedup slot helpers ---------------- */

static cnet_path *resolve_reply_path(cnet_core *c, cnet_session *s, int16_t idx, uint32_t gen)
{
    if (idx >= 0 && idx < CNET_MAX_PATHS) {
        cnet_path *cand = &c->paths[idx];
        if (cand->state != CNET_PS_IDLE && cand->gen == gen && cand->session_idx == (int16_t)s->index) {
            return cand;
        }
    }
    return cnet_sess_active_path(c, s);
}

static size_t peer_payload_limit(const cnet_core *c, const cnet_session *s, const cnet_path *p)
{
    uint16_t mf = cnet_sess_path_max_frame(c, s, p);
    if (mf > CNET_HDR_SIZE + CNET_TAG_SIZE) {
        size_t pl = (size_t)mf - CNET_HDR_SIZE - CNET_TAG_SIZE;
        return (pl < CNET_MAX_PAYLOAD) ? pl : CNET_MAX_PAYLOAD;
    }
    return CNET_MAX_PAYLOAD;
}

static cnet_reply_slot *find_reply_slot(cnet_session *s, uint32_t call_id)
{
    for (size_t i = 0u; i < CNET_DEDUP_SLOTS; i++) {
        if (s->reply_slots[i].used && s->reply_slots[i].call_id == call_id) {
            return &s->reply_slots[i];
        }
    }
    return NULL;
}

static size_t alloc_reply_slot_idx(cnet_session *s)
{
    for (size_t i = 0u; i < CNET_DEDUP_SLOTS; i++) {
        if (!s->reply_slots[i].used) {
            return i;
        }
    }
    /* Never evict an in-flight slot; evict the oldest finished slot. */
    size_t oldest = CNET_DEDUP_SLOTS;
    for (size_t i = 0u; i < CNET_DEDUP_SLOTS; i++) {
        if (s->reply_slots[i].used && !s->reply_slots[i].in_flight) {
            if (oldest == CNET_DEDUP_SLOTS ||
                (int32_t)(s->reply_slots[i].done_ms - s->reply_slots[oldest].done_ms) < 0) {
                oldest = i;
            }
        }
    }
    return oldest;
}

static uint32_t *find_or_alloc_last_mut(cnet_session *s, uint16_t aid, uint16_t inst)
{
    for (size_t i = 0u; i < CNET_MAX_LAST_MUT; i++) {
        if (s->last_mut[i].used && s->last_mut[i].aid == aid && s->last_mut[i].inst == inst) {
            return &s->last_mut[i].call_id;
        }
    }
    for (size_t i = 0u; i < CNET_MAX_LAST_MUT; i++) {
        if (!s->last_mut[i].used) {
            s->last_mut[i].used = true;
            s->last_mut[i].aid = aid;
            s->last_mut[i].inst = inst;
            s->last_mut[i].call_id = 0u;
            return &s->last_mut[i].call_id;
        }
    }
    /* Evict entry with lowest call_id (serial-number compare) */
    size_t ev = 0u;
    for (size_t i = 1u; i < CNET_MAX_LAST_MUT; i++) {
        if ((int32_t)(s->last_mut[i].call_id - s->last_mut[ev].call_id) < 0) {
            ev = i;
        }
    }
    s->last_mut[ev].used = true;
    s->last_mut[ev].aid = aid;
    s->last_mut[ev].inst = inst;
    s->last_mut[ev].call_id = 0u;
    return &s->last_mut[ev].call_id;
}

static void send_reply_frame(cnet_core *c, cnet_session *s, cnet_path *dst, uint32_t call_id,
                             cnet_status st, const uint8_t *results_cbor, size_t results_len,
                             bool urgent)
{
    static const uint8_t empty_arr[1] = {0x80u};
    cnet_msg_reply mr;
    mr.call_id = call_id;
    mr.status = cnet_status_to_wire(st);
    if (mr.status == CNET_OK && results_cbor && results_len > 0u) {
        mr.results = results_cbor;
        mr.results_len = results_len;
    } else {
        mr.results = empty_arr;
        mr.results_len = sizeof(empty_arr);
    }

    uint8_t payload[CNET_MAX_PAYLOAD];
    cbor_w w;
    cbor_w_init(&w, payload, sizeof(payload));
    if (cnet_wire_enc_reply(&w, &mr) != CNET_OK) {
        return;
    }
    size_t plen = cbor_w_len(&w);
    uint8_t qos = CNET_QOS(urgent ? CNET_QOS_RT : CNET_QOS_REL, 0u);
    cnet_path *target = (dst && dst->state != CNET_PS_IDLE) ? dst : cnet_sess_active_path(c, s);
    cnet_status sst = cnet_sess_send_on(c, s, target, CNET_T_REPLY, qos, payload, plen);
    if (sst == CNET_E_TOO_BIG && mr.status != CNET_E_TOO_BIG) {
        mr.status = CNET_E_TOO_BIG;
        mr.results = empty_arr;
        mr.results_len = sizeof(empty_arr);
        cbor_w_init(&w, payload, sizeof(payload));
        if (cnet_wire_enc_reply(&w, &mr) == CNET_OK) {
            (void)cnet_sess_send_on(c, s, target, CNET_T_REPLY, CNET_QOS(CNET_QOS_RT, 0u), payload, cbor_w_len(&w));
        }
    }
}

static void record_reply_slot_done(cnet_session *s, uint32_t call_id, cnet_status st,
                                   const uint8_t *results_cbor, size_t results_len, uint32_t now_ms)
{
    cnet_reply_slot *rs = find_reply_slot(s, call_id);
    if (!rs) {
        return;
    }
    rs->in_flight = false;
    rs->done_ms = now_ms;
    rs->status = cnet_status_to_wire(st);
    rs->inline_len = 0u;
    rs->result_truncated = false;
    if (rs->status == CNET_OK && results_len > 0u) {
        if (results_len <= sizeof(rs->inline_res) && results_cbor) {
            memcpy(rs->inline_res, results_cbor, results_len);
            rs->inline_len = (uint8_t)results_len;
        } else {
            rs->result_truncated = true;
        }
    }
}

static void finish_call_and_reply(cnet_core *c, cnet_session *s, cnet_path *dst, uint32_t call_id,
                                  uint32_t deadline_abs_ms, cnet_status st,
                                  const uint8_t *results_cbor, size_t results_len, bool urgent)
{
    uint32_t now = cnet_pal_now_ms();
    cnet_status final_st = ((int32_t)(now - deadline_abs_ms) > 0) ? CNET_E_TIMEOUT : st;
    record_reply_slot_done(s, call_id, final_st, results_cbor, results_len, now);
    if (final_st == CNET_OK) {
        send_reply_frame(c, s, dst, call_id, CNET_OK, results_cbor, results_len, urgent);
    } else {
        send_reply_frame(c, s, dst, call_id, final_st, NULL, 0u, urgent);
    }
}

/* ---------------- blocking worker job ---------------- */

typedef struct blk_job_hdr {
    cnet_core     *core;
    cnet_ctx      *ctx;
    const cnet_op *op;
    void          *op_user;
    uint16_t       session;
    uint32_t       gen;
    uint16_t       aid;
    uint16_t       instance;
    uint8_t        op_id;
    uint32_t       call_id;
    uint32_t       op_timeout_ms;
    uint16_t       peer_payload_cap;
    uint16_t       args_len;
    char           peer_name[CNET_NAME_MAX + 1];
} blk_job_hdr;

static void worker_job_fn(void *arg)
{
    cnet_blk *job_blk = (cnet_blk *)arg;
    if (!job_blk) {
        return;
    }

    blk_job_hdr hdr;
    memcpy(&hdr, job_blk->data, sizeof(hdr));
    const uint8_t *args_ptr = job_blk->data + sizeof(hdr);

    cnet_blk *res_blk = cnet_blk_alloc();
    cnet_status st = CNET_OK;

    if (!res_blk) {
        st = CNET_E_BUSY;
    } else {
        arg_cursor ac;
        arg_cursor_init(&ac, args_ptr, hdr.args_len);
        cnet_args args = {&s_arg_ops, &ac};

        size_t pcap = hdr.peer_payload_cap;
        if (pcap > CNET_BLK_SIZE) {
            pcap = CNET_BLK_SIZE;
        }
        reply_builder rb;
        reply_builder_init(&rb, res_blk->data, pcap);
        cnet_reply reply = {&s_reply_ops, &rb};

        cnet_call call_info;
        call_info.session = hdr.session;
        call_info.ability_id = hdr.aid;
        call_info.instance = hdr.instance;
        call_info.op_id = hdr.op_id;
        call_info.call_id = hdr.call_id;
        call_info.op_timeout_ms = hdr.op_timeout_ms;
        call_info.peer_name = hdr.peer_name;

        st = hdr.op->fn(hdr.ctx, hdr.op_user, &call_info, &args, &reply);
        if (st == CNET_OK) {
            size_t final_len = 0u;
            cnet_status fst = reply_builder_finalize(&rb, &final_len);
            if (fst == CNET_OK) {
                res_blk->len = (uint16_t)final_len;
            } else {
                st = fst;
                cnet_blk_free(res_blk);
                res_blk = NULL;
            }
        } else {
            cnet_blk_free(res_blk);
            res_blk = NULL;
        }
    }

    cnet_blk_free(job_blk);

    cnet_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = CNET_EV_CALL_DONE;
    ev.u.done.session = hdr.session;
    ev.u.done.gen = hdr.gen;
    ev.u.done.call_id = hdr.call_id;
    ev.u.done.status = st;
    ev.u.done.results = res_blk;

    if (!hdr.core || !hdr.core->queue || !cnet_pal_queue_post(hdr.core->queue, &ev, 1000u)) {
        cnet_blk_free(res_blk);
    }
}

/* ---------------- dispatcher entrypoints ---------------- */

void cnet_dispatch_call(cnet_core *c, cnet_session *s, cnet_path *src_path, const cnet_msg_call *m)
{
    if (!c || !s || !m) {
        return;
    }
    if (s->state != CNET_SS_READY) {
        CNET_LOGW("disp", "drop CALL cid=%u on session %u in state %d",
                  (unsigned)m->call_id, (unsigned)s->index, (int)s->state);
        return;
    }

    /* Step 1: check reply_slots FIRST (duplicate delivery of in-flight or completed mutating call) */
    cnet_reply_slot *rs = find_reply_slot(s, m->call_id);
    if (rs) {
        if (rs->in_flight) {
            for (size_t i = 0u; i < CNET_MAX_CALLS; i++) {
                if (s->in_calls[i].used && s->in_calls[i].call_id == m->call_id) {
                    s->in_calls[i].reply_path_idx = src_path ? (int16_t)src_path->index : -1;
                    s->in_calls[i].reply_path_gen = src_path ? src_path->gen : 0u;
                    break;
                }
            }
            uint8_t buf[16];
            cbor_w w;
            cbor_w_init(&w, buf, sizeof(buf));
            if (cnet_wire_enc_u32(&w, m->call_id) == CNET_OK) {
                (void)cnet_sess_send_on(c, s, src_path, CNET_T_CALL_ACK, CNET_QOS(CNET_QOS_RT, 0u),
                                        buf, cbor_w_len(&w));
            }
        } else if (rs->status == CNET_OK && rs->result_truncated) {
            send_reply_frame(c, s, src_path, m->call_id, CNET_E_INDETERMINATE, NULL, 0u, false);
        } else {
            send_reply_frame(c, s, src_path, m->call_id, rs->status,
                             rs->inline_len ? rs->inline_res : NULL, rs->inline_len, false);
        }
        return;
    }

    /* Step 2: compute operation timeout deadline */
    uint32_t dms = m->op_timeout_ms;
    if (dms == 0u) {
        dms = CNET_DEFAULT_OP_TIMEOUT_MS;
    } else if (dms > CNET_MAX_OP_TIMEOUT_MS) {
        dms = CNET_MAX_OP_TIMEOUT_MS;
    }
    uint32_t now = cnet_pal_now_ms();
    uint32_t deadline_abs = now + dms;
    size_t pcap = peer_payload_limit(c, s, src_path);

    /* Step 3: aid == 0 is implicit core ability on instance 0 */
    if (m->aid == 0u) {
        if (m->instance != 0u) {
            send_reply_frame(c, s, src_path, m->call_id, CNET_E_NOENT, NULL, 0u, false);
            return;
        }
        uint8_t core_res[CNET_MAX_PAYLOAD];
        size_t res_cap = (pcap > 7u) ? (pcap - 7u) : pcap;
        cbor_w rw;
        cbor_w_init(&rw, core_res, res_cap);
        cnet_status st = cnet_core_ability_call(c, s, m, &rw);
        finish_call_and_reply(c, s, src_path, m->call_id, deadline_abs, st, core_res, cbor_w_len(&rw), false);
        return;
    }

    /* Step 4: resolve ability, check alive & export mask */
    cnet_local_abil *a = cnet_abil_by_aid(&c->abil, m->aid);
    if (!a) {
        send_reply_frame(c, s, src_path, m->call_id, CNET_E_NOENT, NULL, 0u, false);
        return;
    }
    if (!a->alive) {
        send_reply_frame(c, s, src_path, m->call_id, CNET_E_GONE, NULL, 0u, false);
        return;
    }
    uint32_t bit = 1u << a->index;
    if ((s->exported_mask & bit) == 0u) {
        send_reply_frame(c, s, src_path, m->call_id, CNET_E_PERM, NULL, 0u, false);
        return;
    }

    /* Step 5: verify instance has this ability bound */
    if (!cnet_inst_has_ability(&c->abil, m->instance, a->index)) {
        send_reply_frame(c, s, src_path, m->call_id, CNET_E_NOENT, NULL, 0u, false);
        return;
    }

    /* Step 6: find op and check :ro mutating restriction */
    const cnet_op *op = cnet_abil_find_op(a, m->op_id);
    if (!op || !op->fn) {
        send_reply_frame(c, s, src_path, m->call_id, CNET_E_NOENT, NULL, 0u, false);
        return;
    }
    bool mutating = ((op->flags & CNET_OPF_MUTATING) != 0u);
    bool urgent = ((op->flags & CNET_OPF_URGENT) != 0u);
    if (mutating && (s->ro_mask & bit) != 0u) {
        send_reply_frame(c, s, src_path, m->call_id, CNET_E_PERM, NULL, 0u, urgent);
        return;
    }

    /* Step 7: check argument types & counts against signature */
    if (cnet_sig_check_args(op->args, m->args, m->args_len) != CNET_OK) {
        send_reply_frame(c, s, src_path, m->call_id, CNET_E_ARGS, NULL, 0u, urgent);
        return;
    }

    /* Step 8: allocate in_calls slot */
    size_t slot = CNET_MAX_CALLS;
    for (size_t i = 0u; i < CNET_MAX_CALLS; i++) {
        if (!s->in_calls[i].used) {
            slot = i;
            break;
        }
    }
    if (slot == CNET_MAX_CALLS) {
        send_reply_frame(c, s, src_path, m->call_id, CNET_E_BUSY, NULL, 0u, urgent);
        return;
    }

    /* Step 9: exactly-once admission for mutating calls */
    size_t rslot = CNET_DEDUP_SLOTS;
    if (mutating) {
        rslot = alloc_reply_slot_idx(s);
        uint32_t *last_mut = find_or_alloc_last_mut(s, m->aid, m->instance);
        cnet_admit adm = cnet_call_admit(&s->cw, last_mut, m->call_id, true, rslot < CNET_DEDUP_SLOTS);
        if (adm != CNET_ADMIT_RUN) {
            cnet_status ast = CNET_E_BUSY;
            if (adm == CNET_ADMIT_INDETERMINATE) {
                ast = CNET_E_INDETERMINATE;
            } else if (adm == CNET_ADMIT_CANCELLED) {
                ast = CNET_E_CANCELLED;
            } else if (adm == CNET_ADMIT_SUPERSEDED) {
                ast = CNET_E_SUPERSEDED;
            }
            send_reply_frame(c, s, src_path, m->call_id, ast, NULL, 0u, urgent);
            return;
        }
        cnet_reply_slot *nrs = &s->reply_slots[rslot];
        memset(nrs, 0, sizeof(*nrs));
        nrs->used = true;
        nrs->in_flight = true;
        nrs->call_id = m->call_id;
    }

    cnet_call_in *in = &s->in_calls[slot];
    in->used = true;
    in->blocking = ((op->flags & CNET_OPF_BLOCKING) != 0u);
    in->mutating = mutating;
    in->ack_sent = false;
    in->call_id = m->call_id;
    in->start_ms = now;
    in->deadline_abs_ms = deadline_abs;
    in->reply_path_idx = src_path ? (int16_t)src_path->index : -1;
    in->reply_path_gen = src_path ? src_path->gen : 0u;

    cnet_ctx *ctx = (a->plugin_idx < CNET_MAX_PLUGINS) ? c->plugins[a->plugin_idx].ctx : NULL;

    /* Step 10a: BLOCKING op -> offload to worker pool */
    if (in->blocking) {
        if (m->args_len > CNET_BLK_SIZE - sizeof(blk_job_hdr)) {
            in->used = false;
            in->blocking = false;
            record_reply_slot_done(s, m->call_id, CNET_E_OVERFLOW, NULL, 0u, now);
            send_reply_frame(c, s, src_path, m->call_id, CNET_E_OVERFLOW, NULL, 0u, urgent);
            return;
        }
        cnet_blk *job_blk = cnet_blk_alloc();
        if (!job_blk) {
            in->used = false;
            in->blocking = false;
            record_reply_slot_done(s, m->call_id, CNET_E_BUSY, NULL, 0u, now);
            send_reply_frame(c, s, src_path, m->call_id, CNET_E_BUSY, NULL, 0u, urgent);
            return;
        }

        blk_job_hdr hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.core = c;
        hdr.ctx = ctx;
        hdr.op = op;
        hdr.op_user = a->user;
        hdr.session = s->index;
        hdr.gen = s->gen;
        hdr.aid = m->aid;
        hdr.instance = m->instance;
        hdr.op_id = m->op_id;
        hdr.call_id = m->call_id;
        hdr.op_timeout_ms = dms;
        hdr.peer_payload_cap = (uint16_t)pcap;
        hdr.args_len = (uint16_t)m->args_len;
        memcpy(hdr.peer_name, s->peer_name, sizeof(hdr.peer_name));

        memcpy(job_blk->data, &hdr, sizeof(hdr));
        if (m->args_len > 0u) {
            memcpy(job_blk->data + sizeof(hdr), m->args, m->args_len);
        }
        job_blk->len = (uint16_t)(sizeof(hdr) + m->args_len);

        cnet_status wst = cnet_pal_worker_submit(worker_job_fn, job_blk);
        if (wst != CNET_OK) {
            cnet_blk_free(job_blk);
            in->used = false;
            in->blocking = false;
            record_reply_slot_done(s, m->call_id, wst, NULL, 0u, now);
            send_reply_frame(c, s, src_path, m->call_id, wst, NULL, 0u, urgent);
        }
        return;
    }

    /* Step 10b: synchronous op on core thread */
    arg_cursor ac;
    arg_cursor_init(&ac, m->args, m->args_len);
    cnet_args args = {&s_arg_ops, &ac};

    uint8_t items_buf[CNET_MAX_PAYLOAD];
    reply_builder rb;
    reply_builder_init(&rb, items_buf, pcap);
    cnet_reply reply = {&s_reply_ops, &rb};

    cnet_call call_info;
    call_info.session = s->index;
    call_info.ability_id = m->aid;
    call_info.instance = m->instance;
    call_info.op_id = m->op_id;
    call_info.call_id = m->call_id;
    call_info.op_timeout_ms = dms;
    call_info.peer_name = s->peer_name;

    cnet_status st = op->fn(ctx, a->user, &call_info, &args, &reply);
    size_t final_len = 0u;
    if (st == CNET_OK) {
        cnet_status fst = reply_builder_finalize(&rb, &final_len);
        if (fst != CNET_OK) {
            st = fst;
        }
    }

    in->used = false;
    in->blocking = false;
    finish_call_and_reply(c, s, src_path, m->call_id, deadline_abs, st, items_buf, final_len, urgent);
}

void cnet_dispatch_call_done(cnet_core *c, const cnet_event *ev)
{
    if (!ev) {
        return;
    }
    cnet_blk *res_blk = ev->u.done.results;
    if (!c || ev->u.done.session >= CNET_MAX_SESSIONS) {
        cnet_blk_free(res_blk);
        return;
    }

    cnet_session *s = &c->sessions[ev->u.done.session];
    if ((s->state != CNET_SS_READY && s->state != CNET_SS_GRACE) || s->gen != ev->u.done.gen) {
        cnet_blk_free(res_blk);
        return;
    }

    cnet_call_in *in = NULL;
    for (size_t i = 0u; i < CNET_MAX_CALLS; i++) {
        if (s->in_calls[i].used && s->in_calls[i].blocking &&
            s->in_calls[i].call_id == ev->u.done.call_id) {
            in = &s->in_calls[i];
            break;
        }
    }
    if (!in) {
        cnet_blk_free(res_blk);
        return;
    }

    uint32_t deadline_abs = in->deadline_abs_ms;
    cnet_path *dst = resolve_reply_path(c, s, in->reply_path_idx, in->reply_path_gen);
    in->used = false;
    in->blocking = false;

    const uint8_t *res_data = res_blk ? res_blk->data : NULL;
    size_t res_len = res_blk ? res_blk->len : 0u;
    finish_call_and_reply(c, s, dst, ev->u.done.call_id, deadline_abs,
                          ev->u.done.status, res_data, res_len, false);
    cnet_blk_free(res_blk);
}

void cnet_dispatch_reply(cnet_core *c, cnet_session *s, cnet_path *src_path, const cnet_msg_reply *m)
{
    if (!c || !s || !m || (s->state != CNET_SS_READY && s->state != CNET_SS_GRACE)) {
        return;
    }
    uint32_t now = cnet_pal_now_ms();
    for (size_t i = 0u; i < CNET_MAX_CALLS; i++) {
        cnet_call_out *oc = &s->out_calls[i];
        if (oc->used && oc->call_id == m->call_id) {
            if (!oc->acked && oc->sent_ms != 0u && src_path &&
                oc->sent_path_idx == src_path->index && oc->sent_path_gen == src_path->gen) {
                src_path->reliability = cnet_rel_step(src_path->reliability, true);
                src_path->health = cnet_health_update(src_path->health, src_path->reliability);
            }
            cnet_call_cb cb = oc->cb;
            void *user = oc->user;
            cnet_blk_free(oc->retx_blk);
            memset(oc, 0, sizeof(*oc));
            (void)now;
            if (cb) {
                cb(user, m->status, m->results, m->results_len);
            }
            return;
        }
    }
}

void cnet_dispatch_call_ack(cnet_core *c, cnet_session *s, cnet_path *src_path, uint32_t call_id)
{
    (void)c;
    if (!s || (s->state != CNET_SS_READY && s->state != CNET_SS_GRACE)) {
        return;
    }
    uint32_t now = cnet_pal_now_ms();
    for (size_t i = 0u; i < CNET_MAX_CALLS; i++) {
        cnet_call_out *oc = &s->out_calls[i];
        if (oc->used && oc->call_id == call_id) {
            if (!oc->acked && oc->sent_ms != 0u && src_path &&
                oc->sent_path_idx == src_path->index && oc->sent_path_gen == src_path->gen) {
                cnet_rtt_update(&src_path->rtt_inited, &src_path->srtt8, &src_path->rttvar4,
                                now - oc->sent_ms);
                src_path->reliability = cnet_rel_step(src_path->reliability, true);
                src_path->health = cnet_health_update(src_path->health, src_path->reliability);
            }
            oc->acked = true;
            return;
        }
    }
}

void cnet_dispatch_event(cnet_core *c, cnet_session *s, const cnet_msg_event *m)
{
    if (!c || !s || !m || (s->state != CNET_SS_READY && s->state != CNET_SS_GRACE)) {
        return;
    }
    if (c->ev_cb) {
        c->ev_cb(c->ev_user, s, m->aid, m->instance, m->ev_id,
                 m->fields, m->fields_len, m->ts_us);
    }
}

void cnet_dispatch_cancel(cnet_core *c, cnet_session *s, uint32_t call_id)
{
    (void)c;
    if (!s || (s->state != CNET_SS_READY && s->state != CNET_SS_GRACE)) {
        return;
    }
    /* Record cancel in call window so a late-arriving CALL returns CANCELLED */
    cnet_cw_mark(&s->cw, call_id, true);
    for (size_t i = 0u; i < CNET_MAX_CALLS; i++) {
        if (s->in_calls[i].used && s->in_calls[i].call_id == call_id) {
            s->in_calls[i].used = false;
            s->in_calls[i].blocking = false;
            return;
        }
    }
}

void cnet_dispatch_on_path_change(cnet_core *c, cnet_session *s)
{
    if (!c || !s || s->state != CNET_SS_READY) {
        return;
    }
    cnet_path *act = cnet_sess_active_path(c, s);
    if (!act) {
        return;
    }

    /* Retransmit unreplied outgoing calls in ascending call_id order */
    size_t order[CNET_MAX_CALLS];
    size_t n = 0u;
    for (size_t i = 0u; i < CNET_MAX_CALLS; i++) {
        cnet_call_out *oc = &s->out_calls[i];
        if (oc->used && oc->retx_blk && oc->sealed_once) {
            cnet_path *lt = cnet_sess_select_lane_path(c, s, oc->urgent ? CNET_TX_LANE_RT : CNET_TX_LANE_REL);
            if (!lt) {
                lt = act;
            }
            if (oc->sent_path_idx != lt->index || oc->sent_path_gen != lt->gen) {
                order[n++] = i;
            }
        }
    }
    for (size_t i = 1u; i < n; i++) {
        size_t key = order[i];
        size_t j = i;
        while (j > 0u && (int32_t)(s->out_calls[order[j - 1u]].call_id - s->out_calls[key].call_id) > 0) {
            order[j] = order[j - 1u];
            j--;
        }
        order[j] = key;
    }
    for (size_t k = 0u; k < n; k++) {
        cnet_call_out *oc = &s->out_calls[order[k]];
        oc->sent_ms = 0u; /* never sample RTT from a retransmit */
        cnet_status st = cnet_sess_send_call(c, s, NULL, CNET_QOS(oc->urgent ? CNET_QOS_RT : CNET_QOS_REL, 0u),
                                             oc->call_id, (uint16_t)order[k],
                                             oc->retx_blk->data, oc->retx_blk->len);
        if (st == CNET_E_TOO_BIG) {
            cnet_call_cb cb = oc->cb;
            void *user = oc->user;
            cnet_blk_free(oc->retx_blk);
            memset(oc, 0, sizeof(*oc));
            if (cb) {
                cb(user, CNET_E_TOO_BIG, NULL, 0u);
            }
        }
    }
}

void cnet_dispatch_fail_all(cnet_core *c, cnet_session *s, cnet_status st)
{
    (void)c;
    if (!s) {
        return;
    }
    for (size_t i = 0u; i < CNET_MAX_CALLS; i++) {
        cnet_call_out *oc = &s->out_calls[i];
        if (oc->used) {
            cnet_call_cb cb = oc->cb;
            void *user = oc->user;
            cnet_status call_st = (oc->mutating && oc->sealed_once) ? CNET_E_INDETERMINATE : st;
            cnet_blk_free(oc->retx_blk);
            memset(oc, 0, sizeof(*oc));
            if (cb) {
                cb(user, call_st, NULL, 0u);
            }
        }
        s->in_calls[i].used = false;
        s->in_calls[i].blocking = false;
    }
}

/* ---------------- outgoing calls ---------------- */

static bool session_has_peer_aid(const cnet_session *s, uint16_t aid)
{
    if (aid == 0u) {
        return true;
    }
    for (uint8_t i = 0u; i < s->n_peer_abil; i++) {
        if (s->peer_abil[i].aid == aid) {
            return true;
        }
    }
    return false;
}

cnet_status cnet_core_call_ex(cnet_core *c, cnet_session *s, uint16_t aid, uint16_t inst, uint8_t op_id,
                              const uint8_t *args_cbor, size_t args_len, uint32_t op_timeout_ms,
                              uint8_t op_flags, cnet_call_cb cb, void *user)
{
    if (!c || !s || (!args_cbor && args_len > 0u)) {
        return CNET_E_INVAL;
    }
    if (s->state != CNET_SS_READY && s->state != CNET_SS_GRACE) {
        return CNET_E_STATE;
    }
    if (!session_has_peer_aid(s, aid)) {
        return CNET_E_NOENT;
    }

    size_t slot = CNET_MAX_CALLS;
    for (size_t i = 0u; i < CNET_MAX_CALLS; i++) {
        if (!s->out_calls[i].used) {
            slot = i;
            break;
        }
    }
    if (slot == CNET_MAX_CALLS) {
        return CNET_E_BUSY;
    }

    if (s->next_call_id == 0u) {
        s->next_call_id = 1u;
    }
    uint32_t call_id = s->next_call_id;
    bool mutating = ((op_flags & CNET_OPF_MUTATING) != 0u);
    bool urgent = ((op_flags & CNET_OPF_URGENT) != 0u);

    /* Hold back new mutating calls while oldest un-acked mutating call is >= 32 ids behind */
    if (mutating) {
        for (size_t i = 0u; i < CNET_MAX_CALLS; i++) {
            const cnet_call_out *oc = &s->out_calls[i];
            if (oc->used && oc->mutating && !oc->acked && (int32_t)(call_id - oc->call_id) >= 32) {
                return CNET_E_BUSY;
            }
        }
    }

    s->next_call_id++;
    if (s->next_call_id == 0u) {
        s->next_call_id = 1u;
    }

    uint32_t dms = op_timeout_ms;
    if (dms == 0u) {
        dms = CNET_DEFAULT_OP_TIMEOUT_MS;
    } else if (dms > CNET_MAX_OP_TIMEOUT_MS) {
        dms = CNET_MAX_OP_TIMEOUT_MS;
    }

    static const uint8_t empty_map[1] = {0xA0u};
    cnet_msg_call mc;
    mc.call_id = call_id;
    mc.aid = aid;
    mc.instance = inst;
    mc.op_id = op_id;
    mc.op_timeout_ms = dms;
    if (args_cbor && args_len > 0u) {
        mc.args = args_cbor;
        mc.args_len = args_len;
    } else {
        mc.args = empty_map;
        mc.args_len = sizeof(empty_map);
    }

    uint8_t payload[CNET_MAX_PAYLOAD];
    cbor_w w;
    cbor_w_init(&w, payload, sizeof(payload));
    cnet_status est = cnet_wire_enc_call(&w, &mc);
    if (est != CNET_OK) {
        return est;
    }

    size_t plen = cbor_w_len(&w);
    cnet_path *ap = cnet_sess_active_path(c, s);
    bool is_enc = ap ? ap->enc : (s->auth_mode == CNET_AUTH_PSK);
    size_t wire_len = plen + CNET_HDR_SIZE + (is_enc ? CNET_TAG_SIZE : 0u);
    size_t eff_mf = cnet_sess_path_max_frame(c, s, ap);
    if (wire_len > eff_mf) {
        return CNET_E_OVERFLOW;
    }

    cnet_blk *retx_blk = NULL;
    if (mutating || (ap && ap->link && ap->link->ops &&
                     (ap->link->ops->caps.flags & CNET_LINKF_RELIABLE_ORDERED) == 0u)) {
        retx_blk = cnet_blk_alloc();
        if (retx_blk) {
            memcpy(retx_blk->data, payload, plen);
            retx_blk->len = (uint16_t)plen;
        }
    }

    cnet_call_out *oc = &s->out_calls[slot];
    memset(oc, 0, sizeof(*oc));
    oc->used = true;
    oc->mutating = mutating;
    oc->urgent = urgent;
    oc->aid = aid;
    oc->inst = inst;
    oc->op_id = op_id;
    oc->call_id = call_id;
    oc->deadline_abs_ms = cnet_pal_now_ms() + dms;
    oc->retx_blk = retx_blk;
    oc->cb = cb;
    oc->user = user;

    uint8_t qos = CNET_QOS(urgent ? CNET_QOS_RT : CNET_QOS_REL, 0u);
    cnet_status st = cnet_sess_send_call(c, s, NULL, qos, call_id, (uint16_t)slot, payload, plen);
    if (st != CNET_OK) {
        cnet_blk_free(oc->retx_blk);
        memset(oc, 0, sizeof(*oc));
    }
    return st;
}

cnet_status cnet_core_call(cnet_core *c, cnet_session *s, uint16_t aid, uint16_t inst, uint8_t op_id,
                           const uint8_t *args_cbor, size_t args_len, uint32_t op_timeout_ms,
                           cnet_call_cb cb, void *user)
{
    return cnet_core_call_ex(c, s, aid, inst, op_id, args_cbor, args_len, op_timeout_ms, 0u, cb, user);
}

#if CNET_KEEP_PEER_DESC
static cnet_status find_core_op_sig(const char *op_name, uint8_t *op_id_out, char *sig_out, size_t sig_cap)
{
    static const struct {
        uint8_t     id;
        const char *name;
        const char *sig;
    } tbl[4] = {
        {1u, "info", ""},
        {2u, "ping", ""},
        {3u, "list_abilities", "index:u8"},
        {4u, "time", ""}
    };
    for (size_t i = 0u; i < 4u; i++) {
        if (strcmp(op_name, tbl[i].name) == 0) {
            size_t sl = strlen(tbl[i].sig);
            if (sl >= sig_cap) {
                return CNET_E_OVERFLOW;
            }
            memcpy(sig_out, tbl[i].sig, sl + 1u);
            *op_id_out = tbl[i].id;
            return CNET_OK;
        }
    }
    return CNET_E_NOENT;
}

static cnet_status lookup_op_in_desc(const uint8_t *desc, size_t desc_len,
                                     const char *abil_name, const char *op_name,
                                     uint16_t *aid_out, uint8_t *op_id_out,
                                     char *sig_out, size_t sig_cap)
{
    size_t target_alen = strlen(abil_name);
    size_t target_olen = strlen(op_name);
    cbor_r r;
    cbor_r_init(&r, desc, desc_len);

    while (!cbor_r_at_end(&r)) {
        size_t n_pairs = 0u;
        if (!cbor_r_map(&r, &n_pairs)) {
            return CNET_E_PROTO;
        }
        uint16_t kind = 0u;
        uint16_t aid = 0u;
        bool has_aid = false;
        const char *aname = NULL;
        size_t aname_len = 0u;
        const uint8_t *ops_raw = NULL;
        size_t ops_raw_len = 0u;

        for (size_t i = 0u; i < n_pairs; i++) {
            uint64_t key = 0u;
            if (!cbor_r_uint(&r, &key)) {
                return CNET_E_PROTO;
            }
            if (key == 0u) {
                uint64_t kv = 0u;
                if (!cbor_r_uint(&r, &kv) || kv > 0xFFFFu) {
                    return CNET_E_PROTO;
                }
                kind = (uint16_t)kv;
            } else if (key == 1u) {
                uint64_t v = 0u;
                if (!cbor_r_uint(&r, &v) || v > 0xFFFFu) {
                    return CNET_E_PROTO;
                }
                aid = (uint16_t)v;
                has_aid = true;
            } else if (key == 2u) {
                if (!cbor_r_tstr(&r, &aname, &aname_len)) {
                    return CNET_E_PROTO;
                }
            } else if (key == 5u) {
                if (!cbor_r_item_raw(&r, &ops_raw, &ops_raw_len)) {
                    return CNET_E_PROTO;
                }
            } else if (!cbor_r_skip(&r)) {
                return CNET_E_PROTO;
            }
        }

        if (kind == CNET_DESC_ABILITY && has_aid && aname &&
            aname_len == target_alen && memcmp(aname, abil_name, target_alen) == 0) {
            if (!ops_raw) {
                return CNET_E_NOENT;
            }
            cbor_r or;
            cbor_r_init(&or, ops_raw, ops_raw_len);
            size_t n_ops = 0u;
            if (!cbor_r_array(&or, &n_ops)) {
                return CNET_E_PROTO;
            }
            for (size_t k = 0u; k < n_ops; k++) {
                size_t op_pairs = 0u;
                if (!cbor_r_map(&or, &op_pairs)) {
                    return CNET_E_PROTO;
                }
                uint8_t oid = 0u;
                bool has_oid = false;
                const char *oname = NULL;
                size_t oname_len = 0u;
                const char *oargs = NULL;
                size_t oargs_len = 0u;

                for (size_t p = 0u; p < op_pairs; p++) {
                    uint64_t okey = 0u;
                    if (!cbor_r_uint(&or, &okey)) {
                        return CNET_E_PROTO;
                    }
                    if (okey == 1u) {
                        uint64_t ov = 0u;
                        if (!cbor_r_uint(&or, &ov) || ov == 0u || ov > 0xFFu) {
                            return CNET_E_PROTO;
                        }
                        oid = (uint8_t)ov;
                        has_oid = true;
                    } else if (okey == 2u) {
                        if (!cbor_r_tstr(&or, &oname, &oname_len)) {
                            return CNET_E_PROTO;
                        }
                    } else if (okey == 3u) {
                        if (!cbor_r_tstr(&or, &oargs, &oargs_len)) {
                            return CNET_E_PROTO;
                        }
                    } else if (!cbor_r_skip(&or)) {
                        return CNET_E_PROTO;
                    }
                }

                if (has_oid && oname && oname_len == target_olen && memcmp(oname, op_name, target_olen) == 0) {
                    if (!oargs) {
                        sig_out[0] = '\0';
                    } else {
                        if (oargs_len >= sig_cap) {
                            return CNET_E_OVERFLOW;
                        }
                        memcpy(sig_out, oargs, oargs_len);
                        sig_out[oargs_len] = '\0';
                    }
                    *aid_out = aid;
                    *op_id_out = oid;
                    return CNET_OK;
                }
            }
            return CNET_E_NOENT;
        }
    }
    return CNET_E_NOENT;
}
#endif

cnet_status cnet_core_call_by_name(cnet_core *c, const char *peer, const char *ability, uint16_t inst,
                                   const char *op, const char *const *kv, size_t n_kv, uint32_t op_timeout_ms,
                                   cnet_call_cb cb, void *user)
{
#if !CNET_KEEP_PEER_DESC
    (void)c;
    (void)peer;
    (void)ability;
    (void)inst;
    (void)op;
    (void)kv;
    (void)n_kv;
    (void)op_timeout_ms;
    (void)cb;
    (void)user;
    return CNET_E_UNSUPPORTED;
#else
    if (!c || !peer || !ability || !op || (n_kv > 0u && !kv)) {
        return CNET_E_INVAL;
    }
    cnet_session *s = cnet_core_find_session(c, peer);
    if (!s) {
        return CNET_E_PEERLOST;
    }

    uint16_t aid = 0u;
    uint8_t op_id = 0u;
    char sig[256];
    cnet_status st = CNET_OK;

    if (strcmp(ability, "cnet.core") == 0) {
        aid = 0u;
        if (inst != 0u) {
            return CNET_E_NOENT;
        }
        st = find_core_op_sig(op, &op_id, sig, sizeof(sig));
    } else if (s->peer_desc && s->peer_desc_len > 0u) {
        st = lookup_op_in_desc(s->peer_desc, s->peer_desc_len, ability, op,
                               &aid, &op_id, sig, sizeof(sig));
        if (st == CNET_OK) {
            const cnet_peer_inst *pi = cnet_peer_find_instance(s, inst);
            if (!pi || !cnet_peer_inst_has_ability(pi, aid)) {
                st = CNET_E_NOENT;
            }
        }
    } else {
        st = CNET_E_NOENT;
    }

    if (st != CNET_OK) {
        return st;
    }

    uint8_t args_buf[CNET_MAX_PAYLOAD];
    size_t args_len = 0u;
    st = cnet_sig_encode_kv(sig, kv, n_kv, args_buf, sizeof(args_buf), &args_len);
    if (st != CNET_OK) {
        return st;
    }

    return cnet_core_call_ex(c, s, aid, inst, op_id, args_buf, args_len, op_timeout_ms, 0u, cb, user);
#endif
}
