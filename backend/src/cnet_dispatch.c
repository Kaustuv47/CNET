#include "cnet/cnet_core.h"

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

#define REPLY_ENVELOPE_MAX 10u /* 0x83 + uint32 call_id(5) + int8 status(1) + array(count)(3) */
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

/* Prepend CBOR array(rb->count) header in-place inside rb->buf. */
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

/* ---------------- reply helpers ---------------- */

static size_t peer_payload_limit(const cnet_session *s)
{
    size_t limit = CNET_MAX_PAYLOAD;
    if (s && s->peer_max_frame > CNET_HDR_SIZE + CNET_TAG_SIZE) {
        size_t pl = (size_t)s->peer_max_frame - CNET_HDR_SIZE - CNET_TAG_SIZE;
        if (pl < limit) {
            limit = pl;
        }
    }
    return limit;
}

static void send_reply_frame(cnet_core *c, cnet_session *s, uint32_t call_id, cnet_status st,
                             const uint8_t *results_cbor, size_t results_len)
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
    (void)cnet_sess_send(c, s, CNET_T_REPLY, CNET_QOS(CNET_QOS_REL, 0u), payload, cbor_w_len(&w));
}

static void finish_call_and_reply(cnet_core *c, cnet_session *s, uint32_t call_id,
                                  uint32_t deadline_abs_ms, cnet_status st,
                                  const uint8_t *results_cbor, size_t results_len)
{
    uint32_t now = cnet_pal_now_ms();
    if ((int32_t)(now - deadline_abs_ms) > 0) {
        send_reply_frame(c, s, call_id, CNET_E_TIMEOUT, NULL, 0u);
        return;
    }
    if (st == CNET_OK) {
        send_reply_frame(c, s, call_id, CNET_OK, results_cbor, results_len);
    } else {
        send_reply_frame(c, s, call_id, st, NULL, 0u);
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

void cnet_dispatch_call(cnet_core *c, cnet_session *s, const cnet_msg_call *m)
{
    if (!c || !s || !m) {
        return;
    }

    /* Step 1: require READY */
    if (s->state != CNET_SS_READY) {
        CNET_LOGW("disp", "drop CALL cid=%u on session %u in state %d",
                  (unsigned)m->call_id, (unsigned)s->index, (int)s->state);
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
    size_t pcap = peer_payload_limit(s);

    /* Step 3: aid == 0 is implicit core ability on instance 0 */
    if (m->aid == 0u) {
        if (m->instance != 0u) {
            send_reply_frame(c, s, m->call_id, CNET_E_NOENT, NULL, 0u);
            return;
        }
        uint8_t core_res[CNET_MAX_PAYLOAD];
        size_t res_cap = (pcap > 7u) ? (pcap - 7u) : pcap;
        cbor_w rw;
        cbor_w_init(&rw, core_res, res_cap);
        cnet_status st = cnet_core_ability_call(c, s, m, &rw);
        finish_call_and_reply(c, s, m->call_id, deadline_abs, st, core_res, cbor_w_len(&rw));
        return;
    }

    /* Step 4: resolve ability, check alive & export mask */
    cnet_local_abil *a = cnet_abil_by_aid(&c->abil, m->aid);
    if (!a) {
        send_reply_frame(c, s, m->call_id, CNET_E_NOENT, NULL, 0u);
        return;
    }
    if (!a->alive) {
        send_reply_frame(c, s, m->call_id, CNET_E_GONE, NULL, 0u);
        return;
    }
    uint32_t bit = 1u << a->index;
    if ((s->exported_mask & bit) == 0u) {
        send_reply_frame(c, s, m->call_id, CNET_E_PERM, NULL, 0u);
        return;
    }

    /* Step 5: verify instance has this ability bound */
    if (!cnet_inst_has_ability(&c->abil, m->instance, a->index)) {
        send_reply_frame(c, s, m->call_id, CNET_E_NOENT, NULL, 0u);
        return;
    }

    /* Step 6: find op and check :ro mutating restriction */
    const cnet_op *op = cnet_abil_find_op(a, m->op_id);
    if (!op || !op->fn) {
        send_reply_frame(c, s, m->call_id, CNET_E_NOENT, NULL, 0u);
        return;
    }
    if ((op->flags & CNET_OPF_MUTATING) != 0u && (s->ro_mask & bit) != 0u) {
        send_reply_frame(c, s, m->call_id, CNET_E_PERM, NULL, 0u);
        return;
    }

    /* Step 7: check argument types & counts against signature */
    if (cnet_sig_check_args(op->args, m->args, m->args_len) != CNET_OK) {
        send_reply_frame(c, s, m->call_id, CNET_E_ARGS, NULL, 0u);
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
        send_reply_frame(c, s, m->call_id, CNET_E_BUSY, NULL, 0u);
        return;
    }

    cnet_call_in *in = &s->in_calls[slot];
    in->used = true;
    in->call_id = m->call_id;
    in->deadline_abs_ms = deadline_abs;
    in->blocking = ((op->flags & CNET_OPF_BLOCKING) != 0u);

    cnet_ctx *ctx = (a->plugin_idx < CNET_MAX_PLUGINS) ? c->plugins[a->plugin_idx].ctx : NULL;

    /* Step 9a: BLOCKING op -> offload to worker pool */
    if (in->blocking) {
        if (m->args_len > CNET_BLK_SIZE - sizeof(blk_job_hdr)) {
            in->used = false;
            in->blocking = false;
            send_reply_frame(c, s, m->call_id, CNET_E_OVERFLOW, NULL, 0u);
            return;
        }
        cnet_blk *job_blk = cnet_blk_alloc();
        if (!job_blk) {
            in->used = false;
            in->blocking = false;
            send_reply_frame(c, s, m->call_id, CNET_E_BUSY, NULL, 0u);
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
            send_reply_frame(c, s, m->call_id, wst, NULL, 0u);
        }
        return;
    }

    /* Step 9b + 10: synchronous op on core thread */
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
    finish_call_and_reply(c, s, m->call_id, deadline_abs, st, items_buf, final_len);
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
    if (s->state != CNET_SS_READY || s->gen != ev->u.done.gen) {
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
        /* Cancelled or already cleared */
        cnet_blk_free(res_blk);
        return;
    }

    uint32_t deadline_abs = in->deadline_abs_ms;
    in->used = false;
    in->blocking = false;

    const uint8_t *res_data = res_blk ? res_blk->data : NULL;
    size_t res_len = res_blk ? res_blk->len : 0u;
    finish_call_and_reply(c, s, ev->u.done.call_id, deadline_abs,
                          ev->u.done.status, res_data, res_len);
    cnet_blk_free(res_blk);
}

void cnet_dispatch_reply(cnet_core *c, cnet_session *s, const cnet_msg_reply *m)
{
    (void)c;
    if (!s || !m || s->state != CNET_SS_READY) {
        return;
    }
    for (size_t i = 0u; i < CNET_MAX_CALLS; i++) {
        if (s->out_calls[i].used && s->out_calls[i].call_id == m->call_id) {
            cnet_call_cb cb = s->out_calls[i].cb;
            void *user = s->out_calls[i].user;
            s->out_calls[i].used = false;
            s->out_calls[i].cb = NULL;
            s->out_calls[i].user = NULL;
            if (cb) {
                cb(user, m->status, m->results, m->results_len);
            }
            return;
        }
    }
}

void cnet_dispatch_event(cnet_core *c, cnet_session *s, const cnet_msg_event *m)
{
    if (!c || !s || !m || s->state != CNET_SS_READY) {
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
    if (!s || s->state != CNET_SS_READY) {
        return;
    }
    for (size_t i = 0u; i < CNET_MAX_CALLS; i++) {
        if (s->in_calls[i].used && s->in_calls[i].call_id == call_id) {
            s->in_calls[i].used = false;
            s->in_calls[i].blocking = false;
            return;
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
        if (s->out_calls[i].used) {
            cnet_call_cb cb = s->out_calls[i].cb;
            void *user = s->out_calls[i].user;
            s->out_calls[i].used = false;
            s->out_calls[i].cb = NULL;
            s->out_calls[i].user = NULL;
            if (cb) {
                cb(user, st, NULL, 0u);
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

cnet_status cnet_core_call(cnet_core *c, cnet_session *s, uint16_t aid, uint16_t inst, uint8_t op_id,
                           const uint8_t *args_cbor, size_t args_len, uint32_t op_timeout_ms,
                           cnet_call_cb cb, void *user)
{
    if (!c || !s || (!args_cbor && args_len > 0u)) {
        return CNET_E_INVAL;
    }
    if (s->state != CNET_SS_READY) {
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
    uint32_t call_id = s->next_call_id++;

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
    size_t wire_len = plen + CNET_HDR_SIZE + (s->enc ? CNET_TAG_SIZE : 0u);
    if (s->peer_max_frame > 0u && wire_len > s->peer_max_frame) {
        return CNET_E_OVERFLOW;
    }
    if (wire_len > c->max_frame) {
        return CNET_E_OVERFLOW;
    }

    s->out_calls[slot].used = true;
    s->out_calls[slot].call_id = call_id;
    s->out_calls[slot].deadline_abs_ms = cnet_pal_now_ms() + dms;
    s->out_calls[slot].cb = cb;
    s->out_calls[slot].user = user;

    cnet_status st = cnet_sess_send(c, s, CNET_T_CALL, CNET_QOS(CNET_QOS_REL, 0u), payload, plen);
    if (st != CNET_OK) {
        s->out_calls[slot].used = false;
        s->out_calls[slot].cb = NULL;
        s->out_calls[slot].user = NULL;
    }
    return st;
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

    return cnet_core_call(c, s, aid, inst, op_id, args_buf, args_len, op_timeout_ms, cb, user);
#endif
}
