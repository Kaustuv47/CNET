#include "cnet/cnet_core.h"
#include "cnet_internal.h"

#include <string.h>

static void zero_volatile(void *p, size_t n)
{
    volatile uint8_t *vp = (volatile uint8_t *)p;
    for (size_t i = 0u; i < n; i++) {
        vp[i] = 0u;
    }
}

static bool valid_name_str(const char *s)
{
    if (!s || s[0] == '\0') {
        return false;
    }
    size_t len = strlen(s);
    if (len > CNET_NAME_MAX) {
        return false;
    }
    for (size_t i = 0u; i < len; i++) {
        char ch = s[i];
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
              (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-')) {
            return false;
        }
    }
    return true;
}

static bool all_zero(const uint8_t *p, size_t n)
{
    for (size_t i = 0u; i < n; i++) {
        if (p[i] != 0u) {
            return false;
        }
    }
    return true;
}

static bool addr_equal(const cnet_addr *a, const cnet_addr *b)
{
    if (!a || !b || a->kind != b->kind || a->len != b->len || a->len > sizeof(a->bytes)) {
        return false;
    }
    return memcmp(a->bytes, b->bytes, a->len) == 0;
}

static uint32_t backoff_jitter_ms(uint32_t base_ms, uint32_t salt)
{
    uint32_t r = (cnet_pal_now_ms() ^ (salt * 2654435761u)) & 0xFFFFu;
    /* +/- 25% */
    uint32_t span = base_ms / 2u;
    return (base_ms - base_ms / 4u) + ((span * r) >> 16u);
}

static void tick_timer_cb(void *user)
{
    cnet_core *c = (cnet_core *)user;
    uint32_t now = cnet_pal_now_ms();
    for (size_t i = 0u; i < CNET_MAX_SESSIONS; i++) {
        if (c->sessions[i].state != CNET_SS_FREE) {
            cnet_sess_tick(c, &c->sessions[i], now);
        }
    }
    for (size_t i = 0u; i < CNET_MAX_PATHS; i++) {
        cnet_path *p = &c->paths[i];
        if (p->state == CNET_PS_HS || p->state == CNET_PS_WHO_WAIT ||
            p->state == CNET_PS_BIND_WAIT_OK || p->state == CNET_PS_BIND_PENDING_CONFIRM) {
            if ((int32_t)(now - p->deadline_ms) >= 0) {
                cnet_path_close(c, p, CNET_E_TIMEOUT, false);
            } else if (p->state == CNET_PS_BIND_WAIT_OK && p->session_idx >= 0 &&
                       (int32_t)(now - p->bind_due_ms) >= 0 &&
                       p->link && p->link->ops &&
                       (p->link->ops->caps.flags & CNET_LINKF_RELIABLE_ORDERED) == 0u) {
                (void)cnet_path_send_raw(c, p, CNET_T_PATH_BIND, CNET_QOS(CNET_QOS_RT, 0u),
                                         p->bind_req_raw, p->bind_req_len);
                p->bind_due_ms = now + 500u;
            }
        }
    }
    cnet_known_tick(c, now);
    (void)cnet_hs_send_update_all(c);
}

#ifdef CNET_PROFILE_FULL
static void rescan_timer_cb(void *user)
{
    cnet_core *c = (cnet_core *)user;
    (void)cnet_plugins_scan_dir(c);
}
#endif

static void handle_emit_event(cnet_core *c, const cnet_event *ev)
{
    cnet_blk *blk = ev->u.emit.fields;
    cnet_abil_h *a = ev->u.emit.abil;
    if (!a || !a->in_use || !a->alive || a->aid == 0u || !blk) {
        cnet_blk_free(blk);
        return;
    }

    cnet_msg_event msg;
    msg.aid = a->aid;
    msg.instance = ev->u.emit.inst;
    msg.ev_id = ev->u.emit.ev_id;
    msg.fields = blk->data;
    msg.fields_len = blk->len;
    msg.ts_us = ev->u.emit.ts_us;

    uint8_t payload[CNET_MAX_PAYLOAD];
    cbor_w w;
    cbor_w_init(&w, payload, sizeof(payload));
    if (cnet_wire_enc_event(&w, &msg) != CNET_OK) {
        cnet_blk_free(blk);
        return;
    }
    size_t plen = cbor_w_len(&w);
    uint32_t bit = 1u << a->index;
    uint8_t qos = CNET_QOS(CNET_QOS_EVT, 0u);

    if (ev->u.emit.session == CNET_SESSION_ALL) {
        for (size_t i = 0u; i < CNET_MAX_SESSIONS; i++) {
            cnet_session *s = &c->sessions[i];
            if (s->state == CNET_SS_READY && (s->exported_mask & bit) != 0u) {
                (void)cnet_sess_send(c, s, CNET_T_EVENT, qos, payload, plen);
            }
        }
    } else if (ev->u.emit.session < CNET_MAX_SESSIONS) {
        cnet_session *s = &c->sessions[ev->u.emit.session];
        if (s->state == CNET_SS_READY && (s->exported_mask & bit) != 0u) {
            (void)cnet_sess_send(c, s, CNET_T_EVENT, qos, payload, plen);
        }
    }

    cnet_blk_free(blk);
}

static void handle_event(cnet_core *c, const cnet_event *ev)
{
    switch (ev->type) {
    case CNET_EV_STOP:
        c->running = false;
        break;
    case CNET_EV_PEER_FOUND:
        cnet_known_on_found(c, ev->link, &ev->u.found.addr);
        break;
    case CNET_EV_PEER_LOST:
        cnet_known_on_lost(c, ev->link, &ev->u.found.addr);
        break;
    case CNET_EV_CONN_UP:
        (void)cnet_sess_open(c, ev->link, ev->conn, ev->u.up.initiator, &ev->u.up.addr);
        break;
    case CNET_EV_RX: {
        cnet_path *p = cnet_path_by_conn(c, ev->link, ev->conn);
        if (p && ev->u.rx.blk) {
            cnet_path_on_bytes(c, p, ev->u.rx.blk->data, ev->u.rx.blk->len);
        }
        cnet_blk_free(ev->u.rx.blk);
        break;
    }
    case CNET_EV_CONN_DOWN: {
        cnet_path *p = cnet_path_by_conn(c, ev->link, ev->conn);
        if (p) {
            cnet_path_close(c, p, ev->u.down.reason, false);
        } else {
            /* Failed dial before CONN_UP: clear dialing state and apply backoff */
            uint32_t now = cnet_pal_now_ms();
            for (size_t i = 0u; i < CNET_MAX_CANDS; i++) {
                cnet_route_cand *cd = &c->cands[i];
                if (cd->used && cd->link == ev->link && cd->dialing) {
                    cd->dialing = false;
                    uint32_t base = 2000u << ((cd->backoff_lvl < 4u) ? cd->backoff_lvl : 4u);
                    if (base > 30000u) {
                        base = 30000u;
                    }
                    if (cd->backoff_lvl < 4u) {
                        cd->backoff_lvl++;
                    }
                    cd->next_try_ms = now + backoff_jitter_ms(base, (uint32_t)i + 1u);
                }
            }
        }
        break;
    }
    case CNET_EV_RUN:
        if (ev->u.run.fn) {
            ev->u.run.fn(ev->u.run.user);
        }
        break;
    case CNET_EV_CALL_DONE:
        cnet_dispatch_call_done(c, ev);
        break;
    case CNET_EV_EMIT:
        handle_emit_event(c, ev);
        break;
    default:
        break;
    }
}

cnet_status cnet_core_init(cnet_core *c, const cnet_config *cfg)
{
    if (!c || !cfg) {
        return CNET_E_INVAL;
    }
    memset(c, 0, sizeof(*c));
    c->cfg = *cfg;

    if (cfg->name[0] != '\0') {
        if (!valid_name_str(cfg->name)) {
            return CNET_E_INVAL;
        }
        memcpy(c->name, cfg->name, sizeof(c->name));
    } else {
        cnet_pal_default_name(c->name);
    }

    if (all_zero(cfg->node_id, CNET_NODE_ID_LEN)) {
        cnet_pal_node_id(c->node_id);
    } else {
        memcpy(c->node_id, cfg->node_id, CNET_NODE_ID_LEN);
    }

    uint16_t mf = (cfg->max_frame == 0u) ? (uint16_t)CNET_MAX_FRAME : cfg->max_frame;
    if (mf < 128u || mf > CNET_MAX_FRAME) {
        return CNET_E_INVAL;
    }
    c->max_frame = mf;

    uint8_t prof = cfg->profile_set ? cfg->profile : (uint8_t)CNET_PROFILE_ID;
    if (prof > CNET_PROFILE_ID_FULL) {
        return CNET_E_INVAL;
    }
    c->profile = prof;

    c->hold_ms = cfg->hold_ms ? cfg->hold_ms : CNET_HOLD_MS;
    c->session_ms = cfg->session_ms ? cfg->session_ms : CNET_SESSION_MS;
    if (c->session_ms <= c->hold_ms) {
        c->session_ms = c->hold_ms + 5000u;
    }
    c->max_power_units = cfg->max_power_units ? cfg->max_power_units : 255u;

    if (cfg->auth_mode == 0u ||
        (cfg->auth_mode & (uint8_t)~(CNET_AUTH_NONE | CNET_AUTH_PSK)) != 0u) {
        return CNET_E_INVAL;
    }
    if ((cfg->auth_mode & CNET_AUTH_PSK) != 0u &&
        (cfg->psk_len < 16u || cfg->psk_len > CNET_PSK_MAX)) {
        return CNET_E_INVAL;
    }

    c->queue = cnet_pal_queue_create(sizeof(cnet_event), CNET_EVENT_QUEUE_DEPTH);
    if (!c->queue) {
        zero_volatile(c, sizeof(*c));
        return CNET_E_NOMEM;
    }

    cnet_abil_table_init(&c->abil);
    cnet_host_fill(c);
    if (!c->cfg.disable_lane_split && c->cfg.cfg_get) {
        const char *sp = c->cfg.cfg_get(c->cfg.cfg_user, "multipath.split");
        if (sp && (strcmp(sp, "0") == 0 || strcmp(sp, "false") == 0 || strcmp(sp, "off") == 0)) {
            c->cfg.disable_lane_split = true;
        }
    }
    for (size_t i = 0u; i < CNET_MAX_SESSIONS; i++) {
        c->sessions[i].index = (uint16_t)i;
        c->sessions[i].active_path_idx = -1;
        for (uint8_t ch = 0u; ch < CNET_SREL_NUM_CH; ch++) {
            c->sessions[i].srel_tx_next[ch] = 1u;
            c->sessions[i].srel_rx_next[ch] = 1u;
            c->sessions[i].srel_last_path_idx[ch] = -1;
        }
        cnet_sel_init(&c->sessions[i].sel);
    }
    for (size_t i = 0u; i < CNET_MAX_PATHS; i++) {
        c->paths[i].index = (uint16_t)i;
        c->paths[i].session_idx = -1;
        c->paths[i].cand_idx = -1;
    }
    for (size_t i = 0u; i < CNET_MAX_CANDS; i++) {
        c->cands[i].path_idx = -1;
    }
    c->next_sid = 1u;
    c->next_epoch = 1u;
    c->next_timer_id = 1u;
    return CNET_OK;
}

cnet_status cnet_core_start(cnet_core *c)
{
    if (!c || c->started) {
        return CNET_E_STATE;
    }
    cnet_status st = cnet_pool_init();
    if (st != CNET_OK) {
        return st;
    }
    c->boot_ms = cnet_pal_now_ms();
    unsigned n_workers = (c->profile == CNET_PROFILE_ID_FULL) ? 2u : 1u;
    st = cnet_pal_workers_start(n_workers);
    if (st != CNET_OK) {
        return st;
    }

    (void)cnet_plugins_load_static(c);

#ifdef CNET_PROFILE_FULL
    if (c->cfg.plugin_dir && c->cfg.plugin_dir[0] != '\0') {
        (void)cnet_plugins_scan_dir(c);
        (void)cnet_timer_start(c, 2000u, true, rescan_timer_cb, c, NULL);
    }
#endif

    cnet_abil_freeze(&c->abil);

    for (size_t i = 0u; i < CNET_MAX_LINKS; i++) {
        struct cnet_link *l = &c->links[i];
        if (l->ops && l->ops->open && !l->opened) {
            cnet_status ost = l->ops->open(l, l->user);
            if (ost == CNET_OK) {
                l->opened = true;
            } else {
                CNET_LOGW("link", "link %s open failed: %s", l->ops->name ? l->ops->name : "?",
                          cnet_status_str(ost));
            }
        }
    }

    st = cnet_timer_start(c, CNET_TICK_MS, true, tick_timer_cb, c, NULL);
    if (st != CNET_OK) {
        cnet_pal_workers_stop();
        return st;
    }

    c->started = true;
    return CNET_OK;
}

cnet_status cnet_core_step(cnet_core *c, uint32_t max_wait_ms)
{
    if (!c || !c->queue) {
        return CNET_E_INVAL;
    }
    uint32_t now = cnet_pal_now_ms();
    uint32_t next_t = cnet_timer_next_ms(c, now);
    uint32_t wait_ms = (max_wait_ms < next_t) ? max_wait_ms : next_t;

    bool did_work = false;
    cnet_event ev;
    if (cnet_pal_queue_wait(c->queue, &ev, wait_ms)) {
        did_work = true;
        handle_event(c, &ev);
        for (int n = 1; n < 64; n++) {
            if (!cnet_pal_queue_wait(c->queue, &ev, 0u)) {
                break;
            }
            handle_event(c, &ev);
        }
    }

    now = cnet_pal_now_ms();
    if (cnet_timer_next_ms(c, now) == 0u) {
        did_work = true;
        cnet_timer_run_due(c, now);
    }

    return did_work ? CNET_OK : CNET_E_TIMEOUT;
}

void cnet_core_drain_one_event(cnet_core *c, uint32_t max_wait_ms)
{
    if (!c || !c->queue) {
        return;
    }
    cnet_event ev;
    if (cnet_pal_queue_wait(c->queue, &ev, max_wait_ms)) {
        handle_event(c, &ev);
    }
}

cnet_status cnet_core_run(cnet_core *c)
{
    if (!c || !c->started) {
        return CNET_E_STATE;
    }
    c->running = true;
    while (c->running) {
        (void)cnet_core_step(c, CNET_TICK_MS);
    }
    return CNET_OK;
}

void cnet_core_stop(cnet_core *c)
{
    if (!c || !c->queue) {
        return;
    }
    cnet_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = CNET_EV_STOP;
    (void)cnet_pal_queue_post(c->queue, &ev, 1000u);
}

void cnet_core_deinit(cnet_core *c)
{
    if (!c) {
        return;
    }
    for (size_t i = 0u; i < CNET_MAX_SESSIONS; i++) {
        if (c->sessions[i].state != CNET_SS_FREE) {
            cnet_sess_close(c, &c->sessions[i], CNET_E_PEERLOST, true);
        }
    }
    for (size_t i = 0u; i < CNET_MAX_PATHS; i++) {
        if (c->paths[i].state != CNET_PS_IDLE) {
            cnet_path_close(c, &c->paths[i], CNET_E_PEERLOST, false);
        }
    }
    cnet_plugins_stop_all(c);

    if (c->started) {
        cnet_pal_workers_stop();
        c->started = false;
    }

    if (c->queue) {
        cnet_event ev;
        while (cnet_pal_queue_wait(c->queue, &ev, 0u)) {
            if (ev.type == CNET_EV_RX) {
                cnet_blk_free(ev.u.rx.blk);
            } else if (ev.type == CNET_EV_CALL_DONE) {
                cnet_blk_free(ev.u.done.results);
            } else if (ev.type == CNET_EV_EMIT) {
                cnet_blk_free(ev.u.emit.fields);
            }
        }
        cnet_pal_queue_destroy(c->queue);
        c->queue = NULL;
    }

    zero_volatile(c, sizeof(*c));
}

cnet_status cnet_core_run_on_core(cnet_core *c, void (*fn)(void *), void *user)
{
    if (!c || !c->queue || !fn) {
        return CNET_E_INVAL;
    }
    cnet_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = CNET_EV_RUN;
    ev.u.run.fn = fn;
    ev.u.run.user = user;
    return cnet_pal_queue_post(c->queue, &ev, 0u) ? CNET_OK : CNET_E_BUSY;
}

void cnet_core_set_event_sink(cnet_core *c, cnet_event_cb cb, void *user)
{
    if (c) {
        c->ev_cb = cb;
        c->ev_user = user;
    }
}

void cnet_core_set_bulk_sink(cnet_core *c, cnet_bulk_cb cb, void *user)
{
    if (c) {
        c->bulk_cb = cb;
        c->bulk_user = user;
    }
}

cnet_status cnet_core_send_bulk(cnet_core *c, cnet_session *s, const uint8_t *data, size_t len)
{
    if (!c || !s || (len > 0u && !data)) {
        return CNET_E_INVAL;
    }
    if (s->state != CNET_SS_READY) {
        return CNET_E_STATE;
    }
    if (len + CNET_SREL_HDR_SIZE > CNET_MAX_PAYLOAD) {
        return CNET_E_OVERFLOW;
    }
    return cnet_sess_send(c, s, CNET_T_BULK, CNET_QOS(CNET_QOS_BULK, 0u), data, len);
}

cnet_session *cnet_core_find_session(cnet_core *c, const char *peer_name)
{
    return cnet_sess_find_by_name(c, peer_name);
}

/* ---- candidate table & multipath dialing ---- */

cnet_route_cand *cnet_cand_find_for_conn(cnet_core *c, cnet_link *l, const cnet_addr *addr)
{
    if (!c || !l || !addr) {
        return NULL;
    }
    for (size_t i = 0u; i < CNET_MAX_CANDS; i++) {
        cnet_route_cand *cd = &c->cands[i];
        if (!cd->used || cd->link != l) {
            continue;
        }
        if (addr_equal(&cd->addr, addr)) {
            return cd;
        }
        if (addr->has_node_id && cd->addr.has_node_id &&
            memcmp(addr->node_id, cd->addr.node_id, CNET_NODE_ID_LEN) == 0) {
            return cd;
        }
    }
    return NULL;
}

static size_t count_unproven_cands(const cnet_core *c)
{
    size_t cnt = 0u;
    for (size_t i = 0u; i < CNET_MAX_CANDS; i++) {
        if (c->cands[i].used && !c->cands[i].proven && !c->cands[i].pinned && c->cands[i].path_idx < 0) {
            cnt++;
        }
    }
    return cnt;
}

static cnet_route_cand *cand_alloc_slot(cnet_core *c, bool is_pinned)
{
    size_t unproven = count_unproven_cands(c);
    if (!is_pinned && unproven >= (CNET_MAX_CANDS / 2u)) {
        /* Evict oldest unproven entry first */
        int oldest = -1;
        for (size_t i = 0u; i < CNET_MAX_CANDS; i++) {
            const cnet_route_cand *cd = &c->cands[i];
            if (cd->used && !cd->proven && !cd->pinned && cd->path_idx < 0 && !cd->dialing) {
                if (oldest < 0 || (int32_t)(cd->last_seen_ms - c->cands[oldest].last_seen_ms) < 0) {
                    oldest = (int)i;
                }
            }
        }
        if (oldest >= 0) {
            memset(&c->cands[oldest], 0, sizeof(c->cands[oldest]));
            c->cands[oldest].path_idx = -1;
            return &c->cands[oldest];
        }
        return NULL;
    }

    for (size_t i = 0u; i < CNET_MAX_CANDS; i++) {
        if (!c->cands[i].used) {
            c->cands[i].path_idx = -1;
            return &c->cands[i];
        }
    }
    /* Full: evict oldest idle unproven entry, then oldest idle non-dialable inbound entry,
     * then oldest idle unpinned discovered entry so ephemeral sockets can never wedge discovery. */
    for (int pass = 0; pass < 3; pass++) {
        int oldest = -1;
        for (size_t i = 0u; i < CNET_MAX_CANDS; i++) {
            const cnet_route_cand *cd = &c->cands[i];
            if (!cd->used || cd->pinned || cd->path_idx >= 0 || cd->dialing) {
                continue;
            }
            if (pass == 0 && cd->proven) {
                continue;
            }
            if (pass == 1 && cd->auto_dial) {
                continue;
            }
            if (oldest < 0 || (int32_t)(cd->last_seen_ms - c->cands[oldest].last_seen_ms) < 0) {
                oldest = (int)i;
            }
        }
        if (oldest >= 0) {
            memset(&c->cands[oldest], 0, sizeof(c->cands[oldest]));
            c->cands[oldest].path_idx = -1;
            return &c->cands[oldest];
        }
    }
    return NULL;
}

void cnet_known_on_found(cnet_core *c, cnet_link *l, const cnet_addr *a)
{
    if (!c || !l || !a) {
        return;
    }
    if (a->has_node_id && memcmp(a->node_id, c->node_id, CNET_NODE_ID_LEN) == 0) {
        return;
    }
    uint32_t now = cnet_pal_now_ms();
    cnet_route_cand *cd = NULL;
    for (size_t i = 0u; i < CNET_MAX_CANDS; i++) {
        if (c->cands[i].used && c->cands[i].link == l && addr_equal(&c->cands[i].addr, a)) {
            cd = &c->cands[i];
            break;
        }
    }
    bool is_static = !a->has_node_id;
    bool is_new = (cd == NULL);
    if (!cd) {
        cd = cand_alloc_slot(c, is_static);
        if (!cd) {
            CNET_LOGW("core", "candidate table full");
            return;
        }
        memset(cd, 0, sizeof(*cd));
        cd->used = true;
        cd->path_idx = -1;
        cd->first_seen_ms = now;
        cd->flap_at_ms = now;
        cd->next_try_ms = now;
    }
    bool pinned = is_static || (!is_new && cd->pinned);
    cd->pinned = pinned;
    cd->auto_dial = true;
    cd->link = l;
    cd->addr = *a;
    cd->last_seen_ms = now;
    /* Link re-appearing resets backoff so healthy reconnect happens promptly */
    if (!is_new && cd->path_idx < 0 && !cd->dialing && cd->backoff_lvl > 0u) {
        cd->backoff_lvl = 0u;
        cd->next_try_ms = now;
    }
}

void cnet_known_on_lost(cnet_core *c, cnet_link *l, const cnet_addr *a)
{
    if (!c || !a) {
        return;
    }
    for (size_t i = 0u; i < CNET_MAX_CANDS; i++) {
        cnet_route_cand *cd = &c->cands[i];
        if (cd->used && cd->link == l && addr_equal(&cd->addr, a)) {
            if (cd->pinned) {
                cd->addr.has_node_id = false;
                memset(cd->addr.node_id, 0, sizeof(cd->addr.node_id));
            } else if (cd->path_idx < 0 && !cd->dialing) {
                cd->used = false;
            }
            return;
        }
    }
}

static bool cand_should_initiate(const cnet_core *c, const cnet_route_cand *cd,
                                 const cnet_session *s, uint32_t now_ms)
{
    if (!cd->link || !cd->link->ops) {
        return false;
    }
    uint8_t flags = cd->link->ops->caps.flags;
    if (cd->pinned || (flags & CNET_LINKF_INITIATOR_ONLY) != 0u) {
        return true;
    }
    if (s) {
        if (cnet_sess_is_owner(c, s)) {
            return true;
        }
        return (int32_t)(now_ms - cd->first_seen_ms) >= 2000;
    }
    if (cd->addr.has_node_id) {
        if (memcmp(c->node_id, cd->addr.node_id, CNET_NODE_ID_LEN) < 0) {
            return true;
        }
        return false;
    }
    return true;
}

static uint32_t count_node_dials(const cnet_core *c)
{
    uint32_t d = 0u;
    for (size_t i = 0u; i < CNET_MAX_CANDS; i++) {
        if (c->cands[i].used && c->cands[i].dialing) {
            d++;
        }
    }
    return d;
}

static void dial_cand(cnet_core *c, cnet_route_cand *cd, uint32_t now_ms, bool has_active)
{
    if (!cd->link || !cd->link->opened || !cd->link->ops || !cd->link->ops->connect) {
        return;
    }
    if (cd->dialing || cd->path_idx >= 0) {
        return;
    }
    uint32_t base_b = has_active
        ? (2000u << ((cd->backoff_lvl < 4u) ? cd->backoff_lvl : 4u))
        : (250u << ((cd->backoff_lvl < 2u) ? cd->backoff_lvl : 2u));
    if (has_active && base_b > 30000u) {
        base_b = 30000u;
    } else if (!has_active && cd->link->ops->caps.cost_tier >= 2u && base_b > 5000u) {
        base_b = 5000u;
    }
    cd->tried = true;
    cd->last_try_ms = now_ms;
    cd->next_try_ms = now_ms + base_b;
    cnet_status st = cd->link->ops->connect(cd->link, cd->link->user, &cd->addr);
    if (st == CNET_OK) {
        cd->dialing = true;
    } else {
        if (cd->backoff_lvl < 4u) {
            cd->backoff_lvl++;
        }
        cd->next_try_ms = now_ms + backoff_jitter_ms(base_b, (uint32_t)(cd - c->cands) + 1u);
    }
}

void cnet_known_tick(cnet_core *c, uint32_t now_ms)
{
    if (!c) {
        return;
    }
    uint32_t node_dials = count_node_dials(c);

    /* Decay flaps and clear expired dial timers */
    for (size_t i = 0u; i < CNET_MAX_CANDS; i++) {
        cnet_route_cand *cd = &c->cands[i];
        if (!cd->used) {
            continue;
        }
        if (cd->flap_base > 0u) {
            uint32_t dt = now_ms - cd->flap_at_ms;
            if (dt >= 250u) {
                cd->flap_base = cnet_flap_decay(cd->flap_base, dt);
                cd->flap_at_ms = now_ms;
            }
        }
        if (cd->dialing && cd->link && cd->link->ops) {
            uint32_t sm = cd->link->ops->caps.setup_ms ? cd->link->ops->caps.setup_ms : 3000u;
            if ((int32_t)(now_ms - (cd->last_try_ms + sm)) >= 0) {
                cd->dialing = false;
                if (node_dials > 0u) {
                    node_dials--;
                }
                if (cd->backoff_lvl < 4u) {
                    cd->backoff_lvl++;
                }
                uint32_t base = 2000u << ((cd->backoff_lvl < 4u) ? cd->backoff_lvl : 4u);
                if (base > 30000u) {
                    base = 30000u;
                }
                cd->next_try_ms = now_ms + backoff_jitter_ms(base, (uint32_t)i + 1u);
            }
        }
    }

    /* Group candidates by known node_id (or standalone if !has_node_id) */
    bool handled[CNET_MAX_CANDS];
    memset(handled, 0, sizeof(handled));

    for (size_t i = 0u; i < CNET_MAX_CANDS; i++) {
        if (!c->cands[i].used || handled[i]) {
            continue;
        }
        cnet_route_cand *first = &c->cands[i];
        if (!first->addr.has_node_id) {
            handled[i] = true;
            if (!first->auto_dial || first->path_idx >= 0 || first->dialing) {
                continue;
            }
            if ((int32_t)(now_ms - first->next_try_ms) < 0) {
                continue;
            }
            if (node_dials >= CNET_MAX_DIALS_NODE) {
                continue;
            }
            if (!cand_should_initiate(c, first, NULL, now_ms)) {
                continue;
            }
            dial_cand(c, first, now_ms, false);
            if (first->dialing) {
                node_dials++;
            }
            continue;
        }

        /* Collect up to 64 candidates matching first->addr.node_id */
        size_t grp_idx[64];
        int ng = 0;
        for (size_t j = i; j < CNET_MAX_CANDS && ng < 64; j++) {
            cnet_route_cand *cd = &c->cands[j];
            if (cd->used && cd->addr.has_node_id &&
                memcmp(cd->addr.node_id, first->addr.node_id, CNET_NODE_ID_LEN) == 0) {
                handled[j] = true;
                grp_idx[ng++] = j;
            }
        }

        cnet_session *s = cnet_sess_find_by_id(c, first->addr.node_id);
        cnet_cand view[64];
        cnet_sel tmp_sel;
        cnet_sel_init(&tmp_sel);
        if (s) {
            tmp_sel.active = -1;
            tmp_sel.active_since = s->sel.active_since;
        }
        int peer_dials = 0;
        for (int k = 0; k < ng; k++) {
            cnet_route_cand *cd = &c->cands[grp_idx[k]];
            const cnet_link_caps *caps = &cd->link->ops->caps;
            memset(&view[k], 0, sizeof(view[k]));
            view[k].standby_mode = caps->standby_mode;
            view[k].fault_domain = caps->fault_domain;
            view[k].power_units = caps->power_units;
            view[k].resource_mask = caps->resource_mask;
            view[k].dialing = cd->dialing;
            view[k].tried = cd->tried;
            view[k].last_try = cd->last_try_ms;
            view[k].challenging = cd->challenging;
            view[k].challenge_since = cd->challenge_since;
            view[k].score = cnet_score_calc(caps, cd->last_srtt_ms, cd->last_rttvar_ms, cd->flap_base);

            bool connected = false;
            if (cd->path_idx >= 0 && cd->path_idx < CNET_MAX_PATHS) {
                cnet_path *p = &c->paths[cd->path_idx];
                if (p->gen == cd->path_gen &&
                    (p->state == CNET_PS_ACTIVE || p->state == CNET_PS_STANDBY || p->state == CNET_PS_DRAINING)) {
                    connected = true;
                    view[k].health = p->health;
                    if (p->rtt_inited) {
                        view[k].score = cnet_score_calc(caps, p->srtt8 / 8, p->rttvar4 / 4, cd->flap_base);
                    }
                    if (s && s->active_path_idx == p->index) {
                        tmp_sel.active = k;
                    }
                }
            }
            view[k].connected = connected;
            if (cd->dialing) {
                peer_dials++;
            }

            uint32_t delay = caps->dial_delay_ms;
            if ((!s || s->active_path_idx < 0) && caps->cost_tier >= 2u && delay > 1000u) {
                delay = 1000u;
            }
            bool boot_ok = ((int32_t)(now_ms - (cd->first_seen_ms + delay)) >= 0);
            bool back_ok = connected || ((int32_t)(now_ms - cd->next_try_ms) >= 0);
            view[k].present = boot_ok && (connected || (cd->auto_dial && back_ok && cand_should_initiate(c, cd, s, now_ms)));
        }

        if (s && s->state == CNET_SS_READY && tmp_sel.active >= 0) {
            cnet_select(view, ng, &tmp_sel, now_ms);
            for (int k = 0; k < ng; k++) {
                cnet_route_cand *cd = &c->cands[grp_idx[k]];
                cd->challenging = view[k].challenging;
                cd->challenge_since = view[k].challenge_since;
            }
            if (tmp_sel.active >= 0) {
                cnet_route_cand *ac = &c->cands[grp_idx[tmp_sel.active]];
                if (ac->path_idx >= 0 && ac->path_idx != s->active_path_idx &&
                    cnet_sess_is_owner(c, s)) {
                    cnet_sess_attach_path(c, s, &c->paths[ac->path_idx], true);
                    s->sel.active_since = tmp_sel.active_since;
                }
            }
        }

        bool has_active = (tmp_sel.active >= 0);
        /* Avoid running a second full handshake while initial handshake is pending */
        if (s && s->state != CNET_SS_READY && s->state != CNET_SS_GRACE) {
            continue;
        }
        cnet_actions act = cnet_plan(view, ng, &tmp_sel, CNET_MAX_STANDBY, (int)c->max_power_units);

        for (int k = 0; k < ng; k++) {
            cnet_route_cand *cd = &c->cands[grp_idx[k]];
            if ((act.close & ((uint64_t)1u << (unsigned)k)) != 0u && cd->path_idx >= 0) {
                cnet_path *p = &c->paths[cd->path_idx];
                if (p->gen == cd->path_gen) {
                    /* Healthy replacement gets no backoff */
                    if (p->health == CNET_GOOD) {
                        cd->backoff_lvl = 0u;
                    }
                    cnet_path_close(c, p, CNET_OK, true);
                }
            }
        }
        for (int k = 0; k < ng; k++) {
            cnet_route_cand *cd = &c->cands[grp_idx[k]];
            if ((act.dial & ((uint64_t)1u << (unsigned)k)) != 0u &&
                !cd->dialing && cd->path_idx < 0 &&
                peer_dials < CNET_MAX_DIALS_PEER &&
                node_dials < CNET_MAX_DIALS_NODE) {
                dial_cand(c, cd, now_ms, has_active);
                if (cd->dialing) {
                    peer_dials++;
                    node_dials++;
                }
            }
        }
    }
}
