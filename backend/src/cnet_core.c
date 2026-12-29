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
        char c = s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) {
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

static cnet_session *session_by_conn(cnet_core *c, cnet_link *l, void *conn)
{
    for (size_t i = 0u; i < CNET_MAX_SESSIONS; i++) {
        cnet_session *s = &c->sessions[i];
        if (s->state != CNET_SS_FREE && s->link == l && s->conn == conn) {
            return s;
        }
    }
    return NULL;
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
        cnet_session *s = session_by_conn(c, ev->link, ev->conn);
        if (s && ev->u.rx.blk) {
            cnet_sess_on_bytes(c, s, ev->u.rx.blk->data, ev->u.rx.blk->len);
        }
        cnet_blk_free(ev->u.rx.blk);
        break;
    }
    case CNET_EV_CONN_DOWN: {
        cnet_session *s = session_by_conn(c, ev->link, ev->conn);
        if (s) {
            cnet_sess_close(c, s, ev->u.down.reason, false);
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
    for (size_t i = 0u; i < CNET_MAX_SESSIONS; i++) {
        c->sessions[i].index = (uint16_t)i;
    }
    c->next_sid = 1u;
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

cnet_session *cnet_core_find_session(cnet_core *c, const char *peer_name)
{
    return cnet_sess_find_by_name(c, peer_name);
}

/* ---- known peers ---- */

void cnet_known_on_found(cnet_core *c, cnet_link *l, const cnet_addr *a)
{
    if (!c || !l || !a) {
        return;
    }
    if (a->has_node_id && memcmp(a->node_id, c->node_id, CNET_NODE_ID_LEN) == 0) {
        return;
    }

    cnet_known_peer *kp = NULL;
    for (size_t i = 0u; i < CNET_MAX_KNOWN_PEERS; i++) {
        if (c->known[i].used && addr_equal(&c->known[i].addr, a)) {
            kp = &c->known[i];
            break;
        }
    }
    bool is_new = false;
    if (!kp) {
        for (size_t i = 0u; i < CNET_MAX_KNOWN_PEERS; i++) {
            if (!c->known[i].used) {
                kp = &c->known[i];
                is_new = true;
                break;
            }
        }
    }
    if (!kp) {
        CNET_LOGW("core", "known peer table full");
        return;
    }

    bool is_static = !a->has_node_id;
    bool pinned = is_static || (!is_new && kp->pinned);
    /* BLE GATT peripherals cannot initiate toward a GATT central; kind==2 peers always dial out. */
    bool should_init = pinned || (a->kind == 2u) || (memcmp(c->node_id, a->node_id, CNET_NODE_ID_LEN) < 0);
    if (is_new) {
        memset(kp, 0, sizeof(*kp));
        kp->used = true;
        kp->pinned = pinned;
        kp->session = -1;
        kp->next_try_ms = cnet_pal_now_ms();
        kp->backoff_ms = should_init ? 1000u : 0u;
    } else {
        kp->pinned = pinned;
        if (should_init && (kp->backoff_ms == 0u || (!kp->addr.has_node_id && a->has_node_id))) {
            if (kp->backoff_ms == 0u) {
                kp->backoff_ms = 1000u;
            }
            kp->next_try_ms = cnet_pal_now_ms();
        } else if (!should_init) {
            kp->backoff_ms = 0u;
        }
    }
    kp->addr = *a;
    kp->link = l;
}

void cnet_known_on_lost(cnet_core *c, cnet_link *l, const cnet_addr *a)
{
    if (!c || !a) {
        return;
    }
    for (size_t i = 0u; i < CNET_MAX_KNOWN_PEERS; i++) {
        if (c->known[i].used && c->known[i].link == l && addr_equal(&c->known[i].addr, a)) {
            if (c->known[i].pinned) {
                c->known[i].addr.has_node_id = false;
                memset(c->known[i].addr.node_id, 0, sizeof(c->known[i].addr.node_id));
            } else {
                c->known[i].used = false;
            }
            return;
        }
    }
}

static bool core_has_ready_peer_id(const cnet_core *c, const uint8_t peer_id[CNET_NODE_ID_LEN])
{
    for (size_t i = 0u; i < CNET_MAX_SESSIONS; i++) {
        const cnet_session *s = &c->sessions[i];
        if (s->state == CNET_SS_READY &&
            memcmp(s->peer_id, peer_id, CNET_NODE_ID_LEN) == 0) {
            return true;
        }
    }
    return false;
}

void cnet_known_tick(cnet_core *c, uint32_t now_ms)
{
    if (!c) {
        return;
    }
    for (size_t i = 0u; i < CNET_MAX_KNOWN_PEERS; i++) {
        cnet_known_peer *kp = &c->known[i];
        if (!kp->used || kp->session >= 0 || kp->backoff_ms == 0u) {
            continue;
        }
        if (kp->addr.has_node_id && core_has_ready_peer_id(c, kp->addr.node_id)) {
            continue;
        }
        if ((int32_t)(now_ms - kp->next_try_ms) < 0) {
            continue;
        }
        if (kp->link && kp->link->opened && kp->link->ops && kp->link->ops->connect) {
            cnet_status st = kp->link->ops->connect(kp->link, kp->link->user, &kp->addr);
            (void)st;
        }
        kp->next_try_ms = now_ms + kp->backoff_ms;
        uint32_t next_b = kp->backoff_ms * 2u;
        if (next_b > 30000u) {
            next_b = 30000u;
        }
        kp->backoff_ms = next_b;
    }
}
