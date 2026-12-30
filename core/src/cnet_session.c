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

static void put_le32(uint8_t out[4], uint32_t v)
{
    out[0] = (uint8_t)(v & 0xFFu);
    out[1] = (uint8_t)((v >> 8) & 0xFFu);
    out[2] = (uint8_t)((v >> 16) & 0xFFu);
    out[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static uint32_t get_le32(const uint8_t in[4])
{
    return (uint32_t)in[0] | ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) | ((uint32_t)in[3] << 24);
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

static bool frame_uses_zero_sid(uint8_t type)
{
    return type == CNET_T_HELLO || type == CNET_T_HELLO_R ||
           type == CNET_T_PATH_BIND || type == CNET_T_PATH_BIND_OK ||
           type == CNET_T_PATH_BIND_REJECT ||
           type == CNET_T_WHO || type == CNET_T_HERE;
}

static uint32_t path_rto_ms(const cnet_path *p, size_t frame_len)
{
    uint32_t bw = 0u;
    uint32_t dead_ms = 1500u;
    if (p && p->link && p->link->ops) {
        bw = p->link->ops->caps.bw_kbps;
        if (p->link->ops->caps.dead_ms > 0u) {
            dead_ms = p->link->ops->caps.dead_ms;
        }
    }
    return cnet_rto_calc(p ? p->rtt_inited : false,
                         p ? p->srtt8 : 0,
                         p ? p->rttvar4 : 0,
                         frame_len, bw, dead_ms);
}

static uint32_t jitter_backoff(uint32_t base_ms, uint32_t salt)
{
    uint32_t r = (cnet_pal_now_ms() ^ (salt * 2654435761u)) & 0xFFFFu;
    uint32_t span = base_ms / 2u;
    return (base_ms - base_ms / 4u) + ((span * r) >> 16u);
}

static void send_best_effort_error_on(cnet_core *c, cnet_path *p, cnet_status code)
{
    if (!c || !p || p->state == CNET_PS_IDLE) {
        return;
    }
    uint8_t payload[64];
    cbor_w w;
    cbor_w_init(&w, payload, sizeof(payload));
    cnet_status wcode = cnet_status_to_wire(code);
    if (cnet_wire_enc_error(&w, wcode, cnet_status_str(code)) == CNET_OK) {
        (void)cnet_path_send_raw(c, p, CNET_T_ERROR, CNET_QOS(CNET_QOS_REL, 0u), payload, cbor_w_len(&w));
    }
}

static void send_path_ping(cnet_core *c, cnet_session *s, cnet_path *p, uint32_t now_ms)
{
    if (!c || !s || !p || p->state == CNET_PS_IDLE) {
        return;
    }
    p->ping_token++;
    if (p->ping_token == 0u) {
        p->ping_token = 1u;
    }
    p->ping_sent_ms = now_ms;
    p->last_ping_ms = now_ms;
    p->ping_tx_seq[1] = p->ping_tx_seq[0];
    p->ping_tx_seq[0] = (uint32_t)(p->ctr_tx & 0xFFFFFFFFu);

    cnet_msg_ping mp;
    mp.token = p->ping_token;
    mp.rx_high_seq = (uint32_t)(p->ctr_rx & 0xFFFFFFFFu);
    mp.hold_gen = s->hold_gen;

    uint8_t pbuf[24];
    cbor_w pw;
    cbor_w_init(&pw, pbuf, sizeof(pbuf));
    if (cnet_wire_enc_ping(&pw, &mp) == CNET_OK) {
        (void)cnet_sess_send_on(c, s, p, CNET_T_PING, CNET_QOS(CNET_QOS_RT, 0u), pbuf, cbor_w_len(&pw));
    }
}

static void send_path_ctrl(cnet_core *c, cnet_session *s, cnet_path *p, uint32_t now_ms)
{
    if (!c || !s || !p || p->state == CNET_PS_IDLE || p->path_sid == 0u) {
        return;
    }
    s->ctrl_seq_tx++;
    if (s->ctrl_seq_tx == 0u) {
        s->ctrl_seq_tx = 1u;
    }
    s->ctrl_pending = true;
    s->ctrl_pending_seq = s->ctrl_seq_tx;
    s->ctrl_pending_sid = p->path_sid;
    s->ctrl_due_ms = now_ms + path_rto_ms(p, 32u);

    cnet_msg_path_ctrl mc;
    mc.ctrl_seq = s->ctrl_pending_seq;
    mc.active_sid = s->ctrl_pending_sid;

    uint8_t buf[24];
    cbor_w w;
    cbor_w_init(&w, buf, sizeof(buf));
    if (cnet_wire_enc_path_ctrl(&w, &mc) == CNET_OK) {
        (void)cnet_sess_send_on(c, s, p, CNET_T_PATH_CTRL, CNET_QOS(CNET_QOS_RT, 0u), buf, cbor_w_len(&w));
    }
}

/* ---- path helpers ---- */

cnet_path *cnet_path_alloc(cnet_core *c)
{
    if (!c) {
        return NULL;
    }
    for (size_t i = 0u; i < CNET_MAX_PATHS; i++) {
        cnet_path *p = &c->paths[i];
        if (p->state == CNET_PS_IDLE) {
            cnet_blk *rx_blk = cnet_blk_alloc();
            if (!rx_blk) {
                return NULL;
            }
            uint32_t gen = p->gen;
            memset(p, 0, sizeof(*p));
            p->index = (uint16_t)i;
            p->gen = gen;
            p->session_idx = -1;
            p->cand_idx = -1;
            p->health = CNET_GOOD;
            p->reliability = 900u;
            p->standby_probe_ms = 5000u;
            p->rx_blk = rx_blk;
            cnet_rx_init(&p->rx, rx_blk->data, CNET_BLK_SIZE);
            return p;
        }
    }
    return NULL;
}

void cnet_path_free(cnet_core *c, cnet_path *p)
{
    (void)c;
    if (!p) {
        return;
    }
    if (p->rx_blk) {
        cnet_blk_free(p->rx_blk);
        p->rx_blk = NULL;
    }
    zero_vol(p->k_tx, sizeof(p->k_tx));
    zero_vol(p->k_rx, sizeof(p->k_rx));
    zero_vol(p->iv_tx, sizeof(p->iv_tx));
    zero_vol(p->iv_rx, sizeof(p->iv_rx));
    zero_vol(p->bind_nonce_i, sizeof(p->bind_nonce_i));
    zero_vol(p->bind_req_raw, sizeof(p->bind_req_raw));
    zero_vol(p->bind_ok_cache, sizeof(p->bind_ok_cache));

    uint16_t idx = p->index;
    uint32_t next_gen = p->gen + 1u;
    memset(p, 0, sizeof(*p));
    p->index = idx;
    p->gen = next_gen;
    p->session_idx = -1;
    p->cand_idx = -1;
    p->state = CNET_PS_IDLE;
}

cnet_path *cnet_path_by_conn(cnet_core *c, cnet_link *l, void *conn)
{
    if (!c || !l || !conn) {
        return NULL;
    }
    for (size_t i = 0u; i < CNET_MAX_PATHS; i++) {
        cnet_path *p = &c->paths[i];
        if (p->state != CNET_PS_IDLE && p->link == l && p->conn == conn) {
            return p;
        }
    }
    return NULL;
}

cnet_path *cnet_path_by_sid(cnet_core *c, const cnet_session *s, uint16_t sid)
{
    if (!c || !s || sid == 0u) {
        return NULL;
    }
    for (size_t i = 0u; i < CNET_MAX_PATHS; i++) {
        cnet_path *p = &c->paths[i];
        if (p->state != CNET_PS_IDLE && p->session_idx == (int16_t)s->index && p->path_sid == sid) {
            return p;
        }
    }
    return NULL;
}

cnet_path *cnet_sess_active_path(cnet_core *c, const cnet_session *s)
{
    if (!c || !s || s->active_path_idx < 0 || s->active_path_idx >= CNET_MAX_PATHS) {
        return NULL;
    }
    cnet_path *p = &c->paths[s->active_path_idx];
    return (p->state != CNET_PS_IDLE) ? p : NULL;
}

const cnet_link *cnet_sess_active_link(cnet_core *c, const cnet_session *s)
{
    cnet_path *p = cnet_sess_active_path(c, s);
    return p ? p->link : NULL;
}

uint16_t cnet_sess_path_max_frame(const cnet_core *c, const cnet_session *s, const cnet_path *p)
{
    uint16_t lim = c ? c->max_frame : (uint16_t)CNET_MAX_FRAME;
    if (s && s->peer_max_frame > 0u && s->peer_max_frame < lim) {
        lim = s->peer_max_frame;
    }
    if (p && p->path_max_frame > 0u && p->path_max_frame < lim) {
        lim = p->path_max_frame;
    }
    return lim;
}

bool cnet_sess_is_owner(const cnet_core *c, const cnet_session *s)
{
    if (!c || !s) {
        return false;
    }
    if (c->profile != s->peer_profile) {
        return c->profile > s->peer_profile;
    }
    return memcmp(c->node_id, s->peer_id, CNET_NODE_ID_LEN) < 0;
}

uint16_t cnet_alloc_path_sid(const cnet_core *c, const cnet_session *s)
{
    (void)s;
    cnet_core *mc = (cnet_core *)c;
    for (uint32_t tries = 0u; tries < 65535u; tries++) {
        if (mc->next_sid == 0u) {
            mc->next_sid = 1u;
        }
        uint16_t cand = mc->next_sid++;
        if (mc->next_sid == 0u) {
            mc->next_sid = 1u;
        }
        bool used = false;
        for (size_t i = 0u; i < CNET_MAX_PATHS; i++) {
            if (c->paths[i].state != CNET_PS_IDLE && c->paths[i].path_sid == cand) {
                used = true;
                break;
            }
        }
        if (!used) {
            return cand;
        }
    }
    return 0u;
}

static bool path_is_keepable(const cnet_core *c, const cnet_session *s, const cnet_path *p)
{
    if (!c || !s || !p || p->state == CNET_PS_IDLE || p->health == CNET_DOWN || !p->link || !p->link->ops) {
        return false;
    }
    if (p->link->ops->caps.standby_mode == CNET_STBY_COLD) {
        return false;
    }
    return true;
}

static bool srel_ch_for_type(const cnet_session *s, bool is_pinned, uint8_t type,
                             uint8_t qos, size_t len, uint8_t *ch_out)
{
    if (!s || s->state != CNET_SS_READY || len + CNET_SREL_HDR_SIZE > CNET_MAX_PAYLOAD) {
        return false;
    }
    uint8_t lane = (uint8_t)((qos >> 6) & 3u);
    if (type == CNET_T_BULK) {
        if (ch_out) {
            *ch_out = CNET_SREL_CH_BULK;
        }
        return true;
    }
    if ((type == CNET_T_UPDATE || type == CNET_T_OFFER_ACK) && !is_pinned && lane == CNET_QOS_REL) {
        if (ch_out) {
            *ch_out = CNET_SREL_CH_REL;
        }
        return true;
    }
    if (type == CNET_T_REPLY && lane == CNET_QOS_REL && len > 40u) {
        if (ch_out) {
            *ch_out = CNET_SREL_CH_REL;
        }
        return true;
    }
    return false;
}

static bool srel_has_path_refs(const cnet_session *s, const cnet_path *p)
{
    if (!s || !p) {
        return false;
    }
    for (uint8_t ch = 0u; ch < CNET_SREL_NUM_CH; ch++) {
        for (uint8_t i = 0u; i < s->srel_tx_cnt[ch]; i++) {
            uint8_t idx = (uint8_t)((s->srel_tx_head[ch] + i) % CNET_SREL_WIN);
            const cnet_srel_slot *sl = &s->srel_tx[ch][idx];
            if (sl->blk && sl->sent_path_idx == p->index && sl->sent_path_gen == p->gen) {
                return true;
            }
        }
    }
    return false;
}

static cnet_path *select_lane_path_for_len(cnet_core *c, const cnet_session *s, uint8_t lane, size_t min_wire_len)
{
    cnet_path *act = cnet_sess_active_path(c, s);
    if (!c || !s || c->cfg.disable_lane_split) {
        return act;
    }
    if (lane != CNET_TX_LANE_RT && lane != CNET_TX_LANE_BULK) {
        return act;
    }

    size_t elig = 0u;
    for (size_t i = 0u; i < CNET_MAX_PATHS; i++) {
        const cnet_path *p = &c->paths[i];
        if (p->session_idx == (int16_t)s->index &&
            (p->state == CNET_PS_ACTIVE || p->state == CNET_PS_STANDBY) &&
            p->health == CNET_GOOD && p->link && p->link->ops) {
            elig++;
        }
    }
    if (elig < 2u) {
        return act;
    }

    cnet_path *best = NULL;
    int32_t best_metric = 0;
    uint8_t best_tier = 255u;
    uint8_t best_pref = 0u;

    for (size_t i = 0u; i < CNET_MAX_PATHS; i++) {
        cnet_path *p = &c->paths[i];
        if (p->session_idx != (int16_t)s->index ||
            (p->state != CNET_PS_ACTIVE && p->state != CNET_PS_STANDBY) ||
            p->health != CNET_GOOD || !p->link || !p->link->ops) {
            continue;
        }
        const cnet_link_caps *caps = &p->link->ops->caps;
        if (caps->cost_tier > 1u) {
            continue;
        }
        if (min_wire_len > 0u) {
            uint16_t mf = cnet_sess_path_max_frame(c, s, p);
            if (mf > 0u && mf < min_wire_len) {
                continue;
            }
        }
        if (lane == CNET_TX_LANE_RT) {
            int32_t eff_lat = p->rtt_inited ? ((p->srtt8 / 8) + (p->rttvar4 / 2)) : 50;
            bool take = (!best) ||
                        (eff_lat < best_metric) ||
                        (eff_lat == best_metric && caps->base_pref > best_pref) ||
                        (eff_lat == best_metric && caps->base_pref == best_pref && p == act);
            if (take) {
                best = p;
                best_metric = eff_lat;
                best_pref = caps->base_pref;
            }
        } else {
            int32_t bw = (int32_t)((caps->bw_kbps > 0x7FFFFFFFu) ? 0x7FFFFFFFu : caps->bw_kbps);
            bool take = (!best) ||
                        (caps->cost_tier < best_tier) ||
                        (caps->cost_tier == best_tier && bw > best_metric) ||
                        (caps->cost_tier == best_tier && bw == best_metric && caps->base_pref > best_pref) ||
                        (caps->cost_tier == best_tier && bw == best_metric && caps->base_pref == best_pref && p == act);
            if (take) {
                best = p;
                best_tier = caps->cost_tier;
                best_metric = bw;
                best_pref = caps->base_pref;
            }
        }
    }
    return best ? best : act;
}

cnet_path *cnet_sess_select_lane_path(cnet_core *c, const cnet_session *s, uint8_t lane)
{
    return select_lane_path_for_len(c, s, lane, 0u);
}

bool cnet_sess_path_carries_traffic(cnet_core *c, const cnet_session *s, const cnet_path *p)
{
    if (!c || !s || !p) {
        return false;
    }
    if (p->state == CNET_PS_ACTIVE) {
        return true;
    }
    if (cnet_sess_select_lane_path(c, s, CNET_TX_LANE_RT) == p ||
        cnet_sess_select_lane_path(c, s, CNET_TX_LANE_REL) == p ||
        cnet_sess_select_lane_path(c, s, CNET_TX_LANE_BULK) == p) {
        return true;
    }
    return srel_has_path_refs(s, p);
}

static void srel_send_sack(cnet_core *c, cnet_session *s, uint8_t ch, cnet_path *preferred)
{
    if (!c || !s || ch >= CNET_SREL_NUM_CH) {
        return;
    }
    uint32_t ack_seq = (s->srel_rx_next[ch] == 1u) ? 0u : (s->srel_rx_next[ch] - 1u);
    uint8_t buf[CNET_SACK_SIZE];
    buf[0] = ch;
    put_le32(buf + 1, ack_seq);

    cnet_path *target = cnet_sess_select_lane_path(c, s, CNET_TX_LANE_RT);
    if (!target || target->health == CNET_DOWN) {
        target = (preferred && preferred->state != CNET_PS_IDLE && preferred->health != CNET_DOWN)
            ? preferred : cnet_sess_active_path(c, s);
    }
    if (!target || target->state == CNET_PS_IDLE) {
        s->srel_sack_dirty[ch] = true;
        return;
    }
    cnet_status st = cnet_sess_send_on(c, s, target, CNET_T_SACK, CNET_QOS(CNET_QOS_RT, 0u),
                                       buf, sizeof(buf));
    if (st == CNET_OK) {
        s->srel_sack_dirty[ch] = false;
    } else {
        s->srel_sack_dirty[ch] = true;
    }
}

static void srel_free_acked(cnet_session *s, uint8_t ch, uint32_t ack_sseq)
{
    while (s->srel_tx_cnt[ch] > 0u) {
        uint8_t idx = s->srel_tx_head[ch];
        cnet_srel_slot *sl = &s->srel_tx[ch][idx];
        if ((int32_t)(sl->sseq - ack_sseq) > 0) {
            break;
        }
        cnet_blk_free(sl->blk);
        memset(sl, 0, sizeof(*sl));
        s->srel_tx_head[ch] = (uint8_t)((idx + 1u) % CNET_SREL_WIN);
        s->srel_tx_cnt[ch]--;
    }
}

static uint32_t srel_rto_for_path(const cnet_path *p, size_t frame_len)
{
    uint32_t rto = path_rto_ms(p, frame_len);
    if (p && p->link && p->link->ops &&
        (p->link->ops->caps.flags & CNET_LINKF_RELIABLE_ORDERED) != 0u) {
        rto *= 2u;
        if (rto < 250u) {
            rto = 250u;
        }
    }
    return rto;
}

static void srel_push_unacked(cnet_session *s, uint8_t ch, uint32_t sseq, uint8_t qos,
                              cnet_path *target, uint32_t now_ms, cnet_blk *blk)
{
    uint8_t tail = (uint8_t)((s->srel_tx_head[ch] + s->srel_tx_cnt[ch]) % CNET_SREL_WIN);
    cnet_srel_slot *sl = &s->srel_tx[ch][tail];
    sl->sseq = sseq;
    sl->qos = qos;
    sl->sent_path_idx = target->index;
    sl->sent_path_gen = target->gen;
    sl->last_send_ms = now_ms;
    sl->rto_due_ms = now_ms + srel_rto_for_path(target, (size_t)blk->len + CNET_HDR_SIZE + (target->enc ? CNET_TAG_SIZE : 0u));
    sl->blk = blk;
    s->srel_tx_cnt[ch]++;
    s->srel_last_path_idx[ch] = (int16_t)target->index;
    s->srel_last_path_gen[ch] = target->gen;
}

static uint32_t srel_alloc_seq(cnet_session *s, uint8_t ch)
{
    uint32_t seq = s->srel_tx_next[ch];
    if (seq == 0u) {
        seq = 1u;
    }
    uint32_t next = seq + 1u;
    if (next == 0u) {
        next = 1u;
    }
    s->srel_tx_next[ch] = next;
    return seq;
}

void cnet_sess_replay_srel(cnet_core *c, cnet_session *s, uint8_t ch, uint32_t now_ms, bool force_all)
{
    if (!c || !s || ch >= CNET_SREL_NUM_CH || s->state != CNET_SS_READY || s->srel_tx_cnt[ch] == 0u) {
        return;
    }
    uint8_t lane = (ch == CNET_SREL_CH_BULK) ? CNET_TX_LANE_BULK : CNET_TX_LANE_REL;
    uint32_t guard_gen = s->gen;

    for (uint8_t i = 0u; i < s->srel_tx_cnt[ch]; i++) {
        if (s->state != CNET_SS_READY || s->gen != guard_gen) {
            return;
        }
        uint8_t idx = (uint8_t)((s->srel_tx_head[ch] + i) % CNET_SREL_WIN);
        cnet_srel_slot *sl = &s->srel_tx[ch][idx];
        if (!sl->blk) {
            continue;
        }
        size_t min_wire = (size_t)sl->blk->len + CNET_HDR_SIZE + CNET_TAG_SIZE;
        cnet_path *target = select_lane_path_for_len(c, s, lane, min_wire);
        if (!target || target->state == CNET_PS_IDLE) {
            return;
        }
        bool path_changed = (sl->sent_path_idx != target->index || sl->sent_path_gen != target->gen);
        bool rto_due = ((int32_t)(now_ms - sl->rto_due_ms) >= 0);
        if (!force_all && !path_changed && !rto_due) {
            continue;
        }
        if (force_all && !path_changed && (now_ms - sl->last_send_ms) < 20u) {
            continue;
        }
        uint32_t saved_pgen = target->gen;
        cnet_status st = cnet_path_send_raw(c, target, CNET_T_SREL, sl->qos,
                                            sl->blk->data, sl->blk->len);
        if (st == CNET_OK) {
            sl->sent_path_idx = target->index;
            sl->sent_path_gen = target->gen;
            sl->last_send_ms = now_ms;
            sl->rto_due_ms = now_ms + srel_rto_for_path(target, (size_t)sl->blk->len + CNET_HDR_SIZE + (target->enc ? CNET_TAG_SIZE : 0u));
            s->srel_last_path_idx[ch] = (int16_t)target->index;
            s->srel_last_path_gen[ch] = target->gen;
        } else if (st == CNET_E_BUSY || st == CNET_E_TOO_BIG || target->gen != saved_pgen) {
            break;
        } else {
            break;
        }
    }
}

void cnet_sess_attach_path(cnet_core *c, cnet_session *s, cnet_path *p, bool make_active)
{
    if (!c || !s || !p || p->state == CNET_PS_IDLE) {
        return;
    }
    uint32_t now = cnet_pal_now_ms();
    bool was_standby = (p->state == CNET_PS_STANDBY);
    p->session_idx = (int16_t)s->index;
    if (!was_standby) {
        p->last_rx_ms = now;
    }
    p->stable_since_ms = now;

    if (p->cand_idx >= 0 && p->cand_idx < CNET_MAX_CANDS) {
        cnet_route_cand *cd = &c->cands[p->cand_idx];
        cd->proven = true;
        cd->dialing = false;
        cd->backoff_lvl = 0u;
        cd->path_idx = (int16_t)p->index;
        cd->path_gen = p->gen;
        cd->addr.has_node_id = true;
        memcpy(cd->addr.node_id, s->peer_id, CNET_NODE_ID_LEN);
        if (cd->rejoin_degraded) {
            p->health = CNET_DEGRADED;
            p->reliability = 550u;
        }
    }

    if (s->state == CNET_SS_GRACE) {
        if ((int32_t)(now - s->hold_deadline_ms) >= 0) {
            cnet_sess_release_holds(c, s);
        }
        s->state = CNET_SS_READY;
    }

    if (make_active || s->active_path_idx < 0) {
        cnet_path *old = cnet_sess_active_path(c, s);
        if (old && old != p) {
            if (old->health == CNET_DOWN) {
                old->state = CNET_PS_BACKOFF;
            } else if (path_is_keepable(c, s, old)) {
                old->state = CNET_PS_STANDBY;
                old->standby_probe_ms = 5000u;
            } else {
                old->state = CNET_PS_DRAINING;
                old->deadline_ms = now + (2u * path_rto_ms(old, 64u));
            }
        }
        p->state = CNET_PS_ACTIVE;
        s->active_path_idx = (int16_t)p->index;
        s->sel.active_since = now;

        if (p->link && p->link->ops && p->link->ops->caps.dead_ms >= c->hold_ms) {
            cnet_sess_release_holds(c, s);
        }

        if (s->state == CNET_SS_READY && s->auth_mode == CNET_AUTH_PSK &&
            cnet_sess_is_owner(c, s) && p->path_sid != 0u) {
            send_path_ctrl(c, s, p, now);
        }
        if (s->state == CNET_SS_READY) {
            cnet_dispatch_on_path_change(c, s);
            for (uint8_t ch = 0u; ch < CNET_SREL_NUM_CH; ch++) {
                cnet_sess_replay_srel(c, s, ch, now, false);
            }
        }
        cnet_sess_flush_tx(c, s);
    } else {
        p->state = CNET_PS_STANDBY;
        p->standby_probe_ms = 5000u;
        if (s->state == CNET_SS_READY) {
            /* Measure standby RTT immediately so Phase 2 lane splitting has real data */
            send_path_ping(c, s, p, now);
            for (uint8_t ch = 0u; ch < CNET_SREL_NUM_CH; ch++) {
                cnet_sess_replay_srel(c, s, ch, now, false);
            }
        }
    }
}

static cnet_path *pick_best_backup_path(cnet_core *c, const cnet_session *s, const cnet_path *exclude)
{
    cnet_path *best = NULL;
    int32_t best_score = 0;
    for (size_t i = 0u; i < CNET_MAX_PATHS; i++) {
        cnet_path *p = &c->paths[i];
        if (p == exclude || p->state == CNET_PS_IDLE || p->session_idx != (int16_t)s->index) {
            continue;
        }
        if (p->state != CNET_PS_STANDBY && p->state != CNET_PS_DRAINING) {
            continue;
        }
        if (p->health == CNET_DOWN || !p->link || !p->link->ops) {
            continue;
        }
        uint16_t flap = 0u;
        if (p->cand_idx >= 0 && p->cand_idx < CNET_MAX_CANDS) {
            flap = c->cands[p->cand_idx].flap_base;
        }
        int32_t srtt = p->rtt_inited ? (p->srtt8 / 8) : 0;
        int32_t rvar = p->rtt_inited ? (p->rttvar4 / 4) : 0;
        int32_t sc = cnet_score_calc(&p->link->ops->caps, srtt, rvar, flap);
        if (!best || p->health > best->health || (p->health == best->health && sc > best_score)) {
            best = p;
            best_score = sc;
        }
    }
    return best;
}

void cnet_sess_reconcile_paths(cnet_core *c, cnet_session *s, uint32_t now_ms)
{
    if (!c || !s || s->state != CNET_SS_READY) {
        return;
    }
    cnet_path *act = cnet_sess_active_path(c, s);
    if (!act || act->health == CNET_DOWN) {
        cnet_path *best = pick_best_backup_path(c, s, act);
        if (best) {
            cnet_sess_attach_path(c, s, best, true);
            for (size_t i = 0u; i < CNET_MAX_PATHS; i++) {
                cnet_path *p = &c->paths[i];
                if (p != best && p->state == CNET_PS_STANDBY && p->session_idx == (int16_t)s->index) {
                    send_path_ping(c, s, p, now_ms);
                }
            }
        } else if (!act) {
            s->state = CNET_SS_GRACE;
        }
    }
}

void cnet_path_close(cnet_core *c, cnet_path *p, cnet_status reason, bool notify_peer)
{
    if (!c || !p || p->state == CNET_PS_IDLE) {
        return;
    }
    uint32_t now = cnet_pal_now_ms();
    int16_t s_idx = p->session_idx;
    int16_t cand_idx = p->cand_idx;
    uint16_t saved_idx = p->index;
    uint32_t saved_gen = p->gen;
    bool was_degraded = (p->health == CNET_DEGRADED);
    bool was_connected = (p->state == CNET_PS_ACTIVE || p->state == CNET_PS_STANDBY || p->state == CNET_PS_DRAINING);
    bool had_rtt = p->rtt_inited;
    int32_t srtt_ms = had_rtt ? (p->srtt8 / 8) : 0;
    int32_t rttvar_ms = had_rtt ? (p->rttvar4 / 4) : 0;
    cnet_link *link = p->link;
    void *conn = p->conn;

    if (notify_peer && link && link->ops && conn) {
        uint8_t cbuf[16];
        cbor_w cw;
        cbor_w_init(&cw, cbuf, sizeof(cbuf));
        if (cnet_wire_enc_close(&cw, cnet_status_to_wire(reason)) == CNET_OK) {
            (void)cnet_path_send_raw(c, p, CNET_T_CLOSE, CNET_QOS(CNET_QOS_REL, 0u), cbuf, cbor_w_len(&cw));
        }
    }

    if (p->state == CNET_PS_IDLE || p->gen != saved_gen) {
        return;
    }

    /* Detach candidate and update flap/backoff before freeing path */
    if (cand_idx >= 0 && cand_idx < CNET_MAX_CANDS) {
        cnet_route_cand *cd = &c->cands[cand_idx];
        if (cd->used && cd->path_idx == (int16_t)saved_idx && cd->path_gen == saved_gen) {
            cd->path_idx = -1;
            cd->dialing = false;
            if (had_rtt) {
                cd->last_srtt_ms = srtt_ms;
                cd->last_rttvar_ms = rttvar_ms;
            }
            if (reason != CNET_OK || was_degraded) {
                cd->rejoin_degraded = was_degraded;
                if (was_connected) {
                    uint32_t nf = (uint32_t)cd->flap_base + 250u;
                    cd->flap_base = (nf > 1000u) ? 1000u : (uint16_t)nf;
                    cd->flap_at_ms = now;
                }
                bool has_active = false;
                if (s_idx >= 0 && s_idx < CNET_MAX_SESSIONS) {
                    cnet_session *s = &c->sessions[s_idx];
                    has_active = (s->state == CNET_SS_READY && s->active_path_idx >= 0 &&
                                  s->active_path_idx != (int16_t)saved_idx);
                }
                uint32_t base = has_active
                    ? (2000u << ((cd->backoff_lvl < 4u) ? cd->backoff_lvl : 4u))
                    : (250u << ((cd->backoff_lvl < 2u) ? cd->backoff_lvl : 2u));
                if (has_active && base > 30000u) {
                    base = 30000u;
                } else if (!has_active && link && link->ops && link->ops->caps.cost_tier >= 2u && base > 5000u) {
                    base = 5000u;
                }
                if (cd->backoff_lvl < 4u) {
                    cd->backoff_lvl++;
                }
                cd->next_try_ms = now + jitter_backoff(base, (uint32_t)cand_idx + 1u);
            } else {
                cd->backoff_lvl = 0u;
                cd->rejoin_degraded = false;
            }
        }
    }

    cnet_path_free(c, p);

    if (link && link->ops && link->ops->disconnect && conn) {
        link->ops->disconnect(conn);
    }

    if (s_idx < 0 || s_idx >= CNET_MAX_SESSIONS) {
        return;
    }
    cnet_session *s = &c->sessions[s_idx];
    if (s->state == CNET_SS_FREE || s->state == CNET_SS_CLOSING) {
        return;
    }

    if (s->state == CNET_SS_READY || s->state == CNET_SS_GRACE) {
        if (s->active_path_idx == (int16_t)saved_idx) {
            s->active_path_idx = -1;
            s->ctrl_pending = false;
            cnet_path *best = pick_best_backup_path(c, s, NULL);
            if (best) {
                cnet_sess_attach_path(c, s, best, true);
                for (size_t i = 0u; i < CNET_MAX_PATHS; i++) {
                    cnet_path *op = &c->paths[i];
                    if (op != best && op->state == CNET_PS_STANDBY && op->session_idx == (int16_t)s->index) {
                        send_path_ping(c, s, op, now);
                    }
                }
            } else {
                s->state = CNET_SS_GRACE;
            }
        } else if (s->state == CNET_SS_READY) {
            /* Under Phase 2 lane splitting, a closed standby may have carried RT or BULK */
            cnet_dispatch_on_path_change(c, s);
            for (uint8_t ch = 0u; ch < CNET_SREL_NUM_CH; ch++) {
                cnet_sess_replay_srel(c, s, ch, now, false);
            }
            cnet_sess_flush_tx(c, s);
        }
        return;
    }

    /* Still in initial handshake: close session if no path remains attached */
    for (size_t i = 0u; i < CNET_MAX_PATHS; i++) {
        if (c->paths[i].state != CNET_PS_IDLE && c->paths[i].session_idx == (int16_t)s->index) {
            return;
        }
    }
    cnet_sess_close(c, s, reason, false);
}

/* ---- session lifecycle ---- */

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
            s->active_path_idx = -1;
            s->next_call_id = 1u;
            for (uint8_t ch = 0u; ch < CNET_SREL_NUM_CH; ch++) {
                s->srel_tx_next[ch] = 1u;
                s->srel_rx_next[ch] = 1u;
                s->srel_last_path_idx[ch] = -1;
            }
            cnet_sel_init(&s->sel);
            return s;
        }
    }
    return NULL;
}

static bool has_any_live_session(const cnet_core *c)
{
    for (size_t i = 0u; i < CNET_MAX_SESSIONS; i++) {
        if (c->sessions[i].state != CNET_SS_FREE && c->sessions[i].state != CNET_SS_CLOSING) {
            return true;
        }
    }
    return false;
}

static cnet_status start_outbound_for_peer(cnet_core *c, cnet_path *p,
                                           bool has_peer_id, const uint8_t peer_id[CNET_NODE_ID_LEN])
{
    uint32_t now = cnet_pal_now_ms();
    uint32_t setup_ms = (p->link && p->link->ops && p->link->ops->caps.setup_ms)
        ? p->link->ops->caps.setup_ms : CNET_HANDSHAKE_TIMEOUT_MS;

    if (has_peer_id) {
        if (memcmp(peer_id, c->node_id, CNET_NODE_ID_LEN) == 0) {
            cnet_path_close(c, p, CNET_E_PROTO, false);
            return CNET_E_PROTO;
        }
        cnet_session *existing = cnet_sess_find_by_id(c, peer_id);
        if (existing) {
            if (existing->state == CNET_SS_READY || existing->state == CNET_SS_GRACE) {
                if (existing->auth_mode == CNET_AUTH_PSK) {
                    cnet_status bst = cnet_hs_send_path_bind(c, existing, p);
                    if (bst != CNET_OK) {
                        cnet_path_close(c, p, bst, false);
                    }
                    return bst;
                }
                /* CNET_AUTH_NONE: single path only, no PATH_BIND failover */
                if (existing->state == CNET_SS_READY) {
                    cnet_path_close(c, p, CNET_E_BUSY, false);
                    return CNET_E_BUSY;
                }
                cnet_sess_close(c, existing, CNET_E_PEERLOST, false);
            } else {
                /* Initial handshake already in progress for this peer */
                cnet_path_close(c, p, CNET_E_BUSY, false);
                return CNET_E_BUSY;
            }
        }
    }

    cnet_session *s = cnet_sess_alloc(c);
    if (!s) {
        cnet_path_close(c, p, CNET_E_FULL, false);
        return CNET_E_FULL;
    }

    s->initiator = true;
    s->state = CNET_SS_I_WAIT_HELLO_R;
    if (has_peer_id) {
        memcpy(s->peer_id, peer_id, CNET_NODE_ID_LEN);
    }
    uint32_t hs_to = c->cfg.handshake_timeout_ms ? c->cfg.handshake_timeout_ms : setup_ms;
    s->hs_deadline_ms = now + hs_to;
    s->last_auth_rx_ms = now;
    s->hold_deadline_ms = now + c->hold_ms;
    s->session_deadline_ms = now + c->session_ms;
    s->active_path_idx = (int16_t)p->index;
    p->state = CNET_PS_HS;
    p->session_idx = (int16_t)s->index;

    cnet_status st = cnet_hs_send_hello(c, s, p);
    if (st != CNET_OK) {
        cnet_path_close(c, p, st, false);
        return st;
    }
    return CNET_OK;
}

cnet_status cnet_sess_open(cnet_core *c, cnet_link *link, void *conn, bool initiator, const cnet_addr *remote)
{
    if (!c || !link || !conn || !link->ops) {
        return CNET_E_INVAL;
    }

    /* Reject duplicate conn registration */
    if (cnet_path_by_conn(c, link, conn)) {
        return CNET_E_STATE;
    }

    cnet_path *p = cnet_path_alloc(c);
    if (!p) {
        if (link->ops->disconnect) {
            link->ops->disconnect(conn);
        }
        return CNET_E_FULL;
    }

    uint32_t now = cnet_pal_now_ms();
    uint32_t setup_ms = link->ops->caps.setup_ms ? link->ops->caps.setup_ms : CNET_HANDSHAKE_TIMEOUT_MS;
    p->link = link;
    p->conn = conn;
    p->initiator = initiator;
    p->last_rx_ms = now;
    p->deadline_ms = now + setup_ms;
    p->path_max_frame = c->max_frame;
    if (link->ops->caps.max_frame_hint > 0u && link->ops->caps.max_frame_hint < p->path_max_frame) {
        p->path_max_frame = link->ops->caps.max_frame_hint;
    }

    cnet_route_cand *cd = NULL;
    if (remote && remote->len > 0u) {
        cd = cnet_cand_find_for_conn(c, link, remote);
        if (!cd) {
            cnet_known_on_found(c, link, remote);
            cd = cnet_cand_find_for_conn(c, link, remote);
            if (cd) {
                cd->auto_dial = false;
                /* Connections discovered only by accepting/opening a socket are not static config. */
                cd->pinned = false;
            }
        }
    }
    if (cd) {
        p->cand_idx = (int16_t)(cd - c->cands);
        cd->dialing = false;
        cd->path_idx = (int16_t)p->index;
        cd->path_gen = p->gen;
    }

    if (!initiator) {
        /* Do not allocate or touch any session slot until HELLO or valid PATH_BIND arrives. */
        p->state = CNET_PS_HS;
        p->session_idx = -1;
        return CNET_OK;
    }

    /* Spec §3: media without discovery (no node_id yet) send WHO first when another session exists,
     * so secondary links bind via 1-RTT PATH_BIND instead of replacing the live session with HELLO. */
    if ((!remote || !remote->has_node_id) && has_any_live_session(c)) {
        uint8_t wbuf[16];
        cbor_w w;
        cbor_w_init(&w, wbuf, sizeof(wbuf));
        if (cnet_wire_enc_who(&w, c->node_id) == CNET_OK) {
            p->state = CNET_PS_WHO_WAIT;
            p->session_idx = -1;
            p->enc = false;
            p->path_sid = 0u;
            cnet_status wst = cnet_path_send_raw(c, p, CNET_T_WHO, CNET_QOS(CNET_QOS_RT, 0u),
                                                 wbuf, cbor_w_len(&w));
            if (wst == CNET_OK) {
                return CNET_OK;
            }
            if (wst != CNET_E_BUSY) {
                return wst;
            }
        }
    }

    return start_outbound_for_peer(c, p, remote && remote->has_node_id,
                                   (remote && remote->has_node_id) ? remote->node_id : NULL);
}

/* ---- framing & session TX lanes ---- */

cnet_status cnet_path_send_raw(cnet_core *c, cnet_path *p, uint8_t type, uint8_t qos,
                               const uint8_t *payload, size_t len)
{
    if (!c || !p || p->state == CNET_PS_IDLE ||
        !p->link || !p->link->ops || !p->link->ops->send || !p->link->ops->writable) {
        return CNET_E_STATE;
    }
    if ((len > 0u && !payload) || len > CNET_MAX_PAYLOAD) {
        return CNET_E_OVERFLOW;
    }
    size_t wire_len = (size_t)CNET_HDR_SIZE + len + (p->enc ? (size_t)CNET_TAG_SIZE : 0u);
    if (wire_len > sizeof(c->tx_scratch)) {
        return CNET_E_OVERFLOW;
    }
    if (p->path_max_frame != 0u && wire_len > p->path_max_frame) {
        return CNET_E_TOO_BIG;
    }
    if (p->ctr_tx >= 0xFFFFFFFFFFFF0000ull) {
        return CNET_E_STATE;
    }
    /* Check writable() BEFORE sealing into shared tx_scratch */
    if (p->link->ops->writable(p->conn) < wire_len) {
        return CNET_E_BUSY;
    }

    cnet_hdr h;
    h.ver = CNET_WIRE_VERSION;
    h.type = type;
    h.flags = p->enc ? CNET_FLAG_ENC : 0u;
    h.qos = qos;
    h.path_sid = frame_uses_zero_sid(type) ? 0u : p->path_sid;
    h.seq = (uint16_t)(p->ctr_tx & 0xFFFFu);
    h.len = (uint16_t)len;
    if (!cnet_hdr_encode(&h, c->tx_scratch)) {
        return CNET_E_INVAL;
    }

    if (p->enc) {
        uint8_t nonce[CNET_AEAD_NONCE_LEN];
        build_nonce(p->iv_tx, p->ctr_tx, nonce);
        cnet_status ast = cnet_aead_seal(p->k_tx, nonce, c->tx_scratch, CNET_HDR_SIZE,
                                         payload, len, c->tx_scratch + CNET_HDR_SIZE);
        zero_vol(nonce, sizeof(nonce));
        if (ast != CNET_OK) {
            return ast;
        }
    } else if (len > 0u) {
        memcpy(c->tx_scratch + CNET_HDR_SIZE, payload, len);
    }

    cnet_status st = p->link->ops->send(p->conn, c->tx_scratch, wire_len);
    if (st == CNET_OK) {
        p->ctr_tx++;
        return CNET_OK;
    }
    /* Contract §2.1: after sealing, anything other than OK closes the path */
    cnet_path_close(c, p, CNET_E_IO, false);
    return st;
}

static cnet_path *resolve_tx_target(cnet_core *c, cnet_session *s, uint8_t lane,
                                    int16_t pin, uint32_t pin_gen, bool is_srel, bool *dropped)
{
    if (dropped) {
        *dropped = false;
    }
    if (is_srel) {
        if (pin >= 0 && pin < CNET_MAX_PATHS) {
            cnet_path *p = &c->paths[pin];
            if (p->state != CNET_PS_IDLE && p->gen == pin_gen && p->health != CNET_DOWN) {
                return p;
            }
        }
        return cnet_sess_select_lane_path(c, s, lane);
    }
    if (pin >= 0) {
        if (pin >= CNET_MAX_PATHS) {
            if (dropped) {
                *dropped = true;
            }
            return NULL;
        }
        cnet_path *p = &c->paths[pin];
        if (p->state == CNET_PS_IDLE || p->gen != pin_gen) {
            if (dropped) {
                *dropped = true;
            }
            return NULL;
        }
        return p;
    }
    return cnet_sess_select_lane_path(c, s, lane);
}

static void mark_call_sealed(cnet_session *s, cnet_path *target, uint16_t out_call_slot, size_t frame_len)
{
    if (!s || !target || out_call_slot >= CNET_MAX_CALLS) {
        return;
    }
    cnet_call_out *oc = &s->out_calls[out_call_slot];
    if (!oc->used) {
        return;
    }
    uint32_t now = cnet_pal_now_ms();
    oc->sealed_once = true;
    oc->sent_ms = now;
    oc->sent_path_idx = target->index;
    oc->sent_path_gen = target->gen;
    oc->rto_due_ms = now + path_rto_ms(target, frame_len);
}

static void fail_oversized_tx_item(cnet_core *c, cnet_session *s, cnet_path *target, const cnet_tx_item *it)
{
    if (!c || !s || !it || !it->blk) {
        return;
    }
    if (it->type == CNET_T_CALL && it->out_call_slot < CNET_MAX_CALLS) {
        cnet_call_out *oc = &s->out_calls[it->out_call_slot];
        if (oc->used && oc->call_id == it->call_id) {
            cnet_call_cb cb = oc->cb;
            void *user = oc->user;
            cnet_blk_free(oc->retx_blk);
            memset(oc, 0, sizeof(*oc));
            if (cb) {
                cb(user, CNET_E_TOO_BIG, NULL, 0u);
            }
        }
    } else if (it->type == CNET_T_REPLY && target && target->state != CNET_PS_IDLE) {
        uint32_t rep_cid = it->call_id;
        if (rep_cid == 0u && it->srel && it->blk->len > CNET_SREL_HDR_SIZE) {
            cbor_r rr;
            cnet_msg_reply tmp;
            cbor_r_init(&rr, it->blk->data + CNET_SREL_HDR_SIZE, it->blk->len - CNET_SREL_HDR_SIZE);
            if (cnet_wire_dec_reply(&rr, &tmp) == CNET_OK) {
                rep_cid = tmp.call_id;
            }
        }
        static const uint8_t empty_arr[1] = {0x80u};
        cnet_msg_reply err_rep;
        err_rep.call_id = rep_cid;
        err_rep.status = CNET_E_TOO_BIG;
        err_rep.results = empty_arr;
        err_rep.results_len = sizeof(empty_arr);
        uint8_t buf[24];
        cbor_w w;
        cbor_w_init(&w, buf, sizeof(buf));
        if (cnet_wire_enc_reply(&w, &err_rep) == CNET_OK) {
            (void)cnet_path_send_raw(c, target, CNET_T_REPLY, CNET_QOS(CNET_QOS_RT, 0u), buf, cbor_w_len(&w));
        }
    }
}

static void lane_remove_at(cnet_tx_lane *q, uint8_t pos)
{
    /* pos is 0..q->len-1 relative to head */
    for (uint8_t i = pos; (uint8_t)(i + 1u) < q->len; i++) {
        uint8_t dst = (uint8_t)((q->head + i) % CNET_TXQ_CAP);
        uint8_t src = (uint8_t)((q->head + i + 1u) % CNET_TXQ_CAP);
        q->items[dst] = q->items[src];
    }
    q->len--;
    q->tail = (uint8_t)((q->head + q->len) % CNET_TXQ_CAP);
}

static bool flush_one_from_lane(cnet_core *c, cnet_session *s, uint8_t lane_idx)
{
    cnet_tx_lane *q = &s->lanes[lane_idx];
    uint64_t blocked_paths = 0u;
    bool blocked_unpinned = false;

    for (uint8_t pos = 0u; pos < q->len; ) {
        cnet_tx_item it = q->items[(q->head + pos) % CNET_TXQ_CAP];
        bool dropped = false;
        cnet_path *target = resolve_tx_target(c, s, lane_idx, it.path_pin, it.path_pin_gen, it.srel, &dropped);
        if (dropped) {
            cnet_blk_free(it.blk);
            lane_remove_at(q, pos);
            continue;
        }
        if (!target) {
            if (it.path_pin < 0 || it.srel) {
                blocked_unpinned = true;
            }
            pos++;
            continue;
        }
        uint64_t pbit = (target->index < 64u) ? ((uint64_t)1u << (unsigned)target->index) : 0u;
        if (((it.path_pin < 0 || it.srel) && blocked_unpinned) ||
            (pbit != 0u && (blocked_paths & pbit) != 0u)) {
            pos++;
            continue;
        }

        if (it.srel) {
            uint8_t ch = (it.type == CNET_T_BULK) ? CNET_SREL_CH_BULK : CNET_SREL_CH_REL;
            if (s->srel_tx_cnt[ch] >= CNET_SREL_WIN) {
                break; /* preserve FIFO inside reliable channel */
            }
            uint32_t sseq = s->srel_tx_next[ch] ? s->srel_tx_next[ch] : 1u;
            put_le32(it.blk->data, sseq);
            uint32_t saved_gen = target->gen;
            cnet_status st = cnet_path_send_raw(c, target, CNET_T_SREL, it.qos,
                                                it.blk->data, it.blk->len);
            if (st == CNET_OK) {
                (void)srel_alloc_seq(s, ch);
                srel_push_unacked(s, ch, sseq, it.qos, target, cnet_pal_now_ms(), it.blk);
                lane_remove_at(q, pos);
                return true;
            }
            if (st == CNET_E_TOO_BIG) {
                fail_oversized_tx_item(c, s, target, &it);
                cnet_blk_free(it.blk);
                lane_remove_at(q, pos);
                continue;
            }
            if (st == CNET_E_BUSY) {
                blocked_unpinned = true;
                blocked_paths |= pbit;
                pos++;
                continue;
            }
            if (target->gen != saved_gen) {
                return false;
            }
            blocked_paths |= pbit;
            pos++;
            continue;
        }

        uint32_t saved_gen = target->gen;
        size_t plen = it.blk ? it.blk->len : 0u;
        cnet_status st = cnet_path_send_raw(c, target, it.type, it.qos,
                                            it.blk ? it.blk->data : NULL, plen);
        if (st == CNET_OK) {
            if (it.type == CNET_T_CALL && it.out_call_slot < CNET_MAX_CALLS) {
                mark_call_sealed(s, target, it.out_call_slot, plen + CNET_HDR_SIZE + (target->enc ? CNET_TAG_SIZE : 0u));
            }
            cnet_blk_free(it.blk);
            lane_remove_at(q, pos);
            return true;
        }
        if (st == CNET_E_TOO_BIG) {
            fail_oversized_tx_item(c, s, target, &it);
            cnet_blk_free(it.blk);
            lane_remove_at(q, pos);
            continue;
        }
        if (st == CNET_E_BUSY) {
            if (it.path_pin < 0) {
                blocked_unpinned = true;
            }
            blocked_paths |= pbit;
            pos++;
            continue;
        }
        /* Path failed & was closed by cnet_path_send_raw: keep unpinned item for new path */
        if (it.path_pin >= 0 || target->gen != saved_gen) {
            if (it.path_pin >= 0) {
                cnet_blk_free(it.blk);
                lane_remove_at(q, pos);
                continue;
            }
            return false;
        }
        blocked_paths |= pbit;
        pos++;
    }
    return false;
}

void cnet_sess_flush_tx(cnet_core *c, cnet_session *s)
{
    if (!c || !s || s->state == CNET_SS_FREE || s->state == CNET_SS_CLOSING) {
        return;
    }
    uint32_t guard_gen = s->gen;
    /* Lane 0: strict priority */
    while (s->state != CNET_SS_FREE && s->gen == guard_gen && s->lanes[CNET_TX_LANE_RT].len > 0u) {
        if (!flush_one_from_lane(c, s, CNET_TX_LANE_RT)) {
            break;
        }
    }
    /* Lanes 1 & 2: 4:1 weighted FIFO */
    while (s->state != CNET_SS_FREE && s->gen == guard_gen &&
           (s->lanes[CNET_TX_LANE_REL].len > 0u || s->lanes[CNET_TX_LANE_BULK].len > 0u)) {
        bool sent = false;
        if (s->lanes[CNET_TX_LANE_REL].len > 0u &&
            (s->lanes[CNET_TX_LANE_BULK].len == 0u || s->lane1_burst < 4u)) {
            sent = flush_one_from_lane(c, s, CNET_TX_LANE_REL);
            if (sent) {
                s->lane1_burst++;
            } else if (s->lanes[CNET_TX_LANE_BULK].len > 0u) {
                sent = flush_one_from_lane(c, s, CNET_TX_LANE_BULK);
                if (sent) {
                    s->lane1_burst = 0u;
                }
            }
        } else if (s->lanes[CNET_TX_LANE_BULK].len > 0u) {
            sent = flush_one_from_lane(c, s, CNET_TX_LANE_BULK);
            if (sent) {
                s->lane1_burst = 0u;
            } else if (s->lanes[CNET_TX_LANE_REL].len > 0u) {
                sent = flush_one_from_lane(c, s, CNET_TX_LANE_REL);
                if (sent) {
                    s->lane1_burst++;
                }
            }
        }
        if (!sent) {
            break;
        }
    }
    /* Lane 3: events, drop-oldest on backpressure, only when higher lanes drained */
    if (s->lanes[CNET_TX_LANE_RT].len == 0u &&
        s->lanes[CNET_TX_LANE_REL].len == 0u &&
        s->lanes[CNET_TX_LANE_BULK].len == 0u) {
        while (s->state != CNET_SS_FREE && s->gen == guard_gen && s->lanes[CNET_TX_LANE_EVT].len > 0u) {
            if (!flush_one_from_lane(c, s, CNET_TX_LANE_EVT)) {
                break;
            }
        }
    }
}

static cnet_status sess_send_internal(cnet_core *c, cnet_session *s, cnet_path *pin,
                                      uint8_t type, uint8_t qos, uint32_t call_id,
                                      uint16_t out_call_slot, const uint8_t *payload, size_t len)
{
    if (!c || !s || s->state == CNET_SS_FREE || s->state == CNET_SS_CLOSING) {
        return CNET_E_STATE;
    }
    if ((len > 0u && !payload) || len > CNET_MAX_PAYLOAD) {
        return CNET_E_OVERFLOW;
    }

    uint8_t lane = (uint8_t)((qos >> 6) & 3u);
    cnet_tx_lane *q = &s->lanes[lane];
    uint8_t srel_ch = 0u;
    bool use_srel = srel_ch_for_type(s, pin != NULL, type, qos, len, &srel_ch);

    cnet_path *target = NULL;
    if (use_srel) {
        target = (pin && pin->state != CNET_PS_IDLE && pin->health != CNET_DOWN)
            ? pin : cnet_sess_select_lane_path(c, s, lane);
    } else {
        target = pin ? pin : cnet_sess_select_lane_path(c, s, lane);
    }

    bool higher_busy = false;
    if (!pin || use_srel) {
        for (uint8_t li = 0u; li < lane; li++) {
            if (s->lanes[li].len > 0u) {
                cnet_path *ht = cnet_sess_select_lane_path(c, s, li);
                if (!ht || !target || ht == target) {
                    higher_busy = true;
                    break;
                }
            }
        }
    }

    if (use_srel) {
        cnet_blk *blk = (cnet_pool_available() > (size_t)CNET_RESERVED_CTRL_BLKS + 1u)
            ? cnet_blk_alloc() : NULL;
        if (!blk) {
            if (type == CNET_T_REPLY) {
                use_srel = false; /* fall back to direct send rather than dropping a reply */
            } else {
                return CNET_E_BUSY;
            }
        } else {
            size_t total_len = (size_t)CNET_SREL_HDR_SIZE + len;
            memset(blk->data, 0, 4u);
            blk->data[4] = type;
            if (len > 0u) {
                memcpy(blk->data + CNET_SREL_HDR_SIZE, payload, len);
            }
            blk->len = (uint16_t)total_len;

            if (q->len == 0u && !higher_busy && s->srel_tx_cnt[srel_ch] < CNET_SREL_WIN &&
                target && target->state != CNET_PS_IDLE) {
                uint32_t sseq = s->srel_tx_next[srel_ch] ? s->srel_tx_next[srel_ch] : 1u;
                put_le32(blk->data, sseq);
                cnet_status st = cnet_path_send_raw(c, target, CNET_T_SREL, qos, blk->data, total_len);
                if (st == CNET_OK) {
                    (void)srel_alloc_seq(s, srel_ch);
                    srel_push_unacked(s, srel_ch, sseq, qos, target, cnet_pal_now_ms(), blk);
                    return CNET_OK;
                }
                if (st == CNET_E_TOO_BIG) {
                    cnet_blk_free(blk);
                    return CNET_E_TOO_BIG;
                }
            }

            if (q->len == CNET_TXQ_CAP) {
                cnet_blk_free(blk);
                if (type == CNET_T_REPLY) {
                    use_srel = false;
                } else {
                    return CNET_E_BUSY;
                }
            } else {
                cnet_tx_item *it = &q->items[q->tail];
                it->type = type;
                it->qos = qos;
                it->srel = true;
                it->path_pin = pin ? (int16_t)pin->index : -1;
                it->path_pin_gen = pin ? pin->gen : 0u;
                it->call_id = call_id;
                it->out_call_slot = out_call_slot;
                it->blk = blk;
                q->tail = (uint8_t)((q->tail + 1u) % CNET_TXQ_CAP);
                q->len++;
                return CNET_OK;
            }
        }
    }

    /* Fast zero-block path when queue order permits and target is writable */
    if (q->len == 0u && !higher_busy) {
        if (target && target->state != CNET_PS_IDLE) {
            cnet_status st = cnet_path_send_raw(c, target, type, qos, payload, len);
            if (st == CNET_OK) {
                if (type == CNET_T_CALL && out_call_slot < CNET_MAX_CALLS) {
                    mark_call_sealed(s, target, out_call_slot,
                                     len + CNET_HDR_SIZE + (target->enc ? CNET_TAG_SIZE : 0u));
                }
                return CNET_OK;
            }
            if (st == CNET_E_TOO_BIG) {
                return CNET_E_TOO_BIG;
            }
            /* On BUSY or closed path (for unpinned), fall through to queue */
            if (st != CNET_E_BUSY && pin) {
                return st;
            }
        }
    }

    if (q->len == CNET_TXQ_CAP) {
        if (lane == CNET_TX_LANE_EVT) {
            cnet_blk_free(q->items[q->head].blk);
            q->head = (uint8_t)((q->head + 1u) % CNET_TXQ_CAP);
            q->len--;
            s->missed_events++;
        } else {
            return CNET_E_BUSY;
        }
    }

    cnet_blk *blk = (lane == CNET_TX_LANE_RT) ? cnet_blk_alloc_ctrl() : cnet_blk_alloc();
    if (!blk) {
        if (lane == CNET_TX_LANE_EVT) {
            s->missed_events++;
            return CNET_OK;
        }
        return CNET_E_BUSY;
    }
    if (len > 0u) {
        memcpy(blk->data, payload, len);
    }
    blk->len = (uint16_t)len;

    cnet_tx_item *it = &q->items[q->tail];
    it->type = type;
    it->qos = qos;
    it->srel = false;
    it->path_pin = pin ? (int16_t)pin->index : -1;
    it->path_pin_gen = pin ? pin->gen : 0u;
    it->call_id = call_id;
    it->out_call_slot = out_call_slot;
    it->blk = blk;
    q->tail = (uint8_t)((q->tail + 1u) % CNET_TXQ_CAP);
    q->len++;
    return CNET_OK;
}

cnet_status cnet_sess_send(cnet_core *c, cnet_session *s, uint8_t type, uint8_t qos,
                           const uint8_t *payload, size_t len)
{
    return sess_send_internal(c, s, NULL, type, qos, 0u, 0xFFFFu, payload, len);
}

cnet_status cnet_sess_send_on(cnet_core *c, cnet_session *s, cnet_path *pin,
                              uint8_t type, uint8_t qos, const uint8_t *payload, size_t len)
{
    if (!pin) {
        return cnet_sess_send(c, s, type, qos, payload, len);
    }
    return sess_send_internal(c, s, pin, type, qos, 0u, 0xFFFFu, payload, len);
}

cnet_status cnet_sess_send_call(cnet_core *c, cnet_session *s, cnet_path *pin, uint8_t qos,
                                uint32_t call_id, uint16_t out_call_slot,
                                const uint8_t *payload, size_t len)
{
    return sess_send_internal(c, s, pin, CNET_T_CALL, qos, call_id, out_call_slot, payload, len);
}

/* ---- RX handling ---- */

static cnet_status dispatch_ready_inner(cnet_core *c, cnet_session *s, cnet_path *p,
                                        uint8_t type, const uint8_t *payload, size_t len)
{
    cbor_r r;
    cbor_r_init(&r, payload, len);

    switch (type) {
    case CNET_T_CALL: {
        cnet_msg_call mc;
        cnet_status st = cnet_wire_dec_call(&r, &mc);
        if (st != CNET_OK) {
            return st;
        }
        cnet_dispatch_call(c, s, p, &mc);
        return CNET_OK;
    }
    case CNET_T_REPLY: {
        cnet_msg_reply mr;
        cnet_status st = cnet_wire_dec_reply(&r, &mr);
        if (st != CNET_OK) {
            return st;
        }
        cnet_dispatch_reply(c, s, p, &mr);
        return CNET_OK;
    }
    case CNET_T_CALL_ACK: {
        uint32_t cid = 0u;
        cnet_status st = cnet_wire_dec_u32(&r, &cid);
        if (st != CNET_OK || cid == 0u) {
            return CNET_E_PROTO;
        }
        cnet_dispatch_call_ack(c, s, p, cid);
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
        if (st != CNET_OK || cid == 0u) {
            return CNET_E_PROTO;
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
    case CNET_T_BULK:
        if (c->bulk_cb) {
            c->bulk_cb(c->bulk_user, s, payload, len);
        }
        return CNET_OK;
    case CNET_T_PATH_CTRL: {
        cnet_msg_path_ctrl mc;
        cnet_status st = cnet_wire_dec_path_ctrl(&r, &mc);
        if (st != CNET_OK) {
            return st;
        }
        cnet_status ack_st = CNET_OK;
        if ((int32_t)(mc.ctrl_seq - s->ctrl_seq_rx) > 0) {
            s->ctrl_seq_rx = mc.ctrl_seq;
            cnet_path *np = cnet_path_by_sid(c, s, mc.active_sid);
            if (!np || np->health == CNET_DOWN) {
                ack_st = CNET_E_NOENT;
            } else if (np != cnet_sess_active_path(c, s)) {
                cnet_sess_attach_path(c, s, np, true);
            }
        }
        cnet_msg_path_ctrl_ack ack = {mc.ctrl_seq, ack_st};
        uint8_t abuf[24];
        cbor_w aw;
        cbor_w_init(&aw, abuf, sizeof(abuf));
        if (cnet_wire_enc_path_ctrl_ack(&aw, &ack) == CNET_OK) {
            (void)cnet_sess_send_on(c, s, p, CNET_T_PATH_CTRL_ACK, CNET_QOS(CNET_QOS_RT, 0u),
                                    abuf, cbor_w_len(&aw));
        }
        return CNET_OK;
    }
    case CNET_T_PATH_CTRL_ACK: {
        cnet_msg_path_ctrl_ack ack;
        cnet_status st = cnet_wire_dec_path_ctrl_ack(&r, &ack);
        if (st != CNET_OK) {
            return st;
        }
        if (s->ctrl_pending && ack.ctrl_seq == s->ctrl_pending_seq) {
            s->ctrl_pending = false;
        }
        return CNET_OK;
    }
    default:
        return CNET_E_PROTO;
    }
}

static cnet_status handle_ready_frame(cnet_core *c, cnet_session *s, cnet_path *p,
                                      const cnet_hdr *h, const uint8_t *payload, size_t len)
{
    if (h->type == CNET_T_SREL) {
        if (len < CNET_SREL_HDR_SIZE) {
            return CNET_E_PROTO;
        }
        uint8_t lane = (uint8_t)((h->qos >> 6) & 3u);
        uint8_t ch = 0u;
        if (lane == CNET_QOS_REL) {
            ch = CNET_SREL_CH_REL;
        } else if (lane == CNET_QOS_BULK) {
            ch = CNET_SREL_CH_BULK;
        } else {
            return CNET_E_PROTO;
        }
        uint32_t sseq = get_le32(payload);
        uint8_t inner_type = payload[4];
        if (sseq == 0u) {
            return CNET_E_PROTO;
        }
        if (ch == CNET_SREL_CH_BULK) {
            if (inner_type != CNET_T_BULK) {
                return CNET_E_PROTO;
            }
        } else if (inner_type != CNET_T_UPDATE && inner_type != CNET_T_OFFER_ACK &&
                   inner_type != CNET_T_REPLY) {
            return CNET_E_PROTO;
        }
        uint32_t expect = s->srel_rx_next[ch] ? s->srel_rx_next[ch] : 1u;
        int32_t d = (int32_t)(sseq - expect);
        if (d != 0) {
            /* Duplicate (d < 0) or out-of-order gap (d > 0): send cumulative SACK(rx_next - 1) */
            srel_send_sack(c, s, ch, p);
            return CNET_OK;
        }
        uint32_t next = expect + 1u;
        s->srel_rx_next[ch] = next ? next : 1u;
        uint32_t guard_gen = s->gen;
        cnet_status dst = dispatch_ready_inner(c, s, p, inner_type,
                                               payload + CNET_SREL_HDR_SIZE,
                                               len - CNET_SREL_HDR_SIZE);
        if (dst == CNET_OK && s->state != CNET_SS_FREE && s->gen == guard_gen) {
            srel_send_sack(c, s, ch, p);
        }
        return dst;
    }

    if (h->type == CNET_T_SACK) {
        if (len != CNET_SACK_SIZE) {
            return CNET_E_PROTO;
        }
        uint8_t ch = payload[0];
        if (ch >= CNET_SREL_NUM_CH) {
            return CNET_E_PROTO;
        }
        uint32_t ack_sseq = get_le32(payload + 1);
        uint32_t tx_next = s->srel_tx_next[ch] ? s->srel_tx_next[ch] : 1u;
        if (tx_next == 1u) {
            return (ack_sseq == 0u) ? CNET_OK : CNET_E_PROTO;
        }
        if ((int32_t)(ack_sseq - (tx_next - 1u)) > 0) {
            return CNET_E_PROTO;
        }
        srel_free_acked(s, ch, ack_sseq);
        if (s->srel_tx_cnt[ch] > 0u) {
            uint8_t head = s->srel_tx_head[ch];
            if (ack_sseq == s->srel_tx[ch][head].sseq - 1u) {
                cnet_sess_replay_srel(c, s, ch, cnet_pal_now_ms(), true);
            }
        }
        cnet_sess_flush_tx(c, s);
        return CNET_OK;
    }

    return dispatch_ready_inner(c, s, p, h->type, payload, len);
}

static bool replay_check_and_compute_ctr(const cnet_path *p, uint16_t seq, uint64_t *ctr_out)
{
    uint16_t hi16 = (uint16_t)(p->rx_replay_hi & 0xFFFFu);
    int16_t diff = (int16_t)(seq - hi16);
    if (p->rx_replay_mask == 0u) {
        *ctr_out = (uint64_t)seq;
        return true;
    }
    if (diff > 0) {
        *ctr_out = p->rx_replay_hi + (uint64_t)(uint16_t)diff;
        return true;
    }
    int32_t back = -(int32_t)diff;
    if (back >= 64) {
        return false;
    }
    if (((p->rx_replay_mask >> (unsigned)back) & 1u) != 0u) {
        return false;
    }
    if (p->rx_replay_hi < (uint64_t)back) {
        return false;
    }
    *ctr_out = p->rx_replay_hi - (uint64_t)back;
    return true;
}

static void replay_commit(cnet_path *p, uint64_t ctr)
{
    if (p->rx_replay_mask == 0u) {
        p->rx_replay_hi = ctr;
        p->rx_replay_mask = 1u;
        p->ctr_rx = ctr + 1u;
        return;
    }
    if (ctr > p->rx_replay_hi) {
        uint64_t shift = ctr - p->rx_replay_hi;
        p->rx_replay_mask = (shift >= 64u) ? 1u : ((p->rx_replay_mask << shift) | 1u);
        p->rx_replay_hi = ctr;
        p->ctr_rx = ctr + 1u;
    } else {
        uint64_t back = p->rx_replay_hi - ctr;
        if (back < 64u) {
            p->rx_replay_mask |= ((uint64_t)1u << back);
        }
    }
}

void cnet_path_on_bytes(cnet_core *c, cnet_path *p, const uint8_t *d, size_t n)
{
    if (!c || !p || (!d && n > 0u)) {
        return;
    }
    uint32_t guard_gen = p->gen;

    while (n > 0u && p->state != CNET_PS_IDLE && p->gen == guard_gen) {
        cnet_rx_result res = cnet_rx_feed(&p->rx, &d, &n);
        if (res == CNET_RX_MORE) {
            break;
        }
        if (res == CNET_RX_ERROR) {
            cnet_status dec_st = CNET_E_PROTO;
            if (p->rx.have >= CNET_HDR_SIZE) {
                cnet_hdr tmp;
                dec_st = cnet_hdr_decode(p->rx.buf, &tmp);
                if (dec_st == CNET_OK) {
                    dec_st = CNET_E_PROTO;
                }
            }
            send_best_effort_error_on(c, p, dec_st);
            cnet_path_close(c, p, dec_st, false);
            return;
        }

        cnet_hdr h = p->rx.hdr;
        size_t wire_len = cnet_frame_wire_len(&h);
        if (wire_len > c->max_frame) {
            send_best_effort_error_on(c, p, CNET_E_PROTO);
            cnet_path_close(c, p, CNET_E_PROTO, false);
            return;
        }

        bool reliable = (p->link && p->link->ops &&
                         (p->link->ops->caps.flags & CNET_LINKF_RELIABLE_ORDERED) != 0u);

        /* Check path_sid */
        if (frame_uses_zero_sid(h.type)) {
            if (h.path_sid != 0u) {
                send_best_effort_error_on(c, p, CNET_E_PROTO);
                cnet_path_close(c, p, CNET_E_PROTO, false);
                return;
            }
        } else if (p->path_sid == 0u && (h.type == CNET_T_ERROR || h.type == CNET_T_CLOSE)) {
            if (h.path_sid != 0u) {
                send_best_effort_error_on(c, p, CNET_E_PROTO);
                cnet_path_close(c, p, CNET_E_PROTO, false);
                return;
            }
        } else if (p->path_sid == 0u || h.path_sid != p->path_sid) {
            send_best_effort_error_on(c, p, CNET_E_PROTO);
            cnet_path_close(c, p, CNET_E_PROTO, false);
            return;
        }

        /* Validate seq & replay window */
        uint64_t rx_ctr = p->ctr_rx;
        if (reliable) {
            if (h.seq != (uint16_t)(p->ctr_rx & 0xFFFFu)) {
                send_best_effort_error_on(c, p, CNET_E_PROTO);
                cnet_path_close(c, p, CNET_E_PROTO, false);
                return;
            }
        } else if (!replay_check_and_compute_ctr(p, h.seq, &rx_ctr)) {
            cnet_rx_reset(&p->rx);
            continue;
        }

        cnet_session *s = (p->session_idx >= 0 && p->session_idx < CNET_MAX_SESSIONS)
            ? &c->sessions[p->session_idx] : NULL;
        bool has_enc = (h.flags & CNET_FLAG_ENC) != 0u;
        bool allow_plain_bind_retry = (h.type == CNET_T_PATH_BIND &&
                                       p->state == CNET_PS_BIND_PENDING_CONFIRM);

        if (!p->enc) {
            if (has_enc) {
                send_best_effort_error_on(c, p, CNET_E_PROTO);
                cnet_path_close(c, p, CNET_E_PROTO, false);
                return;
            }
        } else if (!has_enc && !allow_plain_bind_retry) {
            send_best_effort_error_on(c, p, CNET_E_PROTO);
            cnet_path_close(c, p, CNET_E_PROTO, false);
            return;
        }

        uint8_t *payload = p->rx.buf + CNET_HDR_SIZE;
        if (has_enc) {
            uint8_t nonce[CNET_AEAD_NONCE_LEN];
            build_nonce(p->iv_rx, rx_ctr, nonce);
            cnet_status ast = cnet_aead_open(p->k_rx, nonce, p->rx.buf, CNET_HDR_SIZE,
                                             payload, (size_t)h.len + CNET_TAG_SIZE, payload);
            zero_vol(nonce, sizeof(nonce));
            if (ast != CNET_OK) {
                p->auth_fail_cnt++;
                if (reliable || p->auth_fail_cnt >= 8u) {
                    send_best_effort_error_on(c, p, CNET_E_AUTH);
                    cnet_path_close(c, p, CNET_E_AUTH, false);
                    return;
                }
                cnet_rx_reset(&p->rx);
                continue;
            }
            p->auth_fail_cnt = 0u;
        }

        if (reliable) {
            p->ctr_rx++;
        } else if (!allow_plain_bind_retry) {
            replay_commit(p, rx_ctr);
        }

        uint32_t now = cnet_pal_now_ms();
        p->last_rx_ms = now;

        /* Key confirmation on responder's pending PATH_BIND path */
        if (has_enc && p->state == CNET_PS_BIND_PENDING_CONFIRM && s) {
            p->bind_confirmed = true;
            p->bind_ok_len = 0u;
            s->last_auth_rx_ms = now;
            s->hold_deadline_ms = now + c->hold_ms;
            s->session_deadline_ms = now + c->session_ms;
            cnet_sess_attach_path(c, s, p, (s->active_path_idx < 0));
        } else if (has_enc && s && (s->state == CNET_SS_OFFERING || s->state == CNET_SS_READY || s->state == CNET_SS_GRACE)) {
            s->last_auth_rx_ms = now;
            s->hold_deadline_ms = now + c->hold_ms;
            s->session_deadline_ms = now + c->session_ms;
        } else if (!has_enc && s && s->auth_mode == CNET_AUTH_NONE &&
                   (s->state == CNET_SS_OFFERING || s->state == CNET_SS_READY || s->state == CNET_SS_GRACE)) {
            s->last_auth_rx_ms = now;
            s->hold_deadline_ms = now + c->hold_ms;
            s->session_deadline_ms = now + c->session_ms;
        }

        cnet_status hst = CNET_OK;
        if (h.type == CNET_T_WHO) {
            cbor_r r;
            cbor_r_init(&r, payload, h.len);
            uint8_t dummy_id[CNET_NODE_ID_LEN];
            if (cnet_wire_dec_who(&r, dummy_id) == CNET_OK) {
                uint8_t out[16];
                cbor_w w;
                cbor_w_init(&w, out, sizeof(out));
                if (cnet_wire_enc_who(&w, c->node_id) == CNET_OK) {
                    (void)cnet_path_send_raw(c, p, CNET_T_HERE, CNET_QOS(CNET_QOS_RT, 0u), out, cbor_w_len(&w));
                }
            }
        } else if (h.type == CNET_T_HERE) {
            cbor_r r;
            cbor_r_init(&r, payload, h.len);
            uint8_t peer_id[CNET_NODE_ID_LEN];
            if (cnet_wire_dec_who(&r, peer_id) == CNET_OK) {
                if (p->cand_idx >= 0 && p->cand_idx < CNET_MAX_CANDS &&
                    memcmp(peer_id, c->node_id, CNET_NODE_ID_LEN) != 0) {
                    c->cands[p->cand_idx].addr.has_node_id = true;
                    memcpy(c->cands[p->cand_idx].addr.node_id, peer_id, CNET_NODE_ID_LEN);
                }
                if (p->state == CNET_PS_WHO_WAIT) {
                    hst = start_outbound_for_peer(c, p, true, peer_id);
                    if (p->state == CNET_PS_IDLE || p->gen != guard_gen) {
                        return;
                    }
                    cnet_rx_reset(&p->rx);
                    continue;
                }
            }
        } else if (h.type == CNET_T_PATH_BIND) {
            hst = cnet_hs_on_path_bind(c, p, payload, h.len);
        } else if (h.type == CNET_T_PATH_BIND_OK) {
            if (!s || p->state != CNET_PS_BIND_WAIT_OK) {
                hst = CNET_E_PROTO;
            } else {
                hst = cnet_hs_on_path_bind_ok(c, s, p, payload, h.len);
            }
        } else if (h.type == CNET_T_PATH_BIND_REJECT) {
            if (p->state != CNET_PS_BIND_WAIT_OK) {
                hst = CNET_E_PROTO;
            } else {
                hst = cnet_hs_on_path_bind_reject(c, p, payload, h.len);
            }
        } else if (h.type == CNET_T_CLOSE) {
            cbor_r r;
            cbor_r_init(&r, payload, h.len);
            cnet_status reason = CNET_E_PEERLOST;
            if (cnet_wire_dec_close(&r, &reason) != CNET_OK) {
                reason = CNET_E_PROTO;
            }
            cnet_path_close(c, p, reason, false);
            return;
        } else if (h.type == CNET_T_ERROR) {
            cbor_r r;
            cbor_r_init(&r, payload, h.len);
            cnet_status code = CNET_E_PROTO;
            char text[33] = {0};
            (void)cnet_wire_dec_error(&r, &code, text);
            CNET_LOGW("path", "path %u peer error %s: %s",
                      (unsigned)p->index, cnet_status_str(code), text);
            cnet_path_close(c, p, code, false);
            return;
        } else if (h.type == CNET_T_PING) {
            if (!s || (s->state != CNET_SS_OFFERING && s->state != CNET_SS_READY && s->state != CNET_SS_GRACE)) {
                hst = CNET_E_PROTO;
            } else {
                cbor_r r;
                cbor_r_init(&r, payload, h.len);
                cnet_msg_ping mp;
                hst = cnet_wire_dec_ping(&r, &mp);
                if (hst == CNET_OK) {
                    if (s->peer_hold_gen_set && mp.hold_gen != s->peer_hold_gen) {
                        s->peer_hold_gen = mp.hold_gen;
                    } else if (!s->peer_hold_gen_set) {
                        s->peer_hold_gen_set = true;
                        s->peer_hold_gen = mp.hold_gen;
                    }
                    cnet_msg_ping resp;
                    resp.token = mp.token;
                    resp.rx_high_seq = (uint32_t)(p->ctr_rx & 0xFFFFFFFFu);
                    resp.hold_gen = s->hold_gen;
                    uint8_t pbuf[24];
                    cbor_w pw;
                    cbor_w_init(&pw, pbuf, sizeof(pbuf));
                    if (cnet_wire_enc_ping(&pw, &resp) == CNET_OK) {
                        (void)cnet_sess_send_on(c, s, p, CNET_T_PONG, CNET_QOS(CNET_QOS_RT, 0u),
                                                pbuf, cbor_w_len(&pw));
                    }
                }
            }
        } else if (h.type == CNET_T_PONG) {
            if (!s || (s->state != CNET_SS_OFFERING && s->state != CNET_SS_READY && s->state != CNET_SS_GRACE)) {
                hst = CNET_E_PROTO;
            } else {
                cbor_r r;
                cbor_r_init(&r, payload, h.len);
                cnet_msg_ping mp;
                hst = cnet_wire_dec_ping(&r, &mp);
                if (hst == CNET_OK) {
                    p->peer_rx_high_seq = mp.rx_high_seq;
                    if (s->peer_hold_gen_set && mp.hold_gen != s->peer_hold_gen) {
                        s->peer_hold_gen = mp.hold_gen;
                    } else if (!s->peer_hold_gen_set) {
                        s->peer_hold_gen_set = true;
                        s->peer_hold_gen = mp.hold_gen;
                    }
                    if (p->ping_token != 0u && mp.token == p->ping_token) {
                        uint32_t rtt = now - p->ping_sent_ms;
                        cnet_rtt_update(&p->rtt_inited, &p->srtt8, &p->rttvar4, rtt);
                        p->reliability = cnet_rel_step(p->reliability, true);
                        p->health = cnet_health_update(p->health, p->reliability);
                        p->missed_pongs = 0u;
                        p->ping_token = 0u;
                        if (p->state == CNET_PS_STANDBY) {
                            uint32_t next_iv = p->standby_probe_ms * 2u;
                            p->standby_probe_ms = (next_iv > 30000u) ? 30000u : next_iv;
                        }
                    }
                    if (p->ping_tx_seq[1] != 0u && (int32_t)(mp.rx_high_seq - p->ping_tx_seq[1]) < 0) {
                        p->stalled_probes++;
                        if (p->stalled_probes >= 2u) {
                            cnet_path_close(c, p, CNET_E_PEERLOST, false);
                            return;
                        }
                    } else {
                        p->stalled_probes = 0u;
                    }
                }
            }
        } else if (!s || s->state != CNET_SS_READY) {
            hst = cnet_hs_on_frame(c, s, p, &h, payload, h.len);
        } else {
            hst = handle_ready_frame(c, s, p, &h, payload, h.len);
        }

        if (p->state == CNET_PS_IDLE || p->gen != guard_gen) {
            return;
        }
        if (hst != CNET_OK) {
            if (h.type == CNET_T_PATH_BIND || h.type == CNET_T_PATH_BIND_OK) {
                /* Do not send ERROR on silent bad-MAC drops if already closed; close path */
                cnet_path_close(c, p, hst, false);
                return;
            }
            send_best_effort_error_on(c, p, hst);
            cnet_path_close(c, p, hst, false);
            return;
        }

        cnet_rx_reset(&p->rx);
    }
}

void cnet_sess_release_holds(cnet_core *c, cnet_session *s)
{
    if (!c || !s || s->hold_released) {
        return;
    }
    s->hold_released = true;
    s->hold_gen++;
    cnet_plugins_notify_peer_lost(c, s->index, s->peer_name);
}

void cnet_sess_close(cnet_core *c, cnet_session *s, cnet_status reason, bool notify_peer)
{
    if (!c || !s || s->state == CNET_SS_FREE || s->state == CNET_SS_CLOSING) {
        return;
    }

    cnet_sstate prev_state = s->state;
    uint16_t s_idx = s->index;
    s->state = CNET_SS_CLOSING;

    /* Close all attached paths */
    for (size_t i = 0u; i < CNET_MAX_PATHS; i++) {
        cnet_path *p = &c->paths[i];
        if (p->state != CNET_PS_IDLE && p->session_idx == (int16_t)s_idx) {
            p->session_idx = -1;
            cnet_path_close(c, p, reason, notify_peer);
        }
    }

    cnet_dispatch_fail_all(c, s, CNET_E_PEERLOST);
    for (size_t i = 0u; i < CNET_MAX_CALLS; i++) {
        s->in_calls[i].used = false;
    }

    for (uint8_t li = 0u; li < CNET_TX_NUM_LANES; li++) {
        cnet_tx_lane *q = &s->lanes[li];
        while (q->len > 0u) {
            cnet_blk_free(q->items[q->head].blk);
            q->items[q->head].blk = NULL;
            q->head = (uint8_t)((q->head + 1u) % CNET_TXQ_CAP);
            q->len--;
        }
        q->head = 0u;
        q->tail = 0u;
    }

    for (uint8_t ch = 0u; ch < CNET_SREL_NUM_CH; ch++) {
        while (s->srel_tx_cnt[ch] > 0u) {
            uint8_t idx = s->srel_tx_head[ch];
            cnet_blk_free(s->srel_tx[ch][idx].blk);
            s->srel_tx[ch][idx].blk = NULL;
            s->srel_tx_head[ch] = (uint8_t)((idx + 1u) % CNET_SREL_WIN);
            s->srel_tx_cnt[ch]--;
        }
    }

    if ((prev_state == CNET_SS_OFFERING || prev_state == CNET_SS_READY || prev_state == CNET_SS_GRACE) &&
        !s->hold_released) {
        cnet_plugins_notify_peer_lost(c, s_idx, s->peer_name);
    }

#if CNET_KEEP_PEER_DESC
    if (s->peer_desc) {
        free(s->peer_desc);
        s->peer_desc = NULL;
        s->peer_desc_len = 0u;
    }
#endif

    zero_vol(s->master_secret, sizeof(s->master_secret));
    zero_vol(s->k_bind, sizeof(s->k_bind));
    zero_vol(s->nonce_local, sizeof(s->nonce_local));
    zero_vol(s->nonce_peer, sizeof(s->nonce_peer));

    uint32_t next_gen = s->gen + 1u;
    memset(s, 0, sizeof(*s));
    s->index = s_idx;
    s->gen = next_gen;
    s->active_path_idx = -1;
    for (uint8_t ch = 0u; ch < CNET_SREL_NUM_CH; ch++) {
        s->srel_tx_next[ch] = 1u;
        s->srel_rx_next[ch] = 1u;
        s->srel_last_path_idx[ch] = -1;
    }
    cnet_sel_init(&s->sel);
    s->state = CNET_SS_FREE;
}

void cnet_sess_tick(cnet_core *c, cnet_session *s, uint32_t now_ms)
{
    if (!c || !s || s->state == CNET_SS_FREE || s->state == CNET_SS_CLOSING) {
        return;
    }
    uint32_t guard_gen = s->gen;

    /* Initial handshake deadline */
    if (s->state != CNET_SS_READY && s->state != CNET_SS_GRACE) {
        if ((int32_t)(now_ms - s->hs_deadline_ms) >= 0) {
            cnet_sess_close(c, s, CNET_E_TIMEOUT, true);
            return;
        }
    }

    /* Split safety hold_ms vs session_ms timers */
    if (s->state == CNET_SS_READY || s->state == CNET_SS_GRACE) {
        if (!s->hold_released && (int32_t)(now_ms - s->hold_deadline_ms) >= 0) {
            cnet_sess_release_holds(c, s);
        }
        if ((int32_t)(now_ms - s->session_deadline_ms) >= 0) {
            cnet_sess_close(c, s, CNET_E_PEERLOST, false);
            return;
        }
    }

    /* Per-path liveness probing */
    if (s->state == CNET_SS_OFFERING || s->state == CNET_SS_READY) {
        for (size_t i = 0u; i < CNET_MAX_PATHS; i++) {
            cnet_path *p = &c->paths[i];
            if (p->state == CNET_PS_IDLE || p->session_idx != (int16_t)s->index) {
                continue;
            }
            if (p->state == CNET_PS_DRAINING && (int32_t)(now_ms - p->deadline_ms) >= 0) {
                cnet_path_close(c, p, CNET_OK, true);
                if (s->state == CNET_SS_FREE || s->gen != guard_gen) {
                    return;
                }
                continue;
            }
            if (p->state != CNET_PS_ACTIVE && p->state != CNET_PS_STANDBY) {
                continue;
            }

            uint32_t probe_ms = (p->link && p->link->ops && p->link->ops->caps.probe_ms)
                ? p->link->ops->caps.probe_ms : 500u;
            uint32_t dead_ms = (p->link && p->link->ops && p->link->ops->caps.dead_ms)
                ? p->link->ops->caps.dead_ms : 1500u;
            if (c->cfg.keepalive_ms > 0u) {
                probe_ms = c->cfg.keepalive_ms;
                dead_ms = c->cfg.keepalive_ms * CNET_MISSED_PONGS_MAX;
            }
            bool active_traffic = cnet_sess_path_carries_traffic(c, s, p);
            if (p->state == CNET_PS_STANDBY && p->health == CNET_GOOD && !active_traffic) {
                probe_ms = p->standby_probe_ms ? p->standby_probe_ms : 5000u;
            }

            uint32_t idle = now_ms - p->last_rx_ms;
            if ((p->state == CNET_PS_ACTIVE || active_traffic) && idle >= dead_ms) {
                cnet_path_close(c, p, CNET_E_PEERLOST, false);
                if (s->state == CNET_SS_FREE || s->gen != guard_gen) {
                    return;
                }
                continue;
            }

            if (p->ping_token == 0u) {
                if (idle >= probe_ms) {
                    send_path_ping(c, s, p, now_ms);
                }
            } else {
                uint32_t wait_ms = (p->state == CNET_PS_STANDBY) ? path_rto_ms(p, 32u) : probe_ms;
                if ((now_ms - p->last_ping_ms) >= wait_ms) {
                    p->missed_pongs++;
                    p->reliability = cnet_rel_step(p->reliability, false);
                    p->health = cnet_health_update(p->health, p->reliability);
                    if ((p->state == CNET_PS_STANDBY && p->missed_pongs >= CNET_MISSED_PONGS_MAX) ||
                        p->health == CNET_DOWN) {
                        cnet_path_close(c, p, CNET_E_PEERLOST, false);
                        if (s->state == CNET_SS_FREE || s->gen != guard_gen) {
                            return;
                        }
                        continue;
                    }
                    send_path_ping(c, s, p, now_ms);
                }
            }

            /* Clear candidate rejoin_degraded after 60 s stable */
            if (p->cand_idx >= 0 && p->cand_idx < CNET_MAX_CANDS &&
                (now_ms - p->stable_since_ms) >= 60000u) {
                c->cands[p->cand_idx].backoff_lvl = 0u;
                c->cands[p->cand_idx].rejoin_degraded = false;
            }
        }
    }

    /* Retransmit unacked PATH_CTRL */
    if (s->state == CNET_SS_READY && s->ctrl_pending && (int32_t)(now_ms - s->ctrl_due_ms) >= 0) {
        cnet_path *act = cnet_sess_active_path(c, s);
        if (act && act->path_sid == s->ctrl_pending_sid) {
            cnet_msg_path_ctrl mc = {s->ctrl_pending_seq, s->ctrl_pending_sid};
            uint8_t buf[24];
            cbor_w w;
            cbor_w_init(&w, buf, sizeof(buf));
            if (cnet_wire_enc_path_ctrl(&w, &mc) == CNET_OK) {
                (void)cnet_sess_send_on(c, s, act, CNET_T_PATH_CTRL, CNET_QOS(CNET_QOS_RT, 0u),
                                        buf, cbor_w_len(&w));
            }
            s->ctrl_due_ms = now_ms + path_rto_ms(act, 32u);
        } else {
            s->ctrl_pending = false;
        }
    }

    /* Flush dirty SACKs and replay timed-out / migrated SREL frames */
    if (s->state == CNET_SS_READY) {
        for (uint8_t ch = 0u; ch < CNET_SREL_NUM_CH; ch++) {
            if (s->srel_sack_dirty[ch]) {
                srel_send_sack(c, s, ch, NULL);
            }
            if (s->srel_tx_cnt[ch] > 0u) {
                cnet_sess_replay_srel(c, s, ch, now_ms, false);
                if (s->state == CNET_SS_FREE || s->gen != guard_gen) {
                    return;
                }
            }
        }
    }

    /* Flush session TX lanes */
    cnet_sess_flush_tx(c, s);
    if (s->state == CNET_SS_FREE || s->gen != guard_gen) {
        return;
    }

    /* Send CALL_ACK for incoming calls running > 30 ms */
    if (s->state == CNET_SS_READY) {
        for (size_t i = 0u; i < CNET_MAX_CALLS; i++) {
            cnet_call_in *in = &s->in_calls[i];
            if (in->used && !in->ack_sent && (now_ms - in->start_ms) >= 30u) {
                cnet_path *rp = NULL;
                if (in->reply_path_idx >= 0 && in->reply_path_idx < CNET_MAX_PATHS) {
                    cnet_path *cand = &c->paths[in->reply_path_idx];
                    if (cand->state != CNET_PS_IDLE && cand->gen == in->reply_path_gen) {
                        rp = cand;
                    }
                }
                if (!rp) {
                    rp = cnet_sess_active_path(c, s);
                }
                if (rp) {
                    uint8_t buf[16];
                    cbor_w w;
                    cbor_w_init(&w, buf, sizeof(buf));
                    if (cnet_wire_enc_u32(&w, in->call_id) == CNET_OK) {
                        if (cnet_sess_send_on(c, s, rp, CNET_T_CALL_ACK, CNET_QOS(CNET_QOS_RT, 0u),
                                              buf, cbor_w_len(&w)) == CNET_OK) {
                            in->ack_sent = true;
                        }
                    }
                }
            }
        }
    }

    /* Outgoing call timeouts & lossy-link retransmissions */
    if (s->state == CNET_SS_READY || s->state == CNET_SS_GRACE) {
        for (size_t i = 0u; i < CNET_MAX_CALLS; i++) {
            if ((s->state != CNET_SS_READY && s->state != CNET_SS_GRACE) || s->gen != guard_gen) {
                break;
            }
            cnet_call_out *oc = &s->out_calls[i];
            if (!oc->used) {
                continue;
            }
            if ((int32_t)(now_ms - oc->deadline_abs_ms) >= 0) {
                cnet_call_cb cb = oc->cb;
                void *user = oc->user;
                cnet_status err = (oc->mutating && oc->sealed_once) ? CNET_E_INDETERMINATE : CNET_E_TIMEOUT;
                cnet_blk_free(oc->retx_blk);
                memset(oc, 0, sizeof(*oc));
                if (cb) {
                    cb(user, err, NULL, 0u);
                }
                continue;
            }
            cnet_path *call_p = cnet_sess_select_lane_path(c, s, oc->urgent ? CNET_TX_LANE_RT : CNET_TX_LANE_REL);
            if (call_p && call_p->link && call_p->link->ops &&
                (call_p->link->ops->caps.flags & CNET_LINKF_RELIABLE_ORDERED) == 0u &&
                oc->retx_blk && oc->sealed_once && (int32_t)(now_ms - oc->rto_due_ms) >= 0) {
                uint32_t rto = path_rto_ms(call_p, oc->retx_blk->len);
                if (oc->acked) {
                    rto *= 2u;
                }
                oc->sent_ms = 0u; /* never sample RTT from a retransmit */
                oc->rto_due_ms = now_ms + rto;
                (void)cnet_sess_send_call(c, s, NULL, CNET_QOS(oc->urgent ? CNET_QOS_RT : CNET_QOS_REL, 0u),
                                          oc->call_id, (uint16_t)i,
                                          oc->retx_blk->data, oc->retx_blk->len);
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

cnet_session *cnet_sess_find_by_id(cnet_core *c, const uint8_t peer_id[CNET_NODE_ID_LEN])
{
    if (!c || !peer_id) {
        return NULL;
    }
    cnet_session *hs_match = NULL;
    for (size_t i = 0u; i < CNET_MAX_SESSIONS; i++) {
        cnet_session *s = &c->sessions[i];
        if (s->state == CNET_SS_FREE || s->state == CNET_SS_CLOSING) {
            continue;
        }
        if (memcmp(s->peer_id, peer_id, CNET_NODE_ID_LEN) == 0) {
            if (s->state == CNET_SS_READY || s->state == CNET_SS_GRACE) {
                return s;
            }
            if (!hs_match) {
                hs_match = s;
            }
        }
    }
    return hs_match;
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
