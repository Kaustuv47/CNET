#include "cnet/cnet_path_sel.h"

#include <stddef.h>

#define CNET_BIT(i) ((uint64_t)1u << (unsigned)(i))

void cnet_sel_init(cnet_sel *s)
{
    if (!s) {
        return;
    }
    s->active = -1;
    s->active_since = 0u;
    s->standby = 0u;
}

static bool cand_usable(const cnet_cand *c)
{
    return c->present && c->connected && c->health != CNET_DOWN;
}

static bool cand_above(const cnet_cand *c, int a, int b)
{
    if (b < 0) {
        return true;
    }
    if (c[a].health != c[b].health) {
        return c[a].health > c[b].health;
    }
    if (c[a].score != c[b].score) {
        return c[a].score > c[b].score;
    }
    return a < b;
}

static bool try_before(const cnet_cand *c, int a, int b)
{
    if (b < 0) {
        return true;
    }
    if (c[a].dialing != c[b].dialing) {
        return c[a].dialing;
    }
    if (c[a].tried != c[b].tried) {
        return !c[a].tried;
    }
    if (c[a].tried && c[a].last_try != c[b].last_try) {
        return (int32_t)(c[a].last_try - c[b].last_try) < 0;
    }
    return c[a].score > c[b].score;
}

void cnet_select(cnet_cand *c, int n, cnet_sel *s, uint32_t now_ms)
{
    if (!c || !s || n < 0) {
        return;
    }
    if (n > 64) {
        n = 64;
    }
    int cur = s->active;
    int pick = -1;
    bool failed = (cur < 0 || cur >= n || !cand_usable(&c[cur]));

    for (int i = 0; i < n; i++) {
        if (!cand_usable(&c[i]) || i == cur) {
            c[i].challenging = false;
            continue;
        }
        if (!failed) {
            bool rescue = (c[i].health > c[cur].health);
            bool upgrade = (c[i].health == c[cur].health && c[i].score >= c[cur].score + 100);
            if (!rescue && !upgrade) {
                c[i].challenging = false;
                continue;
            }
            if (!c[i].challenging) {
                c[i].challenging = true;
                c[i].challenge_since = now_ms;
            }
            uint32_t held = now_ms - c[i].challenge_since;
            if (rescue ? (held < 300u) : (held < 1500u || (now_ms - s->active_since) < 5000u)) {
                continue;
            }
        }
        if (cand_above(c, i, pick)) {
            pick = i;
        }
    }
    if (failed || pick >= 0) {
        s->active = pick;
        s->active_since = now_ms;
        for (int i = 0; i < n; i++) {
            c[i].challenging = false;
        }
    }
}

cnet_actions cnet_plan(const cnet_cand *c, int n, cnet_sel *s, int n_standby, int max_power)
{
    cnet_actions a = {0u, 0u};
    if (!c || !s || n <= 0) {
        return a;
    }
    if (n > 64) {
        n = 64;
    }
    if (n_standby < 0) {
        n_standby = 0;
    }

    int act = s->active;
    for (int i = 0; i < n; i++) {
        if (c[i].connected && c[i].health == CNET_DOWN) {
            a.close |= CNET_BIT(i);
        }
    }

    if (act < 0 || act >= n) {
        int used = 0;
        for (int k = 0; k < 2; k++) {
            int best = -1;
            for (int i = 0; i < n; i++) {
                if (c[i].present && !c[i].connected && !(a.dial & CNET_BIT(i)) &&
                    used + (int)c[i].power_units <= max_power &&
                    try_before(c, i, best)) {
                    best = i;
                }
            }
            if (best >= 0) {
                a.dial |= CNET_BIT(best);
                used += (int)c[best].power_units;
            }
        }
        return a;
    }

    uint64_t want = CNET_BIT(act);
    int power = (int)c[act].power_units;
    uint32_t res = c[act].resource_mask;

    for (int k = 0; k < n_standby; k++) {
        int best = -1;
        int32_t best_v = 0;
        for (int i = 0; i < n; i++) {
            if (!c[i].present || (want & CNET_BIT(i)) || c[i].standby_mode == CNET_STBY_COLD) {
                continue;
            }
            if ((c[i].resource_mask & res) != 0u || power + (int)c[i].power_units > max_power) {
                continue;
            }
            int32_t v = c[i].score
                      + ((c[i].fault_domain != c[act].fault_domain) ? 200 : 0)
                      + (((s->standby & CNET_BIT(i)) != 0u) ? 100 : 0)
                      - ((c[i].standby_mode == CNET_STBY_WARM) ? 10000 : 0);
            if (best < 0 || v > best_v) {
                best = i;
                best_v = v;
            }
        }
        if (best < 0) {
            break;
        }
        want |= CNET_BIT(best);
        power += (int)c[best].power_units;
        res |= c[best].resource_mask;
    }
    s->standby = want & ~CNET_BIT(act);

    int trans = -1;
    bool good_backup = false;
    for (int i = 0; i < n; i++) {
        if (c[i].challenging && !(want & CNET_BIT(i)) && cand_above(c, i, trans)) {
            trans = i;
        }
        if (i != act && cand_usable(&c[i]) && c[i].health == CNET_GOOD) {
            good_backup = true;
        }
    }
    if (trans >= 0) {
        want |= CNET_BIT(trans);
    }

    bool sick = (c[act].health == CNET_DEGRADED && !good_backup);
    int extra = -1;
    for (int i = 0; i < n && trans < 0; i++) {
        if (!c[i].present || c[i].connected || (want & CNET_BIT(i))) {
            continue;
        }
        if (!sick && c[i].score < c[act].score + 100) {
            continue;
        }
        if ((int)c[act].power_units + (int)c[i].power_units > max_power) {
            continue;
        }
        if (extra < 0 || try_before(c, i, extra)) {
            extra = i;
        }
    }
    if (extra >= 0) {
        if (power + (int)c[extra].power_units > max_power) {
            for (int i = 0; i < n; i++) {
                if (((s->standby & CNET_BIT(i)) != 0u) && !c[i].challenging) {
                    want &= ~CNET_BIT(i);
                }
            }
        }
        want |= CNET_BIT(extra);
    }

    bool ready = true;
    for (int i = 0; i < n; i++) {
        if ((want & CNET_BIT(i)) && !c[i].connected) {
            a.dial |= CNET_BIT(i);
            ready = false;
        }
    }
    for (int i = 0; i < n; i++) {
        if (ready && c[i].connected && !(want & CNET_BIT(i))) {
            a.close |= CNET_BIT(i);
        }
    }

    int max_paths = n_standby + 2;
    int paths = 0;
    int watts = 0;
    for (int i = 0; i < n; i++) {
        if (c[i].connected || (a.dial & CNET_BIT(i))) {
            paths++;
            watts += (int)c[i].power_units;
        }
    }
    if (paths > max_paths || watts > max_power) {
        paths = 0;
        watts = 0;
        for (int i = 0; i < n; i++) {
            if (c[i].connected && !(want & CNET_BIT(i))) {
                a.close |= CNET_BIT(i);
            }
            if (c[i].connected && !(a.close & CNET_BIT(i))) {
                paths++;
                watts += (int)c[i].power_units;
            }
        }
        uint64_t pending = a.dial;
        uint64_t keep = 0u;
        while (pending != 0u) {
            int pick = -1;
            int pick_pri = -1;
            for (int i = 0; i < n; i++) {
                if (!(pending & CNET_BIT(i))) {
                    continue;
                }
                int pri = (i == trans) ? 2 : ((i == extra) ? 1 : 0);
                if (pick < 0 || pri > pick_pri ||
                    (pri == pick_pri && c[i].score > c[pick].score)) {
                    pick = i;
                    pick_pri = pri;
                }
            }
            pending &= ~CNET_BIT(pick);
            if (paths < max_paths && watts + (int)c[pick].power_units <= max_power) {
                keep |= CNET_BIT(pick);
                paths++;
                watts += (int)c[pick].power_units;
            }
        }
        a.dial = keep;
    }
    return a;
}

uint16_t cnet_rel_step(uint16_t rel, bool ok)
{
    int32_t r = (int32_t)rel;
    if (ok) {
        r += (1000 - r + 15) >> 4;
        if (r > 1000) {
            r = 1000;
        }
    } else {
        r -= (r + 3) >> 2;
        if (r < 0) {
            r = 0;
        }
    }
    return (uint16_t)r;
}

uint8_t cnet_health_update(uint8_t cur_health, uint16_t rel)
{
    if (rel < 300u) {
        return CNET_DOWN;
    }
    if (cur_health == CNET_DOWN) {
        return CNET_DOWN;
    }
    if (cur_health == CNET_GOOD && rel < 600u) {
        return CNET_DEGRADED;
    }
    if (cur_health == CNET_DEGRADED && rel >= 850u) {
        return CNET_GOOD;
    }
    return cur_health;
}

uint16_t cnet_flap_decay(uint16_t base_flap, uint32_t dt_ms)
{
    uint32_t dec = dt_ms / 250u;
    if (dec >= (uint32_t)base_flap) {
        return 0u;
    }
    return (uint16_t)((uint32_t)base_flap - dec);
}

int32_t cnet_score_calc(const cnet_link_caps *caps, int32_t srtt_ms, int32_t rttvar_ms, uint16_t flap)
{
    if (!caps) {
        return -10000;
    }
    int32_t lat = srtt_ms + (rttvar_ms * 2);
    if (lat < 0) {
        lat = 0;
    } else if (lat > 600) {
        lat = 600;
    }
    return ((int32_t)caps->base_pref * 8) - ((int32_t)caps->cost_tier * 120) - lat - (int32_t)flap;
}

void cnet_rtt_update(bool *inited, int32_t *srtt8, int32_t *rttvar4, uint32_t sample_ms)
{
    if (!inited || !srtt8 || !rttvar4) {
        return;
    }
    int32_t s = (sample_ms > 60000u) ? 60000 : (int32_t)sample_ms;
    if (!*inited) {
        *srtt8 = s * 8;
        *rttvar4 = s * 2;
        *inited = true;
        return;
    }
    int32_t err = s - (*srtt8 / 8);
    int32_t aerr = (err < 0) ? -err : err;
    *srtt8 += err;
    *rttvar4 += aerr - (*rttvar4 / 4);
    if (*srtt8 < 0) {
        *srtt8 = 0;
    }
    if (*rttvar4 < 0) {
        *rttvar4 = 0;
    }
}

uint32_t cnet_rto_calc(bool inited, int32_t srtt8, int32_t rttvar4, size_t frame_len,
                       uint32_t bw_kbps, uint32_t dead_ms)
{
    int32_t base = inited ? ((srtt8 / 8) + ((rttvar4 > 50) ? rttvar4 : 50)) : 200;
    uint32_t tx_ms = (bw_kbps > 0u) ? (uint32_t)((frame_len * 8u) / bw_kbps) : 0u;
    uint32_t rto = (uint32_t)((base > 0) ? base : 0) + tx_ms;
    if (rto < 80u) {
        rto = 80u;
    }
    if (dead_ms >= 80u && rto > dead_ms) {
        rto = dead_ms;
    }
    return rto;
}

bool cnet_cw_old_or_seen(const cnet_callwin *w, uint32_t id)
{
    int32_t d = (int32_t)(id - w->hi);
    if (d > 0) {
        return false;
    }
    if (d <= -(int32_t)CNET_CW_BITS) {
        return true;
    }
    return ((w->seen >> (unsigned)(-d)) & 1u) != 0u;
}

void cnet_cw_mark(cnet_callwin *w, uint32_t id, bool is_cancel)
{
    int32_t d = (int32_t)(id - w->hi);
    if (d > 0) {
        if (d >= (int32_t)CNET_CW_BITS) {
            w->seen = 1u;
            w->cancelled = is_cancel ? 1u : 0u;
        } else {
            w->seen = (w->seen << (unsigned)d) | 1u;
            w->cancelled = (w->cancelled << (unsigned)d) | (is_cancel ? 1u : 0u);
        }
        w->hi = id;
    } else if (d > -(int32_t)CNET_CW_BITS) {
        uint64_t bit = (uint64_t)1u << (unsigned)(-d);
        if (is_cancel && (w->seen & bit) == 0u) {
            w->cancelled |= bit;
        }
        w->seen |= bit;
    }
}

cnet_admit cnet_call_admit(cnet_callwin *w, uint32_t *last_mut,
                           uint32_t id, bool mutating, bool slot_free)
{
    if (!mutating) {
        return CNET_ADMIT_RUN;
    }
    if (cnet_cw_old_or_seen(w, id)) {
        int32_t d = (int32_t)(id - w->hi);
        if (d > -(int32_t)CNET_CW_BITS && ((w->cancelled >> (unsigned)(-d)) & 1u) != 0u) {
            return CNET_ADMIT_CANCELLED;
        }
        return CNET_ADMIT_INDETERMINATE;
    }
    if (last_mut && *last_mut != 0u && (int32_t)(id - *last_mut) < 0) {
        return CNET_ADMIT_SUPERSEDED;
    }
    if (!slot_free) {
        return CNET_ADMIT_BUSY;
    }
    cnet_cw_mark(w, id, false);
    if (last_mut) {
        *last_mut = id;
    }
    return CNET_ADMIT_RUN;
}
