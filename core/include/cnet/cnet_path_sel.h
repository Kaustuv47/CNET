/* cnet_path_sel.h - Pure, zero-allocation multipath selector, health/RTT math, and call_id window.
 * Matches docs/MULTIPATH_V5.md revision 4 sections 6.1-6.5 and 10.2. */
#ifndef CNET_PATH_SEL_H
#define CNET_PATH_SEL_H

#include <stdbool.h>
#include <stdint.h>

#include "cnet_config.h"
#include "cnet_plugin.h"

enum {
    CNET_DOWN     = 0,
    CNET_DEGRADED = 1,
    CNET_GOOD     = 2
};

typedef struct cnet_cand {
    uint8_t  standby_mode;
    uint8_t  fault_domain;
    uint8_t  power_units;
    uint32_t resource_mask;
    bool     present;          /* link up, peer seen, not backing off */
    bool     connected;        /* authenticated path exists */
    uint8_t  health;           /* CNET_DOWN / CNET_DEGRADED / CNET_GOOD (valid when connected) */
    int32_t  score;            /* measured, or estimated if not connected */
    bool     challenging;
    uint32_t challenge_since;
    bool     dialing;          /* set by dialer */
    bool     tried;            /* false until first dial attempt (avoids 24.8-day wrap) */
    uint32_t last_try;         /* valid when tried == true */
} cnet_cand;

typedef struct cnet_sel {
    int      active;
    uint32_t active_since;
    uint64_t standby;
} cnet_sel;

typedef struct cnet_actions {
    uint64_t dial;
    uint64_t close;
} cnet_actions;

void         cnet_sel_init(cnet_sel *s);
void         cnet_select(cnet_cand *c, int n, cnet_sel *s, uint32_t now_ms);
cnet_actions cnet_plan(const cnet_cand *c, int n, cnet_sel *s, int n_standby, int max_power);

/* ---- health, score, flap, RTT / RTO ---- */
uint16_t cnet_rel_step(uint16_t rel, bool ok);
uint8_t  cnet_health_update(uint8_t cur_health, uint16_t rel);
uint16_t cnet_flap_decay(uint16_t base_flap, uint32_t dt_ms);
int32_t  cnet_score_calc(const cnet_link_caps *caps, int32_t srtt_ms, int32_t rttvar_ms, uint16_t flap);
void     cnet_rtt_update(bool *inited, int32_t *srtt8, int32_t *rttvar4, uint32_t sample_ms);
uint32_t cnet_rto_calc(bool inited, int32_t srtt8, int32_t rttvar4, size_t frame_len,
                       uint32_t bw_kbps, uint32_t dead_ms);

/* ---- sliding call_id dedup + cancel window ---- */
typedef struct cnet_callwin {
    uint32_t hi;        /* highest marked call_id */
    uint64_t seen;      /* bit n set: (hi - n) was marked */
    uint64_t cancelled; /* subset of seen cancelled before execution */
} cnet_callwin;

typedef enum {
    CNET_ADMIT_RUN = 0,
    CNET_ADMIT_INDETERMINATE,  /* may have run already: do not run */
    CNET_ADMIT_CANCELLED,      /* cancelled before arriving: definitely not run */
    CNET_ADMIT_SUPERSEDED,     /* not run: newer mutating command ran on same (aid, inst) */
    CNET_ADMIT_BUSY            /* not run: no reply slot */
} cnet_admit;

bool       cnet_cw_old_or_seen(const cnet_callwin *w, uint32_t id);
void       cnet_cw_mark(cnet_callwin *w, uint32_t id, bool is_cancel);
cnet_admit cnet_call_admit(cnet_callwin *w, uint32_t *last_mut,
                           uint32_t id, bool mutating, bool slot_free);

#endif /* CNET_PATH_SEL_H */
