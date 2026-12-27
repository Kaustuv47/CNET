#include "cnet/cnet_core.h"

#include <string.h>

static bool time_le(uint32_t a, uint32_t b)
{
    return (int32_t)(a - b) <= 0;
}

cnet_status cnet_timer_start(cnet_core *c, uint32_t ms, bool periodic,
                             void (*cb)(void *), void *user, uint32_t *id)
{
    if (!c || !cb || (periodic && ms == 0u)) {
        return CNET_E_INVAL;
    }

    size_t slot = CNET_MAX_TIMERS;
    for (size_t i = 0u; i < CNET_MAX_TIMERS; i++) {
        if (!c->timers[i].used) {
            slot = i;
            break;
        }
    }
    if (slot == CNET_MAX_TIMERS) {
        return CNET_E_FULL;
    }

    if (c->next_timer_id == 0u) {
        c->next_timer_id = 1u;
    }
    uint32_t tid = c->next_timer_id++;
    if (c->next_timer_id == 0u) {
        c->next_timer_id = 1u;
    }

    uint32_t now = cnet_pal_now_ms();
    cnet_timer *t = &c->timers[slot];
    t->used = true;
    t->periodic = periodic;
    t->id = tid;
    t->due_ms = now + ms;
    t->period_ms = ms;
    t->cb = cb;
    t->user = user;

    if (id) {
        *id = tid;
    }
    return CNET_OK;
}

void cnet_timer_cancel(cnet_core *c, uint32_t id)
{
    if (!c || id == 0u) {
        return;
    }
    for (size_t i = 0u; i < CNET_MAX_TIMERS; i++) {
        if (c->timers[i].used && c->timers[i].id == id) {
            c->timers[i].used = false;
            c->timers[i].cb = NULL;
            c->timers[i].user = NULL;
            return;
        }
    }
}

uint32_t cnet_timer_next_ms(const cnet_core *c, uint32_t now_ms)
{
    if (!c) {
        return UINT32_MAX;
    }
    uint32_t best = UINT32_MAX;
    for (size_t i = 0u; i < CNET_MAX_TIMERS; i++) {
        const cnet_timer *t = &c->timers[i];
        if (!t->used) {
            continue;
        }
        int32_t diff = (int32_t)(t->due_ms - now_ms);
        if (diff <= 0) {
            return 0u;
        }
        uint32_t rem = (uint32_t)diff;
        if (rem < best) {
            best = rem;
        }
    }
    return best;
}

typedef struct due_ref {
    size_t   idx;
    uint32_t id;
    uint32_t due_ms;
} due_ref;

void cnet_timer_run_due(cnet_core *c, uint32_t now_ms)
{
    if (!c) {
        return;
    }

    due_ref due[CNET_MAX_TIMERS];
    size_t n_due = 0u;

    for (size_t i = 0u; i < CNET_MAX_TIMERS; i++) {
        const cnet_timer *t = &c->timers[i];
        if (t->used && time_le(t->due_ms, now_ms)) {
            due[n_due].idx = i;
            due[n_due].id = t->id;
            due[n_due].due_ms = t->due_ms;
            n_due++;
        }
    }

    /* Sort earliest due_ms first (wrap-safe). */
    for (size_t i = 1u; i < n_due; i++) {
        due_ref key = due[i];
        size_t j = i;
        while (j > 0u && (int32_t)(due[j - 1u].due_ms - key.due_ms) > 0) {
            due[j] = due[j - 1u];
            j--;
        }
        due[j] = key;
    }

    for (size_t i = 0u; i < n_due; i++) {
        cnet_timer *t = &c->timers[due[i].idx];
        if (!t->used || t->id != due[i].id || !t->cb) {
            continue;
        }
        void (*cb)(void *) = t->cb;
        void *user = t->user;

        if (!t->periodic) {
            t->used = false;
            t->cb = NULL;
            t->user = NULL;
        } else {
            uint32_t next_due = t->due_ms + t->period_ms;
            if (time_le(next_due, now_ms)) {
                next_due = now_ms + t->period_ms;
            }
            t->due_ms = next_due;
        }

        cb(user);
    }
}
