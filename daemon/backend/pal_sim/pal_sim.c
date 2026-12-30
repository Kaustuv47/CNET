#include "cnet/cnet_pal.h"
#include "cnet_pal_sim.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------------- virtual clock ---------------- */

static uint64_t s_now_us = 0ull;

/* ---------------- scripted random + fixed LCG ---------------- */

static uint8_t  s_rand_script[512];
static size_t   s_rand_len = 0u;
static size_t   s_rand_pos = 0u;
static uint64_t s_lcg_state = 0x123456789ABCDEF0ull;

/* ---------------- identity ---------------- */

static uint8_t s_node_id[CNET_NODE_ID_LEN] = {0x53, 0x49, 0x4D, 0x00, 0x00, 0x00, 0x00, 0x01};
static char    s_name[CNET_NAME_MAX + 1] = "sim-node";

/* ---------------- log ring ---------------- */

#define SIM_LOG_CAP 64u
static char   s_logs[SIM_LOG_CAP][160];
static size_t s_log_total = 0u;

/* ---------------- tasks & workers ---------------- */

#define SIM_TASK_CAP 32u
#define SIM_JOB_CAP  64u

typedef struct sim_job {
    cnet_task_fn fn;
    void        *arg;
} sim_job;

static sim_job s_tasks[SIM_TASK_CAP];
static size_t  s_task_count = 0u;

static sim_job s_jobs[SIM_JOB_CAP];
static size_t  s_job_head = 0u;
static size_t  s_job_tail = 0u;
static size_t  s_job_count = 0u;
static unsigned s_worker_refs = 0u;

void cnet_pal_sim_reset(void)
{
    s_now_us = 0ull;
    memset(s_rand_script, 0, sizeof(s_rand_script));
    s_rand_len = 0u;
    s_rand_pos = 0u;
    s_lcg_state = 0x123456789ABCDEF0ull;
    static const uint8_t def_id[CNET_NODE_ID_LEN] = {0x53, 0x49, 0x4D, 0x00, 0x00, 0x00, 0x00, 0x01};
    memcpy(s_node_id, def_id, CNET_NODE_ID_LEN);
    snprintf(s_name, sizeof(s_name), "sim-node");
    memset(s_logs, 0, sizeof(s_logs));
    s_log_total = 0u;
    s_task_count = 0u;
    s_job_head = 0u;
    s_job_tail = 0u;
    s_job_count = 0u;
    s_worker_refs = 0u;
}

void cnet_pal_sim_advance(uint32_t ms)
{
    s_now_us += (uint64_t)ms * 1000ull;
}

void cnet_pal_sim_set_random(const uint8_t *bytes, size_t n)
{
    if (!bytes && n > 0u) {
        return;
    }
    size_t copy_n = (n > sizeof(s_rand_script)) ? sizeof(s_rand_script) : n;
    if (copy_n > 0u) {
        memcpy(s_rand_script, bytes, copy_n);
    }
    s_rand_len = copy_n;
    s_rand_pos = 0u;
}

void cnet_pal_sim_set_identity(const uint8_t id[CNET_NODE_ID_LEN], const char *name)
{
    if (id) {
        memcpy(s_node_id, id, CNET_NODE_ID_LEN);
    }
    if (name) {
        snprintf(s_name, sizeof(s_name), "%s", name);
    }
}

void cnet_pal_sim_run_workers(void)
{
    size_t n = s_job_count;
    for (size_t i = 0u; i < n; i++) {
        sim_job j = s_jobs[s_job_head];
        s_job_head = (s_job_head + 1u) % SIM_JOB_CAP;
        s_job_count--;
        if (j.fn) {
            j.fn(j.arg);
        }
    }
}

size_t cnet_pal_sim_task_count(void)
{
    return s_task_count;
}

void cnet_pal_sim_run_task(size_t idx)
{
    if (idx < s_task_count && s_tasks[idx].fn) {
        s_tasks[idx].fn(s_tasks[idx].arg);
    }
}

size_t cnet_pal_sim_log_count(void)
{
    return s_log_total;
}

const char *cnet_pal_sim_log_at(size_t idx)
{
    if (idx >= s_log_total) {
        return NULL;
    }
    if (s_log_total > SIM_LOG_CAP && idx < s_log_total - SIM_LOG_CAP) {
        return NULL;
    }
    return s_logs[idx % SIM_LOG_CAP];
}

/* ---------------- PAL API ---------------- */

uint32_t cnet_pal_now_ms(void)
{
    return (uint32_t)(s_now_us / 1000ull);
}

uint64_t cnet_pal_now_us(void)
{
    return s_now_us;
}

void cnet_pal_random(void *out, size_t n)
{
    if (!out || n == 0u) {
        return;
    }
    uint8_t *p = (uint8_t *)out;
    for (size_t i = 0u; i < n; i++) {
        if (s_rand_pos < s_rand_len) {
            p[i] = s_rand_script[s_rand_pos++];
        } else {
            s_lcg_state = s_lcg_state * 6364136223846793005ull + 1442695040888963407ull;
            p[i] = (uint8_t)(s_lcg_state >> 56);
        }
    }
}

void cnet_pal_node_id(uint8_t out[CNET_NODE_ID_LEN])
{
    if (out) {
        memcpy(out, s_node_id, CNET_NODE_ID_LEN);
    }
}

void cnet_pal_default_name(char out[CNET_NAME_MAX + 1])
{
    if (out) {
        snprintf(out, CNET_NAME_MAX + 1u, "%s", s_name);
    }
}

uint32_t cnet_pal_free_heap(void)
{
    return 0u;
}

void cnet_pal_log(int level, const char *tag, const char *fmt, ...)
{
    static const char *const lvl_names[] = {"ERR", "WRN", "INF", "DBG", "TRC"};
    int idx = (level >= 0 && level <= CNET_LOG_TRACE) ? level : CNET_LOG_INFO;

    char msg[128];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    char *slot = s_logs[s_log_total % SIM_LOG_CAP];
    snprintf(slot, sizeof(s_logs[0]), "[%u %s %s] %s",
             (unsigned)cnet_pal_now_ms(), lvl_names[idx], tag ? tag : "-", msg);
    s_log_total++;

    const char *env = getenv("CNET_LOG");
    int max_lvl = CNET_LOG_WARN;
    if (env && strcmp(env, "DEBUG") == 0) {
        max_lvl = CNET_LOG_DEBUG;
    } else if (env && strcmp(env, "INFO") == 0) {
        max_lvl = CNET_LOG_INFO;
    } else if (env && strcmp(env, "TRACE") == 0) {
        max_lvl = CNET_LOG_TRACE;
    }
    if (level <= max_lvl) {
        fprintf(stderr, "%s\n", slot);
    }
}

struct cnet_mutex {
    int dummy;
};

static struct cnet_mutex s_dummy_mtx;

cnet_mutex *cnet_pal_mutex_create(void)
{
    return &s_dummy_mtx;
}

void cnet_pal_mutex_destroy(cnet_mutex *m)
{
    (void)m;
}

void cnet_pal_mutex_lock(cnet_mutex *m)
{
    (void)m;
}

void cnet_pal_mutex_unlock(cnet_mutex *m)
{
    (void)m;
}

struct cnet_queue {
    uint8_t *buf;
    size_t   item_size;
    size_t   depth;
    size_t   head;
    size_t   tail;
    size_t   count;
};

cnet_queue *cnet_pal_queue_create(size_t item_size, size_t depth)
{
    if (item_size == 0u || depth == 0u || depth > SIZE_MAX / item_size) {
        return NULL;
    }
    cnet_queue *q = (cnet_queue *)calloc(1u, sizeof(*q));
    if (!q) {
        return NULL;
    }
    q->buf = (uint8_t *)calloc(depth, item_size);
    if (!q->buf) {
        free(q);
        return NULL;
    }
    q->item_size = item_size;
    q->depth = depth;
    return q;
}

void cnet_pal_queue_destroy(cnet_queue *q)
{
    if (!q) {
        return;
    }
    free(q->buf);
    free(q);
}

bool cnet_pal_queue_post(cnet_queue *q, const void *item, uint32_t timeout_ms)
{
    (void)timeout_ms;
    if (!q || !item || q->count == q->depth) {
        return false;
    }
    memcpy(q->buf + (q->tail * q->item_size), item, q->item_size);
    q->tail = (q->tail + 1u) % q->depth;
    q->count++;
    return true;
}

bool cnet_pal_queue_wait(cnet_queue *q, void *item_out, uint32_t timeout_ms)
{
    (void)timeout_ms;
    if (!q || !item_out || q->count == 0u) {
        return false;
    }
    memcpy(item_out, q->buf + (q->head * q->item_size), q->item_size);
    q->head = (q->head + 1u) % q->depth;
    q->count--;
    return true;
}

struct cnet_task {
    size_t idx;
};

static struct cnet_task s_task_handles[SIM_TASK_CAP];

cnet_status cnet_pal_task_create(const char *name, cnet_task_fn fn, void *arg,
                                 uint32_t stack_bytes, int priority, cnet_task **out)
{
    (void)name;
    (void)stack_bytes;
    (void)priority;
    if (!fn || !out) {
        return CNET_E_INVAL;
    }
    if (s_task_count >= SIM_TASK_CAP) {
        return CNET_E_FULL;
    }
    size_t idx = s_task_count++;
    s_tasks[idx].fn = fn;
    s_tasks[idx].arg = arg;
    s_task_handles[idx].idx = idx;
    *out = &s_task_handles[idx];
    return CNET_OK;
}

void cnet_pal_task_join(cnet_task *t)
{
    (void)t;
}

cnet_status cnet_pal_workers_start(unsigned n_workers)
{
    (void)n_workers;
    s_worker_refs++;
    return CNET_OK;
}

void cnet_pal_workers_stop(void)
{
    if (s_worker_refs > 0u) {
        s_worker_refs--;
        if (s_worker_refs == 0u) {
            s_job_head = 0u;
            s_job_tail = 0u;
            s_job_count = 0u;
        }
    }
}

cnet_status cnet_pal_worker_submit(cnet_task_fn fn, void *arg)
{
    if (!fn) {
        return CNET_E_INVAL;
    }
    if (s_worker_refs == 0u) {
        return CNET_E_STATE;
    }
    if (s_job_count >= SIM_JOB_CAP) {
        return CNET_E_BUSY;
    }
    s_jobs[s_job_tail].fn = fn;
    s_jobs[s_job_tail].arg = arg;
    s_job_tail = (s_job_tail + 1u) % SIM_JOB_CAP;
    s_job_count++;
    return CNET_OK;
}
