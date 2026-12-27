#if defined(__APPLE__)
#  define _DARWIN_C_SOURCE
#else
#  define _POSIX_C_SOURCE 200809L
#endif

#include "cnet/cnet_pal.h"
#include "cnet/cnet_crypto.h"

#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#  include <sys/random.h>
#endif

/* ---------------- time ---------------- */

uint32_t cnet_pal_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t ms = (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
    return (uint32_t)ms;
}

uint64_t cnet_pal_now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)ts.tv_nsec / 1000ull;
}

/* ---------------- identity & randomness ---------------- */

void cnet_pal_random(void *out, size_t n)
{
    if (!out || n == 0u) {
        return;
    }
#if defined(__APPLE__)
    arc4random_buf(out, n);
#elif defined(__linux__)
    uint8_t *p = (uint8_t *)out;
    size_t off = 0u;
    while (off < n) {
        ssize_t r = getrandom(p + off, n - off, 0);
        if (r > 0) {
            off += (size_t)r;
        } else if (errno != EINTR) {
            break;
        }
    }
    if (off < n) {
        FILE *f = fopen("/dev/urandom", "rb");
        if (f) {
            while (off < n) {
                size_t got = fread(p + off, 1u, n - off, f);
                if (got == 0u) {
                    break;
                }
                off += got;
            }
            fclose(f);
        }
    }
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (f) {
        size_t off = 0u;
        uint8_t *p = (uint8_t *)out;
        while (off < n) {
            size_t got = fread(p + off, 1u, n - off, f);
            if (got == 0u) {
                break;
            }
            off += got;
        }
        fclose(f);
    }
#endif
}

void cnet_pal_node_id(uint8_t out[CNET_NODE_ID_LEN])
{
    if (!out) {
        return;
    }
    uint8_t digest[32];
    memset(digest, 0, sizeof(digest));

#if defined(__APPLE__)
    uuid_t host_uuid;
    struct timespec wait_ts = {0, 0};
    if (gethostuuid(host_uuid, &wait_ts) == 0) {
        cnet_iov iov = {host_uuid, sizeof(host_uuid)};
        (void)cnet_sha256(&iov, 1u, digest);
        memcpy(out, digest, CNET_NODE_ID_LEN);
        return;
    }
#elif defined(__linux__)
    const char *paths[] = {"/etc/machine-id", "/var/lib/dbus/machine-id"};
    for (size_t i = 0u; i < sizeof(paths) / sizeof(paths[0]); i++) {
        FILE *f = fopen(paths[i], "rb");
        if (f) {
            char buf[128];
            size_t rd = fread(buf, 1u, sizeof(buf), f);
            fclose(f);
            while (rd > 0u && (buf[rd - 1u] == '\n' || buf[rd - 1u] == '\r' || buf[rd - 1u] == ' ')) {
                rd--;
            }
            if (rd > 0u) {
                cnet_iov iov = {buf, rd};
                (void)cnet_sha256(&iov, 1u, digest);
                memcpy(out, digest, CNET_NODE_ID_LEN);
                return;
            }
        }
    }
#endif

    char host[256];
    memset(host, 0, sizeof(host));
    if (gethostname(host, sizeof(host) - 1u) != 0) {
        memcpy(host, "cnet-host", 10u);
    }
    cnet_iov iov = {host, strlen(host)};
    (void)cnet_sha256(&iov, 1u, digest);
    memcpy(out, digest, CNET_NODE_ID_LEN);
}

void cnet_pal_default_name(char out[CNET_NAME_MAX + 1])
{
    if (!out) {
        return;
    }
    char host[128];
    memset(host, 0, sizeof(host));
    if (gethostname(host, sizeof(host) - 1u) != 0 || host[0] == '\0') {
        snprintf(host, sizeof(host), "host");
    }
    /* Strip domain suffix if present */
    char *dot = strchr(host, '.');
    if (dot && dot != host) {
        *dot = '\0';
    }

    const char *prefix = "mac-";
    size_t pos = strlen(prefix);
    memcpy(out, prefix, pos);

    size_t added = 0u;
    for (size_t i = 0u; host[i] != '\0' && added < 16u && pos < CNET_NAME_MAX; i++) {
        unsigned char ch = (unsigned char)host[i];
        if (isalnum(ch) || ch == '.' || ch == '_' || ch == '-') {
            out[pos++] = (char)ch;
        } else {
            out[pos++] = '-';
        }
        added++;
    }
    if (added == 0u) {
        const char *fb = "dev";
        size_t fl = strlen(fb);
        memcpy(out + pos, fb, fl);
        pos += fl;
    }
    out[pos] = '\0';
}

uint32_t cnet_pal_free_heap(void)
{
    return 0u;
}

/* ---------------- logging ---------------- */

static int parse_log_level(void)
{
    const char *env = getenv("CNET_LOG");
    if (!env || env[0] == '\0') {
        return CNET_LOG_INFO;
    }
    if (strcmp(env, "ERROR") == 0 || strcmp(env, "0") == 0) {
        return CNET_LOG_ERROR;
    }
    if (strcmp(env, "WARN") == 0 || strcmp(env, "1") == 0) {
        return CNET_LOG_WARN;
    }
    if (strcmp(env, "INFO") == 0 || strcmp(env, "2") == 0) {
        return CNET_LOG_INFO;
    }
    if (strcmp(env, "DEBUG") == 0 || strcmp(env, "3") == 0) {
        return CNET_LOG_DEBUG;
    }
    if (strcmp(env, "TRACE") == 0 || strcmp(env, "4") == 0) {
        return CNET_LOG_TRACE;
    }
    return CNET_LOG_INFO;
}

void cnet_pal_log(int level, const char *tag, const char *fmt, ...)
{
    int max_level = parse_log_level();
    if (level > max_level) {
        return;
    }
    static const char *const lvl_names[] = {"ERR", "WRN", "INF", "DBG", "TRC"};
    int idx = (level >= 0 && level <= CNET_LOG_TRACE) ? level : CNET_LOG_INFO;
    uint32_t ms = cnet_pal_now_ms();

    flockfile(stderr);
    fprintf(stderr, "[%u %s %s] ", (unsigned)ms, lvl_names[idx], tag ? tag : "-");
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    funlockfile(stderr);
}

/* ---------------- mutex ---------------- */

struct cnet_mutex {
    pthread_mutex_t m;
};

cnet_mutex *cnet_pal_mutex_create(void)
{
    cnet_mutex *m = (cnet_mutex *)calloc(1u, sizeof(*m));
    if (!m) {
        return NULL;
    }
    if (pthread_mutex_init(&m->m, NULL) != 0) {
        free(m);
        return NULL;
    }
    return m;
}

void cnet_pal_mutex_destroy(cnet_mutex *m)
{
    if (!m) {
        return;
    }
    pthread_mutex_destroy(&m->m);
    free(m);
}

void cnet_pal_mutex_lock(cnet_mutex *m)
{
    if (m) {
        pthread_mutex_lock(&m->m);
    }
}

void cnet_pal_mutex_unlock(cnet_mutex *m)
{
    if (m) {
        pthread_mutex_unlock(&m->m);
    }
}

/* ---------------- bounded MPSC queue ---------------- */

struct cnet_queue {
    pthread_mutex_t mtx;
    pthread_cond_t  not_empty;
    pthread_cond_t  not_full;
    uint8_t        *buf;
    size_t          item_size;
    size_t          depth;
    size_t          head;
    size_t          tail;
    size_t          count;
};

static int cond_wait_ms(pthread_cond_t *cv, pthread_mutex_t *mtx, uint32_t rem_ms)
{
#if defined(__APPLE__)
    struct timespec rel;
    rel.tv_sec = (time_t)(rem_ms / 1000u);
    rel.tv_nsec = (long)((rem_ms % 1000u) * 1000000ul);
    return pthread_cond_timedwait_relative_np(cv, mtx, &rel);
#else
    struct timespec abs_ts;
    clock_gettime(CLOCK_MONOTONIC, &abs_ts);
    uint64_t nsec = (uint64_t)abs_ts.tv_nsec + (uint64_t)(rem_ms % 1000u) * 1000000ull;
    abs_ts.tv_sec += (time_t)(rem_ms / 1000u) + (time_t)(nsec / 1000000000ull);
    abs_ts.tv_nsec = (long)(nsec % 1000000000ull);
    return pthread_cond_timedwait(cv, mtx, &abs_ts);
#endif
}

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

    if (pthread_mutex_init(&q->mtx, NULL) != 0) {
        free(q->buf);
        free(q);
        return NULL;
    }

#if !defined(__APPLE__)
    pthread_condattr_t attr;
    pthread_condattr_init(&attr);
    pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    int r1 = pthread_cond_init(&q->not_empty, &attr);
    int r2 = pthread_cond_init(&q->not_full, &attr);
    pthread_condattr_destroy(&attr);
    if (r1 != 0 || r2 != 0) {
#else
    if (pthread_cond_init(&q->not_empty, NULL) != 0 ||
        pthread_cond_init(&q->not_full, NULL) != 0) {
#endif
        pthread_cond_destroy(&q->not_empty);
        pthread_cond_destroy(&q->not_full);
        pthread_mutex_destroy(&q->mtx);
        free(q->buf);
        free(q);
        return NULL;
    }
    return q;
}

void cnet_pal_queue_destroy(cnet_queue *q)
{
    if (!q) {
        return;
    }
    pthread_cond_destroy(&q->not_empty);
    pthread_cond_destroy(&q->not_full);
    pthread_mutex_destroy(&q->mtx);
    free(q->buf);
    free(q);
}

bool cnet_pal_queue_post(cnet_queue *q, const void *item, uint32_t timeout_ms)
{
    if (!q || !item) {
        return false;
    }
    uint32_t start_ms = (timeout_ms > 0u && timeout_ms != UINT32_MAX) ? cnet_pal_now_ms() : 0u;

    pthread_mutex_lock(&q->mtx);
    while (q->count == q->depth) {
        if (timeout_ms == 0u) {
            pthread_mutex_unlock(&q->mtx);
            return false;
        }
        if (timeout_ms == UINT32_MAX) {
            pthread_cond_wait(&q->not_full, &q->mtx);
        } else {
            uint32_t elapsed = cnet_pal_now_ms() - start_ms;
            if (elapsed >= timeout_ms) {
                pthread_mutex_unlock(&q->mtx);
                return false;
            }
            int rc = cond_wait_ms(&q->not_full, &q->mtx, timeout_ms - elapsed);
            if (rc == ETIMEDOUT && q->count == q->depth) {
                pthread_mutex_unlock(&q->mtx);
                return false;
            }
        }
    }

    memcpy(q->buf + (q->tail * q->item_size), item, q->item_size);
    q->tail = (q->tail + 1u) % q->depth;
    q->count++;
    pthread_cond_signal(&q->not_empty);
    pthread_mutex_unlock(&q->mtx);
    return true;
}

bool cnet_pal_queue_wait(cnet_queue *q, void *item_out, uint32_t timeout_ms)
{
    if (!q || !item_out) {
        return false;
    }
    uint32_t start_ms = (timeout_ms > 0u && timeout_ms != UINT32_MAX) ? cnet_pal_now_ms() : 0u;

    pthread_mutex_lock(&q->mtx);
    while (q->count == 0u) {
        if (timeout_ms == 0u) {
            pthread_mutex_unlock(&q->mtx);
            return false;
        }
        if (timeout_ms == UINT32_MAX) {
            pthread_cond_wait(&q->not_empty, &q->mtx);
        } else {
            uint32_t elapsed = cnet_pal_now_ms() - start_ms;
            if (elapsed >= timeout_ms) {
                pthread_mutex_unlock(&q->mtx);
                return false;
            }
            int rc = cond_wait_ms(&q->not_empty, &q->mtx, timeout_ms - elapsed);
            if (rc == ETIMEDOUT && q->count == 0u) {
                pthread_mutex_unlock(&q->mtx);
                return false;
            }
        }
    }

    memcpy(item_out, q->buf + (q->head * q->item_size), q->item_size);
    q->head = (q->head + 1u) % q->depth;
    q->count--;
    pthread_cond_signal(&q->not_full);
    pthread_mutex_unlock(&q->mtx);
    return true;
}

/* ---------------- tasks ---------------- */

struct cnet_task {
    pthread_t    th;
    cnet_task_fn fn;
    void        *arg;
};

static void *task_trampoline(void *p)
{
    cnet_task *t = (cnet_task *)p;
    t->fn(t->arg);
    return NULL;
}

cnet_status cnet_pal_task_create(const char *name, cnet_task_fn fn, void *arg,
                                 uint32_t stack_bytes, int priority, cnet_task **out)
{
    (void)name;
    (void)stack_bytes;
    (void)priority;
    if (!fn || !out) {
        return CNET_E_INVAL;
    }
    cnet_task *t = (cnet_task *)calloc(1u, sizeof(*t));
    if (!t) {
        return CNET_E_NOMEM;
    }
    t->fn = fn;
    t->arg = arg;
    if (pthread_create(&t->th, NULL, task_trampoline, t) != 0) {
        free(t);
        return CNET_E_IO;
    }
    *out = t;
    return CNET_OK;
}

void cnet_pal_task_join(cnet_task *t)
{
    if (!t) {
        return;
    }
    pthread_join(t->th, NULL);
    free(t);
}

/* ---------------- worker pool ---------------- */

#define CNET_POSIX_WORKERS_MAX 8u
#define CNET_POSIX_JOB_CAP     256u

typedef struct worker_job {
    cnet_task_fn fn;
    void        *arg;
} worker_job;

static pthread_mutex_t s_w_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  s_w_cv = PTHREAD_COND_INITIALIZER;
static pthread_t       s_w_threads[CNET_POSIX_WORKERS_MAX];
static unsigned        s_w_nthreads = 0u;
static unsigned        s_w_refs = 0u;
static bool            s_w_stop = false;
static worker_job      s_w_jobs[CNET_POSIX_JOB_CAP];
static size_t          s_w_head = 0u;
static size_t          s_w_tail = 0u;
static size_t          s_w_count = 0u;

static void *worker_loop(void *unused)
{
    (void)unused;
    for (;;) {
        pthread_mutex_lock(&s_w_mtx);
        while (s_w_count == 0u && !s_w_stop) {
            pthread_cond_wait(&s_w_cv, &s_w_mtx);
        }
        if (s_w_stop && s_w_count == 0u) {
            pthread_mutex_unlock(&s_w_mtx);
            break;
        }
        worker_job job = s_w_jobs[s_w_head];
        s_w_head = (s_w_head + 1u) % CNET_POSIX_JOB_CAP;
        s_w_count--;
        pthread_mutex_unlock(&s_w_mtx);

        if (job.fn) {
            job.fn(job.arg);
        }
    }
    return NULL;
}

cnet_status cnet_pal_workers_start(unsigned n_workers)
{
    if (n_workers == 0u) {
        n_workers = 1u;
    }
    if (n_workers > CNET_POSIX_WORKERS_MAX) {
        n_workers = CNET_POSIX_WORKERS_MAX;
    }

    pthread_mutex_lock(&s_w_mtx);
    if (s_w_refs > 0u) {
        s_w_refs++;
        pthread_mutex_unlock(&s_w_mtx);
        return CNET_OK;
    }

    s_w_stop = false;
    s_w_head = 0u;
    s_w_tail = 0u;
    s_w_count = 0u;
    s_w_nthreads = 0u;

    for (unsigned i = 0u; i < n_workers; i++) {
        if (pthread_create(&s_w_threads[i], NULL, worker_loop, NULL) != 0) {
            s_w_stop = true;
            pthread_cond_broadcast(&s_w_cv);
            unsigned started = s_w_nthreads;
            pthread_mutex_unlock(&s_w_mtx);
            for (unsigned j = 0u; j < started; j++) {
                pthread_join(s_w_threads[j], NULL);
            }
            pthread_mutex_lock(&s_w_mtx);
            s_w_nthreads = 0u;
            pthread_mutex_unlock(&s_w_mtx);
            return CNET_E_IO;
        }
        s_w_nthreads++;
    }
    s_w_refs = 1u;
    pthread_mutex_unlock(&s_w_mtx);
    return CNET_OK;
}

void cnet_pal_workers_stop(void)
{
    pthread_mutex_lock(&s_w_mtx);
    if (s_w_refs == 0u) {
        pthread_mutex_unlock(&s_w_mtx);
        return;
    }
    s_w_refs--;
    if (s_w_refs > 0u) {
        pthread_mutex_unlock(&s_w_mtx);
        return;
    }
    s_w_stop = true;
    unsigned n = s_w_nthreads;
    pthread_cond_broadcast(&s_w_cv);
    pthread_mutex_unlock(&s_w_mtx);

    for (unsigned i = 0u; i < n; i++) {
        pthread_join(s_w_threads[i], NULL);
    }

    pthread_mutex_lock(&s_w_mtx);
    s_w_nthreads = 0u;
    s_w_head = 0u;
    s_w_tail = 0u;
    s_w_count = 0u;
    s_w_stop = false;
    pthread_mutex_unlock(&s_w_mtx);
}

cnet_status cnet_pal_worker_submit(cnet_task_fn fn, void *arg)
{
    if (!fn) {
        return CNET_E_INVAL;
    }
    pthread_mutex_lock(&s_w_mtx);
    if (s_w_refs == 0u || s_w_stop) {
        pthread_mutex_unlock(&s_w_mtx);
        return CNET_E_STATE;
    }
    if (s_w_count == CNET_POSIX_JOB_CAP) {
        pthread_mutex_unlock(&s_w_mtx);
        return CNET_E_BUSY;
    }
    s_w_jobs[s_w_tail].fn = fn;
    s_w_jobs[s_w_tail].arg = arg;
    s_w_tail = (s_w_tail + 1u) % CNET_POSIX_JOB_CAP;
    s_w_count++;
    pthread_cond_signal(&s_w_cv);
    pthread_mutex_unlock(&s_w_mtx);
    return CNET_OK;
}
