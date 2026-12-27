/* cnet_pal.h - platform abstraction layer. The ONLY place with OS #ifdefs.
 * Ports: pal/posix (macOS, Linux), pal/esp_idf (FreeRTOS), pal/sim (single-threaded, virtual clock, for tests). */
#ifndef CNET_PAL_H
#define CNET_PAL_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "cnet_config.h"
#include "cnet_status.h"

/* ---- time ---- */
uint32_t cnet_pal_now_ms(void);    /* monotonic, wraps at 2^32 (use unsigned subtraction for differences) */
uint64_t cnet_pal_now_us(void);    /* monotonic */

/* ---- identity & randomness ---- */
void cnet_pal_random(void *out, size_t n);                  /* cryptographically secure */
void cnet_pal_node_id(uint8_t out[CNET_NODE_ID_LEN]);       /* stable per device (ESP32: MAC-based; Mac: hardware UUID hash) */
void cnet_pal_default_name(char out[CNET_NAME_MAX + 1]);    /* e.g. "esp32-a1b2" or "mac-<host>" */
uint32_t cnet_pal_free_heap(void);                         /* bytes, 0 if unknown (used by core.info) */

/* ---- logging ---- */
enum { CNET_LOG_ERROR = 0, CNET_LOG_WARN, CNET_LOG_INFO, CNET_LOG_DEBUG, CNET_LOG_TRACE };
#if defined(__GNUC__)
#  define CNET_PRINTF_FMT(a, b) __attribute__((format(printf, a, b)))
#else
#  define CNET_PRINTF_FMT(a, b)
#endif
void cnet_pal_log(int level, const char *tag, const char *fmt, ...) CNET_PRINTF_FMT(3, 4);
#define CNET_LOGE(tag, ...) cnet_pal_log(CNET_LOG_ERROR, (tag), __VA_ARGS__)
#define CNET_LOGW(tag, ...) cnet_pal_log(CNET_LOG_WARN,  (tag), __VA_ARGS__)
#define CNET_LOGI(tag, ...) cnet_pal_log(CNET_LOG_INFO,  (tag), __VA_ARGS__)
#define CNET_LOGD(tag, ...) cnet_pal_log(CNET_LOG_DEBUG, (tag), __VA_ARGS__)

/* ---- mutex ---- */
typedef struct cnet_mutex cnet_mutex;
cnet_mutex *cnet_pal_mutex_create(void);
void        cnet_pal_mutex_destroy(cnet_mutex *m);
void        cnet_pal_mutex_lock(cnet_mutex *m);
void        cnet_pal_mutex_unlock(cnet_mutex *m);

/* ---- bounded multi-producer / single-consumer queue of fixed-size items (copied in and out) ---- */
typedef struct cnet_queue cnet_queue;
cnet_queue *cnet_pal_queue_create(size_t item_size, size_t depth);
void        cnet_pal_queue_destroy(cnet_queue *q);
/* post: false if full after timeout_ms (0 = do not wait). Thread-safe. NOT ISR-safe in v0.1. */
bool        cnet_pal_queue_post(cnet_queue *q, const void *item, uint32_t timeout_ms);
/* wait: false on timeout (0 = poll). Single consumer (the core thread). */
bool        cnet_pal_queue_wait(cnet_queue *q, void *item_out, uint32_t timeout_ms);

/* ---- tasks / threads ---- */
typedef struct cnet_task cnet_task;
typedef void (*cnet_task_fn)(void *arg);
cnet_status cnet_pal_task_create(const char *name, cnet_task_fn fn, void *arg,
                                 uint32_t stack_bytes, int priority, cnet_task **out);
void        cnet_pal_task_join(cnet_task *t);     /* waits for exit and frees */

/* Worker pool for CNET_OPF_BLOCKING operations. In the sim PAL the job runs at the next core step. */
cnet_status cnet_pal_workers_start(unsigned n_workers);
void        cnet_pal_workers_stop(void);
cnet_status cnet_pal_worker_submit(cnet_task_fn fn, void *arg);   /* CNET_E_BUSY if the job queue is full */

#ifdef CNET_PROFILE_FULL
/* ---- FULL only: dynamic loading and directory scanning ---- */
void       *cnet_pal_dl_open(const char *path);                 /* NULL on failure */
void       *cnet_pal_dl_sym(void *handle, const char *name);
void        cnet_pal_dl_close(void *handle);
typedef void (*cnet_dir_cb)(const char *path, uint64_t mtime_s, void *user);
cnet_status cnet_pal_dir_scan(const char *dir, cnet_dir_cb cb, void *user);   /* regular files only, non-recursive */
const char *cnet_pal_data_dir(void);                            /* descriptor cache etc. */
#endif

#endif /* CNET_PAL_H */
