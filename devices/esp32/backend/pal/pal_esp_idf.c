#include "cnet/cnet_pal.h"

#ifdef ESP_PLATFORM

#include "esp_log.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct cnet_mutex {
    SemaphoreHandle_t sem;
};

struct cnet_queue {
    QueueHandle_t q;
};

struct cnet_task {
    cnet_task_fn      fn;
    void             *arg;
    SemaphoreHandle_t done_sem;
    TaskHandle_t      handle;
};

typedef struct worker_job {
    bool         stop;
    cnet_task_fn fn;
    void        *arg;
} worker_job;

static QueueHandle_t     s_worker_q = NULL;
static TaskHandle_t      s_worker_task = NULL;
static SemaphoreHandle_t s_worker_done = NULL;

uint32_t cnet_pal_now_ms(void)
{
    return (uint32_t)(cnet_pal_now_us() / 1000ULL);
}

uint64_t cnet_pal_now_us(void)
{
    int64_t us = esp_timer_get_time();
    return (us < 0) ? 0ULL : (uint64_t)us;
}

void cnet_pal_random(void *out, size_t n)
{
    if (out && n > 0u) {
        esp_fill_random(out, n);
    }
}

void cnet_pal_node_id(uint8_t out[CNET_NODE_ID_LEN])
{
    if (!out) {
        return;
    }
    uint8_t mac[6] = {0};
    (void)esp_read_mac(mac, ESP_MAC_WIFI_STA);
    memcpy(out, mac, 6u);
    out[6] = 0xCEu;
    out[7] = 0x01u;
}

void cnet_pal_default_name(char out[CNET_NAME_MAX + 1])
{
    if (!out) {
        return;
    }
    uint8_t mac[6] = {0};
    (void)esp_read_mac(mac, ESP_MAC_WIFI_STA);
    snprintf(out, CNET_NAME_MAX + 1u, "esp32-%02x%02x",
             (unsigned)mac[4], (unsigned)mac[5]);
}

uint32_t cnet_pal_free_heap(void)
{
    return esp_get_free_heap_size();
}

void cnet_pal_log(int level, const char *tag, const char *fmt, ...)
{
    const char *t = tag ? tag : "cnet";
    char msg[256];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(msg, sizeof(msg), fmt ? fmt : "", ap);
    va_end(ap);

    switch (level) {
    case CNET_LOG_ERROR:
        ESP_LOGE(t, "%s", msg);
        break;
    case CNET_LOG_WARN:
        ESP_LOGW(t, "%s", msg);
        break;
    case CNET_LOG_INFO:
        ESP_LOGI(t, "%s", msg);
        break;
    default:
        ESP_LOGD(t, "%s", msg);
        break;
    }
}

cnet_mutex *cnet_pal_mutex_create(void)
{
    cnet_mutex *m = (cnet_mutex *)calloc(1u, sizeof(*m));
    if (!m) {
        return NULL;
    }
    m->sem = xSemaphoreCreateMutex();
    if (!m->sem) {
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
    if (m->sem) {
        vSemaphoreDelete(m->sem);
        m->sem = NULL;
    }
    free(m);
}

void cnet_pal_mutex_lock(cnet_mutex *m)
{
    if (m && m->sem) {
        (void)xSemaphoreTake(m->sem, portMAX_DELAY);
    }
}

void cnet_pal_mutex_unlock(cnet_mutex *m)
{
    if (m && m->sem) {
        (void)xSemaphoreGive(m->sem);
    }
}

cnet_queue *cnet_pal_queue_create(size_t item_size, size_t depth)
{
    if (item_size == 0u || depth == 0u) {
        return NULL;
    }
    cnet_queue *q = (cnet_queue *)calloc(1u, sizeof(*q));
    if (!q) {
        return NULL;
    }
    q->q = xQueueCreate((UBaseType_t)depth, (UBaseType_t)item_size);
    if (!q->q) {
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
    if (q->q) {
        vQueueDelete(q->q);
        q->q = NULL;
    }
    free(q);
}

bool cnet_pal_queue_post(cnet_queue *q, const void *item, uint32_t timeout_ms)
{
    if (!q || !q->q || !item) {
        return false;
    }
    TickType_t ticks = (timeout_ms == UINT32_MAX) ? portMAX_DELAY : pdMS_TO_TICKS(timeout_ms);
    return xQueueSend(q->q, item, ticks) == pdTRUE;
}

bool cnet_pal_queue_wait(cnet_queue *q, void *item_out, uint32_t timeout_ms)
{
    if (!q || !q->q || !item_out) {
        return false;
    }
    TickType_t ticks = (timeout_ms == UINT32_MAX) ? portMAX_DELAY : pdMS_TO_TICKS(timeout_ms);
    return xQueueReceive(q->q, item_out, ticks) == pdTRUE;
}

static void task_trampoline(void *arg)
{
    cnet_task *t = (cnet_task *)arg;
    if (t && t->fn) {
        t->fn(t->arg);
    }
    if (t && t->done_sem) {
        (void)xSemaphoreGive(t->done_sem);
    }
    vTaskDelete(NULL);
}

cnet_status cnet_pal_task_create(const char *name, cnet_task_fn fn, void *arg,
                                 uint32_t stack_bytes, int priority, cnet_task **out)
{
    if (!fn || !out) {
        return CNET_E_INVAL;
    }
    cnet_task *t = (cnet_task *)calloc(1u, sizeof(*t));
    if (!t) {
        return CNET_E_NOMEM;
    }
    t->fn = fn;
    t->arg = arg;
    t->done_sem = xSemaphoreCreateBinary();
    if (!t->done_sem) {
        free(t);
        return CNET_E_NOMEM;
    }
    uint32_t bytes = (stack_bytes > 0u) ? stack_bytes : 4096u;
    uint32_t words = (bytes + (uint32_t)sizeof(StackType_t) - 1u) / (uint32_t)sizeof(StackType_t);
    UBaseType_t prio = (priority > 0) ? (UBaseType_t)priority : (UBaseType_t)5u;
    if (prio >= configMAX_PRIORITIES) {
        prio = configMAX_PRIORITIES - 1u;
    }

    if (xTaskCreate(task_trampoline, name ? name : "cnet_task",
                    (uint32_t)words, t, prio, &t->handle) != pdPASS) {
        vSemaphoreDelete(t->done_sem);
        free(t);
        return CNET_E_NOMEM;
    }
    *out = t;
    return CNET_OK;
}

void cnet_pal_task_join(cnet_task *t)
{
    if (!t) {
        return;
    }
    if (t->done_sem) {
        (void)xSemaphoreTake(t->done_sem, portMAX_DELAY);
        vSemaphoreDelete(t->done_sem);
        t->done_sem = NULL;
    }
    free(t);
}

static void worker_task_fn(void *arg)
{
    (void)arg;
    worker_job job;
    while (s_worker_q && xQueueReceive(s_worker_q, &job, portMAX_DELAY) == pdTRUE) {
        if (job.stop) {
            break;
        }
        if (job.fn) {
            job.fn(job.arg);
        }
    }
    if (s_worker_done) {
        (void)xSemaphoreGive(s_worker_done);
    }
    vTaskDelete(NULL);
}

cnet_status cnet_pal_workers_start(unsigned n_workers)
{
    (void)n_workers;
    if (s_worker_task != NULL) {
        return CNET_OK;
    }
    s_worker_q = xQueueCreate(16u, (UBaseType_t)sizeof(worker_job));
    if (!s_worker_q) {
        return CNET_E_NOMEM;
    }
    s_worker_done = xSemaphoreCreateBinary();
    if (!s_worker_done) {
        vQueueDelete(s_worker_q);
        s_worker_q = NULL;
        return CNET_E_NOMEM;
    }
    uint32_t words = (6144u + (uint32_t)sizeof(StackType_t) - 1u) / (uint32_t)sizeof(StackType_t);
    if (xTaskCreate(worker_task_fn, "cnet_worker", (uint32_t)words, NULL,
                    (UBaseType_t)4u, &s_worker_task) != pdPASS) {
        vSemaphoreDelete(s_worker_done);
        vQueueDelete(s_worker_q);
        s_worker_done = NULL;
        s_worker_q = NULL;
        return CNET_E_NOMEM;
    }
    return CNET_OK;
}

void cnet_pal_workers_stop(void)
{
    if (!s_worker_task) {
        return;
    }
    worker_job stop_job = {true, NULL, NULL};
    if (s_worker_q) {
        while (xQueueSend(s_worker_q, &stop_job, pdMS_TO_TICKS(100)) != pdTRUE) {
        }
    }
    if (s_worker_done) {
        (void)xSemaphoreTake(s_worker_done, portMAX_DELAY);
        vSemaphoreDelete(s_worker_done);
        s_worker_done = NULL;
    }
    if (s_worker_q) {
        vQueueDelete(s_worker_q);
        s_worker_q = NULL;
    }
    s_worker_task = NULL;
}

cnet_status cnet_pal_worker_submit(cnet_task_fn fn, void *arg)
{
    if (!fn) {
        return CNET_E_INVAL;
    }
    if (!s_worker_q || !s_worker_task) {
        return CNET_E_STATE;
    }
    worker_job job = {false, fn, arg};
    return (xQueueSend(s_worker_q, &job, 0) == pdTRUE) ? CNET_OK : CNET_E_BUSY;
}

#endif /* ESP_PLATFORM */
