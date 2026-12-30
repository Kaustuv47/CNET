#include "cnet/cnet_plugin.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "driver/gpio.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "sdkconfig.h"

#define GPIO_MAX_PINS      40u
#define GPIO_MAX_WATCHES   16u

/* ESP32-D0WD-V3 hardware pin guards: skip SPI flash (6-11) and unbonded pads (20,24,28-31). */
static bool is_valid_esp32_pin(uint16_t pin)
{
    if (pin >= GPIO_MAX_PINS) {
        return false;
    }
    if (pin >= 6u && pin <= 11u) {
        return false;
    }
    if (pin == 20u || pin == 24u || (pin >= 28u && pin <= 31u)) {
        return false;
    }
    return true;
}

static bool is_input_only_esp32_pin(uint16_t pin)
{
    return (pin >= 34u && pin <= 39u);
}

typedef enum {
    GMODE_IN = 0,
    GMODE_OUT = 1,
    GMODE_IN_PU = 2,
    GMODE_IN_PD = 3
} gpio_mode_val_t;

typedef enum {
    WEDGE_RISE = 0,
    WEDGE_FALL = 1,
    WEDGE_BOTH = 2,
    WEDGE_OFF  = 3
} gpio_edge_val_t;

typedef struct gpio_watch_sub {
    bool     used;
    uint16_t session;
    uint16_t pin;
    uint8_t  edge; /* gpio_edge_val_t */
} gpio_watch_sub;

typedef struct gpio_hold_ctx {
    struct gpio_state *st;
    uint16_t           pin;
} gpio_hold_ctx;

typedef struct gpio_state {
    cnet_ctx        *ctx;
    const cnet_host *host;
    cnet_abil_h     *abil_h;
    cnet_ability     abil_def;
    char             allowed_spec[128];
    bool             allowed[GPIO_MAX_PINS];
    uint8_t          default_level;
    uint8_t          levels[GPIO_MAX_PINS];
    uint8_t          modes[GPIO_MAX_PINS];
    uint16_t         last_writer[GPIO_MAX_PINS];
    uint32_t         hold_timers[GPIO_MAX_PINS];
    uint8_t          hold_target_level[GPIO_MAX_PINS];
    gpio_hold_ctx    hold_ctxs[GPIO_MAX_PINS];
    gpio_watch_sub   watches[GPIO_MAX_WATCHES];
    QueueHandle_t    isr_queue;
    TaskHandle_t     isr_task;
    bool             isr_installed;
    volatile bool    isr_stopping;
} gpio_state;

#ifndef CNET_PROFILE_FULL
static gpio_state s_lite_gpio_state;
static bool       s_lite_gpio_used = false;
#endif

static bool parse_u16_span(const char *s, size_t n, uint16_t *out)
{
    if (!s || n == 0u || n > 5u) {
        return false;
    }
    uint32_t v = 0u;
    for (size_t i = 0u; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
        v = v * 10u + (uint32_t)(s[i] - '0');
        if (v > 0xFFFFu) {
            return false;
        }
    }
    *out = (uint16_t)v;
    return true;
}

static bool parse_allowed_pins(const char *spec, bool allowed[GPIO_MAX_PINS], size_t *count_out)
{
    memset(allowed, 0, sizeof(bool) * GPIO_MAX_PINS);
    *count_out = 0u;
    if (!spec || spec[0] == '\0') {
        return true;
    }

    const char *p = spec;
    size_t ranges = 0u;
    while (*p != '\0') {
        if (ranges >= CNET_MAX_INST_RANGES) {
            return false;
        }
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len == 0u) {
            return false;
        }
        const char *dash = memchr(p, '-', len);
        uint16_t lo = 0u, hi = 0u;
        if (dash) {
            size_t l1 = (size_t)(dash - p);
            size_t l2 = len - l1 - 1u;
            if (!parse_u16_span(p, l1, &lo) || !parse_u16_span(dash + 1, l2, &hi) || lo > hi) {
                return false;
            }
        } else {
            if (!parse_u16_span(p, len, &lo)) {
                return false;
            }
            hi = lo;
        }
        if (!is_valid_esp32_pin(hi)) {
            return false;
        }
        for (uint16_t pin = lo; pin <= hi; pin++) {
            if (!is_valid_esp32_pin(pin)) {
                return false;
            }
            if (!allowed[pin]) {
                allowed[pin] = true;
                (*count_out)++;
            }
        }
        ranges++;
        if (!comma) {
            break;
        }
        p = comma + 1;
        if (*p == '\0') {
            return false;
        }
    }
    return true;
}

static void hw_set_level(gpio_state *st, uint16_t pin, uint8_t level)
{
    uint8_t lv = (level != 0u) ? 1u : 0u;
    uint8_t prev = st->levels[pin];
    st->levels[pin] = lv;
    st->modes[pin] = GMODE_OUT;
    (void)gpio_set_direction((gpio_num_t)pin, GPIO_MODE_INPUT_OUTPUT);
    (void)gpio_set_level((gpio_num_t)pin, (uint32_t)lv);
    if (prev != lv && st->abil_h) {
        uint8_t edge_ev[16];
        /* CBOR [level:u8, ts_us:u64] minimal encode */
        uint64_t ts = st->host->now_us();
        size_t pos = 0u;
        edge_ev[pos++] = 0x82u;
        edge_ev[pos++] = lv;
        edge_ev[pos++] = 0x1Bu;
        for (int s = 56; s >= 0; s -= 8) {
            edge_ev[pos++] = (uint8_t)((ts >> (unsigned)s) & 0xFFu);
        }
        for (size_t i = 0u; i < GPIO_MAX_WATCHES; i++) {
            const gpio_watch_sub *ws = &st->watches[i];
            if (!ws->used || ws->pin != pin || ws->edge == WEDGE_OFF) {
                continue;
            }
            bool match = (ws->edge == WEDGE_BOTH) ||
                         (ws->edge == WEDGE_RISE && lv == 1u) ||
                         (ws->edge == WEDGE_FALL && lv == 0u);
            if (match) {
                (void)st->host->emit_event(st->ctx, st->abil_h, ws->session, pin, 1u, edge_ev, pos, ts);
            }
        }
    }
}

static uint8_t hw_get_level(gpio_state *st, uint16_t pin)
{
    int lv = gpio_get_level((gpio_num_t)pin);
    st->levels[pin] = (lv != 0) ? 1u : 0u;
    return st->levels[pin];
}

typedef struct gpio_isr_ev {
    uint16_t pin;
    uint8_t  level;
    uint64_t ts_us;
} gpio_isr_ev;

static void IRAM_ATTR gpio_isr_cb(void *arg)
{
    gpio_hold_ctx *hc = (gpio_hold_ctx *)arg;
    if (!hc || !hc->st || hc->st->isr_stopping || !hc->st->isr_queue) {
        return;
    }
    gpio_isr_ev ev;
    ev.pin = hc->pin;
    ev.level = (uint8_t)(gpio_get_level((gpio_num_t)hc->pin) != 0 ? 1u : 0u);
    ev.ts_us = (uint64_t)esp_timer_get_time();
    BaseType_t woken = pdFALSE;
    (void)xQueueSendFromISR(hc->st->isr_queue, &ev, &woken);
    if (woken == pdTRUE) {
        portYIELD_FROM_ISR();
    }
}

static void gpio_isr_task_fn(void *arg)
{
    gpio_state *st = (gpio_state *)arg;
    gpio_isr_ev ev;
    while (xQueueReceive(st->isr_queue, &ev, portMAX_DELAY) == pdTRUE) {
        if (!st->abil_h) {
            continue;
        }
        uint8_t edge_ev[16];
        size_t pos = 0u;
        edge_ev[pos++] = 0x82u;
        edge_ev[pos++] = ev.level;
        edge_ev[pos++] = 0x1Bu;
        for (int s = 56; s >= 0; s -= 8) {
            edge_ev[pos++] = (uint8_t)((ev.ts_us >> (unsigned)s) & 0xFFu);
        }
        for (size_t i = 0u; i < GPIO_MAX_WATCHES; i++) {
            const gpio_watch_sub *ws = &st->watches[i];
            if (!ws->used || ws->pin != ev.pin || ws->edge == WEDGE_OFF) {
                continue;
            }
            bool match = (ws->edge == WEDGE_BOTH) ||
                         (ws->edge == WEDGE_RISE && ev.level == 1u) ||
                         (ws->edge == WEDGE_FALL && ev.level == 0u);
            if (match) {
                (void)st->host->emit_event(st->ctx, st->abil_h, ws->session, ev.pin, 1u, edge_ev, pos, ev.ts_us);
            }
        }
    }
}

static void gpio_teardown_isr_if_idle(gpio_state *st)
{
    for (size_t i = 0u; i < GPIO_MAX_WATCHES; i++) {
        if (st->watches[i].used && st->watches[i].edge != WEDGE_OFF) {
            return;
        }
    }
    if (!st->isr_task && !st->isr_queue) {
        return;
    }
    st->isr_stopping = true;
    vTaskDelay(pdMS_TO_TICKS(10));
    if (st->isr_task) {
        vTaskDelete(st->isr_task);
        st->isr_task = NULL;
    }
    if (st->isr_queue) {
        vQueueDelete(st->isr_queue);
        st->isr_queue = NULL;
    }
    st->isr_stopping = false;
}

static void gpio_sync_pin_intr(gpio_state *st, uint16_t pin)
{
    bool want_rise = false;
    bool want_fall = false;
    for (size_t i = 0u; i < GPIO_MAX_WATCHES; i++) {
        const gpio_watch_sub *ws = &st->watches[i];
        if (!ws->used || ws->pin != pin || ws->edge == WEDGE_OFF) {
            continue;
        }
        if (ws->edge == WEDGE_RISE) {
            want_rise = true;
        } else if (ws->edge == WEDGE_FALL) {
            want_fall = true;
        } else if (ws->edge == WEDGE_BOTH) {
            want_rise = true;
            want_fall = true;
        }
    }

    gpio_num_t gp = (gpio_num_t)pin;
    if (!want_rise && !want_fall) {
        if (st->isr_installed) {
            (void)gpio_isr_handler_remove(gp);
        }
        (void)gpio_set_intr_type(gp, GPIO_INTR_DISABLE);
        gpio_teardown_isr_if_idle(st);
        return;
    }

    if (!st->isr_installed) {
        esp_err_t irc = gpio_install_isr_service(0);
        if (irc == ESP_OK || irc == ESP_ERR_INVALID_STATE) {
            st->isr_installed = true;
        }
    }
    st->isr_stopping = false;
    if (!st->isr_queue) {
        st->isr_queue = xQueueCreate(16, sizeof(gpio_isr_ev));
    }
    if (!st->isr_task && st->isr_queue) {
        (void)xTaskCreate(gpio_isr_task_fn, "cnet_gpio_isr", 2560, st, 6, &st->isr_task);
    }

    st->hold_ctxs[pin].st = st;
    st->hold_ctxs[pin].pin = pin;
    gpio_int_type_t it = (want_rise && want_fall) ? GPIO_INTR_ANYEDGE :
                         (want_rise ? GPIO_INTR_POSEDGE : GPIO_INTR_NEGEDGE);
    if (st->modes[pin] == GMODE_OUT && !is_input_only_esp32_pin(pin)) {
        (void)gpio_set_direction(gp, GPIO_MODE_INPUT_OUTPUT);
    } else {
        (void)gpio_set_direction(gp, GPIO_MODE_INPUT);
    }
    (void)gpio_set_intr_type(gp, it);
    if (st->isr_installed) {
        (void)gpio_isr_handler_remove(gp);
        (void)gpio_isr_handler_add(gp, gpio_isr_cb, &st->hold_ctxs[pin]);
    }
}

static void gpio_hold_expire_cb(void *arg)
{
    gpio_hold_ctx *hc = (gpio_hold_ctx *)arg;
    if (!hc || !hc->st || hc->pin >= GPIO_MAX_PINS) {
        return;
    }
    gpio_state *st = hc->st;
    uint16_t pin = hc->pin;
    st->hold_timers[pin] = 0u;
    hw_set_level(st, pin, st->hold_target_level[pin]);
}

static cnet_status gpio_op_write(cnet_ctx *ctx, void *user, const cnet_call *call,
                                 cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)reply;
    gpio_state *st = (gpio_state *)user;
    if (!st || !call || call->instance >= GPIO_MAX_PINS || !st->allowed[call->instance]) {
        return CNET_E_NOENT;
    }

    uint8_t level = 0u;
    uint32_t hold_ms = 0u;
    if (cnet_arg_u8(args, &level) != CNET_OK ||
        cnet_arg_u32_opt(args, &hold_ms) != CNET_OK) {
        return CNET_E_ARGS;
    }

    uint16_t pin = call->instance;
    if (is_input_only_esp32_pin(pin)) {
        return CNET_E_ARGS;
    }
    if (st->hold_timers[pin] != 0u) {
        st->host->timer_cancel(st->ctx, st->hold_timers[pin]);
        st->hold_timers[pin] = 0u;
    }

    uint8_t lv = (level != 0u) ? 1u : 0u;
    hw_set_level(st, pin, lv);
    st->last_writer[pin] = call->session;

    if (hold_ms > 0u) {
        st->hold_target_level[pin] = (lv == 0u) ? 1u : 0u;
        st->hold_ctxs[pin].st = st;
        st->hold_ctxs[pin].pin = pin;
        uint32_t tid = 0u;
        if (st->host->timer_start(st->ctx, hold_ms, false, gpio_hold_expire_cb,
                                  &st->hold_ctxs[pin], &tid) == CNET_OK) {
            st->hold_timers[pin] = tid;
        }
    }
    return CNET_OK;
}

static cnet_status gpio_op_read(cnet_ctx *ctx, void *user, const cnet_call *call,
                                cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)args;
    gpio_state *st = (gpio_state *)user;
    if (!st || !call || call->instance >= GPIO_MAX_PINS || !st->allowed[call->instance]) {
        return CNET_E_NOENT;
    }
    return cnet_reply_u8(reply, hw_get_level(st, call->instance));
}

static cnet_status gpio_op_set_mode(cnet_ctx *ctx, void *user, const cnet_call *call,
                                    cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)reply;
    gpio_state *st = (gpio_state *)user;
    if (!st || !call || call->instance >= GPIO_MAX_PINS || !st->allowed[call->instance]) {
        return CNET_E_NOENT;
    }
    uint64_t mode = 0u;
    if (cnet_arg_u64(args, &mode) != CNET_OK || mode > GMODE_IN_PD) {
        return CNET_E_ARGS;
    }
    uint16_t pin = call->instance;
    if (is_input_only_esp32_pin(pin) && mode != GMODE_IN) {
        return CNET_E_ARGS;
    }
    st->modes[pin] = (uint8_t)mode;
    gpio_num_t gp = (gpio_num_t)pin;
    if (mode == GMODE_OUT) {
        (void)gpio_set_direction(gp, GPIO_MODE_INPUT_OUTPUT);
        (void)gpio_set_pull_mode(gp, GPIO_FLOATING);
    } else if (mode == GMODE_IN) {
        (void)gpio_set_direction(gp, GPIO_MODE_INPUT);
        (void)gpio_set_pull_mode(gp, GPIO_FLOATING);
        (void)hw_get_level(st, pin);
    } else if (mode == GMODE_IN_PU) {
        (void)gpio_set_direction(gp, GPIO_MODE_INPUT);
        (void)gpio_set_pull_mode(gp, GPIO_PULLUP_ONLY);
        (void)hw_get_level(st, pin);
    } else {
        (void)gpio_set_direction(gp, GPIO_MODE_INPUT);
        (void)gpio_set_pull_mode(gp, GPIO_PULLDOWN_ONLY);
        (void)hw_get_level(st, pin);
    }
    return CNET_OK;
}

static cnet_status gpio_op_toggle(cnet_ctx *ctx, void *user, const cnet_call *call,
                                  cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)args;
    (void)reply;
    gpio_state *st = (gpio_state *)user;
    if (!st || !call || call->instance >= GPIO_MAX_PINS || !st->allowed[call->instance]) {
        return CNET_E_NOENT;
    }
    uint16_t pin = call->instance;
    if (is_input_only_esp32_pin(pin)) {
        return CNET_E_ARGS;
    }
    if (st->hold_timers[pin] != 0u) {
        st->host->timer_cancel(st->ctx, st->hold_timers[pin]);
        st->hold_timers[pin] = 0u;
    }
    uint8_t next = (st->levels[pin] == 0u) ? 1u : 0u;
    hw_set_level(st, pin, next);
    st->last_writer[pin] = call->session;
    return CNET_OK;
}

static cnet_status gpio_op_watch(cnet_ctx *ctx, void *user, const cnet_call *call,
                                 cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)reply;
    gpio_state *st = (gpio_state *)user;
    if (!st || !call || call->instance >= GPIO_MAX_PINS || !st->allowed[call->instance]) {
        return CNET_E_NOENT;
    }
    uint64_t edge = 0u;
    if (cnet_arg_u64(args, &edge) != CNET_OK || edge > WEDGE_OFF) {
        return CNET_E_ARGS;
    }
    uint16_t pin = call->instance;

    gpio_watch_sub *sub = NULL;
    for (size_t i = 0u; i < GPIO_MAX_WATCHES; i++) {
        if (st->watches[i].used && st->watches[i].session == call->session && st->watches[i].pin == pin) {
            sub = &st->watches[i];
            break;
        }
    }
    if (edge == WEDGE_OFF) {
        if (sub) {
            sub->used = false;
        }
    } else {
        if (!sub) {
            for (size_t i = 0u; i < GPIO_MAX_WATCHES; i++) {
                if (!st->watches[i].used) {
                    sub = &st->watches[i];
                    break;
                }
            }
        }
        if (!sub) {
            return CNET_E_FULL;
        }
        sub->used = true;
        sub->session = call->session;
        sub->pin = pin;
        sub->edge = (uint8_t)edge;
    }

    gpio_sync_pin_intr(st, pin);
    return CNET_OK;
}

static const cnet_op s_gpio_ops[] = {
    {1u, "write",    "level:u8,hold_ms:u32?",                 "",         CNET_OPF_MUTATING, gpio_op_write},
    {2u, "read",     "",                                       "level:u8", 0u,                gpio_op_read},
    {3u, "set_mode", "mode:enum(in,out,in_pu,in_pd)",          "",         CNET_OPF_MUTATING, gpio_op_set_mode},
    {4u, "toggle",   "",                                       "",         CNET_OPF_MUTATING, gpio_op_toggle},
    {5u, "watch",    "edge:enum(rise,fall,both,off)",          "",         CNET_OPF_STREAMS,  gpio_op_watch},
};

static const cnet_evdef s_gpio_evs[] = {
    {1u, "edge", "level:u8,ts_us:u64"},
};

static cnet_status gpio_init(cnet_ctx *ctx, const cnet_host *host, void **state)
{
    if (!ctx || !host || !state) {
        return CNET_E_INVAL;
    }
    const char *allowed = host->cfg_get(ctx, "gpio.allowed");
    if (!allowed || allowed[0] == '\0') {
        *state = NULL;
        return CNET_OK;
    }

    bool allowed_map[GPIO_MAX_PINS];
    size_t n_allowed = 0u;
    if (!parse_allowed_pins(allowed, allowed_map, &n_allowed) ||
        strlen(allowed) >= sizeof(((gpio_state *)0)->allowed_spec)) {
        return CNET_E_INVAL;
    }
    if (n_allowed == 0u) {
        *state = NULL;
        return CNET_OK;
    }

    gpio_state *st = NULL;
#ifdef CNET_PROFILE_FULL
    st = (gpio_state *)calloc(1u, sizeof(*st));
    if (!st) {
        return CNET_E_NOMEM;
    }
#else
    if (s_lite_gpio_used) {
        return CNET_E_BUSY;
    }
    st = &s_lite_gpio_state;
    memset(st, 0, sizeof(*st));
    s_lite_gpio_used = true;
#endif

    st->ctx = ctx;
    st->host = host;
    snprintf(st->allowed_spec, sizeof(st->allowed_spec), "%s", allowed);
    memcpy(st->allowed, allowed_map, sizeof(st->allowed));

    const char *def_s = host->cfg_get(ctx, "gpio.default_level");
    st->default_level = (def_s && strcmp(def_s, "1") == 0) ? 1u : 0u;
    for (size_t i = 0u; i < GPIO_MAX_PINS; i++) {
        st->last_writer[i] = 0xFFFFu;
        st->levels[i] = st->default_level;
    }

#if defined(CONFIG_ESP_CONSOLE_UART_NUM) && (CONFIG_ESP_CONSOLE_UART_NUM == 0)
    if (st->allowed[1] || st->allowed[3]) {
        host->log(1 /* WARN */, "plug", "gpio.allowed overlaps UART0 console pins (GPIO1/GPIO3)");
    }
#endif

    st->abil_def.name = "cnet.gpio";
    st->abil_def.version[0] = 1u;
    st->abil_def.version[1] = 0u;
    st->abil_def.version[2] = 0u;
    st->abil_def.version[3] = 0u;
    st->abil_def.description = "ESP32 digital GPIO control, pull resistors, and interrupts";
    st->abil_def.ops = s_gpio_ops;
    st->abil_def.n_ops = (uint8_t)(sizeof(s_gpio_ops) / sizeof(s_gpio_ops[0]));
    st->abil_def.events = s_gpio_evs;
    st->abil_def.n_events = 1u;
    st->abil_def.attrs = NULL;
    st->abil_def.n_attrs = 0u;

    cnet_status rc = host->ability_register(ctx, &st->abil_def, st, &st->abil_h);
    for (size_t i = 0u; i < GPIO_MAX_PINS && rc == CNET_OK; i++) {
        if (!st->allowed[i]) {
            continue;
        }
        char iname[16];
        snprintf(iname, sizeof(iname), "gpio%u", (unsigned)i);
        cnet_instance_def idef = {(uint16_t)i, iname, NULL, 0u};
        cnet_inst_h *ih = NULL;
        rc = host->instance_register(ctx, &idef, &ih);
        if (rc == CNET_OK) {
            rc = host->instance_bind(ctx, ih, st->abil_h);
        }
    }
    if (rc != CNET_OK) {
#ifdef CNET_PROFILE_FULL
        free(st);
#else
        s_lite_gpio_used = false;
#endif
        return rc;
    }

    *state = st;
    return CNET_OK;
}

static void gpio_stop(void *state)
{
    gpio_state *st = (gpio_state *)state;
    if (!st) {
        return;
    }
    st->isr_stopping = true;
    for (size_t i = 0u; i < GPIO_MAX_PINS; i++) {
        if (st->allowed[i]) {
            if (st->isr_installed) {
                (void)gpio_isr_handler_remove((gpio_num_t)i);
            }
            (void)gpio_set_intr_type((gpio_num_t)i, GPIO_INTR_DISABLE);
        }
        if (st->hold_timers[i] != 0u) {
            st->host->timer_cancel(st->ctx, st->hold_timers[i]);
            st->hold_timers[i] = 0u;
        }
    }
    vTaskDelay(pdMS_TO_TICKS(10));
    if (st->isr_task) {
        vTaskDelete(st->isr_task);
        st->isr_task = NULL;
    }
    if (st->isr_queue) {
        vQueueDelete(st->isr_queue);
        st->isr_queue = NULL;
    }
#ifdef CNET_PROFILE_FULL
    free(st);
#else
    s_lite_gpio_used = false;
#endif
}

static void gpio_on_peer_lost(void *state, uint16_t session, const char *peer_name)
{
    (void)peer_name;
    gpio_state *st = (gpio_state *)state;
    if (!st) {
        return;
    }
    for (size_t i = 0u; i < GPIO_MAX_PINS; i++) {
        if (st->allowed[i] && st->last_writer[i] == session && !is_input_only_esp32_pin((uint16_t)i)) {
            if (st->hold_timers[i] != 0u) {
                st->host->timer_cancel(st->ctx, st->hold_timers[i]);
                st->hold_timers[i] = 0u;
            }
            hw_set_level(st, (uint16_t)i, st->default_level);
            st->last_writer[i] = 0xFFFFu;
        }
    }
    bool dirty_pins[GPIO_MAX_PINS];
    memset(dirty_pins, 0, sizeof(dirty_pins));
    for (size_t i = 0u; i < GPIO_MAX_WATCHES; i++) {
        if (st->watches[i].used && st->watches[i].session == session) {
            uint16_t wp = st->watches[i].pin;
            st->watches[i].used = false;
            if (wp < GPIO_MAX_PINS) {
                dirty_pins[wp] = true;
            }
        }
    }
    for (size_t i = 0u; i < GPIO_MAX_PINS; i++) {
        if (dirty_pins[i]) {
            gpio_sync_pin_intr(st, (uint16_t)i);
        }
    }
}

static const cnet_plugin s_gpio_plugin = {
    CNET_ABI_VERSION,
    sizeof(cnet_plugin),
    CNET_PLUGIN_KIND_APP,
    "gpio",
    "1.0.0",
    gpio_init,
    NULL,
    gpio_stop,
    gpio_on_peer_lost
};

CNET_APP_PLUGIN(gpio, s_gpio_plugin)
