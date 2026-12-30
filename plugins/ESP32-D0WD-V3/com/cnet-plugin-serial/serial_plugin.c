#include "cnet/cnet_plugin.h"
#include "cnet_serial_proto.h"

#include "driver/uart.h"
#include "esp_random.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "soc/uart_channel.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ESP_SER_TX_CAP 4096u

typedef struct esp_serial_state {
    cnet_ctx         *ctx;
    const cnet_host  *host;
    cnet_link        *link;

    uart_port_t       uart_num;
    int               tx_pin;
    int               rx_pin;
    uint32_t          baud;
    uint8_t           role;

    SemaphoreHandle_t mtx;
    TaskHandle_t      task;
    volatile bool     running;
    volatile bool     stopping;
    bool              driver_installed;

    cnet_ser_link     link_st;
    cnet_ser_rx       rx;
    uint32_t          pending_downs;
    bool              want_core_reset;

    uint8_t           tx_buf[ESP_SER_TX_CAP];
    size_t            tx_head;
    size_t            tx_tail;
    size_t            tx_len;

    uint8_t           rx_pend[CNET_SER_DATA_MAX];
    size_t            rx_pend_len;
    uint32_t          rx_pause_until_ms;

    uint8_t           rd_buf[256];
    size_t            rd_pos;
    size_t            rd_len;
} esp_serial_state;

static esp_serial_state s_esp_ser;
static bool             s_esp_ser_used = false;

static uint32_t fresh_epoch(const esp_serial_state *st, uint32_t prev)
{
    uint32_t r = esp_random();
    if (r == 0u || r == prev) {
        r = (st->host->now_ms() * 2654435761u) ^ (prev + 0x9E3779B9u);
    }
    return (r == 0u) ? 1u : r;
}

static bool tx_push_locked(esp_serial_state *st, const uint8_t *wire, size_t n)
{
    if (n == 0u || n > ESP_SER_TX_CAP - st->tx_len) {
        return false;
    }
    size_t first = ESP_SER_TX_CAP - st->tx_tail;
    if (first > n) {
        first = n;
    }
    memcpy(st->tx_buf + st->tx_tail, wire, first);
    if (n > first) {
        memcpy(st->tx_buf, wire + first, n - first);
    }
    st->tx_tail = (st->tx_tail + n) % ESP_SER_TX_CAP;
    st->tx_len += n;
    return true;
}

static void queue_ctrl_hello_locked(esp_serial_state *st)
{
    uint8_t wire[CNET_SER_WIRE_MAX];
    size_t wlen = 0u;
    if (cnet_ser_link_encode_hello(&st->link_st, wire, sizeof(wire), &wlen) &&
        !tx_push_locked(st, wire, wlen) && st->host && st->host->log) {
        st->host->log(1 /* WARN */, "link", "serial TX ring full, dropped HELLO");
    }
}

static void queue_ctrl_reset_locked(esp_serial_state *st)
{
    uint8_t wire[CNET_SER_WIRE_MAX];
    size_t wlen = 0u;
    if (cnet_ser_link_encode_reset(&st->link_st, wire, sizeof(wire), &wlen) &&
        !tx_push_locked(st, wire, wlen) && st->host && st->host->log) {
        st->host->log(1 /* WARN */, "link", "serial TX ring full, dropped RESET");
    }
}

static void fill_uart_addr(const esp_serial_state *st, cnet_addr *addr)
{
    memset(addr, 0, sizeof(*addr));
    addr->kind = 4u;
    char lbl[16];
    int n = snprintf(lbl, sizeof(lbl), "uart%d", (int)st->uart_num);
    if (n > 0) {
        size_t cl = ((size_t)n > sizeof(addr->bytes)) ? sizeof(addr->bytes) : (size_t)n;
        addr->len = (uint8_t)cl;
        memcpy(addr->bytes, lbl, cl);
        snprintf(addr->name, sizeof(addr->name), "%s", lbl);
    }
}

static void apply_actions(esp_serial_state *st, uint32_t act)
{
    if ((act & CNET_SER_ACT_DOWN) != 0u) {
        xSemaphoreTake(st->mtx, portMAX_DELAY);
        st->pending_downs++;
        st->rx_pend_len = 0u;
        st->rd_pos = 0u;
        st->rd_len = 0u;
        st->tx_head = 0u;
        st->tx_tail = 0u;
        st->tx_len = 0u;
        if ((act & CNET_SER_ACT_SEND_HELLO) != 0u) {
            queue_ctrl_hello_locked(st);
        }
        xSemaphoreGive(st->mtx);

        if (st->link) {
            st->host->link_conn_down(st->link, st, CNET_E_PEERLOST);
        }
        return;
    }

    if ((act & CNET_SER_ACT_SEND_HELLO) != 0u) {
        xSemaphoreTake(st->mtx, portMAX_DELAY);
        queue_ctrl_hello_locked(st);
        xSemaphoreGive(st->mtx);
    }

    if ((act & CNET_SER_ACT_UP) != 0u && st->link) {
        xSemaphoreTake(st->mtx, portMAX_DELAY);
        bool init = st->link_st.initiator;
        xSemaphoreGive(st->mtx);

        cnet_addr raddr;
        fill_uart_addr(st, &raddr);
        if (st->host->link_conn_up(st->link, st, init, &raddr) != CNET_OK) {
            xSemaphoreTake(st->mtx, portMAX_DELAY);
            cnet_ser_link_reset(&st->link_st, fresh_epoch(st, st->link_st.my_epoch),
                                st->host->now_ms());
            xSemaphoreGive(st->mtx);
        }
    }
}

static void handle_packet(esp_serial_state *st, uint8_t pkt_type,
                          const uint8_t *payload, size_t plen, uint32_t now_ms)
{
    if (pkt_type == CNET_SER_PKT_HELLO) {
        xSemaphoreTake(st->mtx, portMAX_DELAY);
        uint32_t act = cnet_ser_link_on_hello(&st->link_st, payload, plen,
                                              fresh_epoch(st, st->link_st.my_epoch), now_ms);
        xSemaphoreGive(st->mtx);
        apply_actions(st, act);
        return;
    }

    if (pkt_type == CNET_SER_PKT_RESET) {
        xSemaphoreTake(st->mtx, portMAX_DELAY);
        uint32_t act = cnet_ser_link_on_reset(&st->link_st, payload, plen,
                                              fresh_epoch(st, st->link_st.my_epoch), now_ms);
        xSemaphoreGive(st->mtx);
        apply_actions(st, act);
        return;
    }

    if (pkt_type == CNET_SER_PKT_DATA && plen > 0u) {
        xSemaphoreTake(st->mtx, portMAX_DELAY);
        bool is_up = st->link_st.up;
        xSemaphoreGive(st->mtx);
        if (!is_up || !st->link) {
            return;
        }
        if (st->host->link_rx(st->link, st, payload, plen) == CNET_E_BUSY) {
            memcpy(st->rx_pend, payload, plen);
            st->rx_pend_len = plen;
            st->rx_pause_until_ms = now_ms + 5u;
        }
    }
}

static void flush_tx(esp_serial_state *st)
{
    for (;;) {
        uint8_t chunk[256];
        size_t n = 0u;

        xSemaphoreTake(st->mtx, portMAX_DELAY);
        if (st->tx_len == 0u) {
            xSemaphoreGive(st->mtx);
            return;
        }
        n = (st->tx_len < sizeof(chunk)) ? st->tx_len : sizeof(chunk);
        size_t first = ESP_SER_TX_CAP - st->tx_head;
        if (first >= n) {
            memcpy(chunk, st->tx_buf + st->tx_head, n);
        } else {
            memcpy(chunk, st->tx_buf + st->tx_head, first);
            memcpy(chunk + first, st->tx_buf, n - first);
        }
        st->tx_head = (st->tx_head + n) % ESP_SER_TX_CAP;
        st->tx_len -= n;
        xSemaphoreGive(st->mtx);

        (void)uart_write_bytes(st->uart_num, chunk, n);
    }
}

static void process_rd_buf(esp_serial_state *st, uint32_t now_ms)
{
    while (st->rd_pos < st->rd_len && st->rx_pend_len == 0u) {
        uint8_t ptype = 0u;
        const uint8_t *pp = NULL;
        size_t plen = 0u;
        uint8_t b = st->rd_buf[st->rd_pos++];
        if (cnet_ser_rx_feed_byte(&st->rx, b, &ptype, &pp, &plen) == CNET_SER_RX_PACKET) {
            handle_packet(st, ptype, pp, plen, now_ms);
        }
    }
}

static void serial_task_fn(void *arg)
{
    esp_serial_state *st = (esp_serial_state *)arg;

    while (!st->stopping) {
        uint32_t now_ms = st->host->now_ms();

        xSemaphoreTake(st->mtx, portMAX_DELAY);
        if (st->want_core_reset) {
            st->want_core_reset = false;
            if (st->link_st.up) {
                queue_ctrl_reset_locked(st);
            }
            cnet_ser_link_reset(&st->link_st, fresh_epoch(st, st->link_st.my_epoch), now_ms);
            st->rx_pend_len = 0u;
            st->rd_pos = 0u;
            st->rd_len = 0u;
        }
        uint32_t tick_act = cnet_ser_link_tick(&st->link_st, now_ms);
        xSemaphoreGive(st->mtx);

        if (tick_act != CNET_SER_ACT_NONE) {
            apply_actions(st, tick_act);
        }

        flush_tx(st);

        if (st->rx_pend_len > 0u) {
            if ((int32_t)(now_ms - st->rx_pause_until_ms) >= 0) {
                xSemaphoreTake(st->mtx, portMAX_DELAY);
                bool up = st->link_st.up;
                xSemaphoreGive(st->mtx);
                if (!up) {
                    st->rx_pend_len = 0u;
                } else if (st->link && st->host->link_rx(st->link, st, st->rx_pend, st->rx_pend_len) == CNET_OK) {
                    st->rx_pend_len = 0u;
                } else {
                    st->rx_pause_until_ms = now_ms + 5u;
                }
            }
            if (st->rx_pend_len > 0u) {
                vTaskDelay(pdMS_TO_TICKS(5));
                continue;
            }
        }

        if (st->rd_pos < st->rd_len) {
            process_rd_buf(st, now_ms);
            continue;
        }

        size_t avail = 0u;
        (void)uart_get_buffered_data_len(st->uart_num, &avail);
        int rd = 0;
        if (avail > 0u) {
            size_t want = (avail < sizeof(st->rd_buf)) ? avail : sizeof(st->rd_buf);
            rd = uart_read_bytes(st->uart_num, st->rd_buf, (uint32_t)want, 0);
        } else {
            rd = uart_read_bytes(st->uart_num, st->rd_buf, 1u, pdMS_TO_TICKS(10));
            if (rd > 0) {
                avail = 0u;
                (void)uart_get_buffered_data_len(st->uart_num, &avail);
                if (avail > 0u) {
                    size_t extra_max = sizeof(st->rd_buf) - (size_t)rd;
                    size_t want = (avail < extra_max) ? avail : extra_max;
                    if (want > 0u) {
                        int rd2 = uart_read_bytes(st->uart_num, st->rd_buf + rd, (uint32_t)want, 0);
                        if (rd2 > 0) {
                            rd += rd2;
                        }
                    }
                }
            }
        }
        if (rd > 0) {
            st->rd_pos = 0u;
            st->rd_len = (size_t)rd;
            process_rd_buf(st, st->host->now_ms());
        }
    }

    st->running = false;
    vTaskDelete(NULL);
}

static cnet_status serial_op_open(cnet_link *l, void *user)
{
    esp_serial_state *st = (esp_serial_state *)user;
    if (!st || st->running) {
        return CNET_E_STATE;
    }
    st->link = l;

    uart_config_t ucfg = {
        .baud_rate = (int)st->baud,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .rx_flow_ctrl_thresh = 0,
        .source_clk = UART_SCLK_DEFAULT,
    };

    if (uart_param_config(st->uart_num, &ucfg) != ESP_OK) {
        return CNET_E_IO;
    }

    int txp = st->tx_pin;
    int rxp = st->rx_pin;
#if defined(UART_NUM_0_TXD_DIRECT_GPIO_NUM) && defined(UART_NUM_0_RXD_DIRECT_GPIO_NUM)
    /* CONFIG_ESP_CONSOLE_NONE disconnects U0TXD/U0RXD in bootloader_console_init(). */
    if (st->uart_num == UART_NUM_0) {
        if (txp < 0) {
            txp = UART_NUM_0_TXD_DIRECT_GPIO_NUM;
        }
        if (rxp < 0) {
            rxp = UART_NUM_0_RXD_DIRECT_GPIO_NUM;
        }
    }
#endif
    if (txp >= 0 || rxp >= 0) {
        int r_tx = (txp >= 0) ? txp : UART_PIN_NO_CHANGE;
        int r_rx = (rxp >= 0) ? rxp : UART_PIN_NO_CHANGE;
        if (uart_set_pin(st->uart_num, r_tx, r_rx,
                         UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE) != ESP_OK) {
            return CNET_E_IO;
        }
    }

    if (uart_driver_install(st->uart_num, 2048, 1024, 0, NULL, 0) != ESP_OK) {
        return CNET_E_IO;
    }
    st->driver_installed = true;
    (void)uart_flush_input(st->uart_num);

    cnet_ser_rx_init(&st->rx);
    cnet_ser_link_init(&st->link_st, st->role, fresh_epoch(st, 0u), st->host->now_ms());
    st->stopping = false;
    st->running = true;

    if (xTaskCreate(serial_task_fn, "cnet_serial", 4096, st, 5, &st->task) != pdPASS) {
        st->running = false;
        uart_driver_delete(st->uart_num);
        st->driver_installed = false;
        return CNET_E_NOMEM;
    }
    return CNET_OK;
}

static void serial_op_close(cnet_link *l, void *user)
{
    (void)l;
    esp_serial_state *st = (esp_serial_state *)user;
    if (!st) {
        return;
    }
    if (st->running) {
        xSemaphoreTake(st->mtx, portMAX_DELAY);
        if (st->driver_installed && st->link_st.up) {
            uint8_t wire[CNET_SER_WIRE_MAX];
            size_t wlen = 0u;
            if (cnet_ser_link_encode_reset(&st->link_st, wire, sizeof(wire), &wlen)) {
                (void)uart_write_bytes(st->uart_num, wire, wlen);
            }
        }
        st->stopping = true;
        xSemaphoreGive(st->mtx);

        for (int i = 0; i < 50 && st->running; i++) {
            vTaskDelay(pdMS_TO_TICKS(10));
        }
        if (st->running && st->host && st->host->log) {
            st->host->log(1 /* WARN */, "link", "serial task did not stop within 500ms");
        }
    }
    if (st->driver_installed) {
        (void)uart_driver_delete(st->uart_num);
        st->driver_installed = false;
    }
}

static cnet_status serial_op_connect(cnet_link *l, void *user, const cnet_addr *peer)
{
    (void)l;
    (void)user;
    (void)peer;
    return CNET_E_UNSUPPORTED;
}

static cnet_status serial_op_send(void *conn, const uint8_t *data, size_t n)
{
    esp_serial_state *st = (esp_serial_state *)conn;
    if (!st || (!data && n > 0u)) {
        return CNET_E_INVAL;
    }
    if (n == 0u) {
        return CNET_OK;
    }

    size_t total_enc = 0u;
    size_t off = 0u;
    while (off < n) {
        size_t chunk = n - off;
        if (chunk > CNET_SER_DATA_MAX) {
            chunk = CNET_SER_DATA_MAX;
        }
        total_enc += cnet_ser_encoded_size(CNET_SER_PKT_DATA, data + off, chunk);
        off += chunk;
    }

    xSemaphoreTake(st->mtx, portMAX_DELAY);
    if (!st->driver_installed || !st->link_st.up || st->want_core_reset) {
        xSemaphoreGive(st->mtx);
        return CNET_E_PEERLOST;
    }
    if (total_enc > ESP_SER_TX_CAP - st->tx_len) {
        xSemaphoreGive(st->mtx);
        return CNET_E_BUSY;
    }

    off = 0u;
    while (off < n) {
        size_t chunk = n - off;
        if (chunk > CNET_SER_DATA_MAX) {
            chunk = CNET_SER_DATA_MAX;
        }
        uint8_t wire[CNET_SER_WIRE_MAX];
        size_t wlen = 0u;
        if (!cnet_ser_encode_packet(CNET_SER_PKT_DATA, data + off, chunk, wire, sizeof(wire), &wlen) ||
            !tx_push_locked(st, wire, wlen)) {
            xSemaphoreGive(st->mtx);
            return CNET_E_IO;
        }
        off += chunk;
    }
    xSemaphoreGive(st->mtx);
    return CNET_OK;
}

static void serial_op_disconnect(void *conn)
{
    esp_serial_state *st = (esp_serial_state *)conn;
    if (!st || !st->mtx) {
        return;
    }
    xSemaphoreTake(st->mtx, portMAX_DELAY);
    if (st->pending_downs > 0u) {
        st->pending_downs--;
    } else if (st->driver_installed) {
        st->want_core_reset = true;
    }
    xSemaphoreGive(st->mtx);
}

static size_t serial_op_writable(void *conn)
{
    esp_serial_state *st = (esp_serial_state *)conn;
    if (!st || !st->mtx) {
        return 0u;
    }
    size_t avail = 0u;
    xSemaphoreTake(st->mtx, portMAX_DELAY);
    if (st->driver_installed && st->link_st.up && !st->want_core_reset && st->tx_len < ESP_SER_TX_CAP) {
        size_t free_b = ESP_SER_TX_CAP - st->tx_len;
        if (free_b > 64u) {
            avail = free_b - (free_b / 16u) - 32u;
        }
    }
    xSemaphoreGive(st->mtx);
    return avail;
}

static uint16_t serial_op_max_chunk(void *conn)
{
    (void)conn;
    return 0u;
}

static const cnet_link_ops s_esp_serial_ops = {
    sizeof(cnet_link_ops),
    "serial",
    {
        .base_pref = 180u,
        .standby_mode = CNET_STBY_HOT,
        .cost_tier = 0u,
        .flags = CNET_LINKF_RELIABLE_ORDERED,
        .fault_domain = 0u,
        .power_units = 0u,
        .dial_delay_ms = 0u,
        .max_frame_hint = 0u,
        .reserved = 0u,
        .resource_mask = 0u,
        .bw_kbps = 115u,
        .probe_ms = 500u,
        .dead_ms = 1500u,
        .setup_ms = 3000u,
    },
    serial_op_open,
    serial_op_close,
    serial_op_connect,
    serial_op_writable,
    serial_op_send,
    serial_op_disconnect,
    serial_op_max_chunk
};

static cnet_status serial_plugin_init(cnet_ctx *ctx, const cnet_host *host, void **state)
{
    if (!ctx || !host || !state) {
        return CNET_E_INVAL;
    }
    const char *uart_s = host->cfg_get(ctx, "serial.uart");
    if (!uart_s || uart_s[0] == '\0') {
        *state = NULL;
        return CNET_OK;
    }
    if (s_esp_ser_used) {
        return CNET_E_BUSY;
    }

    long unum = strtol(uart_s, NULL, 10);
    if (unum < 0 || unum > 2) {
        return CNET_E_INVAL;
    }

    uint32_t baud = 115200u;
    const char *baud_s = host->cfg_get(ctx, "serial.baud");
    if (baud_s && baud_s[0] != '\0') {
        unsigned long b = strtoul(baud_s, NULL, 10);
        if (b >= 9600ul && b <= 2000000ul) {
            baud = (uint32_t)b;
        }
    }

    int txp = -1;
    const char *tx_s = host->cfg_get(ctx, "serial.tx_pin");
    if (tx_s && tx_s[0] != '\0') {
        txp = (int)strtol(tx_s, NULL, 10);
    }
    int rxp = -1;
    const char *rx_s = host->cfg_get(ctx, "serial.rx_pin");
    if (rx_s && rx_s[0] != '\0') {
        rxp = (int)strtol(rx_s, NULL, 10);
    }

    uint8_t role = (uint8_t)CNET_SER_ROLE_RESPONDER;
    const char *role_s = host->cfg_get(ctx, "serial.role");
    if (role_s && role_s[0] != '\0') {
        if (strcmp(role_s, "initiator") == 0) {
            role = (uint8_t)CNET_SER_ROLE_INITIATOR;
        } else if (strcmp(role_s, "auto") == 0) {
            role = (uint8_t)CNET_SER_ROLE_AUTO;
        }
    }

    esp_serial_state *st = &s_esp_ser;
    memset(st, 0, sizeof(*st));
    st->ctx = ctx;
    st->host = host;
    st->uart_num = (uart_port_t)unum;
    st->tx_pin = txp;
    st->rx_pin = rxp;
    st->baud = baud;
    st->role = role;
    st->mtx = xSemaphoreCreateMutex();
    if (!st->mtx) {
        return CNET_E_NOMEM;
    }

    s_esp_ser_used = true;
    cnet_status rc = host->link_register(ctx, &s_esp_serial_ops, st, &st->link);
    if (rc != CNET_OK) {
        vSemaphoreDelete(st->mtx);
        st->mtx = NULL;
        s_esp_ser_used = false;
        return rc;
    }

    *state = st;
    return CNET_OK;
}

static void serial_plugin_stop(void *state)
{
    esp_serial_state *st = (esp_serial_state *)state;
    if (!st) {
        return;
    }
    serial_op_close(st->link, st);
    if (st->mtx) {
        vSemaphoreDelete(st->mtx);
        st->mtx = NULL;
    }
    s_esp_ser_used = false;
}

static const cnet_plugin s_esp_serial_plugin = {
    CNET_ABI_VERSION,
    sizeof(cnet_plugin),
    CNET_PLUGIN_KIND_COM,
    "serial",
    "1.0.0",
    serial_plugin_init,
    NULL,
    serial_plugin_stop,
    NULL
};

CNET_COM_PLUGIN(serial, s_esp_serial_plugin)
