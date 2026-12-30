#include "ble_internal.h"
#include "cnet_ble_proto.h"

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "nvs_flash.h"

#include "host/ble_att.h"
#include "host/ble_gap.h"
#include "host/ble_gatt.h"
#include "host/ble_hs.h"
#include "host/ble_hs_adv.h"
#include "host/ble_uuid.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"
#include "store/config/ble_store_config.h"

void ble_store_config_init(void);

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#define TAG "cnet_ble"

#define BLE_SRV_TX_CAP    2048u
#define BLE_SRV_RX_CAP    2048u
#define BLE_CLI_MAX_SVCS  12u
#define BLE_CLI_MAX_CHRS  32u
#define BLE_SCAN_MAX_RECS 8u

typedef struct {
    bool       used;
    ble_addr_t addr;
    int8_t     rssi;
    char       name[33];
} ble_scan_rec;

typedef struct {
    uint16_t      start_handle;
    uint16_t      end_handle;
    ble_uuid_any_t uuid;
} cli_svc_rec;

typedef struct {
    ble_uuid_any_t svc_uuid;
    ble_uuid_any_t chr_uuid;
    uint16_t       val_handle;
    uint8_t        props;
} cli_chr_rec;

static cnet_ctx        *s_ctx = NULL;
static const cnet_host *s_host = NULL;
static cnet_link       *s_link = NULL;
static cnet_abil_h     *s_abil = NULL;

static char    s_node_name[CNET_NAME_MAX + 1] = "esp32-node";
static uint8_t s_node_id[CNET_NODE_ID_LEN];
static bool    s_has_node_id = false;

static SemaphoreHandle_t s_ble_mtx = NULL;
static SemaphoreHandle_t s_cli_op_mtx = NULL;
static SemaphoreHandle_t s_cli_done_sem = NULL;
static TaskHandle_t      s_io_task = NULL;

static bool          s_nimble_started = false;
static bool          s_hs_synced = false;
static bool          s_want_adv = false;
static volatile bool s_stopping = false;
static volatile bool s_io_running = false;
static uint8_t       s_own_addr_type = BLE_OWN_ADDR_PUBLIC;

/* ---- GATT Server (CNET transport link) state ---- */
static uint8_t  s_srv_conn_token = 1u;
static uint16_t s_tx_val_handle = 0u;
static uint16_t s_srv_conn_handle = BLE_HS_CONN_HANDLE_NONE;
static uint16_t s_srv_mtu = 23u;
static uint32_t s_srv_gen = 0u;
static bool     s_srv_up = false;

static uint8_t  s_srv_tx_buf[BLE_SRV_TX_CAP];
static size_t   s_srv_tx_head = 0u;
static size_t   s_srv_tx_len = 0u;

static uint8_t  s_srv_rx_buf[BLE_SRV_RX_CAP];
static size_t   s_srv_rx_head = 0u;
static size_t   s_srv_rx_len = 0u;

/* ---- GATT Client (cnet.bluetooth ability) state ---- */
static bool         s_scan_active = false;
static ble_scan_rec s_scan_recs[BLE_SCAN_MAX_RECS];

static bool         s_has_last_scan = false;
static ble_addr_t   s_last_scan_addr;

static uint16_t     s_cli_conn_handle = BLE_HS_CONN_HANDLE_NONE;
static uint16_t     s_cli_owner_session = 0xFFFFu;
static bool         s_cli_connected = false;
static bool         s_cli_connecting = false;
static char         s_cli_addr_str[18] = "";
static int          s_cli_wait_status = 0;

static cli_svc_rec  s_cli_svcs[BLE_CLI_MAX_SVCS];
static size_t       s_cli_n_svcs = 0u;
static size_t       s_cli_disc_svc_idx = 0u;
static cli_chr_rec  s_cli_chrs[BLE_CLI_MAX_CHRS];
static size_t       s_cli_n_chrs = 0u;

static uint8_t      s_cli_rw_buf[256];
static size_t       s_cli_rw_len = 0u;
static bool         s_cli_rw_truncated = false;
static bool         s_cli_op_done = false;
static int          s_cli_op_rc = 0;

/* ---------------- small helpers ---------------- */

static void ble_lock(void)
{
    if (s_ble_mtx) {
        (void)xSemaphoreTake(s_ble_mtx, portMAX_DELAY);
    }
}

static void ble_unlock(void)
{
    if (s_ble_mtx) {
        (void)xSemaphoreGive(s_ble_mtx);
    }
}

static bool hex_nibble(char c, uint8_t *out)
{
    if (c >= '0' && c <= '9') {
        *out = (uint8_t)(c - '0');
        return true;
    }
    if (c >= 'a' && c <= 'f') {
        *out = (uint8_t)(10 + (c - 'a'));
        return true;
    }
    if (c >= 'A' && c <= 'F') {
        *out = (uint8_t)(10 + (c - 'A'));
        return true;
    }
    return false;
}

static bool parse_hex_bytes_be(const char *s, size_t nbytes, uint8_t *out)
{
    for (size_t i = 0u; i < nbytes; i++) {
        uint8_t hi = 0u;
        uint8_t lo = 0u;
        if (!hex_nibble(s[i * 2u], &hi) || !hex_nibble(s[i * 2u + 1u], &lo)) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4u) | lo);
    }
    return true;
}

static void fmt_ble_addr(const ble_addr_t *a, char *out, size_t cap)
{
    if (!a || cap < 18u) {
        if (cap > 0u) {
            out[0] = '\0';
        }
        return;
    }
    snprintf(out, cap, "%02X:%02X:%02X:%02X:%02X:%02X",
             a->val[5], a->val[4], a->val[3], a->val[2], a->val[1], a->val[0]);
}

static bool parse_ble_addr(const char *s, ble_addr_t *out)
{
    if (!s || strlen(s) != 17u) {
        return false;
    }
    for (int i = 0; i < 6; i++) {
        uint8_t hi = 0u;
        uint8_t lo = 0u;
        size_t off = (size_t)i * 3u;
        if (!hex_nibble(s[off], &hi) || !hex_nibble(s[off + 1u], &lo)) {
            return false;
        }
        if (i < 5 && s[off + 2u] != ':') {
            return false;
        }
        out->val[5 - i] = (uint8_t)((hi << 4u) | lo);
    }
    return true;
}

static bool parse_uuid_str(const char *s, ble_uuid_any_t *out)
{
    if (!s || !out) {
        return false;
    }
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
    }
    size_t len = strlen(s);
    if (len == 4u) {
        uint8_t b[2];
        if (!parse_hex_bytes_be(s, 2u, b)) {
            return false;
        }
        out->u.type = BLE_UUID_TYPE_16;
        out->u16.value = ((uint16_t)b[0] << 8u) | (uint16_t)b[1];
        return true;
    }
    if (len == 8u) {
        uint8_t b[4];
        if (!parse_hex_bytes_be(s, 4u, b)) {
            return false;
        }
        out->u.type = BLE_UUID_TYPE_32;
        out->u32.value = ((uint32_t)b[0] << 24u) | ((uint32_t)b[1] << 16u) |
                         ((uint32_t)b[2] << 8u) | (uint32_t)b[3];
        return true;
    }
    if (len == 36u && s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-') {
        char hex32[33];
        size_t p = 0u;
        for (size_t i = 0u; i < 36u; i++) {
            if (s[i] != '-') {
                hex32[p++] = s[i];
            }
        }
        hex32[32] = '\0';
        uint8_t be[16];
        if (p != 32u || !parse_hex_bytes_be(hex32, 16u, be)) {
            return false;
        }
        out->u.type = BLE_UUID_TYPE_128;
        for (size_t i = 0u; i < 16u; i++) {
            out->u128.value[i] = be[15u - i];
        }
        return true;
    }
    return false;
}

static size_t ring_push(uint8_t *buf, size_t cap, size_t head, size_t *len,
                        const uint8_t *in, size_t n)
{
    if (*len + n > cap) {
        return 0u;
    }
    size_t tail = (head + *len) % cap;
    for (size_t i = 0u; i < n; i++) {
        buf[(tail + i) % cap] = in[i];
    }
    *len += n;
    return n;
}

static size_t ring_peek(const uint8_t *buf, size_t cap, size_t head, size_t len,
                        uint8_t *out, size_t want)
{
    size_t take = (len < want) ? len : want;
    for (size_t i = 0u; i < take; i++) {
        out[i] = buf[(head + i) % cap];
    }
    return take;
}

static void ring_consume(size_t cap, size_t *head, size_t *len, size_t n)
{
    if (n > *len) {
        n = *len;
    }
    *head = (*head + n) % cap;
    *len -= n;
}

static void emit_cli_state_event(bool connected, const char *addr)
{
    if (!s_ctx || !s_host || !s_host->emit_event || !s_abil) {
        return;
    }
    uint8_t ev[64];
    size_t pos = 0u;
    const char *as = addr ? addr : "";
    size_t alen = strlen(as);
    if (alen > 24u) {
        alen = 24u;
    }
    ev[pos++] = 0x82u; /* CBOR 2-item array */
    ev[pos++] = connected ? 0xf5u : 0xf4u;
    if (alen < 24u) {
        ev[pos++] = (uint8_t)(0x60u | alen);
    } else {
        ev[pos++] = 0x78u;
        ev[pos++] = (uint8_t)alen;
    }
    memcpy(ev + pos, as, alen);
    pos += alen;
    uint64_t ts = s_host->now_us ? s_host->now_us() : 0ull;
    (void)s_host->emit_event(s_ctx, s_abil, CNET_SESSION_ALL, 0u, 1u, ev, pos, ts);
}

/* ---------------- GATT Server service definition ---------------- */

static int gatt_srv_access_cb(uint16_t conn_handle, uint16_t attr_handle,
                              struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)attr_handle;
    (void)arg;
    if (ctxt->op == BLE_GATT_ACCESS_OP_WRITE_CHR) {
        uint16_t pkt_len = OS_MBUF_PKTLEN(ctxt->om);
        if (pkt_len == 0u) {
            return 0;
        }
        if (pkt_len > CNET_BLE_MAX_CHUNK) {
            return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
        }
        uint8_t tmp[CNET_BLE_MAX_CHUNK];
        int rc = ble_hs_mbuf_to_flat(ctxt->om, tmp, sizeof(tmp), NULL);
        if (rc != 0) {
            return BLE_ATT_ERR_UNLIKELY;
        }
        ble_lock();
        bool ok = (!s_stopping && s_srv_conn_handle == conn_handle && s_srv_up &&
                   ring_push(s_srv_rx_buf, BLE_SRV_RX_CAP, s_srv_rx_head, &s_srv_rx_len,
                             tmp, pkt_len) == pkt_len);
        TaskHandle_t task = s_io_task;
        ble_unlock();
        if (!ok) {
            return BLE_ATT_ERR_INSUFFICIENT_RES;
        }
        if (task) {
            xTaskNotifyGive(task);
        }
        return 0;
    }
    if (ctxt->op == BLE_GATT_ACCESS_OP_READ_CHR) {
        return 0;
    }
    return BLE_ATT_ERR_UNLIKELY;
}

static const ble_uuid128_t s_cnet_svc_uuid = BLE_UUID128_INIT(CNET_BLE_SVC_UUID128_BYTES);
static const ble_uuid128_t s_cnet_rx_uuid  = BLE_UUID128_INIT(CNET_BLE_RX_UUID128_BYTES);
static const ble_uuid128_t s_cnet_tx_uuid  = BLE_UUID128_INIT(CNET_BLE_TX_UUID128_BYTES);

static const struct ble_gatt_svc_def s_gatt_svcs[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &s_cnet_svc_uuid.u,
        .characteristics = (struct ble_gatt_chr_def[]){
            {
                .uuid = &s_cnet_rx_uuid.u,
                .access_cb = gatt_srv_access_cb,
                .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP,
            },
            {
                .uuid = &s_cnet_tx_uuid.u,
                .access_cb = gatt_srv_access_cb,
                .val_handle = &s_tx_val_handle,
                .flags = BLE_GATT_CHR_F_NOTIFY | BLE_GATT_CHR_F_READ,
            },
            {0},
        },
    },
    {0},
};

static int ble_srv_gap_event(struct ble_gap_event *event, void *arg);

static void ble_start_adv(void)
{
    if (!s_hs_synced || !s_want_adv || s_stopping) {
        return;
    }
    ble_lock();
    bool already_conn = (s_srv_conn_handle != BLE_HS_CONN_HANDLE_NONE);
    ble_unlock();
    if (already_conn || ble_gap_adv_active()) {
        return;
    }

    struct ble_hs_adv_fields adv;
    memset(&adv, 0, sizeof(adv));
    adv.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    adv.uuids128 = &s_cnet_svc_uuid;
    adv.num_uuids128 = 1u;
    adv.uuids128_is_complete = 1u;
    int rc = ble_gap_adv_set_fields(&adv);
    if (rc != 0) {
        ESP_LOGW(TAG, "adv_set_fields failed rc=%d", rc);
        return;
    }

    struct ble_hs_adv_fields rsp;
    memset(&rsp, 0, sizeof(rsp));
    uint8_t mfg[2 + CNET_NODE_ID_LEN];
    mfg[0] = (uint8_t)(CNET_BLE_MFG_COMPANY_ID & 0xFFu);
    mfg[1] = (uint8_t)((CNET_BLE_MFG_COMPANY_ID >> 8u) & 0xFFu);
    if (s_has_node_id) {
        memcpy(mfg + 2u, s_node_id, CNET_NODE_ID_LEN);
    } else {
        memset(mfg + 2u, 0, CNET_NODE_ID_LEN);
    }
    rsp.mfg_data = mfg;
    rsp.mfg_data_len = sizeof(mfg);

    size_t nlen = strlen(s_node_name);
    size_t max_name = 17u; /* 12 (mfg) + 2 (AD hdr) + 17 = 31 bytes */
    rsp.name = (const uint8_t *)s_node_name;
    rsp.name_len = (uint8_t)((nlen > max_name) ? max_name : nlen);
    rsp.name_is_complete = (nlen <= max_name) ? 1u : 0u;
    rc = ble_gap_adv_rsp_set_fields(&rsp);
    if (rc != 0) {
        ESP_LOGW(TAG, "adv_rsp_set_fields failed rc=%d", rc);
    }

    struct ble_gap_adv_params ap;
    memset(&ap, 0, sizeof(ap));
    ap.conn_mode = BLE_GAP_CONN_MODE_UND;
    ap.disc_mode = BLE_GAP_DISC_MODE_GEN;
    rc = ble_gap_adv_start(s_own_addr_type, NULL, BLE_HS_FOREVER, &ap, ble_srv_gap_event, NULL);
    if (rc != 0 && rc != BLE_HS_EALREADY) {
        ESP_LOGW(TAG, "adv_start failed rc=%d", rc);
    } else {
        ESP_LOGI(TAG, "advertising CNET GATT service as '%s'", s_node_name);
    }
}

static int ble_srv_gap_event(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status != 0) {
            ESP_LOGW(TAG, "peripheral connect failed status=%d", event->connect.status);
            ble_start_adv();
            return 0;
        }
        ble_lock();
        if (s_srv_conn_handle != BLE_HS_CONN_HANDLE_NONE) {
            ble_unlock();
            (void)ble_gap_terminate(event->connect.conn_handle, BLE_ERR_CONN_LIMIT);
            return 0;
        }
        s_srv_conn_handle = event->connect.conn_handle;
        s_srv_mtu = 23u;
        s_srv_up = false;
        s_srv_tx_head = 0u;
        s_srv_tx_len = 0u;
        s_srv_rx_head = 0u;
        s_srv_rx_len = 0u;
        s_srv_gen++;
        ble_unlock();
        ESP_LOGI(TAG, "BLE peer connected (handle=%u), awaiting subscribe",
                 (unsigned)event->connect.conn_handle);
        return 0;

    case BLE_GAP_EVENT_MTU:
        ble_lock();
        if (event->mtu.conn_handle == s_srv_conn_handle) {
            s_srv_mtu = event->mtu.value;
            ESP_LOGI(TAG, "BLE ATT MTU updated to %u", (unsigned)s_srv_mtu);
        }
        ble_unlock();
        return 0;

    case BLE_GAP_EVENT_SUBSCRIBE: {
        bool call_up = false;
        bool call_down = false;
        ble_lock();
        if (event->subscribe.conn_handle == s_srv_conn_handle &&
            event->subscribe.attr_handle == s_tx_val_handle) {
            if (event->subscribe.cur_notify && !s_srv_up) {
                s_srv_up = true;
                call_up = true;
            } else if (!event->subscribe.cur_notify && s_srv_up) {
                s_srv_up = false;
                call_down = true;
            }
        }
        ble_unlock();

        if (call_up && s_host && s_link) {
            struct ble_gap_conn_desc desc;
            cnet_addr raddr;
            memset(&raddr, 0, sizeof(raddr));
            raddr.kind = CNET_BLE_ADDR_KIND;
            raddr.len = 6u;
            if (ble_gap_conn_find(event->subscribe.conn_handle, &desc) == 0) {
                memcpy(raddr.bytes, desc.peer_ota_addr.val, 6u);
            }
            if (s_host->link_conn_up(s_link, &s_srv_conn_token, false, &raddr) != CNET_OK) {
                (void)ble_gap_terminate(event->subscribe.conn_handle, BLE_ERR_REM_USER_CONN_TERM);
            } else {
                ESP_LOGI(TAG, "BLE CNET link up");
            }
        } else if (call_down && s_host && s_link) {
            s_host->link_conn_down(s_link, &s_srv_conn_token, CNET_E_PEERLOST);
        }
        return 0;
    }

    case BLE_GAP_EVENT_DISCONNECT: {
        bool was_up = false;
        ble_lock();
        if (event->disconnect.conn.conn_handle == s_srv_conn_handle) {
            was_up = s_srv_up;
            s_srv_up = false;
            s_srv_conn_handle = BLE_HS_CONN_HANDLE_NONE;
            s_srv_tx_head = 0u;
            s_srv_tx_len = 0u;
            s_srv_rx_head = 0u;
            s_srv_rx_len = 0u;
            s_srv_gen++;
        }
        ble_unlock();
        if (was_up && s_host && s_link) {
            s_host->link_conn_down(s_link, &s_srv_conn_token, CNET_E_PEERLOST);
        }
        ESP_LOGI(TAG, "BLE peripheral link disconnected reason=%d", event->disconnect.reason);
        ble_start_adv();
        return 0;
    }

    case BLE_GAP_EVENT_ADV_COMPLETE:
        ble_start_adv();
        return 0;

    default:
        return 0;
    }
}

/* ---------------- GATT Server IO task (RX push + TX notify pump) ---------------- */

static void ble_io_task_fn(void *arg)
{
    (void)arg;
    uint8_t rx_tmp[CNET_BLK_SIZE];
    uint8_t tx_tmp[CNET_BLE_MAX_CHUNK];

    while (!s_stopping) {
        bool busy = false;
        bool did_work = false;

        /* Drain incoming GATT Write bytes to CNET core */
        size_t rx_take = 0u;
        uint32_t gen_snap = 0u;
        ble_lock();
        if (s_srv_up && s_link && s_srv_rx_len > 0u) {
            rx_take = ring_peek(s_srv_rx_buf, BLE_SRV_RX_CAP, s_srv_rx_head, s_srv_rx_len,
                                rx_tmp, sizeof(rx_tmp));
            gen_snap = s_srv_gen;
        }
        ble_unlock();

        if (rx_take > 0u && s_host && s_link) {
            cnet_status rxst = s_host->link_rx(s_link, &s_srv_conn_token, rx_tmp, rx_take);
            if (rxst == CNET_OK) {
                ble_lock();
                if (s_srv_gen == gen_snap) {
                    ring_consume(BLE_SRV_RX_CAP, &s_srv_rx_head, &s_srv_rx_len, rx_take);
                }
                ble_unlock();
                did_work = true;
            } else if (rxst == CNET_E_BUSY) {
                busy = true;
            }
        }

        /* Drain outgoing TX ring via GATT Notify chunks */
        size_t tx_take = 0u;
        uint16_t conn_h = BLE_HS_CONN_HANDLE_NONE;
        ble_lock();
        if (s_srv_up && s_srv_conn_handle != BLE_HS_CONN_HANDLE_NONE && s_srv_tx_len > 0u) {
            size_t att_max = (s_srv_mtu > 3u) ? (size_t)(s_srv_mtu - 3u) : 20u;
            if (att_max > sizeof(tx_tmp)) {
                att_max = sizeof(tx_tmp);
            }
            tx_take = ring_peek(s_srv_tx_buf, BLE_SRV_TX_CAP, s_srv_tx_head, s_srv_tx_len,
                                tx_tmp, att_max);
            conn_h = s_srv_conn_handle;
            gen_snap = s_srv_gen;
        }
        ble_unlock();

        if (tx_take > 0u && conn_h != BLE_HS_CONN_HANDLE_NONE) {
            struct os_mbuf *om = ble_hs_mbuf_from_flat(tx_tmp, (uint16_t)tx_take);
            if (!om) {
                busy = true;
            } else {
                int nrc = ble_gatts_notify_custom(conn_h, s_tx_val_handle, om);
                if (nrc == 0) {
                    ble_lock();
                    if (s_srv_gen == gen_snap) {
                        ring_consume(BLE_SRV_TX_CAP, &s_srv_tx_head, &s_srv_tx_len, tx_take);
                    }
                    ble_unlock();
                    did_work = true;
                } else if (nrc == BLE_HS_ENOMEM || nrc == BLE_HS_EAGAIN) {
                    busy = true;
                } else {
                    ble_lock();
                    if (s_srv_gen == gen_snap) {
                        s_srv_tx_head = 0u;
                        s_srv_tx_len = 0u;
                    }
                    ble_unlock();
                }
            }
        }

        if (busy) {
            vTaskDelay(pdMS_TO_TICKS(5));
        } else if (!did_work) {
            (void)ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(50));
        }
    }
    s_io_running = false;
    vTaskDelete(NULL);
}

/* ---------------- NimBLE host sync & reset ---------------- */

static void ble_on_reset(int reason)
{
    ESP_LOGW(TAG, "NimBLE host reset reason=%d", reason);
}

static void ble_on_sync(void)
{
    int rc = ble_hs_id_infer_auto(0, &s_own_addr_type);
    if (rc != 0) {
        ESP_LOGE(TAG, "ble_hs_id_infer_auto failed rc=%d", rc);
        return;
    }
    s_hs_synced = true;
    ble_start_adv();
}

static void nimble_host_task(void *param)
{
    (void)param;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

cnet_status ble_nimble_esp_start(cnet_ctx *ctx, const cnet_host *host, cnet_link *link,
                                 cnet_abil_h *abil)
{
    if (!ctx || !host) {
        return CNET_E_INVAL;
    }
    s_ctx = ctx;
    s_host = host;
    s_link = link;
    s_abil = abil;

    const char *nname = host->cfg_get(ctx, "node.name");
    if (nname && nname[0] != '\0') {
        snprintf(s_node_name, sizeof(s_node_name), "%s", nname);
    }
    const char *nid = host->cfg_get(ctx, "node.id");
    if (nid && strlen(nid) == CNET_NODE_ID_LEN * 2u &&
        parse_hex_bytes_be(nid, CNET_NODE_ID_LEN, s_node_id)) {
        s_has_node_id = true;
    }

    if (s_nimble_started) {
        return CNET_OK;
    }

    if (!s_ble_mtx) {
        s_ble_mtx = xSemaphoreCreateMutex();
    }
    if (!s_cli_op_mtx) {
        s_cli_op_mtx = xSemaphoreCreateMutex();
    }
    if (!s_cli_done_sem) {
        s_cli_done_sem = xSemaphoreCreateBinary();
    }
    if (!s_ble_mtx || !s_cli_op_mtx || !s_cli_done_sem) {
        return CNET_E_NOMEM;
    }

    esp_err_t nvs = nvs_flash_init();
    if (nvs == ESP_ERR_NVS_NO_FREE_PAGES || nvs == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        (void)nvs_flash_erase();
        (void)nvs_flash_init();
    }

    esp_err_t nret = nimble_port_init();
    if (nret != ESP_OK) {
        ESP_LOGE(TAG, "nimble_port_init failed: %s", esp_err_to_name(nret));
        return CNET_E_IO;
    }

    ble_hs_cfg.reset_cb = ble_on_reset;
    ble_hs_cfg.sync_cb = ble_on_sync;
    ble_hs_cfg.store_status_cb = ble_store_util_status_rr;

    ble_svc_gap_init();
    ble_svc_gatt_init();
    int rc = ble_gatts_count_cfg(s_gatt_svcs);
    if (rc == 0) {
        rc = ble_gatts_add_svcs(s_gatt_svcs);
    }
    if (rc != 0) {
        ESP_LOGE(TAG, "GATT server add failed rc=%d", rc);
        return CNET_E_IO;
    }
    (void)ble_svc_gap_device_name_set(s_node_name);
    (void)ble_att_set_preferred_mtu((uint16_t)(CNET_BLE_MAX_CHUNK + 3u));
    ble_store_config_init();

    s_stopping = false;
    s_io_running = true;
    if (xTaskCreate(ble_io_task_fn, "cnet_ble_io", 3584, NULL, 5, &s_io_task) != pdPASS) {
        s_io_running = false;
        s_io_task = NULL;
        return CNET_E_NOMEM;
    }

    s_nimble_started = true;
    nimble_port_freertos_init(nimble_host_task);
    return CNET_OK;
}

void ble_nimble_esp_stop(void)
{
    s_stopping = true;
    s_want_adv = false;
    if (s_io_task) {
        xTaskNotifyGive(s_io_task);
    }
    for (int i = 0; i < 50 && s_io_running; i++) {
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    s_io_task = NULL;
    if (s_nimble_started) {
        (void)ble_gap_adv_stop();
        (void)nimble_port_stop();
        (void)nimble_port_deinit();
        s_nimble_started = false;
        s_hs_synced = false;
    }
}

void ble_nimble_on_peer_lost(uint16_t session)
{
    ble_lock();
    uint16_t ch = BLE_HS_CONN_HANDLE_NONE;
    if (s_cli_connected && s_cli_owner_session == session) {
        ch = s_cli_conn_handle;
        s_cli_owner_session = 0xFFFFu;
    }
    ble_unlock();
    if (ch != BLE_HS_CONN_HANDLE_NONE) {
        (void)ble_gap_terminate(ch, BLE_ERR_REM_USER_CONN_TERM);
    }
}

/* ---------------- CNET cnet_link_ops ---------------- */

cnet_status ble_nimble_link_open(cnet_link *l, void *user)
{
    (void)l;
    (void)user;
    s_want_adv = true;
    ble_start_adv();
    return CNET_OK;
}

void ble_nimble_link_close(cnet_link *l, void *user)
{
    (void)l;
    (void)user;
    s_want_adv = false;
    if (s_hs_synced) {
        (void)ble_gap_adv_stop();
    }
    ble_lock();
    uint16_t ch = s_srv_conn_handle;
    ble_unlock();
    if (ch != BLE_HS_CONN_HANDLE_NONE) {
        (void)ble_gap_terminate(ch, BLE_ERR_REM_USER_CONN_TERM);
    }
}

cnet_status ble_nimble_link_connect(cnet_link *l, void *user, const cnet_addr *peer)
{
    (void)l;
    (void)user;
    (void)peer;
    return CNET_E_UNSUPPORTED;
}

size_t ble_nimble_link_writable(void *conn)
{
    (void)conn;
    size_t avail = 0u;
    ble_lock();
    if (!s_stopping && s_srv_up && s_srv_conn_handle != BLE_HS_CONN_HANDLE_NONE &&
        s_srv_tx_len < BLE_SRV_TX_CAP) {
        avail = BLE_SRV_TX_CAP - s_srv_tx_len;
    }
    ble_unlock();
    return avail;
}

cnet_status ble_nimble_link_send(void *conn, const uint8_t *data, size_t n)
{
    (void)conn;
    if (!data && n > 0u) {
        return CNET_E_INVAL;
    }
    if (n == 0u) {
        return CNET_OK;
    }
    if (n > BLE_SRV_TX_CAP) {
        return CNET_E_OVERFLOW;
    }
    ble_lock();
    if (s_stopping || !s_srv_up || s_srv_conn_handle == BLE_HS_CONN_HANDLE_NONE) {
        ble_unlock();
        return CNET_E_PEERLOST;
    }
    if (ring_push(s_srv_tx_buf, BLE_SRV_TX_CAP, s_srv_tx_head, &s_srv_tx_len, data, n) != n) {
        ble_unlock();
        return CNET_E_BUSY;
    }
    TaskHandle_t task = s_io_task;
    ble_unlock();
    if (task) {
        xTaskNotifyGive(task);
    }
    return CNET_OK;
}

void ble_nimble_link_disconnect(void *conn)
{
    (void)conn;
    ble_lock();
    uint16_t ch = s_srv_conn_handle;
    s_srv_up = false;
    s_srv_tx_head = 0u;
    s_srv_tx_len = 0u;
    ble_unlock();
    if (ch != BLE_HS_CONN_HANDLE_NONE) {
        (void)ble_gap_terminate(ch, BLE_ERR_REM_USER_CONN_TERM);
    }
}

uint16_t ble_nimble_link_max_chunk(void *conn)
{
    (void)conn;
    return 0u;
}

/* ---------------- GATT Client (cnet.bluetooth ability) ---------------- */

static int ble_cli_scan_cb(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    switch (event->type) {
    case BLE_GAP_EVENT_DISC: {
        struct ble_hs_adv_fields fields;
        char name_buf[33] = "";
        if (ble_hs_adv_parse_fields(&fields, event->disc.data, event->disc.length_data) == 0 &&
            fields.name && fields.name_len > 0u) {
            size_t cl = fields.name_len;
            if (cl >= sizeof(name_buf)) {
                cl = sizeof(name_buf) - 1u;
            }
            memcpy(name_buf, fields.name, cl);
            name_buf[cl] = '\0';
        }
        int8_t rssi = event->disc.rssi;
        ble_lock();
        if (s_scan_active) {
            size_t match_idx = BLE_SCAN_MAX_RECS;
            size_t free_idx = BLE_SCAN_MAX_RECS;
            size_t worst_idx = 0u;
            for (size_t i = 0u; i < BLE_SCAN_MAX_RECS; i++) {
                if (!s_scan_recs[i].used) {
                    if (free_idx == BLE_SCAN_MAX_RECS) {
                        free_idx = i;
                    }
                    continue;
                }
                if (memcmp(s_scan_recs[i].addr.val, event->disc.addr.val, 6u) == 0) {
                    match_idx = i;
                    break;
                }
                bool wi_named = (s_scan_recs[worst_idx].name[0] != '\0');
                bool cur_named = (s_scan_recs[i].name[0] != '\0');
                if ((wi_named && !cur_named) ||
                    (wi_named == cur_named && s_scan_recs[i].rssi < s_scan_recs[worst_idx].rssi)) {
                    worst_idx = i;
                }
            }
            if (match_idx < BLE_SCAN_MAX_RECS) {
                ble_scan_rec *r = &s_scan_recs[match_idx];
                if (rssi > r->rssi) {
                    r->rssi = rssi;
                }
                if (r->name[0] == '\0' && name_buf[0] != '\0') {
                    snprintf(r->name, sizeof(r->name), "%s", name_buf);
                }
                r->addr = event->disc.addr;
            } else if (free_idx < BLE_SCAN_MAX_RECS) {
                ble_scan_rec *r = &s_scan_recs[free_idx];
                r->used = true;
                r->addr = event->disc.addr;
                r->rssi = rssi;
                snprintf(r->name, sizeof(r->name), "%s", name_buf);
            } else {
                ble_scan_rec *w = &s_scan_recs[worst_idx];
                bool w_named = (w->name[0] != '\0');
                bool n_named = (name_buf[0] != '\0');
                if ((!w_named && n_named) || (w_named == n_named && rssi > w->rssi)) {
                    w->addr = event->disc.addr;
                    w->rssi = rssi;
                    snprintf(w->name, sizeof(w->name), "%s", name_buf);
                }
            }
        }
        ble_unlock();
        return 0;
    }

    case BLE_GAP_EVENT_DISC_COMPLETE:
        ble_lock();
        s_scan_active = false;
        ble_unlock();
        if (s_cli_done_sem) {
            xSemaphoreGive(s_cli_done_sem);
        }
        return 0;

    default:
        return 0;
    }
}

static int on_disc_chr_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                          const struct ble_gatt_chr *chr, void *arg);

static void start_next_svc_chr_disc(uint16_t conn_handle)
{
    uint16_t start_h = 0u;
    uint16_t end_h = 0u;
    ble_lock();
    bool abort_disc = !s_cli_connected || (s_cli_conn_handle != conn_handle);
    bool done_disc = (s_cli_disc_svc_idx >= s_cli_n_svcs);
    if (!abort_disc && !done_disc) {
        start_h = s_cli_svcs[s_cli_disc_svc_idx].start_handle;
        end_h = s_cli_svcs[s_cli_disc_svc_idx].end_handle;
    } else {
        s_cli_wait_status = abort_disc ? BLE_HS_ENOTCONN : 0;
    }
    ble_unlock();
    if (abort_disc || done_disc) {
        if (s_cli_done_sem) {
            xSemaphoreGive(s_cli_done_sem);
        }
        return;
    }
    int rc = ble_gattc_disc_all_chrs(conn_handle, start_h, end_h, on_disc_chr_cb, NULL);
    if (rc != 0) {
        ble_lock();
        s_cli_wait_status = rc;
        ble_unlock();
        if (s_cli_done_sem) {
            xSemaphoreGive(s_cli_done_sem);
        }
    }
}

static int on_disc_chr_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                          const struct ble_gatt_chr *chr, void *arg)
{
    (void)arg;
    if (error->status == 0 && chr != NULL) {
        ble_lock();
        if (s_cli_n_chrs < BLE_CLI_MAX_CHRS && s_cli_disc_svc_idx < s_cli_n_svcs) {
            cli_chr_rec *rec = &s_cli_chrs[s_cli_n_chrs++];
            ble_uuid_copy(&rec->svc_uuid, &s_cli_svcs[s_cli_disc_svc_idx].uuid.u);
            ble_uuid_copy(&rec->chr_uuid, &chr->uuid.u);
            rec->val_handle = chr->val_handle;
            rec->props = chr->properties;
        }
        ble_unlock();
        return 0;
    }
    ble_lock();
    s_cli_disc_svc_idx++;
    ble_unlock();
    start_next_svc_chr_disc(conn_handle);
    return 0;
}

static int on_disc_svc_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                          const struct ble_gatt_svc *service, void *arg)
{
    (void)arg;
    if (error->status == 0 && service != NULL) {
        ble_lock();
        if (s_cli_n_svcs < BLE_CLI_MAX_SVCS) {
            cli_svc_rec *sv = &s_cli_svcs[s_cli_n_svcs++];
            sv->start_handle = service->start_handle;
            sv->end_handle = service->end_handle;
            ble_uuid_copy(&sv->uuid, &service->uuid.u);
        }
        ble_unlock();
        return 0;
    }
    if (error->status != BLE_HS_EDONE) {
        ble_lock();
        s_cli_wait_status = error->status;
        ble_unlock();
        if (s_cli_done_sem) {
            xSemaphoreGive(s_cli_done_sem);
        }
        return 0;
    }
    ble_lock();
    s_cli_disc_svc_idx = 0u;
    ble_unlock();
    start_next_svc_chr_disc(conn_handle);
    return 0;
}

static int ble_cli_gap_event(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status != 0) {
            ble_lock();
            s_cli_connecting = false;
            s_cli_connected = false;
            s_cli_conn_handle = BLE_HS_CONN_HANDLE_NONE;
            s_cli_addr_str[0] = '\0';
            s_cli_wait_status = event->connect.status;
            ble_unlock();
            if (s_cli_done_sem) {
                xSemaphoreGive(s_cli_done_sem);
            }
            return 0;
        }
        ble_lock();
        s_cli_connecting = false;
        s_cli_connected = true;
        s_cli_conn_handle = event->connect.conn_handle;
        s_cli_n_svcs = 0u;
        s_cli_n_chrs = 0u;
        ble_unlock();

        int rc = ble_gattc_disc_all_svcs(event->connect.conn_handle, on_disc_svc_cb, NULL);
        if (rc != 0) {
            s_cli_wait_status = rc;
            if (s_cli_done_sem) {
                xSemaphoreGive(s_cli_done_sem);
            }
        }
        return 0;

    case BLE_GAP_EVENT_DISCONNECT: {
        char prev_addr[18] = "";
        bool was_conn = false;
        bool mine = false;
        ble_lock();
        if (event->disconnect.conn.conn_handle == s_cli_conn_handle) {
            mine = true;
            was_conn = s_cli_connected;
            s_cli_connected = false;
            s_cli_connecting = false;
            s_cli_conn_handle = BLE_HS_CONN_HANDLE_NONE;
            s_cli_owner_session = 0xFFFFu;
            s_cli_n_svcs = 0u;
            s_cli_n_chrs = 0u;
            snprintf(prev_addr, sizeof(prev_addr), "%s", s_cli_addr_str);
            s_cli_addr_str[0] = '\0';
        }
        ble_unlock();
        if (was_conn) {
            emit_cli_state_event(false, prev_addr);
        }
        if (mine) {
            s_cli_wait_status = BLE_HS_ENOTCONN;
            if (s_cli_done_sem) {
                xSemaphoreGive(s_cli_done_sem);
            }
        }
        return 0;
    }

    default:
        return 0;
    }
}

static int on_gatt_read_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                           struct ble_gatt_attr *attr, void *arg)
{
    (void)conn_handle;
    (void)arg;
    s_cli_op_rc = error->status;
    s_cli_rw_len = 0u;
    s_cli_rw_truncated = false;
    if (error->status == 0 && attr && attr->om) {
        uint16_t len = OS_MBUF_PKTLEN(attr->om);
        if (len > sizeof(s_cli_rw_buf)) {
            s_cli_rw_truncated = true;
            s_cli_rw_len = 0u;
        } else {
            if (len > 0u) {
                (void)ble_hs_mbuf_to_flat(attr->om, s_cli_rw_buf, len, NULL);
            }
            s_cli_rw_len = len;
        }
    }
    s_cli_op_done = true;
    if (s_cli_done_sem) {
        xSemaphoreGive(s_cli_done_sem);
    }
    return 0;
}

static int on_gatt_write_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                            struct ble_gatt_attr *attr, void *arg)
{
    (void)conn_handle;
    (void)attr;
    (void)arg;
    s_cli_op_rc = error->status;
    s_cli_op_done = true;
    if (s_cli_done_sem) {
        xSemaphoreGive(s_cli_done_sem);
    }
    return 0;
}

static bool lookup_cli_chr(const ble_uuid_any_t *svc, const ble_uuid_any_t *chr,
                           uint16_t *handle_out, uint8_t *props_out)
{
    ble_lock();
    for (size_t i = 0u; i < s_cli_n_chrs; i++) {
        if (ble_uuid_cmp(&s_cli_chrs[i].svc_uuid.u, &svc->u) == 0 &&
            ble_uuid_cmp(&s_cli_chrs[i].chr_uuid.u, &chr->u) == 0) {
            *handle_out = s_cli_chrs[i].val_handle;
            *props_out = s_cli_chrs[i].props;
            ble_unlock();
            return true;
        }
    }
    ble_unlock();
    return false;
}

cnet_status ble_ability_scan(cnet_ctx *ctx, void *user, const cnet_call *call,
                             cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    if (!s_hs_synced || !s_cli_op_mtx || !s_cli_done_sem) {
        return CNET_E_STATE;
    }
    uint16_t dur_ms = 1500u;
    if (cnet_arg_u16_opt(args, &dur_ms) != CNET_OK) {
        return CNET_E_ARGS;
    }
    if (dur_ms < 100u) {
        dur_ms = 100u;
    }
    uint32_t max_ms = 10000u;
    if (call && call->op_timeout_ms > 500u && call->op_timeout_ms - 400u < max_ms) {
        max_ms = call->op_timeout_ms - 400u;
    }
    if ((uint32_t)dur_ms > max_ms) {
        dur_ms = (uint16_t)max_ms;
    }

    if (xSemaphoreTake(s_cli_op_mtx, 0) != pdTRUE) {
        return CNET_E_BUSY;
    }

    (void)xSemaphoreTake(s_cli_done_sem, 0);
    ble_lock();
    s_scan_active = true;
    memset(s_scan_recs, 0, sizeof(s_scan_recs));
    ble_unlock();

    struct ble_gap_disc_params dp;
    memset(&dp, 0, sizeof(dp));
    dp.filter_duplicates = 1u;
    dp.passive = 0u;
    dp.itvl = 0x30u;
    dp.window = 0x20u;

    int rc = ble_gap_disc(s_own_addr_type, (int32_t)dur_ms, &dp, ble_cli_scan_cb, NULL);
    if (rc != 0) {
        ble_lock();
        s_scan_active = false;
        ble_unlock();
        xSemaphoreGive(s_cli_op_mtx);
        return (rc == BLE_HS_EBUSY) ? CNET_E_BUSY : CNET_E_IO;
    }

    (void)xSemaphoreTake(s_cli_done_sem, pdMS_TO_TICKS(dur_ms + 500u));
    (void)ble_gap_disc_cancel();

    ble_scan_rec recs[BLE_SCAN_MAX_RECS];
    size_t n_recs = 0u;
    ble_lock();
    s_scan_active = false;
    for (size_t i = 0u; i < BLE_SCAN_MAX_RECS; i++) {
        if (s_scan_recs[i].used) {
            recs[n_recs++] = s_scan_recs[i];
        }
    }
    ble_unlock();

    xSemaphoreGive(s_cli_op_mtx);

    if (n_recs == 0u) {
        return CNET_E_NOENT;
    }

    /* Named first, then strongest RSSI first. */
    for (size_t i = 0u; i + 1u < n_recs; i++) {
        for (size_t j = i + 1u; j < n_recs; j++) {
            bool ni = (recs[i].name[0] != '\0');
            bool nj = (recs[j].name[0] != '\0');
            if ((!ni && nj) || (ni == nj && recs[j].rssi > recs[i].rssi)) {
                ble_scan_rec tmp = recs[i];
                recs[i] = recs[j];
                recs[j] = tmp;
            }
        }
    }

    ble_lock();
    s_has_last_scan = true;
    s_last_scan_addr = recs[0].addr;
    ble_unlock();

    size_t budget = cnet_reply_space(reply);
    size_t used = 0u;
    size_t emitted = 0u;
    for (size_t i = 0u; i < n_recs; i++) {
        char addr_str[18];
        fmt_ble_addr(&recs[i].addr, addr_str, sizeof(addr_str));
        size_t alen = strlen(addr_str);
        size_t nlen = strlen(recs[i].name);
        size_t need = (alen + 1u) + 2u + (nlen + ((nlen < 24u) ? 1u : 2u)) + 1u;
        if (emitted > 0u && used + need > budget) {
            break;
        }
        if (cnet_reply_str(reply, addr_str, alen) != CNET_OK ||
            cnet_reply_i32(reply, (int32_t)recs[i].rssi) != CNET_OK ||
            cnet_reply_str(reply, recs[i].name, nlen) != CNET_OK ||
            cnet_reply_u8(reply, recs[i].addr.type) != CNET_OK) {
            return (emitted > 0u) ? CNET_OK : CNET_E_OVERFLOW;
        }
        used += need;
        emitted++;
    }
    return CNET_OK;
}

cnet_status ble_ability_status(cnet_ctx *ctx, void *user, const cnet_call *call,
                               cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    (void)args;

    ble_lock();
    bool conn = s_cli_connected;
    char addr[18];
    snprintf(addr, sizeof(addr), "%s", s_cli_addr_str);
    ble_unlock();

    if (cnet_reply_bool(reply, conn) != CNET_OK ||
        cnet_reply_str(reply, addr, strlen(addr)) != CNET_OK) {
        return CNET_E_OVERFLOW;
    }
    return CNET_OK;
}

cnet_status ble_ability_connect(cnet_ctx *ctx, void *user, const cnet_call *call,
                                cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)reply;
    if (!s_hs_synced || !s_cli_op_mtx || !s_cli_done_sem) {
        return CNET_E_STATE;
    }
    const char *addr_s = NULL;
    size_t addr_len = 0u;
    if (cnet_arg_str(args, &addr_s, &addr_len) != CNET_OK || addr_len != 17u) {
        return CNET_E_ARGS;
    }
    char addr_nul[18];
    memcpy(addr_nul, addr_s, 17u);
    addr_nul[17] = '\0';

    ble_addr_t target;
    memset(&target, 0, sizeof(target));
    if (!parse_ble_addr(addr_nul, &target)) {
        return CNET_E_ARGS;
    }

    uint8_t atype = 0xFFu;
    if (cnet_arg_u8_opt(args, &atype) != CNET_OK) {
        return CNET_E_ARGS;
    }
    ble_lock();
    if (atype != 0xFFu) {
        target.type = atype;
    } else {
        bool found = false;
        for (size_t i = 0u; i < BLE_SCAN_MAX_RECS; i++) {
            if (s_scan_recs[i].used && memcmp(s_scan_recs[i].addr.val, target.val, 6u) == 0) {
                target.type = s_scan_recs[i].addr.type;
                found = true;
                break;
            }
        }
        if (!found) {
            if (s_has_last_scan && memcmp(s_last_scan_addr.val, target.val, 6u) == 0) {
                target.type = s_last_scan_addr.type;
            } else {
                target.type = BLE_ADDR_PUBLIC;
            }
        }
    }
    ble_unlock();

    if (xSemaphoreTake(s_cli_op_mtx, 0) != pdTRUE) {
        return CNET_E_BUSY;
    }

    ble_lock();
    if (s_cli_connected || s_cli_connecting) {
        ble_unlock();
        xSemaphoreGive(s_cli_op_mtx);
        return CNET_E_BUSY;
    }
    s_cli_connecting = true;
    snprintf(s_cli_addr_str, sizeof(s_cli_addr_str), "%s", addr_nul);
    s_cli_wait_status = 0;
    ble_unlock();

    (void)ble_gap_disc_cancel();
    (void)xSemaphoreTake(s_cli_done_sem, 0);

    uint32_t to_ms = 3500u;
    if (call && call->op_timeout_ms > 1200u && call->op_timeout_ms - 1000u < to_ms) {
        to_ms = call->op_timeout_ms - 1000u;
    }

    int rc = ble_gap_connect(s_own_addr_type, &target, (int32_t)to_ms, NULL, ble_cli_gap_event, NULL);
    if (rc != 0) {
        ble_lock();
        s_cli_connecting = false;
        s_cli_addr_str[0] = '\0';
        ble_unlock();
        xSemaphoreGive(s_cli_op_mtx);
        return CNET_E_IO;
    }

    if (xSemaphoreTake(s_cli_done_sem, pdMS_TO_TICKS(to_ms)) != pdTRUE) {
        (void)ble_gap_conn_cancel();
        ble_lock();
        uint16_t ch = s_cli_conn_handle;
        bool was_up = s_cli_connected;
        s_cli_connecting = false;
        s_cli_connected = false;
        char prev_addr[18];
        snprintf(prev_addr, sizeof(prev_addr), "%s", s_cli_addr_str);
        s_cli_addr_str[0] = '\0';
        ble_unlock();
        if (ch != BLE_HS_CONN_HANDLE_NONE) {
            (void)xSemaphoreTake(s_cli_done_sem, 0);
            if (ble_gap_terminate(ch, BLE_ERR_REM_USER_CONN_TERM) == 0) {
                (void)xSemaphoreTake(s_cli_done_sem, pdMS_TO_TICKS(800));
            }
            ble_lock();
            s_cli_conn_handle = BLE_HS_CONN_HANDLE_NONE;
            s_cli_n_svcs = 0u;
            s_cli_n_chrs = 0u;
            ble_unlock();
            if (was_up) {
                emit_cli_state_event(false, prev_addr);
            }
        }
        xSemaphoreGive(s_cli_op_mtx);
        return CNET_E_TIMEOUT;
    }

    ble_lock();
    bool ok = s_cli_connected;
    int wstatus = s_cli_wait_status;
    char conn_addr[18];
    snprintf(conn_addr, sizeof(conn_addr), "%s", s_cli_addr_str);
    ble_unlock();
    xSemaphoreGive(s_cli_op_mtx);

    if (!ok || wstatus != 0) {
        if (ok) {
            (void)ble_ability_disconnect(ctx, user, call, args, reply);
        }
        return (wstatus == BLE_HS_ETIMEOUT) ? CNET_E_TIMEOUT : CNET_E_IO;
    }
    ble_lock();
    s_cli_owner_session = call ? call->session : 0xFFFFu;
    ble_unlock();
    emit_cli_state_event(true, conn_addr);
    return CNET_OK;
}

cnet_status ble_ability_disconnect(cnet_ctx *ctx, void *user, const cnet_call *call,
                                   cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    (void)args;
    (void)reply;
    if (!s_cli_op_mtx || !s_cli_done_sem) {
        return CNET_E_STATE;
    }
    if (xSemaphoreTake(s_cli_op_mtx, 0) != pdTRUE) {
        return CNET_E_BUSY;
    }
    ble_lock();
    uint16_t ch = s_cli_conn_handle;
    bool conn = s_cli_connected;
    ble_unlock();

    if (!conn || ch == BLE_HS_CONN_HANDLE_NONE) {
        xSemaphoreGive(s_cli_op_mtx);
        return CNET_OK;
    }

    (void)xSemaphoreTake(s_cli_done_sem, 0);
    int rc = ble_gap_terminate(ch, BLE_ERR_REM_USER_CONN_TERM);
    if (rc == 0) {
        (void)xSemaphoreTake(s_cli_done_sem, pdMS_TO_TICKS(2000));
    }
    xSemaphoreGive(s_cli_op_mtx);
    return CNET_OK;
}

cnet_status ble_ability_gatt_read(cnet_ctx *ctx, void *user, const cnet_call *call,
                                  cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    if (!s_cli_op_mtx || !s_cli_done_sem) {
        return CNET_E_STATE;
    }
    const char *svc_s = NULL;
    const char *chr_s = NULL;
    size_t svc_len = 0u;
    size_t chr_len = 0u;
    if (cnet_arg_str(args, &svc_s, &svc_len) != CNET_OK || svc_len == 0u || svc_len > 40u ||
        cnet_arg_str(args, &chr_s, &chr_len) != CNET_OK || chr_len == 0u || chr_len > 40u) {
        return CNET_E_ARGS;
    }
    char svc_nul[41];
    char chr_nul[41];
    memcpy(svc_nul, svc_s, svc_len);
    svc_nul[svc_len] = '\0';
    memcpy(chr_nul, chr_s, chr_len);
    chr_nul[chr_len] = '\0';

    ble_uuid_any_t svc_u;
    ble_uuid_any_t chr_u;
    if (!parse_uuid_str(svc_nul, &svc_u) || !parse_uuid_str(chr_nul, &chr_u)) {
        return CNET_E_ARGS;
    }

    if (xSemaphoreTake(s_cli_op_mtx, 0) != pdTRUE) {
        return CNET_E_BUSY;
    }

    ble_lock();
    uint16_t ch = s_cli_conn_handle;
    bool conn = s_cli_connected;
    ble_unlock();
    if (!conn || ch == BLE_HS_CONN_HANDLE_NONE) {
        xSemaphoreGive(s_cli_op_mtx);
        return CNET_E_STATE;
    }

    uint16_t val_h = 0u;
    uint8_t props = 0u;
    if (!lookup_cli_chr(&svc_u, &chr_u, &val_h, &props)) {
        xSemaphoreGive(s_cli_op_mtx);
        return CNET_E_NOENT;
    }

    (void)xSemaphoreTake(s_cli_done_sem, 0);
    s_cli_op_done = false;
    s_cli_op_rc = 0;
    s_cli_rw_len = 0u;

    int rc = ble_gattc_read(ch, val_h, on_gatt_read_cb, NULL);
    if (rc != 0) {
        xSemaphoreGive(s_cli_op_mtx);
        return CNET_E_IO;
    }

    uint32_t to_ms = 2000u;
    if (call && call->op_timeout_ms > 400u && call->op_timeout_ms - 300u < to_ms) {
        to_ms = call->op_timeout_ms - 300u;
    }
    if (xSemaphoreTake(s_cli_done_sem, pdMS_TO_TICKS(to_ms)) != pdTRUE || !s_cli_op_done) {
        xSemaphoreGive(s_cli_op_mtx);
        return CNET_E_TIMEOUT;
    }

    int op_rc = s_cli_op_rc;
    bool trunc = s_cli_rw_truncated;
    uint8_t out[256];
    size_t olen = s_cli_rw_len;
    if (olen > 0u) {
        memcpy(out, s_cli_rw_buf, olen);
    }
    xSemaphoreGive(s_cli_op_mtx);

    if (op_rc != 0) {
        return CNET_E_IO;
    }
    if (trunc) {
        return CNET_E_OVERFLOW;
    }
    return cnet_reply_bytes(reply, out, olen);
}

cnet_status ble_ability_gatt_write(cnet_ctx *ctx, void *user, const cnet_call *call,
                                   cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)reply;
    if (!s_cli_op_mtx || !s_cli_done_sem) {
        return CNET_E_STATE;
    }
    const char *svc_s = NULL;
    const char *chr_s = NULL;
    const uint8_t *val = NULL;
    size_t svc_len = 0u;
    size_t chr_len = 0u;
    size_t val_len = 0u;
    if (cnet_arg_str(args, &svc_s, &svc_len) != CNET_OK || svc_len == 0u || svc_len > 40u ||
        cnet_arg_str(args, &chr_s, &chr_len) != CNET_OK || chr_len == 0u || chr_len > 40u ||
        cnet_arg_bytes(args, &val, &val_len) != CNET_OK || val_len > 256u) {
        return CNET_E_ARGS;
    }
    char svc_nul[41];
    char chr_nul[41];
    memcpy(svc_nul, svc_s, svc_len);
    svc_nul[svc_len] = '\0';
    memcpy(chr_nul, chr_s, chr_len);
    chr_nul[chr_len] = '\0';

    ble_uuid_any_t svc_u;
    ble_uuid_any_t chr_u;
    if (!parse_uuid_str(svc_nul, &svc_u) || !parse_uuid_str(chr_nul, &chr_u)) {
        return CNET_E_ARGS;
    }

    if (xSemaphoreTake(s_cli_op_mtx, 0) != pdTRUE) {
        return CNET_E_BUSY;
    }

    ble_lock();
    uint16_t ch = s_cli_conn_handle;
    bool conn = s_cli_connected;
    ble_unlock();
    if (!conn || ch == BLE_HS_CONN_HANDLE_NONE) {
        xSemaphoreGive(s_cli_op_mtx);
        return CNET_E_STATE;
    }

    uint16_t val_h = 0u;
    uint8_t props = 0u;
    if (!lookup_cli_chr(&svc_u, &chr_u, &val_h, &props)) {
        xSemaphoreGive(s_cli_op_mtx);
        return CNET_E_NOENT;
    }

    if ((props & BLE_GATT_CHR_F_WRITE) == 0u && (props & BLE_GATT_CHR_F_WRITE_NO_RSP) != 0u) {
        int nrc = ble_gattc_write_no_rsp_flat(ch, val_h, val, (uint16_t)val_len);
        xSemaphoreGive(s_cli_op_mtx);
        return (nrc == 0) ? CNET_OK : CNET_E_IO;
    }

    (void)xSemaphoreTake(s_cli_done_sem, 0);
    s_cli_op_done = false;
    s_cli_op_rc = 0;

    int rc = ble_gattc_write_flat(ch, val_h, val, (uint16_t)val_len, on_gatt_write_cb, NULL);
    if (rc != 0) {
        xSemaphoreGive(s_cli_op_mtx);
        return CNET_E_IO;
    }

    uint32_t to_ms = 2000u;
    if (call && call->op_timeout_ms > 400u && call->op_timeout_ms - 300u < to_ms) {
        to_ms = call->op_timeout_ms - 300u;
    }
    if (xSemaphoreTake(s_cli_done_sem, pdMS_TO_TICKS(to_ms)) != pdTRUE || !s_cli_op_done) {
        xSemaphoreGive(s_cli_op_mtx);
        return CNET_E_TIMEOUT;
    }
    int op_rc = s_cli_op_rc;
    xSemaphoreGive(s_cli_op_mtx);

    return (op_rc == 0) ? CNET_OK : CNET_E_IO;
}
