#include "wifi_internal.h"
#include "cnet/cnet_cbor.h"

#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/semphr.h"
#include "nvs.h"
#include "nvs_flash.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#define WIFI_GOT_IP_BIT  BIT0
#define WIFI_NVS_NS      "cnet_wifi"
#define WIFI_SSID_MAX    32u
#define WIFI_PASS_MAX    64u

static const char        *WIFI_TAG = "wifi_sta";
static SemaphoreHandle_t  s_wifi_mtx = NULL;
static esp_netif_t       *s_sta_netif = NULL;
static EventGroupHandle_t s_wifi_eg = NULL;
static esp_timer_handle_t s_reconn_timer = NULL;
static bool               s_wifi_inited = false;
static bool               s_want_connect = false;
static bool               s_sta_connected = false;
static uint8_t            s_assoc_fails = 0u;
static char               s_sta_ip[16] = "";
static char               s_sta_ssid[33] = "";

static cnet_ctx          *s_ev_ctx = NULL;
static const cnet_host   *s_ev_host = NULL;
static cnet_abil_h       *s_ev_abil = NULL;

static void wifi_lock(void)
{
    if (s_wifi_mtx) {
        (void)xSemaphoreTake(s_wifi_mtx, portMAX_DELAY);
    }
}

static void wifi_unlock(void)
{
    if (s_wifi_mtx) {
        (void)xSemaphoreGive(s_wifi_mtx);
    }
}

static void emit_state_event(bool connected, const char *ssid, const char *ip)
{
    wifi_lock();
    cnet_ctx *ctx = s_ev_ctx;
    const cnet_host *host = s_ev_host;
    cnet_abil_h *abil = s_ev_abil;
    wifi_unlock();

    if (!ctx || !host || !host->emit_event || !abil) {
        return;
    }

    uint8_t buf[96];
    cbor_w w;
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_array(&w, 3u);
    cbor_w_bool(&w, connected);
    cbor_w_cstr(&w, ssid ? ssid : "");
    cbor_w_cstr(&w, ip ? ip : "");
    if (cbor_w_ok(&w)) {
        (void)host->emit_event(ctx, abil, CNET_SESSION_ALL, 0u, 1u,
                               buf, cbor_w_len(&w), host->now_us());
    }
}

void wifi_sta_esp_set_abil(cnet_ctx *ctx, const cnet_host *host, cnet_abil_h *abil)
{
    wifi_lock();
    s_ev_ctx = ctx;
    s_ev_host = host;
    s_ev_abil = abil;
    wifi_unlock();
}

static void reconn_timer_cb(void *arg)
{
    (void)arg;
    wifi_lock();
    bool retry = (s_want_connect && !s_sta_connected);
    wifi_unlock();
    if (retry) {
        (void)esp_wifi_connect();
    }
}

static void wifi_event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        (void)esp_wifi_set_bandwidth(WIFI_IF_STA, WIFI_BW_HT20);
        (void)esp_wifi_set_ps(WIFI_PS_NONE);
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_CONNECTED) {
        const wifi_event_sta_connected_t *ev = (const wifi_event_sta_connected_t *)data;
        wifi_lock();
        s_assoc_fails = 0u;
        wifi_unlock();
        ESP_LOGI(WIFI_TAG, "STA connected bssid=%02x:%02x:%02x:%02x:%02x:%02x ch=%u auth=%d aid=%u",
                 ev->bssid[0], ev->bssid[1], ev->bssid[2],
                 ev->bssid[3], ev->bssid[4], ev->bssid[5],
                 (unsigned)ev->channel, (int)ev->authmode, (unsigned)ev->aid);
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        const wifi_event_sta_disconnected_t *ev = (const wifi_event_sta_disconnected_t *)data;
        ESP_LOGW(WIFI_TAG, "STA disconnected reason=%u rssi=%d bssid=%02x:%02x:%02x:%02x:%02x:%02x",
                 (unsigned)ev->reason, (int)ev->rssi,
                 ev->bssid[0], ev->bssid[1], ev->bssid[2],
                 ev->bssid[3], ev->bssid[4], ev->bssid[5]);
        char ssid_copy[33];
        wifi_lock();
        bool was_conn = s_sta_connected;
        bool want = s_want_connect;
        s_sta_connected = false;
        s_sta_ip[0] = '\0';
        snprintf(ssid_copy, sizeof(ssid_copy), "%s", s_sta_ssid);
#ifdef CONFIG_CNET_PLUGIN_BLUETOOTH
        /* Hold off reconnect scans ~4 s so BLE advertising/connect gets shared 2.4 GHz radio airtime. */
        uint64_t delay_us = 4000000ULL;
#else
        uint64_t delay_us = 1000000ULL;
#endif
        if (want) {
            if (ev->reason == WIFI_REASON_MIC_FAILURE) {
                s_assoc_fails = 0u;
                delay_us = 62000000ULL; /* IEEE 802.11i 60s TKIP countermeasures window */
            } else if (ev->reason == WIFI_REASON_ASSOC_FAIL) {
                if (s_assoc_fails < 255u) {
                    s_assoc_fails++;
                }
                delay_us = (s_assoc_fails >= 2u) ? 62000000ULL : 5000000ULL;
            } else {
                s_assoc_fails = 0u;
            }
        }
        wifi_unlock();

        if (was_conn) {
            emit_state_event(false, ssid_copy, "");
        }
        if (want) {
            if (s_reconn_timer) {
                (void)esp_timer_stop(s_reconn_timer);
                (void)esp_timer_start_once(s_reconn_timer, delay_us);
            } else {
                (void)esp_wifi_connect();
            }
        }
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        const ip_event_got_ip_t *ev = (const ip_event_got_ip_t *)data;
        char ip_copy[16];
        char ssid_copy[33];
        snprintf(ip_copy, sizeof(ip_copy), IPSTR, IP2STR(&ev->ip_info.ip));

        wifi_lock();
        snprintf(s_sta_ip, sizeof(s_sta_ip), "%s", ip_copy);
        s_sta_connected = true;
        snprintf(ssid_copy, sizeof(ssid_copy), "%s", s_sta_ssid);
        wifi_unlock();

        ESP_LOGI(WIFI_TAG, "STA got IP %s", ip_copy);
        if (s_wifi_eg) {
            xEventGroupSetBits(s_wifi_eg, WIFI_GOT_IP_BIT);
        }
        emit_state_event(true, ssid_copy, ip_copy);
    }
}

cnet_status wifi_sta_esp_init(void)
{
    if (!s_wifi_mtx) {
        s_wifi_mtx = xSemaphoreCreateMutex();
        if (!s_wifi_mtx) {
            return CNET_E_NOMEM;
        }
    }
    wifi_lock();
    if (s_wifi_inited) {
        wifi_unlock();
        return CNET_OK;
    }

    esp_err_t nvs = nvs_flash_init();
    if (nvs == ESP_ERR_NVS_NO_FREE_PAGES || nvs == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        if (nvs_flash_erase() != ESP_OK || nvs_flash_init() != ESP_OK) {
            wifi_unlock();
            return CNET_E_IO;
        }
    } else if (nvs != ESP_OK && nvs != ESP_ERR_INVALID_STATE) {
        wifi_unlock();
        return CNET_E_IO;
    }

    (void)esp_netif_init();
    esp_err_t lrc = esp_event_loop_create_default();
    if (lrc != ESP_OK && lrc != ESP_ERR_INVALID_STATE) {
        wifi_unlock();
        return CNET_E_IO;
    }
    if (!s_sta_netif) {
        s_sta_netif = esp_netif_create_default_wifi_sta();
        if (!s_sta_netif) {
            wifi_unlock();
            return CNET_E_IO;
        }
    }

    wifi_init_config_t wcfg = WIFI_INIT_CONFIG_DEFAULT();
    if (esp_wifi_init(&wcfg) != ESP_OK) {
        wifi_unlock();
        return CNET_E_IO;
    }

    if (!s_wifi_eg) {
        s_wifi_eg = xEventGroupCreate();
        if (!s_wifi_eg) {
            wifi_unlock();
            return CNET_E_NOMEM;
        }
    }
    (void)esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_event_handler, NULL);
    (void)esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &wifi_event_handler, NULL);

    if (!s_reconn_timer) {
        const esp_timer_create_args_t ta = {.callback = reconn_timer_cb, .name = "wifi_reconn"};
        (void)esp_timer_create(&ta, &s_reconn_timer);
    }

    (void)esp_wifi_set_storage(WIFI_STORAGE_RAM);
    (void)esp_wifi_set_mode(WIFI_MODE_STA);
    if (esp_wifi_start() != ESP_OK) {
        wifi_unlock();
        return CNET_E_IO;
    }
    (void)esp_wifi_set_protocol(WIFI_IF_STA, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G);
    (void)esp_wifi_set_bandwidth(WIFI_IF_STA, WIFI_BW_HT20);
    (void)esp_wifi_set_max_tx_power(52);
    (void)esp_wifi_set_ps(WIFI_PS_NONE);

    s_wifi_inited = true;
    wifi_unlock();
    return CNET_OK;
}

static cnet_status nvs_save_creds(const char *ssid, const char *pass)
{
    nvs_handle_t h = 0;
    if (nvs_open(WIFI_NVS_NS, NVS_READWRITE, &h) != ESP_OK) {
        return CNET_E_IO;
    }
    esp_err_t rc = nvs_set_str(h, "ssid", ssid);
    if (rc == ESP_OK) {
        rc = nvs_set_str(h, "pass", pass ? pass : "");
    }
    if (rc == ESP_OK) {
        rc = nvs_commit(h);
    }
    nvs_close(h);
    return (rc == ESP_OK) ? CNET_OK : CNET_E_IO;
}

static cnet_status nvs_clear_creds(void)
{
    nvs_handle_t h = 0;
    esp_err_t rc = nvs_open(WIFI_NVS_NS, NVS_READWRITE, &h);
    if (rc == ESP_ERR_NVS_NOT_FOUND) {
        return CNET_OK;
    }
    if (rc != ESP_OK) {
        return CNET_E_IO;
    }
    rc = nvs_erase_all(h);
    if (rc == ESP_OK) {
        rc = nvs_commit(h);
    }
    nvs_close(h);
    return (rc == ESP_OK) ? CNET_OK : CNET_E_IO;
}

static bool nvs_load_creds(char ssid_out[33], char pass_out[65])
{
    nvs_handle_t h = 0;
    if (nvs_open(WIFI_NVS_NS, NVS_READONLY, &h) != ESP_OK) {
        return false;
    }
    size_t slen = 33u;
    esp_err_t rc = nvs_get_str(h, "ssid", ssid_out, &slen);
    if (rc != ESP_OK || ssid_out[0] == '\0') {
        nvs_close(h);
        return false;
    }
    size_t plen = 65u;
    if (nvs_get_str(h, "pass", pass_out, &plen) != ESP_OK) {
        pass_out[0] = '\0';
    }
    nvs_close(h);
    return true;
}

static cnet_status sta_begin_connect(const char *ssid, size_t ssid_len,
                                     const char *pass, size_t pass_len,
                                     bool save, uint32_t timeout_ms)
{
    if (!ssid || ssid_len == 0u || ssid_len > WIFI_SSID_MAX ||
        (pass_len > 0u && (!pass || pass_len > WIFI_PASS_MAX))) {
        return CNET_E_ARGS;
    }

    cnet_status ist = wifi_sta_esp_init();
    if (ist != CNET_OK) {
        return ist;
    }

    char ssid_nul[33];
    char pass_nul[65];
    memcpy(ssid_nul, ssid, ssid_len);
    ssid_nul[ssid_len] = '\0';
    if (pass_len > 0u) {
        memcpy(pass_nul, pass, pass_len);
    }
    pass_nul[pass_len] = '\0';

    wifi_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.sta.ssid, ssid, ssid_len);
    if (pass_len > 0u) {
        memcpy(cfg.sta.password, pass, pass_len);
    }

    wifi_lock();
    bool was_conn = s_sta_connected;
    s_want_connect = false;
    s_sta_connected = false;
    s_sta_ip[0] = '\0';
    s_assoc_fails = 0u;
    snprintf(s_sta_ssid, sizeof(s_sta_ssid), "%s", ssid_nul);
    wifi_unlock();

    if (s_reconn_timer) {
        (void)esp_timer_stop(s_reconn_timer);
    }
    if (s_wifi_eg) {
        xEventGroupClearBits(s_wifi_eg, WIFI_GOT_IP_BIT);
    }
    (void)esp_wifi_disconnect();
    if (was_conn) {
        emit_state_event(false, ssid_nul, "");
    }

    if (esp_wifi_set_config(WIFI_IF_STA, &cfg) != ESP_OK) {
        wifi_lock();
        s_sta_ssid[0] = '\0';
        wifi_unlock();
        return CNET_E_ARGS;
    }

    if (save) {
        cnet_status nst = nvs_save_creds(ssid_nul, pass_nul);
        if (nst != CNET_OK) {
            return nst;
        }
    }

    wifi_lock();
    s_want_connect = true;
    wifi_unlock();

    if (esp_wifi_connect() != ESP_OK) {
        return CNET_E_IO;
    }

    if (timeout_ms == 0u) {
        return CNET_OK;
    }
    EventBits_t bits = xEventGroupWaitBits(s_wifi_eg, WIFI_GOT_IP_BIT, pdFALSE, pdTRUE,
                                           pdMS_TO_TICKS(timeout_ms));
    return (bits & WIFI_GOT_IP_BIT) ? CNET_OK : CNET_E_TIMEOUT;
}

cnet_status wifi_sta_esp_connect(const char *ssid, const char *pass, uint32_t timeout_ms)
{
    if (!ssid || ssid[0] == '\0') {
        return CNET_E_INVAL;
    }
    size_t slen = strlen(ssid);
    size_t plen = pass ? strlen(pass) : 0u;
    return sta_begin_connect(ssid, slen, pass, plen, false, timeout_ms);
}

cnet_status wifi_sta_esp_connect_saved(uint32_t timeout_ms)
{
    cnet_status ist = wifi_sta_esp_init();
    if (ist != CNET_OK) {
        return ist;
    }
    char ssid[33];
    char pass[65];
    if (!nvs_load_creds(ssid, pass)) {
        return CNET_E_NOENT;
    }
    return sta_begin_connect(ssid, strlen(ssid), pass, strlen(pass), false, timeout_ms);
}

#define WIFI_SCAN_MAX_RECS 10u
static wifi_ap_record_t s_wifi_scan_recs[WIFI_SCAN_MAX_RECS];

cnet_status wifi_ability_scan(cnet_ctx *ctx, void *user, const cnet_call *call,
                              cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    (void)args;

    cnet_status ist = wifi_sta_esp_init();
    if (ist != CNET_OK) {
        return ist;
    }

    wifi_scan_config_t sc = {0};
    sc.scan_type = WIFI_SCAN_TYPE_ACTIVE;
    sc.scan_time.active.min = 10u;
    sc.scan_time.active.max = 50u;

    esp_err_t rc = esp_wifi_scan_start(&sc, true);
    bool paused_connect = false;
    if (rc == ESP_ERR_WIFI_STATE) {
        wifi_lock();
        bool resume = (s_want_connect && !s_sta_connected);
        wifi_unlock();
        if (resume) {
            if (s_reconn_timer) {
                (void)esp_timer_stop(s_reconn_timer);
            }
            (void)esp_wifi_disconnect();
            paused_connect = true;
            rc = esp_wifi_scan_start(&sc, true);
        }
    }

    uint16_t ap_num = 0u;
    uint16_t got_cnt = WIFI_SCAN_MAX_RECS;
    if (rc == ESP_OK) {
        (void)esp_wifi_scan_get_ap_num(&ap_num);
        if (ap_num > 0u && esp_wifi_scan_get_ap_records(&got_cnt, s_wifi_scan_recs) != ESP_OK) {
            got_cnt = 0u;
        }
    } else {
        got_cnt = 0u;
    }

    if (paused_connect) {
        wifi_lock();
        bool still_want = s_want_connect;
        wifi_unlock();
        if (still_want) {
            (void)esp_wifi_connect();
        }
    }

    if (rc != ESP_OK) {
        return CNET_E_IO;
    }
    if (ap_num == 0u) {
        return CNET_E_NOENT;
    }
    if (got_cnt == 0u) {
        return CNET_E_IO;
    }

    /* Sort strongest RSSI first so single-record callers still see the best AP first. */
    for (uint16_t i = 0u; i + 1u < got_cnt; i++) {
        for (uint16_t j = (uint16_t)(i + 1u); j < got_cnt; j++) {
            if (s_wifi_scan_recs[j].rssi > s_wifi_scan_recs[i].rssi) {
                wifi_ap_record_t tmp = s_wifi_scan_recs[i];
                s_wifi_scan_recs[i] = s_wifi_scan_recs[j];
                s_wifi_scan_recs[j] = tmp;
            }
        }
    }

    size_t budget = cnet_reply_space(reply);
    size_t used = 0u;
    uint16_t emitted = 0u;
    for (uint16_t i = 0u; i < got_cnt; i++) {
        const char *ssid = (const char *)s_wifi_scan_recs[i].ssid;
        size_t slen = strnlen(ssid, 32u);
        size_t need = slen + ((slen < 24u) ? 1u : 2u) + 2u + 2u;
        if (emitted > 0u && used + need > budget) {
            break;
        }
        if (cnet_reply_str(reply, ssid, slen) != CNET_OK ||
            cnet_reply_i32(reply, (int32_t)s_wifi_scan_recs[i].rssi) != CNET_OK ||
            cnet_reply_u8(reply, s_wifi_scan_recs[i].primary) != CNET_OK) {
            return (emitted > 0u) ? CNET_OK : CNET_E_OVERFLOW;
        }
        used += need;
        emitted++;
    }
    return CNET_OK;
}

cnet_status wifi_ability_status(cnet_ctx *ctx, void *user, const cnet_call *call,
                                cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    (void)args;

    char ssid_copy[33];
    char ip_copy[16];
    wifi_lock();
    bool conn = s_sta_connected;
    snprintf(ssid_copy, sizeof(ssid_copy), "%s", s_sta_ssid);
    snprintf(ip_copy, sizeof(ip_copy), "%s", s_sta_ip);
    wifi_unlock();

    if (cnet_reply_bool(reply, conn) != CNET_OK ||
        cnet_reply_str(reply, ssid_copy, strlen(ssid_copy)) != CNET_OK ||
        cnet_reply_str(reply, ip_copy, strlen(ip_copy)) != CNET_OK) {
        return CNET_E_OVERFLOW;
    }
    return CNET_OK;
}

cnet_status wifi_ability_rssi(cnet_ctx *ctx, void *user, const cnet_call *call,
                              cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    (void)args;
    wifi_ap_record_t info;
    if (esp_wifi_sta_get_ap_info(&info) != ESP_OK) {
        return CNET_E_IO;
    }
    return cnet_reply_i32(reply, (int32_t)info.rssi);
}

cnet_status wifi_ability_connect(cnet_ctx *ctx, void *user, const cnet_call *call,
                                 cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    (void)reply;

    const char *ssid = NULL;
    size_t ssid_len = 0u;
    if (cnet_arg_str(args, &ssid, &ssid_len) != CNET_OK) {
        return CNET_E_ARGS;
    }

    const char *pass = NULL;
    size_t pass_len = 0u;
    if (cnet_arg_str_opt(args, &pass, &pass_len) != CNET_OK) {
        return CNET_E_ARGS;
    }

    bool save = false;
    if (cnet_arg_bool_opt(args, &save) != CNET_OK) {
        return CNET_E_ARGS;
    }

    uint32_t wait_ms = 0u;
    if (cnet_arg_u32_opt(args, &wait_ms) != CNET_OK) {
        return CNET_E_ARGS;
    }
    if (wait_ms > 0u && call && call->op_timeout_ms > 500u && wait_ms > call->op_timeout_ms - 300u) {
        wait_ms = call->op_timeout_ms - 300u;
    }

    return sta_begin_connect(ssid, ssid_len, pass, pass_len, save, wait_ms);
}

cnet_status wifi_ability_disconnect(cnet_ctx *ctx, void *user, const cnet_call *call,
                                    cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    (void)reply;

    bool forget = false;
    if (cnet_arg_bool_opt(args, &forget) != CNET_OK) {
        return CNET_E_ARGS;
    }

    cnet_status ist = wifi_sta_esp_init();
    if (ist != CNET_OK) {
        return ist;
    }

    wifi_lock();
    bool was_conn = s_sta_connected;
    s_want_connect = false;
    s_sta_connected = false;
    s_assoc_fails = 0u;
    s_sta_ip[0] = '\0';
    s_sta_ssid[0] = '\0';
    wifi_unlock();

    if (s_reconn_timer) {
        (void)esp_timer_stop(s_reconn_timer);
    }
    if (s_wifi_eg) {
        xEventGroupClearBits(s_wifi_eg, WIFI_GOT_IP_BIT);
    }
    (void)esp_wifi_disconnect();

    if (was_conn) {
        emit_state_event(false, "", "");
    }
    if (forget) {
        return nvs_clear_creds();
    }
    return CNET_OK;
}
