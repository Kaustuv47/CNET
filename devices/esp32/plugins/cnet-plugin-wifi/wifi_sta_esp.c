#include "wifi_internal.h"

#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "nvs_flash.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#define WIFI_GOT_IP_BIT BIT0

static const char        *WIFI_TAG = "wifi_sta";
static EventGroupHandle_t s_wifi_eg = NULL;
static esp_timer_handle_t s_reconn_timer = NULL;
static bool               s_sta_connected = false;
static uint8_t            s_assoc_fails = 0u;
static char               s_sta_ip[16] = "";
static char               s_sta_ssid[33] = "";

static void reconn_timer_cb(void *arg)
{
    (void)arg;
    if (!s_sta_connected) {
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
        s_assoc_fails = 0u;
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
        s_sta_connected = false;
        s_sta_ip[0] = '\0';
        if (s_reconn_timer) {
            uint64_t delay_us = 1000000ULL;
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
            (void)esp_timer_stop(s_reconn_timer);
            (void)esp_timer_start_once(s_reconn_timer, delay_us);
        } else {
            (void)esp_wifi_connect();
        }
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        const ip_event_got_ip_t *ev = (const ip_event_got_ip_t *)data;
        snprintf(s_sta_ip, sizeof(s_sta_ip), IPSTR, IP2STR(&ev->ip_info.ip));
        s_sta_connected = true;
        ESP_LOGI(WIFI_TAG, "STA got IP %s", s_sta_ip);
        if (s_wifi_eg) {
            xEventGroupSetBits(s_wifi_eg, WIFI_GOT_IP_BIT);
        }
    }
}

cnet_status wifi_sta_esp_connect(const char *ssid, const char *pass, uint32_t timeout_ms);

cnet_status wifi_sta_esp_connect(const char *ssid, const char *pass, uint32_t timeout_ms)
{
    if (!ssid || ssid[0] == '\0') {
        return CNET_E_INVAL;
    }
    esp_err_t nvs = nvs_flash_init();
    if (nvs == ESP_ERR_NVS_NO_FREE_PAGES || nvs == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        nvs = nvs_flash_init();
    }
    (void)esp_netif_init();
    (void)esp_event_loop_create_default();
    (void)esp_netif_create_default_wifi_sta();

    wifi_init_config_t wcfg = WIFI_INIT_CONFIG_DEFAULT();
    if (esp_wifi_init(&wcfg) != ESP_OK) {
        return CNET_E_IO;
    }

    s_wifi_eg = xEventGroupCreate();
    (void)esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_event_handler, NULL);
    (void)esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &wifi_event_handler, NULL);

    wifi_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf((char *)cfg.sta.ssid, sizeof(cfg.sta.ssid), "%s", ssid);
    if (pass) {
        snprintf((char *)cfg.sta.password, sizeof(cfg.sta.password), "%s", pass);
    }
    snprintf(s_sta_ssid, sizeof(s_sta_ssid), "%s", ssid);

    if (!s_reconn_timer) {
        const esp_timer_create_args_t ta = {.callback = reconn_timer_cb, .name = "wifi_reconn"};
        (void)esp_timer_create(&ta, &s_reconn_timer);
    }
    (void)esp_wifi_set_storage(WIFI_STORAGE_RAM);
    (void)esp_wifi_set_mode(WIFI_MODE_STA);
    (void)esp_wifi_set_config(WIFI_IF_STA, &cfg);
    if (esp_wifi_start() != ESP_OK) {
        return CNET_E_IO;
    }
    (void)esp_wifi_set_protocol(WIFI_IF_STA, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G);
    (void)esp_wifi_set_bandwidth(WIFI_IF_STA, WIFI_BW_HT20);
    (void)esp_wifi_set_max_tx_power(52);
    (void)esp_wifi_set_ps(WIFI_PS_NONE);

    uint8_t scan_ssid[33];
    memset(scan_ssid, 0, sizeof(scan_ssid));
    snprintf((char *)scan_ssid, sizeof(scan_ssid), "%s", ssid);
    wifi_scan_config_t sc = {0};
    sc.ssid = scan_ssid;
    sc.show_hidden = true;
    if (esp_wifi_scan_start(&sc, true) == ESP_OK) {
        uint16_t ap_num = 0u;
        (void)esp_wifi_scan_get_ap_num(&ap_num);
        wifi_ap_record_t recs[4];
        uint16_t want = (ap_num > 4u) ? 4u : ap_num;
        if (want > 0u && esp_wifi_scan_get_ap_records(&want, recs) == ESP_OK) {
            for (uint16_t i = 0u; i < want; i++) {
                ESP_LOGI(WIFI_TAG, "scan[%u]: ssid=%s bssid=%02x:%02x:%02x:%02x:%02x:%02x ch=%u/%d rssi=%d auth=%d pw=%d grp=%d phy=%u%u%u cc=%c%c",
                         (unsigned)i, (const char *)recs[i].ssid,
                         recs[i].bssid[0], recs[i].bssid[1], recs[i].bssid[2],
                         recs[i].bssid[3], recs[i].bssid[4], recs[i].bssid[5],
                         (unsigned)recs[i].primary, (int)recs[i].second, (int)recs[i].rssi,
                         (int)recs[i].authmode, (int)recs[i].pairwise_cipher, (int)recs[i].group_cipher,
                         (unsigned)recs[i].phy_11b, (unsigned)recs[i].phy_11g, (unsigned)recs[i].phy_11n,
                         recs[i].country.cc[0] ? recs[i].country.cc[0] : '-',
                         recs[i].country.cc[1] ? recs[i].country.cc[1] : '-');
            }
        } else {
            ESP_LOGW(WIFI_TAG, "scan found %u matching APs", (unsigned)ap_num);
        }
    }
    (void)esp_wifi_connect();

    EventBits_t bits = xEventGroupWaitBits(s_wifi_eg, WIFI_GOT_IP_BIT, pdFALSE, pdTRUE,
                                           pdMS_TO_TICKS(timeout_ms ? timeout_ms : 15000u));
    return (bits & WIFI_GOT_IP_BIT) ? CNET_OK : CNET_E_TIMEOUT;
}

cnet_status wifi_ability_scan(cnet_ctx *ctx, void *user, const cnet_call *call,
                              cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    (void)args;

    wifi_scan_config_t sc = {0};
    if (esp_wifi_scan_start(&sc, true) != ESP_OK) {
        return CNET_E_IO;
    }
    uint16_t ap_num = 0u;
    (void)esp_wifi_scan_get_ap_num(&ap_num);
    if (ap_num == 0u) {
        return CNET_E_NOENT;
    }
    wifi_ap_record_t recs[1];
    uint16_t want = 1u;
    if (esp_wifi_scan_get_ap_records(&want, recs) != ESP_OK || want == 0u) {
        return CNET_E_IO;
    }
    if (cnet_reply_str(reply, (const char *)recs[0].ssid, strlen((const char *)recs[0].ssid)) != CNET_OK ||
        cnet_reply_i32(reply, (int32_t)recs[0].rssi) != CNET_OK ||
        cnet_reply_u8(reply, recs[0].primary) != CNET_OK) {
        return CNET_E_OVERFLOW;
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
    if (cnet_reply_bool(reply, s_sta_connected) != CNET_OK ||
        cnet_reply_str(reply, s_sta_ssid, strlen(s_sta_ssid)) != CNET_OK ||
        cnet_reply_str(reply, s_sta_ip, strlen(s_sta_ip)) != CNET_OK) {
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
