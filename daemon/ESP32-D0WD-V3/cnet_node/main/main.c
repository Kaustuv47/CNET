#include "cnet/cnet_core.h"

#include "esp_event.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "esp_task_wdt.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "sdkconfig.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef CONFIG_CNET_PLUGIN_WIFI
#  include "wifi_internal.h"
const cnet_plugin *cnet_com_plugin_entry_wifi(void);
#endif
#ifdef CONFIG_CNET_PLUGIN_SERIAL
const cnet_plugin *cnet_com_plugin_entry_serial(void);
#endif
#ifdef CONFIG_CNET_PLUGIN_GPIO
const cnet_plugin *cnet_app_plugin_entry_gpio(void);
#endif
#ifdef CONFIG_CNET_PLUGIN_FS
const cnet_plugin *cnet_app_plugin_entry_fs(void);
#endif
#ifdef CONFIG_CNET_PLUGIN_BLUETOOTH
const cnet_plugin *cnet_com_plugin_entry_bluetooth(void);
#endif

static const char *TAG = "cnet_node";

static cnet_core s_core;
static char s_node_name[CNET_NAME_MAX + 1];
static char s_node_id_hex[CNET_NODE_ID_LEN * 2 + 1];
#ifdef CONFIG_CNET_PLUGIN_WIFI
static char s_wifi_port[12];
#endif
#ifdef CONFIG_CNET_PLUGIN_SERIAL
static char s_ser_uart[8];
static char s_ser_tx[8];
static char s_ser_rx[8];
static char s_ser_baud[16];
#endif
static char s_gpio_def[4];
static char s_export_buf[256];
static const char *s_export_ptrs[16];
static size_t s_export_count = 0u;
static cnet_export_rule s_export_rule;

static const cnet_plugin *s_static_com_plugins[5];
static const cnet_plugin *s_static_app_plugins[4];

static int hex_nibble(char ch)
{
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return ch - 'a' + 10;
    }
    if (ch >= 'A' && ch <= 'F') {
        return ch - 'A' + 10;
    }
    return -1;
}

static size_t parse_psk_hex(const char *hex, uint8_t *out, size_t max_len)
{
    if (!hex || !out) {
        return 0u;
    }
    size_t len = strlen(hex);
    if (len == 0u || (len % 2u) != 0u || (len / 2u) > max_len) {
        return 0u;
    }
    for (size_t i = 0u; i < len / 2u; i++) {
        int hi = hex_nibble(hex[i * 2u]);
        int lo = hex_nibble(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            return 0u;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return len / 2u;
}

static void parse_export_csv(const char *csv)
{
    s_export_count = 0u;
    if (!csv || csv[0] == '\0') {
        return;
    }
    snprintf(s_export_buf, sizeof(s_export_buf), "%s", csv);
    char *p = s_export_buf;
    while (*p != '\0' && s_export_count < 16u) {
        while (*p == ' ' || *p == '\t' || *p == ',') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        char *start = p;
        while (*p != '\0' && *p != ',') {
            p++;
        }
        if (*p == ',') {
            *p++ = '\0';
        }
        size_t slen = strlen(start);
        while (slen > 0u && (start[slen - 1u] == ' ' || start[slen - 1u] == '\t')) {
            start[--slen] = '\0';
        }
        if (slen > 0u) {
            s_export_ptrs[s_export_count++] = start;
        }
    }
}

static const char *esp_cfg_get(void *user, const char *key)
{
    (void)user;
    if (!key) {
        return NULL;
    }
    if (strcmp(key, "node.name") == 0) {
        return s_node_name[0] ? s_node_name : NULL;
    }
    if (strcmp(key, "node.id") == 0) {
        return s_node_id_hex[0] ? s_node_id_hex : NULL;
    }
    if (strcmp(key, "node.profile") == 0) {
        return "0";
    }
#ifdef CONFIG_CNET_PLUGIN_WIFI
    if (strcmp(key, "wifi.port") == 0) {
        return s_wifi_port;
    }
    if (strcmp(key, "wifi.static_peers") == 0) {
        return (CONFIG_CNET_WIFI_STATIC_PEERS[0] != '\0') ? CONFIG_CNET_WIFI_STATIC_PEERS : NULL;
    }
#endif
#ifdef CONFIG_CNET_PLUGIN_SERIAL
    if (strcmp(key, "serial.uart") == 0) {
        return s_ser_uart;
    }
    if (strcmp(key, "serial.tx_pin") == 0) {
        return s_ser_tx;
    }
    if (strcmp(key, "serial.rx_pin") == 0) {
        return s_ser_rx;
    }
    if (strcmp(key, "serial.baud") == 0) {
        return s_ser_baud;
    }
    if (strcmp(key, "serial.role") == 0) {
#  ifdef CONFIG_CNET_SERIAL_ROLE_INITIATOR
        return "initiator";
#  elif defined(CONFIG_CNET_SERIAL_ROLE_AUTO)
        return "auto";
#  else
        return "responder";
#  endif
    }
#endif
#ifdef CONFIG_CNET_PLUGIN_FS
    if (strcmp(key, "fs.partition") == 0) {
        return CONFIG_CNET_FS_PARTITION_LABEL;
    }
    if (strcmp(key, "fs.mount_path") == 0) {
        return CONFIG_CNET_FS_MOUNT_PATH;
    }
    if (strcmp(key, "fs.root_name") == 0) {
        return CONFIG_CNET_FS_ROOT_NAME;
    }
#endif
#ifdef CONFIG_CNET_PLUGIN_GPIO
    if (strcmp(key, "gpio.allowed") == 0) {
        return (CONFIG_CNET_GPIO_ALLOWED_PINS[0] != '\0') ? CONFIG_CNET_GPIO_ALLOWED_PINS : NULL;
    }
    if (strcmp(key, "gpio.default_level") == 0) {
        return s_gpio_def;
    }
#endif
    return NULL;
}

static void cnet_core_task(void *arg)
{
    (void)arg;

    cnet_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    if (CONFIG_CNET_NODE_NAME[0] != '\0') {
        snprintf(cfg.name, sizeof(cfg.name), "%s", CONFIG_CNET_NODE_NAME);
    }
#ifdef CONFIG_CNET_AUTH_MODE_PSK
    cfg.auth_mode = CNET_AUTH_PSK;
    cfg.psk_len = (uint8_t)parse_psk_hex(CONFIG_CNET_PSK_HEX, cfg.psk, sizeof(cfg.psk));
    if (cfg.psk_len == 0u) {
        ESP_LOGE(TAG, "invalid CNET_PSK_HEX");
    }
#else
    cfg.auth_mode = CNET_AUTH_NONE;
    cfg.dev_export_all = true;
#endif

    parse_export_csv(CONFIG_CNET_EXPORT_PAIRED);
    if (s_export_count > 0u) {
        s_export_rule.peer = NULL;
        s_export_rule.abilities = s_export_ptrs;
        s_export_rule.n = s_export_count;
        cfg.export_rules = &s_export_rule;
        cfg.n_export_rules = 1u;
    }

    size_t n_com = 0u;
    size_t n_app = 0u;
#ifdef CONFIG_CNET_PLUGIN_WIFI
    s_static_com_plugins[n_com++] = cnet_com_plugin_entry_wifi();
#endif
#ifdef CONFIG_CNET_PLUGIN_SERIAL
    s_static_com_plugins[n_com++] = cnet_com_plugin_entry_serial();
#endif
#ifdef CONFIG_CNET_PLUGIN_BLUETOOTH
    s_static_com_plugins[n_com++] = cnet_com_plugin_entry_bluetooth();
#endif
    s_static_com_plugins[n_com] = NULL;

#ifdef CONFIG_CNET_PLUGIN_GPIO
    s_static_app_plugins[n_app++] = cnet_app_plugin_entry_gpio();
#endif
#ifdef CONFIG_CNET_PLUGIN_FS
    s_static_app_plugins[n_app++] = cnet_app_plugin_entry_fs();
#endif
    s_static_app_plugins[n_app] = NULL;

    cfg.static_com_plugins = s_static_com_plugins;
    cfg.static_app_plugins = s_static_app_plugins;
    cfg.cfg_get = esp_cfg_get;
    cfg.cfg_user = NULL;

    cnet_status rc = cnet_core_init(&s_core, &cfg);
    if (rc != CNET_OK) {
        ESP_LOGE(TAG, "cnet_core_init failed (%d)", (int)rc);
        vTaskDelete(NULL);
        return;
    }
    snprintf(s_node_name, sizeof(s_node_name), "%s", s_core.name);
    for (size_t i = 0u; i < CNET_NODE_ID_LEN; i++) {
        snprintf(s_node_id_hex + (i * 2u), 3u, "%02x", (unsigned)s_core.node_id[i]);
    }
    rc = cnet_core_start(&s_core);
    if (rc != CNET_OK) {
        ESP_LOGE(TAG, "cnet_core_start failed (%d)", (int)rc);
        cnet_core_deinit(&s_core);
        vTaskDelete(NULL);
        return;
    }

    ESP_LOGI(TAG, "cnet_node v%d/w%d started as '%s' (heap=%u largest=%u core=%u sess=%u path=%u cand=%u)",
             CNET_PROTO_VERSION, CNET_WIRE_VERSION, s_core.name,
             (unsigned)esp_get_free_heap_size(),
             (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
             (unsigned)sizeof(cnet_core),
             (unsigned)sizeof(cnet_session),
             (unsigned)sizeof(cnet_path),
             (unsigned)sizeof(cnet_route_cand));
    esp_err_t wdt_rc = esp_task_wdt_add(NULL);
    if (wdt_rc != ESP_OK) {
        ESP_LOGW(TAG, "esp_task_wdt_add failed (%d)", (int)wdt_rc);
    }
    for (;;) {
        (void)cnet_core_step(&s_core, CNET_TICK_MS);
        (void)esp_task_wdt_reset();
    }
}

void app_main(void)
{
    esp_err_t nvs = nvs_flash_init();
    if (nvs == ESP_ERR_NVS_NO_FREE_PAGES || nvs == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        nvs = nvs_flash_init();
    }
    ESP_ERROR_CHECK(nvs);
    (void)esp_netif_init();
    (void)esp_event_loop_create_default();

#ifdef CONFIG_CNET_PLUGIN_WIFI
    snprintf(s_wifi_port, sizeof(s_wifi_port), "%d", CONFIG_CNET_WIFI_PORT);
    (void)wifi_sta_esp_init();
    if (CONFIG_CNET_WIFI_SSID[0] != '\0') {
        cnet_status wst = wifi_sta_esp_connect(CONFIG_CNET_WIFI_SSID, CONFIG_CNET_WIFI_PASSWORD, 15000u);
        if (wst != CNET_OK) {
            ESP_LOGW(TAG, "Wi-Fi connect timed out or failed (%d), continuing", (int)wst);
        }
    } else {
        (void)wifi_sta_esp_connect_saved(0u);
    }
#endif
#ifdef CONFIG_CNET_PLUGIN_SERIAL
    snprintf(s_ser_uart, sizeof(s_ser_uart), "%d", CONFIG_CNET_SERIAL_UART_NUM);
    snprintf(s_ser_tx, sizeof(s_ser_tx), "%d", CONFIG_CNET_SERIAL_TX_PIN);
    snprintf(s_ser_rx, sizeof(s_ser_rx), "%d", CONFIG_CNET_SERIAL_RX_PIN);
    snprintf(s_ser_baud, sizeof(s_ser_baud), "%d", CONFIG_CNET_SERIAL_BAUD);
#endif
#ifdef CONFIG_CNET_PLUGIN_GPIO
    snprintf(s_gpio_def, sizeof(s_gpio_def), "%d", CONFIG_CNET_GPIO_DEFAULT_LEVEL);
#endif

    xTaskCreate(cnet_core_task, "cnet_core", CONFIG_CNET_TASK_STACK, NULL,
                CONFIG_CNET_TASK_PRIO, NULL);
}
