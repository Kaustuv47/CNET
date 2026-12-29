#include "wifi_internal.h"

#include "mdns.h"
#include "lwip/inet.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct wifi_mdns_state {
    cnet_ctx        *ctx;
    const cnet_host *host;
    cnet_link       *link;
    uint16_t         port;
    uint8_t          self_id[CNET_NODE_ID_LEN];
    bool             has_self_id;
    TaskHandle_t     task;
    volatile bool    stopping;
};

static wifi_mdns_state s_esp_mdns;

static int hex_val(char ch)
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

static bool parse_hex_id(const char *s, size_t n, uint8_t out[CNET_NODE_ID_LEN])
{
    if (!s || n != CNET_NODE_ID_LEN * 2u) {
        return false;
    }
    for (size_t i = 0u; i < CNET_NODE_ID_LEN; i++) {
        int hi = hex_val(s[i * 2u]);
        int lo = hex_val(s[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static void mdns_browse_task(void *arg)
{
    wifi_mdns_state *ms = (wifi_mdns_state *)arg;
    while (!ms->stopping) {
        mdns_result_t *results = NULL;
        esp_err_t err = mdns_query_ptr("_cnet", "_tcp", 2000, 8, &results);
        if (err == ESP_OK && results) {
            for (mdns_result_t *r = results; r != NULL; r = r->next) {
                mdns_ip_addr_t *v4 = NULL;
                for (mdns_ip_addr_t *ip = r->addr; ip != NULL; ip = ip->next) {
                    if (ip->addr.type == ESP_IPADDR_TYPE_V4) {
                        v4 = ip;
                        break;
                    }
                }
                if (!v4) {
                    continue;
                }
                cnet_addr a;
                memset(&a, 0, sizeof(a));
                a.kind = 1u;
                a.len = 6u;
                memcpy(a.bytes, &v4->addr.u_addr.ip4.addr, 4u);
                uint16_t pbe = htons(r->port);
                memcpy(a.bytes + 4u, &pbe, 2u);

                for (size_t ti = 0u; ti < r->txt_count; ti++) {
                    if (r->txt[ti].key && strcmp(r->txt[ti].key, "id") == 0 && r->txt[ti].value) {
                        if (parse_hex_id(r->txt[ti].value, strlen(r->txt[ti].value), a.node_id)) {
                            a.has_node_id = true;
                        }
                    } else if (r->txt[ti].key && strcmp(r->txt[ti].key, "n") == 0 && r->txt[ti].value) {
                        snprintf(a.name, sizeof(a.name), "%s", r->txt[ti].value);
                    }
                }
                if (a.has_node_id && ms->has_self_id &&
                    memcmp(a.node_id, ms->self_id, CNET_NODE_ID_LEN) == 0) {
                    continue;
                }
                ms->host->link_peer_found(ms->link, &a);
            }
            mdns_query_results_free(results);
        }
        vTaskDelay(pdMS_TO_TICKS(3000));
    }
    vTaskDelete(NULL);
}

cnet_status wifi_mdns_start(cnet_ctx *ctx, const cnet_host *host, cnet_link *link,
                            uint16_t port, wifi_mdns_state **out)
{
    if (!ctx || !host || !link || !out) {
        return CNET_E_INVAL;
    }
    *out = NULL;
    wifi_mdns_state *ms = &s_esp_mdns;
    memset(ms, 0, sizeof(*ms));
    ms->ctx = ctx;
    ms->host = host;
    ms->link = link;
    ms->port = port;

    const char *name = host->cfg_get(ctx, "node.name");
    if (!name || name[0] == '\0') {
        name = "esp32-node";
    }
    const char *nid_hex = host->cfg_get(ctx, "node.id");
    char id_buf[17] = "0000000000000000";
    if (nid_hex && parse_hex_id(nid_hex, strlen(nid_hex), ms->self_id)) {
        ms->has_self_id = true;
        memcpy(id_buf, nid_hex, 17u);
    }

    if (mdns_init() != ESP_OK) {
        host->log(1 /* WARN */, "link", "mdns_init failed");
        return CNET_OK;
    }
    (void)mdns_hostname_set(name);
    (void)mdns_instance_name_set(name);

    mdns_txt_item_t txt[4] = {
        {"v", "1"},
        {"id", id_buf},
        {"p", "0"},
        {"n", (char *)name}
    };
    (void)mdns_service_add(name, "_cnet", "_tcp", port, txt, 4u);

    if (xTaskCreate(mdns_browse_task, "cnet_mdns", 4096, ms, 4, &ms->task) == pdPASS) {
        *out = ms;
    }
    return CNET_OK;
}

void wifi_mdns_stop(wifi_mdns_state *ms)
{
    if (!ms) {
        return;
    }
    ms->stopping = true;
    vTaskDelay(pdMS_TO_TICKS(50));
    mdns_free();
}
