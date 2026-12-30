#include "wifi_internal.h"

#include "mdns.h"
#include "lwip/inet.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MDNS_MAX_PEERS 8u

typedef struct mdns_peer_rec {
    bool      used;
    uint32_t  last_gen;
    cnet_addr addr;
} mdns_peer_rec;

struct wifi_mdns_state {
    cnet_ctx        *ctx;
    const cnet_host *host;
    cnet_link       *link;
    uint16_t         port;
    uint8_t          self_id[CNET_NODE_ID_LEN];
    bool             has_self_id;
    TaskHandle_t     task;
    volatile bool    stopping;
    volatile bool    exited;
    uint32_t         scan_gen;
    mdns_peer_rec    peers[MDNS_MAX_PEERS];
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

static void mdns_track_peer(wifi_mdns_state *ms, const cnet_addr *a)
{
    size_t free_idx = MDNS_MAX_PEERS;
    for (size_t i = 0u; i < MDNS_MAX_PEERS; i++) {
        if (!ms->peers[i].used) {
            if (free_idx == MDNS_MAX_PEERS) {
                free_idx = i;
            }
            continue;
        }
        bool same = (ms->peers[i].addr.len == a->len &&
                     memcmp(ms->peers[i].addr.bytes, a->bytes, a->len) == 0);
        if (same) {
            ms->peers[i].last_gen = ms->scan_gen;
            ms->peers[i].addr = *a;
            return;
        }
    }
    if (free_idx < MDNS_MAX_PEERS) {
        ms->peers[free_idx].used = true;
        ms->peers[free_idx].last_gen = ms->scan_gen;
        ms->peers[free_idx].addr = *a;
    }
}

static void mdns_browse_task(void *arg)
{
    wifi_mdns_state *ms = (wifi_mdns_state *)arg;
    while (!ms->stopping) {
        mdns_result_t *results = NULL;
        esp_err_t err = mdns_query_ptr("_cnet", "_tcp", 2000, 8, &results);
        if (err == ESP_OK) {
            ms->scan_gen++;
            for (mdns_result_t *r = results; r != NULL && !ms->stopping; r = r->next) {
                if (r->port == 0u) {
                    continue;
                }
                cnet_addr a;
                memset(&a, 0, sizeof(a));
                a.kind = 1u;
                a.len = 6u;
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

                uint32_t ip4_addr = 0u;
                bool have_v4 = false;
                for (mdns_ip_addr_t *ip = r->addr; ip != NULL; ip = ip->next) {
                    if (ip->addr.type == ESP_IPADDR_TYPE_V4) {
                        ip4_addr = ip->addr.u_addr.ip4.addr;
                        have_v4 = true;
                        break;
                    }
                }
                /*
                 * espressif/mdns drops A records that precede SRV in a PTR reply
                 * (e.g. macOS mDNSResponder sends PTR, AAAA, A, TXT, SRV).
                 * Fall back to querying the resolved hostname directly.
                 */
                if (!have_v4 && r->hostname && r->hostname[0] != '\0') {
                    esp_ip4_addr_t q_ip4 = {0};
                    if (mdns_query_a(r->hostname, 1000, &q_ip4) == ESP_OK && q_ip4.addr != 0u) {
                        ip4_addr = q_ip4.addr;
                        have_v4 = true;
                    }
                }
                if (!have_v4) {
                    continue;
                }
                memcpy(a.bytes, &ip4_addr, 4u);
                mdns_track_peer(ms, &a);
                ms->host->link_peer_found(ms->link, &a);
            }
            if (results) {
                mdns_query_results_free(results);
            }
            for (size_t i = 0u; i < MDNS_MAX_PEERS && !ms->stopping; i++) {
                if (ms->peers[i].used && (uint32_t)(ms->scan_gen - ms->peers[i].last_gen) >= 2u) {
                    cnet_addr lost = ms->peers[i].addr;
                    ms->peers[i].used = false;
                    if (ms->host->link_peer_lost) {
                        ms->host->link_peer_lost(ms->link, &lost);
                    }
                }
            }
        }
        for (int i = 0; i < 30 && !ms->stopping; i++) {
            vTaskDelay(pdMS_TO_TICKS(100));
        }
    }
    ms->exited = true;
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
    if (mdns_hostname_set(name) != ESP_OK) {
        host->log(1 /* WARN */, "link", "mdns_hostname_set failed");
    }
    if (mdns_instance_name_set(name) != ESP_OK) {
        host->log(1 /* WARN */, "link", "mdns_instance_name_set failed");
    }

    const char *prof = host->cfg_get(ctx, "node.profile");
    const char *p_val = (prof && strcmp(prof, "1") == 0) ? "1" : "0";
    mdns_txt_item_t txt[4] = {
        {"v", "1"},
        {"id", id_buf},
        {"p", (char *)p_val},
        {"n", (char *)name}
    };
    if (mdns_service_add(name, "_cnet", "_tcp", port, txt, 4u) != ESP_OK) {
        host->log(1 /* WARN */, "link", "mdns_service_add failed");
    }

    if (xTaskCreate(mdns_browse_task, "cnet_mdns", 4096, ms, 4, &ms->task) == pdPASS) {
        *out = ms;
    } else {
        ms->exited = true;
        host->log(1 /* WARN */, "link", "cnet_mdns task create failed");
    }
    return CNET_OK;
}

void wifi_mdns_stop(wifi_mdns_state *ms)
{
    if (!ms) {
        return;
    }
    ms->stopping = true;
    for (int i = 0; i < 35 && !ms->exited; i++) {
        vTaskDelay(pdMS_TO_TICKS(100));
    }
    mdns_free();
}
