#ifndef CNET_ESP32_BLE_INTERNAL_H
#define CNET_ESP32_BLE_INTERNAL_H

#include "cnet/cnet_plugin.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

cnet_status ble_nimble_esp_start(cnet_ctx *ctx, const cnet_host *host, cnet_link *link,
                                 cnet_abil_h *abil);
void        ble_nimble_esp_stop(void);
void        ble_nimble_on_peer_lost(uint16_t session);

cnet_status ble_nimble_link_open(cnet_link *l, void *user);
void        ble_nimble_link_close(cnet_link *l, void *user);
cnet_status ble_nimble_link_connect(cnet_link *l, void *user, const cnet_addr *peer);
size_t      ble_nimble_link_writable(void *conn);
cnet_status ble_nimble_link_send(void *conn, const uint8_t *data, size_t n);
void        ble_nimble_link_disconnect(void *conn);
uint16_t    ble_nimble_link_max_chunk(void *conn);

cnet_status ble_ability_scan(cnet_ctx *ctx, void *user, const cnet_call *call,
                             cnet_args *args, cnet_reply *reply);
cnet_status ble_ability_status(cnet_ctx *ctx, void *user, const cnet_call *call,
                               cnet_args *args, cnet_reply *reply);
cnet_status ble_ability_connect(cnet_ctx *ctx, void *user, const cnet_call *call,
                                cnet_args *args, cnet_reply *reply);
cnet_status ble_ability_disconnect(cnet_ctx *ctx, void *user, const cnet_call *call,
                                   cnet_args *args, cnet_reply *reply);
cnet_status ble_ability_gatt_read(cnet_ctx *ctx, void *user, const cnet_call *call,
                                  cnet_args *args, cnet_reply *reply);
cnet_status ble_ability_gatt_write(cnet_ctx *ctx, void *user, const cnet_call *call,
                                   cnet_args *args, cnet_reply *reply);

#ifdef __cplusplus
}
#endif

#endif /* CNET_ESP32_BLE_INTERNAL_H */
