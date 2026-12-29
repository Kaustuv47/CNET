#ifndef CNET_BLE_MACOS_H
#define CNET_BLE_MACOS_H

#include "cnet/cnet_plugin.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct ble_macos_ctx ble_macos_ctx;

typedef struct ble_macos_cbs {
    void        (*on_peer_found)(void *user, const cnet_addr *addr);
    cnet_status (*on_conn_up)(void *user, void *conn, bool initiator, const cnet_addr *remote);
    cnet_status (*on_rx)(void *user, void *conn, const uint8_t *data, size_t n);
    void        (*on_conn_down)(void *user, void *conn, cnet_status reason);
    void        (*on_log)(void *user, int level, const char *msg);
} ble_macos_cbs;

ble_macos_ctx *ble_macos_create(const ble_macos_cbs *cbs, void *user);
void           ble_macos_destroy(ble_macos_ctx *ctx);

cnet_status    ble_macos_start_link(ble_macos_ctx *ctx);
void           ble_macos_stop_link(ble_macos_ctx *ctx);
cnet_status    ble_macos_connect(ble_macos_ctx *ctx, const cnet_addr *peer);
size_t         ble_macos_writable(void *conn);
cnet_status    ble_macos_send(void *conn, const uint8_t *data, size_t n);
void           ble_macos_disconnect(void *conn);

cnet_status    ble_macos_scan(ble_macos_ctx *ctx, uint16_t duration_ms,
                              char *addr_out, size_t addr_cap,
                              int8_t *rssi_out,
                              char *name_out, size_t name_cap,
                              uint8_t *addr_type_out);

#endif /* CNET_BLE_MACOS_H */
