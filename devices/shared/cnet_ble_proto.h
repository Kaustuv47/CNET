/* cnet_ble_proto.h - Shared GATT service/characteristic UUIDs and advertising constants
 * for CNET BLE transport between macOS CoreBluetooth and ESP32 NimBLE. */
#ifndef CNET_BLE_PROTO_H
#define CNET_BLE_PROTO_H

#define CNET_BLE_SVC_UUID_STR "C9E70001-0000-4E54-434E-455400000001"
#define CNET_BLE_RX_UUID_STR  "C9E70002-0000-4E54-434E-455400000001"
#define CNET_BLE_TX_UUID_STR  "C9E70003-0000-4E54-434E-455400000001"

/* Little-endian 128-bit UUID bytes matching the strings above (for NimBLE BLE_UUID128_INIT). */
#define CNET_BLE_SVC_UUID128_BYTES \
    0x01, 0x00, 0x00, 0x00, 0x54, 0x45, 0x4E, 0x43, 0x54, 0x4E, 0x00, 0x00, 0x01, 0x00, 0xE7, 0xC9
#define CNET_BLE_RX_UUID128_BYTES \
    0x01, 0x00, 0x00, 0x00, 0x54, 0x45, 0x4E, 0x43, 0x54, 0x4E, 0x00, 0x00, 0x02, 0x00, 0xE7, 0xC9
#define CNET_BLE_TX_UUID128_BYTES \
    0x01, 0x00, 0x00, 0x00, 0x54, 0x45, 0x4E, 0x43, 0x54, 0x4E, 0x00, 0x00, 0x03, 0x00, 0xE7, 0xC9

#define CNET_BLE_MFG_COMPANY_ID 0xFFFFu
#define CNET_BLE_MAX_CHUNK      512u
#define CNET_BLE_ADDR_KIND      2u

#endif /* CNET_BLE_PROTO_H */
