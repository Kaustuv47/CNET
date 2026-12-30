/* cnet_serial_proto.h - Shared SLIP + CRC-16 encapsulation and deterministic link handshake
 * for CNET reliable byte-stream serial transports (macOS POSIX termios, ESP32 UART, tests). */
#ifndef CNET_SERIAL_PROTO_H
#define CNET_SERIAL_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CNET_SER_SLIP_END      0xC0u
#define CNET_SER_SLIP_ESC      0xDBu
#define CNET_SER_SLIP_ESC_END  0xDCu
#define CNET_SER_SLIP_ESC_ESC  0xDDu

#define CNET_SER_DATA_MAX      512u
#define CNET_SER_PKT_MAX       (1u + CNET_SER_DATA_MAX + 2u) /* type + payload + crc16le */
#define CNET_SER_WIRE_MAX      (2u + CNET_SER_PKT_MAX * 2u)  /* worst-case SLIP + boundaries */

#define CNET_SER_HELLO_LEN     10u
#define CNET_SER_RESET_LEN     4u
#define CNET_SER_HELLO_PERIOD_MS 250u

typedef enum {
    CNET_SER_PKT_DATA  = 0x01u,
    CNET_SER_PKT_HELLO = 0x02u,
    CNET_SER_PKT_RESET = 0x03u
} cnet_ser_pkt_type;

typedef enum {
    CNET_SER_ROLE_RESPONDER = 0u,
    CNET_SER_ROLE_AUTO      = 1u,
    CNET_SER_ROLE_INITIATOR = 2u
} cnet_ser_role;

typedef enum {
    CNET_SER_RX_NONE   = 0,
    CNET_SER_RX_PACKET = 1,
    CNET_SER_RX_BAD    = 2
} cnet_ser_rx_res;

enum {
    CNET_SER_ACT_NONE       = 0u,
    CNET_SER_ACT_DOWN       = 1u << 0,
    CNET_SER_ACT_UP         = 1u << 1,
    CNET_SER_ACT_SEND_HELLO = 1u << 2
};

typedef struct cnet_ser_rx {
    uint8_t buf[CNET_SER_PKT_MAX];
    size_t  len;
    bool    esc;
    bool    drop;
    uint32_t crc_errors;
} cnet_ser_rx;

typedef struct cnet_ser_link {
    uint8_t  role;
    uint8_t  peer_role;
    uint32_t my_epoch;
    uint32_t peer_epoch;
    uint32_t acked_peer_epoch;
    bool     up;
    bool     initiator;
    bool     hello_sent;
    uint32_t last_hello_ms;
} cnet_ser_link;

uint16_t cnet_ser_crc16(const uint8_t *data, size_t n);

size_t cnet_ser_encoded_size(uint8_t pkt_type, const uint8_t *payload, size_t payload_len);
bool   cnet_ser_encode_packet(uint8_t pkt_type, const uint8_t *payload, size_t payload_len,
                              uint8_t *out, size_t out_cap, size_t *out_len);

void            cnet_ser_rx_init(cnet_ser_rx *rx);
void            cnet_ser_rx_reset(cnet_ser_rx *rx);
cnet_ser_rx_res cnet_ser_rx_feed_byte(cnet_ser_rx *rx, uint8_t byte, uint8_t *pkt_type_out,
                                      const uint8_t **payload_out, size_t *payload_len_out);

void     cnet_ser_link_init(cnet_ser_link *st, uint8_t role, uint32_t epoch, uint32_t now_ms);
void     cnet_ser_link_reset(cnet_ser_link *st, uint32_t new_epoch, uint32_t now_ms);
uint32_t cnet_ser_link_tick(cnet_ser_link *st, uint32_t now_ms);
uint32_t cnet_ser_link_on_hello(cnet_ser_link *st, const uint8_t *payload, size_t len,
                                uint32_t fresh_epoch, uint32_t now_ms);
uint32_t cnet_ser_link_on_reset(cnet_ser_link *st, const uint8_t *payload, size_t len,
                                uint32_t fresh_epoch, uint32_t now_ms);

bool cnet_ser_link_encode_hello(const cnet_ser_link *st, uint8_t *out, size_t out_cap, size_t *out_len);
bool cnet_ser_link_encode_reset(const cnet_ser_link *st, uint8_t *out, size_t out_cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* CNET_SERIAL_PROTO_H */
