/* cnet_frame.h - 10-byte frame header codec and stream reassembly. All fields little-endian. */
#ifndef CNET_FRAME_H
#define CNET_FRAME_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "cnet_config.h"
#include "cnet_status.h"

typedef enum {
    CNET_T_HELLO            = 0x01, CNET_T_HELLO_R          = 0x02,
    CNET_T_AUTH             = 0x03, CNET_T_AUTH_OK          = 0x04,
    CNET_T_OFFER            = 0x05, CNET_T_OFFER_ACK        = 0x06,
    CNET_T_READY            = 0x07, CNET_T_UPDATE           = 0x08,
    CNET_T_PATH_BIND        = 0x09, CNET_T_PATH_BIND_OK     = 0x0A,
    CNET_T_PATH_CTRL        = 0x0B, CNET_T_PATH_CTRL_ACK    = 0x0C,
    CNET_T_PATH_BIND_REJECT = 0x0D, CNET_T_CALL_ACK         = 0x0E,
    CNET_T_CALL             = 0x10, CNET_T_REPLY            = 0x11,
    CNET_T_EVENT            = 0x12, CNET_T_CANCEL           = 0x13,
    CNET_T_SREL             = 0x14, CNET_T_SACK             = 0x15,
    CNET_T_BULK             = 0x16,
    CNET_T_PING             = 0x20, CNET_T_PONG             = 0x21,
    CNET_T_WHO              = 0x22, CNET_T_HERE             = 0x23,
    CNET_T_CLOSE            = 0x30,
    CNET_T_ERROR            = 0x7F
} cnet_ftype;

#define CNET_FLAG_ENC       0x01u   /* payload encrypted; 16-byte tag follows the payload */
#define CNET_FLAG_FRAG      0x02u   /* reserved in v0.1: MUST be rejected with CNET_E_UNSUPPORTED */
#define CNET_FLAG_MORE      0x04u   /* reserved in v0.1 */
#define CNET_FLAG_ACK_REQ   0x08u   /* reserved in v0.1 */
#define CNET_FLAGS_KNOWN    0x0Fu   /* bits above this MUST be zero */

#define CNET_SREL_HDR_SIZE  5u      /* [sseq:u32 LE][inner_type:u8] */
#define CNET_SACK_SIZE      5u      /* [ch:u8][ack_sseq:u32 LE] */

#define CNET_QOS_RT         0u
#define CNET_QOS_REL        1u
#define CNET_QOS_BULK       2u
#define CNET_QOS_EVT        3u
#define CNET_QOS(cls, prio) ((uint8_t)((((cls) & 3u) << 6) | ((prio) & 0x3Fu)))

typedef struct cnet_hdr {
    uint8_t  ver;     /* CNET_WIRE_VERSION */
    uint8_t  type;    /* cnet_ftype */
    uint8_t  flags;
    uint8_t  qos;
    uint16_t path_sid; /* per-path session id; 0 during HELLO / HELLO_R / PATH_BIND */
    uint16_t seq;     /* low 16 bits of the per-direction frame counter */
    uint16_t len;     /* payload length, excluding the tag */
} cnet_hdr;

bool        cnet_ftype_valid(uint8_t type);
bool        cnet_hdr_encode(const cnet_hdr *h, uint8_t out[CNET_HDR_SIZE]);
/* Validates ver, type, reserved flag bits. Returns CNET_E_PROTO or CNET_E_UNSUPPORTED (FRAG/MORE/ACK_REQ set). */
cnet_status cnet_hdr_decode(const uint8_t in[CNET_HDR_SIZE], cnet_hdr *h);

static inline size_t cnet_frame_wire_len(const cnet_hdr *h)
{
    return (size_t)CNET_HDR_SIZE + h->len + ((h->flags & CNET_FLAG_ENC) ? CNET_TAG_SIZE : 0u);
}

/* ---- stream reassembly: links hand over arbitrary byte chunks ---- */
typedef struct cnet_rx {
    uint8_t *buf;        /* caller-provided, capacity >= CNET_MAX_FRAME */
    size_t   cap;
    size_t   have;       /* bytes currently in buf */
    cnet_hdr hdr;        /* valid once have >= CNET_HDR_SIZE and hdr_ok */
    bool     hdr_ok;
} cnet_rx;

typedef enum { CNET_RX_MORE = 0, CNET_RX_FRAME = 1, CNET_RX_ERROR = 2 } cnet_rx_result;

void           cnet_rx_init(cnet_rx *rx, uint8_t *buf, size_t cap);
/* Consumes bytes from *data (advancing *data and decrementing *n) until one frame is complete or an
 * error occurs. CNET_RX_FRAME: the complete frame is in rx->buf (header at [0], payload at [10], tag after).
 * CNET_RX_ERROR: header invalid or frame larger than cap; the session MUST be closed. */
cnet_rx_result cnet_rx_feed(cnet_rx *rx, const uint8_t **data, size_t *n);
void           cnet_rx_reset(cnet_rx *rx);   /* call after the frame has been consumed */

#endif /* CNET_FRAME_H */
