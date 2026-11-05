/*
 * RNET — Internal Protocol Definitions
 * RNP (RNET Network Protocol) frame format.
 */

#ifndef RNET_PROTOCOL_H
#define RNET_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── Error Codes ─────────────────────────────────────────── */
typedef enum {
  RNET_OK = 0,
  RNET_ERR_GENERIC = -1,
  RNET_ERR_PARAM = -2,
  RNET_ERR_NOMEM = -3,
  RNET_ERR_TIMEOUT = -4,
  RNET_ERR_NOTFOUND = -5,
  RNET_ERR_EXISTS = -6,
  RNET_ERR_STATE = -7,
  RNET_ERR_CRYPTO = -8,
  RNET_ERR_AUTH = -9,
  RNET_ERR_TRANSPORT = -10,
  RNET_ERR_PROTO = -11,
  RNET_ERR_FULL = -12,
  RNET_ERR_BUSY = -13,
  RNET_ERR_REVOKED = -14,
  RNET_ERR_SAFETY = -15,
} rnet_error_t;

/* ── RNP Constants ───────────────────────────────────────── */
#define RNP_MAGIC 0x524E4554u /* "RNET" in ASCII */
#define RNP_VERSION 1u
#define RNP_HEADER_SIZE 20u
#define RNP_AUTH_TAG_SIZE 16u
#define RNP_MIN_FRAME_SIZE (RNP_HEADER_SIZE)
#define RNP_MAX_PAYLOAD 65535u
#define RNP_MAX_FRAME_SIZE (RNP_HEADER_SIZE + RNP_MAX_PAYLOAD + RNP_AUTH_TAG_SIZE)

/* ── Compact LoRa header ─────────────────────────────────── */
#define RNP_COMPACT_HEADER_SIZE 8u

/* ── Message Types (4 bits: 0x0 – 0xF) ──────────────────── */
typedef enum {
  RNP_TYPE_HANDSHAKE = 0x0,
  RNP_TYPE_DATA = 0x1,
  RNP_TYPE_ACK = 0x2,
  RNP_TYPE_NACK = 0x3,
  RNP_TYPE_PING = 0x4,
  RNP_TYPE_PONG = 0x5,
  RNP_TYPE_CHANNEL_OPEN = 0x6,
  RNP_TYPE_CHANNEL_CLOSE = 0x7,
  RNP_TYPE_PUBLISH = 0x8,
  RNP_TYPE_SUBSCRIBE = 0x9,
  RNP_TYPE_RPC_REQUEST = 0xA,
  RNP_TYPE_RPC_RESPONSE = 0xB,
  RNP_TYPE_DISCOVER = 0xC,
  RNP_TYPE_STREAM = 0xD,
  RNP_TYPE_CONTROL = 0xE,
  RNP_TYPE_RESERVED = 0xF,
} rnp_msg_type_t;

/* ── Flags (1 byte) ──────────────────────────────────────── */
#define RNP_FLAG_ENCRYPTED 0x80u
#define RNP_FLAG_COMPRESSED 0x40u
#define RNP_FLAG_FRAGMENT 0x20u
#define RNP_FLAG_ACK_REQ 0x10u
#define RNP_FLAG_PRIORITY_MASK 0x0Cu /* 2 bits: 0-3 priority */
#define RNP_FLAG_PRIORITY_SHIFT 2u

/* ── Frame Header (20 bytes, little-endian on wire) ──────── */
/*
 *  Byte layout:
 *  [0..3]    magic      (uint32_t LE) = 0x524E4554
 *  [4]       ver_type   (upper 4 bits = version, lower 4 = msg type)
 *  [5]       flags
 *  [6..11]   channel_id (48-bit, LE)
 *  [12..15]  sequence   (uint32_t LE)
 *  [16..19]  payload_len (uint32_t LE)
 */
typedef struct {
  uint32_t magic;
  uint8_t version;       /* extracted: upper nibble of byte[4] */
  uint8_t msg_type;      /* extracted: lower nibble of byte[4] */
  uint8_t flags;
  uint8_t channel_id[6]; /* 48-bit channel identifier */
  uint32_t sequence;
  uint32_t payload_len;
} rnp_header_t;

/* ── Parsed Frame ────────────────────────────────────────── */
typedef struct {
  rnp_header_t header;
  const uint8_t *payload;  /* pointer into source buffer */
  const uint8_t *auth_tag; /* pointer to 16-byte tag (if encrypted) */
} rnp_frame_t;

/* ── Encode / Decode ─────────────────────────────────────── */

/*
 * Encode an RNP header into a byte buffer.
 * buf must be at least RNP_HEADER_SIZE (20) bytes.
 * Returns the number of bytes written (always 20), or 0 on buffer error.
 */
size_t rnp_header_encode(const rnp_header_t *hdr, uint8_t *buf, size_t buf_len);

/*
 * Decode an RNP header from a byte buffer.
 * buf must contain at least RNP_HEADER_SIZE (20) bytes.
 * Returns RNET_OK on success, RNET_ERR_PROTO on invalid magic/version.
 */
int rnp_header_decode(const uint8_t *buf, size_t buf_len, rnp_header_t *hdr);

/*
 * Encode a complete frame (header + payload) into buf.
 * Does NOT add auth_tag (that's done by the crypto layer).
 * Returns total bytes written, or 0 on error.
 */
size_t rnp_frame_encode(const rnp_header_t *hdr, const uint8_t *payload,
                        uint8_t *buf, size_t buf_len);

/*
 * Parse a complete frame from a byte buffer.
 * On success, frame->payload and frame->auth_tag point into buf.
 * Returns RNET_OK on success.
 */
int rnp_frame_decode(const uint8_t *buf, size_t buf_len, rnp_frame_t *frame);

/*
 * Build a DISCOVER frame payload.
 * Contains: node_name (null-terminated), pubkey (32 bytes), services (null-terminated).
 * Returns bytes written to payload_buf.
 */
size_t rnp_build_discover_payload(const char *node_name,
                                  const uint8_t pubkey[32],
                                  const char *services, uint8_t *payload_buf,
                                  size_t payload_buf_len);

/* ── Channel ID helpers ──────────────────────────────────── */

void rnp_channel_id_set(uint8_t dst[6], uint64_t id);
uint64_t rnp_channel_id_get(const uint8_t src[6]);

/* ── Dual-Channel Safety Verification (SIL 4 Section 12.6) ── */
uint32_t rnp_calculate_crc32(const uint8_t *payload, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* RNET_PROTOCOL_H */
