/*
 * RNET — RNP Frame Encoder / Decoder
 * All multi-byte fields are little-endian on the wire.
 */

#include "protocol.h"
#include "Checksum.h"
#include <string.h>

/* ── Endian helpers (portable, no platform dependency) ──── */

static inline void write_le32(uint8_t *buf, uint32_t val) {
  buf[0] = (uint8_t)(val & 0xFFu);
  buf[1] = (uint8_t)((val >> 8) & 0xFFu);
  buf[2] = (uint8_t)((val >> 16) & 0xFFu);
  buf[3] = (uint8_t)((val >> 24) & 0xFFu);
}

static inline uint32_t read_le32(const uint8_t *buf) {
  return (uint32_t)buf[0] | ((uint32_t)buf[1] << 8) |
         ((uint32_t)buf[2] << 16) | ((uint32_t)buf[3] << 24);
}

/* ── Channel ID (48-bit LE) ──────────────────────────────── */

void rnp_channel_id_set(uint8_t dst[6], uint64_t id) {
  if (dst != NULL) {
    dst[0] = (uint8_t)(id & 0xFFu);
    dst[1] = (uint8_t)((id >> 8) & 0xFFu);
    dst[2] = (uint8_t)((id >> 16) & 0xFFu);
    dst[3] = (uint8_t)((id >> 24) & 0xFFu);
    dst[4] = (uint8_t)((id >> 32) & 0xFFu);
    dst[5] = (uint8_t)((id >> 40) & 0xFFu);
  }
}

uint64_t rnp_channel_id_get(const uint8_t src[6]) {
  uint64_t id = 0;
  if (src != NULL) {
    id = (uint64_t)src[0] | ((uint64_t)src[1] << 8) |
         ((uint64_t)src[2] << 16) | ((uint64_t)src[3] << 24) |
         ((uint64_t)src[4] << 32) | ((uint64_t)src[5] << 40);
  }
  return id;
}

/* ── Header Encode ───────────────────────────────────────── */

size_t rnp_header_encode(const rnp_header_t *hdr, uint8_t *buf, size_t buf_len) {
  size_t bytesWritten = 0;

  if (hdr != NULL && buf != NULL) {
    if (buf_len >= RNP_HEADER_SIZE) {
      /* [0..3] Magic */
      write_le32(&buf[0], RNP_MAGIC);

      /* [4] version (upper nibble) | msg_type (lower nibble) */
      buf[4] = (uint8_t)(((hdr->version & 0x0Fu) << 4) | (hdr->msg_type & 0x0Fu));

      /* [5] Flags */
      buf[5] = hdr->flags;

      /* [6..11] Channel ID (48-bit LE) */
      memcpy(&buf[6], hdr->channel_id, 6);

      /* [12..15] Sequence */
      write_le32(&buf[12], hdr->sequence);

      /* [16..19] Payload length */
      write_le32(&buf[16], hdr->payload_len);

      bytesWritten = RNP_HEADER_SIZE;
    }
  }

  return bytesWritten;
}

/* ── Header Decode ───────────────────────────────────────── */

int rnp_header_decode(const uint8_t *buf, size_t buf_len, rnp_header_t *hdr) {
  int returnStatus = RNET_OK;

  if (buf != NULL && hdr != NULL) {
    if (buf_len >= RNP_HEADER_SIZE) {
      /* Validate magic */
      hdr->magic = read_le32(&buf[0]);
      if (hdr->magic == RNP_MAGIC) {
        /* Version + type */
        hdr->version = (uint8_t)((buf[4] >> 4) & 0x0Fu);
        hdr->msg_type = (uint8_t)(buf[4] & 0x0Fu);

        /* Validate version */
        if (hdr->version == RNP_VERSION) {
          /* Flags */
          hdr->flags = buf[5];

          /* Channel ID */
          memcpy(hdr->channel_id, &buf[6], 6);

          /* Sequence */
          hdr->sequence = read_le32(&buf[12]);

          /* Payload length */
          hdr->payload_len = read_le32(&buf[16]);

          /* Sanity check payload length */
          if (hdr->payload_len <= RNP_MAX_PAYLOAD) {
            returnStatus = RNET_OK;
          } else {
            returnStatus = RNET_ERR_PROTO;
          }
        } else {
          returnStatus = RNET_ERR_PROTO;
        }
      } else {
        returnStatus = RNET_ERR_PROTO;
      }
    } else {
      returnStatus = RNET_ERR_PROTO;
    }
  } else {
    returnStatus = RNET_ERR_PARAM;
  }

  return returnStatus;
}

/* ── Frame Encode ────────────────────────────────────────── */

size_t rnp_frame_encode(const rnp_header_t *hdr, const uint8_t *payload,
                        uint8_t *buf, size_t buf_len) {
  size_t totalBytesWritten = 0;

  if (hdr != NULL && buf != NULL) {
    size_t totalNeeded = RNP_HEADER_SIZE + hdr->payload_len;
    if (buf_len >= totalNeeded) {
      /* Encode header */
      if (rnp_header_encode(hdr, buf, buf_len) == RNP_HEADER_SIZE) {
        /* Copy payload if present */
        if (payload != NULL && hdr->payload_len > 0) {
          memcpy(&buf[RNP_HEADER_SIZE], payload, hdr->payload_len);
        }
        totalBytesWritten = totalNeeded;
      }
    }
  }

  return totalBytesWritten;
}

/* ── Frame Decode ────────────────────────────────────────── */

int rnp_frame_decode(const uint8_t *buf, size_t buf_len, rnp_frame_t *frame) {
  int returnStatus = RNET_OK;

  if (buf != NULL && frame != NULL) {
    returnStatus = rnp_header_decode(buf, buf_len, &frame->header);
    if (returnStatus == RNET_OK) {
      /* Calculate expected bytes */
      size_t expected = RNP_HEADER_SIZE + frame->header.payload_len;
      if (frame->header.flags & RNP_FLAG_ENCRYPTED) {
        expected += RNP_AUTH_TAG_SIZE;
      }

      if (buf_len >= expected) {
        /* Set payload pointer */
        if (frame->header.payload_len > 0) {
          frame->payload = &buf[RNP_HEADER_SIZE];
        } else {
          frame->payload = NULL;
        }

        /* Set auth tag pointer */
        if (frame->header.flags & RNP_FLAG_ENCRYPTED) {
          frame->auth_tag = &buf[RNP_HEADER_SIZE + frame->header.payload_len];
        } else {
          frame->auth_tag = NULL;
        }
      } else {
        returnStatus = RNET_ERR_PROTO;
      }
    }
  } else {
    returnStatus = RNET_ERR_PARAM;
  }

  return returnStatus;
}

/* ── DISCOVER Payload Builder ────────────────────────────── */

size_t rnp_build_discover_payload(const char *node_name,
                                  const uint8_t pubkey[32],
                                  const char *services, uint8_t *payload_buf,
                                  size_t payload_buf_len) {
  size_t written = 0;

  if (node_name != NULL && pubkey != NULL && payload_buf != NULL) {
    size_t name_len = strnlen(node_name, RNP_MAX_PAYLOAD) + 1;
    size_t svc_len =
        (services != NULL) ? strnlen(services, RNP_MAX_PAYLOAD) + 1 : 1;

    /* Check for overflow before adding: name_len + 32 + svc_len */
    if (name_len <= RNP_MAX_PAYLOAD && svc_len <= RNP_MAX_PAYLOAD &&
        name_len <= RNP_MAX_PAYLOAD - 32 - svc_len) {
      size_t total = name_len + 32 + svc_len;

      if (payload_buf_len >= total) {
        size_t offset = 0;

        /* Node name (null-terminated) */
        memcpy(&payload_buf[offset], node_name, name_len);
        offset += name_len;

        /* Public key (32 bytes) */
        memcpy(&payload_buf[offset], pubkey, 32);
        offset += 32;

        /* Services (null-terminated) */
        if (services != NULL) {
          memcpy(&payload_buf[offset], services, svc_len);
          offset += svc_len;
        } else {
          payload_buf[offset] = '\0';
          offset += 1;
        }

        written = offset;
      }
    }
  }

  return written;
}

/* ── Dual-Channel Safety Verification ────────────────────── */

uint32_t rnp_calculate_crc32(const uint8_t *payload, size_t len) {
  return CalculateChecksum(payload, (uint64_t)len);
}
