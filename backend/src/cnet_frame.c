#include "cnet/cnet_frame.h"

#include <string.h>

static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static uint16_t get_le16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[1] << 8) | (uint16_t)p[0]);
}

bool cnet_ftype_valid(uint8_t type)
{
    switch (type) {
    case CNET_T_HELLO:
    case CNET_T_HELLO_R:
    case CNET_T_AUTH:
    case CNET_T_AUTH_OK:
    case CNET_T_OFFER:
    case CNET_T_OFFER_ACK:
    case CNET_T_READY:
    case CNET_T_UPDATE:
    case CNET_T_PATH_BIND:
    case CNET_T_PATH_BIND_OK:
    case CNET_T_PATH_CTRL:
    case CNET_T_PATH_CTRL_ACK:
    case CNET_T_PATH_BIND_REJECT:
    case CNET_T_CALL_ACK:
    case CNET_T_CALL:
    case CNET_T_REPLY:
    case CNET_T_EVENT:
    case CNET_T_CANCEL:
    case CNET_T_SREL:
    case CNET_T_SACK:
    case CNET_T_BULK:
    case CNET_T_PING:
    case CNET_T_PONG:
    case CNET_T_WHO:
    case CNET_T_HERE:
    case CNET_T_CLOSE:
    case CNET_T_ERROR:
        return true;
    default:
        return false;
    }
}

bool cnet_hdr_encode(const cnet_hdr *h, uint8_t out[CNET_HDR_SIZE])
{
    if (!h || !out) {
        return false;
    }
    if (h->ver != CNET_WIRE_VERSION || !cnet_ftype_valid(h->type)) {
        return false;
    }
    if ((h->flags & (uint8_t)~CNET_FLAG_ENC) != 0u) {
        return false;
    }
    out[0] = h->ver;
    out[1] = h->type;
    out[2] = h->flags;
    out[3] = h->qos;
    put_le16(out + 4, h->path_sid);
    put_le16(out + 6, h->seq);
    put_le16(out + 8, h->len);
    return true;
}

cnet_status cnet_hdr_decode(const uint8_t in[CNET_HDR_SIZE], cnet_hdr *h)
{
    if (!in || !h) {
        return CNET_E_INVAL;
    }
    uint8_t ver = in[0];
    uint8_t type = in[1];
    uint8_t flags = in[2];

    if (ver != CNET_WIRE_VERSION || !cnet_ftype_valid(type)) {
        return CNET_E_PROTO;
    }
    if ((flags & (uint8_t)~CNET_FLAGS_KNOWN) != 0u) {
        return CNET_E_PROTO;
    }
    if ((flags & (CNET_FLAG_FRAG | CNET_FLAG_MORE | CNET_FLAG_ACK_REQ)) != 0u) {
        return CNET_E_UNSUPPORTED;
    }

    h->ver = ver;
    h->type = type;
    h->flags = flags;
    h->qos = in[3];
    h->path_sid = get_le16(in + 4);
    h->seq = get_le16(in + 6);
    h->len = get_le16(in + 8);
    return CNET_OK;
}

void cnet_rx_init(cnet_rx *rx, uint8_t *buf, size_t cap)
{
    if (!rx) {
        return;
    }
    rx->buf = buf;
    rx->cap = cap;
    rx->have = 0u;
    rx->hdr_ok = false;
    memset(&rx->hdr, 0, sizeof(rx->hdr));
}

void cnet_rx_reset(cnet_rx *rx)
{
    if (!rx) {
        return;
    }
    rx->have = 0u;
    rx->hdr_ok = false;
    memset(&rx->hdr, 0, sizeof(rx->hdr));
}

cnet_rx_result cnet_rx_feed(cnet_rx *rx, const uint8_t **data, size_t *n)
{
    if (!rx || !rx->buf || rx->cap < CNET_HDR_SIZE || !data || !n || (*n > 0u && !*data)) {
        return CNET_RX_ERROR;
    }

    if (!rx->hdr_ok) {
        if (rx->have < CNET_HDR_SIZE) {
            size_t need = (size_t)CNET_HDR_SIZE - rx->have;
            size_t take = (*n < need) ? *n : need;
            if (take > 0u) {
                memcpy(rx->buf + rx->have, *data, take);
                rx->have += take;
                *data += take;
                *n -= take;
            }
            if (rx->have < CNET_HDR_SIZE) {
                return CNET_RX_MORE;
            }
        }
        if (cnet_hdr_decode(rx->buf, &rx->hdr) != CNET_OK) {
            return CNET_RX_ERROR;
        }
        size_t total = cnet_frame_wire_len(&rx->hdr);
        if (total > rx->cap) {
            return CNET_RX_ERROR;
        }
        rx->hdr_ok = true;
        if (total == (size_t)CNET_HDR_SIZE) {
            return CNET_RX_FRAME;
        }
    }

    size_t total = cnet_frame_wire_len(&rx->hdr);
    if (rx->have >= total) {
        return CNET_RX_FRAME;
    }
    size_t need = total - rx->have;
    size_t take = (*n < need) ? *n : need;
    if (take > 0u) {
        memcpy(rx->buf + rx->have, *data, take);
        rx->have += take;
        *data += take;
        *n -= take;
    }
    return (rx->have == total) ? CNET_RX_FRAME : CNET_RX_MORE;
}
