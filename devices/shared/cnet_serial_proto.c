#include "cnet_serial_proto.h"

#include <string.h>

static uint32_t get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static uint16_t get_le16(const uint8_t *p)
{
    return (uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8);
}

static uint16_t crc16_step(uint16_t crc, uint8_t b)
{
    crc ^= (uint16_t)((uint16_t)b << 8);
    for (int i = 0; i < 8; i++) {
        if ((crc & 0x8000u) != 0u) {
            crc = (uint16_t)(((unsigned)crc << 1) ^ 0x1021u);
        } else {
            crc = (uint16_t)((unsigned)crc << 1);
        }
    }
    return crc;
}

uint16_t cnet_ser_crc16(const uint8_t *data, size_t n)
{
    uint16_t crc = 0xFFFFu;
    if (!data && n > 0u) {
        return crc;
    }
    for (size_t i = 0u; i < n; i++) {
        crc = crc16_step(crc, data[i]);
    }
    return crc;
}

static size_t slip_byte_len(uint8_t b)
{
    return (b == CNET_SER_SLIP_END || b == CNET_SER_SLIP_ESC) ? 2u : 1u;
}

static size_t slip_put_byte(uint8_t *dst, uint8_t b)
{
    if (b == CNET_SER_SLIP_END) {
        dst[0] = CNET_SER_SLIP_ESC;
        dst[1] = CNET_SER_SLIP_ESC_END;
        return 2u;
    }
    if (b == CNET_SER_SLIP_ESC) {
        dst[0] = CNET_SER_SLIP_ESC;
        dst[1] = CNET_SER_SLIP_ESC_ESC;
        return 2u;
    }
    dst[0] = b;
    return 1u;
}

size_t cnet_ser_encoded_size(uint8_t pkt_type, const uint8_t *payload, size_t payload_len)
{
    if (payload_len > CNET_SER_DATA_MAX || (payload_len > 0u && !payload)) {
        return 0u;
    }
    uint16_t crc = crc16_step(0xFFFFu, pkt_type);
    size_t sz = 1u + slip_byte_len(pkt_type);
    for (size_t i = 0u; i < payload_len; i++) {
        crc = crc16_step(crc, payload[i]);
        sz += slip_byte_len(payload[i]);
    }
    sz += slip_byte_len((uint8_t)(crc & 0xFFu));
    sz += slip_byte_len((uint8_t)((crc >> 8) & 0xFFu));
    sz += 1u;
    return sz;
}

bool cnet_ser_encode_packet(uint8_t pkt_type, const uint8_t *payload, size_t payload_len,
                            uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!out || !out_len || payload_len > CNET_SER_DATA_MAX || (payload_len > 0u && !payload)) {
        return false;
    }
    size_t need = cnet_ser_encoded_size(pkt_type, payload, payload_len);
    if (need == 0u || need > out_cap) {
        return false;
    }

    size_t pos = 0u;
    out[pos++] = CNET_SER_SLIP_END;

    uint16_t crc = crc16_step(0xFFFFu, pkt_type);
    pos += slip_put_byte(out + pos, pkt_type);
    for (size_t i = 0u; i < payload_len; i++) {
        crc = crc16_step(crc, payload[i]);
        pos += slip_put_byte(out + pos, payload[i]);
    }
    pos += slip_put_byte(out + pos, (uint8_t)(crc & 0xFFu));
    pos += slip_put_byte(out + pos, (uint8_t)((crc >> 8) & 0xFFu));
    out[pos++] = CNET_SER_SLIP_END;
    *out_len = pos;
    return true;
}

void cnet_ser_rx_init(cnet_ser_rx *rx)
{
    if (!rx) {
        return;
    }
    memset(rx, 0, sizeof(*rx));
}

void cnet_ser_rx_reset(cnet_ser_rx *rx)
{
    if (!rx) {
        return;
    }
    uint32_t errs = rx->crc_errors;
    memset(rx, 0, sizeof(*rx));
    rx->crc_errors = errs;
}

cnet_ser_rx_res cnet_ser_rx_feed_byte(cnet_ser_rx *rx, uint8_t byte, uint8_t *pkt_type_out,
                                      const uint8_t **payload_out, size_t *payload_len_out)
{
    if (!rx) {
        return CNET_SER_RX_BAD;
    }

    if (byte == CNET_SER_SLIP_END) {
        size_t flen = rx->len;
        bool was_drop = rx->drop || rx->esc;
        rx->len = 0u;
        rx->esc = false;
        rx->drop = false;

        if (flen == 0u) {
            return CNET_SER_RX_NONE;
        }
        if (was_drop || flen < 3u) {
            rx->crc_errors++;
            return CNET_SER_RX_BAD;
        }
        uint16_t calc = cnet_ser_crc16(rx->buf, flen - 2u);
        uint16_t wire = get_le16(rx->buf + flen - 2u);
        if (calc != wire) {
            rx->crc_errors++;
            return CNET_SER_RX_BAD;
        }
        if (pkt_type_out) {
            *pkt_type_out = rx->buf[0];
        }
        if (payload_out) {
            *payload_out = rx->buf + 1u;
        }
        if (payload_len_out) {
            *payload_len_out = flen - 3u;
        }
        return CNET_SER_RX_PACKET;
    }

    if (rx->drop) {
        return CNET_SER_RX_NONE;
    }

    uint8_t val = byte;
    if (rx->esc) {
        rx->esc = false;
        if (byte == CNET_SER_SLIP_ESC_END) {
            val = CNET_SER_SLIP_END;
        } else if (byte == CNET_SER_SLIP_ESC_ESC) {
            val = CNET_SER_SLIP_ESC;
        } else {
            rx->drop = true;
            return CNET_SER_RX_NONE;
        }
    } else if (byte == CNET_SER_SLIP_ESC) {
        rx->esc = true;
        return CNET_SER_RX_NONE;
    }

    if (rx->len >= sizeof(rx->buf)) {
        rx->drop = true;
        return CNET_SER_RX_NONE;
    }
    rx->buf[rx->len++] = val;
    return CNET_SER_RX_NONE;
}

static uint32_t sanitize_epoch(uint32_t epoch)
{
    return (epoch == 0u) ? 1u : epoch;
}

static bool local_is_initiator(uint8_t my_role, uint32_t my_epoch,
                               uint8_t peer_role, uint32_t peer_epoch)
{
    if (my_role != peer_role) {
        return my_role > peer_role;
    }
    return my_epoch > peer_epoch;
}

void cnet_ser_link_init(cnet_ser_link *st, uint8_t role, uint32_t epoch, uint32_t now_ms)
{
    if (!st) {
        return;
    }
    memset(st, 0, sizeof(*st));
    st->role = role;
    st->my_epoch = sanitize_epoch(epoch);
    st->last_hello_ms = now_ms;
}

void cnet_ser_link_reset(cnet_ser_link *st, uint32_t new_epoch, uint32_t now_ms)
{
    if (!st) {
        return;
    }
    uint8_t role = st->role;
    cnet_ser_link_init(st, role, new_epoch, now_ms);
}

uint32_t cnet_ser_link_tick(cnet_ser_link *st, uint32_t now_ms)
{
    if (!st || st->up) {
        return CNET_SER_ACT_NONE;
    }
    if (!st->hello_sent || (uint32_t)(now_ms - st->last_hello_ms) >= CNET_SER_HELLO_PERIOD_MS) {
        st->hello_sent = true;
        st->last_hello_ms = now_ms;
        return CNET_SER_ACT_SEND_HELLO;
    }
    return CNET_SER_ACT_NONE;
}

uint32_t cnet_ser_link_on_hello(cnet_ser_link *st, const uint8_t *payload, size_t len,
                                uint32_t fresh_epoch, uint32_t now_ms)
{
    if (!st || !payload || len != CNET_SER_HELLO_LEN) {
        return CNET_SER_ACT_NONE;
    }

    uint32_t p_ep = get_le32(payload);
    uint32_t p_seen = get_le32(payload + 4);
    uint8_t p_role = payload[8];
    uint8_t p_up = payload[9];
    if (p_ep == 0u) {
        return CNET_SER_ACT_NONE;
    }

    uint32_t act = CNET_SER_ACT_NONE;

    if (p_ep == st->my_epoch && p_role == st->role) {
        uint32_t rot = sanitize_epoch(fresh_epoch);
        if (rot == st->my_epoch) {
            rot = sanitize_epoch(rot + 1u);
        }
        if (st->up) {
            act |= CNET_SER_ACT_DOWN;
        }
        st->up = false;
        st->initiator = false;
        st->my_epoch = rot;
        st->peer_epoch = p_ep;
        st->peer_role = p_role;
        st->acked_peer_epoch = p_ep;
        st->hello_sent = true;
        st->last_hello_ms = now_ms;
        return act | CNET_SER_ACT_SEND_HELLO;
    }

    if (st->up) {
        if (p_ep != st->peer_epoch) {
            uint32_t rot = sanitize_epoch(fresh_epoch);
            if (rot == st->my_epoch || rot == p_ep) {
                rot = sanitize_epoch(rot + 1u);
            }
            st->up = false;
            st->initiator = false;
            st->my_epoch = rot;
            st->peer_epoch = p_ep;
            st->peer_role = p_role;
            st->acked_peer_epoch = p_ep;
            st->hello_sent = true;
            st->last_hello_ms = now_ms;
            return CNET_SER_ACT_DOWN | CNET_SER_ACT_SEND_HELLO;
        }
        if (p_seen == st->my_epoch && p_up == 0u) {
            st->last_hello_ms = now_ms;
            return CNET_SER_ACT_SEND_HELLO;
        }
        return CNET_SER_ACT_NONE;
    }

    st->peer_epoch = p_ep;
    st->peer_role = p_role;
    bool init = local_is_initiator(st->role, st->my_epoch, p_role, p_ep);

    if (p_seen == st->my_epoch) {
        if (!init) {
            st->up = true;
            st->initiator = false;
            st->acked_peer_epoch = p_ep;
            st->hello_sent = true;
            st->last_hello_ms = now_ms;
            return CNET_SER_ACT_UP | CNET_SER_ACT_SEND_HELLO;
        }
        if (p_up != 0u) {
            st->up = true;
            st->initiator = true;
            st->acked_peer_epoch = p_ep;
            return CNET_SER_ACT_UP;
        }
    }

    if (st->acked_peer_epoch != p_ep) {
        st->acked_peer_epoch = p_ep;
        st->hello_sent = true;
        st->last_hello_ms = now_ms;
        return CNET_SER_ACT_SEND_HELLO;
    }
    return CNET_SER_ACT_NONE;
}

uint32_t cnet_ser_link_on_reset(cnet_ser_link *st, const uint8_t *payload, size_t len,
                                uint32_t fresh_epoch, uint32_t now_ms)
{
    if (!st || !payload || len != CNET_SER_RESET_LEN) {
        return CNET_SER_ACT_NONE;
    }
    uint32_t p_ep = get_le32(payload);
    if (st->up) {
        if (p_ep == 0u || p_ep == st->peer_epoch) {
            uint32_t rot = sanitize_epoch(fresh_epoch);
            if (rot == st->my_epoch) {
                rot = sanitize_epoch(rot + 1u);
            }
            cnet_ser_link_reset(st, rot, now_ms);
            return CNET_SER_ACT_DOWN;
        }
        return CNET_SER_ACT_NONE;
    }
    if (p_ep == st->peer_epoch) {
        st->peer_epoch = 0u;
        st->acked_peer_epoch = 0u;
    }
    return CNET_SER_ACT_NONE;
}

bool cnet_ser_link_encode_hello(const cnet_ser_link *st, uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!st) {
        return false;
    }
    uint8_t p[CNET_SER_HELLO_LEN];
    put_le32(p, st->my_epoch);
    put_le32(p + 4, st->peer_epoch);
    p[8] = st->role;
    p[9] = st->up ? 1u : 0u;
    return cnet_ser_encode_packet(CNET_SER_PKT_HELLO, p, sizeof(p), out, out_cap, out_len);
}

bool cnet_ser_link_encode_reset(const cnet_ser_link *st, uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!st) {
        return false;
    }
    uint8_t p[CNET_SER_RESET_LEN];
    put_le32(p, st->my_epoch);
    return cnet_ser_encode_packet(CNET_SER_PKT_RESET, p, sizeof(p), out, out_cap, out_len);
}
