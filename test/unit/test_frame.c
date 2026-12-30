#include "unity.h"
#include "golden.h"
#include "cnet/cnet_frame.h"

#include <string.h>

void setUp(void) {}
void tearDown(void) {}

static void test_golden_roundtrip(void)
{
    uint8_t call_vec[64];
    size_t call_len = 0;
    TEST_ASSERT_TRUE(golden_get("call_frame_plain", call_vec, sizeof(call_vec), &call_len));
    TEST_ASSERT_EQUAL_size_t(20, call_len);

    cnet_hdr h;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_hdr_decode(call_vec, &h));
    TEST_ASSERT_EQUAL_UINT8(CNET_WIRE_VERSION, h.ver);
    TEST_ASSERT_EQUAL_UINT8(CNET_T_CALL, h.type);
    TEST_ASSERT_EQUAL_UINT8(0, h.flags);
    TEST_ASSERT_EQUAL_UINT8(0x40, h.qos);
    TEST_ASSERT_EQUAL_UINT16(3, h.path_sid);
    TEST_ASSERT_EQUAL_UINT16(5, h.seq);
    TEST_ASSERT_EQUAL_UINT16(10, h.len);
    TEST_ASSERT_EQUAL_size_t(20, cnet_frame_wire_len(&h));

    uint8_t hdr_out[CNET_HDR_SIZE];
    TEST_ASSERT_TRUE(cnet_hdr_encode(&h, hdr_out));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(call_vec, hdr_out, CNET_HDR_SIZE);

    uint8_t reply_vec[64];
    size_t reply_len = 0;
    TEST_ASSERT_TRUE(golden_get("reply_frame_plain", reply_vec, sizeof(reply_vec), &reply_len));
    TEST_ASSERT_EQUAL_size_t(14, reply_len);

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_hdr_decode(reply_vec, &h));
    TEST_ASSERT_EQUAL_UINT8(CNET_T_REPLY, h.type);
    TEST_ASSERT_EQUAL_UINT16(3, h.path_sid);
    TEST_ASSERT_EQUAL_UINT16(5, h.seq);
    TEST_ASSERT_EQUAL_UINT16(4, h.len);
    TEST_ASSERT_TRUE(cnet_hdr_encode(&h, hdr_out));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(reply_vec, hdr_out, CNET_HDR_SIZE);
}

static void test_rx_one_byte_and_reuse(void)
{
    uint8_t call_vec[64];
    size_t call_len = 0;
    TEST_ASSERT_TRUE(golden_get("call_frame_plain", call_vec, sizeof(call_vec), &call_len));

    uint8_t rx_buf[128];
    cnet_rx rx;
    cnet_rx_init(&rx, rx_buf, sizeof(rx_buf));

    for (size_t i = 0; i < call_len; i++) {
        const uint8_t *p = &call_vec[i];
        size_t n = 1;
        cnet_rx_result res = cnet_rx_feed(&rx, &p, &n);
        TEST_ASSERT_EQUAL_size_t(0, n);
        if (i + 1 < call_len) {
            TEST_ASSERT_EQUAL_INT(CNET_RX_MORE, res);
        } else {
            TEST_ASSERT_EQUAL_INT(CNET_RX_FRAME, res);
        }
    }
    TEST_ASSERT_EQUAL_UINT8_ARRAY(call_vec, rx.buf, call_len);

    cnet_rx_reset(&rx);

    /* Zero-length payload frame (unencrypted READY) */
    uint8_t ready_hdr[CNET_HDR_SIZE];
    cnet_hdr h = {CNET_WIRE_VERSION, CNET_T_READY, 0, 0x40, 3, 4, 0};
    TEST_ASSERT_TRUE(cnet_hdr_encode(&h, ready_hdr));
    const uint8_t *p = ready_hdr;
    size_t n = sizeof(ready_hdr);
    TEST_ASSERT_EQUAL_INT(CNET_RX_FRAME, cnet_rx_feed(&rx, &p, &n));
    TEST_ASSERT_EQUAL_size_t(0, n);
}

static void test_rx_two_frames_and_three_chunks(void)
{
    uint8_t call_vec[64], reply_vec[64];
    size_t call_len = 0, reply_len = 0;
    TEST_ASSERT_TRUE(golden_get("call_frame_plain", call_vec, sizeof(call_vec), &call_len));
    TEST_ASSERT_TRUE(golden_get("reply_frame_plain", reply_vec, sizeof(reply_vec), &reply_len));

    uint8_t combined[128];
    memcpy(combined, call_vec, call_len);
    memcpy(combined + call_len, reply_vec, reply_len);

    uint8_t rx_buf[128];
    cnet_rx rx;
    cnet_rx_init(&rx, rx_buf, sizeof(rx_buf));

    const uint8_t *p = combined;
    size_t rem = call_len + reply_len;
    TEST_ASSERT_EQUAL_INT(CNET_RX_FRAME, cnet_rx_feed(&rx, &p, &rem));
    TEST_ASSERT_EQUAL_size_t(reply_len, rem);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(call_vec, rx.buf, call_len);

    cnet_rx_reset(&rx);
    TEST_ASSERT_EQUAL_INT(CNET_RX_FRAME, cnet_rx_feed(&rx, &p, &rem));
    TEST_ASSERT_EQUAL_size_t(0, rem);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(reply_vec, rx.buf, reply_len);

    /* Split across 3 chunks: 4 + 8 + rest */
    cnet_rx_reset(&rx);
    p = call_vec;
    size_t c1 = 4, c2 = 8, c3 = call_len - 12;
    TEST_ASSERT_EQUAL_INT(CNET_RX_MORE, cnet_rx_feed(&rx, &p, &c1));
    TEST_ASSERT_EQUAL_INT(CNET_RX_MORE, cnet_rx_feed(&rx, &p, &c2));
    TEST_ASSERT_EQUAL_INT(CNET_RX_FRAME, cnet_rx_feed(&rx, &p, &c3));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(call_vec, rx.buf, call_len);
}

static void test_rx_errors(void)
{
    uint8_t hdr_bytes[CNET_HDR_SIZE];
    cnet_hdr out;

    /* Bad version (v1 rejected by wire v2) */
    memcpy(hdr_bytes, (const uint8_t[]){1, CNET_T_PING, 0, 0x40, 0, 0, 0, 0, 0, 0}, CNET_HDR_SIZE);
    TEST_ASSERT_EQUAL_INT(CNET_E_PROTO, cnet_hdr_decode(hdr_bytes, &out));

    /* Unknown type */
    memcpy(hdr_bytes, (const uint8_t[]){CNET_WIRE_VERSION, 0x55, 0, 0x40, 0, 0, 0, 0, 0, 0}, CNET_HDR_SIZE);
    TEST_ASSERT_EQUAL_INT(CNET_E_PROTO, cnet_hdr_decode(hdr_bytes, &out));

    /* Reserved upper flag bits */
    memcpy(hdr_bytes, (const uint8_t[]){CNET_WIRE_VERSION, CNET_T_PING, 0x10, 0x40, 0, 0, 0, 0, 0, 0}, CNET_HDR_SIZE);
    TEST_ASSERT_EQUAL_INT(CNET_E_PROTO, cnet_hdr_decode(hdr_bytes, &out));

    /* FRAG / MORE / ACK_REQ -> E_UNSUPPORTED */
    memcpy(hdr_bytes, (const uint8_t[]){CNET_WIRE_VERSION, CNET_T_PING, CNET_FLAG_FRAG, 0x40, 0, 0, 0, 0, 0, 0}, CNET_HDR_SIZE);
    TEST_ASSERT_EQUAL_INT(CNET_E_UNSUPPORTED, cnet_hdr_decode(hdr_bytes, &out));

    uint8_t rx_buf[16];
    cnet_rx rx;
    cnet_rx_init(&rx, rx_buf, sizeof(rx_buf));

    /* len larger than cap (10 + 7 = 17 > 16) */
    const uint8_t too_big[CNET_HDR_SIZE] = {CNET_WIRE_VERSION, CNET_T_PING, 0, 0x40, 0, 0, 0, 0, 7, 0};
    const uint8_t *p = too_big;
    size_t n = sizeof(too_big);
    TEST_ASSERT_EQUAL_INT(CNET_RX_ERROR, cnet_rx_feed(&rx, &p, &n));

    /* FRAG flag in rx_feed -> ERROR */
    cnet_rx_reset(&rx);
    p = hdr_bytes;
    n = sizeof(hdr_bytes);
    TEST_ASSERT_EQUAL_INT(CNET_RX_ERROR, cnet_rx_feed(&rx, &p, &n));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_golden_roundtrip);
    RUN_TEST(test_rx_one_byte_and_reuse);
    RUN_TEST(test_rx_two_frames_and_three_chunks);
    RUN_TEST(test_rx_errors);
    return UNITY_END();
}
