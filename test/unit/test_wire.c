#include "unity.h"
#include "golden.h"
#include "cnet/cnet_wire.h"
#include "cnet/cnet_frame.h"

#include <string.h>

void setUp(void) {}
void tearDown(void) {}

static void test_transcript_payloads_reencode(void)
{
    uint8_t frame[512];
    size_t flen = 0;
    uint8_t reenc[512];
    cbor_r r;
    cbor_w w;

    /* frame_I_0_HELLO (plain: 10B hdr + payload) */
    TEST_ASSERT_TRUE(golden_get("frame_I_0_HELLO", frame, sizeof(frame), &flen));
    const uint8_t *p = frame + CNET_HDR_SIZE;
    size_t plen = flen - CNET_HDR_SIZE;

    cnet_msg_hello hi;
    cbor_r_init(&r, p, plen);
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_dec_hello(&r, &hi, false));
    TEST_ASSERT_EQUAL_UINT8(5, hi.proto_ver);
    TEST_ASSERT_EQUAL_STRING("mac-dev", hi.name);
    TEST_ASSERT_EQUAL_UINT8(CNET_PROFILE_ID_FULL, hi.profile);
    TEST_ASSERT_EQUAL_UINT16(16384, hi.max_frame);
    TEST_ASSERT_EQUAL_UINT32(0x07, hi.features);
    TEST_ASSERT_EQUAL_UINT8(CNET_AUTH_NONE | CNET_AUTH_PSK, hi.auth_modes);

    cbor_w_init(&w, reenc, sizeof(reenc));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_enc_hello(&w, &hi, false));
    TEST_ASSERT_EQUAL_size_t(plen, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(p, reenc, plen);

    /* frame_R_0_HELLO_R */
    TEST_ASSERT_TRUE(golden_get("frame_R_0_HELLO_R", frame, sizeof(frame), &flen));
    p = frame + CNET_HDR_SIZE;
    plen = flen - CNET_HDR_SIZE;

    cnet_msg_hello hr;
    cbor_r_init(&r, p, plen);
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_dec_hello(&r, &hr, true));
    TEST_ASSERT_EQUAL_STRING("esp32-a1b2", hr.name);
    TEST_ASSERT_EQUAL_UINT8(CNET_PROFILE_ID_LITE, hr.profile);
    TEST_ASSERT_EQUAL_UINT16(512, hr.max_frame);
    TEST_ASSERT_FALSE(hr.cache_hit);
    TEST_ASSERT_EQUAL_UINT16(3, hr.path_sid);

    cbor_w_init(&w, reenc, sizeof(reenc));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_enc_hello(&w, &hr, true));
    TEST_ASSERT_EQUAL_size_t(plen, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(p, reenc, plen);

    /* frame_I_1_AUTH */
    TEST_ASSERT_TRUE(golden_get("frame_I_1_AUTH", frame, sizeof(frame), &flen));
    p = frame + CNET_HDR_SIZE;
    plen = flen - CNET_HDR_SIZE;

    cnet_msg_auth auth;
    cbor_r_init(&r, p, plen);
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_dec_auth(&r, &auth, false));
    TEST_ASSERT_EQUAL_UINT8(CNET_AUTH_PSK, auth.mode);
    TEST_ASSERT_FALSE(auth.cache_hit);

    cbor_w_init(&w, reenc, sizeof(reenc));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_enc_auth(&w, &auth, false));
    TEST_ASSERT_EQUAL_size_t(plen, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(p, reenc, plen);

    /* frame_R_1_AUTH_OK */
    TEST_ASSERT_TRUE(golden_get("frame_R_1_AUTH_OK", frame, sizeof(frame), &flen));
    p = frame + CNET_HDR_SIZE;
    plen = flen - CNET_HDR_SIZE;

    cnet_msg_auth aok;
    cbor_r_init(&r, p, plen);
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_dec_auth(&r, &aok, true));
    TEST_ASSERT_EQUAL_UINT8(CNET_AUTH_PSK, aok.mode);
    TEST_ASSERT_EQUAL_UINT8(1, aok.trust);

    cbor_w_init(&w, reenc, sizeof(reenc));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_enc_auth(&w, &aok, true));
    TEST_ASSERT_EQUAL_size_t(plen, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(p, reenc, plen);
}

static void test_call_reply_event_ping_vectors(void)
{
    uint8_t vec[64], reenc[64];
    size_t len = 0;
    cbor_r r;
    cbor_w w;

    /* call_payload */
    TEST_ASSERT_TRUE(golden_get("call_payload", vec, sizeof(vec), &len));
    cnet_msg_call mc;
    cbor_r_init(&r, vec, len);
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_dec_call(&r, &mc));
    TEST_ASSERT_EQUAL_UINT32(7, mc.call_id);
    TEST_ASSERT_EQUAL_UINT16(2, mc.aid);
    TEST_ASSERT_EQUAL_UINT16(1, mc.instance);
    TEST_ASSERT_EQUAL_UINT8(1, mc.op_id);
    TEST_ASSERT_EQUAL_UINT32(100, mc.op_timeout_ms);
    TEST_ASSERT_EQUAL_size_t(3, mc.args_len);
    cbor_w_init(&w, reenc, sizeof(reenc));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_enc_call(&w, &mc));
    TEST_ASSERT_EQUAL_size_t(len, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(vec, reenc, len);

    /* 5-element CALL with omitted default op_timeout_ms and {} args map */
    {
        uint8_t c5[32], c5_dec[32];
        const uint8_t empty_map[1] = {0xA0u};
        cnet_msg_call m5 = {9u, 2u, 4u, 2u, empty_map, sizeof(empty_map), 0u};
        cbor_w_init(&w, c5, sizeof(c5));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_enc_call(&w, &m5));
        TEST_ASSERT_EQUAL_size_t(6u, cbor_w_len(&w)); /* [9, 2, 4, 2, {}] = 85 09 02 04 02 a0 */
        cbor_r_init(&r, c5, cbor_w_len(&w));
        cnet_msg_call m5_out;
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_dec_call(&r, &m5_out));
        TEST_ASSERT_EQUAL_UINT32(9u, m5_out.call_id);
        TEST_ASSERT_EQUAL_UINT16(2u, m5_out.aid);
        TEST_ASSERT_EQUAL_UINT16(4u, m5_out.instance);
        TEST_ASSERT_EQUAL_UINT8(2u, m5_out.op_id);
        TEST_ASSERT_EQUAL_UINT32(0u, m5_out.op_timeout_ms);
        TEST_ASSERT_EQUAL_size_t(1u, m5_out.args_len);
        TEST_ASSERT_EQUAL_UINT8(0xA0u, m5_out.args[0]);
        cbor_w_init(&w, c5_dec, sizeof(c5_dec));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_enc_call(&w, &m5_out));
        TEST_ASSERT_EQUAL_size_t(6u, cbor_w_len(&w));
    }

    /* reply_payload */
    TEST_ASSERT_TRUE(golden_get("reply_payload", vec, sizeof(vec), &len));
    cnet_msg_reply mr;
    cbor_r_init(&r, vec, len);
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_dec_reply(&r, &mr));
    TEST_ASSERT_EQUAL_UINT32(7, mr.call_id);
    TEST_ASSERT_EQUAL_INT(CNET_OK, mr.status);
    cbor_w_init(&w, reenc, sizeof(reenc));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_enc_reply(&w, &mr));
    TEST_ASSERT_EQUAL_size_t(len, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(vec, reenc, len);

    /* ping_payload */
    TEST_ASSERT_TRUE(golden_get("ping_payload", vec, sizeof(vec), &len));
    cnet_msg_ping mp;
    cbor_r_init(&r, vec, len);
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_dec_ping(&r, &mp));
    TEST_ASSERT_EQUAL_UINT32(1, mp.token);
    TEST_ASSERT_EQUAL_UINT32(0, mp.rx_high_seq);
    TEST_ASSERT_EQUAL_UINT32(0, mp.hold_gen);
    cbor_w_init(&w, reenc, sizeof(reenc));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_enc_ping(&w, &mp));
    TEST_ASSERT_EQUAL_size_t(len, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(vec, reenc, len);

    /* event_payload */
    TEST_ASSERT_TRUE(golden_get("event_payload", vec, sizeof(vec), &len));
    cnet_msg_event me;
    cbor_r_init(&r, vec, len);
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_dec_event(&r, &me));
    TEST_ASSERT_EQUAL_UINT16(2, me.aid);
    TEST_ASSERT_EQUAL_UINT16(4, me.instance);
    TEST_ASSERT_EQUAL_UINT8(1, me.ev_id);
    TEST_ASSERT_EQUAL_UINT64(1000000ull, me.ts_us);
    cbor_w_init(&w, reenc, sizeof(reenc));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_enc_event(&w, &me));
    TEST_ASSERT_EQUAL_size_t(len, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(vec, reenc, len);
}

static void test_wire_validation_and_unknown_keys(void)
{
    uint8_t buf[128];
    cbor_w w;
    cbor_r r;

    /* Map with unknown key 99 and out-of-order keys (2 then 1) for OFFER_ACK */
    const uint8_t hash[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_map(&w, 3);
    cbor_w_uint(&w, 2);
    cbor_w_int(&w, CNET_E_PERM);
    cbor_w_uint(&w, 99);
    cbor_w_cstr(&w, "unknown-ignored");
    cbor_w_uint(&w, 1);
    cbor_w_bstr(&w, hash, 8);
    TEST_ASSERT_TRUE(cbor_w_ok(&w));

    uint8_t hash_out[8];
    cnet_status st = 0;
    cbor_r_init(&r, buf, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_dec_offer_ack(&r, hash_out, &st));
    TEST_ASSERT_EQUAL_INT(CNET_E_PERM, st);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(hash, hash_out, 8);

    /* Missing mandatory key -> E_PROTO */
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_map(&w, 1);
    cbor_w_uint(&w, 1);
    cbor_w_bstr(&w, hash, 8);
    cbor_r_init(&r, buf, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_INT(CNET_E_PROTO, cnet_wire_dec_offer_ack(&r, hash_out, &st));

    /* Wrong type -> E_PROTO */
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_map(&w, 2);
    cbor_w_uint(&w, 1);
    cbor_w_uint(&w, 42);
    cbor_w_uint(&w, 2);
    cbor_w_int(&w, 0);
    cbor_r_init(&r, buf, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_INT(CNET_E_PROTO, cnet_wire_dec_offer_ack(&r, hash_out, &st));

    /* ERROR truncates text to 32 bytes */
    cbor_w_init(&w, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_enc_error(&w, CNET_E_PROTO, "01234567890123456789012345678901EXTRA"));
    cnet_status ec = 0;
    char etext[33];
    cbor_r_init(&r, buf, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_dec_error(&r, &ec, etext));
    TEST_ASSERT_EQUAL_INT(CNET_E_PROTO, ec);
    TEST_ASSERT_EQUAL_size_t(32, strlen(etext));
    TEST_ASSERT_EQUAL_STRING("01234567890123456789012345678901", etext);

    /* HELLO with oversize name (>24) or invalid char -> E_PROTO */
    cnet_msg_hello bad_h = {0};
    bad_h.proto_ver = 4;
    bad_h.profile = 1;
    bad_h.max_frame = 512;
    bad_h.features = 7;
    bad_h.auth_modes = 2;
    strcpy(bad_h.name, "bad name with spaces");
    cbor_w_init(&w, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_enc_hello(&w, &bad_h, false));
    cbor_r_init(&r, buf, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_INT(CNET_E_PROTO, cnet_wire_dec_hello(&r, &bad_h, false));
}

static void test_offer_and_update_out_of_order(void)
{
    uint8_t buf[128];
    cbor_w w;
    cbor_r r;
    const uint8_t hash[8] = {9, 8, 7, 6, 5, 4, 3, 2};

    /* Out-of-order OFFER with full=true and 1 dummy descriptor (0xa0 empty map) */
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_map(&w, 5);
    cbor_w_uint(&w, 5);
    cbor_w_array(&w, 1);
    cbor_w_map(&w, 0);
    cbor_w_uint(&w, 1);
    cbor_w_bstr(&w, hash, 8);
    cbor_w_uint(&w, 2);
    cbor_w_bool(&w, true);
    cbor_w_uint(&w, 3);
    cbor_w_uint(&w, 0);
    cbor_w_uint(&w, 4);
    cbor_w_uint(&w, 1);

    cnet_msg_offer mo;
    cbor_r_init(&r, buf, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_dec_offer(&r, &mo));
    TEST_ASSERT_TRUE(mo.full);
    TEST_ASSERT_EQUAL_size_t(1, mo.n_desc);
    TEST_ASSERT_EQUAL_INT(CBOR_T_MAP, cbor_r_peek(&r));
    size_t mp = 99;
    TEST_ASSERT_TRUE(cbor_r_map(&r, &mp));
    TEST_ASSERT_EQUAL_size_t(0, mp);

    /* UPDATE round-trip (with removed aids and removed instances) */
    cnet_msg_update mu = {0};
    memcpy(mu.hash, hash, 8);
    mu.removed[0] = 2;
    mu.n_removed = 1;
    mu.removed_insts[0] = 4;
    mu.removed_insts[1] = 5;
    mu.n_removed_insts = 2;
    mu.n_desc = 1;
    cbor_w_init(&w, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_enc_update_begin(&w, &mu));
    cbor_w_map(&w, 0);
    TEST_ASSERT_TRUE(cbor_w_ok(&w));

    cnet_msg_update mu_dec;
    cbor_r_init(&r, buf, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_wire_dec_update(&r, &mu_dec));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(hash, mu_dec.hash, 8);
    TEST_ASSERT_EQUAL_UINT8(1, mu_dec.n_removed);
    TEST_ASSERT_EQUAL_UINT16(2, mu_dec.removed[0]);
    TEST_ASSERT_EQUAL_UINT8(2, mu_dec.n_removed_insts);
    TEST_ASSERT_EQUAL_UINT16(4, mu_dec.removed_insts[0]);
    TEST_ASSERT_EQUAL_UINT16(5, mu_dec.removed_insts[1]);
    TEST_ASSERT_EQUAL_size_t(1, mu_dec.n_desc);
    TEST_ASSERT_TRUE(cbor_r_skip(&r));
    TEST_ASSERT_TRUE(cbor_r_at_end(&r));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_transcript_payloads_reencode);
    RUN_TEST(test_call_reply_event_ping_vectors);
    RUN_TEST(test_wire_validation_and_unknown_keys);
    RUN_TEST(test_offer_and_update_out_of_order);
    return UNITY_END();
}
