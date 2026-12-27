#include "unity.h"
#include "cnet/cnet_cbor.h"

#include <limits.h>
#include <math.h>
#include <string.h>

void setUp(void) {}
void tearDown(void) {}

static void assert_uint_enc(uint64_t val, const uint8_t *exp, size_t exp_len)
{
    uint8_t buf[16];
    cbor_w w;
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_uint(&w, val);
    TEST_ASSERT_TRUE(cbor_w_ok(&w));
    TEST_ASSERT_EQUAL_size_t(exp_len, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, buf, exp_len);

    cbor_r r;
    cbor_r_init(&r, buf, exp_len);
    TEST_ASSERT_EQUAL_INT(CBOR_T_UINT, cbor_r_peek(&r));
    uint64_t got = 0;
    TEST_ASSERT_TRUE(cbor_r_uint(&r, &got));
    TEST_ASSERT_EQUAL_UINT64(val, got);
    TEST_ASSERT_TRUE(cbor_r_at_end(&r));
}

static void assert_int_enc(int64_t val, const uint8_t *exp, size_t exp_len)
{
    uint8_t buf[16];
    cbor_w w;
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_int(&w, val);
    TEST_ASSERT_TRUE(cbor_w_ok(&w));
    TEST_ASSERT_EQUAL_size_t(exp_len, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, buf, exp_len);

    cbor_r r;
    cbor_r_init(&r, buf, exp_len);
    int64_t got = 0;
    TEST_ASSERT_TRUE(cbor_r_int(&r, &got));
    TEST_ASSERT_EQUAL_INT64(val, got);
    TEST_ASSERT_TRUE(cbor_r_at_end(&r));
}

static void test_rfc8949_integers(void)
{
    assert_uint_enc(0, (const uint8_t[]){0x00}, 1);
    assert_uint_enc(1, (const uint8_t[]){0x01}, 1);
    assert_uint_enc(10, (const uint8_t[]){0x0a}, 1);
    assert_uint_enc(23, (const uint8_t[]){0x17}, 1);
    assert_uint_enc(24, (const uint8_t[]){0x18, 0x18}, 2);
    assert_uint_enc(25, (const uint8_t[]){0x18, 0x19}, 2);
    assert_uint_enc(100, (const uint8_t[]){0x18, 0x64}, 2);
    assert_uint_enc(1000, (const uint8_t[]){0x19, 0x03, 0xe8}, 3);
    assert_uint_enc(1000000, (const uint8_t[]){0x1a, 0x00, 0x0f, 0x42, 0x40}, 5);
    assert_uint_enc(1000000000000ULL,
                    (const uint8_t[]){0x1b, 0x00, 0x00, 0x00, 0xe8, 0xd4, 0xa5, 0x10, 0x00}, 9);

    assert_int_enc(-1, (const uint8_t[]){0x20}, 1);
    assert_int_enc(-10, (const uint8_t[]){0x29}, 1);
    assert_int_enc(-100, (const uint8_t[]){0x38, 0x63}, 2);
    assert_int_enc(-1000, (const uint8_t[]){0x39, 0x03, 0xe7}, 3);
    assert_int_enc(INT64_MIN,
                   (const uint8_t[]){0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 9);
    assert_int_enc(INT64_MAX,
                   (const uint8_t[]){0x1b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 9);
}

static void test_rfc8949_simples_strings_containers(void)
{
    uint8_t buf[64];
    cbor_w w;

    /* false, true, null */
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_bool(&w, false);
    cbor_w_bool(&w, true);
    cbor_w_null(&w);
    TEST_ASSERT_TRUE(cbor_w_ok(&w));
    TEST_ASSERT_EQUAL_size_t(3, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(((const uint8_t[]){0xf4, 0xf5, 0xf6}), buf, 3);

    cbor_r r;
    cbor_r_init(&r, buf, 3);
    bool b = true;
    TEST_ASSERT_EQUAL_INT(CBOR_T_BOOL, cbor_r_peek(&r));
    TEST_ASSERT_TRUE(cbor_r_bool(&r, &b));
    TEST_ASSERT_FALSE(b);
    TEST_ASSERT_TRUE(cbor_r_bool(&r, &b));
    TEST_ASSERT_TRUE(b);
    TEST_ASSERT_EQUAL_INT(CBOR_T_NULL, cbor_r_peek(&r));
    TEST_ASSERT_TRUE(cbor_r_skip(&r));
    TEST_ASSERT_TRUE(cbor_r_at_end(&r));

    /* "" -> 0x60, "a" -> 0x61 0x61, "IETF" -> 0x64 49 45 54 46 */
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_cstr(&w, "");
    TEST_ASSERT_EQUAL_size_t(1, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_HEX8(0x60, buf[0]);

    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_cstr(&w, "a");
    TEST_ASSERT_EQUAL_size_t(2, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(((const uint8_t[]){0x61, 0x61}), buf, 2);

    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_cstr(&w, "IETF");
    TEST_ASSERT_EQUAL_size_t(5, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(((const uint8_t[]){0x64, 0x49, 0x45, 0x54, 0x46}), buf, 5);

    /* [] -> 80, [1,2,3] -> 83010203 */
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_array(&w, 0);
    TEST_ASSERT_EQUAL_size_t(1, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_HEX8(0x80, buf[0]);

    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_array(&w, 3);
    cbor_w_uint(&w, 1);
    cbor_w_uint(&w, 2);
    cbor_w_uint(&w, 3);
    TEST_ASSERT_EQUAL_size_t(4, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(((const uint8_t[]){0x83, 0x01, 0x02, 0x03}), buf, 4);

    /* {} -> a0, {1:2,3:4} -> a201020304 */
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_map(&w, 0);
    TEST_ASSERT_EQUAL_size_t(1, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_HEX8(0xa0, buf[0]);

    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_map(&w, 2);
    cbor_w_uint(&w, 1);
    cbor_w_uint(&w, 2);
    cbor_w_uint(&w, 3);
    cbor_w_uint(&w, 4);
    TEST_ASSERT_EQUAL_size_t(5, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(((const uint8_t[]){0xa2, 0x01, 0x02, 0x03, 0x04}), buf, 5);
}

static void test_floats_and_f16(void)
{
    uint8_t buf[32];
    cbor_w w;

    /* 1.5 f64 -> fb3ff8000000000000 */
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_f64(&w, 1.5);
    TEST_ASSERT_TRUE(cbor_w_ok(&w));
    TEST_ASSERT_EQUAL_size_t(9, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(((const uint8_t[]){0xfb, 0x3f, 0xf8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}), buf, 9);

    /* 1.5 f32 -> fa3fc00000 */
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_f32(&w, 1.5f);
    TEST_ASSERT_TRUE(cbor_w_ok(&w));
    TEST_ASSERT_EQUAL_size_t(5, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(((const uint8_t[]){0xfa, 0x3f, 0xc0, 0x00, 0x00}), buf, 5);

    cbor_r r;
    double d = 0.0;
    /* half: f93c00 = 1.0, f93e00 = 1.5, f90001 = 2^-24, f9c000 = -2.0 */
    const uint8_t f16_cases[] = {0xf9, 0x3c, 0x00, 0xf9, 0x3e, 0x00, 0xf9, 0x00, 0x01, 0xf9, 0xc0, 0x00};
    cbor_r_init(&r, f16_cases, sizeof(f16_cases));
    TEST_ASSERT_TRUE(cbor_r_f64(&r, &d));
    TEST_ASSERT_EQUAL_DOUBLE(1.0, d);
    TEST_ASSERT_TRUE(cbor_r_f64(&r, &d));
    TEST_ASSERT_EQUAL_DOUBLE(1.5, d);
    TEST_ASSERT_TRUE(cbor_r_f64(&r, &d));
    TEST_ASSERT_EQUAL_DOUBLE(1.0 / 16777216.0, d);
    TEST_ASSERT_TRUE(cbor_r_f64(&r, &d));
    TEST_ASSERT_EQUAL_DOUBLE(-2.0, d);
    TEST_ASSERT_TRUE(cbor_r_at_end(&r));
}

static void test_reject_truncated_and_invalid(void)
{
    /* Complex nested item; truncating at every byte boundary must fail without advancing p. */
    const uint8_t valid[] = {0xa2, 0x01, 0x82, 0x61, 0x61, 0x42, 0xaa, 0xbb, 0x02, 0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0};
    for (size_t cut = 0; cut < sizeof(valid); cut++) {
        cbor_r r;
        cbor_r_init(&r, valid, cut);
        const uint8_t *orig = r.p;
        TEST_ASSERT_FALSE(cbor_r_skip(&r));
        TEST_ASSERT_TRUE(r.err);
        TEST_ASSERT_EQUAL_PTR(orig, r.p);
    }
    /* Full valid buffer skips cleanly */
    cbor_r r;
    cbor_r_init(&r, valid, sizeof(valid));
    const uint8_t *raw_p = NULL;
    size_t raw_n = 0;
    TEST_ASSERT_TRUE(cbor_r_item_raw(&r, &raw_p, &raw_n));
    TEST_ASSERT_EQUAL_size_t(sizeof(valid), raw_n);
    TEST_ASSERT_TRUE(cbor_r_at_end(&r));

    /* Reject indefinite lengths, tags, reserved simple values, oversized arrays/maps */
    const uint8_t bad_bytes[][4] = {
        {0x5f, 0xff},       /* indefinite bstr */
        {0x7f, 0xff},       /* indefinite tstr */
        {0x9f, 0xff},       /* indefinite array */
        {0xbf, 0xff},       /* indefinite map */
        {0xc0, 0x00},       /* tag 0 */
        {0xf8, 0x20},       /* simple(32) */
        {0xf7},             /* undefined */
        {0x85, 0x01, 0x02}, /* array len 5 > remaining 2 */
        {0xa2, 0x01, 0x02}, /* map len 2 (needs 4 items) > remaining 2 */
    };
    const size_t bad_lens[] = {2, 2, 2, 2, 2, 2, 1, 3, 3};
    for (size_t i = 0; i < sizeof(bad_lens) / sizeof(bad_lens[0]); i++) {
        cbor_r_init(&r, bad_bytes[i], bad_lens[i]);
        TEST_ASSERT_FALSE(cbor_r_skip(&r));
        TEST_ASSERT_TRUE(r.err);
    }

    /* Depth 8 allowed, depth 9 rejected */
    const uint8_t d8[] = {0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x01};
    cbor_r_init(&r, d8, sizeof(d8));
    TEST_ASSERT_TRUE(cbor_r_skip(&r));
    TEST_ASSERT_TRUE(cbor_r_at_end(&r));

    const uint8_t d9[] = {0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x01};
    cbor_r_init(&r, d9, sizeof(d9));
    TEST_ASSERT_FALSE(cbor_r_skip(&r));
    TEST_ASSERT_TRUE(r.err);

    const uint8_t d9_empty[] = {0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x80};
    cbor_r_init(&r, d9_empty, sizeof(d9_empty));
    TEST_ASSERT_FALSE(cbor_r_skip(&r));
    TEST_ASSERT_TRUE(r.err);
}

static void test_writer_overflow_is_sticky(void)
{
    uint8_t buf[3] = {0};
    cbor_w w;
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_uint(&w, 1); /* 1 byte */
    TEST_ASSERT_TRUE(cbor_w_ok(&w));
    cbor_w_cstr(&w, "abc"); /* needs 4 bytes -> fails */
    TEST_ASSERT_FALSE(cbor_w_ok(&w));
    size_t len_at_fail = cbor_w_len(&w);
    cbor_w_uint(&w, 2); /* must be no-op */
    TEST_ASSERT_FALSE(cbor_w_ok(&w));
    TEST_ASSERT_EQUAL_size_t(len_at_fail, cbor_w_len(&w));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_rfc8949_integers);
    RUN_TEST(test_rfc8949_simples_strings_containers);
    RUN_TEST(test_floats_and_f16);
    RUN_TEST(test_reject_truncated_and_invalid);
    RUN_TEST(test_writer_overflow_is_sticky);
    return UNITY_END();
}
