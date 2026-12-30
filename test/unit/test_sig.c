#include "unity.h"
#include "cnet/cnet_sig.h"
#include "cnet/cnet_cbor.h"

#include <string.h>

void setUp(void) {}
void tearDown(void) {}

static void test_instance_sets(void)
{
    cnet_inst_set s;

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_parse("", &s));
    TEST_ASSERT_TRUE(s.singleton);
    TEST_ASSERT_TRUE(cnet_inst_contains(&s, 0));
    TEST_ASSERT_FALSE(cnet_inst_contains(&s, 1));

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_parse("5", &s));
    TEST_ASSERT_FALSE(s.singleton);
    TEST_ASSERT_FALSE(cnet_inst_contains(&s, 0));
    TEST_ASSERT_TRUE(cnet_inst_contains(&s, 5));

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_parse("1-2,4-5,18-19", &s));
    TEST_ASSERT_TRUE(cnet_inst_contains(&s, 1));
    TEST_ASSERT_TRUE(cnet_inst_contains(&s, 2));
    TEST_ASSERT_FALSE(cnet_inst_contains(&s, 3));
    TEST_ASSERT_TRUE(cnet_inst_contains(&s, 4));
    TEST_ASSERT_TRUE(cnet_inst_contains(&s, 19));

    /* Unsorted ranges + exact 8 ranges allowed */
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_parse("10,2-3,1,4,5,6,7,8", &s));
    TEST_ASSERT_TRUE(cnet_inst_contains(&s, 10));
    TEST_ASSERT_TRUE(cnet_inst_contains(&s, 2));

    /* Rejections */
    TEST_ASSERT_NOT_EQUAL(CNET_OK, cnet_inst_parse("5-1", &s));
    TEST_ASSERT_NOT_EQUAL(CNET_OK, cnet_inst_parse("a", &s));
    TEST_ASSERT_NOT_EQUAL(CNET_OK, cnet_inst_parse(",1", &s));
    TEST_ASSERT_NOT_EQUAL(CNET_OK, cnet_inst_parse("1,", &s));
    TEST_ASSERT_NOT_EQUAL(CNET_OK, cnet_inst_parse("1, 2", &s));
    TEST_ASSERT_NOT_EQUAL(CNET_OK, cnet_inst_parse("65536", &s));
    TEST_ASSERT_NOT_EQUAL(CNET_OK, cnet_inst_parse("1,2,3,4,5,6,7,8,9", &s));
}

static void test_sig_syntax_table(void)
{
    const char *valid[] = {
        "",
        "u8",
        "u16",
        "u32",
        "u64",
        "i8",
        "i16",
        "i32",
        "i64",
        "f32",
        "f64",
        "bool",
        "str",
        "bytes",
        "level:u8",
        "level:u8,hold_ms:u32?",
        "a:u8,b:u16?,c:u32?",
        "mode:enum(in,out,in_pu,in_pd)",
        "edge:enum(rise,fall,both,off)?",
        "x_1:f32,y_2:f64,flag:bool,data:bytes?",
    };
    for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
        TEST_ASSERT_EQUAL_INT_MESSAGE(CNET_OK, cnet_sig_syntax_check(valid[i]), valid[i]);
    }

    const char *invalid[] = {
        " ",
        ",",
        "u8,",
        ",u8",
        "u8,,u16",
        ":u8",
        "Level:u8",
        "a:b:u8",
        "u8??",
        "level:u8?,hold_ms:u32",
        "a:u8?,b:u8,c:u8?",
        "enum()",
        "enum(a,)",
        "enum(,a)",
        "enum(a,B)",
        "enum(a)x",
        "foo:bar",
        "u128",
        "int",
        "level: u8",
        "u8 ,u16",
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        TEST_ASSERT_NOT_EQUAL_MESSAGE(CNET_OK, cnet_sig_syntax_check(invalid[i]), invalid[i]);
    }
}

static void test_sig_check_args_and_enums(void)
{
    uint8_t buf[64];
    cbor_w w;

    /* {1: 1} */
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_map(&w, 1);
    cbor_w_uint(&w, 1);
    cbor_w_uint(&w, 1);
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_sig_check_args("level:u8,hold_ms:u32?", buf, cbor_w_len(&w)));

    /* {1: 1, 2: 100} */
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_map(&w, 2);
    cbor_w_uint(&w, 1);
    cbor_w_uint(&w, 1);
    cbor_w_uint(&w, 2);
    cbor_w_uint(&w, 100);
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_sig_check_args("level:u8,hold_ms:u32?", buf, cbor_w_len(&w)));

    /* Skipping arg 2 while passing arg 3: {1: 1, 3: 500} */
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_map(&w, 2);
    cbor_w_uint(&w, 1);
    cbor_w_uint(&w, 1);
    cbor_w_uint(&w, 3);
    cbor_w_uint(&w, 500);
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_sig_check_args("level:u8,opt1:u16?,opt2:u32?", buf, cbor_w_len(&w)));

    /* {} missing required key 1 -> ARGS */
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_map(&w, 0);
    TEST_ASSERT_EQUAL_INT(CNET_E_ARGS, cnet_sig_check_args("level:u8,hold_ms:u32?", buf, cbor_w_len(&w)));

    /* {1: 256} -> ARGS */
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_map(&w, 1);
    cbor_w_uint(&w, 1);
    cbor_w_uint(&w, 256);
    TEST_ASSERT_EQUAL_INT(CNET_E_ARGS, cnet_sig_check_args("level:u8,hold_ms:u32?", buf, cbor_w_len(&w)));

    /* {1: 1, 2: 2, 3: 3} extra unknown key -> ARGS */
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_map(&w, 3);
    cbor_w_uint(&w, 1);
    cbor_w_uint(&w, 1);
    cbor_w_uint(&w, 2);
    cbor_w_uint(&w, 2);
    cbor_w_uint(&w, 3);
    cbor_w_uint(&w, 3);
    TEST_ASSERT_EQUAL_INT(CNET_E_ARGS, cnet_sig_check_args("level:u8,hold_ms:u32?", buf, cbor_w_len(&w)));

    /* {1: "x"} -> ARGS */
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_map(&w, 1);
    cbor_w_uint(&w, 1);
    cbor_w_cstr(&w, "x");
    TEST_ASSERT_EQUAL_INT(CNET_E_ARGS, cnet_sig_check_args("level:u8,hold_ms:u32?", buf, cbor_w_len(&w)));

    /* Duplicate key -> ARGS */
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_map(&w, 2);
    cbor_w_uint(&w, 1);
    cbor_w_uint(&w, 1);
    cbor_w_uint(&w, 1);
    cbor_w_uint(&w, 1);
    TEST_ASSERT_EQUAL_INT(CNET_E_ARGS, cnet_sig_check_args("level:u8,hold_ms:u32?", buf, cbor_w_len(&w)));

    /* Enum bounds: 0,1,2 valid; 3 invalid */
    for (uint64_t idx = 0; idx < 4; idx++) {
        cbor_w_init(&w, buf, sizeof(buf));
        cbor_w_map(&w, 1);
        cbor_w_uint(&w, 1);
        cbor_w_uint(&w, idx);
        cnet_status exp = (idx < 3) ? CNET_OK : CNET_E_ARGS;
        TEST_ASSERT_EQUAL_INT(exp, cnet_sig_check_args("m:enum(a,b,c)", buf, cbor_w_len(&w)));
    }

    /* f32/f64 accept floats and ints */
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_map(&w, 2);
    cbor_w_uint(&w, 1);
    cbor_w_int(&w, -5);
    cbor_w_uint(&w, 2);
    cbor_w_f64(&w, 2.5);
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_sig_check_args("a:f32,b:f64", buf, cbor_w_len(&w)));
}

static void test_sig_encode_kv(void)
{
    uint8_t out[64];
    size_t len = 0;

    const char *kv1[] = {"level=1"};
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_sig_encode_kv("level:u8,hold_ms:u32?", kv1, 1, out, sizeof(out), &len));
    TEST_ASSERT_EQUAL_size_t(3, len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(((const uint8_t[]){0xa1, 0x01, 0x01}), out, 3);

    const char *kv2[] = {"level=1", "hold_ms=2000"};
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_sig_encode_kv("level:u8,hold_ms:u32?", kv2, 2, out, sizeof(out), &len));
    TEST_ASSERT_EQUAL_size_t(7, len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(((const uint8_t[]){0xa2, 0x01, 0x01, 0x02, 0x19, 0x07, 0xd0}), out, 7);

    /* Unnamed positional + named + hex + bool + enum + bytes */
    const char *kv3[] = {"2=true", "1=0x10", "m=out", "data=deadbeef"};
    TEST_ASSERT_EQUAL_INT(CNET_OK,
                          cnet_sig_encode_kv("u8,bool,m:enum(in,out),data:bytes", kv3, 4, out, sizeof(out), &len));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_sig_check_args("u8,bool,m:enum(in,out),data:bytes", out, len));

    const char *kv4[] = {"2=true", "1=0x10", "3=out", "4=deadbeef"};
    TEST_ASSERT_EQUAL_INT(CNET_OK,
                          cnet_sig_encode_kv("u8,bool,enum(in,out),bytes", kv4, 4, out, sizeof(out), &len));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_sig_check_args("u8,bool,enum(in,out),bytes", out, len));

    /* Skipping intermediate optional item now works cleanly -> {2: 2}! */
    const char *kv_skip[] = {"b=2"};
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_sig_encode_kv("a:u8?,b:u8?", kv_skip, 1, out, sizeof(out), &len));
    TEST_ASSERT_EQUAL_size_t(3, len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(((const uint8_t[]){0xa1, 0x02, 0x02}), out, 3);
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_sig_check_args("a:u8?,b:u8?", out, len));

    /* Omitting required key -> ARGS */
    TEST_ASSERT_EQUAL_INT(CNET_E_ARGS, cnet_sig_encode_kv("a:u8,b:u8?", kv_skip, 1, out, sizeof(out), &len));

    /* Bad hex / out of range -> ARGS */
    const char *kv_bad_hex[] = {"data=abc"};
    TEST_ASSERT_EQUAL_INT(CNET_E_ARGS, cnet_sig_encode_kv("data:bytes", kv_bad_hex, 1, out, sizeof(out), &len));
    const char *kv_oob[] = {"x=-129"};
    TEST_ASSERT_EQUAL_INT(CNET_E_ARGS, cnet_sig_encode_kv("x:i8", kv_oob, 1, out, sizeof(out), &len));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_instance_sets);
    RUN_TEST(test_sig_syntax_table);
    RUN_TEST(test_sig_check_args_and_enums);
    RUN_TEST(test_sig_encode_kv);
    return UNITY_END();
}
