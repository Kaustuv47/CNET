#include "unity.h"
#include "golden.h"
#include "cnet/cnet_abil.h"

#include <string.h>

void setUp(void) {}
void tearDown(void) {}

static cnet_status dummy_fn(cnet_ctx *ctx, void *user, const cnet_call *call, cnet_args *args, cnet_reply *reply)
{
    (void)ctx;
    (void)user;
    (void)call;
    (void)args;
    (void)reply;
    return CNET_OK;
}

static const cnet_op s_bt_ops[] = {
    {1, "scan", "duration_ms:u16", "addr:str,rssi:i8,name:str", 0u, dummy_fn},
};
static const cnet_ability s_bt = {"cnet.bluetooth", {1, 0, 0, 0}, "BLE device scan", s_bt_ops, 1, NULL, 0, NULL, 0};

static const cnet_op s_wifi_ops[] = {
    {1, "scan", "", "ssid:str,rssi:i8,chan:u8", 0u, dummy_fn},
    {2, "status", "", "connected:bool,ssid:str,ip:str", 0u, dummy_fn},
};
static const cnet_ability s_wifi = {"cnet.wifi", {1, 0, 0, 0}, "Wi-Fi scan and status", s_wifi_ops, 2, NULL, 0, NULL, 0};

static const cnet_op s_gpio_ops[] = {
    {1, "write", "level:u8,hold_ms:u32?", "", CNET_OPF_MUTATING, dummy_fn},
    {2, "read", "", "level:u8", 0u, dummy_fn},
};
static const cnet_evdef s_gpio_evs[] = {
    {1, "edge", "level:u8,ts_us:u64"},
};
static const cnet_attr s_gpio_attrs[] = {
    {"voltage_mv", CNET_ATTR_UINT, 3300u, NULL},
};
static const cnet_ability s_gpio = {
    "cnet.gpio", {1, 0, 0, 0}, "GPIO pin I/O and edges", s_gpio_ops, 2, s_gpio_evs, 1, s_gpio_attrs, 1,
};

static const cnet_op s_fs_ops[] = {
    {1, "list", "path:str,start:u32", "count:u32", 0u, dummy_fn},
    {2, "read", "path:str,offset:u64,len:u32", "data:bytes", 0u, dummy_fn},
};
static const cnet_ability s_fs = {"cnet.fs", {1, 0, 0, 0}, "Filesystem directory and file read", s_fs_ops, 2, NULL, 0, NULL, 0};

static void assert_desc_matches(const cnet_local_abil *a, const char *vec_name)
{
    uint8_t buf[512];
    cbor_w w;
    cbor_w_init(&w, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_abil_encode_descriptor(a, &w));

    uint8_t exp[512];
    size_t exp_len = 0;
    TEST_ASSERT_TRUE(golden_get(vec_name, exp, sizeof(exp), &exp_len));
    TEST_ASSERT_EQUAL_size_t(exp_len, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, buf, exp_len);
}

static void test_fixture_descriptors_hashes_and_freeze_order(void)
{
    cnet_abil_table t;
    cnet_abil_table_init(&t);

    /* Register ESP32 set in REVERSE alphabetical order */
    cnet_local_abil *aw = NULL, *ag = NULL, *ab = NULL;
    cnet_inst_h *i0 = NULL, *i1 = NULL, *i2 = NULL, *i4 = NULL, *i5 = NULL, *i18 = NULL, *i19 = NULL;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_abil_register(&t, 0, &s_wifi, NULL, &aw));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_abil_register(&t, 0, &s_gpio, NULL, &ag));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_abil_register(&t, 0, &s_bt, NULL, &ab));

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_register(&t, 0, &(cnet_instance_def){0, "node", NULL, 0}, &i0));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_register(&t, 0, &(cnet_instance_def){1, "gpio1", NULL, 0}, &i1));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_register(&t, 0, &(cnet_instance_def){2, "gpio2", NULL, 0}, &i2));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_register(&t, 0, &(cnet_instance_def){4, "gpio4", NULL, 0}, &i4));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_register(&t, 0, &(cnet_instance_def){5, "gpio5", NULL, 0}, &i5));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_register(&t, 0, &(cnet_instance_def){18, "gpio18", NULL, 0}, &i18));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_register(&t, 0, &(cnet_instance_def){19, "gpio19", NULL, 0}, &i19));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_bind(&t, 0, i0, ab));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_bind(&t, 0, i0, aw));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_bind(&t, 0, i1, ag));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_bind(&t, 0, i2, ag));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_bind(&t, 0, i4, ag));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_bind(&t, 0, i5, ag));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_bind(&t, 0, i18, ag));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_bind(&t, 0, i19, ag));

    cnet_abil_freeze(&t);
    TEST_ASSERT_EQUAL_UINT16(1, ab->aid);
    TEST_ASSERT_EQUAL_UINT16(2, ag->aid);
    TEST_ASSERT_EQUAL_UINT16(3, aw->aid);

    assert_desc_matches(ab, "desc_bluetooth_aid1");
    assert_desc_matches(ag, "desc_gpio_aid2");
    assert_desc_matches(aw, "desc_wifi_aid3");

    {
        uint8_t ibuf[128], iexp[128];
        size_t iexp_len = 0u;
        cbor_w iw;
        cbor_w_init(&iw, ibuf, sizeof(ibuf));
        TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_encode_descriptor(&t, (size_t)(i2 - t.insts), 0xFFFFFFFFu, &iw));
        TEST_ASSERT_TRUE(golden_get("desc_inst_gpio2", iexp, sizeof(iexp), &iexp_len));
        TEST_ASSERT_EQUAL_size_t(iexp_len, cbor_w_len(&iw));
        TEST_ASSERT_EQUAL_UINT8_ARRAY(iexp, ibuf, iexp_len);
    }

    uint8_t h[8], exp[8];
    size_t exp_len = 0;
    uint32_t all_mask = (1u << ab->index) | (1u << ag->index) | (1u << aw->index);
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_abil_compute_hash(&t, all_mask, h));
    TEST_ASSERT_TRUE(golden_get("hash_esp32_all", exp, sizeof(exp), &exp_len) && exp_len == 8);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, h, 8);

    /* Empty hash */
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_abil_compute_hash(&t, 0u, h));
    TEST_ASSERT_TRUE(golden_get("hash_empty", exp, sizeof(exp), &exp_len) && exp_len == 8);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, h, 8);

    /* Mac set */
    cnet_abil_table tm;
    cnet_abil_table_init(&tm);
    cnet_local_abil *mw = NULL, *mf = NULL, *mb = NULL;
    cnet_inst_h *mi0 = NULL, *mi1 = NULL;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_abil_register(&tm, 0, &s_wifi, NULL, &mw));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_abil_register(&tm, 0, &s_fs, NULL, &mf));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_abil_register(&tm, 0, &s_bt, NULL, &mb));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_register(&tm, 0, &(cnet_instance_def){0, "node", NULL, 0}, &mi0));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_register(&tm, 0, &(cnet_instance_def){1, "root1", NULL, 0}, &mi1));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_bind(&tm, 0, mi0, mb));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_bind(&tm, 0, mi0, mf));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_bind(&tm, 0, mi0, mw));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_bind(&tm, 0, mi1, mf));
    cnet_abil_freeze(&tm);
    TEST_ASSERT_EQUAL_UINT16(1, mb->aid);
    TEST_ASSERT_EQUAL_UINT16(2, mf->aid);
    TEST_ASSERT_EQUAL_UINT16(3, mw->aid);
    assert_desc_matches(mf, "desc_fs_aid2");

    uint32_t mac_mask = (1u << mb->index) | (1u << mf->index) | (1u << mw->index);
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_abil_compute_hash(&tm, mac_mask, h));
    TEST_ASSERT_TRUE(golden_get("hash_mac_all", exp, sizeof(exp), &exp_len) && exp_len == 8);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, h, 8);

    /* Post-freeze registration gets next_aid = 4 */
    cnet_local_abil *post = NULL;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_abil_register(&tm, 0, &s_gpio, NULL, &post));
    TEST_ASSERT_EQUAL_UINT16(4, post->aid);

    /* Unregister keeps slot and aid; cnet_abil_by_aid still sees it with alive=false */
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_abil_unregister(&tm, post));
    TEST_ASSERT_NULL(cnet_abil_by_name(&tm, "cnet.gpio"));
    cnet_local_abil *found = cnet_abil_by_aid(&tm, 4);
    TEST_ASSERT_NOT_NULL(found);
    TEST_ASSERT_FALSE(found->alive);
}

static void test_export_policy_table(void)
{
    cnet_abil_table t;
    cnet_abil_table_init(&t);
    cnet_local_abil *ab = NULL, *af = NULL, *aw = NULL;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_abil_register(&t, 0, &s_bt, NULL, &ab));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_abil_register(&t, 0, &s_fs, NULL, &af));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_abil_register(&t, 0, &s_wifi, NULL, &aw));
    cnet_abil_freeze(&t);

    uint32_t bit_b = 1u << ab->index;
    uint32_t bit_f = 1u << af->index;
    uint32_t bit_w = 1u << aw->index;
    uint32_t all = bit_b | bit_f | bit_w;

    const char *def_list[] = {"cnet.wifi", "cnet.nonexistent"};
    const char *esp_list[] = {"cnet.fs:ro", "cnet.wifi"};
    const char *star_list[] = {"*"};
    cnet_export_rule rules[] = {
        {NULL, def_list, 2},
        {"esp32-a1b2", esp_list, 2},
        {"admin", star_list, 1},
    };

    uint32_t ro = 0;
    /* Unpaired without dev_export_all -> 0 */
    TEST_ASSERT_EQUAL_UINT32(0u, cnet_export_compute_mask(&t, rules, 3, "esp32-a1b2", 0, false, &ro));
    /* Unpaired with dev_export_all -> all */
    TEST_ASSERT_EQUAL_UINT32(all, cnet_export_compute_mask(&t, rules, 3, "esp32-a1b2", 0, true, &ro));
    TEST_ASSERT_EQUAL_UINT32(0u, ro);

    /* Paired peer-specific beats NULL rule even when NULL rule is earlier */
    TEST_ASSERT_EQUAL_UINT32(bit_f | bit_w, cnet_export_compute_mask(&t, rules, 3, "esp32-a1b2", 1, false, &ro));
    TEST_ASSERT_EQUAL_UINT32(bit_f, ro);

    /* Paired wildcard */
    TEST_ASSERT_EQUAL_UINT32(all, cnet_export_compute_mask(&t, rules, 3, "admin", 1, false, &ro));
    TEST_ASSERT_EQUAL_UINT32(0u, ro);

    /* Paired unknown peer falls back to NULL rule */
    TEST_ASSERT_EQUAL_UINT32(bit_w, cnet_export_compute_mask(&t, rules, 3, "other", 1, false, &ro));

    /* Paired with no matching rule and no NULL rule -> 0 */
    TEST_ASSERT_EQUAL_UINT32(0u, cnet_export_compute_mask(&t, rules + 1, 2, "other", 1, false, &ro));
}

static void test_invalid_def_table(void)
{
    const cnet_op bad_id0[] = {{0, "op", "", "", 0, dummy_fn}};
    const cnet_op dup_id[] = {{1, "a", "", "", 0, dummy_fn}, {1, "b", "", "", 0, dummy_fn}};
    const cnet_op dup_op_name[] = {{1, "a", "", "", 0, dummy_fn}, {2, "a", "", "", 0, dummy_fn}};
    const cnet_op long_op[] = {{1, "0123456789abcdef", "", "", 0, dummy_fn}};
    const cnet_op empty_op[] = {{1, "", "", "", 0, dummy_fn}};
    const cnet_op null_fn[] = {{1, "a", "", "", 0, NULL}};
    const cnet_op bad_args[] = {{1, "a", "x:badtype", "", 0, dummy_fn}};
    const cnet_op bad_ret[] = {{1, "a", "", "x:u8?,y:u8", 0, dummy_fn}};
    const cnet_evdef ev_id0[] = {{0, "e", ""}};
    const cnet_evdef ev_dup[] = {{1, "e1", ""}, {1, "e2", ""}};
    const cnet_evdef ev_bad_sig[] = {{1, "e1", "x:bad"}};
    const cnet_attr attr_unsorted[] = {
        {"b", CNET_ATTR_UINT, 1, NULL},
        {"a", CNET_ATTR_UINT, 2, NULL},
    };
    const cnet_attr attr_dup[] = {
        {"a", CNET_ATTR_UINT, 1, NULL},
        {"a", CNET_ATTR_UINT, 2, NULL},
    };
    const cnet_attr attr_null_str[] = {{"a", CNET_ATTR_STR, 0, NULL}};

    cnet_ability cases[] = {
        {NULL, {1, 0, 0, 0}, "ok", s_bt_ops, 1, NULL, 0, NULL, 0},
        {"", {1, 0, 0, 0}, "ok", s_bt_ops, 1, NULL, 0, NULL, 0},
        {"BadName", {1, 0, 0, 0}, "ok", s_bt_ops, 1, NULL, 0, NULL, 0},
        {"cnet.0123456789012345678901234567", {1, 0, 0, 0}, "ok", s_bt_ops, 1, NULL, 0, NULL, 0}, /* 32 chars */
        {"cnet.ok", {1, 0, 0, 0}, NULL, s_bt_ops, 1, NULL, 0, NULL, 0},
        {"cnet.ok", {1, 0, 0, 0}, "", s_bt_ops, 1, NULL, 0, NULL, 0},
        {"cnet.ok", {1, 0, 0, 0}, "bad\ndesc", s_bt_ops, 1, NULL, 0, NULL, 0},
        {"cnet.ok", {1, 0, 0, 0},
         "0123456789012345678901234567890123456789012345678901234567890123"
         "0123456789012345678901234567890123456789012345678901234567890123X", /* 129 chars */
         s_bt_ops, 1, NULL, 0, NULL, 0},
        {"cnet.ok", {1, 0, 0, 0}, "ok", NULL, 1, NULL, 0, NULL, 0},
        {"cnet.ok", {1, 0, 0, 0}, "ok", bad_id0, 1, NULL, 0, NULL, 0},
        {"cnet.ok", {1, 0, 0, 0}, "ok", dup_id, 2, NULL, 0, NULL, 0},
        {"cnet.ok", {1, 0, 0, 0}, "ok", dup_op_name, 2, NULL, 0, NULL, 0},
        {"cnet.ok", {1, 0, 0, 0}, "ok", long_op, 1, NULL, 0, NULL, 0},
        {"cnet.ok", {1, 0, 0, 0}, "ok", empty_op, 1, NULL, 0, NULL, 0},
        {"cnet.ok", {1, 0, 0, 0}, "ok", null_fn, 1, NULL, 0, NULL, 0},
        {"cnet.ok", {1, 0, 0, 0}, "ok", bad_args, 1, NULL, 0, NULL, 0},
        {"cnet.ok", {1, 0, 0, 0}, "ok", bad_ret, 1, NULL, 0, NULL, 0},
        {"cnet.ok", {1, 0, 0, 0}, "ok", s_bt_ops, 1, NULL, 1, NULL, 0},
        {"cnet.ok", {1, 0, 0, 0}, "ok", s_bt_ops, 1, ev_id0, 1, NULL, 0},
        {"cnet.ok", {1, 0, 0, 0}, "ok", s_bt_ops, 1, ev_dup, 2, NULL, 0},
        {"cnet.ok", {1, 0, 0, 0}, "ok", s_bt_ops, 1, ev_bad_sig, 1, NULL, 0},
        {"cnet.ok", {1, 0, 0, 0}, "ok", s_bt_ops, 1, NULL, 0, NULL, 1},
        {"cnet.ok", {1, 0, 0, 0}, "ok", s_bt_ops, 1, NULL, 0, attr_unsorted, 2},
        {"cnet.ok", {1, 0, 0, 0}, "ok", s_bt_ops, 1, NULL, 0, attr_dup, 2},
        {"cnet.ok", {1, 0, 0, 0}, "ok", s_bt_ops, 1, NULL, 0, attr_null_str, 1},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        TEST_ASSERT_NOT_EQUAL(CNET_OK, cnet_abil_validate_def(&cases[i]));
    }
    /* Exact 128-byte description is accepted */
    cnet_ability ok128 = {
        "cnet.ok128", {1, 2, 3, 4},
        "0123456789012345678901234567890123456789012345678901234567890123"
        "0123456789012345678901234567890123456789012345678901234567890123",
        s_bt_ops, 1, NULL, 0, NULL, 0
    };
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_abil_validate_def(&ok128));

    cnet_instance_def bad_insts[] = {
        {1u, "01234567890123456789012345678901", NULL, 0u}, /* 32 chars */
        {1u, "bad\nname", NULL, 0u},
        {1u, "ok", attr_unsorted, 2u},
        {1u, "ok", attr_null_str, 1u},
    };
    TEST_ASSERT_NOT_EQUAL(CNET_OK, cnet_inst_validate_def(NULL));
    for (size_t i = 0; i < sizeof(bad_insts) / sizeof(bad_insts[0]); i++) {
        TEST_ASSERT_NOT_EQUAL(CNET_OK, cnet_inst_validate_def(&bad_insts[i]));
    }
}

static void test_peer_decode_and_truncation(void)
{
    /* Decode desc_gpio_aid2 golden vector */
    uint8_t desc[256];
    size_t dlen = 0;
    TEST_ASSERT_TRUE(golden_get("desc_gpio_aid2", desc, sizeof(desc), &dlen));

    cbor_r r;
    cbor_r_init(&r, desc, dlen);
    cnet_peer_abil pa;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_peer_abil_decode(&r, &pa));
    TEST_ASSERT_TRUE(cbor_r_at_end(&r));
    TEST_ASSERT_EQUAL_UINT16(2, pa.aid);
    TEST_ASSERT_EQUAL_STRING("cnet.gpio", pa.name);
    TEST_ASSERT_EQUAL_UINT8(1, pa.version[0]);
    TEST_ASSERT_EQUAL_UINT8(0, pa.version[1]);
    TEST_ASSERT_EQUAL_UINT8(0, pa.version[2]);
    TEST_ASSERT_EQUAL_UINT8(0, pa.version[3]);
    TEST_ASSERT_EQUAL_STRING("GPIO pin I/O and edges", pa.description);
    TEST_ASSERT_EQUAL_UINT8(2, pa.n_ops);
    TEST_ASSERT_EQUAL_STRING("write", pa.ops[0].name);
    TEST_ASSERT_EQUAL_STRING("read", pa.ops[1].name);

    /* Extra unknown key and > CNET_MAX_PEER_OPS ops */
    const uint8_t ver_many[4] = {2, 1, 0, 7};
    uint8_t buf[768];
    cbor_w w;
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_map(&w, 7);
    cbor_w_uint(&w, 0);
    cbor_w_uint(&w, CNET_DESC_ABILITY);
    cbor_w_uint(&w, 1);
    cbor_w_uint(&w, 5);
    cbor_w_uint(&w, 2);
    cbor_w_cstr(&w, "cnet.many");
    cbor_w_uint(&w, 3);
    cbor_w_bstr(&w, ver_many, 4);
    cbor_w_uint(&w, 4);
    cbor_w_cstr(&w, "Capability with many ops");
    cbor_w_uint(&w, 99);
    cbor_w_cstr(&w, "extra");
    cbor_w_uint(&w, 5);
    size_t send_ops = CNET_MAX_PEER_OPS + 3u;
    cbor_w_array(&w, send_ops);
    for (size_t i = 0; i < send_ops; i++) {
        cbor_w_map(&w, 3);
        cbor_w_uint(&w, 1);
        cbor_w_uint(&w, (uint64_t)(i + 1u));
        cbor_w_uint(&w, 2);
        cbor_w_cstr(&w, "op");
        cbor_w_uint(&w, 99);
        cbor_w_uint(&w, 123);
    }
    TEST_ASSERT_TRUE(cbor_w_ok(&w));
    cbor_r_init(&r, buf, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_peer_abil_decode(&r, &pa));
    TEST_ASSERT_EQUAL_UINT8(2, pa.version[0]);
    TEST_ASSERT_EQUAL_UINT8(1, pa.version[1]);
    TEST_ASSERT_EQUAL_UINT8(0, pa.version[2]);
    TEST_ASSERT_EQUAL_UINT8(7, pa.version[3]);
    TEST_ASSERT_EQUAL_STRING("Capability with many ops", pa.description);
    TEST_ASSERT_EQUAL_UINT8(CNET_MAX_PEER_OPS, pa.n_ops);
    TEST_ASSERT_TRUE(cbor_r_at_end(&r));

    /* Reject bad version length (!= 4) */
    const uint8_t bad_ver[2] = {1, 0};
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_map(&w, 6);
    cbor_w_uint(&w, 0); cbor_w_uint(&w, CNET_DESC_ABILITY);
    cbor_w_uint(&w, 1); cbor_w_uint(&w, 5);
    cbor_w_uint(&w, 2); cbor_w_cstr(&w, "cnet.badver");
    cbor_w_uint(&w, 3); cbor_w_bstr(&w, bad_ver, 2);
    cbor_w_uint(&w, 4); cbor_w_cstr(&w, "valid description");
    cbor_w_uint(&w, 5); cbor_w_array(&w, 0);
    cbor_r_init(&r, buf, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_INT(CNET_E_PROTO, cnet_peer_abil_decode(&r, &pa));

    /* Reject missing description (key 4) */
    cbor_w_init(&w, buf, sizeof(buf));
    cbor_w_map(&w, 5);
    cbor_w_uint(&w, 0); cbor_w_uint(&w, CNET_DESC_ABILITY);
    cbor_w_uint(&w, 1); cbor_w_uint(&w, 5);
    cbor_w_uint(&w, 2); cbor_w_cstr(&w, "cnet.nodesc");
    cbor_w_uint(&w, 3); cbor_w_bstr(&w, ver_many, 4);
    cbor_w_uint(&w, 5); cbor_w_array(&w, 0);
    cbor_r_init(&r, buf, cbor_w_len(&w));
    TEST_ASSERT_EQUAL_INT(CNET_E_PROTO, cnet_peer_abil_decode(&r, &pa));
}

static void test_independent_heterogeneous_instances(void)
{
    static const cnet_op basic_ops[2] = {
        {1, "read", "", "v:u32", 0u, dummy_fn},
        {2, "write", "v:u32", "", CNET_OPF_MUTATING, dummy_fn},
    };
    static const cnet_op ext_ops[8] = {
        {1, "op1", "", "", 0u, dummy_fn},
        {2, "op2", "", "", 0u, dummy_fn},
        {3, "op3", "", "", 0u, dummy_fn},
        {4, "op4", "", "", 0u, dummy_fn},
        {5, "op5", "", "", 0u, dummy_fn},
        {6, "op6", "", "", 0u, dummy_fn},
        {7, "op7", "", "", 0u, dummy_fn},
        {8, "op8", "", "", 0u, dummy_fn},
    };
    static const cnet_ability ab_basic = {"custom.basic", {1, 0, 0, 0}, "Basic operations", basic_ops, 2, NULL, 0, NULL, 0};
    static const cnet_ability ab_ext = {"custom.ext", {1, 0, 0, 0}, "Extended operations", ext_ops, 8, NULL, 0, NULL, 0};

    cnet_abil_table t;
    cnet_abil_table_init(&t);

    cnet_local_abil *a1 = NULL, *a2 = NULL;
    cnet_local_inst *i1 = NULL, *i2 = NULL;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_abil_register(&t, 0, &ab_basic, NULL, &a1));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_abil_register(&t, 1, &ab_ext, NULL, &a2));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_register(&t, 0, &(cnet_instance_def){1, "ep_basic", NULL, 0}, &i1));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_register(&t, 0, &(cnet_instance_def){2, "ep_full", NULL, 0}, &i2));

    /* Instance 1 binds ONLY custom.basic (2 ops); Instance 2 binds BOTH (2 + 8 = 10 ops) */
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_bind(&t, 0, i1, a1));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_bind(&t, 0, i2, a1));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_bind(&t, 1, i2, a2));
    cnet_abil_freeze(&t);

    TEST_ASSERT_TRUE(cnet_inst_has_ability(&t, 1, a1->index));
    TEST_ASSERT_FALSE(cnet_inst_has_ability(&t, 1, a2->index));
    TEST_ASSERT_TRUE(cnet_inst_has_ability(&t, 2, a1->index));
    TEST_ASSERT_TRUE(cnet_inst_has_ability(&t, 2, a2->index));

    /* Encode Kind 2 descriptors and decode back */
    uint8_t buf[256];
    cbor_w w;
    cbor_w_init(&w, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_encode_descriptor(&t, (size_t)(i1 - t.insts), 0xFFFFFFFFu, &w));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_inst_encode_descriptor(&t, (size_t)(i2 - t.insts), 0xFFFFFFFFu, &w));

    cbor_r r;
    cbor_r_init(&r, buf, cbor_w_len(&w));
    cnet_peer_desc_item d1, d2;
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_peer_desc_decode(&r, &d1));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_peer_desc_decode(&r, &d2));
    TEST_ASSERT_TRUE(cbor_r_at_end(&r));
    TEST_ASSERT_EQUAL_UINT8(CNET_DESC_INSTANCE, d1.kind);
    TEST_ASSERT_EQUAL_UINT16(1, d1.u.inst.id);
    TEST_ASSERT_EQUAL_STRING("ep_basic", d1.u.inst.name);
    TEST_ASSERT_EQUAL_UINT8(1, d1.u.inst.n_aids);
    TEST_ASSERT_EQUAL_UINT16(a1->aid, d1.u.inst.aids[0]);

    TEST_ASSERT_EQUAL_UINT8(CNET_DESC_INSTANCE, d2.kind);
    TEST_ASSERT_EQUAL_UINT16(2, d2.u.inst.id);
    TEST_ASSERT_EQUAL_STRING("ep_full", d2.u.inst.name);
    TEST_ASSERT_EQUAL_UINT8(2, d2.u.inst.n_aids);
    TEST_ASSERT_EQUAL_UINT16(a1->aid, d2.u.inst.aids[0]);
    TEST_ASSERT_EQUAL_UINT16(a2->aid, d2.u.inst.aids[1]);

    /* Unload plugin 1: inst 2 loses ext but keeps basic! */
    cnet_abil_unregister_plugin(&t, 1);
    TEST_ASSERT_TRUE(cnet_inst_has_ability(&t, 2, a1->index));
    TEST_ASSERT_FALSE(cnet_inst_has_ability(&t, 2, a2->index));
    TEST_ASSERT_NOT_NULL(cnet_inst_by_id(&t, 2));

    /* Unload plugin 0: both inst 1 and inst 2 clean up automatically */
    cnet_abil_unregister_plugin(&t, 0);
    TEST_ASSERT_NULL(cnet_inst_by_id(&t, 1));
    TEST_ASSERT_NULL(cnet_inst_by_id(&t, 2));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_fixture_descriptors_hashes_and_freeze_order);
    RUN_TEST(test_export_policy_table);
    RUN_TEST(test_invalid_def_table);
    RUN_TEST(test_peer_decode_and_truncation);
    RUN_TEST(test_independent_heterogeneous_instances);
    return UNITY_END();
}
