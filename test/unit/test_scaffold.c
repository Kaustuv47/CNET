#include "unity.h"
#include "golden.h"
#include "cnet/cnet_config.h"
#include "cnet/cnet_status.h"

#include <string.h>

void setUp(void) {}
void tearDown(void) {}

static void test_golden_helper_reads_vectors(void)
{
    uint8_t buf[64];
    size_t n = 0;
    TEST_ASSERT_TRUE(golden_get("ping_payload", buf, sizeof(buf), &n));
    TEST_ASSERT_EQUAL_size_t(4, n);
    TEST_ASSERT_EQUAL_HEX8(0x83, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0x01, buf[1]);
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[2]);
    TEST_ASSERT_EQUAL_HEX8(0x00, buf[3]);

    TEST_ASSERT_FALSE(golden_get("nonexistent_vector_xyz", buf, sizeof(buf), &n));
}

static void test_config_constants(void)
{
    TEST_ASSERT_EQUAL_UINT32(5, CNET_PROTO_VERSION);
    TEST_ASSERT_EQUAL_UINT32(2, CNET_WIRE_VERSION);
    TEST_ASSERT_EQUAL_UINT32(6, CNET_ABI_VERSION);
    TEST_ASSERT_EQUAL_UINT32(4, CNET_ABIL_VER_LEN);
    TEST_ASSERT_EQUAL_UINT32(128, CNET_ABIL_DESC_MAX);
#ifdef CNET_PROFILE_LITE
    TEST_ASSERT_EQUAL_UINT32(512, CNET_MAX_FRAME);
#else
    TEST_ASSERT_EQUAL_UINT32(16384, CNET_MAX_FRAME);
#endif
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_golden_helper_reads_vectors);
    RUN_TEST(test_config_constants);
    return UNITY_END();
}
