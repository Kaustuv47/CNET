#include "unity.h"
#include "golden.h"
#include "cnet/cnet_crypto.h"

#include <string.h>

void setUp(void) {}
void tearDown(void) {}

static void test_rfc4231_hmac(void)
{
    uint8_t key[20];
    memset(key, 0x0b, sizeof(key));
    const char *msg = "Hi There";
    cnet_iov iov = {msg, 8};

    uint8_t mac[32];
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_hmac_sha256(key, sizeof(key), &iov, 1, mac));

    uint8_t exp[32];
    size_t exp_len = 0;
    TEST_ASSERT_TRUE(golden_get("rfc4231_tc1_hmac", exp, sizeof(exp), &exp_len));
    TEST_ASSERT_EQUAL_size_t(32, exp_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, mac, 32);

    /* Multi-iov split produces identical HMAC */
    cnet_iov split[2] = {{"Hi ", 3}, {"There", 5}};
    uint8_t mac2[32];
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_hmac_sha256(key, sizeof(key), split, 2, mac2));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, mac2, 32);
}

static void test_rfc5869_hkdf(void)
{
    uint8_t ikm[22];
    memset(ikm, 0x0b, sizeof(ikm));
    uint8_t salt[13];
    for (size_t i = 0; i < sizeof(salt); i++) {
        salt[i] = (uint8_t)i;
    }
    uint8_t info[10];
    for (size_t i = 0; i < sizeof(info); i++) {
        info[i] = (uint8_t)(0xf0 + i);
    }

    uint8_t prk[32];
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_hkdf_extract(salt, sizeof(salt), ikm, sizeof(ikm), prk));
    uint8_t okm[42];
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_hkdf_expand(prk, info, sizeof(info), okm, sizeof(okm)));

    uint8_t exp[64];
    size_t exp_len = 0;
    TEST_ASSERT_TRUE(golden_get("rfc5869_a1_okm", exp, sizeof(exp), &exp_len));
    TEST_ASSERT_EQUAL_size_t(42, exp_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, okm, 42);
}

static void test_gcm_tc2_and_tamper(void)
{
    uint8_t key[16] = {0};
    uint8_t nonce[12] = {0};
    uint8_t pt[16] = {0};
    uint8_t out[32] = {0};

    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_aead_seal(key, nonce, NULL, 0, pt, sizeof(pt), out));

    uint8_t exp[64];
    size_t exp_len = 0;
    TEST_ASSERT_TRUE(golden_get("gcm_tc2_ct_tag", exp, sizeof(exp), &exp_len));
    TEST_ASSERT_EQUAL_size_t(32, exp_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, out, 32);

    uint8_t dec[16];
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_aead_open(key, nonce, NULL, 0, out, sizeof(out), dec));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(pt, dec, sizeof(pt));

    /* Tamper every bit of ciphertext+tag -> E_AUTH and dec untouched */
    for (size_t byte_i = 0; byte_i < sizeof(out); byte_i++) {
        for (int bit = 0; bit < 8; bit++) {
            uint8_t bad[32];
            memcpy(bad, out, sizeof(out));
            bad[byte_i] ^= (uint8_t)(1u << bit);
            memset(dec, 0xA5, sizeof(dec));
            TEST_ASSERT_EQUAL_INT(CNET_E_AUTH, cnet_aead_open(key, nonce, NULL, 0, bad, sizeof(bad), dec));
            for (size_t k = 0; k < sizeof(dec); k++) {
                TEST_ASSERT_EQUAL_HEX8(0xA5, dec[k]);
            }
        }
    }

    /* Tamper every bit of AAD and nonce */
    uint8_t aad[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
    uint8_t out_aad[32];
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_aead_seal(key, nonce, aad, sizeof(aad), pt, sizeof(pt), out_aad));
    for (size_t byte_i = 0; byte_i < sizeof(aad); byte_i++) {
        for (int bit = 0; bit < 8; bit++) {
            uint8_t bad_aad[10];
            memcpy(bad_aad, aad, sizeof(aad));
            bad_aad[byte_i] ^= (uint8_t)(1u << bit);
            TEST_ASSERT_EQUAL_INT(CNET_E_AUTH,
                                  cnet_aead_open(key, nonce, bad_aad, sizeof(bad_aad), out_aad, sizeof(out_aad), dec));
        }
    }
    for (size_t byte_i = 0; byte_i < sizeof(nonce); byte_i++) {
        for (int bit = 0; bit < 8; bit++) {
            uint8_t bad_nonce[12];
            memcpy(bad_nonce, nonce, sizeof(nonce));
            bad_nonce[byte_i] ^= (uint8_t)(1u << bit);
            TEST_ASSERT_EQUAL_INT(CNET_E_AUTH,
                                  cnet_aead_open(key, bad_nonce, aad, sizeof(aad), out_aad, sizeof(out_aad), dec));
        }
    }

    /* Large (>512 B) frame tamper check */
    uint8_t big_pt[1024];
    uint8_t big_ct[1024 + 16];
    uint8_t big_dec[1024];
    for (size_t i = 0; i < sizeof(big_pt); i++) {
        big_pt[i] = (uint8_t)(i & 0xFFu);
    }
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_aead_seal(key, nonce, aad, sizeof(aad), big_pt, sizeof(big_pt), big_ct));
    memset(big_dec, 0x5A, sizeof(big_dec));
    big_ct[600] ^= 0x01u;
    TEST_ASSERT_EQUAL_INT(CNET_E_AUTH,
                          cnet_aead_open(key, nonce, aad, sizeof(aad), big_ct, sizeof(big_ct), big_dec));
    for (size_t i = 0; i < sizeof(big_dec); i++) {
        TEST_ASSERT_EQUAL_HEX8(0x5A, big_dec[i]);
    }
    big_ct[600] ^= 0x01u;
    TEST_ASSERT_EQUAL_INT(CNET_OK,
                          cnet_aead_open(key, nonce, aad, sizeof(aad), big_ct, sizeof(big_ct), big_dec));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(big_pt, big_dec, sizeof(big_pt));
}

static void test_transcript_keys_and_macs(void)
{
    uint8_t psk[32], id_i[8], id_r[8], n_i[16], n_r[16];
    size_t len = 0;
    TEST_ASSERT_TRUE(golden_get("psk", psk, sizeof(psk), &len) && len == 32);
    TEST_ASSERT_TRUE(golden_get("node_id_initiator", id_i, sizeof(id_i), &len) && len == 8);
    TEST_ASSERT_TRUE(golden_get("node_id_responder", id_r, sizeof(id_r), &len) && len == 8);
    TEST_ASSERT_TRUE(golden_get("nonce_initiator", n_i, sizeof(n_i), &len) && len == 16);
    TEST_ASSERT_TRUE(golden_get("nonce_responder", n_r, sizeof(n_r), &len) && len == 16);

    uint8_t salt[32];
    memcpy(salt, n_i, 16);
    memcpy(salt + 16, n_r, 16);

    uint8_t master[32], k_bind[32], ep[4], prk[32], k_i2r[16], k_r2i[16], iv_i2r[4], iv_r2i[4];
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_hkdf_extract(salt, sizeof(salt), psk, sizeof(psk), master));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_hkdf_expand(master, (const uint8_t *)"cnet-bind", 9, k_bind, 32));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_hkdf_expand(master, (const uint8_t *)"cnet-epoch", 10, ep, 4));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_hkdf_extract(salt, sizeof(salt), master, sizeof(master), prk));
    const uint8_t info_ki[16] = {'c','n','e','t','-','p','-','k','e','y','-','i','2','r',3,0};
    const uint8_t info_kr[16] = {'c','n','e','t','-','p','-','k','e','y','-','r','2','i',3,0};
    const uint8_t info_ii[15] = {'c','n','e','t','-','p','-','i','v','-','i','2','r',3,0};
    const uint8_t info_ir[15] = {'c','n','e','t','-','p','-','i','v','-','r','2','i',3,0};
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_hkdf_expand(prk, info_ki, sizeof(info_ki), k_i2r, 16));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_hkdf_expand(prk, info_kr, sizeof(info_kr), k_r2i, 16));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_hkdf_expand(prk, info_ii, sizeof(info_ii), iv_i2r, 4));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_hkdf_expand(prk, info_ir, sizeof(info_ir), iv_r2i, 4));

    uint8_t exp[32];
    TEST_ASSERT_TRUE(golden_get("derived_master", exp, sizeof(exp), &len) && len == 32);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, master, 32);
    TEST_ASSERT_TRUE(golden_get("derived_k_bind", exp, sizeof(exp), &len) && len == 32);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, k_bind, 32);
    TEST_ASSERT_TRUE(golden_get("derived_epoch", exp, sizeof(exp), &len) && len == 4);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, ep, 4);
    TEST_ASSERT_TRUE(golden_get("derived_prk", exp, sizeof(exp), &len) && len == 32);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, prk, 32);
    TEST_ASSERT_TRUE(golden_get("derived_k_i2r", exp, sizeof(exp), &len) && len == 16);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, k_i2r, 16);
    TEST_ASSERT_TRUE(golden_get("derived_k_r2i", exp, sizeof(exp), &len) && len == 16);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, k_r2i, 16);
    TEST_ASSERT_TRUE(golden_get("derived_iv_i2r", exp, sizeof(exp), &len) && len == 4);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, iv_i2r, 4);
    TEST_ASSERT_TRUE(golden_get("derived_iv_r2i", exp, sizeof(exp), &len) && len == 4);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, iv_r2i, 4);

    cnet_iov iov_i[5] = {{"cnet-auth-i", 11}, {n_i, 16}, {n_r, 16}, {id_i, 8}, {id_r, 8}};
    cnet_iov iov_r[5] = {{"cnet-auth-r", 11}, {n_i, 16}, {n_r, 16}, {id_i, 8}, {id_r, 8}};
    uint8_t mac_i[32], mac_r[32];
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_hmac_sha256(psk, 32, iov_i, 5, mac_i));
    TEST_ASSERT_EQUAL_INT(CNET_OK, cnet_hmac_sha256(psk, 32, iov_r, 5, mac_r));

    TEST_ASSERT_TRUE(golden_get("mac_initiator", exp, sizeof(exp), &len) && len == 32);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, mac_i, 32);
    TEST_ASSERT_TRUE(golden_get("mac_responder", exp, sizeof(exp), &len) && len == 32);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(exp, mac_r, 32);

    TEST_ASSERT_TRUE(cnet_ct_equal(mac_i, mac_i, 32));
    TEST_ASSERT_FALSE(cnet_ct_equal(mac_i, mac_r, 32));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_rfc4231_hmac);
    RUN_TEST(test_rfc5869_hkdf);
    RUN_TEST(test_gcm_tc2_and_tamper);
    RUN_TEST(test_transcript_keys_and_macs);
    return UNITY_END();
}
