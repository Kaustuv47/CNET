#include "cnet/cnet_crypto.h"

#include "mbedtls/gcm.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"

#include <string.h>

cnet_status cnet_sha256(const cnet_iov *iov, size_t n_iov, uint8_t out[32])
{
    if (!out || (n_iov > 0u && !iov)) {
        return CNET_E_INVAL;
    }
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);

    int rc = mbedtls_sha256_starts(&ctx, 0);
    if (rc != 0) {
        mbedtls_sha256_free(&ctx);
        return CNET_E_IO;
    }
    for (size_t i = 0u; i < n_iov; i++) {
        if (iov[i].n > 0u) {
            if (!iov[i].p) {
                mbedtls_sha256_free(&ctx);
                return CNET_E_INVAL;
            }
            rc = mbedtls_sha256_update(&ctx, (const unsigned char *)iov[i].p, iov[i].n);
            if (rc != 0) {
                mbedtls_sha256_free(&ctx);
                return CNET_E_IO;
            }
        }
    }
    rc = mbedtls_sha256_finish(&ctx, out);
    mbedtls_sha256_free(&ctx);
    return (rc == 0) ? CNET_OK : CNET_E_IO;
}

cnet_status cnet_hmac_sha256(const uint8_t *key, size_t key_len,
                             const cnet_iov *iov, size_t n_iov,
                             uint8_t out[CNET_MAC_LEN])
{
    if (!out || (key_len > 0u && !key) || (n_iov > 0u && !iov)) {
        return CNET_E_INVAL;
    }
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) {
        return CNET_E_IO;
    }

    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);

    uint8_t dummy = 0u;
    const uint8_t *kptr = key ? key : &dummy;

    int rc = mbedtls_md_setup(&ctx, md, 1);
    if (rc != 0) {
        mbedtls_md_free(&ctx);
        return CNET_E_IO;
    }
    rc = mbedtls_md_hmac_starts(&ctx, kptr, key_len);
    if (rc != 0) {
        mbedtls_md_free(&ctx);
        return CNET_E_IO;
    }
    for (size_t i = 0u; i < n_iov; i++) {
        if (iov[i].n > 0u) {
            if (!iov[i].p) {
                mbedtls_md_free(&ctx);
                return CNET_E_INVAL;
            }
            rc = mbedtls_md_hmac_update(&ctx, (const unsigned char *)iov[i].p, iov[i].n);
            if (rc != 0) {
                mbedtls_md_free(&ctx);
                return CNET_E_IO;
            }
        }
    }
    rc = mbedtls_md_hmac_finish(&ctx, out);
    mbedtls_md_free(&ctx);
    return (rc == 0) ? CNET_OK : CNET_E_IO;
}

cnet_status cnet_hkdf_extract(const uint8_t *salt, size_t salt_len,
                              const uint8_t *ikm, size_t ikm_len,
                              uint8_t prk[32])
{
    if (!prk || (salt_len > 0u && !salt) || (ikm_len > 0u && !ikm)) {
        return CNET_E_INVAL;
    }
    uint8_t zero_salt[32];
    const uint8_t *actual_salt = salt;
    size_t actual_len = salt_len;
    if (!salt || salt_len == 0u) {
        memset(zero_salt, 0, sizeof(zero_salt));
        actual_salt = zero_salt;
        actual_len = sizeof(zero_salt);
    }
    cnet_iov v = {ikm, ikm_len};
    return cnet_hmac_sha256(actual_salt, actual_len, &v, 1u, prk);
}

cnet_status cnet_hkdf_expand(const uint8_t prk[32],
                             const uint8_t *info, size_t info_len,
                             uint8_t *out, size_t out_len)
{
    if (!prk || (info_len > 0u && !info) || (out_len > 0u && !out)) {
        return CNET_E_INVAL;
    }
    if (out_len > 255u * 32u) {
        return CNET_E_INVAL;
    }
    if (out_len == 0u) {
        return CNET_OK;
    }

    uint8_t t[32];
    size_t t_len = 0u;
    size_t pos = 0u;
    uint8_t counter = 1u;

    while (pos < out_len) {
        cnet_iov iov[3];
        size_t n_iov = 0u;
        if (t_len > 0u) {
            iov[n_iov].p = t;
            iov[n_iov].n = t_len;
            n_iov++;
        }
        if (info_len > 0u) {
            iov[n_iov].p = info;
            iov[n_iov].n = info_len;
            n_iov++;
        }
        iov[n_iov].p = &counter;
        iov[n_iov].n = 1u;
        n_iov++;

        cnet_status st = cnet_hmac_sha256(prk, 32u, iov, n_iov, t);
        if (st != CNET_OK) {
            mbedtls_platform_zeroize(t, sizeof(t));
            return st;
        }
        t_len = sizeof(t);
        size_t take = out_len - pos;
        if (take > sizeof(t)) {
            take = sizeof(t);
        }
        memcpy(out + pos, t, take);
        pos += take;
        counter++;
    }

    mbedtls_platform_zeroize(t, sizeof(t));
    return CNET_OK;
}

cnet_status cnet_aead_seal(const uint8_t key[CNET_AEAD_KEY_LEN],
                           const uint8_t nonce[CNET_AEAD_NONCE_LEN],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *pt, size_t pt_len,
                           uint8_t *out)
{
    if (!key || !nonce || !out || (aad_len > 0u && !aad) || (pt_len > 0u && !pt)) {
        return CNET_E_INVAL;
    }
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);

    uint8_t dummy = 0u;
    const uint8_t *aad_p = aad ? aad : &dummy;
    const uint8_t *pt_p = pt ? pt : &dummy;

    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, CNET_AEAD_KEY_LEN * 8u);
    if (rc == 0) {
        rc = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, pt_len,
                                       nonce, CNET_AEAD_NONCE_LEN,
                                       aad_p, aad_len,
                                       pt_p, out,
                                       CNET_TAG_SIZE, out + pt_len);
    }
    mbedtls_gcm_free(&gcm);
    return (rc == 0) ? CNET_OK : CNET_E_IO;
}

cnet_status cnet_aead_open(const uint8_t key[CNET_AEAD_KEY_LEN],
                           const uint8_t nonce[CNET_AEAD_NONCE_LEN],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *in, size_t in_len,
                           uint8_t *pt_out)
{
    if (!key || !nonce || !in || (aad_len > 0u && !aad)) {
        return CNET_E_INVAL;
    }
    if (in_len < CNET_TAG_SIZE) {
        return CNET_E_AUTH;
    }
    size_t pt_len = in_len - CNET_TAG_SIZE;
    if (pt_len > 0u && !pt_out) {
        return CNET_E_INVAL;
    }

    uint8_t dummy = 0u;
    const uint8_t *aad_p = aad ? aad : &dummy;
    const uint8_t *tag_p = in + pt_len;

    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, CNET_AEAD_KEY_LEN * 8u);
    if (rc != 0) {
        mbedtls_gcm_free(&gcm);
        return CNET_E_IO;
    }

    if (pt_len <= 512u) {
        uint8_t tmp[512];
        uint8_t *dst = (pt_len > 0u) ? tmp : &dummy;
        rc = mbedtls_gcm_auth_decrypt(&gcm, pt_len,
                                      nonce, CNET_AEAD_NONCE_LEN,
                                      aad_p, aad_len,
                                      tag_p, CNET_TAG_SIZE,
                                      in, dst);
        mbedtls_gcm_free(&gcm);
        if (rc != 0) {
            mbedtls_platform_zeroize(tmp, sizeof(tmp));
            return CNET_E_AUTH;
        }
        if (pt_len > 0u) {
            memcpy(pt_out, tmp, pt_len);
        }
        mbedtls_platform_zeroize(tmp, sizeof(tmp));
        return CNET_OK;
    }

    /* Large frame: verify tag into a 512-byte scratch buffer first so pt_out is untouched on failure. */
    uint8_t scratch[512];
    uint8_t check_tag[CNET_TAG_SIZE];
    size_t olen = 0u;

    rc = mbedtls_gcm_starts(&gcm, MBEDTLS_GCM_DECRYPT, nonce, CNET_AEAD_NONCE_LEN);
    if (rc == 0) {
        rc = mbedtls_gcm_update_ad(&gcm, aad_p, aad_len);
    }
    size_t off = 0u;
    while (rc == 0 && off < pt_len) {
        size_t chunk = pt_len - off;
        if (chunk > sizeof(scratch)) {
            chunk = sizeof(scratch);
        }
        rc = mbedtls_gcm_update(&gcm, in + off, chunk, scratch, sizeof(scratch), &olen);
        off += chunk;
    }
    if (rc == 0) {
        rc = mbedtls_gcm_finish(&gcm, NULL, 0u, &olen, check_tag, CNET_TAG_SIZE);
    }
    mbedtls_platform_zeroize(scratch, sizeof(scratch));

    if (rc != 0 || !cnet_ct_equal(tag_p, check_tag, CNET_TAG_SIZE)) {
        mbedtls_platform_zeroize(check_tag, sizeof(check_tag));
        mbedtls_gcm_free(&gcm);
        return CNET_E_AUTH;
    }
    mbedtls_platform_zeroize(check_tag, sizeof(check_tag));

    /* Tag is verified; decrypt into pt_out. */
    rc = mbedtls_gcm_auth_decrypt(&gcm, pt_len,
                                  nonce, CNET_AEAD_NONCE_LEN,
                                  aad_p, aad_len,
                                  tag_p, CNET_TAG_SIZE,
                                  in, pt_out);
    mbedtls_gcm_free(&gcm);
    return (rc == 0) ? CNET_OK : CNET_E_AUTH;
}

bool cnet_ct_equal(const void *a, const void *b, size_t n)
{
    if (n == 0u) {
        return true;
    }
    if (!a || !b) {
        return false;
    }
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t diff = 0u;
    for (size_t i = 0u; i < n; i++) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return diff == 0u;
}
