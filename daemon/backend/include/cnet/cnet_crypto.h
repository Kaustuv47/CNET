/* cnet_crypto.h - crypto primitives. ONE implementation (crypto_mbedtls.c) is used on every target.
 * Mandatory suite for v0.1: HMAC-SHA256, HKDF-SHA256 (RFC 5869), AES-128-GCM. */
#ifndef CNET_CRYPTO_H
#define CNET_CRYPTO_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "cnet_config.h"
#include "cnet_status.h"

typedef struct cnet_iov { const void *p; size_t n; } cnet_iov;

cnet_status cnet_sha256(const cnet_iov *iov, size_t n_iov, uint8_t out[32]);
cnet_status cnet_hmac_sha256(const uint8_t *key, size_t key_len, const cnet_iov *iov, size_t n_iov, uint8_t out[CNET_MAC_LEN]);

/* HKDF per RFC 5869, implemented on top of cnet_hmac_sha256 (do not depend on mbedtls_hkdf). */
cnet_status cnet_hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len, uint8_t prk[32]);
cnet_status cnet_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len);

/* AES-128-GCM. Seal: out = ciphertext || tag (pt_len + 16 bytes). Open: in = ciphertext || tag.
 * cnet_aead_open returns CNET_E_AUTH on tag mismatch and MUST NOT write plaintext in that case. */
cnet_status cnet_aead_seal(const uint8_t key[CNET_AEAD_KEY_LEN], const uint8_t nonce[CNET_AEAD_NONCE_LEN],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *pt, size_t pt_len, uint8_t *out);
cnet_status cnet_aead_open(const uint8_t key[CNET_AEAD_KEY_LEN], const uint8_t nonce[CNET_AEAD_NONCE_LEN],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *in, size_t in_len, uint8_t *pt_out);

bool cnet_ct_equal(const void *a, const void *b, size_t n);   /* constant time */

#endif /* CNET_CRYPTO_H */
