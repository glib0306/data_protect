/* Cryptographic primitives of the DPLS C SDK. Self-contained C99, no dependencies.
 *
 *   SHA-256, SHA-512, HMAC-SHA256, HKDF-SHA256      FIPS 180-4, RFC 2104, RFC 5869
 *   AES-256-GCM                                     FIPS 197, SP 800-38D
 *   ChaCha20-Poly1305                               RFC 8439
 *   X25519, Ed25519                                 RFC 7748, RFC 8032 (field arithmetic after TweetNaCl)
 *
 * Every primitive is checked against published vectors by dpls_crypto_selftest().
 */
#ifndef DPLS_CRYPTO_H
#define DPLS_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t nb; } dpls_sha256_ctx;
typedef struct { uint64_t h[8]; uint64_t len; uint8_t buf[128]; size_t nb; } dpls_sha512_ctx;
typedef struct { dpls_sha256_ctx in, out; } dpls_hmac_ctx;

void dpls_sha256_init(dpls_sha256_ctx *c);
void dpls_sha256_update(dpls_sha256_ctx *c, const void *data, size_t n);
void dpls_sha256_final(dpls_sha256_ctx *c, uint8_t out[32]);
void dpls_sha256(const void *data, size_t n, uint8_t out[32]);

void dpls_sha512_init(dpls_sha512_ctx *c);
void dpls_sha512_update(dpls_sha512_ctx *c, const void *data, size_t n);
void dpls_sha512_final(dpls_sha512_ctx *c, uint8_t out[64]);

void dpls_hmac_init(dpls_hmac_ctx *c, const uint8_t *key, size_t keylen);
void dpls_hmac_update(dpls_hmac_ctx *c, const void *data, size_t n);
void dpls_hmac_final(dpls_hmac_ctx *c, uint8_t out[32]);
void dpls_hmac_sha256(const uint8_t *key, size_t keylen, const void *data, size_t n, uint8_t out[32]);

/* An empty salt means 32 zero bytes (RFC 5869). */
void dpls_hkdf_extract(const uint8_t *salt, size_t saltlen, const uint8_t *ikm, size_t ikmlen, uint8_t prk[32]);
void dpls_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t infolen, uint8_t *out, size_t len);

/* AEAD with the 16-byte tag appended. alg: DPLS_AEAD_AES256GCM or DPLS_AEAD_CHACHA20POLY1305.
 * open returns 0 on success and -1 when authentication fails (out is then zeroed).
 * out may equal in. */
enum { DPLS_AEAD_AES256GCM = 1, DPLS_AEAD_CHACHA20POLY1305 = 2 };
#define DPLS_AEAD_TAG 16
void dpls_aead_seal(int alg, const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aadlen,
                    const uint8_t *pt, size_t ptlen, uint8_t *out /* ptlen + 16 */);
int dpls_aead_open(int alg, const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aadlen,
                   const uint8_t *ct, size_t ctlen /* includes tag */, uint8_t *out /* ctlen - 16 */);

void dpls_aes256_encrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]);
void dpls_poly1305(const uint8_t key[32], const uint8_t *m, size_t n, uint8_t tag[16]);

/* X25519: returns -1 when the result is all zero (low-order point). */
int dpls_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
void dpls_x25519_public(uint8_t out[32], const uint8_t scalar[32]);

void dpls_ed25519_public(uint8_t pk[32], const uint8_t seed[32]);
void dpls_ed25519_sign(uint8_t sig[64], const uint8_t seed[32], const uint8_t *m, size_t n);
/* Returns 1 when the signature is valid. Rejects non-canonical encodings and S >= L. */
int dpls_ed25519_verify(const uint8_t pk[32], const uint8_t *m, size_t n, const uint8_t sig[64]);

int dpls_ct_equal(const void *a, const void *b, size_t n);
void dpls_wipe(void *p, size_t n);

/* Known-answer tests; returns NULL when all pass, else the name of the failing test. */
const char *dpls_crypto_selftest(void);

#endif
