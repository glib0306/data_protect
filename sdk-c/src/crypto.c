/* See crypto.h. Constant-time notes:
 *  - SHA-2, HMAC, ChaCha20, Poly1305 (26-bit limbs), X25519 and Ed25519 signing have no
 *    secret-dependent branches or table indices.
 *  - AES uses S-box look-ups and GHASH uses Shoup's 4-bit tables, like most portable
 *    implementations; they are not hardened against cache-timing attacks by other code on
 *    the same machine (which could read the unlocked data anyway).
 */
#include "crypto.h"

#include <string.h>

#include "tables.inc" /* K256, H256, K512, H512, SBOX: generated, see scripts in sdk-c/README.md */

void dpls_wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

int dpls_ct_equal(const void *a, const void *b, size_t n) {
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    uint8_t d = 0;
    size_t i;
    for (i = 0; i < n; i++) d |= (uint8_t)(x[i] ^ y[i]);
    return d == 0;
}

static uint32_t be32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static uint64_t be64(const uint8_t *p) { return ((uint64_t)be32(p) << 32) | be32(p + 4); }
static uint32_t le32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }
static void put_be32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static void put_be64(uint8_t *p, uint64_t v) { put_be32(p, (uint32_t)(v >> 32)); put_be32(p + 4, (uint32_t)v); }
static void put_le32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }

/* ================================================================ SHA-256 */

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define ROR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

static void sha256_block(uint32_t h[8], const uint8_t *p) {
    uint32_t w[64], a, b, c, d, e, f, g, k, t1, t2;
    int i;
    for (i = 0; i < 16; i++) w[i] = be32(p + 4 * i);
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6]; k = h[7];
    for (i = 0; i < 64; i++) {
        t1 = k + (ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        t2 = (ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        k = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += k;
}

void dpls_sha256_init(dpls_sha256_ctx *c) {
    memcpy(c->h, H256, sizeof c->h);
    c->len = 0;
    c->nb = 0;
}

void dpls_sha256_update(dpls_sha256_ctx *c, const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    if (n == 0) return; /* data may be NULL */
    c->len += n;
    if (c->nb) {
        size_t k = 64 - c->nb < n ? 64 - c->nb : n;
        memcpy(c->buf + c->nb, p, k);
        c->nb += k; p += k; n -= k;
        if (c->nb < 64) return;
        sha256_block(c->h, c->buf);
        c->nb = 0;
    }
    while (n >= 64) { sha256_block(c->h, p); p += 64; n -= 64; }
    memcpy(c->buf, p, n);
    c->nb = n;
}

void dpls_sha256_final(dpls_sha256_ctx *c, uint8_t out[32]) {
    uint64_t bits = c->len * 8;
    int i;
    c->buf[c->nb++] = 0x80;
    if (c->nb > 56) {
        memset(c->buf + c->nb, 0, 64 - c->nb);
        sha256_block(c->h, c->buf);
        c->nb = 0;
    }
    memset(c->buf + c->nb, 0, 56 - c->nb);
    put_be64(c->buf + 56, bits);
    sha256_block(c->h, c->buf);
    for (i = 0; i < 8; i++) put_be32(out + 4 * i, c->h[i]);
    dpls_wipe(c, sizeof *c);
}

void dpls_sha256(const void *data, size_t n, uint8_t out[32]) {
    dpls_sha256_ctx c;
    dpls_sha256_init(&c);
    dpls_sha256_update(&c, data, n);
    dpls_sha256_final(&c, out);
}

/* ================================================================ SHA-512 */

static void sha512_block(uint64_t h[8], const uint8_t *p) {
    uint64_t w[80], a, b, c, d, e, f, g, k, t1, t2;
    int i;
    for (i = 0; i < 16; i++) w[i] = be64(p + 8 * i);
    for (i = 16; i < 80; i++) {
        uint64_t s0 = ROR64(w[i - 15], 1) ^ ROR64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = ROR64(w[i - 2], 19) ^ ROR64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6]; k = h[7];
    for (i = 0; i < 80; i++) {
        t1 = k + (ROR64(e, 14) ^ ROR64(e, 18) ^ ROR64(e, 41)) + ((e & f) ^ (~e & g)) + K512[i] + w[i];
        t2 = (ROR64(a, 28) ^ ROR64(a, 34) ^ ROR64(a, 39)) + ((a & b) ^ (a & c) ^ (b & c));
        k = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += k;
}

void dpls_sha512_init(dpls_sha512_ctx *c) {
    memcpy(c->h, H512, sizeof c->h);
    c->len = 0;
    c->nb = 0;
}

void dpls_sha512_update(dpls_sha512_ctx *c, const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    if (n == 0) return; /* data may be NULL */
    c->len += n;
    if (c->nb) {
        size_t k = 128 - c->nb < n ? 128 - c->nb : n;
        memcpy(c->buf + c->nb, p, k);
        c->nb += k; p += k; n -= k;
        if (c->nb < 128) return;
        sha512_block(c->h, c->buf);
        c->nb = 0;
    }
    while (n >= 128) { sha512_block(c->h, p); p += 128; n -= 128; }
    memcpy(c->buf, p, n);
    c->nb = n;
}

void dpls_sha512_final(dpls_sha512_ctx *c, uint8_t out[64]) {
    uint64_t bits = c->len * 8;
    int i;
    c->buf[c->nb++] = 0x80;
    if (c->nb > 112) {
        memset(c->buf + c->nb, 0, 128 - c->nb);
        sha512_block(c->h, c->buf);
        c->nb = 0;
    }
    memset(c->buf + c->nb, 0, 120 - c->nb);
    put_be64(c->buf + 120, bits);
    sha512_block(c->h, c->buf);
    for (i = 0; i < 8; i++) put_be64(out + 8 * i, c->h[i]);
    dpls_wipe(c, sizeof *c);
}

/* ================================================================ HMAC / HKDF */

void dpls_hmac_init(dpls_hmac_ctx *c, const uint8_t *key, size_t keylen) {
    uint8_t k[64], pad[64];
    int i;
    memset(k, 0, sizeof k);
    if (keylen > 64) dpls_sha256(key, keylen, k);
    else if (keylen) memcpy(k, key, keylen);
    for (i = 0; i < 64; i++) pad[i] = (uint8_t)(k[i] ^ 0x36);
    dpls_sha256_init(&c->in);
    dpls_sha256_update(&c->in, pad, 64);
    for (i = 0; i < 64; i++) pad[i] = (uint8_t)(k[i] ^ 0x5c);
    dpls_sha256_init(&c->out);
    dpls_sha256_update(&c->out, pad, 64);
    dpls_wipe(k, sizeof k);
    dpls_wipe(pad, sizeof pad);
}

void dpls_hmac_update(dpls_hmac_ctx *c, const void *data, size_t n) { dpls_sha256_update(&c->in, data, n); }

void dpls_hmac_final(dpls_hmac_ctx *c, uint8_t out[32]) {
    uint8_t inner[32];
    dpls_sha256_final(&c->in, inner);
    dpls_sha256_update(&c->out, inner, 32);
    dpls_sha256_final(&c->out, out);
    dpls_wipe(inner, sizeof inner);
}

void dpls_hmac_sha256(const uint8_t *key, size_t keylen, const void *data, size_t n, uint8_t out[32]) {
    dpls_hmac_ctx c;
    dpls_hmac_init(&c, key, keylen);
    dpls_hmac_update(&c, data, n);
    dpls_hmac_final(&c, out);
}

void dpls_hkdf_extract(const uint8_t *salt, size_t saltlen, const uint8_t *ikm, size_t ikmlen, uint8_t prk[32]) {
    static const uint8_t zero[32] = {0};
    if (saltlen == 0) { salt = zero; saltlen = 32; }
    dpls_hmac_sha256(salt, saltlen, ikm, ikmlen, prk);
}

void dpls_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t infolen, uint8_t *out, size_t len) {
    uint8_t t[32];
    size_t tlen = 0, o = 0;
    uint8_t i = 1;
    while (o < len) {
        dpls_hmac_ctx c;
        size_t n;
        dpls_hmac_init(&c, prk, 32);
        dpls_hmac_update(&c, t, tlen);
        dpls_hmac_update(&c, info, infolen);
        dpls_hmac_update(&c, &i, 1);
        dpls_hmac_final(&c, t);
        tlen = 32;
        n = len - o < 32 ? len - o : 32;
        memcpy(out + o, t, n);
        o += n;
        i++;
    }
    dpls_wipe(t, sizeof t);
}

/* ================================================================ AES-256 (encryption direction) */

typedef struct { uint8_t rk[240]; } aes256;

static uint8_t xtime(uint8_t a) { return (uint8_t)((a << 1) ^ (((a >> 7) & 1) * 0x1b)); }

static void aes_expand(aes256 *a, const uint8_t key[32]) {
    uint8_t rcon = 1;
    int i, k;
    memcpy(a->rk, key, 32);
    for (i = 8; i < 60; i++) {
        uint8_t t[4];
        memcpy(t, a->rk + 4 * (i - 1), 4);
        if (i % 8 == 0) {
            uint8_t u = t[0];
            t[0] = (uint8_t)(SBOX[t[1]] ^ rcon);
            t[1] = SBOX[t[2]];
            t[2] = SBOX[t[3]];
            t[3] = SBOX[u];
            rcon = xtime(rcon);
        } else if (i % 8 == 4) {
            for (k = 0; k < 4; k++) t[k] = SBOX[t[k]];
        }
        for (k = 0; k < 4; k++) a->rk[4 * i + k] = (uint8_t)(a->rk[4 * (i - 8) + k] ^ t[k]);
    }
}

static void aes_encrypt(const aes256 *a, const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16], t[16];
    int r, c, i;
    for (i = 0; i < 16; i++) s[i] = (uint8_t)(in[i] ^ a->rk[i]);
    for (r = 1; r <= 14; r++) {
        for (c = 0; c < 4; c++)
            for (i = 0; i < 4; i++) t[i + 4 * c] = SBOX[s[i + 4 * ((c + i) & 3)]]; /* SubBytes + ShiftRows */
        if (r < 14) {
            for (c = 0; c < 4; c++) { /* MixColumns */
                uint8_t a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3];
                uint8_t x = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                t[4 * c] = (uint8_t)(a0 ^ x ^ xtime((uint8_t)(a0 ^ a1)));
                t[4 * c + 1] = (uint8_t)(a1 ^ x ^ xtime((uint8_t)(a1 ^ a2)));
                t[4 * c + 2] = (uint8_t)(a2 ^ x ^ xtime((uint8_t)(a2 ^ a3)));
                t[4 * c + 3] = (uint8_t)(a3 ^ x ^ xtime((uint8_t)(a3 ^ a0)));
            }
        }
        for (i = 0; i < 16; i++) s[i] = (uint8_t)(t[i] ^ a->rk[16 * r + i]);
    }
    memcpy(out, s, 16);
    dpls_wipe(s, sizeof s);
    dpls_wipe(t, sizeof t);
}

void dpls_aes256_encrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
    aes256 a;
    aes_expand(&a, key);
    aes_encrypt(&a, in, out);
    dpls_wipe(&a, sizeof a);
}

/* ================================================================ GCM */

typedef struct { uint64_t hh[16], hl[16], zh, zl; } ghash;

static const uint64_t LAST4[16] = {0x0000, 0x1c20, 0x3840, 0x2460, 0x7080, 0x6ca0, 0x48c0, 0x54e0,
                                   0xe100, 0xfd20, 0xd940, 0xc560, 0x9180, 0x8da0, 0xa9c0, 0xb5e0};

static void ghash_init(ghash *g, const uint8_t h[16]) {
    uint64_t vh = be64(h), vl = be64(h + 8);
    int i, j;
    memset(g, 0, sizeof *g);
    g->hl[8] = vl;
    g->hh[8] = vh;
    for (i = 4; i > 0; i >>= 1) {
        uint64_t t = (vl & 1) ? 0xe100000000000000ULL : 0;
        vl = (vh << 63) | (vl >> 1);
        vh = (vh >> 1) ^ t;
        g->hl[i] = vl;
        g->hh[i] = vh;
    }
    for (i = 2; i <= 8; i <<= 1)
        for (j = 1; j < i; j++) {
            g->hh[i + j] = g->hh[i] ^ g->hh[j];
            g->hl[i + j] = g->hl[i] ^ g->hl[j];
        }
}

static void ghash_mult(ghash *g, const uint8_t x[16]) {
    int i, lo = x[15] & 0xf, hi, rem;
    uint64_t h = g->hh[lo], l = g->hl[lo];
    for (i = 15; i >= 0; i--) {
        lo = x[i] & 0xf;
        hi = (x[i] >> 4) & 0xf;
        if (i != 15) {
            rem = (int)(l & 0xf);
            l = (h << 60) | (l >> 4);
            h = (h >> 4) ^ (LAST4[rem] << 48);
            h ^= g->hh[lo];
            l ^= g->hl[lo];
        }
        rem = (int)(l & 0xf);
        l = (h << 60) | (l >> 4);
        h = (h >> 4) ^ (LAST4[rem] << 48);
        h ^= g->hh[hi];
        l ^= g->hl[hi];
    }
    g->zh = h;
    g->zl = l;
}

/* Absorbs data zero-padded to a multiple of 16 bytes. */
static void ghash_update(ghash *g, const uint8_t *data, size_t n) {
    uint8_t x[16];
    size_t off, k, i;
    for (off = 0; off < n; off += 16) {
        k = n - off < 16 ? n - off : 16;
        put_be64(x, g->zh);
        put_be64(x + 8, g->zl);
        for (i = 0; i < k; i++) x[i] ^= data[off + i];
        ghash_mult(g, x);
    }
}

static void gcm_tag(const aes256 *a, const uint8_t nonce[12], const uint8_t *aad, size_t aadlen, const uint8_t *ct, size_t ctlen, uint8_t tag[16]) {
    uint8_t h[16] = {0}, j0[16], ek[16], lens[16];
    ghash g;
    int i;
    aes_encrypt(a, h, h);
    ghash_init(&g, h);
    ghash_update(&g, aad, aadlen);
    ghash_update(&g, ct, ctlen);
    put_be64(lens, (uint64_t)aadlen * 8);
    put_be64(lens + 8, (uint64_t)ctlen * 8);
    ghash_update(&g, lens, 16);
    memcpy(j0, nonce, 12);
    j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    aes_encrypt(a, j0, ek);
    put_be64(tag, g.zh);
    put_be64(tag + 8, g.zl);
    for (i = 0; i < 16; i++) tag[i] ^= ek[i];
    dpls_wipe(&g, sizeof g);
    dpls_wipe(h, sizeof h);
}

static void gcm_ctr(const aes256 *a, const uint8_t nonce[12], const uint8_t *in, size_t n, uint8_t *out) {
    uint8_t ctr[16], ks[16];
    uint32_t c = 1;
    size_t i, j, k;
    memcpy(ctr, nonce, 12);
    for (i = 0; i < n; i += 16) {
        put_be32(ctr + 12, ++c);
        aes_encrypt(a, ctr, ks);
        k = n - i < 16 ? n - i : 16;
        for (j = 0; j < k; j++) out[i + j] = (uint8_t)(in[i + j] ^ ks[j]);
    }
    dpls_wipe(ks, sizeof ks);
}

/* ================================================================ ChaCha20 / Poly1305 */

#define ROL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define QR(a, b, c, d) \
    a += b; d = ROL32(d ^ a, 16); c += d; b = ROL32(b ^ c, 12); a += b; d = ROL32(d ^ a, 8); c += d; b = ROL32(b ^ c, 7)

static void chacha_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t s[16], x[16];
    int i;
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
    for (i = 0; i < 8; i++) s[4 + i] = le32(key + 4 * i);
    s[12] = counter;
    for (i = 0; i < 3; i++) s[13 + i] = le32(nonce + 4 * i);
    memcpy(x, s, sizeof x);
    for (i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8], x[12]); QR(x[1], x[5], x[9], x[13]); QR(x[2], x[6], x[10], x[14]); QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]); QR(x[1], x[6], x[11], x[12]); QR(x[2], x[7], x[8], x[13]); QR(x[3], x[4], x[9], x[14]);
    }
    for (i = 0; i < 16; i++) put_le32(out + 4 * i, x[i] + s[i]);
    dpls_wipe(s, sizeof s);
    dpls_wipe(x, sizeof x);
}

static void chacha_xor(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *in, size_t n, uint8_t *out) {
    uint8_t ks[64];
    uint32_t ctr = 1;
    size_t i, j, k;
    for (i = 0; i < n; i += 64) {
        chacha_block(key, ctr++, nonce, ks);
        k = n - i < 64 ? n - i : 64;
        for (j = 0; j < k; j++) out[i + j] = (uint8_t)(in[i + j] ^ ks[j]);
    }
    dpls_wipe(ks, sizeof ks);
}

/* poly1305-donna, 32-bit limbs */
typedef struct { uint32_t r[5], h[5], pad[4]; size_t left; uint8_t buf[16]; int final; } poly;

static void poly_init(poly *p, const uint8_t key[32]) {
    p->r[0] = (le32(key + 0)) & 0x3ffffff;
    p->r[1] = (le32(key + 3) >> 2) & 0x3ffff03;
    p->r[2] = (le32(key + 6) >> 4) & 0x3ffc0ff;
    p->r[3] = (le32(key + 9) >> 6) & 0x3f03fff;
    p->r[4] = (le32(key + 12) >> 8) & 0x00fffff;
    memset(p->h, 0, sizeof p->h);
    p->pad[0] = le32(key + 16); p->pad[1] = le32(key + 20); p->pad[2] = le32(key + 24); p->pad[3] = le32(key + 28);
    p->left = 0;
    p->final = 0;
}

static void poly_blocks(poly *p, const uint8_t *m, size_t n) {
    const uint32_t hibit = p->final ? 0 : (1UL << 24);
    uint32_t r0 = p->r[0], r1 = p->r[1], r2 = p->r[2], r3 = p->r[3], r4 = p->r[4];
    uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], h3 = p->h[3], h4 = p->h[4], c;
    uint64_t d0, d1, d2, d3, d4;
    while (n >= 16) {
        h0 += (le32(m + 0)) & 0x3ffffff;
        h1 += (le32(m + 3) >> 2) & 0x3ffffff;
        h2 += (le32(m + 6) >> 4) & 0x3ffffff;
        h3 += (le32(m + 9) >> 6) & 0x3ffffff;
        h4 += (le32(m + 12) >> 8) | hibit;
        d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff;
        d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff;
        d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff;
        d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff;
        d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
        h1 += c;
        m += 16;
        n -= 16;
    }
    p->h[0] = h0; p->h[1] = h1; p->h[2] = h2; p->h[3] = h3; p->h[4] = h4;
}

static void poly_update(poly *p, const uint8_t *m, size_t n) {
    size_t i, want;
    if (p->left) {
        want = 16 - p->left < n ? 16 - p->left : n;
        for (i = 0; i < want; i++) p->buf[p->left + i] = m[i];
        n -= want; m += want; p->left += want;
        if (p->left < 16) return;
        poly_blocks(p, p->buf, 16);
        p->left = 0;
    }
    if (n >= 16) {
        want = n & ~(size_t)15;
        poly_blocks(p, m, want);
        m += want;
        n -= want;
    }
    for (i = 0; i < n; i++) p->buf[p->left + i] = m[i];
    p->left += n;
}

static void poly_finish(poly *p, uint8_t mac[16]) {
    uint32_t h0, h1, h2, h3, h4, c, g0, g1, g2, g3, g4, mask;
    uint64_t f;
    if (p->left) {
        size_t i = p->left;
        p->buf[i++] = 1;
        for (; i < 16; i++) p->buf[i] = 0;
        p->final = 1;
        poly_blocks(p, p->buf, 16);
    }
    h0 = p->h[0]; h1 = p->h[1]; h2 = p->h[2]; h3 = p->h[3]; h4 = p->h[4];
    c = h1 >> 26; h1 &= 0x3ffffff;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffff;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffff;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffff;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
    h1 += c;
    g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
    g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    g4 = h4 + c - (1UL << 26);
    mask = (g4 >> 31) - 1;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1; h2 = (h2 & mask) | g2; h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;
    h0 = (h0 | (h1 << 26)) & 0xffffffff;
    h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffff;
    h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffff;
    h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffff;
    f = (uint64_t)h0 + p->pad[0]; h0 = (uint32_t)f;
    f = (uint64_t)h1 + p->pad[1] + (f >> 32); h1 = (uint32_t)f;
    f = (uint64_t)h2 + p->pad[2] + (f >> 32); h2 = (uint32_t)f;
    f = (uint64_t)h3 + p->pad[3] + (f >> 32); h3 = (uint32_t)f;
    put_le32(mac, h0); put_le32(mac + 4, h1); put_le32(mac + 8, h2); put_le32(mac + 12, h3);
    dpls_wipe(p, sizeof *p);
}

void dpls_poly1305(const uint8_t key[32], const uint8_t *m, size_t n, uint8_t tag[16]) {
    poly p;
    poly_init(&p, key);
    poly_update(&p, m, n);
    poly_finish(&p, tag);
}

static void chacha_tag(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aadlen, const uint8_t *ct, size_t ctlen, uint8_t tag[16]) {
    static const uint8_t zeros[16] = {0};
    uint8_t blk[64], lens[16];
    poly p;
    int i;
    chacha_block(key, 0, nonce, blk);
    poly_init(&p, blk);
    poly_update(&p, aad, aadlen);
    poly_update(&p, zeros, (16 - aadlen % 16) % 16);
    poly_update(&p, ct, ctlen);
    poly_update(&p, zeros, (16 - ctlen % 16) % 16);
    for (i = 0; i < 8; i++) {
        lens[i] = (uint8_t)((uint64_t)aadlen >> (8 * i));
        lens[8 + i] = (uint8_t)((uint64_t)ctlen >> (8 * i));
    }
    poly_update(&p, lens, 16);
    poly_finish(&p, tag);
    dpls_wipe(blk, sizeof blk);
}

/* ================================================================ AEAD */

void dpls_aead_seal(int alg, const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aadlen,
                    const uint8_t *pt, size_t ptlen, uint8_t *out) {
    if (alg == DPLS_AEAD_AES256GCM) {
        aes256 a;
        aes_expand(&a, key);
        gcm_ctr(&a, nonce, pt, ptlen, out);
        gcm_tag(&a, nonce, aad, aadlen, out, ptlen, out + ptlen);
        dpls_wipe(&a, sizeof a);
    } else {
        chacha_xor(key, nonce, pt, ptlen, out);
        chacha_tag(key, nonce, aad, aadlen, out, ptlen, out + ptlen);
    }
}

int dpls_aead_open(int alg, const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aadlen,
                   const uint8_t *ct, size_t ctlen, uint8_t *out) {
    uint8_t tag[16];
    size_t n;
    int ok;
    if (ctlen < DPLS_AEAD_TAG) return -1;
    n = ctlen - DPLS_AEAD_TAG;
    if (alg == DPLS_AEAD_AES256GCM) {
        aes256 a;
        aes_expand(&a, key);
        gcm_tag(&a, nonce, aad, aadlen, ct, n, tag);
        ok = dpls_ct_equal(tag, ct + n, 16);
        if (ok) gcm_ctr(&a, nonce, ct, n, out);
        dpls_wipe(&a, sizeof a);
    } else if (alg == DPLS_AEAD_CHACHA20POLY1305) {
        chacha_tag(key, nonce, aad, aadlen, ct, n, tag);
        ok = dpls_ct_equal(tag, ct + n, 16);
        if (ok) chacha_xor(key, nonce, ct, n, out);
    } else {
        ok = 0;
    }
    if (!ok) {
        if (n) memset(out, 0, n);
        return -1;
    }
    return 0;
}

/* ================================================================ Curve25519 (after TweetNaCl, public domain) */

typedef int64_t gf[16];

static const gf gf0 = {0};
static const gf gf1 = {1};
static const gf c121665 = {0xDB41, 1};
#include "ed25519.inc" /* D, D2, X, Y, I: generated */

static void set25519(gf r, const gf a) { int i; for (i = 0; i < 16; i++) r[i] = a[i]; }

static void car25519(gf o) {
    int i;
    int64_t c;
    for (i = 0; i < 16; i++) {
        o[i] += ((int64_t)1 << 16);
        c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c * ((int64_t)1 << 16);
    }
}

static void sel25519(gf p, gf q, int b) {
    int64_t t, c = ~((int64_t)b - 1);
    int i;
    for (i = 0; i < 16; i++) {
        t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void pack25519(uint8_t *o, const gf n) {
    int i, j, b;
    gf m, t;
    for (i = 0; i < 16; i++) t[i] = n[i];
    car25519(t);
    car25519(t);
    car25519(t);
    for (j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (i = 0; i < 16; i++) {
        o[2 * i] = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
}

static int neq25519(const gf a, const gf b) {
    uint8_t c[32], d[32];
    pack25519(c, a);
    pack25519(d, b);
    return !dpls_ct_equal(c, d, 32);
}

static uint8_t par25519(const gf a) {
    uint8_t d[32];
    pack25519(d, a);
    return d[0] & 1;
}

static void unpack25519(gf o, const uint8_t *n) {
    int i;
    for (i = 0; i < 16; i++) o[i] = n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}

static void fA(gf o, const gf a, const gf b) { int i; for (i = 0; i < 16; i++) o[i] = a[i] + b[i]; }
static void fZ(gf o, const gf a, const gf b) { int i; for (i = 0; i < 16; i++) o[i] = a[i] - b[i]; }

static void fM(gf o, const gf a, const gf b) {
    int64_t t[31];
    int i, j;
    for (i = 0; i < 31; i++) t[i] = 0;
    for (i = 0; i < 16; i++)
        for (j = 0; j < 16; j++) t[i + j] += a[i] * b[j];
    for (i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
    for (i = 0; i < 16; i++) o[i] = t[i];
    car25519(o);
    car25519(o);
}

static void fS(gf o, const gf a) { fM(o, a, a); }

static void inv25519(gf o, const gf i) {
    gf c;
    int a;
    for (a = 0; a < 16; a++) c[a] = i[a];
    for (a = 253; a >= 0; a--) {
        fS(c, c);
        if (a != 2 && a != 4) fM(c, c, i);
    }
    for (a = 0; a < 16; a++) o[a] = c[a];
}

static void pow2523(gf o, const gf i) {
    gf c;
    int a;
    for (a = 0; a < 16; a++) c[a] = i[a];
    for (a = 250; a >= 0; a--) {
        fS(c, c);
        if (a != 1) fM(c, c, i);
    }
    for (a = 0; a < 16; a++) o[a] = c[a];
}

int dpls_x25519(uint8_t q[32], const uint8_t n[32], const uint8_t p[32]) {
    uint8_t z[32];
    int64_t r;
    int i;
    gf x, a, b, c, d, e, f;
    uint8_t acc = 0;
    for (i = 0; i < 31; i++) z[i] = n[i];
    z[31] = (uint8_t)((n[31] & 127) | 64);
    z[0] &= 248;
    unpack25519(x, p);
    for (i = 0; i < 16; i++) {
        b[i] = x[i];
        d[i] = a[i] = c[i] = 0;
    }
    a[0] = d[0] = 1;
    for (i = 254; i >= 0; --i) {
        r = (z[i >> 3] >> (i & 7)) & 1;
        sel25519(a, b, (int)r);
        sel25519(c, d, (int)r);
        fA(e, a, c);
        fZ(a, a, c);
        fA(c, b, d);
        fZ(b, b, d);
        fS(d, e);
        fS(f, a);
        fM(a, c, a);
        fM(c, b, e);
        fA(e, a, c);
        fZ(a, a, c);
        fS(b, a);
        fZ(c, d, f);
        fM(a, c, c121665);
        fA(a, a, d);
        fM(c, c, a);
        fM(a, d, f);
        fM(d, b, x);
        fS(b, e);
        sel25519(a, b, (int)r);
        sel25519(c, d, (int)r);
    }
    inv25519(c, c);
    fM(a, a, c);
    pack25519(q, a);
    dpls_wipe(z, sizeof z);
    for (i = 0; i < 32; i++) acc |= q[i];
    return acc ? 0 : -1;
}

void dpls_x25519_public(uint8_t out[32], const uint8_t scalar[32]) {
    static const uint8_t base[32] = {9};
    dpls_x25519(out, scalar, base);
}

static void ge_add(gf p[4], gf q[4]) {
    gf a, b, c, d, t, e, f, g, h;
    fZ(a, p[1], p[0]);
    fZ(t, q[1], q[0]);
    fM(a, a, t);
    fA(b, p[0], p[1]);
    fA(t, q[0], q[1]);
    fM(b, b, t);
    fM(c, p[3], q[3]);
    fM(c, c, D2);
    fM(d, p[2], q[2]);
    fA(d, d, d);
    fZ(e, b, a);
    fZ(f, d, c);
    fA(g, d, c);
    fA(h, b, a);
    fM(p[0], e, f);
    fM(p[1], h, g);
    fM(p[2], g, f);
    fM(p[3], e, h);
}

static void ge_cswap(gf p[4], gf q[4], uint8_t b) {
    int i;
    for (i = 0; i < 4; i++) sel25519(p[i], q[i], b);
}

static void ge_pack(uint8_t *r, gf p[4]) {
    gf tx, ty, zi;
    inv25519(zi, p[2]);
    fM(tx, p[0], zi);
    fM(ty, p[1], zi);
    pack25519(r, ty);
    r[31] ^= (uint8_t)(par25519(tx) << 7);
}

static void ge_scalarmult(gf p[4], gf q[4], const uint8_t *s) {
    int i;
    set25519(p[0], gf0);
    set25519(p[1], gf1);
    set25519(p[2], gf1);
    set25519(p[3], gf0);
    for (i = 255; i >= 0; --i) {
        uint8_t b = (uint8_t)((s[i / 8] >> (i & 7)) & 1);
        ge_cswap(p, q, b);
        ge_add(q, p);
        ge_add(p, p);
        ge_cswap(p, q, b);
    }
}

static void ge_scalarbase(gf p[4], const uint8_t *s) {
    gf q[4];
    set25519(q[0], X);
    set25519(q[1], Y);
    set25519(q[2], gf1);
    fM(q[3], X, Y);
    ge_scalarmult(p, q, s);
}

static const int64_t L[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
                              0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10};

static void modL(uint8_t *r, int64_t x[64]) {
    int64_t carry;
    int i, j;
    for (i = 63; i >= 32; --i) {
        carry = 0;
        for (j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry * 256;
        }
        x[j] += carry;
        x[i] = 0;
    }
    carry = 0;
    for (j = 0; j < 32; j++) {
        x[j] += carry - (x[31] >> 4) * L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (j = 0; j < 32; j++) x[j] -= carry * L[j];
    for (i = 0; i < 32; i++) {
        x[i + 1] += x[i] >> 8;
        r[i] = (uint8_t)(x[i] & 255);
    }
}

static void reduce64(uint8_t *r) {
    int64_t x[64];
    int i;
    for (i = 0; i < 64; i++) x[i] = (int64_t)r[i];
    for (i = 0; i < 64; i++) r[i] = 0;
    modL(r, x);
}

static void ed_expand(const uint8_t seed[32], uint8_t d[64]) {
    dpls_sha512_ctx c;
    dpls_sha512_init(&c);
    dpls_sha512_update(&c, seed, 32);
    dpls_sha512_final(&c, d);
    d[0] &= 248;
    d[31] &= 127;
    d[31] |= 64;
}

void dpls_ed25519_public(uint8_t pk[32], const uint8_t seed[32]) {
    uint8_t d[64];
    gf p[4];
    ed_expand(seed, d);
    ge_scalarbase(p, d);
    ge_pack(pk, p);
    dpls_wipe(d, sizeof d);
    dpls_wipe(p, sizeof p);
}

void dpls_ed25519_sign(uint8_t sig[64], const uint8_t seed[32], const uint8_t *m, size_t n) {
    uint8_t d[64], r[64], h[64], pk[32];
    int64_t x[64];
    gf p[4];
    int i, j;
    dpls_sha512_ctx c;
    ed_expand(seed, d);
    ge_scalarbase(p, d);
    ge_pack(pk, p);
    dpls_sha512_init(&c);
    dpls_sha512_update(&c, d + 32, 32);
    dpls_sha512_update(&c, m, n);
    dpls_sha512_final(&c, r);
    reduce64(r);
    ge_scalarbase(p, r);
    ge_pack(sig, p);
    dpls_sha512_init(&c);
    dpls_sha512_update(&c, sig, 32);
    dpls_sha512_update(&c, pk, 32);
    dpls_sha512_update(&c, m, n);
    dpls_sha512_final(&c, h);
    reduce64(h);
    for (i = 0; i < 64; i++) x[i] = 0;
    for (i = 0; i < 32; i++) x[i] = (int64_t)r[i];
    for (i = 0; i < 32; i++)
        for (j = 0; j < 32; j++) x[i + j] += (int64_t)h[i] * (int64_t)d[j];
    modL(sig + 32, x);
    dpls_wipe(d, sizeof d);
    dpls_wipe(r, sizeof r);
    dpls_wipe(x, sizeof x);
    dpls_wipe(p, sizeof p);
}

/* 1 when the 32-byte little-endian field encoding (top bit ignored) is below p = 2^255 - 19. */
static int canonical25519(const uint8_t *s) {
    uint8_t t[32];
    gf v;
    int ok;
    memcpy(t, s, 32);
    t[31] &= 0x7f;
    unpack25519(v, t);
    {
        uint8_t back[32];
        pack25519(back, v);
        ok = memcmp(back, t, 32) == 0;
    }
    return ok;
}

static int ge_unpackneg(gf r[4], const uint8_t p[32]) {
    gf t, chk, num, den, den2, den4, den6;
    uint8_t zero[32];
    if (!canonical25519(p)) return -1;
    set25519(r[2], gf1);
    unpack25519(r[1], p);
    fS(num, r[1]);
    fM(den, num, D);
    fZ(num, num, r[2]);
    fA(den, r[2], den);
    fS(den2, den);
    fS(den4, den2);
    fM(den6, den4, den2);
    fM(t, den6, num);
    fM(t, t, den);
    pow2523(t, t);
    fM(t, t, num);
    fM(t, t, den);
    fM(t, t, den);
    fM(r[0], t, den);
    fS(chk, r[0]);
    fM(chk, chk, den);
    if (neq25519(chk, num)) fM(r[0], r[0], I);
    fS(chk, r[0]);
    fM(chk, chk, den);
    if (neq25519(chk, num)) return -1;
    pack25519(zero, r[0]);
    {
        int i, nz = 0;
        for (i = 0; i < 32; i++) nz |= zero[i];
        if (!nz && (p[31] >> 7)) return -1; /* x = 0 with the sign bit set */
    }
    if (par25519(r[0]) == (p[31] >> 7)) fZ(r[0], gf0, r[0]);
    fM(r[3], r[0], r[1]);
    return 0;
}

/* S < L, little-endian */
static int scalar_lt_L(const uint8_t s[32]) {
    int i;
    for (i = 31; i >= 0; i--) {
        if (s[i] < (uint8_t)L[i]) return 1;
        if (s[i] > (uint8_t)L[i]) return 0;
    }
    return 0;
}

int dpls_ed25519_verify(const uint8_t pk[32], const uint8_t *m, size_t n, const uint8_t sig[64]) {
    uint8_t h[64], t[32];
    gf p[4], q[4], rp[4];
    dpls_sha512_ctx c;
    if (!scalar_lt_L(sig + 32)) return 0;
    if (ge_unpackneg(q, pk)) return 0;
    if (ge_unpackneg(rp, sig)) return 0; /* R must be a valid, canonical point */
    dpls_sha512_init(&c);
    dpls_sha512_update(&c, sig, 32);
    dpls_sha512_update(&c, pk, 32);
    dpls_sha512_update(&c, m, n);
    dpls_sha512_final(&c, h);
    reduce64(h);
    ge_scalarmult(p, q, h);
    ge_scalarbase(q, sig + 32);
    ge_add(p, q);
    ge_pack(t, p);
    return dpls_ct_equal(sig, t, 32);
}

/* ================================================================ self-test */

static int unhex(const char *s, uint8_t *out, size_t max) {
    size_t n = 0;
    while (s[0] && s[1] && n < max) {
        int v = 0, k;
        for (k = 0; k < 2; k++) {
            char ch = s[k];
            v <<= 4;
            if (ch >= '0' && ch <= '9') v |= ch - '0';
            else if (ch >= 'a' && ch <= 'f') v |= ch - 'a' + 10;
            else return -1;
        }
        out[n++] = (uint8_t)v;
        s += 2;
    }
    return (int)n;
}

static int eqhex(const uint8_t *got, size_t n, const char *want) {
    uint8_t w[128];
    return unhex(want, w, sizeof w) == (int)n && memcmp(got, w, n) == 0;
}

const char *dpls_crypto_selftest(void) {
    uint8_t out[128], k[32], n12[12], key[64], buf[256], buf2[256];
    int i;
    dpls_sha512_ctx s5;

    dpls_sha256("abc", 3, out);
    if (!eqhex(out, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) return "SHA-256 FIPS 180-2 abc";
    memset(buf, 'a', 200);
    {
        dpls_sha256_ctx c;
        dpls_sha256_init(&c);
        for (i = 0; i < 5000; i++) dpls_sha256_update(&c, buf, 200);
        dpls_sha256_final(&c, out);
        if (!eqhex(out, 32, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")) return "SHA-256 one million a";
    }
    dpls_sha512_init(&s5);
    dpls_sha512_update(&s5, "abc", 3);
    dpls_sha512_final(&s5, out);
    if (!eqhex(out, 64, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")) return "SHA-512 abc";
    dpls_hmac_sha256((const uint8_t *)"Jefe", 4, "what do ya want for nothing?", 28, out);
    if (!eqhex(out, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")) return "HMAC-SHA256 RFC 4231 case 2";
    memset(key, 0x0b, 22);
    unhex("000102030405060708090a0b0c", buf, 13);
    unhex("f0f1f2f3f4f5f6f7f8f9", buf2, 10);
    dpls_hkdf_extract(buf, 13, key, 22, k);
    if (!eqhex(k, 32, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")) return "HKDF RFC 5869 A.1 PRK";
    dpls_hkdf_expand(k, buf2, 10, out, 42);
    if (!eqhex(out, 42, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")) return "HKDF RFC 5869 A.1 OKM";

    unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", k, 32);
    unhex("00112233445566778899aabbccddeeff", buf, 16);
    dpls_aes256_encrypt_block(k, buf, out);
    if (!eqhex(out, 16, "8ea2b7ca516745bfeafc49904b496089")) return "AES-256 FIPS-197 C.3";
    memset(key, 0, 32);
    memset(n12, 0, 12);
    memset(buf, 0, 16);
    dpls_aead_seal(DPLS_AEAD_AES256GCM, key, n12, NULL, 0, buf, 16, out);
    if (!eqhex(out, 32, "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")) return "AES-256-GCM test case 14";
    dpls_aead_seal(DPLS_AEAD_AES256GCM, key, n12, NULL, 0, buf, 0, out);
    if (!eqhex(out, 16, "530f8afbc74536b9a963b4f1c4cb738b")) return "AES-256-GCM test case 13";
    /* GCM test case 16: 60-byte plaintext with AAD */
    unhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", k, 32);
    unhex("cafebabefacedbaddecaf888", n12, 12);
    unhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39", buf, 60);
    unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2", buf2, 20);
    dpls_aead_seal(DPLS_AEAD_AES256GCM, k, n12, buf2, 20, buf, 60, out);
    if (!eqhex(out, 60, "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662")) return "AES-256-GCM test case 16 ct";
    if (!eqhex(out + 60, 16, "76fc6ece0f4e1768cddf8853bb2d551b")) return "AES-256-GCM test case 16 tag";
    if (dpls_aead_open(DPLS_AEAD_AES256GCM, k, n12, buf2, 20, out, 76, buf2 + 32) != 0 || memcmp(buf2 + 32, buf, 60) != 0) return "AES-256-GCM open";
    out[3] ^= 1;
    if (dpls_aead_open(DPLS_AEAD_AES256GCM, k, n12, buf2, 20, out, 76, buf2 + 32) == 0) return "AES-256-GCM accepted a forgery";

    unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", k, 32);
    dpls_poly1305(k, (const uint8_t *)"Cryptographic Forum Research Group", 34, out);
    if (!eqhex(out, 16, "a8061dc1305136c6c22b8baf0c0127a9")) return "Poly1305 RFC 8439 2.5.2";
    {
        static const char *pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        size_t ptl = strlen(pt);
        uint8_t aad[12];
        unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", k, 32);
        unhex("070000004041424344454647", n12, 12);
        unhex("50515253c0c1c2c3c4c5c6c7", aad, 12);
        dpls_aead_seal(DPLS_AEAD_CHACHA20POLY1305, k, n12, aad, 12, (const uint8_t *)pt, ptl, buf);
        if (!eqhex(buf, 16, "d31a8d34648e60db7b86afbc53ef7ec2")) return "ChaCha20-Poly1305 RFC 8439 2.8.2 ct";
        if (!eqhex(buf + ptl, 16, "1ae10b594f09e26a7e902ecbd0600691")) return "ChaCha20-Poly1305 RFC 8439 2.8.2 tag";
        if (dpls_aead_open(DPLS_AEAD_CHACHA20POLY1305, k, n12, aad, 12, buf, ptl + 16, buf2) != 0 || memcmp(buf2, pt, ptl) != 0) return "ChaCha20-Poly1305 open";
        buf[5] ^= 1;
        if (dpls_aead_open(DPLS_AEAD_CHACHA20POLY1305, k, n12, aad, 12, buf, ptl + 16, buf2) == 0) return "ChaCha20-Poly1305 accepted a forgery";
    }

    unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", k, 32);
    dpls_ed25519_public(key, k);
    if (!eqhex(key, 32, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")) return "Ed25519 RFC 8032 test 1 public";
    dpls_ed25519_sign(out, k, NULL, 0);
    if (!eqhex(out, 64, "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")) return "Ed25519 RFC 8032 test 1 signature";
    if (!dpls_ed25519_verify(key, NULL, 0, out)) return "Ed25519 verify";
    out[10] ^= 1;
    if (dpls_ed25519_verify(key, NULL, 0, out)) return "Ed25519 accepted a forgery";
    out[10] ^= 1;
    /* S + L must be rejected (malleability) */
    {
        int carry = 0;
        for (i = 0; i < 32; i++) {
            int v = out[32 + i] + (int)L[i] + carry;
            out[32 + i] = (uint8_t)v;
            carry = v >> 8;
        }
        if (dpls_ed25519_verify(key, NULL, 0, out)) return "Ed25519 accepted S >= L";
    }
    /* RFC 8032 test 3 (2-byte message) */
    unhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", k, 32);
    dpls_ed25519_public(key, k);
    if (!eqhex(key, 32, "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")) return "Ed25519 RFC 8032 test 3 public";
    buf[0] = 0xaf; buf[1] = 0x82;
    dpls_ed25519_sign(out, k, buf, 2);
    if (!eqhex(out, 64, "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")) return "Ed25519 RFC 8032 test 3 signature";
    if (!dpls_ed25519_verify(key, buf, 2, out)) return "Ed25519 test 3 verify";

    unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", k, 32);
    unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", buf, 32);
    if (dpls_x25519(out, k, buf) != 0 || !eqhex(out, 32, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")) return "X25519 RFC 7748 5.2";
    unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", k, 32);
    dpls_x25519_public(out, k);
    if (!eqhex(out, 32, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")) return "X25519 RFC 7748 6.1 public";
    memset(buf, 0, 32);
    if (dpls_x25519(out, k, buf) == 0) return "X25519 accepted a low-order point";
    return NULL;
}
