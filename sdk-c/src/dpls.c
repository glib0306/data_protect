/* DPLS C SDK: signed formats (identical to src/core/{cose,trust,hpke,license,edb}.ts) and the client.
 * The structure follows sdk-java (Formats.java, Edb.java, DeviceIdentity.java, DplsClient.java) so the
 * two can be reviewed side by side. */
#include "dpls.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cbor.h"
#include "crypto.h"
#include "platform.h"

#define CTY_PERM "application/dpls-perm+cbor"
#define CTY_REQ "application/dpls-req+cbor"
#define CTY_REV "application/dpls-rev+cbor"
#define CTY_CERT "application/dpls-cert+cbor"
#define CTY_LEASE "application/dpls-lease+cbor"
#define CTY_LEASE_REQ "application/dpls-lease-req+cbor"
#define LEASE_MAX_REPLY (4u * 1024 * 1024)
#define DAY 86400
#define MAX_DOC (64u * 1024 * 1024) /* largest .perm / .rev / state file read into memory */
#define EDB_MAX_CHUNK (16u * 1024 * 1024)
#define EDB_MAX_HEADER (64u * 1024)

/* ================================================================ errors */

typedef struct {
    dpls_status code;
    char msg[512];
} err;

static dpls_status fail(err *e, dpls_status code, const char *fmt, ...) {
    va_list ap;
    e->code = code;
    va_start(ap, fmt);
    vsnprintf(e->msg, sizeof e->msg, fmt, ap);
    va_end(ap);
    return code;
}

#define TRY(x)                          \
    do {                                \
        dpls_status rc_ = (x);          \
        if (rc_ != DPLS_OK) return rc_; \
    } while (0)

const char *dpls_error_code(dpls_status s) {
    static const char *names[] = {"DPLS_OK",
                                  "DPLS_E_FORMAT_INVALID",
                                  "DPLS_E_FORMAT_UNSUPPORTED_VERSION",
                                  "DPLS_E_SIGNATURE_INVALID",
                                  "DPLS_E_ISSUER_UNTRUSTED",
                                  "DPLS_E_KEY_REVOKED",
                                  "DPLS_E_PRODUCT_MISMATCH",
                                  "DPLS_E_VERSION_UNSUPPORTED",
                                  "DPLS_E_DEVICE_UNAUTHORIZED",
                                  "DPLS_E_LICENSE_NOT_YET_VALID",
                                  "DPLS_E_LICENSE_EXPIRED",
                                  "DPLS_E_LICENSE_REVOKED",
                                  "DPLS_E_CLOCK_ROLLBACK",
                                  "DPLS_E_PERMISSION_DENIED",
                                  "DPLS_E_DECRYPTION_FAILED",
                                  "DPLS_E_INTEGRITY_FAILED",
                                  "DPLS_E_IO",
                                  "DPLS_E_INVALID_ARGUMENT",
                                  "DPLS_E_INTERNAL",
                                  "DPLS_E_REQUEST_INVALID",
                                  "DPLS_E_LEASE_INVALID",
                                  "DPLS_E_SEATS_EXHAUSTED"};
    return (unsigned)s < sizeof names / sizeof names[0] ? names[s] : "DPLS_E_INTERNAL";
}

const char *dpls_status_name(dpls_license_status s) {
    static const char *names[] = {"unlicensed", "valid", "grace", "expired", "revoked", "invalid"};
    return (unsigned)s < 6 ? names[s] : "invalid";
}

void dpls_free(void *p) { free(p); }

void dpls_free_secret(void *p, size_t n) {
    if (p) dpls_wipe(p, n);
    free(p);
}

const char *dpls_selftest(void) { return dpls_crypto_selftest(); }

/* ================================================================ small helpers */

static void hex(const uint8_t *b, size_t n, char *out) {
    static const char d[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) {
        out[2 * i] = d[b[i] >> 4];
        out[2 * i + 1] = d[b[i] & 15];
    }
    out[2 * n] = 0;
}

static char *xstrdup(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = (char *)malloc(n);
    if (p) memcpy(p, s, n);
    return p;
}

static char *path_join(const char *dir, const char *name) {
    size_t a = strlen(dir), b = strlen(name);
    char *p = (char *)malloc(a + b + 2);
    if (!p) return NULL;
    memcpy(p, dir, a);
    p[a] = '/';
    memcpy(p + a + 1, name, b + 1);
    return p;
}

/* "%.*s" helpers for CBOR text in messages */
#define TXT(v) (int)((v) && (v)->t == CB_TEXT ? (v)->n : 4), ((v) && (v)->t == CB_TEXT ? (const char *)(v)->p : "null")

/* 2026-01-01T00:00:00Z (java.time.Instant.toString for whole seconds) */
#define ISO_LEN 160 /* generous: GCC sizes every %lld field for its maximum width */
static void iso(int64_t ts, char out[ISO_LEN]) {
    int64_t days = ts / DAY, rem = ts % DAY, z, era, doe, yoe, y, doy, mp, d, m;
    if (rem < 0) {
        rem += DAY;
        days--;
    }
    z = days + 719468;
    era = (z >= 0 ? z : z - 146096) / 146097;
    doe = z - era * 146097;
    yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    y = yoe + era * 400;
    doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    mp = (5 * doy + 2) / 153;
    d = doy - (153 * mp + 2) / 5 + 1;
    m = mp < 10 ? mp + 3 : mp - 9;
    if (m <= 2) y++;
    snprintf(out, ISO_LEN, "%04lld-%02lld-%02lldT%02lld:%02lld:%02lldZ", (long long)y, (long long)m, (long long)d, (long long)(rem / 3600),
             (long long)(rem / 60 % 60), (long long)(rem % 60));
}

static void key_id(const uint8_t pk[32], uint8_t out[16]) {
    dpls_sha256_ctx c;
    uint8_t h[32];
    dpls_sha256_init(&c);
    dpls_sha256_update(&c, "dpls-kid-v1", 11);
    dpls_sha256_update(&c, pk, 32);
    dpls_sha256_final(&c, h);
    memcpy(out, h, 16);
}

/* ================================================================ string sets */

typedef struct {
    char **v;
    size_t n, cap;
} sset;

static int set_hasn(const sset *s, const char *p, size_t n) {
    size_t i;
    for (i = 0; i < s->n; i++)
        if (strlen(s->v[i]) == n && memcmp(s->v[i], p, n) == 0) return 1;
    return 0;
}

static int set_has(const sset *s, const char *p) { return set_hasn(s, p, strlen(p)); }

static int set_addn(sset *s, const char *p, size_t n) {
    char *d;
    if (set_hasn(s, p, n)) return 0;
    if (s->n == s->cap) {
        size_t cap = s->cap ? s->cap * 2 : 8;
        char **g = (char **)realloc(s->v, cap * sizeof(char *));
        if (!g) return -1;
        s->v = g;
        s->cap = cap;
    }
    d = (char *)malloc(n + 1);
    if (!d) return -1;
    if (n) memcpy(d, p, n);
    d[n] = 0;
    s->v[s->n++] = d;
    return 0;
}

static int set_add_all(sset *s, const sset *from) {
    size_t i;
    for (i = 0; i < from->n; i++)
        if (set_addn(s, from->v[i], strlen(from->v[i]))) return -1;
    return 0;
}

static int set_contains_all(const sset *s, const sset *sub) {
    size_t i;
    for (i = 0; i < sub->n; i++)
        if (!set_has(s, sub->v[i])) return 0;
    return 1;
}

static void set_free(sset *s) {
    size_t i;
    for (i = 0; i < s->n; i++) free(s->v[i]);
    free(s->v);
    memset(s, 0, sizeof *s);
}

typedef struct {
    int64_t seq;
    sset licenses, devices, keys;
} revstate;

static void rev_init(revstate *r) {
    memset(r, 0, sizeof *r);
    r->seq = -1;
}

static void rev_free(revstate *r) {
    set_free(&r->licenses);
    set_free(&r->devices);
    set_free(&r->keys);
    r->seq = -1;
}

/* ================================================================ COSE_Sign1 */

typedef struct {
    cbdoc top, prot, pay;
    const cbv *unprot;
    const uint8_t *kid, *protb, *payb, *sig;
    size_t kidn, protn, payn, sign;
} sign1;

static void sign1_free(sign1 *m) {
    cb_free(&m->top);
    cb_free(&m->prot);
    cb_free(&m->pay);
    memset(m, 0, sizeof *m);
}

static dpls_status parse_sign1(err *e, const uint8_t *data, size_t n, const char *cty, sign1 *m) {
    const char *why = NULL;
    const cbv *a, *ph, *alg, *ct, *kid;
    size_t i;
    memset(m, 0, sizeof *m);
    if (cb_decode(data, n, &m->top, &why)) return fail(e, DPLS_E_FORMAT_INVALID, "not deterministic CBOR: %s", why);
    a = m->top.root;
    if (a->t != CB_ARRAY || a->n != 4) return fail(e, DPLS_E_FORMAT_INVALID, "not a COSE_Sign1 structure");
    if (a->a[0].t != CB_BYTES || a->a[2].t != CB_BYTES || a->a[3].t != CB_BYTES) return fail(e, DPLS_E_FORMAT_INVALID, "COSE_Sign1 field types");
    if (a->a[1].t != CB_MAP) return fail(e, DPLS_E_FORMAT_INVALID, "unprotected header must be a map");
    m->protb = a->a[0].p;
    m->protn = a->a[0].n;
    m->payb = a->a[2].p;
    m->payn = a->a[2].n;
    m->sig = a->a[3].p;
    m->sign = a->a[3].n;
    m->unprot = &a->a[1];
    for (i = 0; i < m->unprot->n; i++)
        if (m->unprot->a[2 * i].t != CB_TEXT) return fail(e, DPLS_E_FORMAT_INVALID, "unprotected header must be a text-keyed map");
    if (cb_decode(m->protb, m->protn, &m->prot, &why)) return fail(e, DPLS_E_FORMAT_INVALID, "protected header");
    ph = m->prot.root;
    if (ph->t != CB_MAP) return fail(e, DPLS_E_FORMAT_INVALID, "protected header is not a map");
    alg = cb_geti(ph, 1);
    if (ph->n != 3 || !alg || alg->t != CB_INT || alg->i != -8) return fail(e, DPLS_E_FORMAT_INVALID, "unsupported COSE algorithm");
    ct = cb_geti(ph, 3);
    if (!cb_text_eq(ct, cty)) return fail(e, DPLS_E_FORMAT_INVALID, "content type %.*s where %s expected", TXT(ct), cty);
    kid = cb_geti(ph, 4);
    if (!kid || kid->t != CB_BYTES) return fail(e, DPLS_E_FORMAT_INVALID, "missing kid");
    m->kid = kid->p;
    m->kidn = kid->n;
    if (cb_decode(m->payb, m->payn, &m->pay, &why)) return fail(e, DPLS_E_FORMAT_INVALID, "payload: %s", why);
    return DPLS_OK;
}

static void sig_structure(cbuf *b, const uint8_t *prot, size_t protn, const uint8_t *pay, size_t payn) {
    cb_head(b, 4, 4);
    cb_text(b, "Signature1");
    cb_bytes(b, prot, protn);
    cb_bytes(b, NULL, 0);
    cb_bytes(b, pay, payn);
}

static dpls_status verify_sign1(err *e, const sign1 *m, const uint8_t pk[32]) {
    cbuf b = {0};
    int ok;
    sig_structure(&b, m->protb, m->protn, m->payb, m->payn);
    if (b.oom) {
        cbuf_free(&b);
        return fail(e, DPLS_E_INTERNAL, "out of memory");
    }
    ok = m->sign == 64 && dpls_ed25519_verify(pk, b.p, b.n, m->sig);
    cbuf_free(&b);
    if (!ok) return fail(e, DPLS_E_SIGNATURE_INVALID, "signature verification failed");
    return DPLS_OK;
}

/* Encodes payload (already CBOR) as an untagged COSE_Sign1 signed with an Ed25519 seed. */
static int make_sign1(cbuf *out, const char *cty, const cbuf *payload, const uint8_t kid[16], const uint8_t seed[32]) {
    cbuf prot = {0}, tbs = {0};
    cbmap ph;
    uint8_t sig[64];
    memset(&ph, 0, sizeof ph);
    cb_int(cb_map_keyi(&ph, 1), -8);
    cb_text(cb_map_keyi(&ph, 3), cty);
    cb_bytes(cb_map_keyi(&ph, 4), kid, 16);
    cb_map_end(&prot, &ph);
    sig_structure(&tbs, prot.p, prot.n, payload->p, payload->n);
    if (prot.oom || tbs.oom) {
        cbuf_free(&prot);
        cbuf_free(&tbs);
        return -1;
    }
    dpls_ed25519_sign(sig, seed, tbs.p, tbs.n);
    cb_head(out, 4, 4);
    cb_bytes(out, prot.p, prot.n);
    cb_head(out, 5, 0);
    cb_bytes(out, payload->p, payload->n);
    cb_bytes(out, sig, 64);
    cbuf_free(&prot);
    cbuf_free(&tbs);
    return out->oom ? -1 : 0;
}

/* ================================================================ trust */

typedef struct {
    const uint8_t (*v)[32];
    size_t n;
} anchors;

/* On success cert->pay.root is the certificate payload (publicKey checked to be 32 bytes). */
static dpls_status verify_certificate(err *e, const uint8_t *data, size_t n, anchors an, const sset *revoked1, const sset *revoked2,
                                      const char *usage, int64_t at, sign1 *cert) {
    const uint8_t *anchor = NULL;
    const cbv *c, *v, *pk, *us, *nb, *na, *iid;
    size_t i;
    uint8_t kid[16];
    char khex[33];
    TRY(parse_sign1(e, data, n, CTY_CERT, cert));
    for (i = 0; i < an.n; i++) {
        key_id(an.v[i], kid);
        if (cert->kidn == 16 && memcmp(kid, cert->kid, 16) == 0) anchor = an.v[i];
    }
    if (!anchor) return fail(e, DPLS_E_ISSUER_UNTRUSTED, "certificate not signed by a trusted root");
    TRY(verify_sign1(e, cert, anchor));
    c = cert->pay.root;
    if (c->t != CB_MAP) return fail(e, DPLS_E_FORMAT_INVALID, "certificate is not a map");
    v = cb_get(c, "v");
    iid = cb_get(c, "issuerId");
    pk = cb_get(c, "publicKey");
    us = cb_get(c, "usages");
    nb = cb_get(c, "notBefore");
    na = cb_get(c, "notAfter");
    if (!cb_is_int(v) || v->i != 1 || !iid || iid->t != CB_TEXT || !pk || pk->t != CB_BYTES || pk->n != 32 || !us || us->t != CB_ARRAY ||
        !cb_is_int(nb) || !cb_is_int(na))
        return fail(e, DPLS_E_FORMAT_INVALID, "malformed certificate");
    if (!cb_list_has_text(us, usage)) return fail(e, DPLS_E_ISSUER_UNTRUSTED, "certificate not authorised for '%s'", usage);
    if (at < nb->i || at > na->i) return fail(e, DPLS_E_ISSUER_UNTRUSTED, "issuer certificate outside its validity period");
    key_id(pk->p, kid);
    hex(kid, 16, khex);
    if ((revoked1 && set_has(revoked1, khex)) || (revoked2 && set_has(revoked2, khex)))
        return fail(e, DPLS_E_KEY_REVOKED, "issuer key %.*s has been revoked", TXT(iid));
    return DPLS_OK;
}

/* ================================================================ HPKE base mode (RFC 9180), open only */

static const uint8_t SUITE_KEM[5] = {'K', 'E', 'M', 0x00, 0x20};
static const uint8_t SUITE_HPKE[10] = {'H', 'P', 'K', 'E', 0x00, 0x20, 0x00, 0x01, 0x00, 0x02};

static void labeled_extract(const uint8_t *suite, size_t suitelen, const uint8_t *salt, size_t saltlen, const char *label,
                            const uint8_t *ikm, size_t ikmlen, uint8_t prk[32]) {
    static const uint8_t zero[32] = {0};
    dpls_hmac_ctx h;
    if (saltlen == 0) {
        salt = zero;
        saltlen = 32;
    }
    dpls_hmac_init(&h, salt, saltlen);
    dpls_hmac_update(&h, "HPKE-v1", 7);
    dpls_hmac_update(&h, suite, suitelen);
    dpls_hmac_update(&h, label, strlen(label));
    dpls_hmac_update(&h, ikm, ikmlen);
    dpls_hmac_final(&h, prk);
}

static void labeled_expand(const uint8_t *suite, size_t suitelen, const uint8_t prk[32], const char *label, const uint8_t *info,
                           size_t infolen, uint8_t *out, size_t len) {
    uint8_t buf[256];
    size_t ll = strlen(label), n = 0;
    buf[n++] = (uint8_t)(len >> 8);
    buf[n++] = (uint8_t)len;
    memcpy(buf + n, "HPKE-v1", 7);
    n += 7;
    memcpy(buf + n, suite, suitelen);
    n += suitelen;
    memcpy(buf + n, label, ll);
    n += ll;
    if (infolen) memcpy(buf + n, info, infolen); /* infolen <= 65 here */
    n += infolen;
    dpls_hkdf_expand(prk, buf, n, out, len);
    dpls_wipe(buf, sizeof buf);
}

/* Returns 0 and the plaintext (ctlen - 16 bytes, which must be 32) in out, or -1. */
static int hpke_open(const uint8_t skR[32], const uint8_t *enc, size_t enclen, const uint8_t *info, size_t infolen, const uint8_t *ct,
                     size_t ctlen, uint8_t out[32]) {
    uint8_t dh[32], pkR[32], kemctx[64], prk[32], shared[32], ctx[65], secret[32], key[32], nonce[12];
    int rc;
    if (enclen != 32 || ctlen != 32 + DPLS_AEAD_TAG) return -1;
    if (dpls_x25519(dh, skR, enc)) return -1;
    dpls_x25519_public(pkR, skR);
    memcpy(kemctx, enc, 32);
    memcpy(kemctx + 32, pkR, 32);
    labeled_extract(SUITE_KEM, 5, NULL, 0, "eae_prk", dh, 32, prk);
    labeled_expand(SUITE_KEM, 5, prk, "shared_secret", kemctx, 64, shared, 32);
    ctx[0] = 0;
    labeled_extract(SUITE_HPKE, 10, NULL, 0, "psk_id_hash", NULL, 0, ctx + 1);
    labeled_extract(SUITE_HPKE, 10, NULL, 0, "info_hash", info, infolen, ctx + 33);
    labeled_extract(SUITE_HPKE, 10, shared, 32, "secret", NULL, 0, secret);
    labeled_expand(SUITE_HPKE, 10, secret, "key", ctx, 65, key, 32);
    labeled_expand(SUITE_HPKE, 10, secret, "base_nonce", ctx, 65, nonce, 12);
    rc = dpls_aead_open(DPLS_AEAD_AES256GCM, key, nonce, NULL, 0, ct, ctlen, out);
    dpls_wipe(dh, sizeof dh);
    dpls_wipe(prk, sizeof prk);
    dpls_wipe(shared, sizeof shared);
    dpls_wipe(secret, sizeof secret);
    dpls_wipe(key, sizeof key);
    return rc;
}

/* ================================================================ versions */

static void ver_parts(const char *v, int64_t out[3]) {
    int part = 0;
    const char *p = v;
    out[0] = out[1] = out[2] = 0;
    while (part < 3) {
        const char *end = p;
        const char *q;
        while (*end && *end != '.' && *end != '+' && *end != '-') end++;
        q = p;
        while (q < end && (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\v' || *q == '\f' || *q == '\r')) q++;
        if (q < end && *q >= '0' && *q <= '9') {
            int64_t n = 0;
            int digits = 0;
            while (q < end && *q >= '0' && *q <= '9') {
                if (digits < 15) n = n * 10 + (*q - '0');
                digits++;
                q++;
            }
            out[part] = n;
        }
        part++;
        if (!*end) break;
        p = end + 1;
    }
}

static int compare_versions(const char *a, const char *b) {
    int64_t pa[3], pb[3];
    int i;
    ver_parts(a, pa);
    ver_parts(b, pb);
    for (i = 0; i < 3; i++)
        if (pa[i] != pb[i]) return pa[i] < pb[i] ? -1 : 1;
    return 0;
}

static int compare_versions_v(const char *a, const cbv *b) {
    char buf[128];
    size_t n = b->n < sizeof buf - 1 ? b->n : sizeof buf - 1;
    memcpy(buf, b->p, n);
    buf[n] = 0;
    return compare_versions(a, buf);
}

/* ================================================================ .perm */

typedef struct {
    sign1 perm, cert;
    const cbv *p;      /* payload map */
    const cbv *issuer; /* certificate payload map */
    dpls_license_status status;
} verified;

static void verified_free(verified *v) {
    sign1_free(&v->perm);
    sign1_free(&v->cert);
    memset(v, 0, sizeof *v);
}

static dpls_status shape(err *e, const cbv *p) {
    static const char *texts[] = {"licenseId", "issuerId", "customerId", "productId", "edition", "licenseType"};
    static const char *ints[] = {"v", "issuedAt", "notBefore", "graceDays", "maxDevices"};
    static const char *lists[] = {"devices", "users", "features", "datasets", "geo", "keys"};
    const cbv *x, *na, *ver, *tab;
    size_t i;
    for (i = 0; i < 6; i++) {
        x = cb_get(p, texts[i]);
        if (!x || x->t != CB_TEXT) return fail(e, DPLS_E_FORMAT_INVALID, "permission payload: %s", texts[i]);
    }
    for (i = 0; i < 5; i++)
        if (!cb_is_int(cb_get(p, ints[i]))) return fail(e, DPLS_E_FORMAT_INVALID, "permission payload: %s", ints[i]);
    na = cb_get(p, "notAfter");
    if (!na || (na->t != CB_NULL && na->t != CB_INT)) return fail(e, DPLS_E_FORMAT_INVALID, "permission payload: notAfter");
    for (i = 0; i < 6; i++) {
        x = cb_get(p, lists[i]);
        if (!x || x->t != CB_ARRAY) return fail(e, DPLS_E_FORMAT_INVALID, "permission payload: %s", lists[i]);
    }
    ver = cb_get(p, "versions");
    tab = cb_get(p, "tables");
    if (!ver || ver->t != CB_MAP || !tab || tab->t != CB_MAP) return fail(e, DPLS_E_FORMAT_INVALID, "permission payload: versions/tables");
    x = cb_get(p, "seats");
    if (x && (!cb_is_int(x) || x->i < 1)) return fail(e, DPLS_E_FORMAT_INVALID, "permission payload: seats");
    x = cb_get(p, "usageLimit");
    if (x && (!cb_is_int(x) || x->i < 0)) return fail(e, DPLS_E_FORMAT_INVALID, "permission payload: usageLimit");
    x = cb_get(p, "devices");
    for (i = 0; i < x->n; i++) {
        const cbv *d = &x->a[i], *id = cb_get(d, "deviceId"), *kx = cb_get(d, "kxPublic");
        if (d->t != CB_MAP || !id || id->t != CB_TEXT || !kx || kx->t != CB_BYTES) return fail(e, DPLS_E_FORMAT_INVALID, "permission payload: devices[]");
    }
    x = cb_get(p, "keys");
    for (i = 0; i < x->n; i++) {
        const cbv *k = &x->a[i];
        const cbv *a = cb_get(k, "keyId"), *b = cb_get(k, "assetId"), *c = cb_get(k, "deviceId"), *d = cb_get(k, "enc"), *f = cb_get(k, "ct");
        if (k->t != CB_MAP || !a || a->t != CB_TEXT || !b || b->t != CB_TEXT || !c || c->t != CB_TEXT || !d || d->t != CB_BYTES || !f ||
            f->t != CB_BYTES)
            return fail(e, DPLS_E_FORMAT_INVALID, "permission payload: keys[]");
    }
    return DPLS_OK;
}

static dpls_status constraints(err *e, const cbv *cert, const cbv *p) {
    const cbv *c = cb_get(cert, "constraints"), *iid = cb_get(cert, "issuerId"), *x;
    if (!c || c->t != CB_MAP) return DPLS_OK;
    x = cb_get(c, "products");
    if (x && x->t == CB_ARRAY && !cb_list_has_textv(x, cb_get(p, "productId")))
        return fail(e, DPLS_E_ISSUER_UNTRUSTED, "issuer %.*s not permitted: product %.*s", TXT(iid), TXT(cb_get(p, "productId")));
    x = cb_get(c, "maxDevices");
    if (cb_is_int(x) && cb_get(p, "maxDevices")->i > x->i) return fail(e, DPLS_E_ISSUER_UNTRUSTED, "issuer %.*s not permitted: maxDevices", TXT(iid));
    x = cb_get(c, "licenseTypes");
    if (x && x->t == CB_ARRAY && !cb_list_has_textv(x, cb_get(p, "licenseType")))
        return fail(e, DPLS_E_ISSUER_UNTRUSTED, "issuer %.*s not permitted: license type %.*s", TXT(iid), TXT(cb_get(p, "licenseType")));
    x = cb_get(c, "maxValidityDays");
    if (cb_is_int(x)) {
        const cbv *na = cb_get(p, "notAfter");
        if (na->t != CB_INT) return fail(e, DPLS_E_ISSUER_UNTRUSTED, "issuer %.*s not permitted: perpetual licences", TXT(iid));
        if ((double)(na->i - cb_get(p, "notBefore")->i) / (double)DAY > (double)x->i)
            return fail(e, DPLS_E_ISSUER_UNTRUSTED, "issuer %.*s not permitted: validity", TXT(iid));
    }
    return DPLS_OK;
}

/* Everything a client must check before granting access (FR-101, SRS §12.4). data must outlive out. */
static dpls_status verify_permission(err *e, const uint8_t *data, size_t n, anchors an, const char *product_id, const char *product_version,
                                     const char *device_id, int64_t now, const revstate *rev, verified *out) {
    const cbv *cb, *p, *issuer, *iss_pk, *x, *devices, *na;
    uint8_t kid[16];
    char when[ISO_LEN];
    size_t i;
    dpls_status rc;
    memset(out, 0, sizeof *out);
    rc = parse_sign1(e, data, n, CTY_PERM, &out->perm);
    if (rc) goto bad;
    cb = cb_get(out->perm.unprot, "dpls.cert");
    if (!cb || cb->t != CB_BYTES) {
        rc = fail(e, DPLS_E_ISSUER_UNTRUSTED, "permission carries no issuer certificate");
        goto bad;
    }
    p = out->perm.pay.root;
    if (p->t != CB_MAP) {
        rc = fail(e, DPLS_E_FORMAT_INVALID, "permission is not a map");
        goto bad;
    }
    if ((rc = shape(e, p)) != DPLS_OK) goto bad;
    rc = verify_certificate(e, cb->p, cb->n, an, &rev->keys, NULL, "license", cb_get(p, "issuedAt")->i, &out->cert);
    if (rc) goto bad;
    issuer = out->cert.pay.root;
    iss_pk = cb_get(issuer, "publicKey");
    key_id(iss_pk->p, kid);
    if (out->perm.kidn != 16 || memcmp(kid, out->perm.kid, 16) != 0) {
        rc = fail(e, DPLS_E_SIGNATURE_INVALID, "kid does not match issuer certificate");
        goto bad;
    }
    if ((rc = verify_sign1(e, &out->perm, iss_pk->p)) != DPLS_OK) goto bad;
    x = cb_get(p, "v");
    if (x->i != 1) {
        rc = fail(e, DPLS_E_FORMAT_UNSUPPORTED_VERSION, "perm v%lld", (long long)x->i);
        goto bad;
    }
    if (!cb_texts_eq(cb_get(p, "issuerId"), cb_get(issuer, "issuerId"))) {
        rc = fail(e, DPLS_E_ISSUER_UNTRUSTED, "issuerId does not match certificate");
        goto bad;
    }
    if (cb_get(p, "issuedAt")->i > now + DAY) {
        rc = fail(e, DPLS_E_CLOCK_ROLLBACK, "licence issued in the future: device clock is behind");
        goto bad;
    }
    if ((rc = constraints(e, issuer, p)) != DPLS_OK) goto bad;
    if (!cb_text_eq(cb_get(p, "productId"), product_id)) {
        rc = fail(e, DPLS_E_PRODUCT_MISMATCH, "licence is for %.*s", TXT(cb_get(p, "productId")));
        goto bad;
    }
    if (product_version) {
        const cbv *v = cb_get(p, "versions"), *mn = cb_get(v, "min"), *mx = cb_get(v, "max");
        if (mn && mn->t == CB_TEXT && compare_versions_v(product_version, mn) < 0) {
            rc = fail(e, DPLS_E_VERSION_UNSUPPORTED, "requires >= %.*s", TXT(mn));
            goto bad;
        }
        if (mx && mx->t == CB_TEXT && compare_versions_v(product_version, mx) > 0) {
            rc = fail(e, DPLS_E_VERSION_UNSUPPORTED, "licensed up to %.*s", TXT(mx));
            goto bad;
        }
    }
    devices = cb_get(p, "devices");
    if (device_id) {
        int found = 0;
        for (i = 0; i < devices->n; i++) found |= cb_text_eq(cb_get(&devices->a[i], "deviceId"), device_id);
        if (!found) {
            rc = fail(e, DPLS_E_DEVICE_UNAUTHORIZED, "this device is not authorised by the licence");
            goto bad;
        }
    }
    if ((int64_t)devices->n > cb_get(p, "maxDevices")->i) {
        rc = fail(e, DPLS_E_FORMAT_INVALID, "device list exceeds maxDevices");
        goto bad;
    }
    x = cb_get(p, "licenseId");
    if (set_hasn(&rev->licenses, (const char *)x->p, x->n)) {
        rc = fail(e, DPLS_E_LICENSE_REVOKED, "licence %.*s has been revoked", TXT(x));
        goto bad;
    }
    if (device_id && set_has(&rev->devices, device_id)) {
        rc = fail(e, DPLS_E_LICENSE_REVOKED, "this device has been deactivated");
        goto bad;
    }
    x = cb_get(p, "notBefore");
    if (now < x->i) {
        iso(x->i, when);
        rc = fail(e, DPLS_E_LICENSE_NOT_YET_VALID, "valid from %s", when);
        goto bad;
    }
    out->status = DPLS_VALID;
    na = cb_get(p, "notAfter");
    if (na->t == CB_INT && now > na->i) {
        if (now > na->i + cb_get(p, "graceDays")->i * DAY) {
            iso(na->i, when);
            rc = fail(e, DPLS_E_LICENSE_EXPIRED, "expired %s", when);
            goto bad;
        }
        out->status = DPLS_GRACE;
    }
    out->p = p;
    out->issuer = issuer;
    return DPLS_OK;
bad:
    verified_free(out);
    return rc;
}

typedef struct {
    uint8_t sign_priv[32], sign_pub[32], kx_priv[32], kx_pub[32];
    char id[33];
} device;

static dpls_status unwrap_data_key(err *e, const cbv *p, const device *d, const char *dek_id, uint8_t dek[32]) {
    const cbv *keys = cb_get(p, "keys"), *lid = cb_get(p, "licenseId");
    size_t i;
    for (i = 0; i < keys->n; i++) {
        const cbv *k = &keys->a[i];
        const cbv *kid = cb_get(k, "keyId"), *aid = cb_get(k, "assetId"), *did = cb_get(k, "deviceId"), *enc = cb_get(k, "enc"), *ct = cb_get(k, "ct");
        if (cb_text_eq(kid, dek_id) && cb_text_eq(did, d->id)) {
            cbuf info = {0};
            int rc;
            cbuf_raw(&info, "dpls-perm-v1", 13); /* includes the NUL separator */
            cbuf_raw(&info, lid->p, lid->n);
            cbuf_raw(&info, "", 1);
            cbuf_raw(&info, kid->p, kid->n);
            cbuf_raw(&info, "", 1);
            cbuf_raw(&info, aid->p, aid->n);
            cbuf_raw(&info, "", 1);
            cbuf_raw(&info, did->p, did->n);
            if (info.oom) {
                cbuf_free(&info);
                return fail(e, DPLS_E_INTERNAL, "out of memory");
            }
            rc = hpke_open(d->kx_priv, enc->p, enc->n, info.p, info.n, ct->p, ct->n, dek);
            cbuf_free(&info);
            if (rc) return fail(e, DPLS_E_DECRYPTION_FAILED, "could not unwrap data key (wrong device key?)");
            return DPLS_OK;
        }
    }
    return fail(e, DPLS_E_PERMISSION_DENIED, "licence grants no key %s for this device", dek_id);
}

/* ================================================================ site licence leases (same formats as src/core/lease.ts) */

static dpls_status unwrap_lease_key(err *e, const cbv *lease, const device *d, const char *dek_id, uint8_t dek[32]) {
    const cbv *keys = cb_get(lease, "keys"), *lid = cb_get(lease, "leaseId");
    size_t i;
    for (i = 0; i < keys->n; i++) {
        const cbv *k = &keys->a[i];
        const cbv *kid = cb_get(k, "keyId"), *aid = cb_get(k, "assetId"), *enc = cb_get(k, "enc"), *ct = cb_get(k, "ct");
        if (cb_text_eq(kid, dek_id)) {
            cbuf info = {0};
            int rc;
            cbuf_raw(&info, "dpls-lease-v1", 14); /* includes the NUL separator */
            cbuf_raw(&info, lid->p, lid->n);
            cbuf_raw(&info, "", 1);
            cbuf_raw(&info, kid->p, kid->n);
            cbuf_raw(&info, "", 1);
            cbuf_raw(&info, aid->p, aid->n);
            cbuf_raw(&info, "", 1);
            cbuf_raw(&info, d->id, 32);
            if (info.oom) {
                cbuf_free(&info);
                return fail(e, DPLS_E_INTERNAL, "out of memory");
            }
            rc = hpke_open(d->kx_priv, enc->p, enc->n, info.p, info.n, ct->p, ct->n, dek);
            cbuf_free(&info);
            if (rc) return fail(e, DPLS_E_DECRYPTION_FAILED, "could not unwrap the leased key");
            return DPLS_OK;
        }
    }
    return fail(e, DPLS_E_PERMISSION_DENIED, "lease grants no key %s", dek_id);
}

/* Everything that must hold before a lease is used (verifyLease in src/core/lease.ts). data must outlive m and pv. */
static dpls_status verify_lease(err *e, const uint8_t *data, size_t n, anchors an, const char *product_id, const char *product_version,
                                const char *client_id, int64_t now, const revstate *rev, sign1 *m, verified *pv) {
    const cbv *perm, *srv, *l, *x, *keys, *p, *seats, *in_use;
    uint8_t kid[16], h[32];
    char server_id[33];
    dpls_sha256_ctx sc;
    size_t i;
    dpls_status rc;
    memset(pv, 0, sizeof *pv);
    if ((rc = parse_sign1(e, data, n, CTY_LEASE, m)) != DPLS_OK) goto bad;
    perm = cb_get(m->unprot, "dpls.perm");
    srv = cb_get(m->unprot, "dpls.server");
    if (!perm || perm->t != CB_BYTES || !srv || srv->t != CB_ARRAY || srv->n != 2 || srv->a[0].t != CB_BYTES || srv->a[0].n != 32 ||
        srv->a[1].t != CB_BYTES || srv->a[1].n != 32) {
        rc = fail(e, DPLS_E_LEASE_INVALID, "lease does not carry the server licence and keys");
        goto bad;
    }
    key_id(srv->a[0].p, kid);
    if (m->kidn != 16 || memcmp(kid, m->kid, 16) != 0) {
        rc = fail(e, DPLS_E_LEASE_INVALID, "lease kid does not match the server key");
        goto bad;
    }
    if ((rc = verify_sign1(e, m, srv->a[0].p)) != DPLS_OK) goto bad;
    l = m->pay.root;
    x = cb_get(l, "v");
    keys = cb_get(l, "keys");
    if (l->t != CB_MAP || !x || x->t != CB_INT || x->i != 1 || !cb_get(l, "leaseId") || cb_get(l, "leaseId")->t != CB_TEXT || !keys ||
        keys->t != CB_ARRAY || !cb_is_int(cb_get(l, "expiresAt")) || !cb_is_int(cb_get(l, "issuedAt"))) {
        rc = fail(e, DPLS_E_LEASE_INVALID, "malformed lease");
        goto bad;
    }
    for (i = 0; i < keys->n; i++) {
        const cbv *k = &keys->a[i], *kk = cb_get(k, "keyId"), *ka = cb_get(k, "assetId"), *ke = cb_get(k, "enc"), *kc = cb_get(k, "ct");
        if (k->t != CB_MAP || !kk || kk->t != CB_TEXT || !ka || ka->t != CB_TEXT || !ke || ke->t != CB_BYTES || !kc || kc->t != CB_BYTES) {
            rc = fail(e, DPLS_E_LEASE_INVALID, "malformed lease");
            goto bad;
        }
    }
    dpls_sha256_init(&sc);
    dpls_sha256_update(&sc, "dpls-device-v1", 14);
    dpls_sha256_update(&sc, srv->a[0].p, 32);
    dpls_sha256_update(&sc, srv->a[1].p, 32);
    dpls_sha256_final(&sc, h);
    hex(h, 16, server_id);
    if (!cb_text_eq(cb_get(l, "serverDeviceId"), server_id)) {
        rc = fail(e, DPLS_E_LEASE_INVALID, "lease server id does not match its keys");
        goto bad;
    }
    /* The server's own licence: signed by the issuer, for this product and version, and naming the server device. */
    if ((rc = verify_permission(e, perm->p, perm->n, an, product_id, product_version, server_id, now, rev, pv)) != DPLS_OK) goto bad;
    p = pv->p;
    seats = cb_get(p, "seats");
    if ((!cb_text_eq(cb_get(p, "licenseType"), "network") && !cb_text_eq(cb_get(p, "licenseType"), "concurrent")) || !cb_is_int(seats)) {
        rc = fail(e, DPLS_E_LEASE_INVALID, "a %.*s licence without a seat count cannot be shared over the network", TXT(cb_get(p, "licenseType")));
        goto bad;
    }
    if (!cb_texts_eq(cb_get(l, "licenseId"), cb_get(p, "licenseId")) || !cb_texts_eq(cb_get(l, "productId"), cb_get(p, "productId"))) {
        rc = fail(e, DPLS_E_LEASE_INVALID, "lease does not match the server licence");
        goto bad;
    }
    if (!cb_text_eq(cb_get(l, "clientDeviceId"), client_id)) {
        rc = fail(e, DPLS_E_LEASE_INVALID, "lease was issued to another workstation");
        goto bad;
    }
    if (cb_get(l, "issuedAt")->i > now + 300) {
        rc = fail(e, DPLS_E_CLOCK_ROLLBACK, "lease issued in the future: check the clocks");
        goto bad;
    }
    if (now >= cb_get(l, "expiresAt")->i) {
        rc = fail(e, DPLS_E_LEASE_INVALID, "lease has expired");
        goto bad;
    }
    in_use = cb_get(l, "seatsInUse");
    if (!cb_is_int(in_use) || in_use->i > seats->i) {
        rc = fail(e, DPLS_E_LEASE_INVALID, "server reports more seats in use than licensed");
        goto bad;
    }
    return DPLS_OK;
bad:
    verified_free(pv);
    sign1_free(m);
    return rc;
}

/* ================================================================ .rev */

/* Verifies a .rev and merges it into *next (a fresh state). *changed is 0 when it adds nothing (next is then empty). */
static dpls_status import_revocation(err *e, const uint8_t *data, size_t n, anchors an, const sset *revoked_keys, const revstate *state,
                                     int64_t now, revstate *next, int *changed) {
    sign1 m, cert;
    const cbv *cb, *r, *at, *cs, *iss_pk, *v, *seq, *lists[3];
    static const char *names[3] = {"licenses", "devices", "issuerKeyIds"};
    sset *dst[3];
    uint8_t kid[16];
    size_t i, k;
    dpls_status rc;
    rev_init(next);
    *changed = 0;
    memset(&cert, 0, sizeof cert);
    rc = parse_sign1(e, data, n, CTY_REV, &m);
    if (rc) goto out;
    cb = cb_get(m.unprot, "dpls.cert");
    if (!cb || cb->t != CB_BYTES) {
        rc = fail(e, DPLS_E_ISSUER_UNTRUSTED, "revocation list carries no certificate");
        goto out;
    }
    r = m.pay.root;
    if (r->t != CB_MAP) {
        rc = fail(e, DPLS_E_FORMAT_INVALID, "revocation list is not a map");
        goto out;
    }
    at = cb_get(r, "issuedAt");
    rc = verify_certificate(e, cb->p, cb->n, an, revoked_keys, &state->keys, "revocation", cb_is_int(at) ? at->i : now, &cert);
    if (rc) goto out;
    cs = cb_get(cert.pay.root, "constraints");
    if (cs && cs->t != CB_NULL) {
        rc = fail(e, DPLS_E_ISSUER_UNTRUSTED, "constrained issuer %.*s may not sign revocation lists", TXT(cb_get(cert.pay.root, "issuerId")));
        goto out;
    }
    iss_pk = cb_get(cert.pay.root, "publicKey");
    key_id(iss_pk->p, kid);
    if (m.kidn != 16 || memcmp(kid, m.kid, 16) != 0) {
        rc = fail(e, DPLS_E_SIGNATURE_INVALID, "kid mismatch");
        goto out;
    }
    if ((rc = verify_sign1(e, &m, iss_pk->p)) != DPLS_OK) goto out;
    v = cb_get(r, "v");
    seq = cb_get(r, "seq");
    for (k = 0; k < 3; k++) lists[k] = cb_get(r, names[k]);
    if (!cb_is_int(v) || v->i != 1 || !cb_is_int(seq) || !lists[0] || lists[0]->t != CB_ARRAY || !lists[1] || lists[1]->t != CB_ARRAY || !lists[2] ||
        lists[2]->t != CB_ARRAY) {
        rc = fail(e, DPLS_E_FORMAT_INVALID, "malformed revocation list");
        goto out;
    }
    for (k = 0; k < 3; k++)
        for (i = 0; i < lists[k]->n; i++)
            if (lists[k]->a[i].t != CB_TEXT) {
                rc = fail(e, DPLS_E_FORMAT_INVALID, "malformed revocation list");
                goto out;
            }
    next->seq = state->seq > seq->i ? state->seq : seq->i;
    dst[0] = &next->licenses;
    dst[1] = &next->devices;
    dst[2] = &next->keys;
    if (set_add_all(&next->licenses, &state->licenses) || set_add_all(&next->devices, &state->devices) || set_add_all(&next->keys, &state->keys)) {
        rc = fail(e, DPLS_E_INTERNAL, "out of memory");
        goto out;
    }
    for (k = 0; k < 3; k++)
        for (i = 0; i < lists[k]->n; i++)
            if (set_addn(dst[k], (const char *)lists[k]->a[i].p, lists[k]->a[i].n)) {
                rc = fail(e, DPLS_E_INTERNAL, "out of memory");
                goto out;
            }
    if (next->licenses.n != state->licenses.n || next->devices.n != state->devices.n || next->keys.n != state->keys.n || seq->i > state->seq)
        *changed = 1;
    else
        rev_free(next);
    rc = DPLS_OK;
out:
    if (rc) rev_free(next);
    sign1_free(&m);
    sign1_free(&cert);
    return rc;
}

static int64_t revocation_seq(const uint8_t *data, size_t n) {
    err e;
    sign1 m;
    int64_t out = -1;
    if (parse_sign1(&e, data, n, CTY_REV, &m) == DPLS_OK) {
        const cbv *seq = cb_get(m.pay.root, "seq");
        if (cb_is_int(seq)) out = seq->i;
    }
    sign1_free(&m);
    return out;
}

typedef struct {
    uint8_t *data;
    size_t n;
    int64_t seq;
} revfile;

/* State from every stored list; lists signed by a key some list revokes are dropped (fixed point). */
static dpls_status rebuild_revocations(err *e, revfile *lists, size_t count, anchors an, int64_t now, revstate *out) {
    sset revoked = {0};
    size_t i, j;
    for (i = 0; i < count; i++) lists[i].seq = revocation_seq(lists[i].data, lists[i].n);
    for (i = 1; i < count; i++) /* stable insertion sort by seq */
        for (j = i; j > 0 && lists[j - 1].seq > lists[j].seq; j--) {
            revfile t = lists[j];
            lists[j] = lists[j - 1];
            lists[j - 1] = t;
        }
    for (;;) {
        revstate state;
        rev_init(&state);
        for (i = 0; i < count; i++) {
            revstate next;
            int changed;
            err ignore;
            if (import_revocation(&ignore, lists[i].data, lists[i].n, an, &revoked, &state, now, &next, &changed) == DPLS_OK && changed) {
                rev_free(&state);
                state = next;
            }
        }
        if (set_contains_all(&revoked, &state.keys)) {
            set_free(&revoked);
            *out = state;
            return DPLS_OK;
        }
        if (set_add_all(&revoked, &state.keys)) {
            rev_free(&state);
            set_free(&revoked);
            return fail(e, DPLS_E_INTERNAL, "out of memory");
        }
        rev_free(&state);
    }
}

/* ================================================================ .edb */

typedef struct {
    int alg;
    char *key_id;
    size_t chunk;
    uint8_t np[7];
    int64_t size;
    uint8_t pt_sha[32];
    size_t pt_sha_len;
    uint8_t *aad;
    size_t aadlen;
} edb_header;

static void edb_header_free(edb_header *h) {
    free(h->key_id);
    free(h->aad);
    memset(h, 0, sizeof *h);
}

/* Reads the header and leaves f positioned at the first chunk. */
static dpls_status edb_read_header(err *e, FILE *f, edb_header *out) {
    static const uint8_t MAGIC[8] = {'D', 'P', 'L', 'S', 'E', 'D', 'B', 1};
    uint8_t pre[12];
    uint32_t n;
    cbdoc doc = {0};
    const cbv *h, *x;
    const char *why = NULL;
    dpls_status rc = DPLS_OK;
    memset(out, 0, sizeof *out);
    if (fread(pre, 1, 12, f) != 12 || memcmp(pre, MAGIC, 8) != 0) return fail(e, DPLS_E_FORMAT_INVALID, "not a DPLS .edb file");
    n = ((uint32_t)pre[8] << 24) | ((uint32_t)pre[9] << 16) | ((uint32_t)pre[10] << 8) | pre[11];
    if (n > EDB_MAX_HEADER) return fail(e, DPLS_E_FORMAT_INVALID, "header too large");
    out->aadlen = 12 + (size_t)n;
    out->aad = (uint8_t *)malloc(out->aadlen);
    if (!out->aad) return fail(e, DPLS_E_INTERNAL, "out of memory");
    memcpy(out->aad, pre, 12);
    if (fread(out->aad + 12, 1, n, f) != n) {
        rc = fail(e, DPLS_E_FORMAT_INVALID, "truncated header");
        goto done;
    }
    if (cb_decode(out->aad + 12, n, &doc, &why)) {
        rc = fail(e, DPLS_E_FORMAT_INVALID, "bad header: %s", why);
        goto done;
    }
    h = doc.root;
    if (h->t != CB_MAP) {
        rc = fail(e, DPLS_E_FORMAT_INVALID, "edb header is not a map");
        goto done;
    }
    x = cb_get(h, "v");
    if (!cb_is_int(x) || x->i != 1) {
        rc = fail(e, DPLS_E_FORMAT_UNSUPPORTED_VERSION, "edb version");
        goto done;
    }
    x = cb_get(h, "alg");
    if (!x || x->t != CB_TEXT) {
        rc = fail(e, DPLS_E_FORMAT_INVALID, "field alg");
        goto done;
    }
    if (cb_text_eq(x, "AES-256-GCM")) out->alg = DPLS_AEAD_AES256GCM;
    else if (cb_text_eq(x, "ChaCha20-Poly1305")) out->alg = DPLS_AEAD_CHACHA20POLY1305;
    else {
        rc = fail(e, DPLS_E_FORMAT_INVALID, "unknown algorithm");
        goto done;
    }
    x = cb_get(h, "chunk");
    if (!cb_is_int(x)) {
        rc = fail(e, DPLS_E_FORMAT_INVALID, "field chunk");
        goto done;
    }
    if (x->i < 1 || x->i > (int64_t)EDB_MAX_CHUNK) {
        rc = fail(e, DPLS_E_FORMAT_INVALID, "bad chunk size");
        goto done;
    }
    out->chunk = (size_t)x->i;
    x = cb_get(h, "np");
    if (!x || x->t != CB_BYTES) {
        rc = fail(e, DPLS_E_FORMAT_INVALID, "field np");
        goto done;
    }
    if (x->n != 7) {
        rc = fail(e, DPLS_E_FORMAT_INVALID, "bad nonce prefix");
        goto done;
    }
    memcpy(out->np, x->p, 7);
    x = cb_get(h, "size");
    if (!cb_is_int(x)) {
        rc = fail(e, DPLS_E_FORMAT_INVALID, "field size");
        goto done;
    }
    if (x->i < 0) {
        rc = fail(e, DPLS_E_FORMAT_INVALID, "bad size");
        goto done;
    }
    out->size = x->i;
    x = cb_get(h, "keyId");
    if (!x || x->t != CB_TEXT) {
        rc = fail(e, DPLS_E_FORMAT_INVALID, "field keyId");
        goto done;
    }
    out->key_id = cb_strdup(x);
    x = cb_get(h, "ptSha256");
    if (!x || x->t != CB_BYTES) {
        rc = fail(e, DPLS_E_FORMAT_INVALID, "field ptSha256");
        goto done;
    }
    out->pt_sha_len = x->n < 32 ? x->n : 32;
    if (x->n != 32) out->pt_sha_len = 0; /* can never match: reported as an integrity failure */
    else memcpy(out->pt_sha, x->p, 32);
    if (!out->key_id) rc = fail(e, DPLS_E_INTERNAL, "out of memory");
done:
    cb_free(&doc);
    if (rc) edb_header_free(out);
    return rc;
}

typedef struct {
    FILE *f;
    uint8_t *mem;
    size_t memlen;
} sink;

/* Decrypts and authenticates every chunk of f (positioned after the header). */
static dpls_status edb_decrypt(err *e, FILE *f, const edb_header *h, const uint8_t dek[32], sink *out) {
    int64_t chunks = h->size == 0 ? 1 : (h->size + (int64_t)h->chunk - 1) / (int64_t)h->chunk, i;
    dpls_sha256_ctx sha;
    uint8_t *block = (uint8_t *)malloc(h->chunk + DPLS_AEAD_TAG), digest[32], nonce[12];
    int64_t total = 0;
    dpls_status rc = DPLS_OK;
    if (!block) return fail(e, DPLS_E_INTERNAL, "out of memory");
    dpls_sha256_init(&sha);
    memcpy(nonce, h->np, 7);
    for (i = 0; i < chunks; i++) {
        int last = i == chunks - 1;
        size_t ptlen = last ? (size_t)(h->size - (int64_t)h->chunk * (chunks - 1)) : h->chunk;
        size_t want = ptlen + DPLS_AEAD_TAG;
        if (fread(block, 1, want, f) != want) {
            rc = fail(e, DPLS_E_INTEGRITY_FAILED, "truncated ciphertext");
            break;
        }
        nonce[7] = (uint8_t)((uint64_t)i >> 24);
        nonce[8] = (uint8_t)((uint64_t)i >> 16);
        nonce[9] = (uint8_t)((uint64_t)i >> 8);
        nonce[10] = (uint8_t)i;
        nonce[11] = (uint8_t)(last ? 1 : 0);
        if (dpls_aead_open(h->alg, dek, nonce, h->aad, h->aadlen, block, want, block) != 0) {
            rc = fail(e, DPLS_E_DECRYPTION_FAILED, "chunk %lld failed authentication (wrong key or tampered data)", (long long)i);
            break;
        }
        dpls_sha256_update(&sha, block, ptlen);
        total += (int64_t)ptlen;
        if (out->f && ptlen && fwrite(block, 1, ptlen, out->f) != ptlen) {
            rc = fail(e, DPLS_E_IO, "write failed");
            break;
        }
        if (out->mem) {
            memcpy(out->mem + out->memlen, block, ptlen);
            out->memlen += ptlen;
        }
        dpls_wipe(block, ptlen);
    }
    dpls_wipe(block, h->chunk + DPLS_AEAD_TAG);
    free(block);
    if (rc) return rc;
    if (fgetc(f) != EOF) return fail(e, DPLS_E_INTEGRITY_FAILED, "trailing data after final chunk");
    dpls_sha256_final(&sha, digest);
    if (total != h->size || h->pt_sha_len != 32 || !dpls_ct_equal(digest, h->pt_sha, 32)) return fail(e, DPLS_E_INTEGRITY_FAILED, "plaintext digest mismatch");
    return DPLS_OK;
}

/* ================================================================ client */

typedef struct {
    char *key_id;
    uint8_t dek[32];
} dek_entry;

struct dpls_client {
    char *state_dir, *product_id, *product_version, *key_protection;
    uint8_t (*anchors)[32];
    size_t n_anchors;
    int64_t clock_tolerance;
    int has_device;
    device dev;
    revstate rev;
    uint8_t *perm;
    size_t perm_len;
    int has_verified;
    verified ver;
    int64_t usage;
    dek_entry *deks;
    size_t n_deks;
    const verified *cur; /* licence of the last successful require_license: &ver, or &lease_ver in lease mode */
    /* seat leased from a site licence server (used only while no licence is installed) */
    int has_lease;
    uint8_t *lease_buf; /* the lease as received; lease_msg and lease_ver point into it */
    size_t lease_len;
    sign1 lease_msg;
    verified lease_ver; /* the server's own licence, carried in the lease */
    char *lease_server, *lease_user;
    int64_t lease_deadline_ms; /* plat_monotonic_ms() after which the lease is not used */
    err e;
};

static anchors anchors_of(const dpls_client *c) {
    anchors a;
    a.v = (const uint8_t(*)[32])c->anchors;
    a.n = c->n_anchors;
    return a;
}

const char *dpls_last_error(const dpls_client *c) { return c ? c->e.msg : "out of memory"; }

static char *state_path(dpls_client *c, const char *name) { return path_join(c->state_dir, name); }

static void wipe_deks(dpls_client *c) {
    size_t i;
    for (i = 0; i < c->n_deks; i++) {
        dpls_wipe(c->deks[i].dek, 32);
        free(c->deks[i].key_id);
    }
    free(c->deks);
    c->deks = NULL;
    c->n_deks = 0;
}

static void drop_verified(dpls_client *c) {
    if (c->has_verified) verified_free(&c->ver);
    c->has_verified = 0;
    c->cur = NULL;
}

static void lease_free(dpls_client *c) {
    if (c->has_lease) {
        sign1_free(&c->lease_msg);
        verified_free(&c->lease_ver);
        free(c->lease_buf);
    }
    free(c->lease_server);
    free(c->lease_user);
    c->lease_buf = NULL;
    c->lease_len = 0;
    c->lease_server = c->lease_user = NULL;
    c->has_lease = 0;
    c->cur = NULL;
}

void dpls_close(dpls_client *c) {
    if (!c) return;
    wipe_deks(c);
    drop_verified(c);
    lease_free(c);
    dpls_wipe(&c->dev, sizeof c->dev);
    rev_free(&c->rev);
    free(c->perm);
    free(c->state_dir);
    free(c->product_id);
    free(c->product_version);
    free(c->key_protection);
    free(c->anchors);
    dpls_wipe(c, sizeof *c);
    free(c);
}

/* ---------------------------------------------------------------- device identity (device.cbor) */

static void derive_device_id(device *d) {
    dpls_sha256_ctx c;
    uint8_t h[32];
    dpls_sha256_init(&c);
    dpls_sha256_update(&c, "dpls-device-v1", 14);
    dpls_sha256_update(&c, d->sign_pub, 32);
    dpls_sha256_update(&c, d->kx_pub, 32);
    dpls_sha256_final(&c, h);
    hex(h, 16, d->id);
}

static int get32(const cbv *m, const char *k, uint8_t out[32]) {
    const cbv *v = cb_get(m, k);
    if (!v || v->t != CB_BYTES || v->n != 32) return -1;
    memcpy(out, v->p, 32);
    return 0;
}

static dpls_status load_device(dpls_client *c, const char *path) {
    uint8_t *buf = NULL, *secret = NULL;
    size_t n = 0, sn = 0;
    cbdoc doc = {0}, sdoc = {0};
    const cbv *d, *v, *prot, *blob;
    device dev;
    uint8_t chk[32];
    dpls_status rc = DPLS_OK;
    int r = plat_read_file(path, &buf, &n, 1u << 20);
    if (r) return fail(&c->e, DPLS_E_IO, "cannot read %s", path);
    memset(&dev, 0, sizeof dev);
    if (cb_decode(buf, n, &doc, NULL) || doc.root->t != CB_MAP) {
        rc = fail(&c->e, DPLS_E_FORMAT_INVALID, "device.cbor is not a map");
        goto done;
    }
    d = doc.root;
    v = cb_get(d, "v");
    prot = cb_get(d, "protection");
    if (cb_is_int(v) && v->i == 2 && cb_text_eq(prot, "dpapi")) {
        blob = cb_get(d, "blob");
        if (!blob || blob->t != CB_BYTES || get32(d, "signPublic", dev.sign_pub) || get32(d, "kxPublic", dev.kx_pub)) {
            rc = fail(&c->e, DPLS_E_FORMAT_INVALID, "device.cbor fields");
            goto done;
        }
        r = plat_dpapi(blob->p, blob->n, 0, &secret, &sn);
        if (r == -1) {
            rc = fail(&c->e, DPLS_E_INTERNAL, "device keys are DPAPI-protected, which this platform cannot read");
            goto done;
        }
        if (r) {
            rc = fail(&c->e, DPLS_E_INTERNAL, "DPAPI unprotect failed (device keys belong to another Windows user or machine)");
            goto done;
        }
        if (cb_decode(secret, sn, &sdoc, NULL) || sdoc.root->t != CB_MAP || get32(sdoc.root, "signPrivate", dev.sign_priv) ||
            get32(sdoc.root, "kxPrivate", dev.kx_priv)) {
            rc = fail(&c->e, DPLS_E_FORMAT_INVALID, "device secret");
            goto done;
        }
    } else if (cb_is_int(v) && v->i == 3 && cb_text_eq(prot, "tpm")) {
        const cbv *kn = cb_get(d, "keyName");
        char *name = cb_strdup(kn);
        blob = cb_get(d, "blob");
        if (!name || !blob || blob->t != CB_BYTES || get32(d, "signPublic", dev.sign_pub) || get32(d, "kxPublic", dev.kx_pub)) {
            free(name);
            rc = fail(&c->e, DPLS_E_FORMAT_INVALID, "device.cbor fields");
            goto done;
        }
        r = plat_tpm(name, blob->p, blob->n, 0, &secret, &sn);
        free(name);
        if (r == -1) {
            rc = fail(&c->e, DPLS_E_INTERNAL, "device keys are sealed by a TPM, which is not available here");
            goto done;
        }
        if (r) {
            rc = fail(&c->e, DPLS_E_DEVICE_UNAUTHORIZED, "device keys are sealed by a TPM key that is not on this computer (the state folder was copied from another computer, or the key was deleted); create new device keys and activate again");
            goto done;
        }
        if (cb_decode(secret, sn, &sdoc, NULL) || sdoc.root->t != CB_MAP || get32(sdoc.root, "signPrivate", dev.sign_priv) ||
            get32(sdoc.root, "kxPrivate", dev.kx_priv)) {
            rc = fail(&c->e, DPLS_E_FORMAT_INVALID, "device secret");
            goto done;
        }
    } else if (cb_is_int(v) && v->i == 1) {
        if (get32(d, "signPrivate", dev.sign_priv) || get32(d, "signPublic", dev.sign_pub) || get32(d, "kxPrivate", dev.kx_priv) ||
            get32(d, "kxPublic", dev.kx_pub)) {
            rc = fail(&c->e, DPLS_E_FORMAT_INVALID, "device.cbor fields");
            goto done;
        }
    } else if (cb_is_int(v) && v->i == 4 && cb_text_eq(prot, "android-keystore")) {
        rc = fail(&c->e, DPLS_E_DEVICE_UNAUTHORIZED, "device keys are sealed by the Android Keystore of the Android device that created this state folder (device.cbor v4, written by the Java SDK on Android); create new device keys and activate again");
        goto done;
    } else {
        rc = fail(&c->e, DPLS_E_FORMAT_INVALID, "unsupported device key file");
        goto done;
    }
    /* The private keys must belong to the stored public keys. */
    dpls_ed25519_public(chk, dev.sign_priv);
    if (memcmp(chk, dev.sign_pub, 32) != 0) {
        rc = fail(&c->e, DPLS_E_FORMAT_INVALID, "device key file is inconsistent");
        goto done;
    }
    dpls_x25519_public(chk, dev.kx_priv);
    if (memcmp(chk, dev.kx_pub, 32) != 0) {
        rc = fail(&c->e, DPLS_E_FORMAT_INVALID, "device key file is inconsistent");
        goto done;
    }
    derive_device_id(&dev);
    c->dev = dev;
    c->has_device = 1;
done:
    cb_free(&doc);
    cb_free(&sdoc);
    if (secret) dpls_free_secret(secret, sn);
    dpls_free_secret(buf, n);
    dpls_wipe(&dev, sizeof dev);
    return rc;
}

static dpls_status save_device(dpls_client *c, const device *d, const char *path) {
    const char *prot = c->key_protection;
    cbuf out = {0};
    cbmap m;
    int r;
    memset(&m, 0, sizeof m);
    if (strcmp(prot, "auto") == 0) prot = plat_has_dpapi() ? "dpapi" : "file";
    if (strcmp(prot, "dpapi") == 0) {
        cbuf plain = {0};
        cbmap s;
        uint8_t *blob = NULL;
        size_t bn = 0;
        memset(&s, 0, sizeof s);
        cb_bytes(cb_map_key(&s, "signPrivate"), d->sign_priv, 32);
        cb_bytes(cb_map_key(&s, "kxPrivate"), d->kx_priv, 32);
        cb_map_end(&plain, &s);
        r = plain.oom ? -2 : plat_dpapi(plain.p, plain.n, 1, &blob, &bn);
        cbuf_free(&plain);
        if (r == -1) return fail(&c->e, DPLS_E_INVALID_ARGUMENT, "DPAPI key protection is only available on Windows");
        if (r) return fail(&c->e, DPLS_E_INTERNAL, "DPAPI protect failed");
        cb_int(cb_map_key(&m, "v"), 2);
        cb_text(cb_map_key(&m, "protection"), "dpapi");
        cb_bytes(cb_map_key(&m, "signPublic"), d->sign_pub, 32);
        cb_bytes(cb_map_key(&m, "kxPublic"), d->kx_pub, 32);
        cb_bytes(cb_map_key(&m, "blob"), blob, bn);
        free(blob);
    } else if (strcmp(prot, "tpm") == 0) {
        cbuf plain = {0};
        cbmap s;
        uint8_t *blob = NULL;
        size_t bn = 0;
        char name[64];
        snprintf(name, sizeof name, "dpls-device-%s", d->id);
        memset(&s, 0, sizeof s);
        cb_bytes(cb_map_key(&s, "signPrivate"), d->sign_priv, 32);
        cb_bytes(cb_map_key(&s, "kxPrivate"), d->kx_priv, 32);
        cb_map_end(&plain, &s);
        r = plain.oom ? -2 : plat_tpm(name, plain.p, plain.n, 1, &blob, &bn);
        cbuf_free(&plain);
        if (r == -1) return fail(&c->e, DPLS_E_INVALID_ARGUMENT, "TPM key protection needs Windows with a TPM");
        if (r) return fail(&c->e, DPLS_E_INTERNAL, "TPM key creation or encryption failed");
        cb_int(cb_map_key(&m, "v"), 3);
        cb_text(cb_map_key(&m, "protection"), "tpm");
        cb_bytes(cb_map_key(&m, "signPublic"), d->sign_pub, 32);
        cb_bytes(cb_map_key(&m, "kxPublic"), d->kx_pub, 32);
        cb_text(cb_map_key(&m, "keyName"), name);
        cb_bytes(cb_map_key(&m, "blob"), blob, bn);
        free(blob);
    } else if (strcmp(prot, "file") == 0) {
        cb_int(cb_map_key(&m, "v"), 1);
        cb_bytes(cb_map_key(&m, "signPrivate"), d->sign_priv, 32);
        cb_bytes(cb_map_key(&m, "signPublic"), d->sign_pub, 32);
        cb_bytes(cb_map_key(&m, "kxPrivate"), d->kx_priv, 32);
        cb_bytes(cb_map_key(&m, "kxPublic"), d->kx_pub, 32);
    } else {
        return fail(&c->e, DPLS_E_INVALID_ARGUMENT, "unknown key protection %s", prot);
    }
    cb_map_end(&out, &m);
    if (out.oom) {
        cbuf_free(&out);
        return fail(&c->e, DPLS_E_INTERNAL, "out of memory");
    }
    r = plat_write_new(path, out.p, out.n);
    cbuf_free(&out);
    if (r) {
        if (strcmp(prot, "tpm") == 0) { /* the TPM key is useless without the file */
            char name[64];
            snprintf(name, sizeof name, "dpls-device-%s", d->id);
            plat_tpm_delete(name);
        }
        return fail(&c->e, DPLS_E_IO, "cannot create %s (it may already exist)", path);
    }
    return DPLS_OK;
}

/* ---------------------------------------------------------------- clock (FR-215) */

static void clock_key(const dpls_client *c, uint8_t key[32]) {
    uint8_t prk[32];
    dpls_hkdf_extract((const uint8_t *)"dpls-clock", 10, c->dev.kx_priv, 32, prk);
    dpls_hkdf_expand(prk, (const uint8_t *)"v1", 2, key, 32);
    dpls_wipe(prk, sizeof prk);
}

static void clock_mac(const dpls_client *c, int64_t last, uint8_t mac[32]) {
    cbuf doc = {0};
    cbmap m;
    uint8_t key[32];
    memset(&m, 0, sizeof m);
    cb_int(cb_map_key(&m, "last"), last);
    cb_map_end(&doc, &m);
    clock_key(c, key);
    dpls_hmac_sha256(key, 32, doc.p, doc.n, mac);
    dpls_wipe(key, sizeof key);
    cbuf_free(&doc);
}

static dpls_status check_clock(dpls_client *c, int64_t *now_out) {
    int64_t now = plat_now(), last = 0, newest;
    char *path;
    uint8_t mac[32];
    cbuf out = {0};
    cbmap m;
    int r;
    if (now_out) *now_out = now;
    if (!c->has_device) return DPLS_OK;
    path = state_path(c, "clock.cbor");
    if (!path) return fail(&c->e, DPLS_E_INTERNAL, "out of memory");
    if (plat_exists(path)) {
        uint8_t *buf = NULL;
        size_t n = 0;
        cbdoc doc = {0};
        const cbv *l, *mc;
        int ok = 0;
        if (plat_read_file(path, &buf, &n, 1u << 16) == 0 && cb_decode(buf, n, &doc, NULL) == 0) {
            l = cb_get(doc.root, "last");
            mc = cb_get(doc.root, "mac");
            if (cb_is_int(l) && mc && mc->t == CB_BYTES && mc->n == 32) {
                clock_mac(c, l->i, mac);
                ok = dpls_ct_equal(mac, mc->p, 32);
                last = l->i;
            }
        }
        cb_free(&doc);
        free(buf);
        if (!ok) {
            free(path);
            return fail(&c->e, DPLS_E_CLOCK_ROLLBACK, "clock state has been tampered with");
        }
    }
    if (now + c->clock_tolerance < last) {
        free(path);
        return fail(&c->e, DPLS_E_CLOCK_ROLLBACK, "system clock has been moved backwards");
    }
    newest = now > last ? now : last;
    memset(&m, 0, sizeof m);
    cb_int(cb_map_key(&m, "last"), newest);
    clock_mac(c, newest, mac);
    cb_bytes(cb_map_key(&m, "mac"), mac, 32);
    cb_map_end(&out, &m);
    r = out.oom ? -1 : plat_write_atomic(path, out.p, out.n);
    cbuf_free(&out);
    free(path);
    if (r) return fail(&c->e, DPLS_E_IO, "cannot write clock.cbor");
    if (now_out) *now_out = newest;
    return DPLS_OK;
}

/* ---------------------------------------------------------------- revocations */

static dpls_status load_revocations(dpls_client *c, revstate *out) {
    revfile *lists = NULL;
    size_t count = 0, cap = 0, i;
    char *path = state_path(c, "revocations.rev"), *dir = state_path(c, "revocations.d");
    char **names = NULL;
    size_t nn = 0;
    dpls_status rc = DPLS_OK;
    if (!path || !dir) {
        rc = fail(&c->e, DPLS_E_INTERNAL, "out of memory");
        goto done;
    }
    cap = 1;
    if (plat_is_dir(dir)) plat_list_dir(dir, ".rev", &names, &nn);
    cap += nn;
    lists = (revfile *)calloc(cap, sizeof(revfile));
    if (!lists) {
        rc = fail(&c->e, DPLS_E_INTERNAL, "out of memory");
        goto done;
    }
    if (plat_read_file(path, &lists[count].data, &lists[count].n, MAX_DOC) == 0) count++;
    for (i = 0; i < nn; i++) {
        char *p = path_join(dir, names[i]);
        if (p && plat_read_file(p, &lists[count].data, &lists[count].n, MAX_DOC) == 0) count++;
        free(p);
    }
    rc = rebuild_revocations(&c->e, lists, count, anchors_of(c), plat_now(), out);
done:
    for (i = 0; i < count; i++) free(lists[i].data);
    free(lists);
    plat_free_list(names, nn);
    free(path);
    free(dir);
    return rc;
}

/* ---------------------------------------------------------------- licence verification */

static dpls_status verify_perm(dpls_client *c, const uint8_t *data, size_t n, verified *out) {
    int64_t now;
    TRY(check_clock(c, &now));
    if (!c->has_device) return fail(&c->e, DPLS_E_DEVICE_UNAUTHORIZED, "no device identity; call dpls_generate_device_keys() first");
    return verify_permission(&c->e, data, n, anchors_of(c), c->product_id, c->product_version, c->dev.id, now, &c->rev, out);
}

static int lease_usable(const dpls_client *c);
static int lease_revoked(const dpls_client *c);

/* Re-verifies the installed licence (or, with none installed, checks the lease); on success c->cur is the licence. */
static dpls_status require_license(dpls_client *c) {
    verified v;
    if (!c->perm && lease_usable(c)) {
        if (lease_revoked(c)) return fail(&c->e, DPLS_E_LICENSE_REVOKED, "the site licence or this workstation has been revoked");
        c->cur = &c->lease_ver;
        return DPLS_OK;
    }
    if (!c->perm) return fail(&c->e, DPLS_E_PERMISSION_DENIED, "no usable licence (unlicensed)");
    drop_verified(c);
    TRY(verify_perm(c, c->perm, c->perm_len, &v));
    c->ver = v;
    c->has_verified = 1;
    c->cur = &c->ver;
    return DPLS_OK;
}

/* ---------------------------------------------------------------- public API */

dpls_status dpls_open(dpls_client **out, const char *state_dir, const char *product_id, const char *product_version,
                      const uint8_t (*trust_anchors)[32], size_t n_anchors, const char *key_protection) {
    dpls_client *c;
    char *path;
    if (!out) return DPLS_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!state_dir || !product_id || (!trust_anchors && n_anchors)) return DPLS_E_INVALID_ARGUMENT;
    if (!key_protection) key_protection = "auto";
    c = (dpls_client *)calloc(1, sizeof *c);
    if (!c) return DPLS_E_INTERNAL;
    *out = c;
    rev_init(&c->rev);
    c->clock_tolerance = DAY;
    c->state_dir = xstrdup(state_dir);
    c->product_id = xstrdup(product_id);
    c->product_version = product_version ? xstrdup(product_version) : NULL;
    c->key_protection = xstrdup(key_protection);
    c->anchors = (uint8_t(*)[32])malloc(n_anchors ? n_anchors * 32 : 1);
    if (!c->state_dir || !c->product_id || (product_version && !c->product_version) || !c->key_protection || !c->anchors)
        return fail(&c->e, DPLS_E_INTERNAL, "out of memory");
    if (n_anchors) memcpy(c->anchors, trust_anchors, n_anchors * 32);
    c->n_anchors = n_anchors;
    if (strcmp(key_protection, "auto") && strcmp(key_protection, "dpapi") && strcmp(key_protection, "file") && strcmp(key_protection, "tpm"))
        return fail(&c->e, DPLS_E_INVALID_ARGUMENT, "key_protection must be auto, dpapi, tpm or file");
    if (plat_mkdirs(state_dir)) return fail(&c->e, DPLS_E_IO, "cannot create %s", state_dir);
    path = state_path(c, "device.cbor");
    if (!path) return fail(&c->e, DPLS_E_INTERNAL, "out of memory");
    if (plat_exists(path)) {
        dpls_status rc = load_device(c, path);
        if (rc) {
            free(path);
            return rc;
        }
    }
    free(path);
    TRY(load_revocations(c, &c->rev));
    TRY(check_clock(c, NULL));
    path = state_path(c, "license.perm");
    if (!path) return fail(&c->e, DPLS_E_INTERNAL, "out of memory");
    if (plat_exists(path)) {
        verified v;
        if (plat_read_file(path, &c->perm, &c->perm_len, MAX_DOC)) {
            free(path);
            return fail(&c->e, DPLS_E_IO, "cannot read license.perm");
        }
        if (verify_perm(c, c->perm, c->perm_len, &v) == DPLS_OK) {
            c->ver = v;
            c->has_verified = 1;
        }
        c->e.code = DPLS_OK;
        c->e.msg[0] = 0;
    }
    free(path);
    return DPLS_OK;
}

dpls_status dpls_generate_device_keys(dpls_client *c, char device_id[33]) {
    device d;
    char *path;
    dpls_status rc;
    if (!c) return DPLS_E_INVALID_ARGUMENT;
    if (c->has_device) {
        if (device_id) memcpy(device_id, c->dev.id, 33);
        return DPLS_OK;
    }
    memset(&d, 0, sizeof d);
    if (plat_random(d.sign_priv, 32) || plat_random(d.kx_priv, 32)) return fail(&c->e, DPLS_E_INTERNAL, "no randomness available");
    dpls_ed25519_public(d.sign_pub, d.sign_priv);
    dpls_x25519_public(d.kx_pub, d.kx_priv);
    derive_device_id(&d);
    path = state_path(c, "device.cbor");
    if (!path) return fail(&c->e, DPLS_E_INTERNAL, "out of memory");
    rc = save_device(c, &d, path);
    free(path);
    if (rc) {
        dpls_wipe(&d, sizeof d);
        return rc;
    }
    c->dev = d;
    c->has_device = 1;
    dpls_wipe(&d, sizeof d);
    TRY(check_clock(c, NULL));
    if (device_id) memcpy(device_id, c->dev.id, 33);
    return DPLS_OK;
}

dpls_status dpls_get_device_id(dpls_client *c, char device_id[33]) {
    if (!c || !device_id) return DPLS_E_INVALID_ARGUMENT;
    if (!c->has_device) return fail(&c->e, DPLS_E_DEVICE_UNAUTHORIZED, "no device identity; call dpls_generate_device_keys() first");
    memcpy(device_id, c->dev.id, 33);
    return DPLS_OK;
}

dpls_status dpls_create_activation_request(dpls_client *c, const char *customer_ref, uint8_t **out, size_t *out_len) {
    cbuf payload = {0}, signed_ = {0};
    cbmap m;
    uint8_t nonce[16], kid[16];
    if (!c || !out || !out_len) return DPLS_E_INVALID_ARGUMENT;
    *out = NULL;
    *out_len = 0;
    if (!c->has_device) return fail(&c->e, DPLS_E_DEVICE_UNAUTHORIZED, "no device identity; call dpls_generate_device_keys() first");
    if (plat_random(nonce, 16)) return fail(&c->e, DPLS_E_INTERNAL, "no randomness available");
    memset(&m, 0, sizeof m);
    cb_int(cb_map_key(&m, "v"), 1);
    cb_text(cb_map_key(&m, "deviceId"), c->dev.id);
    cb_bytes(cb_map_key(&m, "signPublic"), c->dev.sign_pub, 32);
    cb_bytes(cb_map_key(&m, "kxPublic"), c->dev.kx_pub, 32);
    cb_text(cb_map_key(&m, "productId"), c->product_id);
    cb_text(cb_map_key(&m, "productVersion"), c->product_version ? c->product_version : "");
    cb_text(cb_map_key(&m, "platform"), plat_name());
    cb_int(cb_map_key(&m, "createdAt"), plat_now());
    cb_bytes(cb_map_key(&m, "nonce"), nonce, 16);
    if (customer_ref && *customer_ref) cb_text(cb_map_key(&m, "customerRef"), customer_ref);
    cb_map_end(&payload, &m);
    key_id(c->dev.sign_pub, kid);
    if (payload.oom || make_sign1(&signed_, CTY_REQ, &payload, kid, c->dev.sign_priv)) {
        cbuf_free(&payload);
        cbuf_free(&signed_);
        return fail(&c->e, DPLS_E_INTERNAL, "out of memory");
    }
    cbuf_free(&payload);
    *out = signed_.p; /* ownership moves to the caller */
    *out_len = signed_.n;
    return DPLS_OK;
}

dpls_status dpls_activate_license(dpls_client *c, const uint8_t *perm, size_t len, dpls_license_status *status) {
    uint8_t *copy;
    verified v;
    char *path;
    int r;
    dpls_status rc;
    if (!c || !perm) return DPLS_E_INVALID_ARGUMENT;
    copy = (uint8_t *)malloc(len ? len : 1);
    if (!copy) return fail(&c->e, DPLS_E_INTERNAL, "out of memory");
    if (len) memcpy(copy, perm, len);
    rc = verify_perm(c, copy, len, &v);
    if (rc) {
        free(copy);
        return rc;
    }
    if (c->has_verified && cb_get(v.p, "issuedAt")->i < cb_get(c->ver.p, "issuedAt")->i &&
        !cb_texts_eq(cb_get(v.p, "licenseId"), cb_get(c->ver.p, "licenseId"))) {
        verified_free(&v);
        free(copy);
        return fail(&c->e, DPLS_E_FORMAT_INVALID, "refusing to replace the installed licence with an older one");
    }
    path = state_path(c, "license.perm");
    r = path ? plat_write_atomic(path, copy, len) : -1;
    free(path);
    if (r) {
        verified_free(&v);
        free(copy);
        return fail(&c->e, DPLS_E_IO, "cannot write license.perm");
    }
    drop_verified(c);
    wipe_deks(c);
    free(c->perm);
    c->perm = copy;
    c->perm_len = len;
    c->ver = v;
    c->has_verified = 1;
    if (status) *status = v.status;
    return DPLS_OK;
}

dpls_status dpls_import_revocation_list(dpls_client *c, const uint8_t *data, size_t len) {
    revstate next, rebuilt;
    sset none = {0};
    int changed, r = 0;
    char name[64], *dir, *path;
    uint8_t h[32];
    if (!c || !data) return DPLS_E_INVALID_ARGUMENT;
    TRY(import_revocation(&c->e, data, len, anchors_of(c), &none, &c->rev, plat_now(), &next, &changed));
    if (!changed) return DPLS_OK; /* adds nothing new */
    dir = state_path(c, "revocations.d");
    if (!dir || plat_mkdirs(dir)) {
        free(dir);
        rev_free(&next);
        return fail(&c->e, DPLS_E_IO, "cannot create revocations.d");
    }
    dpls_sha256(data, len, h);
    hex(h, 16, name);
    strcat(name, ".rev");
    path = path_join(dir, name);
    r = path ? plat_write_atomic(path, data, len) : -1;
    free(path);
    free(dir);
    if (!r && next.seq > c->rev.seq) {
        path = state_path(c, "revocations.rev");
        r = path ? plat_write_atomic(path, data, len) : -1;
        free(path);
    }
    rev_free(&next);
    if (r) return fail(&c->e, DPLS_E_IO, "cannot store the revocation list");
    TRY(load_revocations(c, &rebuilt));
    rev_free(&c->rev);
    c->rev = rebuilt;
    if (c->perm) {
        verified v;
        drop_verified(c);
        if (verify_perm(c, c->perm, c->perm_len, &v) == DPLS_OK) {
            c->ver = v;
            c->has_verified = 1;
        } else {
            wipe_deks(c);
        }
        c->e.code = DPLS_OK;
        c->e.msg[0] = 0;
    }
    return DPLS_OK;
}

dpls_status dpls_get_license_status(dpls_client *c, dpls_license_status *status) {
    dpls_status rc;
    if (!c || !status) return DPLS_E_INVALID_ARGUMENT;
    if (!c->perm) {
        *status = !lease_usable(c) ? DPLS_UNLICENSED : lease_revoked(c) ? DPLS_REVOKED : c->lease_ver.status;
        return DPLS_OK;
    }
    rc = require_license(c);
    if (rc == DPLS_OK) *status = c->cur->status;
    else if (rc == DPLS_E_LICENSE_EXPIRED) *status = DPLS_EXPIRED;
    else if (rc == DPLS_E_LICENSE_REVOKED) *status = DPLS_REVOKED;
    else if (rc == DPLS_E_IO || rc == DPLS_E_INTERNAL) return rc;
    else *status = DPLS_INVALID;
    return DPLS_OK;
}

void dpls_free_license_info(dpls_license_info *info) {
    size_t i;
    if (!info) return;
    free(info->license_id);
    free(info->issuer_id);
    free(info->customer_id);
    free(info->product_id);
    free(info->edition);
    free(info->license_type);
    for (i = 0; i < info->feature_count; i++) free(info->features[i]);
    free(info->features);
    memset(info, 0, sizeof *info);
}

dpls_status dpls_get_license_info(dpls_client *c, dpls_license_info *info) {
    const cbv *p, *f, *x;
    size_t i;
    if (!c || !info) return DPLS_E_INVALID_ARGUMENT;
    memset(info, 0, sizeof *info);
    TRY(require_license(c));
    p = c->cur->p;
    info->license_id = cb_strdup(cb_get(p, "licenseId"));
    info->issuer_id = cb_strdup(cb_get(p, "issuerId"));
    info->customer_id = cb_strdup(cb_get(p, "customerId"));
    info->product_id = cb_strdup(cb_get(p, "productId"));
    info->edition = cb_strdup(cb_get(p, "edition"));
    info->license_type = cb_strdup(cb_get(p, "licenseType"));
    info->issued_at = cb_get(p, "issuedAt")->i;
    info->not_before = cb_get(p, "notBefore")->i;
    x = cb_get(p, "notAfter");
    info->has_not_after = x->t == CB_INT;
    info->not_after = x->t == CB_INT ? x->i : 0;
    info->grace_days = cb_get(p, "graceDays")->i;
    info->max_devices = cb_get(p, "maxDevices")->i;
    info->device_count = (int64_t)cb_get(p, "devices")->n;
    x = cb_get(p, "seats");
    info->seats = cb_is_int(x) ? x->i : -1;
    x = cb_get(p, "usageLimit");
    info->usage_limit = cb_is_int(x) ? x->i : -1;
    info->status = c->cur->status;
    f = cb_get(p, "features");
    info->features = (char **)calloc(f->n ? f->n : 1, sizeof(char *));
    if (info->features)
        for (i = 0; i < f->n; i++)
            if (f->a[i].t == CB_TEXT) info->features[info->feature_count++] = cb_strdup(&f->a[i]);
    if (!info->license_id || !info->issuer_id || !info->customer_id || !info->product_id || !info->edition || !info->license_type || !info->features) {
        dpls_free_license_info(info);
        return fail(&c->e, DPLS_E_INTERNAL, "out of memory");
    }
    return DPLS_OK;
}

static const cbv *table_terms(const cbv *p, const char *table) {
    const cbv *tables = cb_get(p, "tables"), *t = cb_get(tables, table);
    return t ? t : cb_get(tables, "*");
}

dpls_status dpls_check_permission(dpls_client *c, const char *feature, const char *table, const char *field, int write, int *allowed) {
    const cbv *p;
    if (!c || !allowed) return DPLS_E_INVALID_ARGUMENT;
    *allowed = 0;
    TRY(require_license(c));
    p = c->cur->p;
    if (feature) {
        const cbv *features = cb_get(p, "features");
        if (!cb_list_has_text(features, feature) && !cb_list_has_text(features, "*")) return DPLS_OK;
    }
    if (table) {
        const cbv *t = table_terms(p, table), *fields;
        if (!t || t->t != CB_MAP) return DPLS_OK;
        if (write && !cb_text_eq(cb_get(t, "access"), "read-write")) return DPLS_OK;
        fields = cb_get(t, "fields");
        if (field && fields && fields->t == CB_ARRAY && !cb_list_has_text(fields, field)) return DPLS_OK;
    }
    *allowed = 1;
    return DPLS_OK;
}

dpls_status dpls_row_filter(dpls_client *c, const char *table, char **filter) {
    const cbv *t, *rf;
    if (!c || !table || !filter) return DPLS_E_INVALID_ARGUMENT;
    *filter = NULL;
    TRY(require_license(c));
    t = table_terms(c->cur->p, table);
    rf = t && t->t == CB_MAP ? cb_get(t, "rowFilter") : NULL;
    if (rf && rf->t == CB_TEXT && !(*filter = cb_strdup(rf))) return fail(&c->e, DPLS_E_INTERNAL, "out of memory");
    return DPLS_OK;
}

dpls_status dpls_consume_usage(dpls_client *c, int64_t n, int64_t *left) {
    const cbv *limit;
    if (!c || n < 0) return DPLS_E_INVALID_ARGUMENT;
    TRY(require_license(c));
    limit = cb_get(c->cur->p, "usageLimit");
    if (c->cur == &c->lease_ver && cb_is_int(limit))
        return fail(&c->e, DPLS_E_PERMISSION_DENIED, "usage is counted by the site licence server: call dpls_report_usage()");
    if (!cb_is_int(limit)) {
        c->usage += n;
        if (left) *left = -1;
        return DPLS_OK;
    }
    if (c->usage + n > limit->i) return fail(&c->e, DPLS_E_PERMISSION_DENIED, "usage limit reached");
    c->usage += n;
    if (left) *left = limit->i - c->usage;
    return DPLS_OK;
}

/* Licence check, header read and data key for an .edb; f is left after the header. */
static dpls_status open_edb(dpls_client *c, const char *path, FILE **f, edb_header *h, uint8_t dek[32]) {
    size_t i;
    dpls_status rc;
    *f = NULL;
    TRY(require_license(c));
    *f = plat_fopen(path, "rb");
    if (!*f) return fail(&c->e, DPLS_E_IO, "cannot open %s", path);
    rc = edb_read_header(&c->e, *f, h);
    if (rc) goto bad;
    for (i = 0; i < c->n_deks; i++)
        if (strcmp(c->deks[i].key_id, h->key_id) == 0) {
            memcpy(dek, c->deks[i].dek, 32);
            return DPLS_OK;
        }
    rc = c->cur == &c->lease_ver ? unwrap_lease_key(&c->e, c->lease_msg.pay.root, &c->dev, h->key_id, dek)
                                 : unwrap_data_key(&c->e, c->cur->p, &c->dev, h->key_id, dek);
    if (rc) {
        edb_header_free(h);
        goto bad;
    }
    {
        dek_entry *g = (dek_entry *)realloc(c->deks, (c->n_deks + 1) * sizeof(dek_entry));
        if (g) {
            c->deks = g;
            g[c->n_deks].key_id = xstrdup(h->key_id);
            if (g[c->n_deks].key_id) {
                memcpy(g[c->n_deks].dek, dek, 32);
                c->n_deks++;
            }
        }
    }
    return DPLS_OK;
bad:
    fclose(*f);
    *f = NULL;
    return rc;
}

dpls_status dpls_read_protected_resource(dpls_client *c, const char *edb_path, size_t max_bytes, uint8_t **out, size_t *out_len) {
    FILE *f;
    edb_header h;
    uint8_t dek[32];
    sink s;
    dpls_status rc;
    if (!c || !edb_path || !out || !out_len) return DPLS_E_INVALID_ARGUMENT;
    *out = NULL;
    *out_len = 0;
    if (max_bytes == 0) max_bytes = (size_t)256 * 1024 * 1024;
    TRY(open_edb(c, edb_path, &f, &h, dek));
    memset(&s, 0, sizeof s);
    if ((uint64_t)h.size > (uint64_t)max_bytes) {
        rc = fail(&c->e, DPLS_E_FORMAT_INVALID, "resource too large for in-memory read");
        goto done;
    }
    s.mem = (uint8_t *)malloc(h.size ? (size_t)h.size : 1);
    if (!s.mem) {
        rc = fail(&c->e, DPLS_E_INTERNAL, "out of memory");
        goto done;
    }
    rc = edb_decrypt(&c->e, f, &h, dek, &s);
    if (rc) {
        dpls_free_secret(s.mem, (size_t)h.size);
        s.mem = NULL;
    } else {
        *out = s.mem;
        *out_len = s.memlen;
    }
done:
    dpls_wipe(dek, sizeof dek);
    edb_header_free(&h);
    fclose(f);
    return rc;
}

dpls_status dpls_decrypt_to_file(dpls_client *c, const char *edb_path, const char *dest_path) {
    FILE *f, *o;
    edb_header h;
    uint8_t dek[32], rnd[6];
    char rhex[13], *tmp;
    const char *base, *p;
    size_t dl, bl;
    sink s;
    dpls_status rc;
    int ok;
    if (!c || !edb_path || !dest_path) return DPLS_E_INVALID_ARGUMENT;
    TRY(open_edb(c, edb_path, &f, &h, dek));
    /* temp file next to dest, then rename: no half-written output on failure (FR-058) */
    base = dest_path;
    for (p = dest_path; *p; p++)
        if (*p == '/' || *p == '\\') base = p + 1;
    dl = (size_t)(base - dest_path);
    bl = strlen(base);
    if (plat_random(rnd, 6)) {
        rc = fail(&c->e, DPLS_E_INTERNAL, "no randomness available");
        goto done0;
    }
    hex(rnd, 6, rhex);
    tmp = (char *)malloc(dl + bl + 32);
    if (!tmp) {
        rc = fail(&c->e, DPLS_E_INTERNAL, "out of memory");
        goto done0;
    }
    memcpy(tmp, dest_path, dl);
    snprintf(tmp + dl, bl + 32, ".%s.%s.partial", base, rhex);
    o = plat_fopen(tmp, "wb");
    if (!o) {
        rc = fail(&c->e, DPLS_E_IO, "cannot create %s", tmp);
        free(tmp);
        goto done0;
    }
    memset(&s, 0, sizeof s);
    s.f = o;
    rc = edb_decrypt(&c->e, f, &h, dek, &s);
    ok = rc == DPLS_OK && plat_fsync(o) == 0;
    ok = fclose(o) == 0 && ok;
    if (ok) ok = plat_rename_replace(tmp, dest_path) == 0;
    if (!ok) {
        plat_remove(tmp);
        if (rc == DPLS_OK) rc = fail(&c->e, DPLS_E_IO, "cannot write %s", dest_path);
    }
    free(tmp);
done0:
    dpls_wipe(dek, sizeof dek);
    edb_header_free(&h);
    fclose(f);
    return rc;
}

dpls_status dpls_asset_key(dpls_client *c, const char *asset_id, uint8_t key[32]) {
    const cbv *keys;
    size_t i;
    if (!c || !asset_id || !key) return DPLS_E_INVALID_ARGUMENT;
    TRY(require_license(c));
    if (c->cur == &c->lease_ver) {
        keys = cb_get(c->lease_msg.pay.root, "keys");
        for (i = 0; i < keys->n; i++) {
            const cbv *k = &keys->a[i];
            if (cb_text_eq(cb_get(k, "assetId"), asset_id)) {
                char *kid = cb_strdup(cb_get(k, "keyId"));
                dpls_status rc;
                if (!kid) return fail(&c->e, DPLS_E_INTERNAL, "out of memory");
                rc = unwrap_lease_key(&c->e, c->lease_msg.pay.root, &c->dev, kid, key);
                free(kid);
                return rc;
            }
        }
        return fail(&c->e, DPLS_E_PERMISSION_DENIED, "lease grants no access to asset %s", asset_id);
    }
    keys = cb_get(c->cur->p, "keys");
    for (i = 0; i < keys->n; i++) {
        const cbv *k = &keys->a[i];
        if (cb_text_eq(cb_get(k, "assetId"), asset_id) && cb_text_eq(cb_get(k, "deviceId"), c->dev.id)) {
            char *kid = cb_strdup(cb_get(k, "keyId"));
            dpls_status rc;
            if (!kid) return fail(&c->e, DPLS_E_INTERNAL, "out of memory");
            rc = unwrap_data_key(&c->e, c->cur->p, &c->dev, kid, key);
            free(kid);
            return rc;
        }
    }
    return fail(&c->e, DPLS_E_PERMISSION_DENIED, "licence grants no access to asset %s", asset_id);
}

/* ---------------------------------------------------------------- site licence server leases (FR-085/086/094) */

static int lease_usable(const dpls_client *c) {
    /* Both clocks must agree: the wall clock against the lease's expiry, and a monotonic clock started when the
     * lease arrived, so setting the system clock back cannot stretch a lease. */
    return c->has_lease && plat_now() < cb_get(c->lease_msg.pay.root, "expiresAt")->i && plat_monotonic_ms() < c->lease_deadline_ms;
}

static int lease_revoked(const dpls_client *c) {
    const cbv *l = c->lease_msg.pay.root, *lid = cb_get(c->lease_ver.p, "licenseId"), *cd = cb_get(l, "clientDeviceId"), *sd = cb_get(l, "serverDeviceId");
    uint8_t kid[16];
    char kidhex[33];
    key_id(cb_get(c->lease_ver.issuer, "publicKey")->p, kid);
    hex(kid, 16, kidhex);
    return set_hasn(&c->rev.licenses, (const char *)lid->p, lid->n) || set_hasn(&c->rev.devices, (const char *)cd->p, cd->n) ||
           set_hasn(&c->rev.devices, (const char *)sd->p, sd->n) || set_has(&c->rev.keys, kidhex);
}

dpls_status dpls_create_lease_request(dpls_client *c, const char *action, const char *user, int64_t units, uint8_t **out, size_t *out_len) {
    cbuf payload = {0}, signed_ = {0};
    cbmap m;
    uint8_t nonce[16], kid[16];
    if (!c || !action || !out || !out_len) return DPLS_E_INVALID_ARGUMENT;
    *out = NULL;
    *out_len = 0;
    if (strcmp(action, "acquire") && strcmp(action, "release") && strcmp(action, "usage"))
        return fail(&c->e, DPLS_E_INVALID_ARGUMENT, "action must be acquire, release or usage");
    if (!c->has_device) return fail(&c->e, DPLS_E_DEVICE_UNAUTHORIZED, "no device identity; call dpls_generate_device_keys() first");
    if (plat_random(nonce, 16)) return fail(&c->e, DPLS_E_INTERNAL, "no randomness available");
    memset(&m, 0, sizeof m);
    cb_int(cb_map_key(&m, "v"), 1);
    cb_text(cb_map_key(&m, "action"), action);
    cb_text(cb_map_key(&m, "deviceId"), c->dev.id);
    cb_bytes(cb_map_key(&m, "signPublic"), c->dev.sign_pub, 32);
    cb_bytes(cb_map_key(&m, "kxPublic"), c->dev.kx_pub, 32);
    cb_text(cb_map_key(&m, "productId"), c->product_id);
    cb_text(cb_map_key(&m, "productVersion"), c->product_version ? c->product_version : "");
    cb_int(cb_map_key(&m, "createdAt"), plat_now());
    cb_bytes(cb_map_key(&m, "nonce"), nonce, 16);
    if (user && *user) cb_text(cb_map_key(&m, "user"), user);
    if (units >= 0) cb_int(cb_map_key(&m, "units"), units);
    cb_map_end(&payload, &m);
    key_id(c->dev.sign_pub, kid);
    if (payload.oom || make_sign1(&signed_, CTY_LEASE_REQ, &payload, kid, c->dev.sign_priv)) {
        cbuf_free(&payload);
        cbuf_free(&signed_);
        return fail(&c->e, DPLS_E_INTERNAL, "out of memory");
    }
    cbuf_free(&payload);
    *out = signed_.p;
    *out_len = signed_.n;
    return DPLS_OK;
}

dpls_status dpls_accept_lease(dpls_client *c, const uint8_t *lease, size_t len, const char *server_url, const char *user) {
    uint8_t *copy;
    char *server = NULL, *usr = NULL;
    sign1 m;
    verified pv;
    const cbv *rev;
    int64_t now, left_ms;
    dpls_status rc;
    if (!c || !lease) return DPLS_E_INVALID_ARGUMENT;
    TRY(check_clock(c, &now));
    if (!c->has_device) return fail(&c->e, DPLS_E_DEVICE_UNAUTHORIZED, "no device identity; call dpls_generate_device_keys() first");
    copy = (uint8_t *)malloc(len ? len : 1);
    if (!copy) return fail(&c->e, DPLS_E_INTERNAL, "out of memory");
    if (len) memcpy(copy, lease, len);
    rc = verify_lease(&c->e, copy, len, anchors_of(c), c->product_id, c->product_version, c->dev.id, now, &c->rev, &m, &pv);
    if (rc) {
        free(copy);
        return rc;
    }
    /* The server forwards the newest signed revocation list: apply it here too. */
    rev = cb_get(m.unprot, "dpls.rev");
    if (rev && rev->t == CB_BYTES) rc = dpls_import_revocation_list(c, rev->p, rev->n);
    if (!rc && set_has(&c->rev.devices, c->dev.id)) rc = fail(&c->e, DPLS_E_LICENSE_REVOKED, "this device has been deactivated");
    if (!rc && ((server_url && !(server = xstrdup(server_url))) || (user && !(usr = xstrdup(user))))) rc = fail(&c->e, DPLS_E_INTERNAL, "out of memory");
    if (rc) {
        free(server);
        free(usr);
        verified_free(&pv);
        sign1_free(&m);
        free(copy);
        return rc;
    }
    wipe_deks(c);
    lease_free(c);
    c->lease_buf = copy;
    c->lease_len = len;
    c->lease_msg = m;
    c->lease_ver = pv;
    c->lease_server = server;
    c->lease_user = usr;
    left_ms = (cb_get(m.pay.root, "expiresAt")->i - now) * 1000;
    c->lease_deadline_ms = plat_monotonic_ms() + (left_ms > 0 ? left_ms : 0);
    c->has_lease = 1;
    return DPLS_OK;
}

/* Copies a JSON string value that follows "key": in text (no full JSON parser needed for the server's error replies). */
static int json_string(const char *text, const char *key, char *out, size_t outlen) {
    const char *p = strstr(text, key);
    size_t k = 0;
    if (!p) return 0;
    p += strlen(key);
    while (*p == ' ' || *p == ':') p++;
    if (*p++ != '"') return 0;
    while (*p && *p != '"' && k + 1 < outlen) {
        if (*p == '\\' && p[1]) p++;
        out[k++] = *p++;
    }
    out[k] = 0;
    return 1;
}

/* POSTs a signed lease request; *reply is the CBOR answer, or NULL when the server sent none. */
static dpls_status lease_call(dpls_client *c, const char *server, const char *action, const char *user, int64_t units, uint8_t **reply, size_t *reply_n) {
    uint8_t *req;
    size_t req_n;
    int status, r;
    char type[96], why[96];
    *reply = NULL;
    *reply_n = 0;
    TRY(dpls_create_lease_request(c, action, user, units, &req, &req_n));
    r = plat_http_post(server, "/v1/lease", "application/cbor", req, req_n, 15000, LEASE_MAX_REPLY, &status, type, sizeof type, reply, reply_n, why, sizeof why);
    free(req);
    if (r == -1) return fail(&c->e, DPLS_E_INVALID_ARGUMENT, "licence server URL must be http://host:port (leases are signed and encrypted end to end): %s", why);
    if (r == -2) return fail(&c->e, DPLS_E_IO, "licence server %s: %s", server, why);
    if (r) return fail(&c->e, DPLS_E_LEASE_INVALID, "licence server reply: %s", why);
    if (status != 200) {
        char *text = (char *)malloc(*reply_n + 1), code[64], msg[320];
        dpls_status rc = DPLS_E_LEASE_INVALID;
        int i;
        snprintf(msg, sizeof msg, "licence server answered %d", status);
        if (text) {
            memcpy(text, *reply, *reply_n);
            text[*reply_n] = 0;
            if (json_string(text, "\"code\"", code, sizeof code))
                for (i = 1; i <= (int)DPLS_E_SEATS_EXHAUSTED; i++)
                    if (strcmp(code, dpls_error_code((dpls_status)i)) == 0) rc = (dpls_status)i;
            json_string(text, "\"message\"", msg, 301);
            free(text);
        }
        free(*reply);
        *reply = NULL;
        *reply_n = 0;
        return fail(&c->e, rc, "%s", msg);
    }
    if (strncmp(type, "application/cbor", 16) != 0) {
        free(*reply);
        *reply = NULL;
        *reply_n = 0;
    }
    return DPLS_OK;
}

dpls_status dpls_acquire_lease(dpls_client *c, const char *server_url, const char *user) {
    uint8_t *reply;
    size_t n;
    dpls_status rc;
    if (!c || !server_url) return DPLS_E_INVALID_ARGUMENT;
    TRY(lease_call(c, server_url, "acquire", user, -1, &reply, &n));
    if (!reply) return fail(&c->e, DPLS_E_LEASE_INVALID, "licence server returned no lease");
    rc = dpls_accept_lease(c, reply, n, server_url, user);
    free(reply);
    return rc;
}

dpls_status dpls_renew_lease(dpls_client *c) {
    char *server, *user = NULL;
    dpls_status rc;
    if (!c) return DPLS_E_INVALID_ARGUMENT;
    if (!c->has_lease) return fail(&c->e, DPLS_E_LEASE_INVALID, "no lease to renew");
    if (!c->lease_server) return fail(&c->e, DPLS_E_INVALID_ARGUMENT, "the lease was accepted without a server URL");
    server = xstrdup(c->lease_server);
    if (!server || (c->lease_user && !(user = xstrdup(c->lease_user)))) {
        free(server);
        return fail(&c->e, DPLS_E_INTERNAL, "out of memory");
    }
    rc = dpls_acquire_lease(c, server, user);
    free(server);
    free(user);
    return rc;
}

dpls_status dpls_release_lease(dpls_client *c) {
    char *server;
    uint8_t *reply;
    size_t n;
    dpls_status rc;
    if (!c) return DPLS_E_INVALID_ARGUMENT;
    if (!c->has_lease) return DPLS_OK;
    server = c->lease_server;
    c->lease_server = NULL;
    wipe_deks(c);
    lease_free(c);
    if (!server) return DPLS_OK;
    rc = lease_call(c, server, "release", NULL, -1, &reply, &n);
    free(reply);
    free(server);
    return rc;
}

dpls_status dpls_report_usage(dpls_client *c, int64_t units, int64_t *left) {
    char *server, *user = NULL;
    uint8_t *reply;
    size_t n;
    const cbv *ur;
    dpls_status rc;
    if (!c || units < 0) return DPLS_E_INVALID_ARGUMENT;
    if (!c->has_lease) return fail(&c->e, DPLS_E_LEASE_INVALID, "acquire a lease first");
    if (!c->lease_server) return fail(&c->e, DPLS_E_INVALID_ARGUMENT, "the lease was accepted without a server URL");
    server = xstrdup(c->lease_server);
    if (!server || (c->lease_user && !(user = xstrdup(c->lease_user)))) {
        free(server);
        return fail(&c->e, DPLS_E_INTERNAL, "out of memory");
    }
    rc = lease_call(c, server, "usage", user, units, &reply, &n);
    if (!rc && !reply) rc = fail(&c->e, DPLS_E_LEASE_INVALID, "licence server returned no lease");
    if (!rc) rc = dpls_accept_lease(c, reply, n, server, user);
    free(reply);
    free(server);
    free(user);
    if (rc) return rc;
    ur = cb_get(c->lease_msg.pay.root, "usageRemaining");
    if (left) *left = cb_is_int(ur) ? ur->i : -1;
    return DPLS_OK;
}

dpls_status dpls_get_lease_info(dpls_client *c, dpls_lease_info *info) {
    const cbv *l, *x;
    size_t n;
    if (!c || !info) return DPLS_E_INVALID_ARGUMENT;
    memset(info, 0, sizeof *info);
    if (!c->has_lease) return fail(&c->e, DPLS_E_LEASE_INVALID, "no lease");
    l = c->lease_msg.pay.root;
    x = cb_get(l, "leaseId");
    n = x->n < sizeof info->lease_id - 1 ? x->n : sizeof info->lease_id - 1;
    memcpy(info->lease_id, x->p, n);
    info->expires_at = cb_get(l, "expiresAt")->i;
    x = cb_get(l, "seats");
    info->seats = cb_is_int(x) ? x->i : -1;
    info->seats_in_use = cb_get(l, "seatsInUse")->i;
    x = cb_get(l, "usageRemaining");
    info->usage_remaining = cb_is_int(x) ? x->i : -1;
    return DPLS_OK;
}

/* ================================================================ packages (.pkg / .upd), identical to src/core/pkg.ts
 *
 * File: "DPLSPKG\x01" · u32 big-endian manifest length · COSE_Sign1 manifest · the files' bytes in manifest order.
 * The install folder keeps .dpls-install.json, the same state file as the Node, Python and Java SDKs. */

#define CTY_MANIFEST "application/dpls-manifest+cbor"
#define PKG_MAX_MANIFEST (4u * 1024 * 1024)
#define PKG_MAX_FILES 10000
#define PKG_STATE ".dpls-install.json"
#define PKG_MAX_STATE (16u * 1024 * 1024)

static int ascii_lower(int ch) { return ch >= 'A' && ch <= 'Z' ? ch + 32 : ch; }

static int seg_reserved(const char *s, size_t n) {
    static const char *const three[] = {"con", "prn", "aux", "nul"};
    size_t b = 0, i;
    while (b < n && s[b] != '.') b++; /* the name before the first dot */
    if (b == 3) {
        for (i = 0; i < 4; i++)
            if (ascii_lower(s[0]) == three[i][0] && ascii_lower(s[1]) == three[i][1] && ascii_lower(s[2]) == three[i][2]) return 1;
    }
    if (b == 4 && s[3] >= '0' && s[3] <= '9') {
        if (ascii_lower(s[0]) == 'c' && ascii_lower(s[1]) == 'o' && ascii_lower(s[2]) == 'm') return 1;
        if (ascii_lower(s[0]) == 'l' && ascii_lower(s[1]) == 'p' && ascii_lower(s[2]) == 't') return 1;
    }
    return 0;
}

/* Same rule as safeRelativeName: relative, '/'-separated, at most 240 UTF-16 units, no \ : * ? " < > | or control
 * characters, no empty, '.', '..' or Windows-reserved segment, no segment ending in a dot or a space. */
static int safe_name(const char *p, size_t n) {
    size_t i, units = 0, start = 0;
    if (n == 0 || p[0] == '/') return 0;
    for (i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)p[i];
        if ((ch & 0xC0) != 0x80) units += ch >= 0xF0 ? 2 : 1;
        if (ch < 0x20 || strchr("\\:*?\"<>|", ch)) return 0;
    }
    if (units > 240) return 0;
    for (i = 0; i <= n; i++) {
        if (i < n && p[i] != '/') continue;
        {
            const char *s = p + start;
            size_t k = i - start;
            if (k == 0 || (k == 1 && s[0] == '.') || (k == 2 && s[0] == '.' && s[1] == '.') || seg_reserved(s, k) || s[k - 1] == '.' ||
                s[k - 1] == ' ')
                return 0;
        }
        start = i + 1;
    }
    return 1;
}

static char *dir_of(const char *path) {
    size_t n = strlen(path), cut = 0, i;
    char *d;
    for (i = 0; i < n; i++)
        if (path[i] == '/' || path[i] == '\\') cut = i;
    d = (char *)malloc(cut + 2);
    if (!d) return NULL;
    memcpy(d, path, cut);
    d[cut] = 0;
    if (cut == 0) strcpy(d, path[0] == '/' ? "/" : ".");
    return d;
}

static char *join_n(const char *dir, const char *name, size_t n) {
    char *t = (char *)malloc(n + 1), *p;
    if (!t) return NULL;
    memcpy(t, name, n);
    t[n] = 0;
    p = path_join(dir, t);
    free(t);
    return p;
}

typedef struct {
    uint8_t *mbuf;
    sign1 sig;
    const cbv *m;
    uint64_t offset;
} pkg_head;

static void pkg_head_free(pkg_head *h) {
    sign1_free(&h->sig);
    free(h->mbuf);
    memset(h, 0, sizeof *h);
}

static dpls_status pkg_read_head(err *e, FILE *f, pkg_head *h) {
    uint8_t head[12];
    uint32_t n;
    memset(h, 0, sizeof *h);
    if (fread(head, 1, 12, f) != 12 || memcmp(head, "DPLSPKG\x01", 8) != 0) return fail(e, DPLS_E_FORMAT_INVALID, "not a DPLS package");
    n = ((uint32_t)head[8] << 24) | ((uint32_t)head[9] << 16) | ((uint32_t)head[10] << 8) | head[11];
    if (n > PKG_MAX_MANIFEST) return fail(e, DPLS_E_FORMAT_INVALID, "manifest too large");
    if (!(h->mbuf = (uint8_t *)malloc(n ? n : 1))) return fail(e, DPLS_E_INTERNAL, "out of memory");
    if (fread(h->mbuf, 1, n, f) != n) return fail(e, DPLS_E_FORMAT_INVALID, "truncated manifest");
    TRY(parse_sign1(e, h->mbuf, n, CTY_MANIFEST, &h->sig));
    h->m = h->sig.pay.root;
    if (h->m->t != CB_MAP) return fail(e, DPLS_E_FORMAT_INVALID, "malformed manifest");
    h->offset = 12 + (uint64_t)n;
    return DPLS_OK;
}

static int opt_text(const cbv *m, const char *k) {
    const cbv *v = cb_get(m, k);
    return !v || v->t == CB_TEXT;
}

/* Issuer chain, signature and manifest shape (FR-195): no payload byte is read here. *total receives the payload size. */
static dpls_status pkg_check(dpls_client *c, const pkg_head *h, const char *sdk_version, uint64_t *total) {
    err *e = &c->e;
    const cbv *m = h->m, *cert = cb_get(h->sig.unprot, "dpls.cert"), *ia = cb_get(m, "issuedAt"), *pk, *files, *removed, *kind, *v, *msv;
    sign1 cs;
    sset seen = {0};
    uint8_t kid[16];
    dpls_status rc;
    size_t i;
    if (!cert || cert->t != CB_BYTES) return fail(e, DPLS_E_ISSUER_UNTRUSTED, "package carries no issuer certificate");
    rc = verify_certificate(e, cert->p, cert->n, anchors_of(c), &c->rev.keys, NULL, "package", cb_is_int(ia) ? ia->i : 0, &cs);
    if (rc) goto out;
    pk = cb_get(cs.pay.root, "publicKey");
    key_id(pk->p, kid);
    if (h->sig.kidn != 16 || memcmp(kid, h->sig.kid, 16) != 0) {
        rc = fail(e, DPLS_E_SIGNATURE_INVALID, "kid does not match certificate");
        goto out;
    }
    if ((rc = verify_sign1(e, &h->sig, pk->p)) != DPLS_OK) goto out;
    v = cb_get(m, "v");
    files = cb_get(m, "files");
    removed = cb_get(m, "removed");
    kind = cb_get(m, "kind");
    msv = cb_get(m, "minSdkVersion");
    if (!cb_is_int(v) || v->i != 1 || !files || files->t != CB_ARRAY || !removed || removed->t != CB_ARRAY || files->n > PKG_MAX_FILES ||
        !opt_text(m, "packageId") || !cb_get(m, "packageId") || !opt_text(m, "version") || !cb_get(m, "version") ||
        !(cb_text_eq(kind, "full") || cb_text_eq(kind, "update")) || !opt_text(m, "previousVersion") || !opt_text(m, "minSdkVersion")) {
        rc = fail(e, DPLS_E_FORMAT_INVALID, "malformed manifest");
        goto out;
    }
    if (!cb_texts_eq(cb_get(m, "issuerId"), cb_get(cs.pay.root, "issuerId"))) {
        rc = fail(e, DPLS_E_ISSUER_UNTRUSTED, "issuerId does not match certificate");
        goto out;
    }
    if (!cb_text_eq(cb_get(m, "productId"), c->product_id)) {
        rc = fail(e, DPLS_E_PRODUCT_MISMATCH, "package is for %.*s", TXT(cb_get(m, "productId")));
        goto out;
    }
    if (sdk_version && msv && compare_versions_v(sdk_version, msv) < 0) {
        rc = fail(e, DPLS_E_VERSION_UNSUPPORTED, "package needs SDK >= %.*s", TXT(msv));
        goto out;
    }
    *total = 0;
    for (i = 0; i < files->n; i++) {
        const cbv *f = &files->a[i], *name = f->t == CB_MAP ? cb_get(f, "name") : NULL, *size, *sha;
        char low[256];
        size_t k;
        if (!name || name->t != CB_TEXT || !safe_name((const char *)name->p, name->n)) {
            rc = fail(e, DPLS_E_FORMAT_INVALID, "unsafe or duplicate file name: %.*s", TXT(name));
            goto out;
        }
        for (k = 0; k < name->n && k < sizeof low; k++) low[k] = (char)ascii_lower(name->p[k]); /* safe names are <= 240 units */
        if (set_hasn(&seen, low, k) || set_addn(&seen, low, k)) {
            rc = fail(e, DPLS_E_FORMAT_INVALID, "unsafe or duplicate file name: %.*s", TXT(name));
            goto out;
        }
        size = cb_get(f, "size");
        sha = cb_get(f, "sha256");
        if (!cb_is_int(size) || size->i < 0 || !sha || sha->t != CB_BYTES || sha->n != 32) {
            rc = fail(e, DPLS_E_FORMAT_INVALID, "bad entry %.*s", TXT(name));
            goto out;
        }
        *total += (uint64_t)size->i; /* at most 10000 x 2^53: cannot wrap */
    }
    for (i = 0; i < removed->n; i++) {
        const cbv *r = &removed->a[i];
        if (r->t != CB_TEXT || !safe_name((const char *)r->p, r->n)) {
            rc = fail(e, DPLS_E_FORMAT_INVALID, "unsafe removed name: %.*s", TXT(r));
            goto out;
        }
    }
out:
    set_free(&seen);
    sign1_free(&cs);
    return rc;
}

/* Reads every payload byte after the manifest and checks it against its signed hash; with staging, also writes each
 * file there. f must be positioned just after the manifest. */
static dpls_status pkg_extract(dpls_client *c, FILE *f, const pkg_head *h, const char *path, uint64_t total, const char *staging) {
    err *e = &c->e;
    const cbv *files = cb_get(h->m, "files");
    uint64_t actual;
    uint8_t *buf;
    size_t i;
    dpls_status rc = DPLS_OK;
    if (plat_file_size(path, &actual) || actual != h->offset + total)
        return fail(e, DPLS_E_INTEGRITY_FAILED, "package size does not match its manifest (truncated or padded)");
    if (!(buf = (uint8_t *)malloc(1u << 20))) return fail(e, DPLS_E_INTERNAL, "out of memory");
    for (i = 0; i < files->n && !rc; i++) {
        const cbv *ent = &files->a[i], *name = cb_get(ent, "name");
        uint64_t left = (uint64_t)cb_get(ent, "size")->i;
        dpls_sha256_ctx hc;
        uint8_t digest[32];
        FILE *out = NULL;
        dpls_sha256_init(&hc);
        if (staging) {
            char *target = join_n(staging, (const char *)name->p, name->n), *dir = target ? dir_of(target) : NULL;
            if (!target || !dir) rc = fail(e, DPLS_E_INTERNAL, "out of memory");
            else if (plat_mkdirs(dir)) rc = fail(e, DPLS_E_IO, "cannot create %s", dir);
            else if (plat_exists(target)) rc = fail(e, DPLS_E_FORMAT_INVALID, "unsafe or duplicate file name: %.*s", TXT(name));
            else if (!(out = plat_fopen(target, "wb"))) rc = fail(e, DPLS_E_IO, "cannot write %s", target);
            free(dir);
            free(target);
        }
        while (!rc && left > 0) {
            size_t want = left < (1u << 20) ? (size_t)left : (1u << 20), got = fread(buf, 1, want, f);
            if (got == 0) {
                rc = fail(e, DPLS_E_INTEGRITY_FAILED, "unexpected end of package");
                break;
            }
            dpls_sha256_update(&hc, buf, got);
            if (out && fwrite(buf, 1, got, out) != got) rc = fail(e, DPLS_E_IO, "cannot write %.*s", TXT(name));
            left -= got;
        }
        if (out && fclose(out) != 0 && !rc) rc = fail(e, DPLS_E_IO, "cannot write %.*s", TXT(name));
        if (!rc) {
            dpls_sha256_final(&hc, digest);
            if (!dpls_ct_equal(digest, cb_get(ent, "sha256")->p, 32)) rc = fail(e, DPLS_E_INTEGRITY_FAILED, "%.*s does not match its signed hash", TXT(name));
        }
    }
    free(buf);
    if (!rc && fgetc(f) != EOF) rc = fail(e, DPLS_E_INTEGRITY_FAILED, "package size does not match its manifest (truncated or padded)");
    return rc;
}

/* ---------------------------------------------------------------- JSON (manifest summary and the state file) */

static void js_str(cbuf *b, const char *s, size_t n) {
    size_t i;
    char u[8];
    cbuf_raw(b, "\"", 1);
    for (i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch == '"' || ch == '\\') {
            u[0] = '\\';
            u[1] = (char)ch;
            cbuf_raw(b, u, 2);
        } else if (ch == '\n') cbuf_raw(b, "\\n", 2);
        else if (ch == '\r') cbuf_raw(b, "\\r", 2);
        else if (ch == '\t') cbuf_raw(b, "\\t", 2);
        else if (ch == '\b') cbuf_raw(b, "\\b", 2);
        else if (ch == '\f') cbuf_raw(b, "\\f", 2);
        else if (ch < 0x20) {
            snprintf(u, sizeof u, "\\u%04x", ch);
            cbuf_raw(b, u, 6);
        } else cbuf_raw(b, s + i, 1);
    }
    cbuf_raw(b, "\"", 1);
}

static void js_cstr(cbuf *b, const char *s) { js_str(b, s, strlen(s)); }

static void js_cbv(cbuf *b, const cbv *v) {
    if (v && v->t == CB_TEXT) js_str(b, (const char *)v->p, v->n);
    else cbuf_raw(b, "null", 4);
}

/* Parser for the state file: an object whose "version" and "packageId" are strings and whose "files" is a list of strings;
 * other members are skipped. Strings are decoded to UTF-8. */
typedef struct {
    const char *p, *end;
} jsrc;

static void j_ws(jsrc *j) {
    while (j->p < j->end && (*j->p == ' ' || *j->p == '\t' || *j->p == '\r' || *j->p == '\n')) j->p++;
}

static int j_hex4(jsrc *j, unsigned *out) {
    int i;
    *out = 0;
    if (j->end - j->p < 4) return -1;
    for (i = 0; i < 4; i++) {
        int ch = j->p[i], v = ch >= '0' && ch <= '9' ? ch - '0' : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10 : ch >= 'A' && ch <= 'F' ? ch - 'A' + 10 : -1;
        if (v < 0) return -1;
        *out = *out * 16 + (unsigned)v;
    }
    j->p += 4;
    return 0;
}

static int j_string(jsrc *j, cbuf *out) {
    if (j->p >= j->end || *j->p != '"') return -1;
    j->p++;
    while (j->p < j->end) {
        unsigned char ch = (unsigned char)*j->p++;
        unsigned cp;
        uint8_t u[4];
        if (ch == '"') return out->oom ? -1 : 0;
        if (ch < 0x20) return -1;
        if (ch != '\\') {
            cbuf_raw(out, &ch, 1);
            continue;
        }
        if (j->p >= j->end) return -1;
        ch = (unsigned char)*j->p++;
        switch (ch) {
        case '"': case '\\': case '/': cbuf_raw(out, &ch, 1); continue;
        case 'b': cbuf_raw(out, "\b", 1); continue;
        case 'f': cbuf_raw(out, "\f", 1); continue;
        case 'n': cbuf_raw(out, "\n", 1); continue;
        case 'r': cbuf_raw(out, "\r", 1); continue;
        case 't': cbuf_raw(out, "\t", 1); continue;
        case 'u': break;
        default: return -1;
        }
        if (j_hex4(j, &cp)) return -1;
        if (cp >= 0xD800 && cp < 0xDC00) {
            unsigned lo;
            if (j->end - j->p < 6 || j->p[0] != '\\' || j->p[1] != 'u') return -1;
            j->p += 2;
            if (j_hex4(j, &lo) || lo < 0xDC00 || lo > 0xDFFF) return -1;
            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
        } else if (cp >= 0xDC00 && cp <= 0xDFFF) return -1;
        if (cp < 0x80) {
            u[0] = (uint8_t)cp;
            cbuf_raw(out, u, 1);
        } else if (cp < 0x800) {
            u[0] = (uint8_t)(0xC0 | cp >> 6);
            u[1] = (uint8_t)(0x80 | (cp & 63));
            cbuf_raw(out, u, 2);
        } else if (cp < 0x10000) {
            u[0] = (uint8_t)(0xE0 | cp >> 12);
            u[1] = (uint8_t)(0x80 | (cp >> 6 & 63));
            u[2] = (uint8_t)(0x80 | (cp & 63));
            cbuf_raw(out, u, 3);
        } else {
            u[0] = (uint8_t)(0xF0 | cp >> 18);
            u[1] = (uint8_t)(0x80 | (cp >> 12 & 63));
            u[2] = (uint8_t)(0x80 | (cp >> 6 & 63));
            u[3] = (uint8_t)(0x80 | (cp & 63));
            cbuf_raw(out, u, 4);
        }
    }
    return -1;
}

static int j_skip(jsrc *j, int depth) {
    cbuf tmp = {0};
    int rc = 0;
    if (depth > 32 || j->p >= j->end) return -1;
    j_ws(j);
    if (j->p >= j->end) return -1;
    if (*j->p == '"') {
        rc = j_string(j, &tmp);
        cbuf_free(&tmp);
        return rc;
    }
    if (*j->p == '{' || *j->p == '[') {
        char close = *j->p == '{' ? '}' : ']';
        int obj = close == '}';
        j->p++;
        j_ws(j);
        if (j->p < j->end && *j->p == close) {
            j->p++;
            return 0;
        }
        for (;;) {
            j_ws(j);
            if (obj) {
                if (j_string(j, &tmp)) break;
                cbuf_free(&tmp);
                j_ws(j);
                if (j->p >= j->end || *j->p++ != ':') break;
            }
            if (j_skip(j, depth + 1)) break;
            j_ws(j);
            if (j->p < j->end && *j->p == ',') {
                j->p++;
                continue;
            }
            if (j->p < j->end && *j->p == close) {
                j->p++;
                return 0;
            }
            break;
        }
        cbuf_free(&tmp);
        return -1;
    }
    if (j->end - j->p >= 4 && (memcmp(j->p, "true", 4) == 0 || memcmp(j->p, "null", 4) == 0)) {
        j->p += 4;
        return 0;
    }
    if (j->end - j->p >= 5 && memcmp(j->p, "false", 5) == 0) {
        j->p += 5;
        return 0;
    }
    {
        const char *s = j->p;
        while (j->p < j->end && *j->p && strchr("+-0123456789.eE", *j->p)) j->p++;
        return j->p > s ? 0 : -1;
    }
}

typedef struct {
    char *version, *package_id;
    sset files;
    int has_files;
} inst_state;

static void inst_state_free(inst_state *s) {
    free(s->version);
    free(s->package_id);
    set_free(&s->files);
    memset(s, 0, sizeof *s);
}

static char *cbuf_cstr(cbuf *b) {
    char *s;
    if (b->oom) return NULL;
    s = (char *)malloc(b->n + 1);
    if (!s) return NULL;
    if (b->n) memcpy(s, b->p, b->n);
    s[b->n] = 0;
    return s;
}

/* 0 ok; -1 malformed; -2 unsafe file name; -3 out of memory */
static int parse_state(const uint8_t *text, size_t n, inst_state *s) {
    jsrc j;
    cbuf key = {0}, val = {0};
    int rc = -1;
    memset(s, 0, sizeof *s);
    j.p = (const char *)text;
    j.end = (const char *)text + n;
    j_ws(&j);
    if (j.p >= j.end || *j.p++ != '{') return -1;
    j_ws(&j);
    if (j.p < j.end && *j.p == '}') {
        j.p++;
        goto end;
    }
    for (;;) {
        key.n = 0;
        j_ws(&j);
        if (j_string(&j, &key)) goto out;
        j_ws(&j);
        if (j.p >= j.end || *j.p++ != ':') goto out;
        j_ws(&j);
        if ((key.n == 7 && memcmp(key.p, "version", 7) == 0) || (key.n == 9 && memcmp(key.p, "packageId", 9) == 0)) {
            char **dst = key.n == 7 ? &s->version : &s->package_id;
            val.n = 0;
            if (j.p >= j.end || *j.p != '"' || j_string(&j, &val)) goto out;
            free(*dst);
            if (!(*dst = cbuf_cstr(&val))) {
                rc = -3;
                goto out;
            }
        } else if (key.n == 5 && memcmp(key.p, "files", 5) == 0) {
            set_free(&s->files);
            s->has_files = 1;
            if (j.p >= j.end || *j.p++ != '[') goto out;
            j_ws(&j);
            if (j.p < j.end && *j.p == ']') j.p++;
            else
                for (;;) {
                    val.n = 0;
                    j_ws(&j);
                    if (j.p >= j.end || *j.p != '"' || j_string(&j, &val)) goto out;
                    /* the state file says what a full install moves away: a name that escapes the folder is never acted on */
                    if (!safe_name((const char *)val.p, val.n)) {
                        rc = -2;
                        goto out;
                    }
                    if (set_addn(&s->files, (const char *)val.p, val.n)) {
                        rc = -3;
                        goto out;
                    }
                    j_ws(&j);
                    if (j.p < j.end && *j.p == ',') {
                        j.p++;
                        continue;
                    }
                    if (j.p < j.end && *j.p == ']') {
                        j.p++;
                        break;
                    }
                    goto out;
                }
        } else if (j_skip(&j, 1)) goto out;
        j_ws(&j);
        if (j.p < j.end && *j.p == ',') {
            j.p++;
            continue;
        }
        if (j.p < j.end && *j.p == '}') {
            j.p++;
            break;
        }
        goto out;
    }
end:
    j_ws(&j);
    rc = j.p == j.end && s->version && s->package_id && s->has_files ? 0 : -1;
out:
    cbuf_free(&key);
    cbuf_free(&val);
    if (rc) inst_state_free(s);
    return rc;
}

static void summary_json(cbuf *b, const cbv *m) {
    const cbv *files = cb_get(m, "files");
    size_t i;
    cbuf_raw(b, "{\"packageId\":", 13);
    js_cbv(b, cb_get(m, "packageId"));
    cbuf_raw(b, ",\"kind\":", 8);
    js_cbv(b, cb_get(m, "kind"));
    cbuf_raw(b, ",\"productId\":", 13);
    js_cbv(b, cb_get(m, "productId"));
    cbuf_raw(b, ",\"version\":", 11);
    js_cbv(b, cb_get(m, "version"));
    cbuf_raw(b, ",\"files\":[", 10);
    for (i = 0; i < files->n; i++) {
        if (i) cbuf_raw(b, ",", 1);
        js_cbv(b, cb_get(&files->a[i], "name"));
    }
    cbuf_raw(b, "]}", 2);
}

static dpls_status json_out(dpls_client *c, cbuf *b, char **out) {
    if (!out) return DPLS_OK;
    if (!(*out = cbuf_cstr(b))) return fail(&c->e, DPLS_E_INTERNAL, "out of memory");
    return DPLS_OK;
}

dpls_status dpls_verify_package(dpls_client *c, const char *pkg_path, const char *sdk_version, char **manifest_json) {
    FILE *f;
    pkg_head h;
    uint64_t total = 0;
    cbuf b = {0};
    dpls_status rc;
    if (manifest_json) *manifest_json = NULL;
    if (!c || !pkg_path) return DPLS_E_INVALID_ARGUMENT;
    if (!(f = plat_fopen(pkg_path, "rb"))) return fail(&c->e, DPLS_E_IO, "cannot read %s", pkg_path);
    rc = pkg_read_head(&c->e, f, &h);
    if (!rc) rc = pkg_check(c, &h, sdk_version, &total);
    if (!rc) rc = pkg_extract(c, f, &h, pkg_path, total, NULL);
    fclose(f);
    if (!rc) {
        summary_json(&b, h.m);
        rc = json_out(c, &b, manifest_json);
    }
    cbuf_free(&b);
    pkg_head_free(&h);
    return rc;
}

typedef struct {
    char *from, *to;
} pkg_move;

dpls_status dpls_apply_update(dpls_client *c, const char *pkg_path, const char *install_dir, const char *sdk_version, char **state_json) {
    err *e;
    FILE *f = NULL;
    pkg_head h;
    inst_state cur;
    int have_cur = 0, full;
    uint64_t total = 0;
    uint8_t *text = NULL, rnd[4];
    size_t tn, i, n_moved = 0, n_placed = 0;
    char *state_file = NULL, *staging = NULL, *backup = NULL, rhex[9], name[32], when[ISO_LEN];
    const cbv *files, *removed, *pv, *kind;
    sset replace = {0}, now_files = {0};
    pkg_move *moved = NULL;
    char **placed = NULL;
    cbuf b = {0};
    dpls_status rc = DPLS_OK;
    if (state_json) *state_json = NULL;
    if (!c || !pkg_path || !install_dir) return DPLS_E_INVALID_ARGUMENT;
    e = &c->e;
    memset(&h, 0, sizeof h);
    memset(&cur, 0, sizeof cur);
    if (plat_mkdirs(install_dir)) return fail(e, DPLS_E_IO, "cannot create %s", install_dir);
    if (!(state_file = path_join(install_dir, PKG_STATE))) return fail(e, DPLS_E_INTERNAL, "out of memory");
    if (plat_exists(state_file)) {
        int r = plat_read_file(state_file, &text, &tn, PKG_MAX_STATE), p;
        if (r) {
            rc = fail(e, r == -3 ? DPLS_E_FORMAT_INVALID : DPLS_E_IO, r == -3 ? "%s is too large" : "cannot read %s", PKG_STATE);
            goto out;
        }
        p = parse_state(text, tn, &cur);
        if (p) {
            rc = fail(e, p == -3 ? DPLS_E_INTERNAL : DPLS_E_FORMAT_INVALID, p == -2 ? "%s lists an unsafe file name" : p == -3 ? "out of memory" : "%s is malformed",
                      PKG_STATE);
            goto out;
        }
        have_cur = 1;
    }
    if (!(f = plat_fopen(pkg_path, "rb"))) {
        rc = fail(e, DPLS_E_IO, "cannot read %s", pkg_path);
        goto out;
    }
    if ((rc = pkg_read_head(e, f, &h)) != DPLS_OK) goto out;
    /* cheap checks first, as the other SDKs do; the same open file is then verified, so it cannot change in between */
    pv = cb_get(h.m, "version");
    kind = cb_get(h.m, "kind");
    if (have_cur) {
        if (cb_text_eq(cb_get(h.m, "packageId"), cur.package_id)) {
            rc = fail(e, DPLS_E_FORMAT_INVALID, "this package is already installed");
            goto out;
        }
        if (!pv || pv->t != CB_TEXT || (compare_versions_v(cur.version, pv) >= 0 && !(cb_get(h.m, "allowRollback") && cb_get(h.m, "allowRollback")->t == CB_BOOL &&
                                                                                    cb_get(h.m, "allowRollback")->i))) {
            rc = fail(e, DPLS_E_VERSION_UNSUPPORTED, "refusing to replace %s with %.*s (rollback not allowed)", cur.version, TXT(pv));
            goto out;
        }
    }
    if (cb_text_eq(kind, "update") && (!have_cur || !cb_text_eq(cb_get(h.m, "previousVersion"), cur.version))) {
        rc = fail(e, DPLS_E_VERSION_UNSUPPORTED, "update applies to %.*s; installed: %s", TXT(cb_get(h.m, "previousVersion")),
                  have_cur ? cur.version : "nothing");
        goto out;
    }
    if ((rc = pkg_check(c, &h, sdk_version, &total)) != DPLS_OK) goto out;

    if (plat_random(rnd, 4)) {
        rc = fail(e, DPLS_E_INTERNAL, "no randomness");
        goto out;
    }
    hex(rnd, 4, rhex);
    snprintf(name, sizeof name, ".staging-%s", rhex);
    if (!(staging = path_join(install_dir, name))) {
        rc = fail(e, DPLS_E_INTERNAL, "out of memory");
        goto out;
    }
    if (plat_exists(staging) || plat_mkdirs(staging)) {
        free(staging);
        staging = NULL;
        rc = fail(e, DPLS_E_IO, "cannot create a staging folder in %s", install_dir);
        goto out;
    }
    if ((rc = pkg_extract(c, f, &h, pkg_path, total, staging)) != DPLS_OK) goto out;
    fclose(f);
    f = NULL;

    files = cb_get(h.m, "files");
    removed = cb_get(h.m, "removed");
    full = cb_text_eq(kind, "full");
    /* Everything replaced or removed goes to a backup folder first, including an untracked file a new one would
     * overwrite, so a failure can put the folder back exactly as it was. */
    if (full && have_cur) {
        if (set_add_all(&replace, &cur.files)) goto oom;
    } else if (!full) {
        for (i = 0; i < removed->n; i++)
            if (set_addn(&replace, (const char *)removed->a[i].p, removed->a[i].n)) goto oom;
    }
    for (i = 0; i < files->n; i++) {
        const cbv *nm = cb_get(&files->a[i], "name");
        if (set_addn(&replace, (const char *)nm->p, nm->n)) goto oom;
    }
    snprintf(name, sizeof name, ".previous-%s", rhex);
    if (!(backup = path_join(install_dir, name)) || !(moved = (pkg_move *)calloc(replace.n + 1, sizeof *moved)) ||
        !(placed = (char **)calloc(files->n + 1, sizeof *placed)))
        goto oom;
    for (i = 0; i < replace.n && !rc; i++) {
        char *p = path_join(install_dir, replace.v[i]), *bk = path_join(backup, replace.v[i]), *bd = bk ? dir_of(bk) : NULL;
        if (!p || !bk || !bd) rc = fail(e, DPLS_E_INTERNAL, "out of memory");
        else if (!plat_exists(p) || plat_is_dir(p)) {
        } else if (plat_mkdirs(bd) || plat_rename_replace(p, bk)) rc = fail(e, DPLS_E_IO, "cannot move %s aside", replace.v[i]);
        else {
            moved[n_moved].from = bk;
            moved[n_moved].to = p;
            n_moved++;
            p = bk = NULL;
        }
        free(p);
        free(bk);
        free(bd);
    }
    for (i = 0; i < files->n && !rc; i++) {
        const cbv *nm = cb_get(&files->a[i], "name");
        char *to = join_n(install_dir, (const char *)nm->p, nm->n), *from = join_n(staging, (const char *)nm->p, nm->n), *td = to ? dir_of(to) : NULL;
        if (!to || !from || !td) rc = fail(e, DPLS_E_INTERNAL, "out of memory");
        else if (plat_mkdirs(td) || plat_rename_replace(from, to)) rc = fail(e, DPLS_E_IO, "cannot install %.*s", TXT(nm));
        else {
            placed[n_placed++] = to;
            to = NULL;
        }
        free(to);
        free(from);
        free(td);
    }
    if (rc) { /* put the previous installation back */
        int restored = 1;
        while (n_placed) {
            n_placed--;
            plat_remove(placed[n_placed]);
            free(placed[n_placed]);
        }
        for (i = n_moved; i > 0; i--)
            if (plat_rename_replace(moved[i - 1].from, moved[i - 1].to)) restored = 0; /* the backup folder then stays */
        if (restored) plat_rmtree(backup);
        goto out;
    }
    plat_rmtree(backup);

    if (!full && have_cur)
        for (i = 0; i < cur.files.n; i++) {
            size_t k, gone = 0;
            for (k = 0; k < removed->n; k++)
                if (strlen(cur.files.v[i]) == removed->a[k].n && memcmp(cur.files.v[i], removed->a[k].p, removed->a[k].n) == 0) gone = 1;
            if (!gone && set_addn(&now_files, cur.files.v[i], strlen(cur.files.v[i]))) goto oom;
        }
    for (i = 0; i < files->n; i++) {
        const cbv *nm = cb_get(&files->a[i], "name");
        if (set_addn(&now_files, (const char *)nm->p, nm->n)) goto oom;
    }
    iso(plat_now(), when);
    if (strlen(when) == 20) memcpy(when + 19, ".000Z", 6); /* the shape of JavaScript's toISOString */
    cbuf_raw(&b, "{\n  \"productId\": ", 17);
    js_cbv(&b, cb_get(h.m, "productId"));
    cbuf_raw(&b, ",\n  \"version\": ", 15);
    js_cbv(&b, pv);
    cbuf_raw(&b, ",\n  \"packageId\": ", 17);
    js_cbv(&b, cb_get(h.m, "packageId"));
    cbuf_raw(&b, ",\n  \"files\": [", 14);
    for (i = 0; i < now_files.n; i++) {
        cbuf_raw(&b, i ? ",\n    " : "\n    ", i ? 6 : 5);
        js_cstr(&b, now_files.v[i]);
    }
    if (now_files.n) cbuf_raw(&b, "\n  ", 3);
    cbuf_raw(&b, "],\n  \"installedAt\": ", 20);
    js_cstr(&b, when);
    cbuf_raw(&b, "\n}", 2);
    if (b.oom) goto oom;
    if (plat_write_atomic(state_file, b.p, b.n)) {
        rc = fail(e, DPLS_E_IO, "the files are installed but %s could not be written", PKG_STATE);
        goto out;
    }
    rc = json_out(c, &b, state_json);
    goto out;
oom:
    rc = fail(e, DPLS_E_INTERNAL, "out of memory");
out:
    if (f) fclose(f);
    if (staging) plat_rmtree(staging);
    for (i = 0; moved && i < n_moved; i++) {
        free(moved[i].from);
        free(moved[i].to);
    }
    for (i = 0; placed && i < n_placed; i++) free(placed[i]);
    free(moved);
    free(placed);
    free(backup);
    free(staging);
    free(state_file);
    free(text);
    cbuf_free(&b);
    set_free(&replace);
    set_free(&now_files);
    inst_state_free(&cur);
    pkg_head_free(&h);
    return rc;
}

/* ================================================================ SQLCipher products (optional) */

#ifdef DPLS_WITH_SQLITE
#include "sqlite_ro.h"

/* Same settings as the Node SDK; read-only enforcement and temp files: see sqlite_ro.h. */
dpls_status dpls_open_protected_sqlite(dpls_client *c, const char *db_path, const char *asset_id, sqlite3 **out) {
    uint8_t key[32];
    char msg[256];
    uint64_t size;
    dpls_status rc;
    int r;
    if (!c || !db_path || !asset_id || !out) return DPLS_E_INVALID_ARGUMENT;
    *out = NULL;
    if (plat_file_size(db_path, &size) != 0) return fail(&c->e, DPLS_E_IO, "no database at %s", db_path);
    if ((rc = dpls_asset_key(c, asset_id, key)) != DPLS_OK) return rc;
    r = dpls_sqlite_open_ro(db_path, key, out, msg, sizeof msg);
    dpls_wipe(key, sizeof key);
    switch (r) {
    case DPLS_SQLITE_OK:
        return DPLS_OK;
    case DPLS_SQLITE_IO:
        return fail(&c->e, DPLS_E_IO, "cannot open %s: %s", db_path, msg);
    case DPLS_SQLITE_DECRYPT:
        return fail(&c->e, DPLS_E_DECRYPTION_FAILED, "cannot open encrypted database %s: %s", db_path, msg);
    default:
        return fail(&c->e, DPLS_E_INTERNAL, "%s", msg);
    }
}
#endif
