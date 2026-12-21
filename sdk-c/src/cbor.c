#include "cbor.h"

#include <stdlib.h>
#include <string.h>

#define MAX_SAFE ((((uint64_t)1) << 53) - 1)
#define MAX_DEPTH 32
#define MAX_ITEMS 1000000

typedef struct {
    const uint8_t *b;
    size_t n, pos;
    size_t items;
    cbv *arena;
    size_t used;
    const char *why;
} dec_st;

static int fail(dec_st *s, const char *why) {
    if (!s->why) s->why = why;
    return -1;
}

static int read_len(dec_st *s, int info, uint64_t *out) {
    uint64_t n = 0;
    int k, i;
    if (info < 24) {
        *out = (uint64_t)info;
        return 0;
    }
    if (info == 24) k = 1;
    else if (info == 25) k = 2;
    else if (info == 26) k = 4;
    else if (info == 27) k = 8;
    else return fail(s, "CBOR: indefinite/reserved length not supported");
    if (s->n - s->pos < (size_t)k) return fail(s, "CBOR: truncated");
    for (i = 0; i < k; i++) n = (n << 8) | s->b[s->pos + (size_t)i];
    s->pos += (size_t)k;
    if (k == 8 && n > MAX_SAFE) return fail(s, "CBOR: integer exceeds safe range");
    if ((k == 1 && n < 24) || (k == 2 && n < 0x100) || (k == 4 && n < 0x10000) || (k == 8 && n < 0x100000000ULL))
        return fail(s, "CBOR: non-shortest length");
    *out = n;
    return 0;
}

static int utf8_ok(const uint8_t *p, size_t n) {
    size_t i = 0;
    while (i < n) {
        uint8_t c = p[i];
        size_t k;
        uint32_t cp;
        if (c < 0x80) { i++; continue; }
        if (c >= 0xc2 && c <= 0xdf) { k = 1; cp = c & 0x1fu; }
        else if (c >= 0xe0 && c <= 0xef) { k = 2; cp = c & 0x0fu; }
        else if (c >= 0xf0 && c <= 0xf4) { k = 3; cp = c & 0x07u; }
        else return 0;
        if (n - i - 1 < k) return 0;
        {
            size_t j;
            for (j = 1; j <= k; j++) {
                if ((p[i + j] & 0xc0) != 0x80) return 0;
                cp = (cp << 6) | (p[i + j] & 0x3fu);
            }
        }
        if ((k == 2 && cp < 0x800) || (k == 3 && cp < 0x10000) || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return 0;
        i += k + 1;
    }
    return 1;
}

static int bytes_cmp(const uint8_t *a, size_t an, const uint8_t *b, size_t bn) {
    size_t n = an < bn ? an : bn;
    int c = n ? memcmp(a, b, n) : 0;
    if (c) return c;
    return an < bn ? -1 : an > bn ? 1 : 0;
}

/* out == NULL: validating/counting pass; otherwise the building pass. */
static int dec(dec_st *s, int depth, cbv *out) {
    int ib, major, info;
    uint64_t n;
    if (depth > MAX_DEPTH) return fail(s, "CBOR: nesting too deep");
    if (++s->items > MAX_ITEMS) return fail(s, "CBOR: too many items");
    if (s->pos >= s->n) return fail(s, "CBOR: truncated");
    ib = s->b[s->pos++];
    major = ib >> 5;
    info = ib & 0x1f;
    switch (major) {
        case 0:
        case 1:
            if (read_len(s, info, &n)) return -1;
            if (n > MAX_SAFE) return fail(s, "CBOR: integer exceeds safe range");
            if (out) {
                out->t = CB_INT;
                out->i = major == 0 ? (int64_t)n : -1 - (int64_t)n;
            }
            return 0;
        case 2:
        case 3:
            if (read_len(s, info, &n)) return -1;
            if (n > s->n - s->pos) return fail(s, "CBOR: truncated string");
            if (major == 3 && !utf8_ok(s->b + s->pos, (size_t)n)) return fail(s, "CBOR: invalid UTF-8");
            if (out) {
                out->t = major == 2 ? CB_BYTES : CB_TEXT;
                out->p = s->b + s->pos;
                out->n = (size_t)n;
            }
            s->pos += (size_t)n;
            return 0;
        case 4: {
            cbv *kids = NULL;
            uint64_t i;
            if (read_len(s, info, &n)) return -1;
            if (n > s->n - s->pos) return fail(s, "CBOR: array length exceeds input");
            if (out) {
                kids = s->arena + s->used;
                s->used += (size_t)n;
                out->t = CB_ARRAY;
                out->n = (size_t)n;
                out->a = kids;
            }
            for (i = 0; i < n; i++)
                if (dec(s, depth + 1, kids ? kids + i : NULL)) return -1;
            return 0;
        }
        case 5: {
            cbv *kids = NULL;
            uint64_t i;
            size_t prev_start = 0, prev_end = 0;
            if (read_len(s, info, &n)) return -1;
            if (n > (s->n - s->pos) / 2) return fail(s, "CBOR: map length exceeds input");
            if (out) {
                kids = s->arena + s->used;
                s->used += (size_t)(2 * n);
                out->t = CB_MAP;
                out->n = (size_t)n;
                out->a = kids;
            }
            for (i = 0; i < n; i++) {
                size_t start = s->pos;
                int kt;
                if (s->pos >= s->n) return fail(s, "CBOR: truncated");
                kt = s->b[s->pos] >> 5;
                if (kt != 0 && kt != 1 && kt != 3) return fail(s, "CBOR: unsupported map key type");
                if (dec(s, depth + 1, kids ? kids + 2 * i : NULL)) return -1;
                if (i > 0 && bytes_cmp(s->b + prev_start, prev_end - prev_start, s->b + start, s->pos - start) >= 0)
                    return fail(s, "CBOR: map keys not in canonical order");
                prev_start = start;
                prev_end = s->pos;
                if (dec(s, depth + 1, kids ? kids + 2 * i + 1 : NULL)) return -1;
            }
            return 0;
        }
        case 7:
            if (info == 20 || info == 21) {
                if (out) {
                    out->t = CB_BOOL;
                    out->i = info == 21;
                }
                return 0;
            }
            if (info == 22) {
                if (out) out->t = CB_NULL;
                return 0;
            }
            return fail(s, "CBOR: unsupported simple/float value");
        default:
            return fail(s, "CBOR: tags not supported");
    }
}

int cb_decode(const uint8_t *buf, size_t n, cbdoc *doc, const char **why) {
    dec_st s;
    memset(&s, 0, sizeof s);
    doc->root = doc->arena = NULL;
    s.b = buf;
    s.n = n;
    if (dec(&s, 0, NULL)) goto bad;
    if (s.pos != n) {
        fail(&s, "CBOR: trailing bytes");
        goto bad;
    }
    s.arena = (cbv *)calloc(s.items, sizeof(cbv));
    if (!s.arena) {
        fail(&s, "out of memory");
        goto bad;
    }
    s.pos = 0;
    s.items = 0;
    s.used = 1;
    if (dec(&s, 0, s.arena)) { /* cannot happen after a successful first pass */
        free(s.arena);
        goto bad;
    }
    doc->arena = doc->root = s.arena;
    return 0;
bad:
    if (why) *why = s.why;
    return -1;
}

void cb_free(cbdoc *doc) {
    free(doc->arena);
    doc->arena = doc->root = NULL;
}

const cbv *cb_get(const cbv *map, const char *key) {
    size_t i, kl = strlen(key);
    if (!map || map->t != CB_MAP) return NULL;
    for (i = 0; i < map->n; i++) {
        const cbv *k = &map->a[2 * i];
        if (k->t == CB_TEXT && k->n == kl && memcmp(k->p, key, kl) == 0) return &map->a[2 * i + 1];
    }
    return NULL;
}

const cbv *cb_geti(const cbv *map, int64_t key) {
    size_t i;
    if (!map || map->t != CB_MAP) return NULL;
    for (i = 0; i < map->n; i++)
        if (map->a[2 * i].t == CB_INT && map->a[2 * i].i == key) return &map->a[2 * i + 1];
    return NULL;
}

int cb_has(const cbv *map, const char *key) { return cb_get(map, key) != NULL; }

int cb_text_eq(const cbv *v, const char *s) {
    size_t n = strlen(s);
    return v && v->t == CB_TEXT && v->n == n && memcmp(v->p, s, n) == 0;
}

int cb_texts_eq(const cbv *a, const cbv *b) {
    return a && b && a->t == CB_TEXT && b->t == CB_TEXT && a->n == b->n && (a->n == 0 || memcmp(a->p, b->p, a->n) == 0);
}

int cb_list_has_text(const cbv *list, const char *s) {
    size_t i;
    if (!list || list->t != CB_ARRAY) return 0;
    for (i = 0; i < list->n; i++)
        if (cb_text_eq(&list->a[i], s)) return 1;
    return 0;
}

int cb_list_has_textv(const cbv *list, const cbv *s) {
    size_t i;
    if (!list || list->t != CB_ARRAY) return 0;
    for (i = 0; i < list->n; i++)
        if (cb_texts_eq(&list->a[i], s)) return 1;
    return 0;
}

int cb_is_int(const cbv *v) { return v && v->t == CB_INT; }

char *cb_strdup(const cbv *v) {
    char *s;
    if (!v || v->t != CB_TEXT) return NULL;
    s = (char *)malloc(v->n + 1);
    if (!s) return NULL;
    if (v->n) memcpy(s, v->p, v->n);
    s[v->n] = 0;
    return s;
}

/* ---------------------------------------------------------------- encoder */

void cbuf_free(cbuf *b) {
    if (b->p) {
        memset(b->p, 0, b->cap); /* buffers may hold key material */
        free(b->p);
    }
    b->p = NULL;
    b->n = b->cap = 0;
}

void cbuf_raw(cbuf *b, const void *data, size_t n) {
    if (b->oom || n == 0) return;
    if (b->n + n > b->cap) {
        size_t cap = b->cap ? b->cap : 64;
        uint8_t *p;
        while (cap < b->n + n) cap *= 2;
        p = (uint8_t *)malloc(cap);
        if (!p) {
            b->oom = 1;
            return;
        }
        if (b->p) {
            memcpy(p, b->p, b->n);
            memset(b->p, 0, b->cap);
            free(b->p);
        }
        b->p = p;
        b->cap = cap;
    }
    memcpy(b->p + b->n, data, n);
    b->n += n;
}

void cb_head(cbuf *b, int major, uint64_t n) {
    uint8_t h[9];
    size_t k, i;
    uint8_t m = (uint8_t)(major << 5);
    if (n < 24) { h[0] = (uint8_t)(m | n); k = 0; }
    else if (n < 0x100) { h[0] = (uint8_t)(m | 24); k = 1; }
    else if (n < 0x10000) { h[0] = (uint8_t)(m | 25); k = 2; }
    else if (n < 0x100000000ULL) { h[0] = (uint8_t)(m | 26); k = 4; }
    else { h[0] = (uint8_t)(m | 27); k = 8; }
    for (i = 0; i < k; i++) h[1 + i] = (uint8_t)(n >> (8 * (k - 1 - i)));
    cbuf_raw(b, h, k + 1);
}

void cb_int(cbuf *b, int64_t v) {
    if (v >= 0) cb_head(b, 0, (uint64_t)v);
    else cb_head(b, 1, (uint64_t)(-1 - v));
}

void cb_bytes(cbuf *b, const void *data, size_t n) {
    cb_head(b, 2, n);
    cbuf_raw(b, data, n);
}

void cb_textn(cbuf *b, const char *s, size_t n) {
    cb_head(b, 3, n);
    cbuf_raw(b, s, n);
}

void cb_text(cbuf *b, const char *s) { cb_textn(b, s, strlen(s)); }

static cbuf *map_new(cbmap *m) {
    if (m->n >= CB_MAP_MAX) {
        m->err = 1;
        return NULL;
    }
    memset(&m->e[m->n], 0, sizeof(cbuf));
    return &m->e[m->n];
}

cbuf *cb_map_key(cbmap *m, const char *key) {
    cbuf *b = map_new(m);
    static cbuf sink;
    if (!b) return &sink;
    cb_text(b, key);
    m->klen[m->n++] = b->n;
    return b;
}

cbuf *cb_map_keyi(cbmap *m, int64_t key) {
    cbuf *b = map_new(m);
    static cbuf sink;
    if (!b) return &sink;
    cb_int(b, key);
    m->klen[m->n++] = b->n;
    return b;
}

void cb_map_end(cbuf *out, cbmap *m) {
    int i, j;
    /* insertion sort by encoded key bytes (few entries) */
    for (i = 1; i < m->n; i++) {
        for (j = i; j > 0; j--) {
            if (bytes_cmp(m->e[j - 1].p, m->klen[j - 1], m->e[j].p, m->klen[j]) <= 0) break;
            {
                cbuf t = m->e[j];
                size_t k = m->klen[j];
                m->e[j] = m->e[j - 1];
                m->klen[j] = m->klen[j - 1];
                m->e[j - 1] = t;
                m->klen[j - 1] = k;
            }
        }
    }
    for (i = 0; i < m->n; i++) if (m->e[i].oom) m->err = 1;
    if (m->err) out->oom = 1;
    cb_head(out, 5, (uint64_t)m->n);
    for (i = 0; i < m->n; i++) {
        cbuf_raw(out, m->e[i].p, m->e[i].n);
        cbuf_free(&m->e[i]);
    }
    m->n = 0;
}
