/* Deterministic CBOR (RFC 8949 §4.2.1), byte-for-byte compatible with src/core/cbor.ts.
 *
 * The decoder accepts only what the DPLS encoders produce: integers within
 * +/-(2^53 - 1), byte and text strings (valid UTF-8), arrays, maps with text or
 * integer keys in canonical order, booleans and null. It rejects floats, tags,
 * indefinite lengths, non-shortest lengths, duplicate or unsorted keys, more
 * than 32 levels of nesting, more than 1,000,000 items and trailing bytes.
 * Decoded strings point into the input buffer, which must outlive the document.
 */
#ifndef DPLS_CBOR_H
#define DPLS_CBOR_H

#include <stddef.h>
#include <stdint.h>

enum { CB_INT = 1, CB_BYTES, CB_TEXT, CB_ARRAY, CB_MAP, CB_BOOL, CB_NULL };

typedef struct cbv {
    int t;
    int64_t i;          /* CB_INT value, CB_BOOL 0/1 */
    const uint8_t *p;   /* CB_BYTES / CB_TEXT data (text is not NUL-terminated) */
    size_t n;           /* byte length; CB_ARRAY item count; CB_MAP pair count */
    struct cbv *a;      /* CB_ARRAY: n items; CB_MAP: 2n entries key, value, key, value ... */
} cbv;

typedef struct { cbv *root; cbv *arena; } cbdoc;

/* Returns 0, or -1 with a static reason in *why. */
int cb_decode(const uint8_t *buf, size_t n, cbdoc *doc, const char **why);
void cb_free(cbdoc *doc);

const cbv *cb_get(const cbv *map, const char *key);     /* text key */
const cbv *cb_geti(const cbv *map, int64_t key);        /* integer key */
int cb_has(const cbv *map, const char *key);
int cb_text_eq(const cbv *v, const char *s);            /* v is text equal to s */
int cb_texts_eq(const cbv *a, const cbv *b);            /* both text, same content */
int cb_list_has_text(const cbv *list, const char *s);
int cb_list_has_textv(const cbv *list, const cbv *s);
int cb_is_int(const cbv *v);
char *cb_strdup(const cbv *v);                          /* malloc'd NUL-terminated copy of text, or NULL */

/* ---------------------------------------------------------------- encoder */

typedef struct { uint8_t *p; size_t n, cap; int oom; } cbuf;

void cbuf_free(cbuf *b);
void cbuf_raw(cbuf *b, const void *data, size_t n);
void cb_head(cbuf *b, int major, uint64_t n);
void cb_int(cbuf *b, int64_t v);
void cb_bytes(cbuf *b, const void *data, size_t n);
void cb_text(cbuf *b, const char *s);
void cb_textn(cbuf *b, const char *s, size_t n);

/* Map builder: add entries in any order; cb_map_end sorts them canonically. */
#define CB_MAP_MAX 24
typedef struct { cbuf e[CB_MAP_MAX]; size_t klen[CB_MAP_MAX]; int n; int err; } cbmap;
cbuf *cb_map_key(cbmap *m, const char *key);   /* returns the buffer to encode the value into */
cbuf *cb_map_keyi(cbmap *m, int64_t key);
void cb_map_end(cbuf *out, cbmap *m);          /* writes the map and frees the builder */

#endif
