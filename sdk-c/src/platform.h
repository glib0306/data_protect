/* Operating-system services: randomness, files (UTF-8 paths on every platform), DPAPI. */
#ifndef DPLS_PLATFORM_H
#define DPLS_PLATFORM_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

int plat_random(void *buf, size_t n);                       /* 0 on success */
int64_t plat_now(void);                                     /* Unix seconds */
int64_t plat_monotonic_ms(void);                            /* milliseconds that never go back (not wall time) */
const char *plat_name(void);                                /* win32 | linux | darwin | ... */

/* 0 ok; -1 file does not exist; -2 read error; -3 larger than max */
int plat_read_file(const char *path, uint8_t **out, size_t *n, size_t max);
int plat_exists(const char *path);
int plat_is_dir(const char *path);
int plat_mkdirs(const char *path);                          /* 0 ok (also when it exists) */
int plat_write_atomic(const char *path, const void *data, size_t n); /* temp file + fsync + rename */
int plat_write_new(const char *path, const void *data, size_t n);    /* fails if it exists; owner-only */
int plat_rename_replace(const char *from, const char *to);
int plat_remove(const char *path);
FILE *plat_fopen(const char *path, const char *mode);
int plat_fsync(FILE *f);
/* Sorted names (not paths) of the files in dir ending with suffix. Free with plat_free_list. */
int plat_list_dir(const char *dir, const char *suffix, char ***names, size_t *count);
void plat_free_list(char **names, size_t count);
int plat_file_size(const char *path, uint64_t *size);       /* 0 ok; -1 missing or a directory */
/* Deletes a file or a whole folder; links and junctions are removed, never followed. 0 ok (also when absent). */
int plat_rmtree(const char *path);

/* Windows DPAPI (CurrentUser scope) with entropy "dpls-device-v2". 0 ok, -1 not available, -2 failed. */
int plat_dpapi(const uint8_t *in, size_t n, int protect, uint8_t **out, size_t *outn);
int plat_has_dpapi(void);

/* TPM (Windows Platform Crypto Provider, current user): an RSA-2048 key named key_name that never
 * leaves the TPM, used with RSA-OAEP-SHA256. protect=1 creates the key and encrypts; protect=0 opens
 * it and decrypts. 0 ok, -1 not available, -2 failed. */
int plat_tpm(const char *key_name, const uint8_t *in, size_t n, int protect, uint8_t **out, size_t *outn);
int plat_tpm_delete(const char *key_name);
int plat_has_tpm(void);

/* HTTP/1.1 POST over plain TCP, never through a proxy. url is http://host[:port] (any path in it is ignored; path is
 * used). Connecting and sending each time out after timeout_ms, and the whole reply must arrive within timeout_ms. On 0, *status is the HTTP status, reply_type the
 * Content-Type (truncated to fit) and *reply (malloc'd, *reply_n bytes) the body.
 * -1 malformed URL; -2 network failure; -3 reply larger than max_reply or not HTTP. why receives a short reason. */
int plat_http_post(const char *url, const char *path, const char *content_type, const uint8_t *body, size_t n, int timeout_ms,
                   size_t max_reply, int *status, char *reply_type, size_t reply_type_len, uint8_t **reply, size_t *reply_n,
                   char *why, size_t why_len);
/* The reply parser behind plat_http_post, separate so it can be tested without a network. buf holds len bytes of a
 * complete reply (it need not be NUL-terminated). On 0 the body (*body_n bytes) has been moved to the start of buf.
 * -2 the body is shorter than Content-Length; -3 not HTTP, a bad header, a malformed chunked body or a body larger
 * than max_reply. */
int plat_http_parse_reply(uint8_t *buf, size_t len, size_t max_reply, int *status, char *reply_type, size_t reply_type_len,
                          size_t *body_n, char *why, size_t why_len);

#endif
