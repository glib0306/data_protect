/*
 * Test harness for the C SDK's HTTP client (platform.c), used by test/chttp.test.ts.
 *   http_fuzz cases              known replies with known outcomes
 *   http_fuzz fuzz N SEED        N mutated replies through plat_http_parse_reply, checking its guarantees
 *   http_fuzz post URL MS        one plat_http_post; prints rc, status, body length and elapsed milliseconds as JSON
 * Build it with the sanitizers: every buffer is allocated to its exact size, so an over-read is caught.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "platform.h"

#define MAX_REPLY 4096

static uint64_t rng;
static uint32_t next(void) {
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return (uint32_t)(rng >> 16);
}

/* Parses a copy of data[0..n) in a buffer of exactly n bytes and checks what the function promises. */
static int parse(const uint8_t *data, size_t n, int *status, size_t *body_n, uint8_t *body_out, char *type) {
    uint8_t *b = (uint8_t *)malloc(n ? n : 1);
    char why[64];
    int rc;
    if (!b) exit(3);
    if (n) memcpy(b, data, n);
    memset(why, 'x', sizeof why);
    memset(type, 'x', 40);
    rc = plat_http_parse_reply(b, n, MAX_REPLY, status, type, 40, body_n, why, sizeof why);
    if (rc != 0 && rc != -2 && rc != -3) { fprintf(stderr, "unexpected rc %d\n", rc); exit(2); }
    if (!memchr(type, 0, 40)) { fprintf(stderr, "content type not terminated\n"); exit(2); }
    if (rc == 0) {
        if (*body_n > MAX_REPLY || *body_n > n) { fprintf(stderr, "body length %lu out of range\n", (unsigned long)*body_n); exit(2); }
        if (*status < 100 || *status > 599) { fprintf(stderr, "status %d out of range\n", *status); exit(2); }
        if (body_out) memcpy(body_out, b, *body_n);
    } else if (!memchr(why, 0, sizeof why)) {
        fprintf(stderr, "reason not terminated\n");
        exit(2);
    }
    free(b);
    return rc;
}

struct known { const char *name, *reply; int rc, status; const char *body, *type; };

static const struct known CASES[] = {
    {"length", "HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\nContent-Length: 3\r\n\r\nabcEXTRA", 0, 200, "abc", "application/cbor"},
    {"no length", "HTTP/1.1 403 Forbidden\r\ncontent-type:text/plain\r\n\r\nno", 0, 403, "no", "text/plain"},
    {"chunked", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;ext=1\r\nabc\r\nA\r\n0123456789\r\n0\r\nTrailer: x\r\n\r\n", 0, 200, "abc0123456789", ""},
    {"bare status", "HTTP/1.0 204\r\n\r\n", 0, 204, "", ""},
    {"length spaces", "HTTP/1.1 200 OK\r\nContent-Length:   2  \r\n\r\nhi", 0, 200, "hi", ""},
    {"same length twice", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nhi", 0, 200, "hi", ""},
    {"cut short", "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc", -2, 0, NULL, NULL},
    {"two lengths", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nabc", -3, 0, NULL, NULL},
    {"negative length", "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nabc", -3, 0, NULL, NULL},
    {"huge length", "HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999\r\n\r\nabc", -3, 0, NULL, NULL},
    {"length with text", "HTTP/1.1 200 OK\r\nContent-Length: 3x\r\n\r\nabc", -3, 0, NULL, NULL},
    {"huge status", "HTTP/1.1 99999999999999999999 OK\r\n\r\n", -3, 0, NULL, NULL},
    {"status letters", "HTTP/1.1 2x0 OK\r\n\r\n", -3, 0, NULL, NULL},
    {"status 600", "HTTP/1.1 600 OK\r\n\r\n", -3, 0, NULL, NULL},
    {"not http", "SSH-2.0-OpenSSH\r\n\r\n", -3, 0, NULL, NULL},
    {"no blank line", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n", -3, 0, NULL, NULL},
    {"too large", "HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n", -2, 0, NULL, NULL},
    {"gzip", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nabc", -3, 0, NULL, NULL},
    {"chunk overflow", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffffffff\r\nabc\r\n0\r\n\r\n", -3, 0, NULL, NULL},
    {"chunk past end", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nabc\r\n0\r\n\r\n", -3, 0, NULL, NULL},
    {"chunk no end", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n", -3, 0, NULL, NULL},
    {"empty", "", -3, 0, NULL, NULL},
};

static int run_cases(void) {
    size_t i;
    int failures = 0;
    uint8_t big[5200];
    int status;
    size_t body_n;
    char type[40];
    uint8_t body[MAX_REPLY];
    for (i = 0; i < sizeof CASES / sizeof CASES[0]; i++) {
        const struct known *k = &CASES[i];
        int rc = parse((const uint8_t *)k->reply, strlen(k->reply), &status, &body_n, body, type);
        int ok = rc == k->rc;
        if (ok && rc == 0)
            ok = status == k->status && body_n == strlen(k->body) && !memcmp(body, k->body, body_n) && !strcmp(type, k->type);
        if (!ok) {
            printf("FAIL %s: rc %d status %d body %d\n", k->name, rc, status, (int)body_n);
            failures++;
        }
    }
    /* a complete body larger than MAX_REPLY */
    {
        const char *h = "HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n";
        size_t hl = strlen(h);
        memcpy(big, h, hl);
        memset(big + hl, 'a', 5000);
        if (parse(big, hl + 5000, &status, &body_n, NULL, type) != -3) {
            printf("FAIL body over the limit\n");
            failures++;
        }
    }
    printf("{\"cases\":%d,\"failures\":%d}\n", (int)(sizeof CASES / sizeof CASES[0]) + 1, failures);
    return failures ? 1 : 0;
}

static int run_fuzz(long count, uint64_t seed) {
    static const char *dict[] = {"\r\n", "\r\n\r\n", "\n", ":", " ", "0", "9", "f", "-", ";", "Content-Length:", "Transfer-Encoding: chunked",
                                 "Content-Type:", "HTTP/1.1 ", "ffffffff", "\x00", "\xff"};
    uint8_t buf[6000];
    long i, results[4] = {0, 0, 0, 0};
    int status;
    size_t body_n;
    char type[40];
    rng = seed * 2654435761u + 88172645463325252ull;
    for (i = 0; i < count; i++) {
        const char *base = CASES[next() % (sizeof CASES / sizeof CASES[0])].reply;
        size_t n = strlen(base), m, j;
        int rc;
        memcpy(buf, base, n);
        m = 1 + next() % 8;
        for (j = 0; j < m; j++) {
            uint32_t op = next() % 6, at = n ? next() % (uint32_t)n : 0;
            if (op == 0 && n) buf[at] ^= (uint8_t)(1u << (next() % 8));                       /* flip a bit */
            else if (op == 1 && n) buf[at] = (uint8_t)next();                                 /* replace a byte */
            else if (op == 2 && n) { memmove(buf + at, buf + at + 1, n - at - 1); n--; }      /* delete a byte */
            else if (op == 3) n = n ? next() % (uint32_t)(n + 1) : 0;                          /* truncate */
            else {                                                                           /* insert a token */
                const char *t = dict[next() % (sizeof dict / sizeof dict[0])];
                size_t tl = t[0] ? strlen(t) : 1;
                if (op == 5) { static const char *pad = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; t = pad; tl = 1 + next() % 64; }
                if (n + tl > sizeof buf) continue;
                memmove(buf + at + tl, buf + at, n - at);
                memcpy(buf + at, t, tl);
                n += tl;
            }
        }
        rc = parse(buf, n, &status, &body_n, NULL, type);
        results[rc == 0 ? 0 : rc == -2 ? 1 : 2]++;
    }
    printf("{\"runs\":%ld,\"ok\":%ld,\"short\":%ld,\"refused\":%ld}\n", count, results[0], results[1], results[2]);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "cases")) return run_cases();
    if (argc >= 4 && !strcmp(argv[1], "fuzz")) return run_fuzz(atol(argv[2]), (uint64_t)strtoull(argv[3], NULL, 10));
    if (argc >= 4 && !strcmp(argv[1], "post")) {
        int status = 0, rc;
        char type[64], why[128] = "";
        uint8_t *reply = NULL;
        size_t reply_n = 0;
        int64_t t0 = plat_monotonic_ms();
        rc = plat_http_post(argv[2], "/v1/lease", "application/cbor", (const uint8_t *)"x", 1, atoi(argv[3]), MAX_REPLY, &status, type,
                            sizeof type, &reply, &reply_n, why, sizeof why);
        printf("{\"rc\":%d,\"status\":%d,\"body\":%lu,\"ms\":%ld,\"why\":\"%s\"}\n", rc, status, (unsigned long)reply_n,
               (long)(plat_monotonic_ms() - t0), why);
        free(reply);
        return 0;
    }
    fprintf(stderr, "usage: http_fuzz cases | fuzz N SEED | post URL MS\n");
    return 64;
}
