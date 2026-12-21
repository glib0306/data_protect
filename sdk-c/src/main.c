/* dpls-c: command-line front end of the C SDK, same commands and JSON output as the Java SDK's Main.
 *
 *   dpls-c COMMAND --state DIR --product CODE --root root.pub.hex [--version V] [--key-protection auto|dpapi|tpm|file]
 *     device-init | request --out FILE.req [--customer-ref REF] | activate --perm FILE.perm | status | info
 *     import-rev --rev FILE.rev | check [--feature F] [--table T] [--field F] [--write] | decrypt --in FILE.edb --out FILE
 *     status, info, check and decrypt accept --lease-server http://HOST:PORT [--user NAME] to borrow a seat from a site
 *     licence server for that one command; usage --lease-server URL --units N reports usage to it.
 *     query --db FILE.sqlite --asset ID --sql "SELECT ..."   (builds with SQLite3 Multiple Ciphers only; rows as a JSON array)
 *     verify-pkg --pkg FILE [--sdk-version V] | install-pkg --pkg FILE --dir INSTALL_DIR [--sdk-version V]
 *   dpls-c selftest         known-answer tests of every primitive
 *   dpls-c batch FILE       one command line per line (tab-separated)
 *
 * Output is one JSON object per command; errors go to stderr with the DPLS error code and exit status 1
 * (in batch mode they are reported as {"error": CODE, "message": ...} lines instead).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dpls.h"
#include "platform.h"

#ifdef DPLS_WITH_SQLITE
#include <math.h>

#include "sqlite3.h"
#endif

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>

/* argv as UTF-8, so paths with any characters work (the C runtime's argv uses the ANSI code page). */
static char **utf8_argv(int *argc) {
    int n, i;
    LPWSTR *w = CommandLineToArgvW(GetCommandLineW(), &n);
    char **out;
    if (!w) return NULL;
    out = (char **)calloc((size_t)n + 1, sizeof(char *));
    for (i = 0; out && i < n; i++) {
        int k = WideCharToMultiByte(CP_UTF8, 0, w[i], -1, NULL, 0, NULL, NULL);
        out[i] = k > 0 ? (char *)malloc((size_t)k) : NULL;
        if (!out[i]) return NULL;
        WideCharToMultiByte(CP_UTF8, 0, w[i], -1, out[i], k, NULL, NULL);
    }
    LocalFree(w);
    *argc = n;
    return out;
}
#endif

#define MAX_ARGS 32

typedef struct {
    char *buf;
    size_t n, cap;
} sbuf;

static void put(sbuf *s, const char *t) {
    size_t k = strlen(t);
    if (s->n + k + 1 > s->cap) {
        size_t cap = s->cap ? s->cap * 2 : 256;
        char *g;
        while (cap < s->n + k + 1) cap *= 2;
        g = (char *)realloc(s->buf, cap);
        if (!g) {
            fputs("out of memory\n", stderr);
            exit(1);
        }
        s->buf = g;
        s->cap = cap;
    }
    memcpy(s->buf + s->n, t, k + 1);
    s->n += k;
}

#ifdef DPLS_WITH_SQLITE
/* JSON string from n bytes of database text: NUL and control characters escaped, invalid UTF-8 replaced by U+FFFD
 * (the C SDK's output is then always valid UTF-8, like the Node and Java CLIs'). */
static void put_json_text(sbuf *s, const unsigned char *t, size_t n) {
    char u[8];
    size_t i = 0;
    put(s, "\"");
    while (i < n) {
        unsigned char ch = t[i];
        size_t len = 0, k;
        unsigned long cp = 0;
        if (ch < 0x80) {
            if (ch == '"' || ch == '\\') {
                u[0] = '\\';
                u[1] = (char)ch;
                u[2] = 0;
            } else if (ch < 0x20) {
                snprintf(u, sizeof u, "\\u%04x", ch);
            } else {
                u[0] = (char)ch;
                u[1] = 0;
            }
            put(s, u);
            i++;
            continue;
        }
        if (ch >= 0xc2 && ch <= 0xdf) len = 2, cp = ch & 0x1f;
        else if (ch >= 0xe0 && ch <= 0xef) len = 3, cp = ch & 0x0f;
        else if (ch >= 0xf0 && ch <= 0xf4) len = 4, cp = ch & 0x07;
        for (k = 1; len && k < len; k++) {
            if (i + k >= n || (t[i + k] & 0xc0) != 0x80) {
                len = 0;
                break;
            }
            cp = (cp << 6) | (t[i + k] & 0x3f);
        }
        /* overlong forms, surrogates and code points beyond U+10FFFF are invalid too */
        if (len && ((len == 3 && (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff))) || (len == 4 && (cp < 0x10000 || cp > 0x10ffff)))) len = 0;
        if (!len) {
            put(s, "\xef\xbf\xbd");
            i++;
            continue;
        }
        memcpy(u, t + i, len);
        u[len] = 0;
        put(s, u);
        i += len;
    }
    put(s, "\"");
}
#endif

static void put_json(sbuf *s, const char *t) {
    char u[8];
    put(s, "\"");
    for (; *t; t++) {
        unsigned char ch = (unsigned char)*t;
        if (ch == '"' || ch == '\\') {
            u[0] = '\\';
            u[1] = (char)ch;
            u[2] = 0;
            put(s, u);
        } else if (ch < 0x20) {
            snprintf(u, sizeof u, "\\u%04x", ch);
            put(s, u);
        } else {
            u[0] = (char)ch;
            u[1] = 0;
            put(s, u);
        }
    }
    put(s, "\"");
}

typedef struct {
    const char *k[MAX_ARGS], *v[MAX_ARGS];
    int n;
} args;

/* The last occurrence wins, as in the Java CLI. */
static const char *arg(const args *a, const char *k) {
    int i;
    for (i = a->n - 1; i >= 0; i--)
        if (strcmp(a->k[i], k) == 0) return a->v[i];
    return NULL;
}

typedef struct {
    dpls_status code;
    char msg[600];
} failure;

static int failf(failure *f, dpls_status code, const char *msg) {
    f->code = code;
    snprintf(f->msg, sizeof f->msg, "%s: %s", dpls_error_code(code), msg);
    return -1;
}

static const char *need(const args *a, const char *k, failure *f) {
    const char *v = arg(a, k);
    if (!v || strcmp(v, "true") == 0) {
        char m[64];
        snprintf(m, sizeof m, "missing --%s", k);
        failf(f, DPLS_E_INVALID_ARGUMENT, m);
        return NULL;
    }
    return v;
}

static int read_root(const char *path, uint8_t out[32], failure *f) {
    uint8_t *buf;
    size_t n, i, j = 0;
    if (plat_read_file(path, &buf, &n, 4096)) return failf(f, DPLS_E_IO, "cannot read the trust root file");
    for (i = 0; i < n && j < 64; i++) {
        int c = buf[i], v;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else if (c == ' ' || c == '\r' || c == '\n' || c == '\t') continue;
        else break;
        if (j % 2 == 0) out[j / 2] = (uint8_t)(v << 4);
        else out[j / 2] |= (uint8_t)v;
        j++;
    }
    free(buf);
    if (j != 64) return failf(f, DPLS_E_INVALID_ARGUMENT, "the trust root file must hold a 32-byte hex public key");
    return 0;
}

static int write_file(const char *path, const uint8_t *data, size_t n) {
    FILE *f = plat_fopen(path, "wb");
    int ok;
    if (!f) return -1;
    ok = fwrite(data, 1, n, f) == n;
    ok = fclose(f) == 0 && ok;
    return ok ? 0 : -1;
}

static int client_fail(failure *f, dpls_client *c, dpls_status rc) {
    return failf(f, rc, dpls_last_error(c));
}

/* Runs one command; appends its JSON to out. Returns 0, or -1 with *f filled. */
static int run(int argc, char **argv, sbuf *out, failure *f) {
    args a;
    const char *cmd, *state, *product, *rootf, *version, *prot, *server;
    uint8_t root[1][32];
    dpls_client *c = NULL;
    dpls_status rc;
    int i, result = -1, leased = 0;
    char did[33];
    if (argc < 1) {
        put(out, "{\"usage\":\"device-init | request --out F | activate --perm F | status | info | import-rev --rev F | check [--feature F --table T --field F --write] | decrypt --in F --out F | query --db F --asset ID --sql Q | usage --units N | verify-pkg --pkg F | install-pkg --pkg F --dir D | selftest | batch FILE; common: --state DIR --product CODE --root root.pub.hex [--version V] [--key-protection auto|dpapi|tpm|file] [--sdk-version V] [--lease-server http://HOST:PORT [--user NAME]]\"}");
        return 0;
    }
    cmd = argv[0];
    if (strcmp(cmd, "selftest") == 0) {
        const char *bad = dpls_selftest();
        if (bad) return failf(f, DPLS_E_INTERNAL, bad);
        put(out, "{\"selftest\":\"ok\",\"sdk\":\"c\",\"version\":\"" DPLS_SDK_VERSION "\"}");
        return 0;
    }
    a.n = 0;
    for (i = 1; i < argc; i++) {
        if (strncmp(argv[i], "--", 2) != 0 || a.n == MAX_ARGS) {
            char m[300];
            snprintf(m, sizeof m, "unexpected argument %.250s", argv[i]);
            return failf(f, DPLS_E_INVALID_ARGUMENT, m);
        }
        a.k[a.n] = argv[i] + 2;
        a.v[a.n] = (i + 1 < argc && strncmp(argv[i + 1], "--", 2) != 0) ? argv[++i] : "true";
        a.n++;
    }
    if (!(state = need(&a, "state", f)) || !(product = need(&a, "product", f)) || !(rootf = need(&a, "root", f))) return -1;
    version = arg(&a, "version") ? arg(&a, "version") : "1.0.0";
    prot = arg(&a, "key-protection") ? arg(&a, "key-protection") : "auto";
    if (read_root(rootf, root[0], f)) return -1;
    rc = dpls_open(&c, state, product, version, (const uint8_t(*)[32])root, 1, prot);
    if (rc) {
        client_fail(f, c, rc);
        dpls_close(c);
        return -1;
    }
    server = arg(&a, "lease-server");
    if (server && strcmp(server, "true") == 0) server = NULL;
    if (strcmp(cmd, "usage") == 0 && !server) {
        failf(f, DPLS_E_INVALID_ARGUMENT, "missing --lease-server");
        goto done;
    }
    if (server) {
        if ((rc = dpls_acquire_lease(c, server, arg(&a, "user"))) != DPLS_OK) goto cfail;
        leased = 1;
    }
    if (strcmp(cmd, "device-init") == 0) {
        if ((rc = dpls_generate_device_keys(c, did)) != DPLS_OK) goto cfail;
        put(out, "{\"deviceId\":\"");
        put(out, did);
        put(out, "\"}");
    } else if (strcmp(cmd, "request") == 0) {
        uint8_t *req;
        size_t n;
        const char *o = need(&a, "out", f);
        if (!o) goto done;
        if ((rc = dpls_create_activation_request(c, arg(&a, "customer-ref"), &req, &n)) != DPLS_OK) goto cfail;
        i = write_file(o, req, n);
        dpls_free(req);
        if (i) {
            failf(f, DPLS_E_IO, "cannot write the request file");
            goto done;
        }
        dpls_get_device_id(c, did);
        put(out, "{\"deviceId\":\"");
        put(out, did);
        put(out, "\",\"request\":");
        put_json(out, o);
        put(out, "}");
    } else if (strcmp(cmd, "activate") == 0) {
        uint8_t *perm;
        size_t n;
        dpls_license_status st;
        dpls_license_info info;
        const char *p = need(&a, "perm", f);
        if (!p) goto done;
        if (plat_read_file(p, &perm, &n, 64u << 20)) {
            failf(f, DPLS_E_IO, "cannot read the permission file");
            goto done;
        }
        rc = dpls_activate_license(c, perm, n, &st);
        free(perm);
        if (rc) goto cfail;
        if ((rc = dpls_get_license_info(c, &info)) != DPLS_OK) goto cfail;
        put(out, "{\"status\":\"");
        put(out, dpls_status_name(st));
        put(out, "\",\"licenseId\":");
        put_json(out, info.license_id);
        put(out, "}");
        dpls_free_license_info(&info);
    } else if (strcmp(cmd, "status") == 0 || strcmp(cmd, "info") == 0) {
        dpls_license_status st;
        dpls_license_info info;
        char num[32];
        size_t k;
        if ((rc = dpls_get_license_status(c, &st)) != DPLS_OK) goto cfail;
        put(out, "{\"status\":\"");
        put(out, dpls_status_name(st));
        put(out, "\"");
        if (st == DPLS_VALID || st == DPLS_GRACE) {
            if ((rc = dpls_get_license_info(c, &info)) != DPLS_OK) goto cfail;
            put(out, ",\"licenseId\":");
            put_json(out, info.license_id);
            put(out, ",\"edition\":");
            put_json(out, info.edition);
            put(out, ",\"notAfter\":");
            if (info.has_not_after) snprintf(num, sizeof num, "%lld", (long long)info.not_after);
            else strcpy(num, "null");
            put(out, num);
            put(out, ",\"features\":[");
            for (k = 0; k < info.feature_count; k++) {
                if (k) put(out, ",");
                put_json(out, info.features[k]);
            }
            put(out, "]");
            if (strcmp(cmd, "info") == 0) {
                put(out, ",\"customerId\":");
                put_json(out, info.customer_id);
                put(out, ",\"licenseType\":");
                put_json(out, info.license_type);
                snprintf(num, sizeof num, "%lld", (long long)info.device_count);
                put(out, ",\"deviceCount\":");
                put(out, num);
                snprintf(num, sizeof num, "%lld", (long long)info.max_devices);
                put(out, ",\"maxDevices\":");
                put(out, num);
            }
            dpls_free_license_info(&info);
        }
        put(out, "}");
    } else if (strcmp(cmd, "import-rev") == 0) {
        uint8_t *rev;
        size_t n;
        dpls_license_status st;
        const char *p = need(&a, "rev", f);
        if (!p) goto done;
        if (plat_read_file(p, &rev, &n, 64u << 20)) {
            failf(f, DPLS_E_IO, "cannot read the revocation list");
            goto done;
        }
        rc = dpls_import_revocation_list(c, rev, n);
        free(rev);
        if (rc) goto cfail;
        if ((rc = dpls_get_license_status(c, &st)) != DPLS_OK) goto cfail;
        put(out, "{\"status\":\"");
        put(out, dpls_status_name(st));
        put(out, "\"}");
    } else if (strcmp(cmd, "check") == 0) {
        int allowed;
        if ((rc = dpls_check_permission(c, arg(&a, "feature"), arg(&a, "table"), arg(&a, "field"), arg(&a, "write") != NULL, &allowed)) != DPLS_OK)
            goto cfail;
        put(out, allowed ? "{\"allowed\":true}" : "{\"allowed\":false}");
    } else if (strcmp(cmd, "decrypt") == 0) {
        const char *in = need(&a, "in", f), *o = in ? need(&a, "out", f) : NULL;
        if (!in || !o) goto done;
        if ((rc = dpls_decrypt_to_file(c, in, o)) != DPLS_OK) goto cfail;
        put(out, "{\"decrypted\":");
        put_json(out, o);
        put(out, "}");
#ifdef DPLS_WITH_SQLITE
    } else if (strcmp(cmd, "query") == 0) {
        /* Rows as an array of objects, as the Node CLI prints them (blobs as {"type":"Buffer","data":[...]}). */
        const char *dbp = need(&a, "db", f), *asset = dbp ? need(&a, "asset", f) : NULL, *q = asset ? need(&a, "sql", f) : NULL;
        sqlite3 *db = NULL;
        sqlite3_stmt *st = NULL;
        int r, k, cols, first = 1;
        char num[40];
        if (!q) goto done;
        if ((rc = dpls_open_protected_sqlite(c, dbp, asset, &db)) != DPLS_OK) goto cfail;
        r = sqlite3_prepare_v2(db, q, -1, &st, NULL);
        if (r != SQLITE_OK || !st || !sqlite3_stmt_readonly(st)) {
            /* the authorizer refuses writes; VACUUM INTO is not seen by it, so read-only is also checked here */
            failf(f, DPLS_E_INVALID_ARGUMENT, r != SQLITE_OK ? sqlite3_errmsg(db) : !st ? "no SQL statement given" : "only statements that read are allowed");
            sqlite3_finalize(st);
            sqlite3_close(db);
            goto done;
        }
        cols = sqlite3_column_count(st);
        put(out, "[");
        while ((r = sqlite3_step(st)) == SQLITE_ROW) {
            put(out, first ? "{" : ",{");
            first = 0;
            for (k = 0; k < cols; k++) {
                const char *name = sqlite3_column_name(st, k);
                if (k) put(out, ",");
                put_json(out, name ? name : "");
                put(out, ":");
                switch (sqlite3_column_type(st, k)) {
                case SQLITE_INTEGER:
                    snprintf(num, sizeof num, "%lld", (long long)sqlite3_column_int64(st, k));
                    put(out, num);
                    break;
                case SQLITE_FLOAT: {
                    double d = sqlite3_column_double(st, k);
                    if (d != d || d > 1.7976931348623157e308 || d < -1.7976931348623157e308) put(out, "null");
                    else {
                        snprintf(num, sizeof num, "%.17g", d);
                        put(out, num);
                    }
                    break;
                }
                case SQLITE_TEXT: {
                    const unsigned char *t = sqlite3_column_text(st, k);
                    if (!t) {
                        r = SQLITE_NOMEM;
                        goto rows_done;
                    }
                    put_json_text(out, t, (size_t)sqlite3_column_bytes(st, k));
                    break;
                }
                case SQLITE_BLOB: {
                    const unsigned char *b = (const unsigned char *)sqlite3_column_blob(st, k);
                    int j, nb = sqlite3_column_bytes(st, k);
                    put(out, "{\"type\":\"Buffer\",\"data\":[");
                    for (j = 0; j < nb; j++) {
                        snprintf(num, sizeof num, j ? ",%u" : "%u", (unsigned)b[j]);
                        put(out, num);
                    }
                    put(out, "]}");
                    break;
                }
                default:
                    put(out, "null");
                }
            }
            put(out, "}");
        }
    rows_done:
        put(out, "]");
        if (r != SQLITE_DONE) {
            out->n = 0;
            failf(f, DPLS_E_INVALID_ARGUMENT, sqlite3_errmsg(db));
            sqlite3_finalize(st);
            sqlite3_close(db);
            goto done;
        }
        sqlite3_finalize(st);
        sqlite3_close(db);
#endif
    } else if (strcmp(cmd, "verify-pkg") == 0 || strcmp(cmd, "install-pkg") == 0) {
        const char *pkg = need(&a, "pkg", f), *dir = NULL, *sv = arg(&a, "sdk-version");
        char *js = NULL;
        if (!pkg) goto done;
        if (sv && strcmp(sv, "true") == 0) sv = NULL;
        if (strcmp(cmd, "install-pkg") == 0) {
            if (!(dir = need(&a, "dir", f))) goto done;
            rc = dpls_apply_update(c, pkg, dir, sv, &js);
        } else {
            rc = dpls_verify_package(c, pkg, sv, &js);
        }
        if (rc != DPLS_OK) goto cfail;
        { /* one line, as every other command prints (strings in JSON never hold a raw newline) */
            char *r = js, *w = js;
            while (*r) {
                if (*r == '\n') {
                    r++;
                    while (*r == ' ') r++;
                } else *w++ = *r++;
            }
            *w = 0;
        }
        put(out, js);
        dpls_free(js);
    } else if (strcmp(cmd, "usage") == 0) {
        const char *u = need(&a, "units", f);
        int64_t left;
        char num[32];
        if (!u) goto done;
        if ((rc = dpls_report_usage(c, (int64_t)strtoll(u, NULL, 10), &left)) != DPLS_OK) goto cfail;
        if (left < 0) strcpy(num, "null");
        else snprintf(num, sizeof num, "%lld", (long long)left);
        put(out, "{\"usageRemaining\":");
        put(out, num);
        put(out, "}");
    } else {
        char m[200];
        snprintf(m, sizeof m, "unknown command %.150s", cmd);
        failf(f, DPLS_E_INVALID_ARGUMENT, m);
        goto done;
    }
    result = 0;
    goto done;
cfail:
    client_fail(f, c, rc);
done:
    if (leased) dpls_release_lease(c); /* the seat also frees itself when the lease expires */
    dpls_close(c);
    return result;
}

static int batch(const char *path, sbuf *out) {
    uint8_t *buf;
    size_t n;
    char *p, *line;
    int first = 1;
    if (plat_read_file(path, &buf, &n, 16u << 20)) {
        fputs("DPLS_E_IO: cannot read the batch file\n", stderr);
        return 1;
    }
    {
        char *t = (char *)realloc(buf, n + 1);
        if (!t) {
            free(buf);
            return 1;
        }
        p = t;
        p[n] = 0;
    }
    line = p;
    while (line && *line) {
        char *next = strchr(line, '\n'), *argv[2 * MAX_ARGS + 2], *q;
        int argc = 0;
        failure f;
        sbuf one = {0};
        if (next) *next++ = 0;
        q = line + strlen(line);
        if (q > line && q[-1] == '\r') q[-1] = 0;
        if (*line) {
            q = line;
            while (q && argc < 2 * MAX_ARGS + 2) {
                char *tab = strchr(q, '\t');
                if (tab) *tab++ = 0;
                argv[argc++] = q;
                q = tab;
            }
            if (!first) put(out, "\n");
            first = 0;
            if (run(argc, argv, &one, &f) == 0) {
                put(out, one.buf ? one.buf : "");
            } else {
                put(out, "{\"error\":\"");
                put(out, dpls_error_code(f.code));
                put(out, "\",\"message\":");
                put_json(out, f.msg);
                put(out, "}");
            }
            free(one.buf);
        }
        line = next;
    }
    free(p);
    return 0;
}

int main(int argc, char **argv) {
    sbuf out = {0};
    failure f;
    int rc;
#ifdef _WIN32
    {
        int wargc;
        char **wargv = utf8_argv(&wargc);
        if (wargv) { /* process lifetime; not freed */
            argc = wargc;
            argv = wargv;
        }
    }
#endif
    if (argc == 3 && strcmp(argv[1], "batch") == 0) {
        rc = batch(argv[2], &out);
    } else {
        rc = run(argc - 1, argv + 1, &out, &f);
        if (rc) {
            fprintf(stderr, "%s\n", f.msg);
            free(out.buf);
            return 1;
        }
    }
    if (out.buf) printf("%s\n", out.buf);
    free(out.buf);
    return rc;
}
