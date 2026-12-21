/* Read-only access to SQLCipher product databases with SQLite3 Multiple Ciphers, shared by the C SDK
 * (dpls_open_protected_sqlite) and the Java SDK's native library (sdk-java/native/dpls_jni.c), so both open
 * databases exactly the same way as each other and as the Node SDK: SQLCipher 4 format, raw 32-byte key.
 *
 * "No plaintext copy is written" depends on these, together:
 *   - the amalgamation is compiled with SQLITE_TEMP_STORE=3: temporary tables, sort spills and transient indexes
 *     stay in memory (SQLite3 Multiple Ciphers encrypts only the database file itself), and no PRAGMA can change it;
 *   - the file is opened with SQLITE_OPEN_READONLY, ATTACH is disabled (limit 0) and the authorizer allows only
 *     reading: SELECT, reads, functions, recursive CTEs and a list of schema-inspection pragmas;
 *   - callers that run SQL from outside (the CLIs, the JNI query) also refuse statements for which
 *     sqlite3_stmt_readonly() is false (VACUUM INTO, which the authorizer does not see).
 * The key is passed with sqlite3_key_v2, not as SQL text, so no statement copy of it is made.
 */
#ifndef DPLS_SQLITE_RO_H
#define DPLS_SQLITE_RO_H

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "sqlite3.h"

enum { DPLS_SQLITE_OK = 0, DPLS_SQLITE_IO = 1, DPLS_SQLITE_DECRYPT = 2, DPLS_SQLITE_INTERNAL = 3 };

static void dpls_sqlite_wipe(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

/* Pragmas that only describe the schema; allowed with or without an argument (a table or index name). */
static int dpls_sqlite_pragma_ok(const char *name, const char *arg) {
    static const char *const inspect[] = {"table_info", "table_xinfo", "table_list", "index_list", "index_info", "index_xinfo", "foreign_key_list", NULL};
    static const char *const readvalue[] = {"user_version", "application_id", "schema_version", "data_version", "encoding", NULL};
    int i;
    if (!name) return 0;
    for (i = 0; inspect[i]; i++)
        if (sqlite3_stricmp(name, inspect[i]) == 0) return 1;
    if (arg) return 0; /* "PRAGMA user_version = 5" would set it */
    for (i = 0; readvalue[i]; i++)
        if (sqlite3_stricmp(name, readvalue[i]) == 0) return 1;
    return 0;
}

static int dpls_sqlite_authorizer(void *user, int action, const char *a, const char *b, const char *db, const char *trigger) {
    (void)user;
    (void)db;
    (void)trigger;
    switch (action) {
    case SQLITE_SELECT:
    case SQLITE_READ:
    case SQLITE_FUNCTION:
    case SQLITE_RECURSIVE:
        return SQLITE_OK;
    case SQLITE_PRAGMA:
        return dpls_sqlite_pragma_ok(a, b) ? SQLITE_OK : SQLITE_DENY;
    default: /* writes, DDL, ATTACH/DETACH, transactions, ANALYZE, REINDEX, ... */
        return SQLITE_DENY;
    }
}

/* Opens db_path (UTF-8) read-only with the raw key. Returns DPLS_SQLITE_OK with *out set, or another code with a
 * message in err (never containing key material). The caller wipes its own copy of the key. */
static int dpls_sqlite_open_ro(const char *db_path, const uint8_t key[32], sqlite3 **out, char *err, size_t errlen) {
    static const char hex[] = "0123456789abcdef";
    char k[67];
    sqlite3 *db = NULL;
    int i, r, code;
    *out = NULL;
    if (errlen) err[0] = 0;
    if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        snprintf(err, errlen, "%s", db ? sqlite3_errmsg(db) : "out of memory");
        code = DPLS_SQLITE_IO;
        goto fail;
    }
    if (sqlite3_exec(db, "PRAGMA cipher='sqlcipher'; PRAGMA legacy=4;", NULL, NULL, NULL) != SQLITE_OK) {
        snprintf(err, errlen, "cannot select the SQLCipher scheme: %s", sqlite3_errmsg(db));
        code = DPLS_SQLITE_INTERNAL;
        goto fail;
    }
    k[0] = 'x';
    k[1] = '\'';
    for (i = 0; i < 32; i++) {
        k[2 + 2 * i] = hex[key[i] >> 4];
        k[3 + 2 * i] = hex[key[i] & 15];
    }
    k[66] = '\'';
    r = sqlite3_key_v2(db, "main", k, (int)sizeof k);
    dpls_sqlite_wipe(k, sizeof k);
    if (r == SQLITE_OK) r = sqlite3_exec(db, "SELECT count(*) FROM sqlite_master; PRAGMA query_only=1;", NULL, NULL, NULL);
    if (r != SQLITE_OK) {
        snprintf(err, errlen, "%s", sqlite3_errmsg(db));
        code = DPLS_SQLITE_DECRYPT;
        goto fail;
    }
    sqlite3_limit(db, SQLITE_LIMIT_ATTACHED, 0);
    if (sqlite3_set_authorizer(db, dpls_sqlite_authorizer, NULL) != SQLITE_OK) {
        snprintf(err, errlen, "cannot install the read-only authorizer");
        code = DPLS_SQLITE_INTERNAL;
        goto fail;
    }
    *out = db;
    return DPLS_SQLITE_OK;
fail:
    if (db) sqlite3_close(db);
    return code;
}

#endif
