/* dpls_jni: native half of com.dpls.sdk.ProtectedDatabase. Opens a SQLCipher product database read-only with SQLite3
 * Multiple Ciphers through sdk-c/src/sqlite_ro.h, the same code the C SDK uses (same engine and settings as the Node
 * SDK; read-only authorizer; temporary data kept in memory). Licence checks and key unwrapping stay in Java
 * (DplsClient.assetKey): this library only receives the key, uses it, and wipes its copy.
 *
 * Build: sdk-java/native/build.cmd (Windows) or the Makefile next to it; both add -I../../sdk-c/src. Text crosses JNI
 * as UTF-16, so any characters (including NUL and characters outside the BMP) round-trip exactly.
 */
#include <jni.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "sqlite_ro.h"

/* Classes and methods, resolved once in JNI_OnLoad (before any Java code can call in) and kept as global refs. */
static jclass cNumber, cLong, cInteger, cShort, cByte, cDouble, cFloat, cString, cBoolean, cBytes, cObject, cList, cIllegalArg;
static jmethodID mLongValue, mDoubleValue, mBooleanValue, mListNew, mListAdd, mLongOf, mDoubleOf;
static const jchar EMPTY[1] = {0};
#define MAX_TEXT_UNITS (1 << 28) /* UTF-16 units; keeps byte lengths far below INT_MAX */

static jclass global_class(JNIEnv *env, const char *name) {
    jclass local = (*env)->FindClass(env, name), g;
    if (!local) return NULL;
    g = (jclass)(*env)->NewGlobalRef(env, local);
    (*env)->DeleteLocalRef(env, local);
    return g;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env;
    (void)reserved;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
    if (!(cNumber = global_class(env, "java/lang/Number")) || !(cLong = global_class(env, "java/lang/Long")) ||
        !(cInteger = global_class(env, "java/lang/Integer")) || !(cShort = global_class(env, "java/lang/Short")) ||
        !(cByte = global_class(env, "java/lang/Byte")) || !(cDouble = global_class(env, "java/lang/Double")) ||
        !(cFloat = global_class(env, "java/lang/Float")) || !(cString = global_class(env, "java/lang/String")) ||
        !(cBoolean = global_class(env, "java/lang/Boolean")) || !(cBytes = global_class(env, "[B")) ||
        !(cObject = global_class(env, "java/lang/Object")) || !(cList = global_class(env, "java/util/ArrayList")) ||
        !(cIllegalArg = global_class(env, "java/lang/IllegalArgumentException")))
        return JNI_ERR;
    mLongValue = (*env)->GetMethodID(env, cNumber, "longValue", "()J");
    mDoubleValue = (*env)->GetMethodID(env, cNumber, "doubleValue", "()D");
    mBooleanValue = (*env)->GetMethodID(env, cBoolean, "booleanValue", "()Z");
    mListNew = (*env)->GetMethodID(env, cList, "<init>", "()V");
    mListAdd = (*env)->GetMethodID(env, cList, "add", "(Ljava/lang/Object;)Z");
    mLongOf = (*env)->GetStaticMethodID(env, cLong, "valueOf", "(J)Ljava/lang/Long;");
    mDoubleOf = (*env)->GetStaticMethodID(env, cDouble, "valueOf", "(D)Ljava/lang/Double;");
    if (!mLongValue || !mDoubleValue || !mBooleanValue || !mListNew || !mListAdd || !mLongOf || !mDoubleOf) return JNI_ERR;
    return JNI_VERSION_1_6;
}

/* SQLite's messages are UTF-8; NewStringUTF expects modified UTF-8, so anything outside ASCII becomes '?'. */
static jstring ascii_string(JNIEnv *env, const char *msg) {
    char buf[512];
    size_t i;
    if (!msg) msg = "unknown error";
    for (i = 0; msg[i] && i < sizeof buf - 1; i++) buf[i] = (msg[i] >= 0x20 && msg[i] < 0x7f) ? msg[i] : '?';
    buf[i] = 0;
    return (*env)->NewStringUTF(env, buf);
}

static void throw_arg(JNIEnv *env, const char *msg) {
    char buf[512];
    size_t i;
    if ((*env)->ExceptionCheck(env)) return; /* keep the first exception */
    if (!msg) msg = "SQL error";
    for (i = 0; msg[i] && i < sizeof buf - 1; i++) buf[i] = (msg[i] >= 0x20 && msg[i] < 0x7f) ? msg[i] : '?';
    buf[i] = 0;
    (*env)->ThrowNew(env, cIllegalArg, buf);
}

static void set_err(JNIEnv *env, jobjectArray err, const char *kind, const char *msg) {
    jstring k, m;
    if (!err || (*env)->GetArrayLength(env, err) < 2) return;
    k = ascii_string(env, kind);
    m = ascii_string(env, msg);
    if (k) (*env)->SetObjectArrayElement(env, err, 0, k);
    if (m) (*env)->SetObjectArrayElement(env, err, 1, m);
}

/* path: UTF-8 bytes; key: 32 bytes. Returns a handle, or 0 with err = {"io"|"decrypt"|"internal", message}. */
JNIEXPORT jlong JNICALL Java_com_dpls_sdk_ProtectedDatabase_nOpen(JNIEnv *env, jclass cls, jbyteArray path, jbyteArray key, jobjectArray err) {
    char msg[256], *p;
    uint8_t k[32];
    sqlite3 *db = NULL;
    jsize n;
    int r;
    (void)cls;
    if (!path || !key || (*env)->GetArrayLength(env, key) != 32) {
        set_err(env, err, "internal", "the key must be 32 bytes");
        return 0;
    }
    n = (*env)->GetArrayLength(env, path);
    p = (char *)sqlite3_malloc(n + 1);
    if (!p) {
        set_err(env, err, "internal", "out of memory");
        return 0;
    }
    (*env)->GetByteArrayRegion(env, path, 0, n, (jbyte *)p);
    p[n] = 0;
    (*env)->GetByteArrayRegion(env, key, 0, 32, (jbyte *)k);
    r = dpls_sqlite_open_ro(p, k, &db, msg, sizeof msg);
    dpls_sqlite_wipe(k, sizeof k);
    sqlite3_free(p);
    if (r != DPLS_SQLITE_OK) {
        set_err(env, err, r == DPLS_SQLITE_IO ? "io" : r == DPLS_SQLITE_DECRYPT ? "decrypt" : "internal", msg);
        return 0;
    }
    return (jlong)(intptr_t)db;
}

static int bind(JNIEnv *env, sqlite3_stmt *st, int i, jobject v) {
    if (!v) return sqlite3_bind_null(st, i);
    if ((*env)->IsInstanceOf(env, v, cString)) {
        const jchar *s;
        jsize len = (*env)->GetStringLength(env, (jstring)v);
        int r;
        if (len > MAX_TEXT_UNITS) return SQLITE_TOOBIG;
        s = (*env)->GetStringChars(env, (jstring)v, NULL);
        if (!s) return SQLITE_NOMEM;
        r = sqlite3_bind_text16(st, i, len ? (const void *)s : (const void *)EMPTY, (int)len * 2, SQLITE_TRANSIENT);
        (*env)->ReleaseStringChars(env, (jstring)v, s);
        return r;
    }
    if ((*env)->IsInstanceOf(env, v, cLong) || (*env)->IsInstanceOf(env, v, cInteger) || (*env)->IsInstanceOf(env, v, cShort) || (*env)->IsInstanceOf(env, v, cByte))
        return sqlite3_bind_int64(st, i, (sqlite3_int64)(*env)->CallLongMethod(env, v, mLongValue));
    if ((*env)->IsInstanceOf(env, v, cDouble) || (*env)->IsInstanceOf(env, v, cFloat))
        return sqlite3_bind_double(st, i, (*env)->CallDoubleMethod(env, v, mDoubleValue));
    if ((*env)->IsInstanceOf(env, v, cBoolean)) return sqlite3_bind_int(st, i, (*env)->CallBooleanMethod(env, v, mBooleanValue) ? 1 : 0);
    if ((*env)->IsInstanceOf(env, v, cBytes)) {
        jsize len = (*env)->GetArrayLength(env, (jbyteArray)v);
        jbyte *b = (*env)->GetByteArrayElements(env, (jbyteArray)v, NULL);
        int r;
        if (!b) return SQLITE_NOMEM;
        r = sqlite3_bind_blob(st, i, b, len, SQLITE_TRANSIENT);
        (*env)->ReleaseByteArrayElements(env, (jbyteArray)v, b, JNI_ABORT);
        return r;
    }
    return SQLITE_MISMATCH;
}

/* Runs one statement that only reads. Returns a java.util.ArrayList: element 0 is a String[] of column names, then one
 * Object[] per row (Long, Double, String, byte[] or null). SQL errors, writes and unsupported parameter types throw
 * IllegalArgumentException. */
JNIEXPORT jobject JNICALL Java_com_dpls_sdk_ProtectedDatabase_nQuery(JNIEnv *env, jclass cls, jlong h, jstring sql, jobjectArray params) {
    sqlite3 *db = (sqlite3 *)(intptr_t)h;
    sqlite3_stmt *st = NULL;
    jobject list = NULL;
    jobjectArray names;
    const jchar *q;
    jsize qlen;
    int i, cols, r, np;
    (void)cls;
    if (!db || !sql) {
        throw_arg(env, "the database is closed");
        return NULL;
    }
    qlen = (*env)->GetStringLength(env, sql);
    if (qlen > MAX_TEXT_UNITS) {
        throw_arg(env, "the SQL statement is too long");
        return NULL;
    }
    q = (*env)->GetStringChars(env, sql, NULL);
    if (!q) return NULL;
    r = sqlite3_prepare16_v2(db, qlen ? (const void *)q : (const void *)EMPTY, (int)qlen * 2, &st, NULL);
    (*env)->ReleaseStringChars(env, sql, q);
    if (r != SQLITE_OK || !st || !sqlite3_stmt_readonly(st)) {
        /* the authorizer refuses writes; VACUUM INTO is not seen by it, so read-only is also checked here */
        throw_arg(env, r != SQLITE_OK ? sqlite3_errmsg(db) : !st ? "no SQL statement given" : "only statements that read are allowed");
        sqlite3_finalize(st);
        return NULL;
    }
    np = params ? (*env)->GetArrayLength(env, params) : 0;
    if (np != sqlite3_bind_parameter_count(st)) {
        throw_arg(env, "the number of parameters does not match the statement");
        goto done;
    }
    for (i = 0; i < np; i++) {
        jobject v = (*env)->GetObjectArrayElement(env, params, i);
        r = bind(env, st, i + 1, v);
        if (v) (*env)->DeleteLocalRef(env, v);
        if ((*env)->ExceptionCheck(env)) goto done;
        if (r != SQLITE_OK) {
            throw_arg(env, r == SQLITE_MISMATCH ? "parameters must be Long, Integer, Double, String, Boolean, byte[] or null"
                         : r == SQLITE_TOOBIG ? "a parameter is too long" : sqlite3_errmsg(db));
            goto done;
        }
    }
    list = (*env)->NewObject(env, cList, mListNew);
    if (!list) goto done;
    cols = sqlite3_column_count(st);
    names = (*env)->NewObjectArray(env, cols, cString, NULL);
    if (!names) goto fail;
    for (i = 0; i < cols; i++) {
        const jchar *nm = (const jchar *)sqlite3_column_name16(st, i);
        jsize len = 0;
        jstring s;
        if (nm)
            while (nm[len]) len++; /* UTF-16 units (wchar_t is 32-bit on Linux, so no wcslen) */
        s = (*env)->NewString(env, nm ? nm : EMPTY, len);
        if (!s) goto fail;
        (*env)->SetObjectArrayElement(env, names, i, s);
        (*env)->DeleteLocalRef(env, s);
    }
    (*env)->CallBooleanMethod(env, list, mListAdd, names);
    (*env)->DeleteLocalRef(env, names);
    if ((*env)->ExceptionCheck(env)) goto fail;
    while ((r = sqlite3_step(st)) == SQLITE_ROW) {
        jobjectArray row = (*env)->NewObjectArray(env, cols, cObject, NULL);
        if (!row) goto fail;
        for (i = 0; i < cols; i++) {
            jobject v = NULL;
            switch (sqlite3_column_type(st, i)) {
            case SQLITE_INTEGER:
                v = (*env)->CallStaticObjectMethod(env, cLong, mLongOf, (jlong)sqlite3_column_int64(st, i));
                break;
            case SQLITE_FLOAT:
                v = (*env)->CallStaticObjectMethod(env, cDouble, mDoubleOf, (jdouble)sqlite3_column_double(st, i));
                break;
            case SQLITE_TEXT: {
                const jchar *t = (const jchar *)sqlite3_column_text16(st, i);
                int bytes = sqlite3_column_bytes16(st, i);
                if (!t) {
                    (*env)->DeleteLocalRef(env, row);
                    throw_arg(env, "out of memory reading a text value");
                    goto fail;
                }
                v = (*env)->NewString(env, t, bytes / 2);
                break;
            }
            case SQLITE_BLOB: {
                const void *b = sqlite3_column_blob(st, i);
                int len = sqlite3_column_bytes(st, i);
                v = (*env)->NewByteArray(env, len);
                if (v && len) (*env)->SetByteArrayRegion(env, (jbyteArray)v, 0, len, (const jbyte *)b);
                break;
            }
            default:
                break;
            }
            if ((*env)->ExceptionCheck(env)) {
                (*env)->DeleteLocalRef(env, row);
                goto fail;
            }
            (*env)->SetObjectArrayElement(env, row, i, v);
            if (v) (*env)->DeleteLocalRef(env, v);
        }
        (*env)->CallBooleanMethod(env, list, mListAdd, row);
        (*env)->DeleteLocalRef(env, row);
        if ((*env)->ExceptionCheck(env)) goto fail;
    }
    if (r != SQLITE_DONE) {
        throw_arg(env, sqlite3_errmsg(db));
        goto fail;
    }
    goto done;
fail:
    if (list) (*env)->DeleteLocalRef(env, list);
    list = NULL;
done:
    sqlite3_finalize(st);
    return list;
}

JNIEXPORT void JNICALL Java_com_dpls_sdk_ProtectedDatabase_nClose(JNIEnv *env, jclass cls, jlong h) {
    (void)env;
    (void)cls;
    if (h) sqlite3_close_v2((sqlite3 *)(intptr_t)h);
}
