/* POSIX.1-2008 for O_CLOEXEC, fileno and strdup under strict C99 (ignored on Windows). */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "platform.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <ncrypt.h>
#include <io.h>
#include <fcntl.h>
#include <sys/stat.h>
#else
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#endif

/* insertion sort, byte order (same as Java's Arrays.sort on ASCII names) */
static void sort_names(char **names, size_t count) {
    size_t i, j;
    for (i = 1; i < count; i++)
        for (j = i; j > 0 && strcmp(names[j - 1], names[j]) > 0; j--) {
            char *t = names[j];
            names[j] = names[j - 1];
            names[j - 1] = t;
        }
}

int64_t plat_now(void) { return (int64_t)time(NULL); }

int64_t plat_monotonic_ms(void) {
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
}

const char *plat_name(void) {
#if defined(_WIN32)
    return "win32";
#elif defined(__APPLE__)
    return "darwin";
#elif defined(__linux__)
    return "linux";
#elif defined(__FreeBSD__)
    return "freebsd";
#else
    return "unknown";
#endif
}

#ifdef _WIN32

static wchar_t *wide(const char *s) {
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
    wchar_t *w;
    if (n <= 0) return NULL;
    w = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (w && MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, w, n) != n) {
        free(w);
        return NULL;
    }
    return w;
}

static char *narrow(const wchar_t *w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    char *s;
    if (n <= 0) return NULL;
    s = (char *)malloc((size_t)n);
    if (s && WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL) != n) {
        free(s);
        return NULL;
    }
    return s;
}

int plat_random(void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    while (n) {
        ULONG k = n > 0x10000000 ? 0x10000000 : (ULONG)n;
        if (BCryptGenRandom(NULL, p, k, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return -1;
        p += k;
        n -= k;
    }
    return 0;
}

FILE *plat_fopen(const char *path, const char *mode) {
    wchar_t *w = wide(path), *m = wide(mode);
    FILE *f = (w && m) ? _wfopen(w, m) : NULL;
    free(w);
    free(m);
    return f;
}

int plat_exists(const char *path) {
    wchar_t *w = wide(path);
    DWORD a = w ? GetFileAttributesW(w) : INVALID_FILE_ATTRIBUTES;
    free(w);
    return a != INVALID_FILE_ATTRIBUTES;
}

int plat_is_dir(const char *path) {
    wchar_t *w = wide(path);
    DWORD a = w ? GetFileAttributesW(w) : INVALID_FILE_ATTRIBUTES;
    free(w);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

static int mkdir1(const char *path) {
    wchar_t *w = wide(path);
    int ok = w && (CreateDirectoryW(w, NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
    free(w);
    return ok ? 0 : -1;
}

int plat_rename_replace(const char *from, const char *to) {
    wchar_t *a = wide(from), *b = wide(to);
    int ok = a && b && MoveFileExW(a, b, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    free(a);
    free(b);
    return ok ? 0 : -1;
}

int plat_remove(const char *path) {
    wchar_t *w = wide(path);
    int ok = w && DeleteFileW(w);
    free(w);
    return ok ? 0 : -1;
}

int plat_fsync(FILE *f) {
    if (fflush(f)) return -1;
    return _commit(_fileno(f)) == 0 ? 0 : -1;
}

int plat_write_new(const char *path, const void *data, size_t n) {
    wchar_t *w = wide(path);
    HANDLE h;
    DWORD done = 0;
    int ok;
    if (!w) return -1;
    h = CreateFileW(w, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    free(w);
    if (h == INVALID_HANDLE_VALUE) return -1;
    ok = WriteFile(h, data, (DWORD)n, &done, NULL) && done == (DWORD)n && FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok) plat_remove(path);
    return ok ? 0 : -1;
}

int plat_list_dir(const char *dir, const char *suffix, char ***names, size_t *count) {
    size_t dl = strlen(dir), sl = strlen(suffix), cap = 0;
    char *pattern = (char *)malloc(dl + 3);
    wchar_t *w;
    WIN32_FIND_DATAW fd;
    HANDLE h;
    *names = NULL;
    *count = 0;
    if (!pattern) return -1;
    memcpy(pattern, dir, dl);
    memcpy(pattern + dl, "\\*", 3);
    w = wide(pattern);
    free(pattern);
    if (!w) return -1;
    h = FindFirstFileW(w, &fd);
    free(w);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        char *s;
        size_t l;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        s = narrow(fd.cFileName);
        if (!s) continue;
        l = strlen(s);
        if (l < sl || strcmp(s + l - sl, suffix) != 0) {
            free(s);
            continue;
        }
        if (*count == cap) {
            char **g = (char **)realloc(*names, (cap = cap ? cap * 2 : 16) * sizeof(char *));
            if (!g) {
                free(s);
                break;
            }
            *names = g;
        }
        (*names)[(*count)++] = s;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    sort_names(*names, *count);
    return 0;
}
#else

int plat_random(void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    while (n) {
        ssize_t k = read(fd, p, n);
        if (k <= 0) {
            if (k < 0 && errno == EINTR) continue;
            close(fd);
            return -1;
        }
        p += k;
        n -= (size_t)k;
    }
    close(fd);
    return 0;
}

FILE *plat_fopen(const char *path, const char *mode) { return fopen(path, mode); }

int plat_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

int plat_is_dir(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static int mkdir1(const char *path) { return (mkdir(path, 0700) == 0 || errno == EEXIST) ? 0 : -1; }

int plat_rename_replace(const char *from, const char *to) { return rename(from, to) == 0 ? 0 : -1; }

int plat_remove(const char *path) { return remove(path) == 0 ? 0 : -1; }

int plat_fsync(FILE *f) {
    if (fflush(f)) return -1;
    return fsync(fileno(f)) == 0 ? 0 : -1;
}

int plat_write_new(const char *path, const void *data, size_t n) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    const uint8_t *p = (const uint8_t *)data;
    size_t left = n;
    if (fd < 0) return -1;
    while (left) {
        ssize_t k = write(fd, p, left);
        if (k <= 0) {
            if (k < 0 && errno == EINTR) continue;
            close(fd);
            remove(path);
            return -1;
        }
        p += k;
        left -= (size_t)k;
    }
    if (fsync(fd) != 0) {
        close(fd);
        remove(path);
        return -1;
    }
    close(fd);
    return 0;
}

int plat_list_dir(const char *dir, const char *suffix, char ***names, size_t *count) {
    size_t sl = strlen(suffix), cap = 0;
    DIR *d = opendir(dir);
    struct dirent *e;
    *names = NULL;
    *count = 0;
    if (!d) return 0;
    while ((e = readdir(d)) != NULL) {
        size_t l = strlen(e->d_name);
        char *s;
        if (l < sl || strcmp(e->d_name + l - sl, suffix) != 0) continue;
        s = strdup(e->d_name);
        if (!s) break;
        if (*count == cap) {
            char **g = (char **)realloc(*names, (cap = cap ? cap * 2 : 16) * sizeof(char *));
            if (!g) {
                free(s);
                break;
            }
            *names = g;
        }
        (*names)[(*count)++] = s;
    }
    closedir(d);
    sort_names(*names, *count);
    return 0;
}
#endif

void plat_free_list(char **names, size_t count) {
    size_t i;
    for (i = 0; i < count; i++) free(names[i]);
    free(names);
}

int plat_mkdirs(const char *path) {
    size_t n = strlen(path), i;
    char *p;
    int rc;
    if (plat_is_dir(path)) return 0;
    p = (char *)malloc(n + 1);
    if (!p) return -1;
    memcpy(p, path, n + 1);
    for (i = 1; i < n; i++) {
        if (p[i] == '/' || p[i] == '\\') {
            char c = p[i];
            if (i == 2 && p[1] == ':') continue; /* drive root */
            p[i] = 0;
            if (!plat_is_dir(p)) mkdir1(p);
            p[i] = c;
        }
    }
    rc = mkdir1(p);
    free(p);
    return rc == 0 && plat_is_dir(path) ? 0 : -1;
}

int plat_read_file(const char *path, uint8_t **out, size_t *n, size_t max) {
    FILE *f;
    uint8_t *buf = NULL;
    size_t len = 0, cap = 0;
    *out = NULL;
    *n = 0;
    f = plat_fopen(path, "rb");
    if (!f) return plat_exists(path) ? -2 : -1;
    for (;;) {
        size_t k;
        if (len == cap) {
            uint8_t *g;
            cap = cap ? cap * 2 : 4096;
            if (cap > max + 1) cap = max + 1;
            if (cap <= len) {
                fclose(f);
                if (buf) { memset(buf, 0, len); free(buf); }
                return -3;
            }
            g = (uint8_t *)malloc(cap);
            if (!g) {
                fclose(f);
                if (buf) { memset(buf, 0, len); free(buf); }
                return -2;
            }
            if (buf) {
                memcpy(g, buf, len);
                memset(buf, 0, len);
                free(buf);
            }
            buf = g;
        }
        k = fread(buf + len, 1, cap - len, f);
        len += k;
        if (k == 0) break;
    }
    if (ferror(f)) {
        fclose(f);
        if (buf) { memset(buf, 0, len); free(buf); }
        return -2;
    }
    fclose(f);
    if (len > max) {
        memset(buf, 0, len);
        free(buf);
        return -3;
    }
    if (!buf) buf = (uint8_t *)malloc(1);
    *out = buf;
    *n = len;
    return 0;
}

int plat_write_atomic(const char *path, const void *data, size_t n) {
    size_t pl = strlen(path);
    char *tmp = (char *)malloc(pl + 5);
    FILE *f;
    int ok;
    if (!tmp) return -1;
    memcpy(tmp, path, pl);
    memcpy(tmp + pl, ".tmp", 5);
    f = plat_fopen(tmp, "wb");
    if (!f) {
        free(tmp);
        return -1;
    }
    ok = fwrite(data, 1, n, f) == n && plat_fsync(f) == 0;
    ok = (fclose(f) == 0) && ok;
    if (ok) ok = plat_rename_replace(tmp, path) == 0;
    if (!ok) plat_remove(tmp);
    free(tmp);
    return ok ? 0 : -1;
}

#ifdef _WIN32
int plat_has_dpapi(void) { return 1; }

int plat_dpapi(const uint8_t *in, size_t n, int protect, uint8_t **out, size_t *outn) {
    static const char entropy[] = "dpls-device-v2";
    DATA_BLOB din, dout, ent;
    BOOL ok;
    din.pbData = (BYTE *)in;
    din.cbData = (DWORD)n;
    ent.pbData = (BYTE *)entropy;
    ent.cbData = (DWORD)(sizeof entropy - 1);
    dout.pbData = NULL;
    dout.cbData = 0;
    ok = protect ? CryptProtectData(&din, L"", &ent, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &dout)
                 : CryptUnprotectData(&din, NULL, &ent, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &dout);
    if (!ok) return -2;
    *out = (uint8_t *)malloc(dout.cbData ? dout.cbData : 1);
    if (!*out) {
        SecureZeroMemory(dout.pbData, dout.cbData);
        LocalFree(dout.pbData);
        return -2;
    }
    memcpy(*out, dout.pbData, dout.cbData);
    *outn = dout.cbData;
    SecureZeroMemory(dout.pbData, dout.cbData);
    LocalFree(dout.pbData);
    return 0;
}

static int tpm_open(NCRYPT_PROV_HANDLE *prov) {
    return NCryptOpenStorageProvider(prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) == 0 ? 0 : -1;
}

int plat_has_tpm(void) {
    NCRYPT_PROV_HANDLE prov;
    if (tpm_open(&prov)) return 0;
    NCryptFreeObject(prov);
    return 1;
}

int plat_tpm(const char *key_name, const uint8_t *in, size_t n, int protect, uint8_t **out, size_t *outn) {
    NCRYPT_PROV_HANDLE prov = 0;
    NCRYPT_KEY_HANDLE key = 0;
    BCRYPT_OAEP_PADDING_INFO pad;
    wchar_t *name = wide(key_name);
    DWORD len = 0, bits = 2048;
    SECURITY_STATUS st;
    int rc = -2;
    *out = NULL;
    *outn = 0;
    if (!name) return -2;
    if (tpm_open(&prov)) {
        free(name);
        return -1;
    }
    if (protect) {
        st = NCryptCreatePersistedKey(prov, &key, BCRYPT_RSA_ALGORITHM, name, 0, NCRYPT_OVERWRITE_KEY_FLAG);
        if (st == 0) st = NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, (PBYTE)&bits, sizeof bits, 0);
        if (st == 0) st = NCryptFinalizeKey(key, 0);
    } else {
        st = NCryptOpenKey(prov, &key, name, 0, 0);
    }
    if (st != 0) goto done;
    pad.pszAlgId = BCRYPT_SHA256_ALGORITHM;
    pad.pbLabel = NULL;
    pad.cbLabel = 0;
    st = protect ? NCryptEncrypt(key, (PBYTE)in, (DWORD)n, &pad, NULL, 0, &len, NCRYPT_PAD_OAEP_FLAG)
                 : NCryptDecrypt(key, (PBYTE)in, (DWORD)n, &pad, NULL, 0, &len, NCRYPT_PAD_OAEP_FLAG);
    if (st != 0) goto done;
    *out = (uint8_t *)malloc(len ? len : 1);
    if (!*out) goto done;
    st = protect ? NCryptEncrypt(key, (PBYTE)in, (DWORD)n, &pad, *out, len, &len, NCRYPT_PAD_OAEP_FLAG)
                 : NCryptDecrypt(key, (PBYTE)in, (DWORD)n, &pad, *out, len, &len, NCRYPT_PAD_OAEP_FLAG);
    if (st != 0) {
        SecureZeroMemory(*out, len);
        free(*out);
        *out = NULL;
        goto done;
    }
    *outn = len;
    rc = 0;
done:
    if (rc && protect && key) { /* do not leave an unusable key behind */
        NCryptDeleteKey(key, 0);
        key = 0;
    }
    if (key) NCryptFreeObject(key);
    NCryptFreeObject(prov);
    free(name);
    return rc;
}

int plat_tpm_delete(const char *key_name) {
    NCRYPT_PROV_HANDLE prov;
    NCRYPT_KEY_HANDLE key;
    wchar_t *name = wide(key_name);
    int rc = -2;
    if (!name) return -2;
    if (tpm_open(&prov)) {
        free(name);
        return -1;
    }
    if (NCryptOpenKey(prov, &key, name, 0, 0) == 0) rc = NCryptDeleteKey(key, 0) == 0 ? 0 : -2;
    NCryptFreeObject(prov);
    free(name);
    return rc;
}
#else
int plat_has_dpapi(void) { return 0; }

int plat_dpapi(const uint8_t *in, size_t n, int protect, uint8_t **out, size_t *outn) {
    (void)in; (void)n; (void)protect; (void)out; (void)outn;
    return -1;
}

int plat_has_tpm(void) { return 0; }

int plat_tpm(const char *key_name, const uint8_t *in, size_t n, int protect, uint8_t **out, size_t *outn) {
    (void)key_name; (void)in; (void)n; (void)protect; (void)out; (void)outn;
    return -1;
}

int plat_tpm_delete(const char *key_name) {
    (void)key_name;
    return -1;
}
#endif

/* ---------------------------------------------------------------- HTTP client (site licence server) */

#ifdef _WIN32
typedef SOCKET sock_t;
#define BAD_SOCK INVALID_SOCKET
#define close_sock closesocket
#else
typedef int sock_t;
#define BAD_SOCK (-1)
#define close_sock close
#endif

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

static int lower(int ch) { return ch >= 'A' && ch <= 'Z' ? ch + 32 : ch; }

static int prefix_ci(const char *s, size_t n, const char *pre) {
    size_t i;
    for (i = 0; pre[i]; i++)
        if (i >= n || lower((unsigned char)s[i]) != lower((unsigned char)pre[i])) return 0;
    return 1;
}

static void set_why(char *why, size_t len, const char *msg) {
    if (why && len) {
        strncpy(why, msg, len - 1);
        why[len - 1] = 0;
    }
}

static int set_blocking(sock_t s, int blocking) {
#ifdef _WIN32
    u_long nb = blocking ? 0 : 1;
    return ioctlsocket(s, FIONBIO, &nb) == 0 ? 0 : -1;
#else
    int fl = fcntl(s, F_GETFL, 0);
    if (fl < 0) return -1;
    return fcntl(s, F_SETFL, blocking ? (fl & ~O_NONBLOCK) : (fl | O_NONBLOCK));
#endif
}

/* Connects to one address within timeout_ms; on success the socket is blocking with send/receive timeouts. */
static sock_t connect_one(const struct addrinfo *ai, int timeout_ms) {
    fd_set wr;
    struct timeval tv;
    int r, soerr = 0;
    socklen_t len = sizeof soerr;
    sock_t s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (s == BAD_SOCK) return BAD_SOCK;
#if defined(SO_NOSIGPIPE)
    {
        int one = 1;
        setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, (const char *)&one, sizeof one);
    }
#endif
    if (set_blocking(s, 0)) goto bad;
    r = connect(s, ai->ai_addr, (int)ai->ai_addrlen);
    if (r != 0) {
#ifdef _WIN32
        if (WSAGetLastError() != WSAEWOULDBLOCK) goto bad;
#else
        if (errno != EINPROGRESS) goto bad;
#endif
        FD_ZERO(&wr);
        FD_SET(s, &wr);
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        if (select((int)s + 1, NULL, &wr, NULL, &tv) != 1) goto bad;
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&soerr, &len) || soerr) goto bad;
    }
    if (set_blocking(s, 1)) goto bad;
    {
#ifdef _WIN32
        DWORD t = (DWORD)timeout_ms;
#else
        struct timeval t;
        t.tv_sec = timeout_ms / 1000;
        t.tv_usec = (timeout_ms % 1000) * 1000;
#endif
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&t, sizeof t);
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&t, sizeof t);
    }
    return s;
bad:
    close_sock(s);
    return BAD_SOCK;
}

static int send_all(sock_t s, const void *data, size_t n) {
    const char *p = (const char *)data;
    while (n) {
        int chunk = n > 65536 ? 65536 : (int)n;
        int w = (int)send(s, p, chunk, MSG_NOSIGNAL);
        if (w <= 0) return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

/* 1 when s has data (or end of stream) within ms milliseconds, else 0. */
static int wait_readable(sock_t s, int64_t ms) {
    fd_set rd;
    struct timeval tv;
#ifndef _WIN32
    if (s >= FD_SETSIZE) return 1; /* select cannot watch it; the socket's receive timeout still applies */
#endif
    if (ms > 3600000) ms = 3600000;
    FD_ZERO(&rd);
    FD_SET(s, &rd);
    tv.tv_sec = (long)(ms / 1000);
    tv.tv_usec = (long)(ms % 1000) * 1000;
    return select((int)s + 1, &rd, NULL, NULL, &tv) == 1;
}

/* Decodes a chunked body in place; returns its length or -1. */
static long dechunk(uint8_t *b, size_t n) {
    size_t in = 0, out = 0;
    for (;;) {
        size_t size = 0, digits = 0;
        while (in < n) {
            int ch = lower(b[in]), v = ch >= '0' && ch <= '9' ? ch - '0' : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10 : -1;
            if (v < 0) break;
            if (size > ((size_t)-1 >> 4)) return -1;
            size = size * 16 + (size_t)v;
            in++;
            digits++;
        }
        if (!digits) return -1;
        while (in < n && b[in] != '\n') in++; /* chunk extensions */
        if (in >= n) return -1;
        in++;
        if (size == 0) return (long)out;
        if (size > n - in) return -1;
        memmove(b + out, b + in, size);
        out += size;
        in += size;
        if (in < n && b[in] == '\r') in++;
        if (in >= n || b[in] != '\n') return -1;
        in++;
    }
}

/* Reads a decimal number of at most 15 digits (no sign) after optional spaces and tabs; the value must be followed by
 * optional spaces or tabs and then CR or LF. Returns -1 otherwise. */
static long long header_number(const uint8_t *p, const uint8_t *end) {
    long long v = 0;
    int digits = 0;
    while (p < end && (*p == ' ' || *p == '\t')) p++;
    while (p < end && *p >= '0' && *p <= '9') {
        if (++digits > 15) return -1;
        v = v * 10 + (*p++ - '0');
    }
    if (!digits) return -1;
    while (p < end && (*p == ' ' || *p == '\t')) p++;
    if (p < end && *p != '\r' && *p != '\n') return -1;
    return v;
}

int plat_http_parse_reply(uint8_t *buf, size_t len, size_t max_reply, int *status, char *reply_type, size_t reply_type_len,
                          size_t *body_n, char *why, size_t why_len) {
    size_t hl, i;
    long long clen = -1;
    int chunked = 0;
    *status = 0;
    *body_n = 0;
    if (reply_type_len) reply_type[0] = 0;
    /* status line: "HTTP/1.x NNN" */
    for (hl = 0; hl + 3 < len && memcmp(buf + hl, "\r\n\r\n", 4); hl++) {}
    if (hl + 3 >= len || hl < 12 || !prefix_ci((const char *)buf, len, "HTTP/1.") || buf[8] != ' ' || buf[9] < '1' || buf[9] > '5' ||
        buf[10] < '0' || buf[10] > '9' || buf[11] < '0' || buf[11] > '9' || (buf[12] != ' ' && buf[12] != '\r')) {
        set_why(why, why_len, "not an HTTP reply");
        return -3;
    }
    *status = (buf[9] - '0') * 100 + (buf[10] - '0') * 10 + (buf[11] - '0');
    /* headers: each starts after a LF and ends before the blank line at hl */
    for (i = 0; i < hl; i++) {
        const uint8_t *line, *end = buf + hl;
        size_t rest;
        if (buf[i] != '\n') continue;
        line = buf + i + 1;
        rest = hl - (i + 1);
        if (prefix_ci((const char *)line, rest, "content-length:")) {
            long long v = header_number(line + 15, end);
            if (v < 0 || (clen >= 0 && v != clen)) {
                set_why(why, why_len, "bad Content-Length");
                return -3;
            }
            clen = v;
        } else if (prefix_ci((const char *)line, rest, "transfer-encoding:")) {
            const uint8_t *v = line + 18;
            while (v < end && (*v == ' ' || *v == '\t')) v++;
            if (!prefix_ci((const char *)v, (size_t)(end - v), "chunked")) {
                set_why(why, why_len, "unsupported Transfer-Encoding");
                return -3;
            }
            chunked = 1;
        } else if (prefix_ci((const char *)line, rest, "content-type:") && reply_type_len) {
            const uint8_t *v = line + 13;
            size_t k = 0;
            while (v < end && (*v == ' ' || *v == '\t')) v++;
            while (v + k < end && v[k] != '\r' && v[k] != '\n' && k + 1 < reply_type_len) {
                reply_type[k] = (char)v[k];
                k++;
            }
            reply_type[k] = 0;
        }
    }
    hl += 4;
    len -= hl;
    memmove(buf, buf + hl, len);
    if (chunked) {
        long dl = dechunk(buf, len);
        if (dl < 0) {
            set_why(why, why_len, "malformed chunked reply");
            return -3;
        }
        len = (size_t)dl;
    } else if (clen >= 0) {
        if ((unsigned long long)clen > len) {
            set_why(why, why_len, "reply cut short");
            return -2;
        }
        len = (size_t)clen;
    }
    if (len > max_reply) {
        set_why(why, why_len, "reply too large");
        return -3;
    }
    *body_n = len;
    return 0;
}

int plat_http_post(const char *url, const char *path, const char *content_type, const uint8_t *body, size_t n, int timeout_ms,
                   size_t max_reply, int *status, char *reply_type, size_t reply_type_len, uint8_t **reply, size_t *reply_n,
                   char *why, size_t why_len) {
    char host[256], port[8], head[1024];
    const char *h, *he, *pe;
    struct addrinfo hints, *res = NULL, *ai;
    sock_t s = BAD_SOCK;
    uint8_t *buf = NULL;
    size_t cap, len = 0;
    int rc = -2, hn;
    int64_t deadline;
    *reply = NULL;
    *reply_n = 0;
    *status = 0;
    if (reply_type_len) reply_type[0] = 0;
    /* http://host[:port][/...]; host may be [IPv6] */
    if (!url || !prefix_ci(url, strlen(url), "http://")) {
        set_why(why, why_len, "not an http:// URL");
        return -1;
    }
    h = url + 7;
    if (*h == '[') {
        he = strchr(h, ']');
        if (!he) goto badurl;
        h++;
        pe = he + 1;
    } else {
        for (he = h; *he && *he != ':' && *he != '/' && *he != '?' && *he != '#'; he++)
            if (*he == '@') goto badurl;
        pe = he;
    }
    if (he == h || (size_t)(he - h) >= sizeof host) goto badurl;
    memcpy(host, h, (size_t)(he - h));
    host[he - h] = 0;
    strcpy(port, "80");
    if (*pe == ':') {
        size_t pl = 0;
        long pv = 0;
        for (pe++; pe[pl] >= '0' && pe[pl] <= '9'; pl++) {
            pv = pv * 10 + (pe[pl] - '0');
            if (pv > 65535) goto badurl;
        }
        if (!pl || pv < 1) goto badurl;
        memcpy(port, pe, pl);
        port[pl] = 0;
        pe += pl;
    }
    if (*pe && *pe != '/' && *pe != '?' && *pe != '#') goto badurl;

#ifdef _WIN32
    {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa)) {
            set_why(why, why_len, "Winsock unavailable");
            return -2;
        }
    }
#endif
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) || !res) {
        set_why(why, why_len, "cannot resolve the server name");
        goto done;
    }
    for (ai = res; ai && s == BAD_SOCK; ai = ai->ai_next) s = connect_one(ai, timeout_ms);
    if (s == BAD_SOCK) {
        set_why(why, why_len, "cannot connect to the server");
        goto done;
    }
    hn = snprintf(head, sizeof head,
                  "POST %s HTTP/1.1\r\nHost: %s%s%s:%s\r\nContent-Type: %s\r\nContent-Length: %lu\r\nConnection: close\r\nUser-Agent: dpls-c/1\r\n\r\n",
                  path, strchr(host, ':') ? "[" : "", host, strchr(host, ':') ? "]" : "", port, content_type, (unsigned long)n);
    if (hn < 0 || (size_t)hn >= sizeof head) {
        set_why(why, why_len, "request header too long");
        rc = -1;
        goto done;
    }
    if (send_all(s, head, (size_t)hn) || (n && send_all(s, body, n))) {
        set_why(why, why_len, "the server closed the connection");
        goto done;
    }
    cap = 65536 + max_reply;
    buf = (uint8_t *)malloc(cap + 1);
    if (!buf) {
        set_why(why, why_len, "out of memory");
        goto done;
    }
    /* The whole reply must arrive within timeout_ms, so a server that sends a byte now and then cannot hold the caller. */
    deadline = plat_monotonic_ms() + timeout_ms;
    for (;;) {
        int r;
        int64_t left = deadline - plat_monotonic_ms();
        if (len == cap) {
            set_why(why, why_len, "reply too large");
            rc = -3;
            goto done;
        }
        if (left <= 0 || !wait_readable(s, left)) {
            set_why(why, why_len, "no answer (timed out)");
            goto done;
        }
        r = (int)recv(s, (char *)buf + len, (int)(cap - len > 65536 ? 65536 : cap - len), 0);
        if (r < 0) {
            set_why(why, why_len, "no answer (timed out or reset)");
            goto done;
        }
        if (r == 0) break;
        len += (size_t)r;
    }
    buf[len] = 0;
    rc = plat_http_parse_reply(buf, len, max_reply, status, reply_type, reply_type_len, &len, why, why_len);
    if (rc) goto done;
    *reply = buf;
    *reply_n = len;
    buf = NULL;
done:
    free(buf);
    if (s != BAD_SOCK) close_sock(s);
    if (res) freeaddrinfo(res);
#ifdef _WIN32
    WSACleanup();
#endif
    return rc;
badurl:
    set_why(why, why_len, "malformed URL");
    return -1;
}

/* ---------------------------------------------------------------- file size, recursive delete (packages) */

#ifdef _WIN32

int plat_file_size(const char *path, uint64_t *size) {
    WIN32_FILE_ATTRIBUTE_DATA a;
    wchar_t *w = wide(path);
    int ok = w && GetFileAttributesExW(w, GetFileExInfoStandard, &a) && !(a.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY);
    free(w);
    if (!ok) return -1;
    *size = ((uint64_t)a.nFileSizeHigh << 32) | a.nFileSizeLow;
    return 0;
}

static int rmtree_w(const wchar_t *p, int depth) {
    DWORD a = GetFileAttributesW(p);
    int rc = 0;
    if (a == INVALID_FILE_ATTRIBUTES) return GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_PATH_NOT_FOUND ? 0 : -1;
    if ((a & FILE_ATTRIBUTE_DIRECTORY) && !(a & FILE_ATTRIBUTE_REPARSE_POINT)) {
        size_t n = wcslen(p);
        wchar_t *pat = (wchar_t *)malloc((n + 3) * sizeof(wchar_t));
        WIN32_FIND_DATAW fd;
        HANDLE h;
        if (!pat || depth > 64) {
            free(pat);
            return -1;
        }
        memcpy(pat, p, n * sizeof(wchar_t));
        memcpy(pat + n, L"\\*", 3 * sizeof(wchar_t));
        h = FindFirstFileW(pat, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                size_t k = wcslen(fd.cFileName);
                wchar_t *child;
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                child = (wchar_t *)malloc((n + k + 2) * sizeof(wchar_t));
                if (!child) {
                    rc = -1;
                    continue;
                }
                memcpy(child, p, n * sizeof(wchar_t));
                child[n] = L'\\';
                memcpy(child + n + 1, fd.cFileName, (k + 1) * sizeof(wchar_t));
                if (rmtree_w(child, depth + 1)) rc = -1;
                free(child);
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        free(pat);
        if (!RemoveDirectoryW(p)) rc = -1;
        return rc;
    }
    if (a & FILE_ATTRIBUTE_DIRECTORY) return RemoveDirectoryW(p) ? 0 : -1; /* a junction: remove the link, not its target */
    if (a & FILE_ATTRIBUTE_READONLY) SetFileAttributesW(p, a & ~(DWORD)FILE_ATTRIBUTE_READONLY);
    return DeleteFileW(p) ? 0 : -1;
}

int plat_rmtree(const char *path) {
    wchar_t *w = wide(path);
    int rc;
    if (!w) return -1;
    rc = rmtree_w(w, 0);
    free(w);
    return rc;
}

#else

int plat_file_size(const char *path, uint64_t *size) {
    struct stat st;
    if (stat(path, &st) != 0 || S_ISDIR(st.st_mode) || st.st_size < 0) return -1;
    *size = (uint64_t)st.st_size;
    return 0;
}

static int rmtree_at(const char *p, int depth) {
    struct stat st;
    int rc = 0;
    if (lstat(p, &st) != 0) return errno == ENOENT ? 0 : -1;
    if (S_ISDIR(st.st_mode)) { /* lstat: a symbolic link is removed, never followed */
        DIR *d;
        struct dirent *e;
        size_t n = strlen(p);
        if (depth > 64 || !(d = opendir(p))) return -1;
        while ((e = readdir(d)) != NULL) {
            size_t k = strlen(e->d_name);
            char *child;
            if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
            child = (char *)malloc(n + k + 2);
            if (!child) {
                rc = -1;
                continue;
            }
            memcpy(child, p, n);
            child[n] = '/';
            memcpy(child + n + 1, e->d_name, k + 1);
            if (rmtree_at(child, depth + 1)) rc = -1;
            free(child);
        }
        closedir(d);
        if (rmdir(p) != 0) rc = -1;
        return rc;
    }
    return unlink(p) == 0 ? 0 : -1;
}

int plat_rmtree(const char *path) { return rmtree_at(path, 0); }

#endif
