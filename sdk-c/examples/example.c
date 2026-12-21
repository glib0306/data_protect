/* Typical integration of the DPLS C SDK in a licensed product.
 *
 *   example STATE_DIR ROOT_HEX [license.perm] [file.edb out.bin]
 *
 * Build (Windows, from sdk-c):  zig cc -Iinclude -o example.exe examples\example.c src\dpls.c src\cbor.c src\crypto.c src\platform.c -lbcrypt -lcrypt32
 * Build (Linux/macOS):           make && cc -Iinclude -o example examples/example.c build/libdpls.a
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dpls.h"

static int hex32(const char *s, uint8_t out[32]) {
    int i;
    if (strlen(s) < 64) return -1;
    for (i = 0; i < 32; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static uint8_t *slurp(const char *path, size_t *n) {
    FILE *f = fopen(path, "rb");
    uint8_t *buf = NULL;
    long len;
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) == 0 && (len = ftell(f)) >= 0 && fseek(f, 0, SEEK_SET) == 0 && (buf = (uint8_t *)malloc((size_t)len + 1)) != NULL) {
        *n = fread(buf, 1, (size_t)len, f);
    }
    fclose(f);
    return buf;
}

int main(int argc, char **argv) {
    uint8_t root[1][32];
    dpls_client *c = NULL;
    dpls_status rc;
    dpls_license_status st;
    char device_id[33];
    int allowed;

    if (argc < 3 || hex32(argv[2], root[0])) {
        fprintf(stderr, "usage: example STATE_DIR ROOT_HEX [license.perm] [file.edb out.bin]\n");
        return 2;
    }
    /* 1. Open the state folder with the issuer's root key as trust anchor. */
    rc = dpls_open(&c, argv[1], "agri", "2.1.0", (const uint8_t(*)[32])root, 1, "auto");
    if (rc) goto fail;

    /* 2. First run: create the device identity and an activation request for the issuer. */
    if ((rc = dpls_generate_device_keys(c, device_id)) != DPLS_OK) goto fail;
    printf("device %s\n", device_id);
    if ((rc = dpls_get_license_status(c, &st)) != DPLS_OK) goto fail;
    if (st == DPLS_UNLICENSED && argc < 4) {
        uint8_t *req;
        size_t n;
        FILE *f;
        if ((rc = dpls_create_activation_request(c, "PO-1234", &req, &n)) != DPLS_OK) goto fail;
        f = fopen("device.req", "wb");
        if (f) {
            fwrite(req, 1, n, f);
            fclose(f);
        }
        dpls_free(req);
        printf("wrote device.req: send it to the publisher\n");
        dpls_close(c);
        return 0;
    }

    /* 3. Install the permission file the issuer returned. */
    if (argc >= 4) {
        size_t n = 0;
        uint8_t *perm = slurp(argv[3], &n);
        if (!perm) {
            fprintf(stderr, "cannot read %s\n", argv[3]);
            dpls_close(c);
            return 1;
        }
        rc = dpls_activate_license(c, perm, n, &st);
        free(perm);
        if (rc) goto fail;
    }
    printf("licence status: %s\n", dpls_status_name(st));

    /* 4. Check entitlements before each protected operation. */
    if ((rc = dpls_check_permission(c, "query", "crops", "yield", 0, &allowed)) != DPLS_OK) goto fail;
    printf("query crops.yield: %s\n", allowed ? "allowed" : "denied");

    /* 5. Decrypt protected content (authenticated, written atomically). */
    if (argc >= 6) {
        if ((rc = dpls_decrypt_to_file(c, argv[4], argv[5])) != DPLS_OK) goto fail;
        printf("decrypted %s\n", argv[5]);
    }
    dpls_close(c);
    return 0;

fail:
    /* Every failure carries one of the shared DPLS error codes. */
    fprintf(stderr, "%s: %s\n", dpls_error_code(rc), dpls_last_error(c));
    dpls_close(c);
    return 1;
}
