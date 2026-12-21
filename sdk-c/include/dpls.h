/*
 * DPLS Universal SDK, C edition (SRS §16).
 *
 * C99, no dependencies beyond the operating system (bcrypt, crypt32, ncrypt and ws2_32 on Windows).
 * Same file formats, error codes and state folder as the Node, Python and Java SDKs,
 * so they can share one folder:
 *   device.cbor        device identity (DPAPI-protected on Windows by default)
 *   clock.cbor         last trusted time, HMAC'd with a device-derived key (FR-215)
 *   license.perm       installed permission file
 *   revocations.rev    newest signed cumulative revocation list
 *   revocations.d/     every list that added something
 *
 * Scope: device keys, activation requests, licence verification and
 * entitlements, revocation lists, .edb decryption, seats leased from a site
 * licence server (dpls_acquire_lease) and signed product packages (dpls_apply_update).
 * SQLCipher products: use dpls_asset_key()
 * to obtain the raw key for the SQLCipher library.
 *
 * Every function returns DPLS_OK (0) or an error status; dpls_last_error() then
 * gives the message. A client handle is not thread-safe: use one per thread or
 * serialise calls.
 */
#ifndef DPLS_H
#define DPLS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DPLS_SDK_VERSION "0.1.0"

/* Build with -DDPLS_BUILD_DLL to export the API from a Windows DLL; define DPLS_DLL when
 * compiling against that DLL. Static linking and other platforms need neither. */
#if defined(_WIN32) && defined(DPLS_BUILD_DLL)
#define DPLS_API __declspec(dllexport)
#elif defined(_WIN32) && defined(DPLS_DLL)
#define DPLS_API __declspec(dllimport)
#else
#define DPLS_API
#endif

typedef enum {
    DPLS_OK = 0,
    /* shared with the other SDKs */
    DPLS_E_FORMAT_INVALID,
    DPLS_E_FORMAT_UNSUPPORTED_VERSION,
    DPLS_E_SIGNATURE_INVALID,
    DPLS_E_ISSUER_UNTRUSTED,
    DPLS_E_KEY_REVOKED,
    DPLS_E_PRODUCT_MISMATCH,
    DPLS_E_VERSION_UNSUPPORTED,
    DPLS_E_DEVICE_UNAUTHORIZED,
    DPLS_E_LICENSE_NOT_YET_VALID,
    DPLS_E_LICENSE_EXPIRED,
    DPLS_E_LICENSE_REVOKED,
    DPLS_E_CLOCK_ROLLBACK,
    DPLS_E_PERMISSION_DENIED,
    DPLS_E_DECRYPTION_FAILED,
    DPLS_E_INTEGRITY_FAILED,
    /* C-specific: where the other SDKs raise a language exception */
    DPLS_E_IO,                 /* a file could not be read or written */
    DPLS_E_INVALID_ARGUMENT,   /* NULL or malformed argument */
    DPLS_E_INTERNAL,           /* out of memory, no randomness, DPAPI failure */
    /* shared with the other SDKs (site licence server); added after the C-specific codes to keep their values */
    DPLS_E_REQUEST_INVALID,    /* the licence server refused the request (stale, replayed, malformed) */
    DPLS_E_LEASE_INVALID,      /* no lease, an expired lease, or a lease that fails verification */
    DPLS_E_SEATS_EXHAUSTED     /* every seat of the site licence is in use */
} dpls_status;

typedef enum {
    DPLS_UNLICENSED = 0,
    DPLS_VALID,
    DPLS_GRACE,
    DPLS_EXPIRED,
    DPLS_REVOKED,
    DPLS_INVALID
} dpls_license_status;

typedef struct dpls_client dpls_client;

/* Licence terms without key material. Strings are owned by the struct; free with dpls_free_license_info. */
typedef struct {
    char *license_id;
    char *issuer_id;
    char *customer_id;
    char *product_id;
    char *edition;
    char *license_type;
    int64_t issued_at;
    int64_t not_before;
    int64_t not_after;      /* valid only when has_not_after */
    int has_not_after;      /* 0 = perpetual */
    int64_t grace_days;
    int64_t max_devices;
    int64_t device_count;
    int64_t seats;          /* -1 when absent */
    int64_t usage_limit;    /* -1 when unlimited */
    char **features;
    size_t feature_count;
    dpls_license_status status;
} dpls_license_info;

/* "DPLS_E_LICENSE_EXPIRED" etc.; "DPLS_OK" for DPLS_OK. */
DPLS_API const char *dpls_error_code(dpls_status s);
/* "unlicensed" | "valid" | "grace" | "expired" | "revoked" | "invalid" */
DPLS_API const char *dpls_status_name(dpls_license_status s);

/*
 * Opens (and creates) the state folder.
 * trust_anchors: n_anchors raw 32-byte root public keys (the issuer's trust/root.pub.hex).
 * key_protection: "auto" (DPAPI on Windows, else file), "dpapi", "tpm" (sealed by a non-exportable TPM key;
 *   Windows with a TPM; cannot be backed up) or "file"; NULL means "auto".
 * product_version may be NULL to skip the version-range check.
 * On failure *out is NULL unless the failure happened after allocation, in which case
 * *out is a client you may query with dpls_last_error and must close.
 */
DPLS_API dpls_status dpls_open(dpls_client **out, const char *state_dir, const char *product_id, const char *product_version,
                      const uint8_t (*trust_anchors)[32], size_t n_anchors, const char *key_protection);
/* Wipes keys held in memory and frees the client. NULL is allowed. */
DPLS_API void dpls_close(dpls_client *c);
/* Message of the last failed call on this client ("" when none). Valid until the next call. */
DPLS_API const char *dpls_last_error(const dpls_client *c);

/* Creates the device identity if there is none. device_id receives 32 hex characters and a NUL. */
DPLS_API dpls_status dpls_generate_device_keys(dpls_client *c, char device_id[33]);
/* DPLS_E_DEVICE_UNAUTHORIZED when there is no identity yet. */
DPLS_API dpls_status dpls_get_device_id(dpls_client *c, char device_id[33]);
/* Signed activation request (.req) for the issuer. customer_ref may be NULL. Free *out with dpls_free. */
DPLS_API dpls_status dpls_create_activation_request(dpls_client *c, const char *customer_ref, uint8_t **out, size_t *out_len);

/* Verifies and installs a .perm; *status (may be NULL) receives DPLS_VALID or DPLS_GRACE. */
DPLS_API dpls_status dpls_activate_license(dpls_client *c, const uint8_t *perm, size_t len, dpls_license_status *status);
/* Verifies and merges a signed .rev (set union); re-checks the installed licence. */
DPLS_API dpls_status dpls_import_revocation_list(dpls_client *c, const uint8_t *rev, size_t len);
/* Never fails for licence reasons: they are reported as the status. */
DPLS_API dpls_status dpls_get_license_status(dpls_client *c, dpls_license_status *status);
DPLS_API dpls_status dpls_get_license_info(dpls_client *c, dpls_license_info *info);
DPLS_API void dpls_free_license_info(dpls_license_info *info);

/* Pass NULL for checks that do not apply. *allowed receives 1 or 0. */
DPLS_API dpls_status dpls_check_permission(dpls_client *c, const char *feature, const char *table, const char *field, int write, int *allowed);
/* SQL row filter the licence imposes on a table; *filter is NULL when none. Free with dpls_free. */
DPLS_API dpls_status dpls_row_filter(dpls_client *c, const char *table, char **filter);
/* Usage-limited licences (FR-094), local counting only. *left receives the units left, or -1 when unlimited. */
DPLS_API dpls_status dpls_consume_usage(dpls_client *c, int64_t n, int64_t *left);

/* Authenticated in-memory decryption of a .edb of at most max_bytes (0 means 256 MiB). Free *out with dpls_free_secret. */
DPLS_API dpls_status dpls_read_protected_resource(dpls_client *c, const char *edb_path, size_t max_bytes, uint8_t **out, size_t *out_len);
/* Decrypts a .edb of any size to dest_path, written atomically: nothing is left behind on failure. */
DPLS_API dpls_status dpls_decrypt_to_file(dpls_client *c, const char *edb_path, const char *dest_path);
/* Raw 32-byte key of a licensed asset, e.g. for SQLCipher (PRAGMA key = "x'hex'"). Wipe it after use. */
DPLS_API dpls_status dpls_asset_key(dpls_client *c, const char *asset_id, uint8_t key[32]);

/*
 * Site licence server leases (FR-085/086/094). With no licence installed on this device, a lease from the site's
 * licence server (the Node CLI "dpls license-server") stands in for one: status, entitlements, decryption and
 * dpls_asset_key then use the server's licence and the data keys the lease wraps to this device. A lease is trusted
 * only if it is signed by a device that holds an issuer-signed network or concurrent licence for this product, names
 * this device, and has not expired; plain HTTP on the LAN is enough.
 * server_url: http://HOST:PORT (default port 7450 is not assumed). user may be NULL.
 */
typedef struct {
    char lease_id[65];
    int64_t expires_at;      /* Unix seconds; renew well before (e.g. every third of the lease time) */
    int64_t seats;           /* -1 when absent */
    int64_t seats_in_use;
    int64_t usage_remaining; /* -1 when unlimited */
} dpls_lease_info;

DPLS_API dpls_status dpls_acquire_lease(dpls_client *c, const char *server_url, const char *user);
DPLS_API dpls_status dpls_renew_lease(dpls_client *c);
/* Gives the seat back (call on exit). DPLS_OK when there is no lease. */
DPLS_API dpls_status dpls_release_lease(dpls_client *c);
/* Counts units against a usage-limited site licence; *left (may be NULL) receives the units left, or -1. */
DPLS_API dpls_status dpls_report_usage(dpls_client *c, int64_t units, int64_t *left);
/* DPLS_E_LEASE_INVALID when there is no lease. */
DPLS_API dpls_status dpls_get_lease_info(dpls_client *c, dpls_lease_info *info);
/* The same without the built-in HTTP client, for applications with their own transport: POST the request to
 * SERVER/v1/lease with Content-Type application/cbor and pass a 200 reply to dpls_accept_lease.
 * action: "acquire" | "release" | "usage"; units < 0 leaves it out. Free *out with dpls_free.
 * server_url and user are remembered for dpls_renew_lease and may be NULL. */
DPLS_API dpls_status dpls_create_lease_request(dpls_client *c, const char *action, const char *user, int64_t units, uint8_t **out, size_t *out_len);
DPLS_API dpls_status dpls_accept_lease(dpls_client *c, const uint8_t *lease, size_t len, const char *server_url, const char *user);

/*
 * Signed product packages (FR-185..199): a full installation (.pkg) or an update (.upd) built by the Publisher Studio.
 * sdk_version: when not NULL, a package whose minSdkVersion is newer is refused (DPLS_E_VERSION_UNSUPPORTED).
 *
 * dpls_verify_package checks the issuer certificate against the trust anchors, the manifest signature, the product and
 * every file's SHA-256. *manifest_json (may be NULL) receives {"packageId","kind","productId","version","files":[names]}.
 *
 * dpls_apply_update verifies the package, extracts it into a staging folder inside install_dir, moves every file it
 * replaces or removes aside, then moves the new files in; if anything fails the previous installation is put back.
 * An update needs the version it was built against; a version may not go backwards unless the package allows it.
 * install_dir/.dpls-install.json records what is installed (the same file as the Node, Python and Java SDKs);
 * *state_json (may be NULL) receives its new content. Free the strings with dpls_free.
 */
DPLS_API dpls_status dpls_verify_package(dpls_client *c, const char *pkg_path, const char *sdk_version, char **manifest_json);
DPLS_API dpls_status dpls_apply_update(dpls_client *c, const char *pkg_path, const char *install_dir, const char *sdk_version, char **state_json);

/*
 * SQLCipher products, opened in place (no plaintext copy): only in a build with SQLite3 Multiple Ciphers, the engine the
 * Node SDK uses. Define DPLS_WITH_SQLITE and compile its amalgamation sqlite3.c alongside the SDK (build.cmd and the
 * Makefile do this when SQLITE3MC_DIR / SQLITE3MC names the folder holding sqlite3.c and sqlite3.h).
 * The handle is read-only (query_only); the application enforces table, field and row rights with
 * dpls_check_permission and dpls_row_filter in the queries it runs. Close it with sqlite3_close.
 * A wrong or missing key gives DPLS_E_DECRYPTION_FAILED, a missing file DPLS_E_IO.
 */
#ifdef DPLS_WITH_SQLITE
struct sqlite3;
DPLS_API dpls_status dpls_open_protected_sqlite(dpls_client *c, const char *db_path, const char *asset_id, struct sqlite3 **db);
#endif

DPLS_API void dpls_free(void *p);
DPLS_API void dpls_free_secret(void *p, size_t n); /* zeroes, then frees */

/* Known-answer tests of every primitive; NULL when all pass, else the failing test's name. */
DPLS_API const char *dpls_selftest(void);

#ifdef __cplusplus
}
#endif

#endif
