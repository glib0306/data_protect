# DPLS C SDK

The client SDK for C and C++ programs, and for any language that can call a C library (C#, Python `ctypes`, Go `cgo`, Rust FFI and others). It is written in C99 and has no dependencies beyond the operating system. It uses the same file formats, error codes and state folder as the Node, Python and Java SDKs.

It covers:

- device keys;
- activation requests;
- licence verification and entitlements (features, tables, fields, row filters, usage limits);
- revocation lists;
- `.edb` decryption (AES-256-GCM and ChaCha20-Poly1305, any size, written atomically);
- SQLCipher product databases, opened in place and read-only (optional, with SQLite3 Multiple Ciphers), or the raw key of a licensed asset for your own SQLCipher library;
- seats borrowed from a site licence server (leases), with a built-in HTTP client or your own transport.

| File | Contents |
|---|---|
| `include/dpls.h` | The public API. Every function returns `DPLS_OK` or an error status. |
| `src/dpls.c` | Signed formats (COSE_Sign1, certificates, HPKE, `.perm`, `.rev`, `.edb`) and the client |
| `src/crypto.c` | SHA-256/512, HMAC, HKDF, AES-256-GCM, ChaCha20-Poly1305, X25519, Ed25519 |
| `src/cbor.c` | Deterministic CBOR |
| `src/platform.c` | Randomness, files (UTF-8 paths), a minimal HTTP client for leases, DPAPI and TPM (NCrypt) on Windows |
| `src/main.c` | `dpls-c`, a command-line tool with the same commands as the Java SDK's |
| `examples/example.c` | A typical integration, from first run to decryption |

## Build

**Windows.** Run `build.cmd`. It produces:

- `build\dpls-c.exe`, the command-line tool;
- `build\dpls.dll` with its import library `build\dpls.lib`;

and then runs the self-test.

When `..\node_modules\better-sqlite3-multiple-ciphers` is present (after `npm install` in the repository), `build.cmd` also compiles its SQLite3 Multiple Ciphers amalgamation into both, which adds SQLCipher support (see below). Set `SQLITE3MC_DIR` to use another copy of the amalgamation, or `SQLITE3MC_DIR=none` to leave it out. The compiled amalgamation is cached as `build\sqlite3mc.o`, because it takes a few minutes to build. It is rebuilt when the compile flags or `SQLITE3MC_DIR` change (`build\sqlite3mc.stamp`).

It uses the first compiler it finds, in this order:

1. `%CC%`;
2. Zig in `..\.toolchain\zig`;
3. `zig`, `gcc` or `clang` on `PATH`;
4. Microsoft `cl`.

To install Zig the way this checkout does (about 50 MB from PyPI, needs no administrator rights):

```bat
python -m venv .toolchain\zig
.toolchain\zig\Scripts\python -m pip install ziglang
```

**Linux, macOS and other POSIX systems.** Run `make`. It produces `build/dpls-c` and `build/libdpls.a`; `make shared` adds `libdpls.so` (or `.dylib`). `make SQLITE3MC=DIR` adds SQLCipher support from the amalgamation in `DIR`.

**Inside your own build.** Compile the four files `src/dpls.c`, `src/cbor.c`, `src/crypto.c` and `src/platform.c` together with your program. On Windows, link `bcrypt` and `crypt32`. To use the DLL instead, define `DPLS_DLL` before including `dpls.h`.

## Use

```c
#include "dpls.h"

uint8_t root[1][32] = {{ /* the issuer's trust/root.pub.hex */ }};
dpls_client *c = NULL;
dpls_status rc = dpls_open(&c, "state", "agri", "2.1.0", (const uint8_t (*)[32])root, 1, "auto");
char device_id[33];
if (rc == DPLS_OK) rc = dpls_generate_device_keys(c, device_id);
/* first run: dpls_create_activation_request() -> send the .req to the publisher */
/* later:     dpls_activate_license(c, perm, perm_len, &status) */
int allowed = 0;
if (rc == DPLS_OK) rc = dpls_check_permission(c, "query", "crops", "yield", 0, &allowed);
if (rc == DPLS_OK && allowed) rc = dpls_decrypt_to_file(c, "maps.edb", "maps.bin");
if (rc != DPLS_OK) fprintf(stderr, "%s: %s\n", dpls_error_code(rc), dpls_last_error(c));
dpls_close(c);
```

`examples/example.c` shows the whole flow. The error codes are the shared `DPLS_E_...` codes; the user guide's Appendix B explains each one. There are three codes only the C SDK has, for cases where the other SDKs raise an ordinary exception:

- `DPLS_E_IO`: a file could not be read or written;
- `DPLS_E_INVALID_ARGUMENT`: a NULL or malformed argument;
- `DPLS_E_INTERNAL`: out of memory, no randomness, or a DPAPI or TPM failure.

Memory rules:

- Free buffers the SDK returns with `dpls_free`. Free decrypted data with `dpls_free_secret`, which zeroes it first.
- Free the licence-information structure with `dpls_free_license_info`.
- `dpls_close` wipes the keys the client holds in memory.

A client handle is not thread-safe: use one per thread, or serialise calls.

Command line: `dpls-c status --state DIR --product CODE --root root.pub.hex --version 2.1.0`. Run it with no arguments for the command list. `dpls-c selftest` runs the known-answer tests.

## Notes

- **Cryptography.** The SDK carries its own implementations, so it needs no OpenSSL. They are checked against published vectors (FIPS 180-4, RFC 4231, RFC 5869, FIPS 197, the GCM specification, RFC 8439, RFC 8032 and RFC 7748) by `dpls_selftest()`. The test suite also checks them against the Node issuer's real output: licences, wrapped keys and containers of several sizes in both ciphers. Ed25519 verification rejects non-canonical points and S >= L.
- **Constant time.** SHA-2, HMAC, ChaCha20, Poly1305, X25519 and Ed25519 signing have no secret-dependent branches or table indices. Ed25519 and X25519 use TweetNaCl-style field arithmetic. AES and GHASH use table look-ups, like most portable code, so they are not hardened against cache-timing attacks by other programs on the same machine. Such programs could read the decrypted data anyway.
- **Device keys.** On Windows they are protected with DPAPI (`CryptProtectData`, current user), in the same `device.cbor` v2 format the Node, Python and Java SDKs use. The test suite checks that keys made by either the C or the Node SDK open in the other. With `key_protection = "tpm"` they are sealed instead by a non-exportable RSA key in the TPM (Microsoft Platform Crypto Provider, `device.cbor` v3, shared with the other SDKs); the state folder is then bound to this computer as well as this user, and cannot be restored from a backup onto another machine. Elsewhere, and with `key_protection = "file"`, the keys are stored in the clear in a file only the owner can read (mode 0600). Link `ncrypt` on Windows (`build.cmd` does).
- **Tested platforms.** `npm test` builds and tests the SDK on Windows and Linux, including a build with the undefined-behaviour sanitizer and a run of 400 corrupted inputs. GitHub CI also builds it with `-Werror` and runs its self-test on Ubuntu (GCC, also under AddressSanitizer and UndefinedBehaviorSanitizer), macOS (Clang) and Windows (MinGW GCC). ARM64 builds compile without warnings but are not run in CI.
- **Site licence leases.** With no licence installed, `dpls_acquire_lease(c, "http://licence-pc:7450", "alice")` borrows a seat from the site licence server (`dpls license-server`). Status, checks, decryption and `dpls_asset_key` then use the leased licence until it expires. Call `dpls_renew_lease` about every third of the lease time (`dpls_get_lease_info` gives the expiry) and `dpls_release_lease` on exit; `dpls_report_usage` counts usage against a usage-limited site licence. Applications with their own HTTP stack can use `dpls_create_lease_request` and `dpls_accept_lease` instead. Leases are verified exactly as in the Node SDK, and also expire on a monotonic clock, so setting the system clock back does not stretch them. The built-in client speaks plain HTTP/1.1 to the server only (no proxy, no TLS: leases are signed and their keys encrypted to this device), with 15-second timeouts and a 4 MiB reply limit. Link `ws2_32` on Windows (`build.cmd` does). Lease errors use three more shared codes: `DPLS_E_REQUEST_INVALID`, `DPLS_E_LEASE_INVALID` and `DPLS_E_SEATS_EXHAUSTED`; a server that cannot be reached gives `DPLS_E_IO`.
- **Command line.** `status`, `info`, `check` and `decrypt` accept `--lease-server URL [--user NAME]`, borrowing a seat for that one command and giving it back; `usage --lease-server URL --units N` reports usage.
- **Signed packages.** `dpls_verify_package` checks a `.pkg` or `.upd` (issuer certificate, manifest signature, product, `minSdkVersion` when `sdk_version` is not NULL, and every file's SHA-256). `dpls_apply_update` verifies and extracts it into a staging folder, moves the files it replaces or removes aside, then moves the new files in; if anything fails, the previous installation is put back. An update needs the version it was built against, and a version cannot go backwards unless the package allows it. The folder's `.dpls-install.json` is the same file the Node, Python and Java SDKs keep. Both functions can return JSON (free it with `dpls_free`). On the command line: `verify-pkg --pkg FILE` and `install-pkg --pkg FILE --dir DIR`, both with an optional `--sdk-version V`.
- **SQLCipher products.** In a build with SQLite3 Multiple Ciphers (`DPLS_WITH_SQLITE`), `dpls_open_protected_sqlite(c, "crops.db", "crops-2026", &db)` opens a protected product database in place, read-only. It uses the licensed key with the same settings as the Node SDK (SQLCipher 4 format, raw key), so no plaintext copy is written. Run queries with the ordinary `sqlite3_*` API (include `sqlite3.h`; the portable package ships it in `include/`, and `dpls.dll` exports the functions), and close the handle with `sqlite3_close`. Only statements that read are allowed. An authorizer on the handle refuses changes, temporary tables, `ATTACH` and every PRAGMA except those that describe the schema (`table_info`, `index_list` and similar) or read `user_version` and the like. Attaching is also limited to zero databases. Check `sqlite3_stmt_readonly` before stepping statements you did not write: some SQLite versions run `VACUUM INTO` without consulting the authorizer. The `query` command does this. The amalgamation is built with `SQLITE_TEMP_STORE=3`, so temporary tables and sort spills stay in memory; only the database file is encrypted. A database encrypted for another asset, or one that is not encrypted, gives `DPLS_E_DECRYPTION_FAILED`, and an asset the licence does not cover gives `DPLS_E_PERMISSION_DENIED`. Your application applies the table, field and row rights itself, with `dpls_check_permission` and `dpls_row_filter`. On the command line, `query --db FILE --asset ID --sql "SELECT ..."` prints the rows as a JSON array, the same as the Node CLI. The test suite runs it against databases the Node issuer protected. Without SQLite3 Multiple Ciphers, pass the key from `dpls_asset_key` to a SQLCipher library of your own (`PRAGMA key = "x'<64 hex digits>'"`, SQLCipher 4 defaults).
