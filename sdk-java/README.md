# DPLS Java SDK

Client SDK for Java 8 or later, with no dependencies. It uses the same file formats and state folder as the Node and Python SDKs.

It covers:

- device keys;
- activation requests;
- licence verification and entitlements;
- revocation lists;
- `.edb` decryption.

SQLCipher product databases are opened in place, read-only, by `openProtectedSqlite`. This needs the optional native library `dpls_jni` (see below). Without it, `assetKey(assetId)` returns the raw key for a SQLCipher JDBC driver of your own.

## Build

```bat
build.cmd            :: uses JAVA_HOME or the JDK on PATH; writes build\dpls-sdk.jar and runs the self-test
native\build.cmd     :: optional: build\dpls_jni.dll for SQLCipher products (needs a C compiler)
```

On Linux and macOS, build the native library with `make -C native JAVA_HOME=/path/to/jdk`. Both builds take the SQLite3 Multiple Ciphers amalgamation from `../node_modules/better-sqlite3-multiple-ciphers` (after `npm install` in the repository), or from `SQLITE3MC_DIR` (Windows) or `SQLITE3MC=DIR` (make). The portable package ships `dpls_jni.dll` next to `dpls-sdk.jar`.

## Use

```java
List<byte[]> roots = Collections.singletonList(hex("6e5ee37c..."));   // the issuer's trust/root.pub.hex
try (DplsClient c = DplsClient.initialize(new File("state"), "agri", "2.1.0", roots)) {
    c.generateDeviceKeys();
    Files.write(Paths.get("device.req"), c.createActivationRequest("PO-1234"));
    // ... the issuer returns license.perm
    c.activateLicense(Files.readAllBytes(Paths.get("license.perm")));
    if ("valid".equals(c.getLicenseStatus()) && c.checkPermission("query", "crops", "yield", false)) {
        byte[] data = c.readProtectedResource(new File("maps.edb"));
        c.decryptToFile(new File("big.edb"), new File("big.bin"));   // any size, written atomically
    }
} catch (DplsException e) {
    System.err.println(e.getCode());       // e.g. DPLS_E_LICENSE_EXPIRED, same codes as the other SDKs
}
```

Command line: `java -jar build\dpls-sdk.jar status --state DIR --product CODE --root root.pub.hex --version 2.1.0`. Run it with no arguments for the command list. `selftest` runs the known-answer tests.

## Notes

- **Cryptography.** Java 8 lacks Ed25519 and X25519, and runtimes before 8u161 refuse 256-bit AES keys. The SDK therefore carries its own implementations:
  - Ed25519 and X25519, ported from RFC 8032 and RFC 7748;
  - AES-256-GCM, used only when the JDK cannot provide it;
  - ChaCha20-Poly1305.

  All are checked against the RFC and NIST vectors (`selftest`). They are correct but not constant time. That matters only against other code running on the same machine, and that code could read the unlocked data anyway. On Java 8u161 or later, AES-GCM uses the JDK's implementation.
- **Device keys.** On Windows they are protected with DPAPI through PowerShell's `ProtectedData` class, in the same `device.cbor` v2 format the Node and Python SDKs use. `keyProtection = "tpm"` seals them with a non-exportable TPM key instead (v3, through .NET CNG in PowerShell). Elsewhere, and with `keyProtection = "file"`, they are stored in the clear with owner-only file permissions.
- **Android.** The SDK runs on Android 8.0 (API 26) and later; add `dpls-sdk.jar` to the app and keep the state folder in app-private storage (`context.getFilesDir()`). On Android, `keyProtection = "auto"` (or `"android-keystore"`) keeps the device keys under a non-exportable AES-256 key in the Android Keystore, in StrongBox when the phone has one (`device.cbor` v4). The private keys are stored only as AES-GCM ciphertext. A copied state folder, a restored backup or a reinstalled app cannot open them and gives `DPLS_E_DEVICE_UNAUTHORIZED`, so exclude the state folder from Auto Backup and activate again after a reinstall. `test/android.test.ts` runs the SDK inside a test app on a device or emulator (`sdk-java/android/`): activation, decryption, a tampered key file, a deleted Keystore key and revocation. `openProtectedSqlite` needs `dpls_jni`, which is not built for Android; use `assetKey` with SQLCipher for Android instead.
- **Site licence leases.** With no licence installed, `acquireLease("http://licence-pc:7450", "alice")` borrows a seat from the site licence server (`dpls license-server`). Status, checks, decryption and `assetKey` then use the leased licence until it expires. Call `renewLease()` about every third of the lease time and `releaseLease()` on exit. `reportUsage(n)` counts usage against a usage-limited site licence. On the command line, `status`, `check` and `decrypt` accept `--lease-server URL [--user NAME]`, and `usage --units N` reports usage. Leases are verified exactly as in the Node SDK: the server must hold an issuer-signed network or concurrent licence naming its own device, and the lease must name this device and not have expired, on the wall clock and on `System.nanoTime`.
- **Signed packages.** `verifyPackage(file, sdkVersion)` checks a `.pkg` or `.upd` (issuer certificate, manifest signature, product, `minSdkVersion` when `sdkVersion` is not null, and every file's SHA-256). `applyUpdate(file, installDir, sdkVersion)` verifies and extracts it into a staging folder, moves the files it replaces or removes aside, then moves the new files in; if anything fails, the previous installation is put back. An update needs the version it was built against, and a version cannot go backwards unless the package allows it. The folder's `.dpls-install.json` is the same file the Node, Python and C SDKs keep, so any of them can apply the next update. On the command line: `verify-pkg --pkg FILE` and `install-pkg --pkg FILE --dir DIR`, both with an optional `--sdk-version V`.
- **SQLCipher products.** `try (ProtectedDatabase db = client.openProtectedSqlite(new File("crops.db"), "crops-2026")) { db.query("SELECT name FROM crops WHERE id = ?", 7); }` returns rows as unmodifiable maps of column name to `Long`, `Double`, `String`, `byte[]` or `null`. Parameters can be `Long`, `Integer`, `Double`, `String`, `Boolean`, `byte[]` or `null`. The database is opened in place with the same engine and settings as the Node and C SDKs, so no plaintext copy is written, and writes are refused. Licence checks and key unwrapping stay in Java: the native library `dpls_jni` only receives the key, uses it and wipes its copy. It is found through `-Ddpls.jni=PATH`, then next to `dpls-sdk.jar`, then on `java.library.path`. `ProtectedDatabase.isAvailable()` says whether it is there. A database encrypted for another asset, or one that is not encrypted, gives `DPLS_E_DECRYPTION_FAILED`. SQL errors and writes throw `IllegalArgumentException`. Only statements that read are allowed: `SELECT`, `WITH`, and the PRAGMAs that describe the schema (`table_info`, `index_list` and similar) or read `user_version`. Changes of any kind, temporary tables, `VACUUM INTO`, `ATTACH` and other PRAGMAs are refused, and temporary data stays in memory. Rows are maps keyed by column name, so if two result columns share a name the later one wins; give them distinct names with `AS`. On the command line: `query --db FILE --asset ID --sql "SELECT ..."` prints the rows as JSON, the same as the Node and C CLIs. The JSON output of every command escapes non-ASCII characters, so it reads the same in any console encoding. Without the library, pass the key from `assetKey` to a SQLCipher JDBC driver.
