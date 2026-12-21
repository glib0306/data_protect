# DPLS: architecture and status

Baseline: DPLS-SRS-001 v1.0.0. This document covers what is built, the design decisions, and the SRS questions that still need a decision.

## 1. What exists

| Layer | Module | SRS coverage |
|---|---|---|
| **Security Core** | `src/core/primitives.ts`: Ed25519, X25519, HKDF, AES-256-GCM, ChaCha20-Poly1305, CSPRNG | §11.1 |
| | `src/core/cbor.ts`, `cose.ts`: deterministic CBOR, COSE_Sign1 | §12.4, TEST-007 |
| | `src/core/hpke.ts`: HPKE base mode (X25519 / HKDF-SHA256 / AES-256-GCM) | FR-107 |
| | `src/core/trust.ts`: root → issuer/distributor certificates with constraints | §11.2, FR-180/181, BR-013 |
| | `src/core/license.ts`: `.req` / `.perm` / `.rev` | §12, §13, FR-078..113 |
| | `src/core/edb.ts`: streaming authenticated `.edb` container | FR-041..062 |
| | `src/core/vault.ts`: Argon2id key vault, rotation, revocation, backup | FR-063..077 |
| | `src/core/audit.ts`: hash-chained audit log, signed checkpoints | FR-241..252 |
| | `src/core/lease.ts`: site licence lease requests and leases | FR-085/086/094 |
| **Database Studio** | `src/data/sqlite-tools.ts`: inspect, preview, duplicates, extract tables/columns/rows into SQLCipher | FR-016, FR-027..041 |
| | `src/data/importers.ts`: CSV (type inference), JSON/NDJSON, Excel `.xlsx`, MySQL dumps → SQLite, all with size limits | FR-017, FR-023..026 |
| | `src/data/compare.ts`: schema and row differences between two versions (by primary key, or row hashes) | FR-037 |
| **Jobs** | `src/jobs/manager.ts`, `worker.ts`: protection in worker threads, queue, progress, cancellation, restart-safe | FR-057/058, NFR-006/007 |
| **Management** | `src/mgmt/schema.ts`, `db.ts`: SQLCipher management DB, versioned migrations, history-protection triggers | §10 |
| | `src/mgmt/auth.ts`: users, Argon2id passwords, lockout, sessions, RBAC with the §6.1 roles | §6, §20.1–20.2 |
| | `src/mgmt/catalog.ts`: products, editions (entitlements), versions, prices, tax, customers | FR-123..151 |
| | `src/mgmt/sales.ts`: orders, invoices, payments, refunds/credit notes, exceptions | FR-152..174 |
| | `src/mgmt/licensing.ts`: paid order → licence, quantity limits, renewal/upgrade, refund policy | FR-170/171, §14.2 |
| | `src/mgmt/reports.ts`: dashboard, sales, outstanding, expiry, CSV | FR-001..015, FR-226..237 |
| | `src/mgmt/distributors.ts`: distributors, wholesale pricing, quotas, kits, `.sales` import, reconciliation, commissions | FR-175..184 |
| **Packages** | `src/core/pkg.ts`: signed `.pkg`/`.upd`, safe file names, staged install with rollback | FR-185..199 |
| **Distribution** | `src/core/distribution.ts`, `src/distributor/tool.ts`: signed `.dkit` and `.sales`, offline distributor tool | FR-175..184 |
| **Issuer engine** | `src/issuer/studio.ts`: the only code that touches private keys and DEKs | Encryption / Permission Studio |
| | `src/issuer/backup.ts`: encrypted, authenticated full workspace backups; verify, restore, rotation | BRK-001..010 |
| **Documents** | `src/reports/pdf.ts`, `xlsx.ts`, `zip.ts`, `documents.ts`: invoices, receipts and reports as PDF and Excel, dependency-free | FR-160, FR-226..237 |
| **Site licence server** | `src/lanserver/server.ts`: seats, leases, usage limits, replay protection, CIDR allow-list | FR-085/086/094 |
| **API** | `src/server/http.ts`, `routes.ts`: local REST API; `schedule.ts`: automatic backups | §17 (see [API.md](API.md)) |
| **Management Studio UI** | `ui/`: browser SPA served by `dpls serve` (vanilla JS, no build step, strict CSP, en/fr, light/dark) | §18 |
| **SDKs** | `src/sdk/client.ts` (Node), `python/dpls` (Python), `sdk-java` (Java 8+), `sdk-c` (C99, also as a DLL): the §16.2 functions; device keys under DPAPI on Windows (`src/sdk/keystore.ts`) | §16, FR-073, FR-200..225 |
| **CLI** | `src/cli.ts` | — |
| **Packaging** | `scripts/package.js`: portable Windows folder with its own Node runtime and checksums | §25 |
| **Tests** | `test/`: 88 Node cases (KATs, parser fuzzing, tampering, sales rules, RBAC, API and UI-serving security, packages, distribution, importers, jobs, leases, revocation merging, backups, Python, Java and C interop, Java and C package installation, root key ceremony); 18 Python cases | TEST-001..010, 014, 017 |

## 2. Key hierarchy (§11.2)

```
Offline root signing key (Ed25519)          trust anchor compiled into client apps
 └─ signs issuer certificates (.cert)
     ├─ licence signing key   usages: license, revocation, package
     └─ distributor key       usages: license, with constraints (products, max devices, max validity, licence types)
Audit signing key                           signs audit checkpoints
Management DB key (256-bit)                 raw SQLCipher key for dpls.db
Data encryption keys (one per asset)        .edb AEAD key, or raw SQLCipher key of a product database
Device keys: Ed25519 identity + X25519 key agreement, generated on the device
 └─ each DEK is HPKE-wrapped to the device X25519 key inside the signed .perm
```

All keys live in `vault.cbor`. `workspace.json` holds only key *identifiers*. **For production the root key must move to a separate, offline vault**: `dpls root-export` and `dpls root-remove` move it to a key file for an air-gapped machine, after which certificates the root must sign travel as fingerprinted requests (`.certreq`) and come back through `dpls cert-import`. The procedure, issuer certificate renewal, licence-signing key rotation and withdrawal of a compromised key are in [ROOT_KEY.md](ROOT_KEY.md).

## 3. File formats

All signed files are untagged COSE_Sign1 over deterministic CBOR. The protected header is exactly `{1: -8 (EdDSA), 3: content-type, 4: kid}`, and the content type stops a signature for one file type being accepted as another. The signing certificate is carried in the unprotected header (`dpls.cert`).

| Ext | Signed by | Payload |
|---|---|---|
| `.req` | device identity key (proof of possession) | deviceId, device public keys, product, version, platform, createdAt, nonce |
| `.perm` | licence key (certified) | all §12.2 fields + `keys[]` (HPKE-wrapped DEKs); the signature covers the wrapped keys |
| `.rev` | revocation-capable, unconstrained key | cumulative list with an increasing `seq`. Clients merge every list as a union and keep them all in `revocations.d/`; a list signed by a key that some list revokes is dropped. |
| `.cert` | root key | issuerId, public key, usages, validity, constraints |
| `.audit` | audit key | {seq, head hash, time} |
| `.edb` | — (AEAD) | `"DPLSEDB\x01"` · header length · CBOR header · STREAM chunks |
| `.db` | — (SQLCipher 4) | product database containing only the purchased tables, columns and rows |
| `.pkg` / `.upd` | package key | `"DPLSPKG\x01"` · u32 length · signed manifest (product, version, previousVersion, per-file size and SHA-256) · file bytes |
| `.dkit` | issuer licence key | distributor certificate, editions, quotas, expiry, DEKs HPKE-wrapped to the distributor X25519 key |
| `.sales` | distributor key | sequence number, sales with the full `.perm` of each |

## 4. Verification order on the client

1. Strict parse.
2. Issuer certificate against the trust anchors, its usage, its validity at `issuedAt`, and revoked issuer keys.
3. `kid` matches the certificate, then the signature.
4. Payload shape and version.
5. Distributor constraints, checked again.
6. Product, version range, device, revocations.
7. Validity window and grace period, with the clock rollback check.
8. Unwrap only the DEK addressed to this device.

## 5. Design decisions and deviations from the SRS

- **Language.** Decided: Node 12 (the installed runtime) for the issuer, API, UI and licence server, and **Python as the second security-core implementation** (§2.1), rather than Rust. Both implement the same formats byte for byte, and the test suite checks this in both directions: vault, SQLCipher, DPAPI device files, `.edb`, `.perm`, `.rev`, `.pkg`, leases. Node's cryptography is OpenSSL, Argon2id comes from `hash-wasm`, and SQLCipher from `better-sqlite3-multiple-ciphers`. Python uses `cryptography`, `argon2-cffi` and `sqlcipher3`. A Java SDK and a C SDK add two more client implementations, each with its own cryptography (no OpenSSL) checked against published vectors and against the Node issuer's output.
- **Express replaced by Node's `http` module** (deviation from §2.1/§23). On Node 12, Express 4 still has open advisories in `qs`, `body-parser` and `path-to-regexp`, and the fixed Express 5 needs Node 18 or later. The router in `src/server/http.ts` is about 150 lines, has no dependencies, and implements the §17.2 controls directly. Moving to Express later only touches that file.
- **SQLCipher** is now used for the management database and for protected SQLite products. A client opens a product with the unwrapped key (`openProtectedSqlite`), read-only, and no plaintext copy is ever written. The `.edb` container stays for non-database assets (images, models, GIS files).
- **Encryption jobs** run in worker threads (one at a time, the rest queued). The API stays responsive, and progress and cancellation are reported through a shared flag. The source is hashed before and after the work, so it is proven unchanged. Output goes to a temporary file that is renamed only on success. Jobs interrupted by a restart are marked failed.
- **XChaCha20-Poly1305 (FR-044)** isn't available in OpenSSL. `.edb` uses IETF ChaCha20-Poly1305, which is safe here because nonces are a structured counter under a fresh key for every asset.
- **Management Studio UI in plain JavaScript** (deviation from React/Next.js in §2.1/§23). Current React tooling (Vite) needs Node 20.19 or later. The UI uses a small `h()` helper that builds DOM nodes with `textContent` (no `innerHTML`), hash routing, and talks only to the local API. A strict CSP (`script-src 'self'; style-src 'self'`, no inline code) is served with it. Porting to React later only replaces `ui/`.
- **Distributors hold product keys.** A `.dkit` carries the DEKs of the products it covers, wrapped to the distributor's key, so the distributor can issue licences offline. A distributor is therefore trusted with the data, not just with selling. The certificate limits what licences it can sign, and every imported sale is re-verified, but it cannot stop a dishonest distributor from decrypting data itself. Issuing a kit needs `keys.manage` as well as `distributors.manage`.
- **Test runner.** A small built-in one, because Vitest needs a newer Node (Vitest 5: 22.12 or later).
- **Device key storage.** On Windows, `device.cbor` v2 holds the private keys under DPAPI (current user, with entropy). The keys cannot be read by another account or on another machine. Node and Java call DPAPI through PowerShell's `ProtectedData`; Python calls it through `ctypes`. Elsewhere v1 (file permissions only) is used. With `keyProtection: 'tpm'` (opt-in, Windows with a TPM), `device.cbor` v3 seals the keys under a non-exportable RSA-2048 key of the current user in the Microsoft Platform Crypto Provider (RSA-OAEP-SHA256). The key never leaves the TPM, so a copied state folder is useless even to the same user on another computer. All four SDKs read and write v3: C and Python through NCrypt directly, Node and Java through .NET CNG in PowerShell. It is opt-in because a TPM key cannot be backed up: clearing the TPM or reinstalling Windows means activating again. On Android the Java SDK writes `device.cbor` v4: the private keys sealed with AES-256-GCM under a non-exportable Android Keystore key (StrongBox when present), with the device id as additional data. It is the default there (`auto`). The desktop SDKs refuse a v4 file with `DPLS_E_DEVICE_UNAUTHORIZED`.
- **Site licences.** The licence server is an ordinary device holding a `network`/`concurrent` licence with `seats`. It lends short leases (15 minutes by default) signed with its device key. Each lease carries the issuer-signed licence, so a workstation trusts it only when the issuer licensed that server. Data keys are re-wrapped to the workstation, and seats, usage and seen request nonces live in an HMAC-protected state file. A workstation keeps its lease until expiry even if the server goes away, so a lease is the most a stolen seat can last.
- **Backups** (`.dplsbak`). The vault copy is re-sealed under a separate recovery passphrase (Argon2id). Every other member is encrypted with AES-256-CTR, and an HMAC-SHA256 covers the whole file. Both keys are derived from the management-DB key held only in that vault copy, so nothing can be read, verified or restored without the recovery passphrase. The DB snapshot is taken after a WAL checkpoint, with no other work in between. A restore is fully verified in a scratch folder and then moved into place. Scheduled backups run only when `serve` is started with `DPLS_RECOVERY_PASSPHRASE`, because the passphrase is never stored.
- **Documents.** PDF (standard Helvetica, WinAnsi, with metrics for alignment) and Excel (`.xlsx`) are generated without dependencies, so nothing new ships at runtime.
- **Packaging and desktop app.** A portable folder (Node runtime, app, production modules, launchers, checksums) with a per-user installer. The desktop app (`desktop/`, §23) is an **Electron 22.3.27** window. Electron 22 installs on Node 12 (its `engines` field asks for 12.20.55 or later). It is only the window: the Studio server still runs as `dpls serve` on the bundled Node 12, started with `--port 0 --secrets-stdin`, so the native SQLCipher module needs no rebuild for Electron. Renderers are sandboxed with context isolation. The desktop API exists only on the local unlock page, and navigation is limited to that page and the server's own origin. Electron 22 is past end of life (see SECURITY_REVIEW.md). Details: [desktop/README.md](../desktop/README.md).
- **Renewals** take effect immediately and extend the end date from the old expiry. A licence that only became valid later couldn't be installed when the customer received it.
- **Money** uses integer minor units with per-line half-up tax rounding. Amounts in different currencies are never added together.

## 6. SRS issues that need a decision

1. **Security core language conflict.** §2.1 says Python; §23 and §30 say Rust. *Decided:* Node and Python (see §5).
2. **MySQL vs SQLCipher.** SQLCipher only covers SQLite. A MySQL source (FR-017) is imported from a `mysqldump` file into SQLite, then protected. Live connections to a MySQL server are not supported.
3. **Requirement numbering gaps.** FR-018 to FR-022 are missing. The table of contents lists 40 sections, but the body has 30 and no §29.
4. **Concurrent-user, network and usage-limited licences** (FR-085, FR-086, FR-094) are enforced by the site licence server on the customer's LAN. Usage counted by a single offline device (`consumeUsage`) is advisory only.
5. **Node version.** This machine has Node 12.22, which reached end of life in 2022. Electron 22 (used for the desktop app) installs on Node 12. Vite, Vitest and Playwright from §23 need newer Node versions (Vite 8 needs Node 20.19 or later, Vitest 5 Node 22.12, Playwright Node 20), as do Express 5 and current Electron releases. The UI was written without a build step to work around this. Upgrading the runtime is still recommended, because Node 12 gets no security fixes.
6. **Invoices vs anonymisation.** FR-151 anonymisation clears the customer record, but invoice snapshots keep the name and tax id, because invoices cannot be changed (BR-006). That is usually a legal requirement too. Confirm the retention period for your jurisdictions.

## 7. Next steps

- **Independent cryptographic review and penetration test** (§24.2) before production. The internal review, its fixes and the residual risks are in [SECURITY_REVIEW.md](SECURITY_REVIEW.md).
- **Root key ceremony.** Carry it out before production ([ROOT_KEY.md](ROOT_KEY.md)). A hardware token (PKCS#11) for the root, instead of an offline key file, is not implemented.
- **Desktop app on a supported Electron.** The desktop app uses Electron 22, which gets no more security fixes. Move to a supported release when the build machine can run a newer Node (the packaged server can stay on Node 12).
- **SDK gaps.** None in scope. All four SDKs open SQLCipher products in place: Node and Python through their SQLCipher modules, C with SQLite3 Multiple Ciphers compiled in, and Java through the optional native library `dpls_jni` (JNI, with the same engine). The portable package ships the C and Java binaries prebuilt for Windows x64. All four SDKs have the lease client and the package installer. CI (`.github/workflows/ci.yml`) builds and tests the C SDK on Ubuntu, macOS and Windows, and runs the Node suite on Ubuntu and Windows.
- **Live MySQL source** (rather than dump files), if needed.
