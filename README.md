# DPLS: Database Protection, Licensing and Sales Management

An implementation of SRS DPLS-SRS-001 that runs fully offline:

- **Security Core**: signed licences, device-bound keys, encrypted products, key vault, audit log.
- **Database Studio**: import, inspect, compare and protect databases, with background jobs.
- **Management back end and browser UI**: users and roles, products, customers, sales, invoices and receipts as PDF, reports as CSV, Excel or PDF, licensing, distributors, backups.
- **Site licence server**: lends concurrent or network seats on a LAN.
- **Client SDKs**: Node, Python and Java.

Documentation:

- [userguide.pdf](userguide.pdf): the user guide for publisher staff, customer IT and developers (rebuild with `python scripts/build_userguide.py userguide.pdf`, needs `reportlab` 3.x).

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): design, file formats, decisions and open questions.
- [docs/API.md](docs/API.md): REST API reference.
- [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md): self-review, its findings and the residual risks.
- [docs/ROOT_KEY.md](docs/ROOT_KEY.md): moving the root key to an offline machine, renewing the issuer certificate, rotating or withdrawing the licence-signing key.
- [python/README.md](python/README.md), [sdk-java/README.md](sdk-java/README.md) and [sdk-c/README.md](sdk-c/README.md): the other SDKs.

## Requirements

| Part | Needs |
|---|---|
| Issuer workspace, API, UI, licence server, Node SDK | Node 12.17 or later (tested on 12.22) and npm 6 or later (tested on 6.14). Runtime packages: `hash-wasm`, `better-sqlite3-multiple-ciphers` (prebuilt, no compiler), `react` and `react-dom` 18. |
| Python SDK and issuer tools | Python 3.7 or later: `cryptography`, `argon2-cffi`; `sqlcipher3-wheels` for SQLCipher products. |
| Java SDK | Java 8 or later; no dependencies. Includes its own AES-256 for old Java 8 runtimes limited to 128-bit keys. |
| Desktop app (optional) | Electron 22.3.27, a dev dependency that installs on Node 12. Windows. See [desktop/README.md](desktop/README.md). |
| C SDK | Any C99 compiler (Zig, GCC, Clang or MSVC); no dependencies beyond the OS. Builds a command-line tool, a static library and a DLL or shared library. |

## Build and test

```sh
npm install                                           # at the project root only
npm test                                              # compiles and runs the Node suite (95 tests)
cd python && python -m venv .venv && .venv/Scripts/pip install -r requirements.txt
.venv/Scripts/python -m unittest discover -s . -p "test_*.py" -t .    # 18 tests
cd ../sdk-java && build.cmd                           # builds build/dpls-sdk.jar and runs its self-test
cd ../sdk-c && build.cmd                              # builds dpls-c.exe and dpls.dll (make on Linux/macOS) and runs its self-test
```

The Node suite also runs the cross-language tests:

- Python SDK ↔ Node issuer, both directions, and Python against the Node licence server. These are skipped without `python/.venv`.
- Java SDK ↔ Node issuer. Skipped when no JDK is found (set `JAVA_HOME`).
- C SDK ↔ Node issuer, including DPAPI and TPM-sealed device keys in both directions (the TPM test also covers Python, and is skipped where there is no TPM) and 400 corrupted inputs, built with the undefined-behaviour sanitizer. Skipped when no C compiler is found (set `DPLS_CC`, or install Zig as described in [sdk-c/README.md](sdk-c/README.md)).
- Java and C package installation: full installs, updates, refused downgrades, tampered and foreign packages, mutated packages and state files, and updates that move between the Node, Java and C SDKs on one install folder.

`DPLS_TEST_ONLY=text npm test` runs only the tests whose name contains `text`.

### One shared node_modules

The whole project uses a single `node_modules` folder at the root. npm 6 has no workspaces, so this relies on Node's normal module lookup: code in `desktop/` (or any other subfolder) that cannot find a package nearby looks in the parent folders and finds it in the root `node_modules`.

- Add every dependency to the root `package.json`, including ones used only by `desktop/` or `ui/`.
- `desktop/package.json` declares no dependencies. Do not run `npm install` inside `desktop/`, because that creates a second `node_modules` there.
- After changing dependencies, run `npm install` at the root so `package-lock.json` stays in step.
- `scripts/package.js` copies only the runtime modules it names into the release package. A new runtime dependency must be added to its list as well.

GitHub CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs the Node suite on Ubuntu and Windows, the Python tests, and the C SDK on Ubuntu, macOS and Windows.

## Run it

```sh
export DPLS_PASSPHRASE='a long vault passphrase'
export DPLS_ADMIN_PASSWORD='first admin password'
dpls() { node dist/src/cli.js "$@"; }

dpls init  --ws ws --issuer-id acme --name "ACME Data"    # vault, keys, encrypted DB, admin user
dpls serve --ws ws                                       # UI at http://127.0.0.1:7443/, API under /api/v1
```

Or open it in the desktop app: `npm run desktop` (or `npx electron desktop`) on Windows. It asks for the workspace folder and the passphrase, then starts `serve` itself on a free local port ([desktop/README.md](desktop/README.md)).

In the Management Studio (or through the API):

1. **Settings:** enter company details (printed on invoices). **Products:** create a product, its editions (entitlements, seats for site licences) and prices.
2. **Database Studio:** upload a SQLite file, CSV, JSON, Excel or MySQL dump; convert it to SQLite; inspect it; compare versions. Then protect only the tables, columns and rows that were sold. Protection runs as a background job with progress and cancel.
3. **Sales:** customer → order → invoice (PDF) → payment (receipt PDF).
4. **Devices & Licences:** import the customer's `.req` and issue the `.perm`. This is allowed only once the order is paid.
5. Optionally build a signed `.pkg`, or give a distributor a quota and a `.dkit` and later import its `.sales`.
6. **Backups:** write an encrypted workspace backup. With `DPLS_RECOVERY_PASSPHRASE` set when starting `serve`, backups run on the schedule set under Settings.

### Customer side

```sh
C="--state client --product agri --root ws/trust/root.pub.hex --version 2.1.0"
dpls device-init $C
dpls request  $C --out device.req              # carry to the issuer by USB or LAN
dpls activate $C --perm license.perm
dpls query    $C --db agri-2026.db --asset agri-2026 --sql "SELECT name, yield FROM crops LIMIT 5"
dpls import-rev $C --rev revocations-000001.rev
```

The same in code:

```ts
const dpls = DplsClient.initialize({ stateDir, productId: 'agri', productVersion: '2.1.0',
  trustAnchors: [{ name: 'acme-root', publicKey: Buffer.from(ROOT_PUBLIC_KEY_HEX, 'hex') }] });
dpls.activateLicense(fs.readFileSync('license.perm'));
if (dpls.checkPermission({ table: 'crops', field: 'yield' })) {
  const db = dpls.openProtectedSqlite('agri-2026.db', 'agri-2026');   // read-only, no plaintext copy
}
```

Python (`from dpls.sdk import DplsClient`) and Java (`com.dpls.sdk.DplsClient`) provide the same calls, and all three SDKs can share one state folder.

### Site licences (concurrent and network seats)

Sell a `concurrent` or `network` edition with `seats` and, optionally, a `usageLimit` (other licence types cannot be shared). Issue its licence to one computer on the customer's LAN, then run the server there:

```sh
dpls license-server $C --allow 192.168.1.0/24 --port 7450 --lease-minutes 15
```

One address may hold 2 seats at a time (`--seats-per-host`). On a LAN you don't fully trust, also give `--devices` with the workstation device ids, because any allowed computer can otherwise take a free seat. To free a stuck seat, run this on the server computer: `curl -X POST -H "X-DPLS-Admin: 1" "http://127.0.0.1:7450/v1/evict?device=ID"`.

Workstations need no licence of their own. They borrow a seat:

```sh
dpls query $C --lease-server http://licence-pc:7450 --user alice --db agri-2026.db --asset agri-2026 --sql "..."
```

In code, use `acquireLease(url)`, `renewLease()`, `reportUsage(n)` and `releaseLease()` (Python: `acquire_lease` and so on; Java: the same names; C: `dpls_acquire_lease` and so on). The Java and C command-line tools accept `--lease-server` too.

How a lease is trusted:

- It is signed by the server's device key, carries the server's issuer-signed licence, and wraps the data keys to the workstation. Plain HTTP on the LAN is therefore enough.
- A fake server cannot produce a usable lease.
- Seats free themselves when a lease expires.
- Revocations given to the server reach the workstations inside their next lease.

### Backups

```sh
export DPLS_RECOVERY_PASSPHRASE='kept offline, apart from the backups'
dpls backup        --ws ws --dest ws/backups/2026-12-18.dplsbak [--include-outputs]
dpls backup-verify --in ws/backups/2026-12-18.dplsbak
dpls restore       --in 2026-12-18.dplsbak --ws ws-restored     # new vault sealed under DPLS_PASSPHRASE
```

A `.dplsbak` file holds the key vault (re-sealed under the recovery passphrase), the management database, the audit log and the trust files. Everything except the Argon2-sealed vault is also encrypted, and the whole file is authenticated.

## Portable Windows build

```sh
npm run package            # release/dpls-<version>-win-x64/  (add -- --zip for a .zip)
```

The folder contains:

- `node.exe`, `dpls.cmd` and `start-studio.cmd`;
- `desktop/` and `dpls-studio.cmd`: the **DPLS Studio** desktop app (Electron 22). It asks for the workspace folder and passphrase in its own window, then opens the Studio. Leave it out with `-- --no-desktop`, which saves about 220 MB;
- the compiled app and only the production modules;
- the Python, Java and C SDKs and the docs;
- `install.cmd` and `uninstall.ps1`;
- `SHA256SUMS.txt`.

It needs no admin rights, and nothing is downloaded. Copy it by USB, then either run it in place (`start-studio.cmd WORKSPACE`) or install it for the current user with `install.cmd`. The installer checks every file against `SHA256SUMS.txt` first and refuses a damaged or altered package. It then copies the program to `%LOCALAPPDATA%\Programs\DPLS\<version>`, adds Start-menu shortcuts (including **DPLS Studio**), puts `dpls` on the user's PATH, and adds an entry under Settings > Apps. Uninstalling removes exactly those things. Workspaces, licences and device keys are never removed.

## Security limits

These follow SRS §26:

- Once a device has unlocked the data, an attacker who controls that device can extract it.
- Offline, an attacker can also defeat expiry by rolling back the clock and the stored state.
- Offline devices only learn about revocations when they import a `.rev` file (site-licence workstations get them from the server).

To limit exposure, ship only the data a customer has bought (the extraction step does this), keep the root signing key offline ([docs/ROOT_KEY.md](docs/ROOT_KEY.md)), and read [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md).
