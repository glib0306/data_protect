# DPLS Python edition

A byte-compatible Python implementation of the DPLS security core and client SDK. Files produced by the Node issuer work here, and files produced here work there. The Node test suite checks this in both directions.

| Module | Contents |
|---|---|
| `cbor`, `cose`, `trust` | deterministic CBOR, COSE_Sign1 (Ed25519), issuer certificates |
| `hpke`, `primitives` | HPKE base mode; Ed25519, X25519, HKDF, AES-256-GCM, ChaCha20-Poly1305 (via `cryptography`) |
| `license` | `.req`, `.perm`, `.rev`: create and verify |
| `edb`, `pkg` | `.edb` containers, signed `.pkg`/`.upd` packages with staged install |
| `vault` | the issuer key vault (Argon2id, same file as the Node issuer) |
| `keystore` | device keys in `device.cbor`; DPAPI-protected on Windows (v2), or TPM-sealed with `key_protection='tpm'` (v3) |
| `lease` | site licence leases (workstation side) |
| `sdk` | `DplsClient`, the customer-side API |

## Install

Python 3.7 or later.

```sh
python -m venv .venv
.venv/Scripts/pip install -r requirements.txt     # or: pip install .[sqlcipher]
```

`sqlcipher3-wheels` is only needed to open SQLCipher product databases (`open_protected_sqlite`).

## Use

```python
from dpls.sdk import DplsClient

root = bytes.fromhex(open('root.pub.hex').read().strip())
c = DplsClient.initialize('state', 'agri', '2.1.0', [('acme-root', root)])
c.generate_device_keys()
open('device.req', 'wb').write(c.create_activation_request('PO-1234'))
# ... the issuer returns license.perm
c.activate_license(open('license.perm', 'rb').read())
status, code = c.get_license_status()          # ('valid', None)
if c.check_permission(table='crops', field='yield'):
    con = c.open_protected_sqlite('agri-2026.db', 'agri-2026')   # read-only, no plaintext copy
    print(con.execute('SELECT name, yield FROM crops LIMIT 5').fetchall())
data = c.read_protected_resource('maps.edb')    # authenticated decryption of a small .edb
```

Site licence (no local licence needed):

```python
info = c.acquire_lease('http://licence-pc:7450', user='alice')   # raises DPLS_E_SEATS_EXHAUSTED when full
left = c.report_usage(1)                                         # usage-limited licences
c.release_lease()
```

Errors are `dpls.errors.DplsError` with a `code` such as `DPLS_E_LICENSE_EXPIRED`. The codes are the same in every SDK.

## Command line

```sh
python -m dpls status --state state --product agri --root root.pub.hex --version 2.1.0
```

Commands: `device-init`, `request`, `activate`, `status`, `import-rev`, `check`, `decrypt`, `query`, `verify-pkg`, `install-pkg`, `inspect-req`, `vault-keys`. See `python -m dpls -h`.

## Tests

```sh
.venv/Scripts/python -m unittest discover -s . -p "test_*.py" -t .
```

`tests/interop_tool.py` is driven by the Node suite (`test/interop.test.ts`, `test/lease.test.ts`).
