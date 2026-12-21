# DPLS local REST API v1

Start the server with `dpls serve --ws <workspace>`, with the vault passphrase in `DPLS_PASSPHRASE`. It listens on `http://127.0.0.1:7443/api/v1` by default, and serves the Management Studio UI at `http://127.0.0.1:7443/`.

## Conventions

- **Authentication.** Call `POST /auth/login` and send the returned token on every request as `Authorization: Bearer <token>`. Sessions last at most 8 hours and end after 30 minutes idle. After 5 failed logins the account is locked for 15 minutes.
- **Request bodies** must be JSON (`Content-Type: application/json`) and no larger than 1 MiB. The one exception is the file upload, `PUT /import-files/:name`, which takes the raw file as `application/octet-stream` (up to 2 GiB). A request whose `Origin` header is anything other than `http://<Host>` (the UI's own origin) is refused with 403. There is no CORS.
- **Money** is always an integer in minor units with a currency code: `amountMinor: 250000, currency: "KES"` means KES 2,500.00.
- **Binary files** (`.req`, `.perm`, `.rev`) travel as base64 strings. Documents (PDF, Excel, CSV) come back as file downloads with `Content-Disposition`.
- **Server-side files** are read only from `<workspace>/import/` and backups are written only to `<workspace>/backups/`. Pass a bare file name; paths are rejected.
- **Errors** look like `{"error": {"message": "...", "code": "DPLS_E_..."}}`. Status codes: 400 invalid input or business rule, 401 not authenticated, 403 missing permission, 409 conflict, 413 body too large, 415 not JSON, 421 wrong Host, 423 account locked, 429 rate limited.

## Endpoints

| Method | Path | Permission | Purpose |
|---|---|---|---|
| POST | /auth/login | — | `{username, password}` → `{token, expiresAt, user}` |
| POST | /auth/logout | — | end the session |
| GET | /auth/me | any | current user and permissions |
| POST | /users | users.manage | `{username, displayName, password, roles[]}` |
| GET | /users, /roles | users.manage | users with their roles; the built-in roles |
| PUT | /users/:id/roles | users.manage | `{roles[]}`; ends that user's sessions |
| GET | /settings | settings.manage | all settings |
| PUT | /settings/:key | settings.manage | `{value}`: number formats, `policy.revoke_on_full_refund`, `company.name/address/tax_id/email/phone`, `invoice.footer`, `backup.interval_hours`, `backup.keep` |
| GET | /tax-rules, /currencies | sales.read | reference data |
| POST | /tax-rules | settings.manage | `{name, rateBp, country?}` (1600 = 16%) |
| GET / POST | /products | products.read / write | list / `{code, name, category?, description?}` |
| GET | /products/:idOrCode | products.read | with editions, prices, versions, assets |
| POST | /products/:id/editions | products.write | entitlements: `licenseType, validityDays, graceDays, maxDevices, features[], tables{}, datasets[], geo[], minVersion, maxVersion, isTrial, seats, usageLimit`; `concurrent` and `network` editions need `seats` |
| POST | /products/:id/versions | products.write | `{version, notes?}` |
| POST | /editions/:id/prices | products.write | `{currency, amountMinor}`; closes the previous price |
| POST | /customers | customers.write | `{kind: individual\|organization, name, email?, phone?, country?, taxId?, ...}` |
| GET | /customers?q= | customers.read | search |
| GET | /customers/:id | customers.read | with order, licence and device history |
| POST | /customers/:id/anonymize | customers.write | removes personal data; invoices keep their snapshot |
| POST | /orders | sales.write | `{customerId, currency, taxRuleId?, items:[{editionId, quantity, discountMinor?, unitPriceMinor?}]}`; `unitPriceMinor` needs sales.price_override |
| GET | /orders, /orders/:id | sales.read | an order includes its items, invoice and payments |
| POST | /orders/:id/invoice | sales.write | freezes the order into an invoice that can't be changed |
| POST | /orders/:id/cancel | sales.write | only when there are no payments |
| POST | /orders/:id/approve-license-exception | licenses.approve_exception | allow issuing before payment; the approver must not be the order's creator |
| GET | /invoices/:idOrNumber | sales.read | |
| GET | /invoices/:idOrNumber/pdf | sales.read | printable invoice (PDF) with company details and payments |
| GET | /payments/:idOrReceipt/receipt | sales.read | payment receipt (PDF) |
| POST | /payments | payments.write | `{invoiceId, amountMinor, currency, method, reference?, receivedAt?}` |
| POST | /refunds | refunds.write | `{paymentId, amountMinor, reason}`; a full refund revokes licences under the policy and returns `revocationList` |
| GET | /assets, /assets/files | assets.read | protected assets; files waiting in `import/` |
| PUT | /import-files/:name | assets.protect | raw upload (`application/octet-stream`) into `import/`; never overwrites |
| POST | /import-files/delete | assets.protect | `{file}` |
| POST | /assets/convert | assets.protect | `{file, format?: csv\|json\|xlsx\|mysql, table?, delimiter?, header?, output?}` → SQLite file in `import/` with tables, row counts and warnings |
| POST | /assets/compare | assets.read | `{fileA, fileB}`: schema and row differences between two SQLite files |
| POST | /assets/inspect | assets.read | `{file}`: tables, columns, indexes, foreign keys, integrity, SHA-256 |
| POST | /assets/preview | assets.read | `{file, table, limit?, offset?}` |
| POST | /assets/import | assets.protect | `{file, assetId, productId, format: sqlcipher\|edb, selection?:[{table, columns?, where?}], alg?}`; answers when done (work runs in a worker thread) |
| POST | /encryption/jobs | assets.protect | same body; returns the queued job at once |
| GET | /encryption/jobs, /encryption/jobs/:id | assets.read | jobs with `status` (queued, running, done, failed, cancelled) and `progress_done` / `progress_total` |
| POST | /encryption/jobs/:id/cancel | assets.protect | stops a queued or running job; no output is left behind |
| POST | /activation-requests | devices.write | `{request: base64 .req, customerId?}` |
| POST | /licenses/issue | licenses.issue | `{orderItemId, deviceIds[], assetIds?}` → `{licenseId, perm}`; without `assetIds` the licence unlocks every protected asset of the product |
| POST | /licenses/renew | licenses.issue | `{licenseId, orderItemId, assetIds?}`: renewal or upgrade, extends the end date; keeps the old licence's assets and adds those published since |
| POST | /licenses/verify | licenses.read | `{perm, productCode, deviceId?}` |
| POST | /licenses/revoke | licenses.revoke | `{licenseIds?, deviceIds?, reason}` → `{seq, rev}` |
| GET | /licenses?status=, /devices | licenses.read | lists (newest 500) |
| GET | /licenses/:id, /licenses/:id/perm | licenses.read | |
| GET | /revocations/latest | licenses.read | newest cumulative `.rev` |
| POST | /packages/build | packages.build | `{productId, kind: full\|update, version, previousVersion?, minSdkVersion?, allowRollback?, assetIds[], documents?[], removed?[], notes?}` → signed `.pkg`/`.upd` in `out/` |
| GET | /packages | products.read | built packages |
| GET / POST | /distributors | distributors.manage | list / `{id, name, email?, territories?[], commissionBp?, currency}` |
| GET | /distributors/:id | distributors.manage | with pricing, quotas and reconciliation |
| POST | /distributors/:id/keys | distributors.manage | `{registration}`: base64 key registration from the distributor tool; issues its certificate |
| POST | /distributors/:id/pricing | distributors.manage | `{editionId, wholesaleMinor}` |
| POST | /distributors/:id/quotas | distributors.manage | `{editionId, licenses, validUntil}` |
| POST | /distributors/:id/kit | distributors.manage + keys.manage | `{validDays}` → base64 `.dkit` (contains the product DEKs, wrapped to the distributor) |
| POST | /distributors/sales | distributors.manage | `{sales}`: base64 `.sales` file; re-verifies every `.perm`, flags over-quota and out-of-territory sales |
| POST | /distributors/:id/commissions | distributors.manage | `{period: "YYYY-MM"}` → commission statement |
| POST | /distributors/:id/suspend | distributors.manage | blocks new kits; sales made earlier can still be imported |
| GET | /reports/dashboard | reports.read | |
| GET | /reports/sales?period=day\|month\|year&from&to&format= | reports.read | `format=csv\|xlsx\|pdf`, JSON by default |
| GET | /reports/outstanding, /reports/expiry?days= | reports.read | `format=csv\|xlsx\|pdf` |
| GET | /audit?action=&actor=&limit=, /audit/verify | audit.read | |
| POST | /backups | keys.manage | `{name, recoveryPassphrase}`: vault-only backup (`.vault`) |
| POST | /backups/workspace | keys.manage | `{name, recoveryPassphrase (16+), includeOutputs?}`: full encrypted workspace backup (`.dplsbak`) |
| GET | /backups | keys.manage | backups in `backups/` |
| POST | /backups/verify | keys.manage | `{name, recoveryPassphrase}`: checks authentication, every file, the database and the audit chain |

Restoring is done offline with `dpls restore`, because a running workspace cannot replace itself.

## Site licence server (separate process)

`dpls license-server` listens on its own port (7450 by default) and accepts only the addresses given with `--allow`.

| Method | Path | Body | Purpose |
|---|---|---|---|
| POST | /v1/lease | `application/cbor`: a lease request signed by the workstation's device key (action `acquire`, `release` or `usage`) | answers with a signed lease (`application/cbor`) or `{released: true}`. Errors are JSON with a DPLS code; 409 means `DPLS_E_SEATS_EXHAUSTED`. |
| GET | /v1/status | — | seats, leases and usage; from the server computer itself only |
| POST | /v1/evict?device=ID | — (header `X-DPLS-Admin: 1`) | frees that workstation's seat; from the server computer itself only |

Only `concurrent` and `network` licences with a seat count can be served; the server refuses to start with anything else and workstations refuse such leases. Each client address may hold `--seats-per-host` seats (default 2), and a workstation's product version must be inside the licence's range. Requests are valid for 5 minutes and each one only once, across restarts as well. The SDKs build and check these messages; there is no need to handle them by hand.

## Rules the API enforces (SRS §14.2)

- A licence needs a **paid** order item, an approved exception, or a zero-price trial edition (FR-170).
- One order item of quantity *n* produces at most *n* licences, renewals included (FR-171).
- Entitlements (features, tables, devices, validity, versions) always come from the purchased edition (BR-005).
- Invoices, payments, refunds, issued licences and revocations cannot be edited or deleted. The database enforces this with triggers (BR-006/007/008).

## Example: from sale to activation

```sh
API=http://127.0.0.1:7443/api/v1
TOKEN=$(curl -s -X POST $API/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"..."}' | jq -r .token)
H=(-H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json')

curl "${H[@]}" -X POST $API/orders -d '{"customerId":"C-000001","currency":"KES","items":[{"editionId":"<id>","quantity":1}]}'
curl "${H[@]}" -X POST $API/orders/<orderId>/invoice -d '{}'
curl "${H[@]}" -X POST $API/payments -d '{"invoiceId":"INV-2026-000001","amountMinor":250000,"currency":"KES","method":"mobile-money","reference":"MPESA-QX1"}'
curl "${H[@]}" -X POST $API/activation-requests -d "{\"request\":\"$(base64 -w0 device.req)\"}"
curl "${H[@]}" -X POST $API/licenses/issue -d '{"orderItemId":"<itemId>","deviceIds":["<deviceId>"]}' | jq -r .perm | base64 -d > license.perm
```
