/**
 * Management layer: encrypted DB, sales rules → licence issuance (FR-170/171,
 * BR-004..008), RBAC/auth (§20), Database Studio extraction (FR-027..041).
 */
import * as assert from 'assert';
import * as fs from 'fs';
import * as path from 'path';
import Database = require('better-sqlite3-multiple-ciphers');
import { DplsApp } from '../src/app';
import { extractToSqlcipher, inspectSqlite, findDuplicates } from '../src/data/sqlite-tools';
import { openEncryptedDb } from '../src/mgmt/db';
import { lineTax } from '../src/mgmt/sales';
import { ReportService } from '../src/mgmt/reports';
import { randomBytes } from '../src/core/primitives';
import { DplsClient } from '../src/sdk/client';
import { rejectsCode, test, tmpdir } from './harness';

const FAST_KDF = { m: 1024, t: 1, p: 1 };

export async function makeApp() {
  const dir = tmpdir();
  const app = await DplsApp.create(path.join(dir, 'ws'), 'vault passphrase 1', {
    issuerId: 'acme', issuerName: 'ACME', adminUsername: 'admin', adminPassword: 'admin password 123', kdf: FAST_KDF,
  });
  const productId = app.catalog.createProduct({ code: 'agri', name: 'Agri DB', category: 'Agriculture' }, 'pm');
  const pro = app.catalog.addEdition(productId, {
    code: 'pro', name: 'Professional', licenseType: 'subscription', validityDays: 365, graceDays: 7, maxDevices: 2,
    features: ['query', 'export'], tables: { crops: { access: 'read' } }, minVersion: '1.0.0',
  }, 'pm');
  const trial = app.catalog.addEdition(productId, { code: 'trial', name: 'Trial', licenseType: 'trial', validityDays: 14, maxDevices: 1, features: ['query'] }, 'pm');
  app.catalog.setPrice(pro, 'USD', 12345, 'pm');
  const vat = app.catalog.addTaxRule('VAT 16%', 1600, 'KE', 'admin');
  const customer = app.catalog.createCustomer({ kind: 'organization', name: 'Kilimo Co-op', email: 'ops@kilimo.example', country: 'KE' }, 'sales');
  const src = path.join(dir, 'crops.bin');
  fs.writeFileSync(src, randomBytes(4000));
  app.studio.encryptAsset(src, { assetId: 'agri-2026.1', productId, actor: 'dbeng' });
  const mkClient = (name: string) =>
    DplsClient.initialize({ stateDir: path.join(dir, name), productId: 'agri', productVersion: '1.2.0', trustAnchors: [{ name: 'r', publicKey: app.studio.rootPublicKey }] });
  const device = (name: string) => {
    const c = mkClient(name);
    c.generateDeviceKeys();
    app.studio.importActivationRequest(c.createActivationRequest(), 'licmgr');
    return c;
  };
  return { dir, app, productId, pro, trial, vat, customer, mkClient, device };
}

function sellAndInvoice(env: Awaited<ReturnType<typeof makeApp>>, quantity = 1, actor = 'op1') {
  const orderId = env.app.sales.createOrder({ customerId: env.customer.id, currency: 'USD', taxRuleId: env.vat, items: [{ editionId: env.pro, quantity, discountMinor: 1000 }] }, actor);
  const inv = env.app.sales.issueInvoice(orderId, actor);
  const order = env.app.sales.order(orderId);
  return { orderId, inv, order, itemId: order.items[0].id as string };
}

test('Management DB is SQLCipher-encrypted at rest; wrong key cannot open it', async () => {
  const env = await makeApp();
  const file = path.join(env.app.studio.dir, 'dpls.db');
  env.app.close();
  const raw = fs.readFileSync(file);
  assert.ok(!raw.includes(Buffer.from('Kilimo')), 'customer name visible in database file');
  assert.ok(!raw.slice(0, 16).equals(Buffer.from('SQLite format 3\0', 'binary')));
  assert.throws(() => openEncryptedDb(file, randomBytes(32)), /cannot open/);
  const again = await DplsApp.open(env.app.studio.dir, 'vault passphrase 1');
  assert.strictEqual(again.catalog.customer(env.customer.code).name, 'Kilimo Co-op');
  again.close();
});

test('Order totals: integer minor units, discount, per-line half-up tax', async () => {
  assert.strictEqual(lineTax(36035, 1600), 5766);
  assert.strictEqual(lineTax(5, 1000), 1); // 0.5 rounds up
  assert.strictEqual(lineTax(4, 1000), 0);
  const env = await makeApp();
  const { order, inv } = sellAndInvoice(env, 3);
  assert.strictEqual(order.subtotal_minor, 37035);
  assert.strictEqual(order.discount_minor, 1000);
  assert.strictEqual(order.tax_minor, 5766);
  assert.strictEqual(order.total_minor, 41801);
  assert.ok(/^INV-\d{4}-000001$/.test(inv.number), inv.number);
  assert.strictEqual(order.status, 'invoiced');
});

test('Licence issuance needs payment (FR-170) and is limited to quantity (FR-171)', async () => {
  const env = await makeApp();
  const { app } = env;
  const a = env.device('a');
  const b = env.device('b');
  const c3 = env.device('c');
  const { inv, itemId, order } = sellAndInvoice(env, 2);
  assert.throws(() => app.licensing.issueForOrderItem({ orderItemId: itemId, deviceIds: [a.deviceId!], actor: 'lm' }), /FR-170/);
  app.sales.recordPayment({ invoiceId: inv.id, amountMinor: 10000, currency: 'USD', method: 'bank-transfer', reference: 'TT-1' }, 'acct');
  assert.throws(() => app.licensing.issueForOrderItem({ orderItemId: itemId, deviceIds: [a.deviceId!], actor: 'lm' }), /partially_paid/);
  assert.throws(() => app.sales.recordPayment({ invoiceId: inv.id, amountMinor: order.total_minor, currency: 'USD', method: 'cash' }, 'acct'), /exceeds outstanding/);
  assert.throws(() => app.sales.recordPayment({ invoiceId: inv.id, amountMinor: 100, currency: 'EUR', method: 'cash' }, 'acct'), /invoice is in USD/);
  const pay = app.sales.recordPayment({ invoiceId: inv.number, amountMinor: order.total_minor - 10000, currency: 'USD', method: 'mobile-money' }, 'acct');
  assert.strictEqual(pay.orderStatus, 'paid');
  assert.throws(() => app.licensing.issueForOrderItem({ orderItemId: itemId, deviceIds: [a.deviceId!, b.deviceId!, c3.deviceId!], actor: 'lm' }), /allows 2 device/);

  const l1 = app.licensing.issueForOrderItem({ orderItemId: itemId, deviceIds: [a.deviceId!], actor: 'lm' });
  app.licensing.issueForOrderItem({ orderItemId: itemId, deviceIds: [b.deviceId!], actor: 'lm' });
  assert.throws(() => app.licensing.issueForOrderItem({ orderItemId: itemId, deviceIds: [c3.deviceId!], actor: 'lm' }), /FR-171/);

  // BR-005: entitlements come from the edition
  const v = a.activateLicense(l1.bytes);
  assert.deepStrictEqual(v.payload.features, ['query', 'export']);
  assert.strictEqual(v.payload.edition, 'pro');
  assert.strictEqual(v.payload.maxDevices, 2);
  assert.ok(a.checkPermission({ table: 'crops' }) && !a.checkPermission({ table: 'other' }));
});

test('A licence unlocks every asset of the product; a renewal adds assets published since', async () => {
  const env = await makeApp();
  const { app } = env;
  const a = env.device('a');
  // A second file of the same product, published after the first (as in a map + database product).
  const maps = path.join(env.dir, 'maps.bin');
  fs.writeFileSync(maps, randomBytes(3000));
  const mapsAsset = app.studio.encryptAsset(maps, { assetId: 'agri-maps', productId: env.productId, actor: 'dbeng' });
  const { inv, itemId, order } = sellAndInvoice(env, 2);
  app.sales.recordPayment({ invoiceId: inv.id, amountMinor: order.total_minor, currency: 'USD', method: 'cash' }, 'acct');
  const lic = app.licensing.issueForOrderItem({ orderItemId: itemId, deviceIds: [a.deviceId!], actor: 'lm' });
  assert.deepStrictEqual(app.studio.license(lic.licenseId).assets.sort(), ['agri-2026.1', 'agri-maps']);
  a.activateLicense(lic.bytes);
  assert.ok(a.readProtectedResource(mapsAsset.file).equals(fs.readFileSync(maps)));
  const first = app.studio.db.prepare(`SELECT file FROM database_assets WHERE id = 'agri-2026.1'`).get() as { file: string };
  assert.strictEqual(a.readProtectedResource(first.file).length, 4000);

  // An explicit list narrows the licence, and a renewal keeps that narrowing but adds a newer release.
  const b = env.device('b');
  // Times are kept to the second: date the earlier releases back so the order is unambiguous.
  app.studio.db.prepare(`UPDATE database_assets SET created_at = '2026-01-01T00:00:00.000Z'`).run();
  const narrow = app.licensing.issueForOrderItem({ orderItemId: itemId, deviceIds: [b.deviceId!], assetIds: ['agri-maps'], actor: 'lm' });
  assert.deepStrictEqual(app.studio.license(narrow.licenseId).assets, ['agri-maps']);
  const next = path.join(env.dir, 'release2.bin');
  fs.writeFileSync(next, randomBytes(100));
  await new Promise((r) => setTimeout(r, 1100));
  app.studio.encryptAsset(next, { assetId: 'agri-2027.1', productId: env.productId, actor: 'dbeng' });
  const renewal = sellAndInvoice(env);
  app.sales.recordPayment({ invoiceId: renewal.inv.id, amountMinor: renewal.order.total_minor, currency: 'USD', method: 'cash' }, 'acct');
  const up = app.licensing.renewOrUpgrade({ licenseId: narrow.licenseId, orderItemId: renewal.itemId, actor: 'lm' });
  assert.deepStrictEqual(app.studio.license(up.licenseId).assets.sort(), ['agri-2027.1', 'agri-maps']);
});

test('History is immutable: invoices, payments, licences, revocations (BR-006..008)', async () => {
  const env = await makeApp();
  const { app } = env;
  const a = env.device('a');
  const { inv, itemId, order } = sellAndInvoice(env);
  app.sales.recordPayment({ invoiceId: inv.id, amountMinor: order.total_minor, currency: 'USD', method: 'cash' }, 'acct');
  const lic = app.licensing.issueForOrderItem({ orderItemId: itemId, deviceIds: [a.deviceId!], actor: 'lm' });
  const db = app.studio.db;
  assert.throws(() => db.prepare('UPDATE invoices SET total_minor = 1').run(), /immutable/);
  assert.throws(() => db.prepare('DELETE FROM invoices').run(), /cannot be deleted/);
  assert.throws(() => db.prepare('UPDATE payments SET amount_minor = 1').run(), /immutable/);
  assert.throws(() => db.prepare('DELETE FROM licenses').run(), /cannot be deleted/);
  assert.throws(() => db.prepare('UPDATE licenses SET not_after = 99999999999').run(), /only change status/);
  assert.throws(() => db.prepare('UPDATE sales_order_items SET unit_price_minor = 1').run(), /frozen/);
  app.studio.revoke({ licenseIds: [lic.licenseId], reason: 'test', actor: 'lm' });
  assert.throws(() => db.prepare(`UPDATE licenses SET status = 'active' WHERE id = ?`).run(lic.licenseId), /never un-revoke/);
  assert.throws(() => db.prepare('DELETE FROM license_revocations').run(), /cannot be deleted/);
  assert.throws(() => app.sales.cancelOrder(env.app.sales.order(order.id).id, 'x', 'op'), /refund it instead/);
});

test('Approved exception allows issuance before payment; creator cannot self-approve (§14.2, §20.2)', async () => {
  const env = await makeApp();
  const a = env.device('a');
  const { orderId, itemId } = sellAndInvoice(env, 1, 'op1');
  assert.throws(() => env.app.sales.approveLicenseException(orderId, 'govt PO pending', 'op1'), /cannot approve/);
  env.app.sales.approveLicenseException(orderId, 'govt PO pending', 'manager');
  const lic = env.app.licensing.issueForOrderItem({ orderItemId: itemId, deviceIds: [a.deviceId!], actor: 'lm' });
  assert.ok(lic.licenseId);
  assert.ok(env.app.studio.audit.search((r) => r.action === 'sales.license_exception.approve').length === 1);
});

test('Free trial needs no payment; upgrade is usable at once, extends the end date and supersedes', async () => {
  const env = await makeApp();
  const { app } = env;
  const a = env.device('a');
  const t = app.sales.createOrder({ customerId: env.customer.id, currency: 'USD', items: [{ editionId: env.trial, quantity: 1 }] }, 'op');
  app.sales.issueInvoice(t, 'op');
  assert.strictEqual(app.sales.order(t).status, 'paid');
  const trialLic = app.licensing.issueForOrderItem({ orderItemId: app.sales.order(t).items[0].id, deviceIds: [a.deviceId!], actor: 'lm' });
  assert.strictEqual(a.activateLicense(trialLic.bytes).payload.licenseType, 'trial');

  // upgrade trial -> pro, paid
  const { inv, itemId, order } = sellAndInvoice(env);
  app.sales.recordPayment({ invoiceId: inv.id, amountMinor: order.total_minor, currency: 'USD', method: 'cash' }, 'acct');
  const old = app.studio.license(trialLic.licenseId);
  const up = app.licensing.renewOrUpgrade({ licenseId: trialLic.licenseId, orderItemId: itemId, actor: 'lm' });
  const v = a.activateLicense(up.bytes); // usable immediately
  assert.strictEqual(v.payload.notAfter, old.not_after! + 365 * 86400); // remaining trial time is kept
  assert.ok(a.checkPermission({ feature: 'export' }));
  assert.strictEqual(v.payload.supersedes, trialLic.licenseId);
  assert.strictEqual(app.studio.license(trialLic.licenseId).status, 'superseded');
  assert.throws(() => app.licensing.renewOrUpgrade({ licenseId: trialLic.licenseId, orderItemId: itemId, actor: 'lm' }), /superseded/);
});

test('Full refund issues a credit note and revokes licences per policy', async () => {
  const env = await makeApp();
  const { app } = env;
  const a = env.device('a');
  const { inv, itemId, order } = sellAndInvoice(env);
  const pay = app.sales.recordPayment({ invoiceId: inv.id, amountMinor: order.total_minor, currency: 'USD', method: 'cash' }, 'acct');
  const lic = app.licensing.issueForOrderItem({ orderItemId: itemId, deviceIds: [a.deviceId!], actor: 'lm' });
  a.activateLicense(lic.bytes);
  const part = app.sales.refund({ paymentId: pay.receipt, amountMinor: 1000, reason: 'goodwill' }, 'acct');
  assert.ok(!part.fullyRefunded && /^CN-/.test(part.creditNote));
  assert.strictEqual(app.sales.order(order.id).status, 'partially_paid');
  assert.throws(() => app.sales.refund({ paymentId: pay.id, amountMinor: order.total_minor, reason: 'x' }, 'acct'), /between 1 and/);
  const full = app.sales.refund({ paymentId: pay.id, amountMinor: order.total_minor - 1000, reason: 'chargeback' }, 'acct');
  assert.ok(full.fullyRefunded);
  const pol = app.licensing.applyRefundPolicy(full.orderId, 'acct');
  assert.deepStrictEqual(pol.revoked, [lic.licenseId]);
  a.importRevocationList(pol.rev!);
  assert.strictEqual(a.getLicenseStatus().status, 'revoked');
});

test('Anonymisation removes personal data but keeps invoice snapshots and licence history (FR-151)', async () => {
  const env = await makeApp();
  const { inv } = sellAndInvoice(env);
  env.app.catalog.anonymizeCustomer(env.customer.id, 'dpo');
  const c = env.app.catalog.customer(env.customer.id);
  assert.strictEqual(c.email, null);
  assert.strictEqual(c.status, 'anonymized');
  const snap = JSON.parse((env.app.studio.db.prepare('SELECT snapshot FROM invoices WHERE id = ?').get(inv.id) as any).snapshot);
  assert.strictEqual(snap.customer.name, 'Kilimo Co-op'); // legal record retained
});

test('Auth: Argon2id login, lockout after 5 failures, RBAC separation of duties', async () => {
  const env = await makeApp();
  const { auth } = env.app;
  await auth.createUser('sam', 'Sam Seller', 'sales password 1', ['sales_operator'], 'admin');
  const s = await auth.login('sam', 'sales password 1', '127.0.0.1');
  const p = auth.authenticate(s.token);
  assert.ok(p.permissions.has('sales.write'));
  for (const forbidden of ['keys.manage', 'licenses.issue', 'payments.write', 'sales.price_override']) assert.ok(!p.permissions.has(forbidden), forbidden);
  await assert.rejects(auth.createUser('weak', 'W', 'short', [], 'admin'), /12 characters/);
  for (let i = 0; i < 5; i++) await assert.rejects(auth.login('sam', 'wrong password!!', null), /invalid username or password/);
  await assert.rejects(auth.login('sam', 'sales password 1', null), /locked/);
  await assert.rejects(auth.login('nobody', 'whatever password', null), /invalid username or password/);
  auth.logout(s.token);
  assert.throws(() => auth.authenticate(s.token), /invalid session/);
  assert.ok(env.app.studio.audit.search((r) => r.action === 'auth.account.locked').length === 1);
  assert.ok(!fs.readFileSync(path.join(env.app.studio.dir, 'audit.log'), 'utf8').includes('wrong password'));
});

test('Reports: dashboard counts, outstanding, CSV formula-injection guard', async () => {
  const env = await makeApp();
  sellAndInvoice(env);
  const d = env.app.reports.dashboard();
  assert.strictEqual(d.products, 1);
  assert.strictEqual(d.protectedAssets, 1);
  assert.strictEqual(d.outstanding.USD, 13160); // 12345 - 1000 = 11345 + 16% VAT (1815)
  assert.strictEqual(env.app.reports.sales('month')[0].units, 1);
  const csv = ReportService.toCsv([{ name: '=HYPERLINK("x")', n: 1 }]);
  assert.ok(csv.includes(`"'=HYPERLINK(""x"")"`), csv);
});

// ------------------------------------------------------------ Database Studio

function sampleDb(file: string) {
  const db = new Database(file);
  db.exec(`
    CREATE TABLE regions (id INTEGER PRIMARY KEY, country TEXT NOT NULL, name TEXT NOT NULL);
    CREATE TABLE crops (id INTEGER PRIMARY KEY, region_id INTEGER REFERENCES regions(id), name TEXT NOT NULL, yield REAL, cost REAL);
    CREATE INDEX crops_name ON crops(name);
    CREATE INDEX crops_cost ON crops(cost);
    CREATE TABLE internal_notes (id INTEGER PRIMARY KEY, secret TEXT);
  `);
  const r = db.prepare('INSERT INTO regions VALUES (?, ?, ?)');
  r.run(1, 'KE', 'Rift Valley');
  r.run(2, 'TZ', 'Arusha');
  r.run(3, 'US', 'Iowa');
  const c = db.prepare('INSERT INTO crops (region_id, name, yield, cost) VALUES (?, ?, ?, ?)');
  for (let i = 0; i < 300; i++) c.run((i % 3) + 1, ['maize', 'teff', 'sorghum'][i % 3], i / 10, 100 + i);
  db.prepare('INSERT INTO internal_notes VALUES (1, ?)').run('TOP-SECRET-MARGINS');
  db.close();
}

test('Inspect SQLite: tables, columns, indexes, FKs, integrity, duplicates (FR-027..033)', () => {
  const dir = tmpdir();
  const f = path.join(dir, 'src.sqlite');
  sampleDb(f);
  const i = inspectSqlite(f);
  assert.deepStrictEqual(i.tables.map((t) => t.name), ['crops', 'internal_notes', 'regions']);
  const crops = i.tables.find((t) => t.name === 'crops')!;
  assert.strictEqual(crops.rowCount, 300);
  assert.deepStrictEqual(crops.foreignKeys, [{ column: 'region_id', refTable: 'regions', refColumn: 'id' }]);
  assert.ok(crops.indexes.some((x) => x.name === 'crops_name'));
  assert.deepStrictEqual(i.integrity, ['ok']);
  assert.strictEqual(i.sha256.length, 64);
  const d = findDuplicates(f, 'crops', ['name']);
  assert.strictEqual(d.length, 3);
  assert.strictEqual(d[0].count, 100);
});

test('Extract only purchased tables/columns/rows straight into SQLCipher (FR-035/036/041, BR-016)', () => {
  const dir = tmpdir();
  const src = path.join(dir, 'src.sqlite');
  sampleDb(src);
  const before = fs.readFileSync(src);
  const key = randomBytes(32);
  const out = path.join(dir, 'product.db');
  const r = extractToSqlcipher(src, out, key, [
    { table: 'regions', where: "country IN ('KE','TZ')" },
    { table: 'crops', columns: ['id', 'region_id', 'name', 'yield'], where: 'region_id IN (1, 2)' },
  ]);
  assert.deepStrictEqual(r.tables.map((t) => [t.table, t.rows]), [['regions', 2], ['crops', 200]]);
  assert.ok(fs.readFileSync(src).equals(before), 'source modified');
  const raw = fs.readFileSync(out);
  assert.ok(!raw.includes(Buffer.from('Rift Valley')) && !raw.includes(Buffer.from('maize')), 'plaintext in output');
  assert.throws(() => openEncryptedDb(out, randomBytes(32)), /cannot open/);
  const db = openEncryptedDb(out, key, { readonly: true });
  const tables = (db.prepare(`SELECT name FROM sqlite_master WHERE type='table'`).all() as any[]).map((x) => x.name).sort();
  assert.deepStrictEqual(tables, ['crops', 'regions']); // internal_notes never shipped
  assert.deepStrictEqual((db.prepare('PRAGMA table_info(crops)').all() as any[]).map((c) => c.name), ['id', 'region_id', 'name', 'yield']); // no cost column
  const idx = (db.prepare(`SELECT name FROM sqlite_master WHERE type='index'`).all() as any[]).map((x) => x.name);
  assert.ok(idx.includes('crops_name') && !idx.includes('crops_cost'));
  db.close();
  assert.throws(() => extractToSqlcipher(src, path.join(dir, 'x.db'), key, [{ table: 'crops', where: '1=1; DROP TABLE crops' }]), /may not contain/);
  assert.throws(() => extractToSqlcipher(src, path.join(dir, 'y.db'), key, [{ table: 'nope' }]), /no table/);
  assert.ok(!fs.existsSync(path.join(dir, 'y.db')) && fs.readdirSync(dir).every((n) => !n.includes('partial')));
});

test('End to end: protect SQLite as SQLCipher, sell, license, client queries without a plaintext copy', async () => {
  const env = await makeApp();
  const src = path.join(env.dir, 'agri.sqlite');
  sampleDb(src);
  const asset = env.app.studio.protectSqlite(src, { assetId: 'agri-db-2026.2', productId: env.productId, selection: [{ table: 'crops', columns: ['id', 'name', 'yield'] }], actor: 'dbeng' });
  assert.strictEqual(asset.format, 'sqlcipher');
  const a = env.device('a');
  const { inv, itemId, order } = sellAndInvoice(env);
  env.app.sales.recordPayment({ invoiceId: inv.id, amountMinor: order.total_minor, currency: 'USD', method: 'cash' }, 'acct');
  const lic = env.app.licensing.issueForOrderItem({ orderItemId: itemId, deviceIds: [a.deviceId!], assetIds: ['agri-db-2026.2'], actor: 'lm' });
  a.activateLicense(lic.bytes);
  const before = fs.readdirSync(env.dir).length;
  const db = a.openProtectedSqlite(asset.file, 'agri-db-2026.2');
  const rows = db.prepare(`SELECT name, count(*) AS n FROM crops GROUP BY name ORDER BY name`).all();
  assert.deepStrictEqual(rows, [{ name: 'maize', n: 100 }, { name: 'sorghum', n: 100 }, { name: 'teff', n: 100 }]);
  assert.throws(() => db.prepare(`DELETE FROM crops`).run(), /readonly/);
  db.close();
  assert.strictEqual(fs.readdirSync(env.dir).length, before, 'client created files next to the product');
  // licence for a different asset does not open this database
  const b = env.device('b');
  const { inv: inv2, itemId: item2, order: o2 } = sellAndInvoice(env);
  env.app.sales.recordPayment({ invoiceId: inv2.id, amountMinor: o2.total_minor, currency: 'USD', method: 'cash' }, 'acct');
  b.activateLicense(env.app.licensing.issueForOrderItem({ orderItemId: item2, deviceIds: [b.deviceId!], assetIds: ['agri-2026.1'], actor: 'lm' }).bytes);
  assert.throws(() => b.openProtectedSqlite(asset.file, 'agri-db-2026.2'), /DPLS_E_PERMISSION_DENIED/);
});

test('Vault backup restores the management DB key (BRK-006 / disaster recovery)', async () => {
  const env = await makeApp();
  const backup = path.join(env.dir, 'vault-backup.cbor');
  await env.app.studio.backupVault(backup, 'offline recovery phrase', 'custodian', FAST_KDF);
  const ws = env.app.studio.dir;
  env.app.close();
  fs.copyFileSync(backup, path.join(ws, 'vault.cbor')); // primary vault lost; restore from backup
  await rejectsCode(DplsApp.open(ws, 'vault passphrase 1'), 'DPLS_E_VAULT_BAD_PASSPHRASE');
  const restored = await DplsApp.open(ws, 'offline recovery phrase');
  assert.strictEqual(restored.catalog.customer(env.customer.code).name, 'Kilimo Co-op');
  restored.close();
});
