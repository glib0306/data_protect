/** Signed packages / updates (FR-185..199) and offline distribution (FR-175..184). */
import * as assert from 'assert';
import * as fs from 'fs';
import * as path from 'path';
import { issuePermission } from '../src/core/license';
import { safeRelativeName } from '../src/core/pkg';
import { DistributorTool } from '../src/distributor/tool';
import { DplsClient } from '../src/sdk/client';
import { verifyCertificate } from '../src/core/trust';
import { decode } from '../src/core/cbor';
import { test, throwsCode } from './harness';
import { makeApp } from './mgmt.test';

type Env = Awaited<ReturnType<typeof makeApp>>;

function client(env: Env, name: string, version = '1.2.0') {
  return DplsClient.initialize({ stateDir: path.join(env.dir, name), productId: 'agri', productVersion: version, trustAnchors: [{ name: 'r', publicKey: env.app.studio.rootPublicKey }] });
}

// ------------------------------------------------------------ packages

test('Package names: traversal, absolute, drive, reserved and control names are unsafe', () => {
  for (const ok of ['data/a.edb', 'docs/readme.txt', 'x']) assert.ok(safeRelativeName(ok), ok);
  for (const badName of ['../x', 'a/../../x', '/etc/passwd', 'C:\\x', 'c:/x', 'a\\b', 'CON', 'docs/nul.txt', 'a//b', 'a/./b', 'trailing.', 'x\u0000y', ''])
    assert.ok(!safeRelativeName(badName), JSON.stringify(badName));
});

test('Packages: signed full install, update with removal, rollback and replay refused', async () => {
  const env = await makeApp();
  const st = env.app.studio;
  fs.writeFileSync(path.join(env.dir, 'manual.txt'), 'How to use the crop database');
  const v1 = st.buildProductPackage({ productId: env.productId, kind: 'full', version: '1.0.0', assetIds: ['agri-2026.1'], extraFiles: [{ path: path.join(env.dir, 'manual.txt'), name: 'docs/manual.txt', role: 'document' }], actor: 'pm' });
  assert.ok(v1.file.endsWith('agri-1.0.0.pkg'));
  const c = client(env, 'a');
  const m = c.verifyPackage(v1.file, '0.3.0');
  assert.deepStrictEqual(m.files.map((f) => f.name), ['data/agri-2026.1.edb', 'docs/manual.txt']);

  const install = path.join(env.dir, 'installed');
  const s1 = c.applyUpdate(v1.file, install);
  assert.strictEqual(s1.version, '1.0.0');
  assert.strictEqual(fs.readFileSync(path.join(install, 'docs', 'manual.txt'), 'utf8'), 'How to use the crop database');
  assert.ok(fs.readFileSync(path.join(install, 'data', 'agri-2026.1.edb')).equals(fs.readFileSync(path.join(st.dir, 'out', 'agri-2026.1.edb'))));
  throwsCode(() => c.applyUpdate(v1.file, install), 'DPLS_E_FORMAT_INVALID'); // already installed

  // a new data release shipped as an update that replaces the old database
  const src2 = path.join(env.dir, 'crops2.bin');
  fs.writeFileSync(src2, Buffer.alloc(3000, 2));
  st.encryptAsset(src2, { assetId: 'agri-2026.2', productId: env.productId, actor: 'dbeng' });
  const upd = st.buildProductPackage({ productId: env.productId, kind: 'update', version: '1.1.0', previousVersion: '1.0.0', assetIds: ['agri-2026.2'], removed: ['data/agri-2026.1.edb'], actor: 'pm' });
  assert.ok(upd.file.endsWith('.upd'));
  const s2 = c.applyUpdate(upd.file, install);
  assert.strictEqual(s2.version, '1.1.0');
  assert.ok(!fs.existsSync(path.join(install, 'data', 'agri-2026.1.edb')));
  assert.ok(fs.existsSync(path.join(install, 'data', 'agri-2026.2.edb')));
  assert.deepStrictEqual(s2.files.sort(), ['data/agri-2026.2.edb', 'docs/manual.txt']);

  // FR-198: going back to 1.0.0 is refused (the manifest does not allow rollback)
  throwsCode(() => c.applyUpdate(v1.file, install), 'DPLS_E_VERSION_UNSUPPORTED');
  // an update for a different base version is refused
  throwsCode(() => c.applyUpdate(upd.file, path.join(env.dir, 'fresh')), 'DPLS_E_VERSION_UNSUPPORTED');
  // SDK too old
  const strict = st.buildProductPackage({ productId: env.productId, kind: 'full', version: '2.0.0', minSdkVersion: '9.0.0', assetIds: ['agri-2026.2'], actor: 'pm' });
  throwsCode(() => c.verifyPackage(strict.file, '1.0.0'), 'DPLS_E_VERSION_UNSUPPORTED');
  assert.throws(() => st.buildProductPackage({ productId: env.productId, kind: 'update', version: '1.0.5', previousVersion: '1.1.0', assetIds: [], actor: 'pm' }), /newer than/);
});

test('Packages: tampering, truncation, padding and foreign issuers are rejected; install stays intact', async () => {
  const env = await makeApp();
  const st = env.app.studio;
  const v1 = st.buildProductPackage({ productId: env.productId, kind: 'full', version: '1.0.0', assetIds: ['agri-2026.1'], actor: 'pm' });
  const c = client(env, 'a');
  const install = path.join(env.dir, 'inst');
  c.applyUpdate(v1.file, install);
  const before = fs.readFileSync(path.join(install, 'data', 'agri-2026.1.edb'));

  const good = fs.readFileSync(v1.file);
  const variants: [string, Buffer, string][] = [
    ['payload bit flip', (() => { const b = Buffer.from(good); b[b.length - 5] ^= 1; return b; })(), 'DPLS_E_INTEGRITY_FAILED'],
    ['truncated', good.slice(0, good.length - 10), 'DPLS_E_INTEGRITY_FAILED'],
    ['padded', Buffer.concat([good, Buffer.from('extra')]), 'DPLS_E_INTEGRITY_FAILED'],
    ['manifest bit flip', (() => { const b = Buffer.from(good); b[60] ^= 1; return b; })(), 'DPLS_E_'],
    ['not a package', Buffer.from('MZ....'), 'DPLS_E_FORMAT_INVALID'],
  ];
  for (const [name, bytes, code] of variants) {
    const f = path.join(env.dir, `bad-${name.replace(/ /g, '-')}.pkg`);
    fs.writeFileSync(f, bytes);
    throwsCode(() => c.verifyPackage(f), code);
  }
  // A tampered *newer* package must not disturb the installed version
  const v2 = st.buildProductPackage({ productId: env.productId, kind: 'full', version: '2.0.0', assetIds: ['agri-2026.1'], actor: 'pm' });
  const t = Buffer.from(fs.readFileSync(v2.file));
  t[t.length - 1] ^= 0xff;
  fs.writeFileSync(v2.file, t);
  throwsCode(() => c.applyUpdate(v2.file, install), 'DPLS_E_INTEGRITY_FAILED');
  assert.ok(fs.readFileSync(path.join(install, 'data', 'agri-2026.1.edb')).equals(before));
  assert.strictEqual(JSON.parse(fs.readFileSync(path.join(install, '.dpls-install.json'), 'utf8')).version, '1.0.0');
  assert.deepStrictEqual(fs.readdirSync(install).filter((n) => n.startsWith('.staging') || n.startsWith('.previous')), []);

  // A package from another publisher is not trusted
  const evil = await makeApp();
  const forged = evil.app.studio.buildProductPackage({ productId: evil.productId, kind: 'full', version: '9.9.9', assetIds: ['agri-2026.1'], actor: 'x' });
  throwsCode(() => c.verifyPackage(forged.file), 'DPLS_E_ISSUER_UNTRUSTED');
});

// ------------------------------------------------------------ distribution

async function distributorSetup(env: Env, opts: { quota?: number; territories?: string[] } = {}) {
  const D = env.app.distributors;
  D.create({ id: 'emea-01', name: 'EMEA Data Resellers', territories: opts.territories ?? ['KE', 'TZ'], commissionBp: 1500, currency: 'USD' }, 'salesmgr');
  D.setPricing('emea-01', env.pro, 9000, 'salesmgr');
  D.allocateQuota('emea-01', env.pro, opts.quota ?? 2, new Date(Date.now() + 90 * 86400_000).toISOString(), 'salesmgr');
  const anchors = [{ name: 'r', publicKey: env.app.studio.rootPublicKey }];
  const { tool, registration } = DistributorTool.create(path.join(env.dir, 'distributor'), 'emea-01', anchors);
  D.registerKeys('emea-01', registration, 'salesmgr');
  const kit = D.issueKit('emea-01', 180, 'custodian');
  tool.importKit(kit);
  return { D, tool, kit, anchors };
}

test('Distributor sells offline within its kit; customer activates and reads protected data', async () => {
  const env = await makeApp();
  const { tool } = await distributorSetup(env);
  assert.deepStrictEqual(tool.quotaStatus().map((q) => [q.editionCode, q.allowed, q.used]), [['pro', 2, 0]]);
  const c = client(env, 'cust-1');
  c.generateDeviceKeys();
  const sale = tool.issue({ request: c.createActivationRequest(), productCode: 'agri', editionCode: 'pro', customer: { name: 'Juma Farm', country: 'KE', ref: 'J-1' }, priceMinor: 15000, currency: 'USD' });
  const v = c.activateLicense(sale.perm);
  assert.strictEqual(v.issuer.issuerId, 'dist:emea-01');
  assert.ok(c.checkPermission({ feature: 'export' }));
  assert.ok(c.readProtectedResource(path.join(env.app.studio.dir, 'out', 'agri-2026.1.edb')).equals(fs.readFileSync(path.join(env.dir, 'crops.bin'))));

  // territory and quota are enforced by the tool
  const c2 = client(env, 'cust-2');
  c2.generateDeviceKeys();
  assert.throws(() => tool.issue({ request: c2.createActivationRequest(), productCode: 'agri', editionCode: 'pro', customer: { name: 'Iowa Corp', country: 'US' }, priceMinor: 1, currency: 'USD' }), /outside the territory/);
  tool.issue({ request: c2.createActivationRequest(), productCode: 'agri', editionCode: 'pro', customer: { name: 'Arusha Co', country: 'TZ' }, priceMinor: 14000, currency: 'USD' });
  const c3 = client(env, 'cust-3');
  c3.generateDeviceKeys();
  assert.throws(() => tool.issue({ request: c3.createActivationRequest(), productCode: 'agri', editionCode: 'pro', customer: { name: 'Third', country: 'KE' }, priceMinor: 1, currency: 'USD' }), /quota exhausted/);
  assert.throws(() => tool.issue({ request: c3.createActivationRequest(), productCode: 'agri', editionCode: 'trial', customer: { name: 'T', country: 'KE' }, priceMinor: 0, currency: 'USD' }), /not in this kit/);
});

test('Kits are bound to the registered distributor key', async () => {
  const env = await makeApp();
  const { kit, anchors } = await distributorSetup(env);
  const other = DistributorTool.create(path.join(env.dir, 'impostor'), 'emea-01', anchors).tool;
  throwsCode(() => other.importKit(kit), 'DPLS_E_ISSUER_UNTRUSTED');
  const k = decode(kit) as any[];
  const tampered = Buffer.from(kit);
  tampered[tampered.length - 3] ^= 1;
  assert.ok(k.length === 4);
  assert.throws(() => DistributorTool.open(path.join(env.dir, 'distributor'), anchors).importKit(tampered), /DPLS_E_/);
});

test('Sales import: licences recorded, duplicates and replays refused, reconciliation and commissions', async () => {
  const env = await makeApp();
  const { tool, D } = await distributorSetup(env);
  const ids: string[] = [];
  for (const [name, country, price] of [['Juma Farm', 'KE', 15000], ['Arusha Co', 'TZ', 14000]] as const) {
    const c = client(env, name);
    c.generateDeviceKeys();
    ids.push(tool.issue({ request: c.createActivationRequest(), productCode: 'agri', editionCode: 'pro', customer: { name, country, ref: name }, priceMinor: price, currency: 'USD' }).licenseId);
  }
  const exp = tool.exportSales()!;
  assert.strictEqual(exp.count, 2);
  assert.strictEqual(tool.exportSales(), null);

  const bad = Buffer.from(exp.bytes);
  bad[bad.length - 2] ^= 1;
  assert.throws(() => D.importSales(bad, 'acct'), /DPLS_E_/);

  const r = D.importSales(exp.bytes, 'acct');
  assert.deepStrictEqual(r, { seq: 1, imported: 2, duplicates: 0, flagged: 0 });
  assert.throws(() => D.importSales(exp.bytes, 'acct'), /already imported/);
  const lic = env.app.studio.license(ids[0]);
  assert.strictEqual(lic.issuer_id, 'dist:emea-01');
  assert.strictEqual(env.app.catalog.customer(lic.customer_id).customer_group, 'distributor:emea-01');

  assert.deepStrictEqual(D.reconcile('emea-01').map((x) => [x.edition, x.quota, x.sold, x.flagged]), [['pro', 2, 2, 0]]);
  const period = new Date().toISOString().slice(0, 7);
  const st = D.commissionStatement('emea-01', period, 'acct');
  // 15% commission, half-up per sale: 2250 + 2100; wholesale 9000 each
  assert.deepStrictEqual(st.map((x) => [x.currency, x.licenses, x.sales_minor, x.wholesale_minor, x.commission_minor]), [['USD', 2, 29000, 18000, 4350]]);

  // the publisher can revoke a distributor-issued licence
  const c = client(env, 'Juma Farm');
  c.activateLicense(fs.readFileSync(lic.file));
  c.importRevocationList(env.app.studio.revoke({ licenseIds: [ids[0]], reason: 'chargeback', actor: 'lm' }).bytes);
  assert.strictEqual(c.getLicenseStatus().status, 'revoked');
});

test('A distributor that bypasses its tool is flagged on import; certificate limits still hold', async () => {
  const env = await makeApp();
  const { tool, D, anchors } = await distributorSetup(env, { quota: 1 });
  const c = client(env, 'a');
  c.generateDeviceKeys();
  tool.issue({ request: c.createActivationRequest(), productCode: 'agri', editionCode: 'pro', customer: { name: 'A', country: 'KE' }, priceMinor: 100, currency: 'USD' });
  // Simulate a dishonest distributor editing its ledger to reset the quota, then selling again outside its territory.
  const ledgerFile = path.join(env.dir, 'distributor', 'ledger.json');
  const ledger = JSON.parse(fs.readFileSync(ledgerFile, 'utf8'));
  const first = ledger.sales;
  ledger.sales = [];
  fs.writeFileSync(ledgerFile, JSON.stringify(ledger));
  const reopened = DistributorTool.open(path.join(env.dir, 'distributor'), anchors);
  const b = client(env, 'b');
  b.generateDeviceKeys();
  reopened.issue({ request: b.createActivationRequest(), productCode: 'agri', editionCode: 'pro', customer: { name: 'B' }, priceMinor: 100, currency: 'USD' });
  const l2 = JSON.parse(fs.readFileSync(ledgerFile, 'utf8'));
  l2.sales = [...first, ...l2.sales];
  l2.sales.push({ ...l2.sales[1], licenseId: l2.sales[1].licenseId }); // duplicate line must not double count
  fs.writeFileSync(ledgerFile, JSON.stringify(l2));
  const exp = DistributorTool.open(path.join(env.dir, 'distributor'), anchors).exportSales()!;
  const r = D.importSales(exp.bytes, 'acct');
  assert.strictEqual(r.imported, 2);
  assert.strictEqual(r.duplicates, 1);
  assert.strictEqual(r.flagged, 1);
  assert.deepStrictEqual(D.reconcile('emea-01').map((x) => [x.quota, x.sold, x.flagged]), [[1, 2, 1]]);
  assert.ok(env.app.studio.audit.search((x) => x.action === 'security.distributor.limit_exceeded').length === 1);

  // Even with its own key it cannot exceed the certificate: clients reject a perpetual licence or another product.
  const kit = (decode(fs.readFileSync(path.join(env.dir, 'distributor', 'kit.dkit'))) as any[])[2];
  const kitPayload = decode(kit) as any;
  const cert = verifyCertificate(kitPayload.certificate, { anchors }, 'license', Math.floor(Date.now() / 1000));
  const identity = decode(fs.readFileSync(path.join(env.dir, 'distributor', 'identity.cbor'))) as any;
  const now = Math.floor(Date.now() / 1000);
  throwsCode(
    () => issuePermission({
      customerId: 'x', productId: 'agri', edition: 'pro', licenseType: 'subscription', notBefore: now, notAfter: null, graceDays: 0,
      devices: [], maxDevices: 1, users: [], versions: {}, features: ['*'], tables: {}, datasets: [], geo: [], offline: { maxClockSkewHours: 24 },
    }, [], { certificate: kitPayload.certificate, cert, privateKey: identity.signPrivate }),
    'DPLS_E_ISSUER_UNTRUSTED',
  );
});
