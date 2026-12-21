/**
 * Cross-implementation tests: the Python security core / SDK (python/dpls) and the
 * TypeScript one must accept each other's files byte for byte (SRS §16.1, §23).
 * Skipped with a notice when the Python virtualenv (python/.venv) is missing.
 */
import * as assert from 'assert';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { DplsApp } from '../src/app';
import { randomBytes } from '../src/core/primitives';
import { DplsClient } from '../src/sdk/client';
import { test, tmpdir } from './harness';

const ROOT = path.join(__dirname, '..', '..');
const PY = path.join(ROOT, 'python', '.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python');
const PASS = 'interop passphrase 1';

function py(args: string[], env: Record<string, string> = {}): any {
  const r = spawnSync(PY, args, { cwd: path.join(ROOT, 'python'), encoding: 'utf8', env: { ...process.env, ...env }, timeout: 120_000 });
  if (r.status !== 0) throw new Error(`python ${args.slice(0, 3).join(' ')} failed (${r.status}): ${r.stderr || r.stdout}`);
  return JSON.parse(r.stdout);
}
const pyClient = (state: string, rootHex: string, cmd: string, extra: string[] = [], protection = 'dpapi') =>
  py(['-m', 'dpls', cmd, '--state', state, '--product', 'agri', '--root', rootHex, '--version', '1.2.0', '--key-protection', protection, ...extra]);
const pyTool = (cmd: string, args: object) => py(['tests/interop_tool.py', cmd, JSON.stringify(args)], { DPLS_PASSPHRASE: PASS });

test('Interop: Python SDK and Node issuer, and Python issuer and Node SDK, share every file format', async () => {
  if (!fs.existsSync(PY)) {
    console.log('        (skipped: create python/.venv, see python/README.md)');
    return;
  }
  const dir = tmpdir();
  const ws = path.join(dir, 'ws');
  const app = await DplsApp.create(ws, PASS, { issuerId: 'acme', issuerName: 'ACME', adminUsername: 'admin', adminPassword: 'admin password 123', kdf: { m: 1024, t: 1, p: 1 } });
  try {
    const studio = app.studio;
    const productId = app.catalog.createProduct({ code: 'agri', name: 'Agri' }, 'pm');
    const customerId = app.catalog.createCustomer({ kind: 'organization', name: 'Kilimo' }, 'sales').id;
    const rootHex = path.join(ws, 'trust', 'root.pub.hex');

    // Source data: a file for .edb and a SQLite database for SQLCipher.
    const resource = path.join(dir, 'map.bin');
    fs.writeFileSync(resource, randomBytes(5000));
    const src = path.join(dir, 'crops.sqlite');
    const Database = require('better-sqlite3-multiple-ciphers');
    const plain = new Database(src);
    plain.exec("CREATE TABLE crops (id INTEGER PRIMARY KEY, name TEXT, yield REAL); INSERT INTO crops (name, yield) VALUES ('maize', 2.5), ('beans', 1.25);");
    plain.close();
    const edbAsset = studio.encryptAsset(resource, { assetId: 'map-1', productId, actor: 'dbeng' });
    const dbAsset = studio.protectSqlite(src, { assetId: 'crops-1', productId, actor: 'dbeng' });

    // 1. Python device -> Node issuer -> Python SDK reads .edb and SQLCipher data.
    const pyState = path.join(dir, 'py-state');
    const devId = pyClient(pyState, rootHex, 'device-init').deviceId;
    const req = path.join(dir, 'py.req');
    pyClient(pyState, rootHex, 'request', ['--out', req]);
    const { device } = studio.importActivationRequest(fs.readFileSync(req), 'licmgr', customerId);
    assert.strictEqual(device.id, devId);
    const lic = studio.issueLicense({
      customerId, productId, editionCode: 'pro', licenseType: 'subscription', deviceIds: [device.id], assetIds: ['map-1', 'crops-1'],
      validDays: 30, graceDays: 0, versions: { min: '1.0.0' }, features: ['query'], tables: { crops: { access: 'read', fields: ['name'] } }, geo: [], actor: 'licmgr',
    });
    const perm = path.join(dir, 'py.perm');
    fs.writeFileSync(perm, lic.bytes);
    assert.strictEqual(pyClient(pyState, rootHex, 'activate', ['--perm', perm]).status, 'valid');
    const out = path.join(dir, 'map.out');
    pyClient(pyState, rootHex, 'decrypt', ['--in', edbAsset.file, '--out', out]);
    assert.ok(fs.readFileSync(out).equals(fs.readFileSync(resource)), 'Python decrypted a different .edb plaintext');
    const rows = pyClient(pyState, rootHex, 'query', ['--db', dbAsset.file, '--asset', 'crops-1', '--sql', 'SELECT name, yield FROM crops ORDER BY id']);
    assert.deepStrictEqual(rows, [{ name: 'maize', yield: 2.5 }, { name: 'beans', yield: 1.25 }]);
    assert.strictEqual(pyClient(pyState, rootHex, 'check', ['--table', 'crops', '--field', 'yield']).allowed, false);

    // 2. The Node SDK opens the very same state folder (DPAPI device keys and clock written by Python).
    const nodeOnPy = DplsClient.initialize({ stateDir: pyState, productId: 'agri', productVersion: '1.2.0', trustAnchors: [{ name: 'r', publicKey: studio.rootPublicKey }], keyProtection: 'dpapi' });
    assert.strictEqual(nodeOnPy.deviceId, devId);
    assert.strictEqual(nodeOnPy.getLicenseStatus().status, 'valid');
    assert.ok(nodeOnPy.readProtectedResource(edbAsset.file).equals(fs.readFileSync(resource)));
    nodeOnPy.shutdown();

    // 3. Python issuer (same vault.cbor, Argon2id) -> Node SDK; Python-encrypted .edb read by Node.
    const nodeClient = DplsClient.initialize({ stateDir: path.join(dir, 'node-state'), productId: 'agri', productVersion: '1.2.0', trustAnchors: [{ name: 'r', publicKey: studio.rootPublicKey }] });
    nodeClient.generateDeviceKeys();
    const nreq = path.join(dir, 'node.req');
    fs.writeFileSync(nreq, nodeClient.createActivationRequest());
    const pyPerm = path.join(dir, 'from-python.perm');
    pyTool('issue', { ws, req: nreq, dekId: edbAsset.key_id, assetId: 'map-1', out: pyPerm });
    assert.strictEqual(nodeClient.activateLicense(fs.readFileSync(pyPerm)).status, 'valid');
    const pyEdb = path.join(dir, 'py.edb');
    for (const alg of ['AES-256-GCM', 'ChaCha20-Poly1305']) {
      pyTool('encrypt', { ws, dekId: edbAsset.key_id, assetId: 'map-1', src: resource, out: pyEdb, alg });
      assert.ok(nodeClient.readProtectedResource(pyEdb).equals(fs.readFileSync(resource)), alg);
      fs.unlinkSync(pyEdb);
    }

    // 4. Revocation issued by Node, honoured by Python.
    const rev = studio.revoke({ licenseIds: [lic.licenseId], reason: 'test', actor: 'licmgr' });
    pyClient(pyState, rootHex, 'import-rev', ['--rev', rev.file]);
    assert.strictEqual(pyClient(pyState, rootHex, 'status').status, 'revoked');

    // 5. Packages both ways.
    const pkg = studio.buildProductPackage({ productId, kind: 'full', version: '1.0.0', assetIds: ['map-1', 'crops-1'], actor: 'rel' });
    const inst = path.join(dir, 'install');
    assert.strictEqual(pyClient(pyState, rootHex, 'install-pkg', ['--pkg', pkg.file, '--dir', inst]).version, '1.0.0');
    assert.ok(fs.readFileSync(path.join(inst, 'data', path.basename(edbAsset.file))).equals(fs.readFileSync(edbAsset.file)));
    const pyPkg = path.join(dir, 'py.pkg');
    pyTool('build-pkg', { ws, product: 'agri', version: '2.0.0', files: [resource], out: pyPkg });
    assert.strictEqual(nodeClient.verifyPackage(pyPkg).version, '2.0.0');
    nodeClient.shutdown();

    // 6. Python opens the Node management database (SQLCipher settings match) and re-encodes Node CBOR identically.
    assert.deepStrictEqual(pyTool('mgmt-db', { ws }).products, ['agri']);
    assert.deepStrictEqual(pyTool('reencode', { files: [perm, req, path.join(ws, 'vault.cbor'), path.join(ws, 'trust', 'issuer.cert')] }).identical, [true, true, true, true]);
  } finally {
    app.close();
  }
});

test('Keystore: DPAPI-protected device keys are not stored in the clear and fail on tampering', () => {
  if (process.platform !== 'win32') return;
  const dir = tmpdir();
  const c = DplsClient.initialize({ stateDir: dir, productId: 'agri', productVersion: '1.0.0', trustAnchors: [], keyProtection: 'dpapi' });
  c.generateDeviceKeys();
  const raw = fs.readFileSync(path.join(dir, 'device.cbor'));
  const { decode } = require('../src/core/cbor');
  const doc = decode(raw);
  assert.strictEqual(doc.v, 2);
  assert.strictEqual(doc.kxPrivate, undefined);
  const id = c.deviceId;
  c.shutdown();
  assert.strictEqual(DplsClient.initialize({ stateDir: dir, productId: 'agri', productVersion: '1.0.0', trustAnchors: [] }).deviceId, id);
  doc.blob[doc.blob.length - 1] ^= 1;
  fs.writeFileSync(path.join(dir, 'device.cbor'), require('../src/core/cbor').encode(doc));
  assert.throws(() => DplsClient.initialize({ stateDir: dir, productId: 'agri', productVersion: '1.0.0', trustAnchors: [] }), /DPAPI/);
});
