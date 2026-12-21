/**
 * Java SDK (sdk-java) against the Node issuer: activation request, licence,
 * entitlements, .edb decryption (AES-256-GCM and ChaCha20-Poly1305), shared
 * state folder with the Node SDK, and revocation. Skipped when no JDK is found.
 */
import * as assert from 'assert';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { DplsApp } from '../src/app';
import { randomBytes } from '../src/core/primitives';
import { DplsClient } from '../src/sdk/client';
import { compileJavaSdk, test, tmpdir } from './harness';

test('Interop: Java SDK activates, checks and decrypts with Node-issued files, and honours revocation', async () => {
  const dir = tmpdir();
  const built = compileJavaSdk(dir);
  if (!built) {
    console.log('        (skipped: no JDK found; set JAVA_HOME)');
    return;
  }
  const { jdk, classes } = built;

  const java = (lines: string[][]) => {
    const f = path.join(dir, `batch-${randomBytes(3).toString('hex')}.txt`);
    fs.writeFileSync(f, lines.map((l) => l.join('\t')).join('\n'));
    const r = spawnSync(path.join(jdk, 'java'), ['-cp', classes, 'com.dpls.sdk.Main', 'batch', f], { encoding: 'utf8', timeout: 300_000 });
    assert.strictEqual(r.status, 0, r.stderr);
    return r.stdout.trim().split(/\r?\n/).map((x) => JSON.parse(x));
  };

  const app = await DplsApp.create(path.join(dir, 'issuer'), 'issuer passphrase 1', {
    issuerId: 'acme', issuerName: 'ACME Data', adminUsername: 'admin', adminPassword: 'admin password 123', kdf: { m: 1024, t: 1, p: 1 },
  });
  try {
    const studio = app.studio;
    const productId = app.catalog.createProduct({ code: 'crops', name: 'Crops' }, 'pm');
    const customerId = app.catalog.createCustomer({ kind: 'organization', name: 'Kilimo' }, 'sales').id;
    const src = path.join(dir, 'crops.bin');
    fs.writeFileSync(src, randomBytes(300_000)); // several chunks with a short last one
    studio.encryptAsset(src, { assetId: 'crops-gcm', productId, actor: 'dbeng' });
    studio.encryptAsset(src, { assetId: 'crops-chacha', productId, alg: 'ChaCha20-Poly1305', actor: 'dbeng' });
    const root = path.join(studio.dir, 'trust', 'root.pub.hex');
    const state = path.join(dir, 'java-state');
    const common = ['--state', state, '--product', 'crops', '--root', root, '--version', '2.1.0', '--key-protection', 'file'];
    const req = path.join(dir, 'java.req');

    const [init, made] = java([['device-init', ...common], ['request', ...common, '--out', req, '--customer-ref', 'PO-7']]);
    assert.ok(/^[0-9a-f]{32}$/.test(init.deviceId));
    const { device, request } = studio.importActivationRequest(fs.readFileSync(req), 'licmgr');
    assert.strictEqual(device.id, made.deviceId);
    assert.strictEqual(request.customerRef, 'PO-7');
    assert.strictEqual(request.platform, process.platform === 'win32' ? 'win32' : request.platform);
    const lic = studio.issueLicense({
      customerId, productId, editionCode: 'pro', licenseType: 'subscription', deviceIds: [device.id], assetIds: ['crops-gcm', 'crops-chacha'],
      validDays: 365, graceDays: 7, versions: { min: '2.0.0', max: '2.99.99' }, features: ['query'], tables: { crops: { access: 'read', fields: ['name'] } }, actor: 'licmgr',
    });
    const perm = path.join(dir, 'lic.perm');
    fs.writeFileSync(perm, lic.bytes);
    const out = (n: string) => path.join(dir, n);
    const r = java([
      ['activate', ...common, '--perm', perm],
      ['status', ...common],
      ['check', ...common, '--feature', 'query'],
      ['check', ...common, '--feature', 'export'],
      ['check', ...common, '--table', 'crops', '--field', 'name'],
      ['check', ...common, '--table', 'crops', '--field', 'cost'],
      ['decrypt', ...common, '--in', path.join(studio.dir, 'out', 'crops-gcm.edb'), '--out', out('gcm.bin')],
      ['decrypt', ...common, '--in', path.join(studio.dir, 'out', 'crops-chacha.edb'), '--out', out('chacha.bin')],
      ['status', ...common, '--version', '3.0.0'],
    ]);
    assert.deepStrictEqual(r.slice(0, 6).map((x) => x.status ?? x.allowed), ['valid', 'valid', true, false, true, false]);
    assert.strictEqual(r[0].licenseId, lic.licenseId);
    assert.ok(fs.readFileSync(out('gcm.bin')).equals(fs.readFileSync(src)));
    assert.ok(fs.readFileSync(out('chacha.bin')).equals(fs.readFileSync(src)));
    assert.strictEqual(r[8].status, 'invalid', 'version outside the licensed range');

    // The Node SDK reads the state folder the Java SDK wrote (device.cbor v1, clock.cbor, license.perm).
    const node = DplsClient.initialize({ stateDir: state, productId: 'crops', productVersion: '2.1.0', trustAnchors: [{ name: 'r', publicKey: studio.rootPublicKey }] });
    assert.strictEqual(node.deviceId, made.deviceId);
    assert.strictEqual(node.getLicenseStatus().status, 'valid');
    node.shutdown();

    // A tampered container is refused and leaves no output behind.
    const bad = fs.readFileSync(path.join(studio.dir, 'out', 'crops-gcm.edb'));
    bad[bad.length - 5] ^= 1;
    fs.writeFileSync(out('bad.edb'), bad);
    const rev = studio.revoke({ licenseIds: [lic.licenseId], reason: 'refund', actor: 'licmgr' });
    fs.writeFileSync(out('r.rev'), rev.bytes);
    const r2 = java([
      ['decrypt', ...common, '--in', out('bad.edb'), '--out', out('bad.bin')],
      ['import-rev', ...common, '--rev', out('r.rev')],
      ['decrypt', ...common, '--in', path.join(studio.dir, 'out', 'crops-gcm.edb'), '--out', out('after.bin')],
    ]);
    assert.strictEqual(r2[0].error, 'DPLS_E_DECRYPTION_FAILED');
    assert.ok(!fs.existsSync(out('bad.bin')));
    assert.ok(fs.readdirSync(dir).every((f) => !f.endsWith('.partial')));
    assert.strictEqual(r2[1].status, 'revoked');
    assert.strictEqual(r2[2].error, 'DPLS_E_LICENSE_REVOKED');
  } finally {
    await app.closeAsync();
  }
});

test('Java SDK: known-answer tests of AES-256-GCM, ChaCha20-Poly1305, Ed25519 and X25519 (pure-Java paths)', () => {
  const built = compileJavaSdk(tmpdir());
  if (!built) return;
  const { jdk, classes: dir } = built;
  const r = spawnSync(path.join(jdk, 'java'), ['-Ddpls.pureJavaAes=1', '-cp', dir, 'com.dpls.sdk.Main', 'selftest'], { encoding: 'utf8', timeout: 300_000 });
  assert.strictEqual(r.status, 0, r.stderr);
  assert.deepStrictEqual(JSON.parse(r.stdout), { selftest: 'ok', aesGcm: 'pure-java' });
});
