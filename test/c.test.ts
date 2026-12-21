/**
 * C SDK (sdk-c) against the Node issuer: activation request, licence,
 * entitlements, .edb decryption (AES-256-GCM and ChaCha20-Poly1305, several
 * sizes), shared state folder with the Node SDK (plain, DPAPI and TPM device keys),
 * revocation, and the known-answer self-test. Skipped when no C compiler is
 * found: set DPLS_CC (for example "gcc" or "zig cc"), or install Zig into
 * .toolchain/zig (see sdk-c/README.md).
 */
import * as assert from 'assert';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { DplsApp } from '../src/app';
import { decode, encode } from '../src/core/cbor';
import { randomBytes } from '../src/core/primitives';
import { DplsClient } from '../src/sdk/client';
import { tpmDeleteKey, tpmKeyName, tpmSeal } from '../src/sdk/keystore';
import { test, tmpdir } from './harness';

const ROOT = path.resolve(__dirname, '..', '..');
export const SDK = path.join(ROOT, 'sdk-c');
export const SOURCES = ['main.c', 'dpls.c', 'cbor.c', 'crypto.c', 'platform.c'].map((f) => path.join(SDK, 'src', f));

/** [program, leading args, is clang-based] of the first C compiler found. */
export function findCompiler(): [string, string[], boolean] | null {
  const env = process.env.DPLS_CC;
  if (env) {
    const parts = env.split(' ').filter(Boolean);
    return [parts[0], parts.slice(1), /zig|clang/.test(env)];
  }
  const zigPy = path.join(ROOT, '.toolchain', 'zig', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python');
  if (fs.existsSync(zigPy)) return [zigPy, ['-m', 'ziglang', 'cc'], true];
  for (const cc of ['cc', 'gcc', 'clang']) {
    if (spawnSync(cc, ['--version'], { encoding: 'utf8' }).status === 0) return [cc, [], cc === 'clang'];
  }
  return null;
}

let built: string | null | undefined;

/** Builds dpls-c once per run (with the undefined-behaviour sanitizer where the compiler supports it); null without a compiler. */
export function buildCSdk(): string | null {
  if (built !== undefined) return built;
  const cc = findCompiler();
  if (!cc) return (built = null);
  const out = path.join(tmpdir(), process.platform === 'win32' ? 'dpls-c.exe' : 'dpls-c');
  const libs = process.platform === 'win32' ? ['-lbcrypt', '-lcrypt32', '-lncrypt', '-lws2_32', '-lshell32'] : [];
  const san = cc[2] ? ['-fsanitize=undefined', '-fsanitize-trap=undefined'] : [];
  const r = spawnSync(cc[0], [...cc[1], '-std=c99', '-O1', '-Wall', '-Wextra', '-Werror', ...san, '-I', path.join(SDK, 'include'), '-I', path.join(SDK, 'src'), '-o', out, ...SOURCES, ...libs], {
    encoding: 'utf8',
    timeout: 600_000,
  });
  assert.strictEqual(r.status, 0, `C build failed:\n${r.stdout}\n${r.stderr}`);
  // The documented example must keep compiling against the public header.
  const ex = spawnSync(cc[0], [...cc[1], '-std=c99', '-Wall', '-Wextra', '-Werror', '-I', path.join(SDK, 'include'), '-o', `${out}-example${process.platform === 'win32' ? '.exe' : ''}`,
    path.join(SDK, 'examples', 'example.c'), ...SOURCES.slice(1), ...libs], { encoding: 'utf8', timeout: 600_000 });
  assert.strictEqual(ex.status, 0, `example build failed:\n${ex.stdout}\n${ex.stderr}`);
  return (built = out);
}

test('Interop: C SDK activates, checks and decrypts with Node-issued files, and honours revocation', async () => {
  const exe = buildCSdk();
  if (!exe) {
    console.log('        (skipped: no C compiler found; set DPLS_CC)');
    return;
  }
  const dir = tmpdir();
  const c = (lines: string[][]) => {
    const f = path.join(dir, `batch-${randomBytes(3).toString('hex')}.txt`);
    fs.writeFileSync(f, lines.map((l) => l.join('\t')).join('\n'));
    const r = spawnSync(exe, ['batch', f], { encoding: 'utf8', timeout: 300_000 });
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
    const sizes: Record<string, number> = { big: 300_000, empty: 0, one: 1, odd: 17 };
    const src: Record<string, string> = {};
    for (const [name, size] of Object.entries(sizes)) {
      src[name] = path.join(dir, `${name}.bin`);
      fs.writeFileSync(src[name], randomBytes(size));
    }
    const assets: string[] = [];
    for (const name of Object.keys(sizes)) {
      for (const alg of ['AES-256-GCM', 'ChaCha20-Poly1305'] as const) {
        const assetId = `${name}-${alg === 'AES-256-GCM' ? 'gcm' : 'chacha'}`;
        studio.encryptAsset(src[name], { assetId, productId, alg, actor: 'dbeng' });
        assets.push(assetId);
      }
    }
    const root = path.join(studio.dir, 'trust', 'root.pub.hex');
    const state = path.join(dir, 'c-state ünï');   // non-ASCII path: exercises the UTF-8 file layer
    const common = ['--state', state, '--product', 'crops', '--root', root, '--version', '2.1.0', '--key-protection', 'file'];
    const req = path.join(dir, 'c.req');

    const [init, made] = c([['device-init', ...common], ['request', ...common, '--out', req, '--customer-ref', 'PO-7']]);
    assert.ok(/^[0-9a-f]{32}$/.test(init.deviceId), JSON.stringify(init));
    const { device, request } = studio.importActivationRequest(fs.readFileSync(req), 'licmgr');
    assert.strictEqual(device.id, made.deviceId);
    assert.strictEqual(request.customerRef, 'PO-7');
    assert.strictEqual(request.productVersion, '2.1.0');
    if (process.platform === 'win32') assert.strictEqual(request.platform, 'win32');
    const lic = studio.issueLicense({
      customerId, productId, editionCode: 'pro', licenseType: 'subscription', deviceIds: [device.id], assetIds: assets,
      validDays: 365, graceDays: 7, versions: { min: '2.0.0', max: '2.99.99' }, features: ['query'],
      tables: { crops: { access: 'read', fields: ['name'] } }, actor: 'licmgr',
    });
    const perm = path.join(dir, 'lic.perm');
    fs.writeFileSync(perm, lic.bytes);
    const out = (n: string) => path.join(dir, n);
    const edb = (a: string) => path.join(studio.dir, 'out', `${a}.edb`);
    const r = c([
      ['activate', ...common, '--perm', perm],
      ['status', ...common],
      ['check', ...common, '--feature', 'query'],
      ['check', ...common, '--feature', 'export'],
      ['check', ...common, '--table', 'crops', '--field', 'name'],
      ['check', ...common, '--table', 'crops', '--field', 'cost'],
      ['check', ...common, '--table', 'crops', '--write'],
      ['check', ...common, '--table', 'other'],
      ['status', ...common, '--version', '3.0.0'],
      ['status', ...common, '--version', '1.9'],
      ['info', ...common],
      ...assets.map((a) => ['decrypt', ...common, '--in', edb(a), '--out', out(`${a}.out`)]),
    ]);
    assert.deepStrictEqual(r.slice(0, 8).map((x) => x.status ?? x.allowed), ['valid', 'valid', true, false, true, false, false, false]);
    assert.strictEqual(r[0].licenseId, lic.licenseId);
    assert.strictEqual(r[1].edition, 'pro');
    assert.deepStrictEqual(r[1].features, ['query']);
    assert.strictEqual(typeof r[1].notAfter, 'number');
    assert.strictEqual(r[8].status, 'invalid', 'version above the licensed range');
    assert.strictEqual(r[9].status, 'invalid', 'version below the licensed range');
    assert.strictEqual(r[10].customerId, customerId);
    assert.strictEqual(r[10].deviceCount, 1);
    for (const a of assets) assert.ok(fs.readFileSync(out(`${a}.out`)).equals(fs.readFileSync(src[a.split('-')[0]])), `${a} round trip`);

    // The Node SDK reads the state folder the C SDK wrote (device.cbor v1, clock.cbor, license.perm).
    const node = DplsClient.initialize({ stateDir: state, productId: 'crops', productVersion: '2.1.0', trustAnchors: [{ name: 'r', publicKey: studio.rootPublicKey }] });
    assert.strictEqual(node.deviceId, made.deviceId);
    assert.strictEqual(node.getLicenseStatus().status, 'valid');
    node.shutdown();

    // Wrong product and an unknown trust root are refused with the shared error codes.
    const otherRoot = out('other-root.hex');
    fs.writeFileSync(otherRoot, randomBytes(32).toString('hex'));
    const r1 = c([
      ['status', '--state', state, '--product', 'maps', '--root', root, '--version', '2.1.0'],
      ['status', '--state', state, '--product', 'crops', '--root', otherRoot, '--version', '2.1.0'],
      ['decrypt', '--state', state, '--product', 'maps', '--root', root, '--in', edb('big-gcm'), '--out', out('x.bin')],
    ]);
    assert.strictEqual(r1[0].status, 'invalid');
    assert.strictEqual(r1[1].status, 'invalid');
    assert.strictEqual(r1[2].error, 'DPLS_E_PRODUCT_MISMATCH');

    // A tampered container is refused and leaves no output behind; so is a truncated one.
    const bad = fs.readFileSync(edb('big-gcm'));
    bad[bad.length - 5] ^= 1;
    fs.writeFileSync(out('bad.edb'), bad);
    fs.writeFileSync(out('short.edb'), fs.readFileSync(edb('big-chacha')).slice(0, 100_000));
    const rev = studio.revoke({ licenseIds: [lic.licenseId], reason: 'refund', actor: 'licmgr' });
    fs.writeFileSync(out('r.rev'), rev.bytes);
    const r2 = c([
      ['decrypt', ...common, '--in', out('bad.edb'), '--out', out('bad.bin')],
      ['decrypt', ...common, '--in', out('short.edb'), '--out', out('short.bin')],
      ['import-rev', ...common, '--rev', out('r.rev')],
      ['decrypt', ...common, '--in', edb('big-gcm'), '--out', out('after.bin')],
      ['status', ...common],
    ]);
    assert.strictEqual(r2[0].error, 'DPLS_E_DECRYPTION_FAILED');
    assert.strictEqual(r2[1].error, 'DPLS_E_INTEGRITY_FAILED');
    assert.ok(!fs.existsSync(out('bad.bin')) && !fs.existsSync(out('short.bin')));
    assert.ok(fs.readdirSync(dir).every((f) => !f.endsWith('.partial')));
    assert.strictEqual(r2[2].status, 'revoked');
    assert.strictEqual(r2[3].error, 'DPLS_E_LICENSE_REVOKED');
    assert.strictEqual(r2[4].status, 'revoked', 'the revocation is persisted in the state folder');
    assert.ok(fs.existsSync(path.join(state, 'revocations.rev')) && fs.readdirSync(path.join(state, 'revocations.d')).length === 1);

    // A forged clock.cbor is detected.
    fs.writeFileSync(path.join(state, 'clock.cbor'), encode({ last: 2 ** 31, mac: Buffer.alloc(32) }));
    const [tampered] = c([['status', ...common]]);
    assert.strictEqual(tampered.error, 'DPLS_E_CLOCK_ROLLBACK');
  } finally {
    await app.closeAsync();
  }
});

test('Interop: C and Node SDKs share DPAPI-protected device keys (Windows)', () => {
  const exe = buildCSdk();
  if (!exe || process.platform !== 'win32') return;
  const dir = tmpdir();
  const root = path.join(dir, 'root.hex');
  fs.writeFileSync(root, randomBytes(32).toString('hex'));
  const run = (args: string[]) => {
    const r = spawnSync(exe, args, { encoding: 'utf8' });
    assert.strictEqual(r.status, 0, r.stderr);
    return JSON.parse(r.stdout);
  };
  // C creates DPAPI-protected keys; the Node SDK opens them.
  const a = path.join(dir, 'a');
  const made = run(['device-init', '--state', a, '--product', 'p', '--root', root, '--key-protection', 'dpapi']);
  const anchors = [{ name: 'r', publicKey: randomBytes(32) }];
  const node = DplsClient.initialize({ stateDir: a, productId: 'p', productVersion: '1.0.0', trustAnchors: anchors, keyProtection: 'dpapi' });
  assert.strictEqual(node.deviceId, made.deviceId);
  node.shutdown();
  // The Node SDK creates DPAPI-protected keys; C opens them.
  const b = path.join(dir, 'b');
  const n2 = DplsClient.initialize({ stateDir: b, productId: 'p', productVersion: '1.0.0', trustAnchors: anchors, keyProtection: 'dpapi' });
  const id = n2.generateDeviceKeys();
  n2.shutdown();
  assert.strictEqual(run(['device-init', '--state', b, '--product', 'p', '--root', root]).deviceId, id);
});

test('Interop: C, Node and Python SDKs share TPM-bound device keys (Windows with a TPM)', () => {
  const exe = buildCSdk();
  if (!exe || process.platform !== 'win32') return;
  // Probe: no TPM (for example on CI runners) means there is nothing to test.
  try {
    tpmSeal(tpmKeyName('0'.repeat(32)), Buffer.from('probe'));
    tpmDeleteKey(tpmKeyName('0'.repeat(32)));
  } catch (e) {
    console.log(`        (skipped: no usable TPM: ${String((e as Error).message).slice(0, 80)})`);
    return;
  }
  const dir = tmpdir();
  const root = path.join(dir, 'root.hex');
  fs.writeFileSync(root, randomBytes(32).toString('hex'));
  const run = (args: string[]) => {
    const r = spawnSync(exe, args, { encoding: 'utf8' });
    assert.strictEqual(r.status, 0, r.stderr);
    return JSON.parse(r.stdout);
  };
  const anchors = [{ name: 'r', publicKey: randomBytes(32) }];
  const keys: string[] = [];
  try {
    // C seals the keys with the TPM; the Node SDK opens them.
    const a = path.join(dir, 'a');
    const made = run(['device-init', '--state', a, '--product', 'p', '--root', root, '--key-protection', 'tpm']);
    keys.push(tpmKeyName(made.deviceId));
    const doc = decode(fs.readFileSync(path.join(a, 'device.cbor'))) as any;
    assert.strictEqual(doc.v, 3);
    assert.strictEqual(doc.protection, 'tpm');
    assert.strictEqual(doc.signPrivate, undefined);
    const node = DplsClient.initialize({ stateDir: a, productId: 'p', productVersion: '1.0.0', trustAnchors: anchors });
    assert.strictEqual(node.deviceId, made.deviceId);
    node.shutdown();
    // The Node SDK seals; C opens and signs a request with the unsealed key.
    const b = path.join(dir, 'b');
    const n2 = DplsClient.initialize({ stateDir: b, productId: 'p', productVersion: '1.0.0', trustAnchors: anchors, keyProtection: 'tpm' });
    const id = n2.generateDeviceKeys();
    keys.push(tpmKeyName(id));
    n2.shutdown();
    assert.strictEqual(run(['request', '--state', b, '--product', 'p', '--root', root, '--out', path.join(dir, 'b.req')]).deviceId, id);
    // Python opens state sealed by C (when the virtualenv exists).
    const py = path.join(ROOT, 'python', '.venv', 'Scripts', 'python.exe');
    if (fs.existsSync(py)) {
      const r = spawnSync(py, ['-c', 'import sys; from dpls.keystore import load_device; print(load_device(sys.argv[1]).device_id)', path.join(a, 'device.cbor')], {
        cwd: path.join(ROOT, 'python'),
        encoding: 'utf8',
      });
      assert.strictEqual(r.status, 0, r.stderr);
      assert.strictEqual(r.stdout.trim(), made.deviceId);
    }
    // Without the TPM key the copied state folder is useless.
    tpmDeleteKey(keys.shift() as string);
    const gone = spawnSync(exe, ['status', '--state', a, '--product', 'p', '--root', root], { encoding: 'utf8' });
    assert.notStrictEqual(gone.status, 0);
    assert.ok(/DPLS_E_DEVICE_UNAUTHORIZED.*TPM key that is not on this computer/.test(gone.stderr), gone.stderr);
  } finally {
    for (const k of keys) {
      try {
        tpmDeleteKey(k);
      } catch {
        /* already gone */
      }
    }
  }
});

test('C SDK: corrupted licences, revocation lists and containers are refused without crashing', async () => {
  const exe = buildCSdk();
  if (!exe) return;
  const dir = tmpdir();
  const app = await DplsApp.create(path.join(dir, 'issuer'), 'issuer passphrase 1', {
    issuerId: 'acme', issuerName: 'ACME Data', adminUsername: 'admin', adminPassword: 'admin password 123', kdf: { m: 1024, t: 1, p: 1 },
  });
  try {
    const studio = app.studio;
    const productId = app.catalog.createProduct({ code: 'crops', name: 'Crops' }, 'pm');
    const customerId = app.catalog.createCustomer({ kind: 'organization', name: 'K' }, 'sales').id;
    fs.writeFileSync(path.join(dir, 'a.bin'), randomBytes(5000));
    studio.encryptAsset(path.join(dir, 'a.bin'), { assetId: 'a', productId, actor: 'dbeng' });
    const state = path.join(dir, 'state');
    const common = ['--state', state, '--product', 'crops', '--root', path.join(studio.dir, 'trust', 'root.pub.hex'), '--key-protection', 'file'];
    const req = path.join(dir, 'c.req');
    assert.strictEqual(spawnSync(exe, ['device-init', ...common]).status, 0);
    assert.strictEqual(spawnSync(exe, ['request', ...common, '--out', req]).status, 0);
    const { device } = studio.importActivationRequest(fs.readFileSync(req), 'licmgr');
    const lic = studio.issueLicense({ customerId, productId, editionCode: 'pro', licenseType: 'subscription', deviceIds: [device.id], assetIds: ['a'], validDays: 30, actor: 'licmgr' });
    const other = studio.issueLicense({ customerId, productId, editionCode: 'pro', licenseType: 'subscription', deviceIds: [device.id], assetIds: ['a'], validDays: 30, actor: 'licmgr' });
    const rev = studio.revoke({ licenseIds: [other.licenseId], reason: 'test', actor: 'licmgr' }).bytes;
    const edbFile = fs.readFileSync(path.join(studio.dir, 'out', 'a.edb'));

    const mutate = (b: Buffer, i: number): Buffer => {
      const m = Buffer.from(b);
      switch (i % 4) {
        case 0: m[i * 7919 % m.length] ^= 1 << (i % 8); return m;                 // bit flip
        case 1: return m.slice(0, i * 104729 % m.length);                        // truncation
        case 2: m[i * 31 % m.length] = 0xff; return m;                           // reserved CBOR byte
        default: return Buffer.concat([m, Buffer.from([i & 0xff])]);              // trailing byte
      }
    };
    const lines: string[][] = [];
    for (let i = 0; i < 160; i++) {
      const p = path.join(dir, `m${i}.perm`);
      fs.writeFileSync(p, mutate(lic.bytes, i));
      lines.push(['activate', ...common, '--perm', p]);
      const r = path.join(dir, `m${i}.rev`);
      fs.writeFileSync(r, mutate(rev, i));
      lines.push(['import-rev', ...common, '--rev', r]);
    }
    const goodPerm = path.join(dir, 'good.perm');
    fs.writeFileSync(goodPerm, lic.bytes);
    lines.push(['activate', ...common, '--perm', goodPerm]);
    for (let i = 0; i < 80; i++) {
      const e = path.join(dir, `m${i}.edb`);
      // Header region for half of them, payload for the rest.
      const m = Buffer.from(edbFile);
      if (i % 2) m[12 + (i * 13) % 200] ^= 1 << (i % 8);
      else m[300 + (i * 61) % (m.length - 300)] ^= 1;
      fs.writeFileSync(e, i % 5 === 4 ? m.slice(0, 12 + i) : m);
      lines.push(['decrypt', ...common, '--in', e, '--out', path.join(dir, `m${i}.out`)]);
    }
    const f = path.join(dir, 'batch.txt');
    fs.writeFileSync(f, lines.map((l) => l.join('\t')).join('\n'));
    const r = spawnSync(exe, ['batch', f], { encoding: 'utf8', timeout: 600_000 });
    assert.strictEqual(r.status, 0, `crashed: ${r.stderr} (signal ${r.signal})`);
    const res = r.stdout.trim().split(/\r?\n/).map((x) => JSON.parse(x));
    assert.strictEqual(res.length, lines.length);
    const known = /^DPLS_E_(FORMAT_INVALID|FORMAT_UNSUPPORTED_VERSION|SIGNATURE_INVALID|ISSUER_UNTRUSTED|DECRYPTION_FAILED|INTEGRITY_FAILED|PERMISSION_DENIED)$/;
    for (let i = 0; i < 320; i++) {
      // A mutated .rev can be refused, or (as a whole valid list that adds nothing) be a no-op; it must never revoke our licence.
      if (lines[i][0] === 'import-rev' && res[i].status) assert.strictEqual(res[i].status, 'unlicensed', JSON.stringify(res[i]));
      else assert.ok(known.test(res[i].error), `${lines[i][0]} #${i}: ${JSON.stringify(res[i])}`);
    }
    assert.strictEqual(res[320].status, 'valid');
    for (let i = 321; i < res.length; i++) assert.ok(known.test(res[i].error), `decrypt #${i}: ${JSON.stringify(res[i])}`);
    assert.ok(fs.readdirSync(dir).every((n) => !n.endsWith('.partial') && !n.endsWith('.out')));
  } finally {
    await app.closeAsync();
  }
});

test('C SDK: known-answer tests of SHA-2, HMAC, HKDF, AES-256-GCM, ChaCha20-Poly1305, Ed25519 and X25519', () => {
  const exe = buildCSdk();
  if (!exe) return;
  const r = spawnSync(exe, ['selftest'], { encoding: 'utf8' });
  assert.strictEqual(r.status, 0, r.stderr);
  assert.strictEqual(JSON.parse(r.stdout).selftest, 'ok');
});
