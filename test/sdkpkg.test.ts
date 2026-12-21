/**
 * Signed packages in the Java and C SDKs (FR-185..199): the same verification and staged installation as
 * src/core/pkg.ts, and the same .dpls-install.json, so the Node SDK can update a folder the Java or C SDK
 * installed and the other way round. Skipped with a notice when no JDK or C compiler is found.
 */
import * as assert from 'assert';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { DplsClient } from '../src/sdk/client';
import { buildCSdk } from './c.test';
import { compileJavaSdk, test, throwsCode, tmpdir } from './harness';
import { makeApp } from './mgmt.test';

type Result = { ok: true; out: any } | { ok: false; error: string };

test('Java and C SDKs verify and install signed packages: updates, rollback, tampering, foreign issuers and Node interop', async () => {
  const dir = tmpdir();
  const java = compileJavaSdk(dir);
  const cexe = buildCSdk();
  if (!java && !cexe) {
    console.log('        (skipped: no JDK and no C compiler)');
    return;
  }
  const env = await makeApp();
  const st = env.app.studio;
  const root = path.join(env.dir, 'ws', 'trust', 'root.pub.hex');
  assert.ok(fs.existsSync(root));

  // Packages shared by both SDKs.
  fs.writeFileSync(path.join(env.dir, 'manual.txt'), 'How to use the crop database');
  const v1 = st.buildProductPackage({ productId: env.productId, kind: 'full', version: '1.0.0', assetIds: ['agri-2026.1'], extraFiles: [{ path: path.join(env.dir, 'manual.txt'), name: 'docs/manual.txt', role: 'document' }], actor: 'pm' });
  const src2 = path.join(env.dir, 'crops2.bin');
  fs.writeFileSync(src2, Buffer.alloc(3000, 2));
  st.encryptAsset(src2, { assetId: 'agri-2026.2', productId: env.productId, actor: 'dbeng' });
  const upd = st.buildProductPackage({ productId: env.productId, kind: 'update', version: '1.1.0', previousVersion: '1.0.0', assetIds: ['agri-2026.2'], removed: ['data/agri-2026.1.edb'], actor: 'pm' });
  const strict = st.buildProductPackage({ productId: env.productId, kind: 'full', version: '2.0.0', minSdkVersion: '9.0.0', assetIds: ['agri-2026.2'], actor: 'pm' });
  const back = st.buildProductPackage({ productId: env.productId, kind: 'full', version: '0.9.0', allowRollback: true, assetIds: ['agri-2026.1'], actor: 'pm' });
  const v3 = st.buildProductPackage({ productId: env.productId, kind: 'full', version: '3.0.0', assetIds: ['agri-2026.1'], actor: 'pm' });
  const tamperedV3 = path.join(env.dir, 'tampered-3.0.0.pkg');
  const t = Buffer.from(fs.readFileSync(v3.file));
  t[t.length - 1] ^= 0xff;
  fs.writeFileSync(tamperedV3, t);
  const good = fs.readFileSync(v1.file);
  const variants: [string, Buffer, string][] = [
    ['payload-bit-flip', (() => { const b = Buffer.from(good); b[b.length - 5] ^= 1; return b; })(), 'DPLS_E_INTEGRITY_FAILED'],
    ['truncated', good.slice(0, good.length - 10), 'DPLS_E_INTEGRITY_FAILED'],
    ['padded', Buffer.concat([good, Buffer.from('extra')]), 'DPLS_E_INTEGRITY_FAILED'],
    ['manifest-bit-flip', (() => { const b = Buffer.from(good); b[60] ^= 1; return b; })(), 'DPLS_E_'],
    ['signature-bit-flip', (() => { const b = Buffer.from(good); b[12 + good.readUInt32BE(8) - 3] ^= 1; return b; })(), 'DPLS_E_SIGNATURE_INVALID'],
    ['not-a-package', Buffer.from('MZ....'), 'DPLS_E_FORMAT_INVALID'],
    ['huge-manifest-length', Buffer.concat([good.slice(0, 8), Buffer.from([0x7f, 0xff, 0xff, 0xff])]), 'DPLS_E_FORMAT_INVALID'],
  ];
  const variantFiles = variants.map(([name, bytes, code]) => {
    const f = path.join(env.dir, `bad-${name}.pkg`);
    fs.writeFileSync(f, bytes);
    return { name, f, code };
  });
  const evil = await makeApp();
  const forged = evil.app.studio.buildProductPackage({ productId: evil.productId, kind: 'full', version: '9.9.9', assetIds: ['agri-2026.1'], actor: 'x' });
  const edb1 = fs.readFileSync(path.join(st.dir, 'out', 'agri-2026.1.edb'));
  const node = DplsClient.initialize({ stateDir: path.join(dir, 'node-state'), productId: 'agri', productVersion: '1.2.0', trustAnchors: [{ name: 'r', publicKey: st.rootPublicKey }] });

  const sdks: [string, (cmd: string, args: string[]) => Result][] = [];
  if (java) {
    sdks.push(['java', (cmd, args) => {
      const r = spawnSync(path.join(java.jdk, 'java'), ['-cp', java.classes, 'com.dpls.sdk.Main', cmd, '--state', path.join(dir, 'java-state'), '--product', 'agri', '--root', root, '--key-protection', 'file', ...args], { encoding: 'utf8', timeout: 120_000 });
      return r.status === 0 ? { ok: true, out: JSON.parse(r.stdout) } : { ok: false, error: r.stderr || r.stdout };
    }]);
  } else console.log('        (Java part skipped: no JDK)');
  if (cexe) {
    sdks.push(['c', (cmd, args) => {
      const r = spawnSync(cexe, [cmd, '--state', path.join(dir, 'c-state'), '--product', 'agri', '--root', root, '--key-protection', 'file', ...args], { encoding: 'utf8', timeout: 120_000 });
      return r.status === 0 ? { ok: true, out: JSON.parse(r.stdout) } : { ok: false, error: r.stderr || r.stdout };
    }]);
  } else console.log('        (C part skipped: no C compiler)');

  for (const [sdk, run] of sdks) {
    const ok = (cmd: string, args: string[]): any => {
      const r = run(cmd, args);
      if (!r.ok) throw new Error(`${sdk} ${cmd}: ${r.error}`);
      return r.out;
    };
    const refused = (cmd: string, args: string[], code: string, why: string): string => {
      const r = run(cmd, args);
      assert.ok(!r.ok, `${sdk} ${why}: accepted`);
      assert.ok(!r.ok && r.error.includes(code), `${sdk} ${why}: ${!r.ok && r.error}`);
      return r.ok ? '' : r.error;
    };
    const stateOf = (d: string) => JSON.parse(fs.readFileSync(path.join(d, '.dpls-install.json'), 'utf8'));
    const leftovers = (d: string) => fs.readdirSync(d).filter((n) => n.startsWith('.staging') || n.startsWith('.previous'));

    // verify
    const m = ok('verify-pkg', ['--pkg', v1.file]);
    assert.strictEqual(m.version, '1.0.0', sdk);
    assert.strictEqual(m.kind, 'full', sdk);
    assert.deepStrictEqual(m.files, ['data/agri-2026.1.edb', 'docs/manual.txt'], sdk);

    // full install, then the update; byte-exact files and a state file the Node SDK reads
    const inst = path.join(dir, `${sdk}-inst`);
    const s1 = ok('install-pkg', ['--pkg', v1.file, '--dir', inst]);
    assert.strictEqual(s1.version, '1.0.0', sdk);
    assert.ok(fs.readFileSync(path.join(inst, 'data', 'agri-2026.1.edb')).equals(edb1), sdk);
    assert.strictEqual(fs.readFileSync(path.join(inst, 'docs', 'manual.txt'), 'utf8'), 'How to use the crop database', sdk);
    assert.deepStrictEqual(stateOf(inst).files, ['data/agri-2026.1.edb', 'docs/manual.txt'], sdk);
    assert.ok(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(stateOf(inst).installedAt), `${sdk} ${stateOf(inst).installedAt}`);
    refused('install-pkg', ['--pkg', v1.file, '--dir', inst], 'DPLS_E_FORMAT_INVALID', 'reinstall');
    const s2 = ok('install-pkg', ['--pkg', upd.file, '--dir', inst]);
    assert.strictEqual(s2.version, '1.1.0', sdk);
    assert.ok(!fs.existsSync(path.join(inst, 'data', 'agri-2026.1.edb')), sdk);
    assert.ok(fs.existsSync(path.join(inst, 'data', 'agri-2026.2.edb')), sdk);
    assert.deepStrictEqual(stateOf(inst).files.slice().sort(), ['data/agri-2026.2.edb', 'docs/manual.txt'], sdk);
    assert.deepStrictEqual(leftovers(inst), [], sdk);

    // FR-198: no silent downgrade; updates need their base version; minSdkVersion; an explicit rollback package is allowed
    refused('install-pkg', ['--pkg', v1.file, '--dir', inst], 'DPLS_E_VERSION_UNSUPPORTED', 'downgrade');
    refused('install-pkg', ['--pkg', upd.file, '--dir', path.join(dir, `${sdk}-fresh`)], 'DPLS_E_VERSION_UNSUPPORTED', 'update without base');
    refused('verify-pkg', ['--pkg', strict.file, '--sdk-version', '1.0.0'], 'DPLS_E_VERSION_UNSUPPORTED', 'minSdkVersion');
    assert.strictEqual(ok('verify-pkg', ['--pkg', strict.file, '--sdk-version', '9.1.0']).version, '2.0.0', sdk);
    assert.strictEqual(ok('install-pkg', ['--pkg', back.file, '--dir', inst]).version, '0.9.0', sdk);
    assert.deepStrictEqual(stateOf(inst).files, ['data/agri-2026.1.edb'], sdk);
    assert.ok(!fs.existsSync(path.join(inst, 'docs', 'manual.txt')), `${sdk}: a full install removes the files of the previous one`);

    // damaged packages and other publishers
    for (const v of variantFiles) refused('verify-pkg', ['--pkg', v.f], v.code, v.name);
    refused('verify-pkg', ['--pkg', forged.file], 'DPLS_E_ISSUER_UNTRUSTED', 'foreign publisher');

    // a tampered newer package leaves the installation exactly as it was
    const before = fs.readFileSync(path.join(inst, 'data', 'agri-2026.1.edb'));
    refused('install-pkg', ['--pkg', tamperedV3, '--dir', inst], 'DPLS_E_INTEGRITY_FAILED', 'tampered install');
    assert.ok(fs.readFileSync(path.join(inst, 'data', 'agri-2026.1.edb')).equals(before), sdk);
    assert.strictEqual(stateOf(inst).version, '0.9.0', sdk);
    assert.deepStrictEqual(leftovers(inst), [], sdk);

    // Node continues where this SDK left off, and this SDK continues a Node installation
    const ni = path.join(dir, `${sdk}-then-node`);
    ok('install-pkg', ['--pkg', v1.file, '--dir', ni]);
    assert.strictEqual(node.applyUpdate(upd.file, ni).version, '1.1.0', sdk);
    const nn = path.join(dir, `node-then-${sdk}`);
    node.applyUpdate(v1.file, nn);
    assert.strictEqual(ok('install-pkg', ['--pkg', upd.file, '--dir', nn]).version, '1.1.0', sdk);
    assert.deepStrictEqual(stateOf(nn).files.slice().sort(), ['data/agri-2026.2.edb', 'docs/manual.txt'], sdk);

    // an untracked file a new one replaces is put back when the installation fails
    const un = path.join(dir, `${sdk}-untracked`);
    fs.mkdirSync(path.join(un, 'docs'), { recursive: true });
    fs.writeFileSync(path.join(un, 'docs', 'manual.txt'), 'my own notes');
    fs.mkdirSync(path.join(un, 'data', 'agri-2026.1.edb'), { recursive: true }); // a folder where a file must go: the move fails
    refused('install-pkg', ['--pkg', v1.file, '--dir', un], '', 'blocked install');
    assert.strictEqual(fs.readFileSync(path.join(un, 'docs', 'manual.txt'), 'utf8'), 'my own notes', sdk);
    assert.ok(!fs.existsSync(path.join(un, '.dpls-install.json')), sdk);
    assert.deepStrictEqual(leftovers(un), [], sdk);

    // a doctored state file cannot make a full install move files from outside the folder
    const hostile = path.join(dir, `${sdk}-hostile`, 'app');
    fs.mkdirSync(hostile, { recursive: true });
    const outside = path.join(dir, `${sdk}-hostile`, 'outside.txt');
    fs.writeFileSync(outside, 'not yours');
    fs.writeFileSync(path.join(hostile, '.dpls-install.json'), JSON.stringify({ productId: 'agri', version: '0.1.0', packageId: 'x', files: ['../outside.txt'], installedAt: '2026-01-01T00:00:00.000Z' }));
    refused('install-pkg', ['--pkg', v1.file, '--dir', hostile], 'DPLS_E_FORMAT_INVALID', 'hostile state file');
    assert.strictEqual(fs.readFileSync(outside, 'utf8'), 'not yours', sdk);
    fs.writeFileSync(path.join(hostile, '.dpls-install.json'), '{"version": "1.0.0", "packageId": ');
    refused('install-pkg', ['--pkg', v1.file, '--dir', hostile], 'DPLS_E_FORMAT_INVALID', 'truncated state file');

    // Mutated packages and state files, in one batch run (the C build runs under the sanitizers where available):
    // every case is refused with a known code or, for a harmless state-file change, installs normally; nothing crashes.
    const mdir = path.join(dir, `${sdk}-mut`);
    fs.mkdirSync(mdir);
    const head = 12 + good.readUInt32BE(8);
    const common = ['--state', path.join(dir, `${sdk}-state`), '--product', 'agri', '--root', root, '--key-protection', 'file'];
    const lines: string[][] = [];
    for (let i = 0; i < 160; i++) {
      const b = Buffer.from(good);
      let m: Buffer;
      switch (i % 4) {
        case 0: b[(i * 7919) % head] ^= 1 << (i % 8); m = b; break; // bit flip in the header or manifest
        case 1: m = b.slice(0, (i * 104729) % b.length); break;      // truncation
        case 2: { const k = (i * 31) % head; b[k] = b[k] === 0xff ? 0xfe : 0xff; m = b; break; } // reserved CBOR byte (always a change)
        default: b[head + ((i * 61) % (b.length - head))] ^= 0x80; m = b; // payload
      }
      const f = path.join(mdir, `m${i}.pkg`);
      fs.writeFileSync(f, m);
      lines.push(['verify-pkg', ...common, '--pkg', f]);
    }
    const goodState = JSON.stringify({ productId: 'agri', version: '1.0.0', packageId: 'p0', files: ['data/agri-2026.1.edb', 'docs/manual.txt'], installedAt: '2026-01-01T00:00:00.000Z' }, null, 2);
    for (let i = 0; i < 40; i++) {
      const d = path.join(mdir, `s${i}`);
      fs.mkdirSync(d);
      const s = Buffer.from(goodState);
      const m = i % 2 ? s.slice(0, (i * 37) % s.length) : (() => { s[(i * 53) % s.length] = [0x22, 0x5c, 0x00, 0x7b, 0xff][i % 5]; return s; })();
      fs.writeFileSync(path.join(d, '.dpls-install.json'), m);
      lines.push(['install-pkg', ...common, '--pkg', upd.file, '--dir', d]);
    }
    const bf = path.join(mdir, 'batch.txt');
    fs.writeFileSync(bf, lines.map((l) => l.join('\t')).join('\n'));
    const proc = sdk === 'java'
      ? spawnSync(path.join(java!.jdk, 'java'), ['-cp', java!.classes, 'com.dpls.sdk.Main', 'batch', bf], { encoding: 'utf8', timeout: 600_000 })
      : spawnSync(cexe!, ['batch', bf], { encoding: 'utf8', timeout: 600_000 });
    assert.strictEqual(proc.status, 0, `${sdk} batch crashed: ${proc.stderr} (signal ${proc.signal})`);
    const res = proc.stdout.trim().split(/\r?\n/).map((x) => JSON.parse(x));
    assert.strictEqual(res.length, lines.length, sdk);
    const known = /^DPLS_E_(FORMAT_INVALID|SIGNATURE_INVALID|ISSUER_UNTRUSTED|INTEGRITY_FAILED|VERSION_UNSUPPORTED|PRODUCT_MISMATCH)$/;
    for (let i = 0; i < res.length; i++) {
      if (res[i].error) assert.ok(known.test(res[i].error), `${sdk} ${lines[i][0]} #${i}: ${JSON.stringify(res[i])}`);
      else if (i < 160) assert.fail(`${sdk}: mutated package #${i} accepted: ${JSON.stringify(res[i])}`);
      else assert.strictEqual(res[i].version, '1.1.0', `${sdk} state #${i}`);
    }
  }

  // The Node SDK refuses the doctored state file too.
  const nh = path.join(dir, 'node-hostile', 'app');
  fs.mkdirSync(nh, { recursive: true });
  fs.writeFileSync(path.join(dir, 'node-hostile', 'outside.txt'), 'not yours');
  fs.writeFileSync(path.join(nh, '.dpls-install.json'), JSON.stringify({ productId: 'agri', version: '0.1.0', packageId: 'x', files: ['../outside.txt'] }));
  throwsCode(() => node.applyUpdate(v1.file, nh), 'DPLS_E_FORMAT_INVALID');
  assert.strictEqual(fs.readFileSync(path.join(dir, 'node-hostile', 'outside.txt'), 'utf8'), 'not yours');
  node.shutdown();
  env.app.close();
  evil.app.close();
});
