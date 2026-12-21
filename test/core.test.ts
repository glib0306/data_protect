import * as assert from 'assert';
import * as fs from 'fs';
import * as path from 'path';
import { AuditLog, scrub } from '../src/core/audit';
import { decode, encode } from '../src/core/cbor';
import { decryptFile, encryptFile } from '../src/core/edb';
import { openBase, sealBase } from '../src/core/hpke';
import {
  ed25519PublicFromPrivate, ed25519Sign, ed25519Verify, ed25519Generate, hkdf, randomBytes, x25519, x25519Generate, x25519PublicFromPrivate,
} from '../src/core/primitives';
import { KeyVault } from '../src/core/vault';
import { rejectsCode, test, throwsCode, tmpdir } from './harness';

const hex = (s: string) => Buffer.from(s.replace(/\s+/g, ''), 'hex');
const FAST_KDF = { m: 1024, t: 1, p: 1 };

// ------------------------------------------------------------ known-answer tests (TEST-004)

test('KAT RFC 5869 A.1 HKDF-SHA256', () => {
  const okm = hkdf(hex('0b'.repeat(22)), hex('000102030405060708090a0b0c'), hex('f0f1f2f3f4f5f6f7f8f9'), 42);
  assert.strictEqual(okm.toString('hex'), '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865');
});

test('KAT RFC 8032 7.1 Ed25519 test 1', () => {
  const sk = hex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60');
  const pk = ed25519PublicFromPrivate(sk);
  assert.strictEqual(pk.toString('hex'), 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a');
  const sig = ed25519Sign(sk, Buffer.alloc(0));
  assert.strictEqual(
    sig.toString('hex'),
    'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
  );
  assert.ok(ed25519Verify(pk, Buffer.alloc(0), sig));
  assert.ok(!ed25519Verify(pk, Buffer.from([0]), sig));
});

test('KAT RFC 7748 6.1 X25519', () => {
  const a = hex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
  const b = hex('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb');
  assert.strictEqual(x25519PublicFromPrivate(a).toString('hex'), '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a');
  assert.strictEqual(x25519PublicFromPrivate(b).toString('hex'), 'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f');
  const shared = '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742';
  assert.strictEqual(x25519(a, x25519PublicFromPrivate(b)).toString('hex'), shared);
  assert.strictEqual(x25519(b, x25519PublicFromPrivate(a)).toString('hex'), shared);
});

test('X25519 rejects low-order (all-zero) public key', () => {
  assert.throws(() => x25519(x25519Generate().privateKey, Buffer.alloc(32)));
});

// ------------------------------------------------------------ CBOR (TEST-007 strictness)

test('CBOR deterministic: map key order independent of insertion order', () => {
  assert.ok(encode({ b: 1, a: 2, aa: 3 }).equals(encode({ aa: 3, a: 2, b: 1 })));
  assert.strictEqual(encode({ b: 1, a: 2, aa: 3 }).toString('hex'), 'a3616102616201626161' + '03');
});

test('CBOR round-trip of nested values', () => {
  const v = { n: -1000, big: 2 ** 40, s: 'héllo', b: Buffer.from([1, 2, 3]), arr: [true, false, null, []], m: { x: 'y' } };
  assert.deepStrictEqual(decode(encode(v)), Object.assign(Object.create(null), { ...v, m: Object.assign(Object.create(null), { x: 'y' }) }));
});

test('CBOR rejects non-canonical, trailing, unsorted, tagged and floats', () => {
  assert.throws(() => decode(hex('1805')), /non-shortest/);
  assert.throws(() => decode(hex('0100')), /trailing/);
  assert.throws(() => decode(hex('a2616201616102')), /canonical order/);
  assert.throws(() => decode(hex('c100')), /tags/);
  assert.throws(() => decode(hex('f93c00')), /float/);
  assert.throws(() => decode(hex('9bffffffffffffffff')), /safe|exceeds/);
  assert.throws(() => decode(hex('5a7fffffff')), /truncated/);
});

test('CBOR fuzz: random mutations never crash with a non-CborDecodeError', () => {
  const base = encode({ a: [1, 2, { b: Buffer.alloc(40, 7) }], c: 'text', d: -5 });
  for (let i = 0; i < 3000; i++) {
    const m = Buffer.from(base);
    const flips = 1 + (i % 4);
    for (let j = 0; j < flips; j++) m[randomBytes(2).readUInt16BE(0) % m.length] = randomBytes(1)[0];
    try {
      decode(m.slice(0, m.length - (i % 3)));
    } catch (e) {
      if (!/^CBOR:/.test((e as Error).message)) throw e;
    }
  }
});

// ------------------------------------------------------------ HPKE

test('HPKE seal/open round-trip; wrong key / info / tampering fail', () => {
  const r = x25519Generate();
  const info = Buffer.from('ctx');
  const s = sealBase(r.publicKey, info, Buffer.alloc(0), Buffer.from('secret-dek-material-32-bytes!!!!'));
  assert.strictEqual(openBase(r.privateKey, s.enc, info, Buffer.alloc(0), s.ct)!.toString(), 'secret-dek-material-32-bytes!!!!');
  assert.strictEqual(openBase(x25519Generate().privateKey, s.enc, info, Buffer.alloc(0), s.ct), null);
  assert.strictEqual(openBase(r.privateKey, s.enc, Buffer.from('other'), Buffer.alloc(0), s.ct), null);
  const bad = Buffer.from(s.ct);
  bad[0] ^= 1;
  assert.strictEqual(openBase(r.privateKey, s.enc, info, Buffer.alloc(0), bad), null);
});

// ------------------------------------------------------------ .edb

function edbFixture(size: number) {
  const dir = tmpdir();
  const src = path.join(dir, 'source.db');
  fs.writeFileSync(src, randomBytes(size));
  return { dir, src, edb: path.join(dir, 'source.edb'), out: path.join(dir, 'restored.db'), key: randomBytes(32) };
}

for (const alg of ['AES-256-GCM', 'ChaCha20-Poly1305'] as const) {
  test(`EDB ${alg}: multi-chunk round-trip, source untouched`, () => {
    const f = edbFixture(10007);
    const before = fs.readFileSync(f.src);
    let progress = 0;
    encryptFile(f.src, f.edb, f.key, { assetId: 'a1', keyId: 'k1', chunkSize: 1000, alg, onProgress: (d) => (progress = d) });
    assert.strictEqual(progress, 10007);
    assert.ok(fs.readFileSync(f.src).equals(before), 'source modified');
    assert.ok(!fs.readFileSync(f.edb).includes(before.slice(0, 64)), 'plaintext visible in ciphertext');
    decryptFile(f.edb, f.out, f.key);
    assert.ok(fs.readFileSync(f.out).equals(before));
  });
}

test('EDB empty file and exact chunk multiple', () => {
  for (const size of [0, 3000]) {
    const f = edbFixture(size);
    encryptFile(f.src, f.edb, f.key, { assetId: 'a', keyId: 'k', chunkSize: 1000 });
    decryptFile(f.edb, f.out, f.key);
    assert.ok(fs.readFileSync(f.out).equals(fs.readFileSync(f.src)));
  }
});

test('EDB detects wrong key, bit flips, header edits, truncation, appended data; leaves no output', () => {
  const f = edbFixture(5000);
  encryptFile(f.src, f.edb, f.key, { assetId: 'a', keyId: 'k', chunkSize: 1000 });
  const good = fs.readFileSync(f.edb);
  throwsCode(() => decryptFile(f.edb, f.out, randomBytes(32)), 'DPLS_E_DECRYPTION_FAILED');
  const cases: [string, Buffer][] = [
    ['flip in last chunk', (() => { const b = Buffer.from(good); b[b.length - 20] ^= 1; return b; })()],
    ['flip in header', (() => { const b = Buffer.from(good); b[20] ^= 1; return b; })()],
    ['truncate final chunk', good.slice(0, good.length - 1016)],
    ['append bytes', Buffer.concat([good, Buffer.from('xx')])],
  ];
  for (const [name, bytes] of cases) {
    fs.writeFileSync(f.edb, bytes);
    assert.throws(() => decryptFile(f.edb, f.out, f.key), /DPLS_E_/, name);
    assert.ok(!fs.existsSync(f.out), `${name}: partial plaintext left on disk`);
  }
  assert.strictEqual(fs.readdirSync(f.dir).filter((n) => n.endsWith('.partial')).length, 0);
});

test('EDB refuses to overwrite its own source', () => {
  const f = edbFixture(10);
  assert.throws(() => encryptFile(f.src, f.src, f.key, { assetId: 'a', keyId: 'k' }), /overwrite the source/);
});

// ------------------------------------------------------------ vault

test('Vault: create, sign, reopen, wrong passphrase, tamper detection', async () => {
  const dir = tmpdir();
  const file = path.join(dir, 'v.cbor');
  const v = await KeyVault.create(file, 'correct horse battery', FAST_KDF);
  const k = v.generateSigningKey('license-signing', 'lic');
  const dekId = v.generateDataKey('dek');
  const dek = v.getDataKey(dekId);
  assert.ok(ed25519Verify(k.publicKey, Buffer.from('m'), v.sign(k.id, Buffer.from('m'))));
  v.lock();
  throwsCode(() => v.sign(k.id, Buffer.from('m')), 'DPLS_E_VAULT_LOCKED');

  const v2 = await KeyVault.open(file, 'correct horse battery');
  assert.ok(v2.getDataKey(dekId).equals(dek));
  await rejectsCode(KeyVault.open(file, 'wrong passphrase!!'), 'DPLS_E_VAULT_BAD_PASSPHRASE');

  // Tamper: mark the signing key as revoked → status change without the MAC key must be detected.
  const raw = fs.readFileSync(file);
  const idx = raw.indexOf(Buffer.from('active'));
  const tampered = Buffer.from(raw);
  tampered.write('retire', idx); // same length, different status
  fs.writeFileSync(file, tampered);
  await rejectsCode(KeyVault.open(file, 'correct horse battery'), 'DPLS_E_VAULT_BAD_PASSPHRASE');
  await rejectsCode(KeyVault.create(path.join(dir, 'x'), 'short', FAST_KDF), 'DPLS_E_VAULT_BAD_PASSPHRASE');
});

test('Vault: rotation retires old key, revoke blocks use, backup restores with recovery passphrase', async () => {
  const dir = tmpdir();
  const v = await KeyVault.create(path.join(dir, 'v.cbor'), 'correct horse battery', FAST_KDF);
  const k1 = v.generateSigningKey('license-signing', 'lic');
  const k2 = v.rotateSigningKey(k1.id);
  throwsCode(() => v.sign(k1.id, Buffer.from('x')), 'DPLS_E_KEY_REVOKED');
  assert.ok(ed25519Verify(k2.publicKey, Buffer.from('x'), v.sign(k2.id, Buffer.from('x'))));
  assert.strictEqual(v.list().find((e) => e.id === k2.id)!.replaces, k1.id);
  const dekId = v.generateDataKey('d');
  await v.exportBackup(path.join(dir, 'backup.cbor'), 'offline recovery phrase', FAST_KDF);
  const b = await KeyVault.open(path.join(dir, 'backup.cbor'), 'offline recovery phrase');
  assert.ok(b.getDataKey(dekId).equals(v.getDataKey(dekId)));
  assert.strictEqual(b.list().find((e) => e.id === k1.id)!.status, 'retired');
  v.revoke(k2.id);
  throwsCode(() => v.sign(k2.id, Buffer.from('x')), 'DPLS_E_KEY_REVOKED');
});

// ------------------------------------------------------------ audit

test('Audit: chain verifies; edits, deletions and truncation are detected; secrets scrubbed', () => {
  const dir = tmpdir();
  const file = path.join(dir, 'audit.log');
  const log = new AuditLog(file);
  for (let i = 0; i < 5; i++) log.append('alice', 'license.issue', `L${i}`, { n: i, passphrase: 'hunter2', ratio: 0.5 });
  const kp = ed25519Generate();
  const cp = log.checkpoint(kp.privateKey, kp.publicKey);
  log.append('bob', 'sale.create', 'S1');
  AuditLog.verifyAgainstCheckpoint(file, cp, kp.publicKey);
  assert.ok(!fs.readFileSync(file, 'utf8').includes('hunter2'));
  assert.strictEqual(scrub({ privateKey: 'x', note: 'ok' }).privateKey, '[REDACTED]');

  const lines = fs.readFileSync(file, 'utf8').trim().split('\n');
  const edited = [...lines];
  edited[2] = edited[2].replace('alice', 'mallory');
  fs.writeFileSync(file, edited.join('\n') + '\n');
  throwsCode(() => AuditLog.verifyFile(file), 'DPLS_E_AUDIT_CHAIN_BROKEN');

  fs.writeFileSync(file, lines.filter((_, i) => i !== 1).join('\n') + '\n');
  throwsCode(() => AuditLog.verifyFile(file), 'DPLS_E_AUDIT_CHAIN_BROKEN');

  fs.writeFileSync(file, lines.slice(0, 3).join('\n') + '\n'); // truncation: chain itself still valid...
  AuditLog.verifyFile(file);
  throwsCode(() => AuditLog.verifyAgainstCheckpoint(file, cp, kp.publicKey), 'DPLS_E_AUDIT_CHAIN_BROKEN'); // ...but checkpoint catches it
});
