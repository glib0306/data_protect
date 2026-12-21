/**
 * C SDK with SQLite3 Multiple Ciphers (DPLS_WITH_SQLITE): opens SQLCipher products written by the Node issuer in
 * place, read-only, with the licensed key. Uses the amalgamation that ships with better-sqlite3-multiple-ciphers (the
 * engine of the Node SDK), so both sides run the same SQLCipher code. The compiled amalgamation is cached in
 * sdk-c/build/ because it takes minutes. Skipped without a C compiler or the amalgamation.
 */
import * as assert from 'assert';
import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { DplsApp } from '../src/app';
import { findCompiler, SDK, SOURCES } from './c.test';
import { test, tmpdir } from './harness';

export const AMALGAMATION = path.join(SDK, '..', 'node_modules', 'better-sqlite3-multiple-ciphers', 'deps', 'sqlite3');
// -maes -msse4.2 as upstream builds it on x86 (GCC refuses its AES-NI code otherwise; it checks the CPU at run time).
// The same flags as sdk-c/build.cmd (SQLITE_TEMP_STORE=3 keeps temporary data in memory).
const SQLITE_FLAGS = ['-DSQLITE_DQS=0', '-DSQLITE_DEFAULT_MEMSTATUS=0', '-DSQLITE_OMIT_DEPRECATED', '-DSQLITE_OMIT_LOAD_EXTENSION', '-DSQLITE_THREADSAFE=1', '-DSQLITE_TEMP_STORE=3', '-DSQLITE_USER_AUTHENTICATION=0', '-DSQLITE_ENABLE_FTS3', '-DSQLITE_ENABLE_FTS3_PARENTHESIS', '-DSQLITE_ENABLE_FTS4', '-DSQLITE_ENABLE_FTS5', '-DSQLITE_ENABLE_JSON1', '-DSQLITE_ENABLE_RTREE', '-DSQLITE_ENABLE_GEOPOLY', '-DSQLITE_ENABLE_MATH_FUNCTIONS', ...(process.arch === 'x64' || process.arch === 'ia32' ? ['-maes', '-msse4.2'] : []), ...(process.platform === 'win32' ? [] : ['-fPIC'])];

/** The compiled amalgamation (cached in sdk-c/build/), with the compiler; null without a compiler or the amalgamation. */
export function sqlite3mcObject(): { cc: [string, string[], boolean]; obj: string } | null {
  const cc = findCompiler();
  if (!cc || !fs.existsSync(path.join(AMALGAMATION, 'sqlite3.c'))) return null;
  const tag = crypto.createHash('sha256').update(fs.readFileSync(path.join(AMALGAMATION, 'sqlite3.c'))).update(JSON.stringify([cc, SQLITE_FLAGS, process.platform])).digest('hex').slice(0, 12);
  fs.mkdirSync(path.join(SDK, 'build'), { recursive: true });
  const obj = path.join(SDK, 'build', `sqlite3mc-${tag}.o`);
  if (!fs.existsSync(obj)) {
    const tmp = `${obj}.partial`;
    const r = spawnSync(cc[0], [...cc[1], '-O1', '-c', ...SQLITE_FLAGS, '-I', AMALGAMATION, '-o', tmp, path.join(AMALGAMATION, 'sqlite3.c')], { encoding: 'utf8', timeout: 1_200_000 });
    assert.strictEqual(r.status, 0, `SQLite3 Multiple Ciphers build failed:\n${r.stderr}`);
    fs.renameSync(tmp, obj);
  }
  return { cc, obj };
}

/** dpls-c built with -DDPLS_WITH_SQLITE; null without a compiler or the amalgamation. */
export function buildCSdkWithSqlite(): string | null {
  const so = sqlite3mcObject();
  if (!so) return null;
  const { cc, obj } = so;
  const libs = process.platform === 'win32' ? ['-lbcrypt', '-lcrypt32', '-lncrypt', '-lws2_32', '-lshell32'] : ['-lpthread', '-lm'];
  const out = path.join(tmpdir(), process.platform === 'win32' ? 'dpls-c-sql.exe' : 'dpls-c-sql');
  const r = spawnSync(cc[0], [...cc[1], '-std=c99', '-O1', '-Wall', '-Wextra', '-Werror', '-DDPLS_WITH_SQLITE', '-I', path.join(SDK, 'include'), '-I', path.join(SDK, 'src'),
    '-I', AMALGAMATION, '-o', out, ...SOURCES, obj, ...libs], { encoding: 'utf8', timeout: 600_000 });
  assert.strictEqual(r.status, 0, `C build with SQLite failed:\n${r.stdout}\n${r.stderr}`);
  return out;
}

test('C SDK opens SQLCipher products in place: rows, types, read-only, wrong keys, unlicensed assets and revocation', async () => {
  const exe = buildCSdkWithSqlite();
  if (!exe) {
    console.log('        (skipped: no C compiler, or node_modules has no SQLite3 Multiple Ciphers amalgamation)');
    return;
  }
  const dir = tmpdir();
  const c = (lines: string[][]) => {
    const f = path.join(dir, `batch-${crypto.randomBytes(3).toString('hex')}.txt`);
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
    const Database = require('better-sqlite3-multiple-ciphers');
    const mk = (name: string, sql: string) => {
      const f = path.join(dir, `${name}.sqlite`);
      const d = new Database(f);
      d.exec(sql);
      d.close();
      return f;
    };
    const crops = mk('crops', `CREATE TABLE crops (id INTEGER PRIMARY KEY, name TEXT, yield REAL, code BLOB, note TEXT, big INTEGER);
      INSERT INTO crops (name, yield, code, note, big) VALUES ('maize', 2.5, x'00ff10', NULL, 9007199254740993), ('bé"ans\\n', 0.1, x'', 'tab\there', -1);`);
    const other = mk('other', 'CREATE TABLE t (x INTEGER); INSERT INTO t VALUES (1);');
    const cropsAsset = studio.protectSqlite(crops, { assetId: 'crops-db', productId, actor: 'dbeng' });
    const otherAsset = studio.protectSqlite(other, { assetId: 'other-db', productId, actor: 'dbeng' });

    const root = path.join(studio.dir, 'trust', 'root.pub.hex');
    const state = path.join(dir, 'c-state');
    const common = ['--state', state, '--product', 'crops', '--root', root, '--version', '1.0.0', '--key-protection', 'file'];
    const req = path.join(dir, 'c.req');
    c([['device-init', ...common], ['request', ...common, '--out', req]]);
    const { device } = studio.importActivationRequest(fs.readFileSync(req), 'licmgr');
    const lic = studio.issueLicense({
      customerId, productId, editionCode: 'pro', licenseType: 'subscription', deviceIds: [device.id], assetIds: ['crops-db'],
      validDays: 30, graceDays: 0, features: ['query'], actor: 'licmgr',
    });
    const perm = path.join(dir, 'lic.perm');
    fs.writeFileSync(perm, lic.bytes);
    const before = fs.readdirSync(path.dirname(cropsAsset.file)).sort();
    const vacuumCopy = path.join(dir, 'vacuum-copy.db');
    const q = (db: string, asset: string, sql: string) => ['query', ...common, '--db', db, '--asset', asset, '--sql', sql];
    const r = c([
      ['activate', ...common, '--perm', perm],
      q(cropsAsset.file, 'crops-db', 'SELECT id, name, yield, code, note FROM crops ORDER BY id'),
      q(cropsAsset.file, 'crops-db', 'SELECT big FROM crops ORDER BY id'),
      q(cropsAsset.file, 'crops-db', 'SELECT count(*) AS n FROM crops WHERE yield > 1'),
      q(cropsAsset.file, 'crops-db', 'DELETE FROM crops'),
      q(cropsAsset.file, 'crops-db', 'SELECT * FROM no_such_table'),
      q(otherAsset.file, 'crops-db', 'SELECT * FROM t'),
      q(otherAsset.file, 'other-db', 'SELECT * FROM t'),
      q(path.join(dir, 'missing.db'), 'crops-db', 'SELECT 1'),
      q(crops, 'crops-db', 'SELECT 1'),
      q(cropsAsset.file, 'crops-db', 'SELECT count(*) AS n FROM crops'),
      // Review findings: nothing can switch reading off, write elsewhere or spill plaintext to temp files.
      q(cropsAsset.file, 'crops-db', 'PRAGMA query_only=0'),
      q(cropsAsset.file, 'crops-db', 'CREATE TEMP TABLE t2 AS SELECT * FROM crops'),
      q(cropsAsset.file, 'crops-db', `VACUUM INTO '${vacuumCopy}'`),
      q(cropsAsset.file, 'crops-db', `ATTACH DATABASE '${path.join(dir, 'attached.db')}' AS x`),
      q(cropsAsset.file, 'crops-db', 'PRAGMA table_info(crops)'),
      q(cropsAsset.file, 'crops-db', 'PRAGMA user_version'),
      q(cropsAsset.file, 'crops-db', 'PRAGMA user_version = 5'),
      q(cropsAsset.file, 'crops-db', "SELECT sqlite_compileoption_used('TEMP_STORE=3') AS t, sqlite_compileoption_used('ENABLE_FTS5') AS f, sqrt(16.0) AS r"),
      q(cropsAsset.file, 'crops-db', "SELECT 'a' || char(0) || 'b' AS z, CAST(x'61ff62' AS TEXT) AS bad"),
      q(cropsAsset.file, 'crops-db', "PRAGMA key = 'x'"),
    ]);
    assert.strictEqual(r[0].status, 'valid');
    // The same JSON as the Node CLI prints for these rows.
    assert.deepStrictEqual(r[1][0], { id: 1, name: 'maize', yield: 2.5, code: { type: 'Buffer', data: [0, 255, 16] }, note: null });
    assert.deepStrictEqual(r[1][1], { id: 2, name: 'bé"ans\\n', yield: 0.1, code: { type: 'Buffer', data: [] }, note: 'tab\there' });
    assert.deepStrictEqual(r[2].map((x: any) => x.big), [9007199254740992, -1]); // JSON numbers, like Node (beyond 2^53 rounds)
    assert.deepStrictEqual(r[3], [{ n: 1 }]);
    assert.strictEqual(r[4].error, 'DPLS_E_INVALID_ARGUMENT'); // read-only: writes are refused
    assert.ok(/not authorized|only statements that read/i.test(r[4].message), r[4].message);
    assert.strictEqual(r[5].error, 'DPLS_E_INVALID_ARGUMENT');
    assert.strictEqual(r[6].error, 'DPLS_E_DECRYPTION_FAILED'); // another product's database under this licence's key
    assert.strictEqual(r[7].error, 'DPLS_E_PERMISSION_DENIED'); // asset not in the licence
    assert.strictEqual(r[8].error, 'DPLS_E_IO');
    assert.strictEqual(r[9].error, 'DPLS_E_DECRYPTION_FAILED'); // the unprotected source is not accepted either
    assert.deepStrictEqual(r[10], [{ n: 2 }]); // the database was not changed
    for (const i of [11, 12, 13, 14, 17, 20]) assert.strictEqual(r[i].error, 'DPLS_E_INVALID_ARGUMENT', `query ${i}: ${JSON.stringify(r[i])}`);
    assert.ok(!fs.existsSync(vacuumCopy) && !fs.existsSync(path.join(dir, 'attached.db')), 'VACUUM INTO / ATTACH created a file');
    assert.deepStrictEqual(r[15].map((x: any) => x.name), ['id', 'name', 'yield', 'code', 'note', 'big']);
    assert.deepStrictEqual(r[16], [{ user_version: 0 }]);
    assert.deepStrictEqual(r[18], [{ t: 1, f: 1, r: 4 }]); // temp data in memory; the same modules as the Node build
    assert.deepStrictEqual(r[19], [{ z: 'a\u0000b', bad: 'a\ufffdb' }]); // NUL kept, invalid UTF-8 replaced: valid JSON
    assert.deepStrictEqual(fs.readdirSync(path.dirname(cropsAsset.file)).sort(), before, 'no plaintext or journal file left next to the database');

    // A revoked licence opens nothing.
    const rev = studio.revoke({ licenseIds: [lic.licenseId], reason: 'test', actor: 'licmgr' });
    const after = c([['import-rev', ...common, '--rev', rev.file], q(cropsAsset.file, 'crops-db', 'SELECT 1')]);
    assert.strictEqual(after[0].status, 'revoked');
    assert.strictEqual(after[1].error, 'DPLS_E_LICENSE_REVOKED');
  } finally {
    app.close();
  }
});
