/**
 * Java SDK + its optional native library dpls_jni (sdk-java/native): SQLCipher products written by the Node issuer,
 * opened in place by DplsClient.openProtectedSqlite and the "query" command. Also checks that without the library the
 * rest of the SDK works and the query fails with a clear message. Skipped without a JDK, a C compiler or the
 * SQLite3 Multiple Ciphers amalgamation.
 */
import * as assert from 'assert';
import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { DplsApp } from '../src/app';
import { AMALGAMATION, sqlite3mcObject } from './csqlite.test';
import { compileJavaSdk, test, tmpdir } from './harness';

const ROOT = path.resolve(__dirname, '..', '..');

function buildJni(jdkBin: string, dir: string): string {
  const so = sqlite3mcObject()!;
  const home = path.dirname(jdkBin);
  const os = process.platform === 'win32' ? 'win32' : process.platform === 'darwin' ? 'darwin' : 'linux';
  const name = process.platform === 'win32' ? 'dpls_jni.dll' : process.platform === 'darwin' ? 'libdpls_jni.dylib' : 'libdpls_jni.so';
  const out = path.join(dir, name);
  const r = spawnSync(so.cc[0], [...so.cc[1], '-std=c99', '-O1', '-Wall', '-Wextra', '-Werror', '-shared', ...(process.platform === 'win32' ? [] : ['-fPIC']),
    '-I', path.join(home, 'include'), '-I', path.join(home, 'include', os), '-I', AMALGAMATION, '-I', path.join(ROOT, 'sdk-c', 'src'), '-o', out, path.join(ROOT, 'sdk-java', 'native', 'dpls_jni.c'), so.obj,
    ...(process.platform === 'win32' ? [] : ['-lpthread', '-lm'])], { encoding: 'utf8', timeout: 600_000 });
  assert.strictEqual(r.status, 0, `dpls_jni build failed:\n${r.stdout}\n${r.stderr}`);
  return out;
}

test('Java SDK opens SQLCipher products in place through dpls_jni: rows, types, parameters, read-only, wrong keys and revocation', async () => {
  const dir = tmpdir();
  const built = compileJavaSdk(dir);
  if (!built || !sqlite3mcObject()) {
    console.log('        (skipped: no JDK, no C compiler, or no SQLite3 Multiple Ciphers amalgamation)');
    return;
  }
  const { jdk, classes } = built;
  const jni = buildJni(jdk, dir);
  const java = (args: string[], withJni = true) =>
    spawnSync(path.join(jdk, 'java'), [...(withJni ? [`-Ddpls.jni=${jni}`] : []), '-cp', classes, 'com.dpls.sdk.Main', ...args], { encoding: 'utf8', timeout: 300_000 });
  const batch = (lines: string[][]) => {
    const f = path.join(dir, `batch-${crypto.randomBytes(3).toString('hex')}.txt`);
    fs.writeFileSync(f, lines.map((l) => l.join('\t')).join('\n'));
    const r = java(['batch', f]);
    assert.strictEqual(r.status, 0, `status ${r.status} ${r.signal} ${r.error} ${r.stdout} ${r.stderr}`);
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
    // Text outside the BMP and an embedded NUL check the UTF-16 path through JNI.
    const crops = mk('crops', `CREATE TABLE crops (id INTEGER PRIMARY KEY, name TEXT, yield REAL, code BLOB, note TEXT, big INTEGER);
      INSERT INTO crops (name, yield, code, note, big) VALUES ('maize', 2.5, x'00ff10', NULL, 9007199254740993),
        ('bé"ans 🌱', 0.1, x'', 'a' || char(0) || 'b', -1);`);
    const other = mk('other', 'CREATE TABLE t (x INTEGER); INSERT INTO t VALUES (1);');
    const cropsAsset = studio.protectSqlite(crops, { assetId: 'crops-db', productId, actor: 'dbeng' });
    const otherAsset = studio.protectSqlite(other, { assetId: 'other-db', productId, actor: 'dbeng' });

    const root = path.join(studio.dir, 'trust', 'root.pub.hex');
    const state = path.join(dir, 'j-state');
    const common = ['--state', state, '--product', 'crops', '--root', root, '--version', '1.0.0', '--key-protection', 'file'];
    const req = path.join(dir, 'j.req');
    batch([['device-init', ...common], ['request', ...common, '--out', req]]);
    const { device } = studio.importActivationRequest(fs.readFileSync(req), 'licmgr');
    const lic = studio.issueLicense({
      customerId, productId, editionCode: 'pro', licenseType: 'subscription', deviceIds: [device.id], assetIds: ['crops-db'],
      validDays: 30, graceDays: 0, features: ['query'], actor: 'licmgr',
    });
    const perm = path.join(dir, 'lic.perm');
    fs.writeFileSync(perm, lic.bytes);
    const before = fs.readdirSync(path.dirname(cropsAsset.file)).sort();
    const q = (db: string, asset: string, sql: string) => ['query', ...common, '--db', db, '--asset', asset, '--sql', sql];
    const r = batch([
      ['activate', ...common, '--perm', perm],
      q(cropsAsset.file, 'crops-db', 'SELECT id, name, yield, code, note FROM crops ORDER BY id'),
      q(cropsAsset.file, 'crops-db', 'SELECT big FROM crops ORDER BY id'),
      q(otherAsset.file, 'crops-db', 'SELECT * FROM t'),
      q(otherAsset.file, 'other-db', 'SELECT * FROM t'),
      q(crops, 'crops-db', 'SELECT 1'),
    ]);
    assert.strictEqual(r[0].status, 'valid');
    assert.deepStrictEqual(r[1], [
      { id: 1, name: 'maize', yield: 2.5, code: { type: 'Buffer', data: [0, 255, 16] }, note: null },
      { id: 2, name: 'bé"ans 🌱', yield: 0.1, code: { type: 'Buffer', data: [] }, note: 'a\u0000b' },
    ]);
    assert.deepStrictEqual(r[2].map((x: any) => x.big), [9007199254740992, -1]);
    assert.strictEqual(r[3].error, 'DPLS_E_DECRYPTION_FAILED');
    assert.strictEqual(r[4].error, 'DPLS_E_PERMISSION_DENIED');
    assert.strictEqual(r[5].error, 'DPLS_E_DECRYPTION_FAILED');

    // Errors that are not DPLS codes end the command with a message.
    const write = java(q(cropsAsset.file, 'crops-db', 'DELETE FROM crops'));
    assert.strictEqual(write.status, 1);
    assert.ok(/not authorized|only statements that read/i.test(write.stderr), write.stderr);
    const bad = java(q(cropsAsset.file, 'crops-db', 'SELECT * FROM no_such_table'));
    assert.strictEqual(bad.status, 1);
    assert.ok(/no such table/.test(bad.stderr), bad.stderr);
    const missing = java(q(path.join(dir, 'missing.db'), 'crops-db', 'SELECT 1'));
    assert.strictEqual(missing.status, 1);
    assert.ok(/no database at/.test(missing.stderr), missing.stderr);

    // The API: parameters of every supported type, typed values, unmodifiable rows, close.
    const src = path.join(dir, 'Api.java');
    fs.writeFileSync(src, `import com.dpls.sdk.*;
import java.io.File;
import java.util.*;
public class Api {
  static byte[] unhex(String h) {
    byte[] b = new byte[h.length() / 2];
    for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(h.substring(2 * i, 2 * i + 2), 16);
    return b;
  }
  public static void main(String[] a) throws Exception {
    try (DplsClient c = DplsClient.initialize(new File(a[0]), "crops", "1.0.0",
        Collections.singletonList(unhex(new String(java.nio.file.Files.readAllBytes(new File(a[1]).toPath()), "US-ASCII").trim())), "file")) {
      ProtectedDatabase db = c.openProtectedSqlite(new File(a[2]), "crops-db");
      List<Map<String, Object>> rows = db.query("SELECT id, name, yield, code FROM crops WHERE id >= ? AND yield > ? AND name <> ? AND code IS NOT ? AND ? ORDER BY id",
          1, 0.05, "x", new byte[] {1}, true);
      Map<String, Object> m = rows.get(0);
      System.out.println(rows.size() + " " + m.get("id").getClass().getSimpleName() + " " + m.get("yield").getClass().getSimpleName() + " "
          + m.get("name").getClass().getSimpleName() + " " + m.get("code").getClass().getSimpleName() + " " + db.query("SELECT ? AS n", (Object) null).get(0).get("n"));
      try { m.put("x", 1); System.out.println("mutable"); } catch (UnsupportedOperationException e) { System.out.println("immutable"); }
      try { db.query("SELECT ?", 1, 2); System.out.println("no error"); } catch (IllegalArgumentException e) { System.out.println("count: " + e.getMessage()); }
      try { db.query("SELECT ?", new Object()); System.out.println("no error"); } catch (IllegalArgumentException e) { System.out.println("type: " + e.getMessage()); }
      for (String sql : new String[] {"PRAGMA query_only=0", "CREATE TEMP TABLE t2 AS SELECT * FROM crops", "VACUUM INTO '" + a[3] + "'", "ATTACH DATABASE '" + a[3] + "' AS x", "PRAGMA temp_store=1", "BEGIN"}) {
        try { db.query(sql); System.out.println("allowed: " + sql); } catch (IllegalArgumentException e) { System.out.println("refused"); }
      }
      System.out.println("copy exists " + new File(a[3]).exists());
      System.out.println("columns " + db.query("PRAGMA table_info(crops)").size() + " " + db.query("SELECT sqlite_compileoption_used('TEMP_STORE=3') AS t").get(0).get("t"));
      db.close();
      db.close();
      try { db.query("SELECT 1"); } catch (IllegalStateException e) { System.out.println("closed: " + e.getMessage()); }
      System.out.println("available " + ProtectedDatabase.isAvailable());
    }
  }
}
`);
    const jc = spawnSync(path.join(jdk, 'javac'), ['-encoding', 'UTF-8', '-cp', classes, '-d', dir, src], { encoding: 'utf8' });
    assert.strictEqual(jc.status, 0, jc.stderr);
    const cp = [classes, dir].join(path.delimiter);
    const api = spawnSync(path.join(jdk, 'java'), [`-Ddpls.jni=${jni}`, '-cp', cp, 'Api', state, root, cropsAsset.file, path.join(dir, 'vacuum-copy.db')], { encoding: 'utf8', timeout: 120_000 });
    assert.strictEqual(api.status, 0, api.stderr);
    assert.deepStrictEqual(api.stdout.trim().split(/\r?\n/), [
      '2 Long Double String byte[] null',
      'immutable',
      'count: the number of parameters does not match the statement',
      'type: parameters must be Long, Integer, Double, String, Boolean, byte[] or null',
      'refused', 'refused', 'refused', 'refused', 'refused', 'refused',
      'copy exists false',
      'columns 6 1',
      'closed: the database is closed',
      'available true',
    ]);
    // Without the native library everything else still works, and the query says what is missing.
    const noJni = spawnSync(path.join(jdk, 'java'), ['-Djava.library.path=' + dir + '-none', '-cp', classes, 'com.dpls.sdk.Main', 'status', ...common], { encoding: 'utf8', timeout: 120_000 });
    assert.strictEqual(JSON.parse(noJni.stdout).status, 'valid', noJni.stderr);
    const noJniQuery = spawnSync(path.join(jdk, 'java'), ['-Djava.library.path=' + dir + '-none', '-cp', classes, 'com.dpls.sdk.Main', ...q(cropsAsset.file, 'crops-db', 'SELECT 1')], { encoding: 'utf8', timeout: 120_000 });
    assert.strictEqual(noJniQuery.status, 1);
    assert.ok(/dpls_jni/.test(noJniQuery.stderr), noJniQuery.stderr);
    assert.deepStrictEqual(fs.readdirSync(path.dirname(cropsAsset.file)).sort(), before, 'no plaintext or journal file left next to the database');

    // A revoked licence opens nothing.
    const rev = studio.revoke({ licenseIds: [lic.licenseId], reason: 'test', actor: 'licmgr' });
    const after = batch([['import-rev', ...common, '--rev', rev.file], q(cropsAsset.file, 'crops-db', 'SELECT 1')]);
    assert.strictEqual(after[0].status, 'revoked');
    assert.strictEqual(after[1].error, 'DPLS_E_LICENSE_REVOKED');
  } finally {
    app.close();
  }
});
