/**
 * Real mysqldump output (FR-026): starts a private MariaDB or MySQL server on a free port with its own data folder,
 * loads test/fixtures/mysql-setup.sql (every common column type, awkward values, keywords as names, a view, a
 * trigger and routines), dumps it in several mysqldump styles, imports each dump and compares every value with what
 * the server itself returns. The server and its folder are removed afterwards. Skipped when no server is installed:
 * set DPLS_MYSQL_BIN to the folder holding mysqld, mysql and mysqldump (C:\xampp\mysql\bin is tried on Windows).
 */
import * as assert from 'assert';
import { spawn, spawnSync, SpawnSyncReturns } from 'child_process';
import * as fs from 'fs';
import * as net from 'net';
import * as path from 'path';
import Database = require('better-sqlite3-multiple-ciphers');
import { importToSqlite } from '../src/data/importers';
import { test, tmpdir } from './harness';

const ROOT = path.resolve(__dirname, '..', '..');
const exe = (n: string) => (process.platform === 'win32' ? `${n}.exe` : n);

function findServer(): string | null {
  // Only a named folder, or XAMPP's: system servers (Ubuntu's /usr/sbin/mysqld) may be confined to their own data folder.
  const cands = [process.env.DPLS_MYSQL_BIN, process.platform === 'win32' ? 'C:\\xampp\\mysql\\bin' : undefined].filter((d): d is string => !!d);
  return cands.find((d) => ['mysqld', 'mysql', 'mysqldump'].every((n) => fs.existsSync(path.join(d, exe(n))))) || null;
}

const freePort = () => new Promise<number>((resolve) => {
  const s = net.createServer();
  s.listen(0, '127.0.0.1', () => {
    const p = (s.address() as net.AddressInfo).port;
    s.close(() => resolve(p));
  });
});

// How the server's own value is read for comparison: as hex of its bytes, so nothing is lost on the way.
type Kind = 'n' | 't' | 'b' | 'bit' | 'dec' | 'float';
const TABLES: Record<string, { key: string; cols: Record<string, Kind> }> = {
  regions: { key: 'id', cols: { id: 'n', code: 't', name: 't' } },
  crops: {
    key: 'id',
    cols: {
      id: 'n', region_id: 'n', name: 't', yield: 'dec', money: 'dec', f: 'float', d: 'float', photo: 'b', bin: 'b', tiny: 'n', flags: 'bit', mask: 'bit',
      ok: 'n', kind: 't', tags: 't', planted: 't', updated: 't', ts: 't', dur: 't', yr: 'n', meta: 't', doubled: 'n', 'größe': 't',
    },
  },
  order: { key: '`order`, `select`', cols: { order: 'n', select: 't', from: 'n' } },
  'my table': { key: '`a column`', cols: { 'a column': 'n', 'b-col': 't' } },
  counters: { key: 'name', cols: { name: 't', n: 'dec', small: 'dec' } },
  readings: { key: 'id', cols: { id: 'n', crop_id: 'n', taken: 't', value: 'float', label: 't' } },
};

const normDec = (s: string) => {
  const neg = s.startsWith('-');
  let [i, f = ''] = s.replace(/^[-+]/, '').split('.');
  i = i.replace(/^0+(?=\d)/, '');
  f = f.replace(/0+$/, '');
  const v = (neg ? '-' : '') + i + (f ? `.${f}` : '');
  return v === '-0' ? '0' : v;
};
const simple = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, '');

test('MySQL import from real mysqldump output: every value of every column type, in five dump styles', async () => {
  const bin = findServer();
  if (!bin) {
    console.log('        (skipped: no MariaDB or MySQL server found; set DPLS_MYSQL_BIN)');
    return;
  }
  const dir = tmpdir();
  const data = path.join(dir, 'data');
  const port = await freePort();
  const conn = ['-h127.0.0.1', `-P${port}`, '-uroot'];
  const version = spawnSync(path.join(bin, exe('mysqld')), ['--version'], { encoding: 'utf8' }).stdout;
  const maria = /mariadb/i.test(version);
  // A new data folder: MariaDB's installer, or MySQL's --initialize-insecure (root without a password).
  const init = maria && fs.existsSync(path.join(bin, exe('mysql_install_db')))
    ? spawnSync(path.join(bin, exe('mysql_install_db')), [`--datadir=${data}`], { encoding: 'utf8', timeout: 300_000 })
    : spawnSync(path.join(bin, exe('mysqld')), ['--no-defaults', '--initialize-insecure', `--datadir=${data}`], { encoding: 'utf8', timeout: 300_000 });
  assert.strictEqual(init.status, 0, `server init failed:\n${init.stdout}\n${init.stderr}`);
  const server = spawn(path.join(bin, exe('mysqld')), ['--no-defaults', `--datadir=${data}`, `--port=${port}`, '--bind-address=127.0.0.1',
    '--character-set-server=utf8mb4', '--collation-server=utf8mb4_unicode_ci', ...(maria ? [] : ['--mysqlx=OFF']), ...(process.platform === 'win32' ? [] : [`--socket=${path.join(dir, 'mysql.sock')}`])],
  { stdio: 'ignore' });
  const mysql = (sql: string, args: string[] = []) =>
    spawnSync(path.join(bin, exe('mysql')), [...conn, '--default-character-set=utf8mb4', ...args], { input: Buffer.from(sql, 'utf8'), encoding: 'utf8', maxBuffer: 1 << 30, timeout: 300_000 });
  try {
    const deadline = Date.now() + 60_000;
    while (mysql('SELECT 1').status !== 0) {
      assert.ok(Date.now() < deadline, 'the test server did not start');
      await new Promise((r) => setTimeout(r, 500));
    }
    const setup = mysql(fs.readFileSync(path.join(ROOT, 'test', 'fixtures', 'mysql-setup.sql'), 'utf8'));
    assert.strictEqual(setup.status, 0, setup.stderr);

    const serverRows = (table: string, spec: { key: string; cols: Record<string, Kind> }) => {
      const q = (c: string) => `\`${c}\``;
      const exprs = Object.entries(spec.cols).map(([c, k]) =>
        `IFNULL(CONCAT('=', ${k === 'b' ? `HEX(${q(c)})` : k === 'bit' ? `CAST(${q(c)} + 0 AS CHAR)` : `HEX(CAST(${q(c)} AS CHAR CHARACTER SET utf8mb4))`}), 'NULL')`);
      // mysqldump writes TIMESTAMP values in UTC, so read them the same way.
      const r = mysql(`SET time_zone = '+00:00'; SELECT ${exprs.join(', ')} FROM ${q(table)} ORDER BY ${spec.key};`, ['-B', '-N', '--raw', 'agri']);
      assert.strictEqual(r.status, 0, r.stderr);
      return r.stdout.split(/\r?\n/).filter((l) => l.length).map((l) => l.split('\t').map((v) => (v === 'NULL' ? null : v.slice(1))));
    };
    const want: Record<string, (string | null)[][]> = {};
    for (const [t, spec] of Object.entries(TABLES)) want[t] = serverRows(t, spec);
    assert.strictEqual(want.readings.length, 30_000);

    const styles: Record<string, string[]> = {
      default: [],
      utf8mb4: ['--default-character-set=utf8mb4'],
      'hex-blob': ['--default-character-set=utf8mb4', '--hex-blob'],
      'one row per INSERT': ['--default-character-set=utf8mb4', '--skip-extended-insert', '--complete-insert'],
      compact: ['--default-character-set=utf8mb4', '--compact', '--hex-blob'],
    };
    for (const [label, opts] of Object.entries(styles)) {
      const dump = path.join(dir, `${simple(label)}.sql`);
      const dumped: SpawnSyncReturns<string> = spawnSync(path.join(bin, exe('mysqldump')), [...conn, '--routines', '--triggers', '--events', ...opts, `--result-file=${dump}`, 'agri', ...Object.keys(TABLES)], { encoding: 'utf8', timeout: 300_000 });
      assert.strictEqual(dumped.status, 0, `mysqldump ${label}: ${dumped.stderr}`);
      const res = await importToSqlite(dump, path.join(dir, `${simple(label)}.sqlite`));
      const exact = res.warnings.find((w) => /exactly as text/.test(w)) || '';
      assert.ok(['crops.money', 'crops.mask', 'counters.n'].every((c) => exact.includes(c)), `${label}: ${res.warnings.join('; ')}`);
      assert.ok(res.warnings.some((w) => /TIMESTAMP.*crops\.ts/.test(w)), `${label}: ${res.warnings.join('; ')}`);
      const db = new Database(res.output, { readonly: true });
      try {
        const names = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().map((x: any) => x.name as string);
        for (const [table, spec] of Object.entries(TABLES)) {
          const name = names.find((n) => simple(n) === simple(table));
          assert.ok(name, `${label}: table ${table} missing`);
          const cols = db.prepare(`PRAGMA table_info("${name!.replace(/"/g, '""')}")`).all().map((c: any) => c.name as string);
          const colFor = (c: string) => cols.find((x) => x === c) || cols.find((x) => simple(x) === simple(c));
          const order = spec.key.split(',').map((k) => `"${colFor(k.trim().replace(/`/g, ''))}"`).join(', ');
          const stmt = db.prepare(`SELECT * FROM "${name!.replace(/"/g, '""')}" ORDER BY ${order}`);
          stmt.safeIntegers(true);
          const got = stmt.all();
          assert.strictEqual(got.length, want[table].length, `${label}: ${table} row count`);
          const kinds = Object.entries(spec.cols);
          got.forEach((row: any, r: number) => kinds.forEach(([c, k], j) => {
            const col = colFor(c);
            assert.ok(col, `${label}: ${table}.${c} missing`);
            const g = row[col!];
            const w = want[table][r][j];
            const text = (h: string) => Buffer.from(h, 'hex').toString('utf8');
            const show = () => `${label}: ${table}.${c} row ${r}: got ${Buffer.isBuffer(g) ? `x'${g.toString('hex')}'` : String(g)}, server has ${w === null ? 'NULL' : k === 'b' || k === 'bit' ? w : text(w)}`;
            if (w === null) return assert.strictEqual(g, null, show());
            assert.notStrictEqual(g, null, show());
            if (k === 'b') assert.ok(Buffer.isBuffer(g) && g.toString('hex').toUpperCase() === w, show());
            else if (k === 't') assert.strictEqual(Buffer.isBuffer(g) ? g.toString('utf8') : String(g), text(w), show());
            else if (k === 'bit') assert.strictEqual(String(g), w, show());
            else if (k === 'n') assert.strictEqual(String(g), text(w), show());
            else if (k === 'dec') assert.strictEqual(normDec(String(g)), normDec(text(w)), show());
            else assert.strictEqual(Number(g), Number(text(w)), show());
          }));
        }
        assert.strictEqual(db.pragma('integrity_check', { simple: true }), 'ok');
      } finally {
        db.close();
      }
    }
  } finally {
    spawnSync(path.join(bin, exe('mysqladmin')), [...conn, 'shutdown'], { timeout: 60_000 });
    await new Promise<void>((resolve) => {
      if (server.exitCode !== null) return resolve();
      const t = setTimeout(() => { server.kill(); resolve(); }, 30_000);
      server.on('exit', () => { clearTimeout(t); resolve(); });
    });
  }
});
