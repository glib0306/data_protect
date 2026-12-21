/**
 * SQLCipher-encrypted management database (SRS §10, §23 "SQLite / SQLCipher").
 * The 256-bit database key is a DEK held in the key vault; it is passed to
 * SQLCipher as a raw key, so no passphrase-derived key is ever stored.
 */
import * as crypto from 'crypto';
import Database = require('better-sqlite3-multiple-ciphers');
import { MIGRATIONS } from './schema';

export type Db = Database.Database;

export function applySqlcipherKey(db: Db, key: Buffer): void {
  if (key.length !== 32) throw new Error('SQLCipher key must be 32 bytes');
  db.pragma(`cipher='sqlcipher'`);
  db.pragma('legacy=4'); // SQLCipher 4 defaults: AES-256-CBC + HMAC-SHA512 per page
  db.pragma(`key="x'${key.toString('hex')}'"`);
  // SQLCipher encrypts only the database file: temporary tables, sort spills and transient indexes would otherwise be
  // written in clear to the temp folder.
  db.pragma('temp_store = MEMORY');
}

export function openEncryptedDb(file: string, key: Buffer, opts: { readonly?: boolean; fileMustExist?: boolean } = {}): Db {
  const db = new Database(file, { readonly: opts.readonly ?? false, fileMustExist: opts.fileMustExist ?? false });
  try {
    applySqlcipherKey(db, key);
    db.prepare('SELECT count(*) FROM sqlite_master').get(); // fails here on a wrong key
  } catch (e) {
    db.close();
    throw new Error(`cannot open encrypted database ${file}: ${(e as Error).message}`);
  }
  return db;
}

export function openManagementDb(file: string, key: Buffer): Db {
  const db = openEncryptedDb(file, key);
  db.pragma('foreign_keys = ON');
  db.pragma('journal_mode = WAL');
  db.pragma('synchronous = FULL');
  migrate(db);
  return db;
}

export function migrate(db: Db): number {
  db.exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at TEXT NOT NULL)`);
  const applied = new Map<number, string>(
    (db.prepare('SELECT version, checksum FROM schema_migrations').all() as { version: number; checksum: string }[]).map((r) => [r.version, r.checksum]),
  );
  let ran = 0;
  for (const m of MIGRATIONS) {
    const sum = crypto.createHash('sha256').update(m.sql).digest('hex');
    const prev = applied.get(m.version);
    if (prev !== undefined) {
      if (prev !== sum) throw new Error(`migration ${m.version} (${m.name}) was changed after being applied; add a new migration instead`);
      continue;
    }
    db.transaction(() => {
      db.exec(m.sql);
      db.prepare('INSERT INTO schema_migrations VALUES (?, ?, ?, ?)').run(m.version, m.name, sum, new Date().toISOString());
    })();
    ran++;
  }
  return ran;
}

export const nowIso = (): string => new Date().toISOString();

export function uuid(): string {
  const b = crypto.randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = b.toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/** Gap-free, configurable document numbering (FR-173): format tokens {YYYY} and {N:6}. */
export function nextNumber(db: Db, counter: string, format: string): string {
  const year = new Date().getUTCFullYear();
  const name = format.includes('{YYYY}') ? `${counter}:${year}` : counter;
  db.prepare('INSERT INTO counters(name, next_value) VALUES (?, 1) ON CONFLICT(name) DO NOTHING').run(name);
  const row = db.prepare('SELECT next_value FROM counters WHERE name = ?').get(name) as { next_value: number };
  db.prepare('UPDATE counters SET next_value = next_value + 1 WHERE name = ?').run(name);
  return format.replace('{YYYY}', String(year)).replace(/\{N:(\d+)\}/, (_, w) => String(row.next_value).padStart(parseInt(w, 10), '0'));
}

export function setting(db: Db, key: string, def: string): string {
  const r = db.prepare('SELECT value FROM system_settings WHERE key = ?').get(key) as { value: string } | undefined;
  return r ? r.value : def;
}

export function setSetting(db: Db, key: string, value: string): void {
  db.prepare('INSERT INTO system_settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);
}
