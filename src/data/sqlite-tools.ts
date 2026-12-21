/**
 * Database Studio tooling for SQLite sources (FR-016, FR-027..FR-040).
 *
 * Sources are always opened read-only (FR-040, BR-016). Extraction writes
 * straight into a SQLCipher database keyed with a vault DEK, so the protected
 * product never exists as plaintext on disk, and only the purchased tables,
 * columns and rows are shipped (SRS §26, last line).
 */
import * as fs from 'fs';
import Database = require('better-sqlite3-multiple-ciphers');
import { applySqlcipherKey, Db } from '../mgmt/db';
import { fileSha256 } from '../core/edb';

export const q = (ident: string): string => `"${ident.replace(/"/g, '""')}"`;

export interface ColumnInfo {
  name: string;
  type: string;
  notNull: boolean;
  primaryKey: number; // position in PK, 0 = not part of it
  default: string | null;
}

export interface TableInfo {
  name: string;
  rowCount: number;
  columns: ColumnInfo[];
  indexes: { name: string; unique: boolean; columns: string[] }[];
  foreignKeys: { column: string; refTable: string; refColumn: string | null }[];
}

export interface Inspection {
  file: string;
  sizeBytes: number;
  sha256: string;
  sqliteVersion: string;
  pageSize: number;
  tables: TableInfo[];
  views: string[];
  integrity: string[]; // 'ok' or problems (FR-032)
  foreignKeyViolations: number;
}

export function openSourceReadOnly(file: string): Db {
  if (!fs.existsSync(file)) throw new Error(`no such file: ${file}`);
  const head = Buffer.alloc(16);
  const fd = fs.openSync(file, 'r');
  fs.readSync(fd, head, 0, 16, 0);
  fs.closeSync(fd);
  if (!head.equals(Buffer.from('SQLite format 3\0', 'binary'))) throw new Error('not a plaintext SQLite database');
  return new Database(file, { readonly: true, fileMustExist: true });
}

function tableNames(db: Db): string[] {
  return (db.prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`).all() as { name: string }[]).map((r) => r.name);
}

/** FR-027..FR-032, FR-038: structure, relationships, integrity and checksum. */
export function inspectSqlite(file: string): Inspection {
  const db = openSourceReadOnly(file);
  try {
    const tables: TableInfo[] = tableNames(db).map((name) => {
      const cols = db.prepare(`PRAGMA table_info(${q(name)})`).all() as any[];
      const idx = db.prepare(`PRAGMA index_list(${q(name)})`).all() as any[];
      const fks = db.prepare(`PRAGMA foreign_key_list(${q(name)})`).all() as any[];
      return {
        name,
        rowCount: (db.prepare(`SELECT count(*) AS n FROM ${q(name)}`).get() as { n: number }).n,
        columns: cols.map((c) => ({ name: c.name, type: c.type, notNull: !!c.notnull, primaryKey: c.pk, default: c.dflt_value })),
        indexes: idx.map((i) => ({
          name: i.name,
          unique: !!i.unique,
          columns: (db.prepare(`PRAGMA index_info(${q(i.name)})`).all() as any[]).map((c) => c.name),
        })),
        foreignKeys: fks.map((f) => ({ column: f.from, refTable: f.table, refColumn: f.to })),
      };
    });
    return {
      file,
      sizeBytes: fs.statSync(file).size,
      sha256: fileSha256(file).toString('hex'),
      sqliteVersion: (db.prepare('SELECT sqlite_version() AS v').get() as { v: string }).v,
      pageSize: db.pragma('page_size', { simple: true }) as number,
      tables,
      views: (db.prepare(`SELECT name FROM sqlite_master WHERE type = 'view' ORDER BY name`).all() as { name: string }[]).map((r) => r.name),
      integrity: (db.pragma('integrity_check') as { integrity_check: string }[]).map((r) => r.integrity_check),
      foreignKeyViolations: (db.pragma('foreign_key_check') as unknown[]).length,
    };
  } finally {
    db.close();
  }
}

/** FR-031: preview with paging. */
export function previewTable(file: string, table: string, limit = 50, offset = 0): { columns: string[]; rows: unknown[][] } {
  const db = openSourceReadOnly(file);
  try {
    if (!tableNames(db).includes(table)) throw new Error(`no table ${table}`);
    const stmt = db.prepare(`SELECT * FROM ${q(table)} LIMIT ? OFFSET ?`).raw(true);
    const rows = stmt.all(Math.min(Math.max(limit, 1), 1000), Math.max(offset, 0)) as unknown[][];
    return { columns: stmt.columns().map((c) => c.name), rows };
  } finally {
    db.close();
  }
}

/** FR-033: duplicate detection over a set of columns. */
export function findDuplicates(file: string, table: string, columns: string[], limit = 100): { key: unknown[]; count: number }[] {
  const db = openSourceReadOnly(file);
  try {
    const t = inspectColumns(db, table);
    for (const c of columns) if (!t.includes(c)) throw new Error(`no column ${table}.${c}`);
    const cols = columns.map(q).join(', ');
    const rows = db.prepare(`SELECT ${cols}, count(*) AS __n FROM ${q(table)} GROUP BY ${cols} HAVING count(*) > 1 ORDER BY __n DESC LIMIT ?`).all(limit) as any[];
    return rows.map((r) => ({ key: columns.map((c) => r[c]), count: r.__n }));
  } finally {
    db.close();
  }
}

function inspectColumns(db: Db, table: string): string[] {
  if (!tableNames(db).includes(table)) throw new Error(`no table ${table}`);
  return (db.prepare(`PRAGMA table_info(${q(table)})`).all() as any[]).map((c) => c.name);
}

export interface TableSelection {
  table: string;
  columns?: string[]; // field-level selection (FR-090 at the data level)
  where?: string; // record-level selection (FR-036), evaluated read-only on the source
}

export interface ExtractResult {
  tables: { table: string; rows: number; columns: string[] }[];
  outputSha256: string;
}

/**
 * FR-035/036 + FR-041: copy selected tables/columns/rows into a new
 * SQLCipher database keyed with `key`. Indexes whose columns all survive are
 * recreated; views and triggers are not copied (they may reference excluded data).
 */
export function extractToSqlcipher(src: string, dest: string, key: Buffer, selection: TableSelection[], onProgress?: (done: number, total: number) => void): ExtractResult {
  if (fs.existsSync(dest)) throw new Error(`output exists: ${dest}`);
  if (selection.length === 0) throw new Error('select at least one table');
  const source = openSourceReadOnly(src);
  const tmp = `${dest}.${process.pid}.partial`;
  const out = new Database(tmp);
  const result: ExtractResult['tables'] = [];
  try {
    applySqlcipherKey(out, key);
    out.pragma('journal_mode = DELETE');
    let total = 0;
    let done = 0;
    if (onProgress) {
      for (const sel of selection) {
        if (sel.where !== undefined && /;|--|\/\*/.test(sel.where)) throw new Error('row filter may not contain ; or comments');
        total += (source.prepare(`SELECT count(*) AS n FROM ${q(sel.table)}${sel.where ? ` WHERE ${sel.where}` : ''}`).get() as { n: number }).n;
      }
      onProgress(0, total);
    }
    const copy = out.transaction(() => {
      for (const sel of selection) {
        const all = source.prepare(`PRAGMA table_info(${q(sel.table)})`).all() as any[];
        if (all.length === 0) throw new Error(`no table ${sel.table}`);
        const cols = sel.columns ?? all.map((c) => c.name);
        for (const c of cols) if (!all.some((x) => x.name === c)) throw new Error(`no column ${sel.table}.${c}`);
        if (sel.where !== undefined && /;|--|\/\*/.test(sel.where)) throw new Error('row filter may not contain ; or comments');

        if (!sel.columns) {
          const ddl = (source.prepare(`SELECT sql FROM sqlite_master WHERE type='table' AND name=?`).get(sel.table) as { sql: string }).sql;
          out.exec(ddl);
        } else {
          const kept = all.filter((c) => cols.includes(c.name));
          const pk = kept.filter((c) => c.pk > 0).sort((a, b) => a.pk - b.pk).map((c) => q(c.name));
          const defs = kept.map((c) => `${q(c.name)} ${c.type}${c.notnull ? ' NOT NULL' : ''}`);
          if (pk.length) defs.push(`PRIMARY KEY (${pk.join(', ')})`);
          out.exec(`CREATE TABLE ${q(sel.table)} (${defs.join(', ')})`);
        }
        const colList = cols.map(q).join(', ');
        const read = source.prepare(`SELECT ${colList} FROM ${q(sel.table)}${sel.where ? ` WHERE ${sel.where}` : ''}`).raw(true);
        const write = out.prepare(`INSERT INTO ${q(sel.table)} (${colList}) VALUES (${cols.map(() => '?').join(', ')})`);
        let n = 0;
        for (const row of read.iterate() as IterableIterator<unknown[]>) {
          write.run(row);
          n++;
          if (onProgress && ++done % 2000 === 0) onProgress(done, total);
        }
        for (const ix of source.prepare(`SELECT name, sql FROM sqlite_master WHERE type='index' AND tbl_name=? AND sql IS NOT NULL`).all(sel.table) as any[]) {
          const ixCols = (source.prepare(`PRAGMA index_info(${q(ix.name)})`).all() as any[]).map((c) => c.name);
          if (ixCols.every((c: string) => cols.includes(c))) out.exec(ix.sql);
        }
        result.push({ table: sel.table, rows: n, columns: cols });
      }
    });
    copy();
    if (onProgress) onProgress(total, total);
    const check = (out.pragma('integrity_check') as any[])[0].integrity_check;
    if (check !== 'ok') throw new Error(`integrity check of output failed: ${check}`);
    out.close();
    fs.renameSync(tmp, dest);
  } catch (e) {
    try {
      out.close();
    } catch {
      /* closed */
    }
    for (const f of [tmp, `${tmp}-journal`]) if (fs.existsSync(f)) fs.unlinkSync(f);
    throw e;
  } finally {
    source.close();
  }
  return { tables: result, outputSha256: fileSha256(dest).toString('hex') };
}
