/**
 * Source importers (FR-017, FR-023..FR-026): CSV, JSON / NDJSON, Excel (.xlsx)
 * and MySQL dump files are converted into a new plaintext SQLite database in
 * the workspace import folder. From there the normal Database Studio flow
 * (inspect, select, protect as SQLCipher) applies, so every format is
 * protected the same way.
 *
 * Sources are only read. Outputs are written to a temporary file and renamed
 * into place when complete. Parsers are hand-written (no third-party code
 * parses untrusted files) and bounded: file size, column count, field size,
 * zip expansion and XML nesting are all limited.
 */
import * as fs from 'fs';
import * as path from 'path';
import { StringDecoder } from 'string_decoder';
import * as zlib from 'zlib';
import Database = require('better-sqlite3-multiple-ciphers');
import { randomBytes } from '../core/primitives';
import { Db } from '../mgmt/db';
import { q } from './sqlite-tools';

export type ImportFormat = 'csv' | 'json' | 'xlsx' | 'mysql';

export interface ImportOptions {
  format?: ImportFormat; // default: from the file extension
  table?: string; // CSV / JSON array: table name (default: file name)
  delimiter?: string; // CSV: default auto-detect among , ; TAB |
  header?: boolean; // CSV / XLSX: first row holds column names (default true)
  emptyAsNull?: boolean; // CSV / XLSX: empty cells become NULL (default true)
}

export interface ImportResult {
  output: string;
  format: ImportFormat;
  tables: { name: string; rows: number; columns: { name: string; type: string }[] }[];
  warnings: string[];
}

const MAX_SOURCE = 1024 * 1024 * 1024; // 1 GiB
// Whole-file parsers (JSON, NDJSON) hold the text and every parsed value in memory at once; a
// larger file could exhaust the V8 heap, which cannot be caught (security review finding 4). CSV and MySQL dumps are streamed.
const MAX_TEXT_SOURCE = 64 * 1024 * 1024;
const MAX_COLUMNS = 2000;
const MAX_FIELD = 16 * 1024 * 1024;
const BATCH = 5000;

type Cell = string | number | Buffer | null;
type ColType = 'INTEGER' | 'REAL' | 'NUMERIC' | 'TEXT' | 'BLOB';

export function detectFormat(file: string): ImportFormat {
  const ext = path.extname(file).toLowerCase();
  if (ext === '.csv' || ext === '.tsv' || ext === '.txt') return 'csv';
  if (ext === '.json' || ext === '.jsonl' || ext === '.ndjson') return 'json';
  if (ext === '.xlsx' || ext === '.xlsm') return 'xlsx';
  if (ext === '.sql' || ext === '.dump') return 'mysql';
  throw new Error(`cannot tell the format of ${path.basename(file)}; pass format`);
}

export function sanitizeIdent(name: string, fallback: string): string {
  let s = String(name).normalize('NFC').trim().replace(/[^\p{L}\p{N}_]+/gu, '_').replace(/^_+|_+$/g, '');
  if (!s) s = fallback;
  if (/^[0-9]/.test(s)) s = `t_${s}`;
  if (/^sqlite_/i.test(s)) s = `x_${s}`;
  return s.slice(0, 120);
}

function uniqueNames(raw: string[], prefix: string): string[] {
  const seen = new Map<string, number>();
  return raw.map((r, i) => {
    const base = sanitizeIdent(r, `${prefix}${i + 1}`);
    let name = base;
    for (let n = 2; seen.has(name.toLowerCase()); n++) name = `${base}_${n}`;
    seen.set(name.toLowerCase(), 1);
    return name;
  });
}

// ---------------------------------------------------------------- output database

class OutputDb {
  readonly tmp: string;
  readonly db: Db;
  private tables: ImportResult['tables'] = [];
  private tableNames = new Set<string>();

  constructor(readonly dest: string) {
    if (fs.existsSync(dest)) throw new Error(`output exists: ${path.basename(dest)}`);
    this.tmp = path.join(path.dirname(dest), `.${path.basename(dest)}.${randomBytes(4).toString('hex')}.partial`);
    this.db = new Database(this.tmp);
    this.db.pragma('journal_mode = OFF');
    this.db.pragma('synchronous = OFF');
    this.db.pragma('foreign_keys = OFF');
  }

  uniqueTable(name: string): string {
    let t = sanitizeIdent(name, 'data');
    for (let n = 2; this.tableNames.has(t.toLowerCase()); n++) t = `${sanitizeIdent(name, 'data')}_${n}`;
    this.tableNames.add(t.toLowerCase());
    return t;
  }

  /** Create a table and return a batched row inserter. */
  table(name: string, cols: { name: string; type: ColType; notNull?: boolean }[], extra: string[] = []): { insert: (row: Cell[]) => void; done: () => number } {
    if (cols.length === 0) throw new Error(`table ${name} has no columns`);
    if (cols.length > MAX_COLUMNS) throw new Error(`table ${name} has more than ${MAX_COLUMNS} columns`);
    const defs = cols.map((c) => `${q(c.name)} ${c.type}${c.notNull ? ' NOT NULL' : ''}`).concat(extra);
    this.db.exec(`CREATE TABLE ${q(name)} (${defs.join(', ')})`);
    const stmt = this.db.prepare(`INSERT INTO ${q(name)} VALUES (${cols.map(() => '?').join(', ')})`);
    let pending: Cell[][] = [];
    let count = 0;
    const flush = this.db.transaction((rows: Cell[][]) => {
      for (const r of rows) stmt.run(r);
    });
    const entry = { name, rows: 0, columns: cols.map((c) => ({ name: c.name, type: c.type })) };
    this.tables.push(entry);
    return {
      insert: (row: Cell[]) => {
        const r = row.length === cols.length ? row : cols.map((_, i) => (i < row.length ? row[i] : null));
        pending.push(r);
        count++;
        if (pending.length >= BATCH) {
          flush(pending);
          pending = [];
        }
      },
      done: () => {
        if (pending.length) flush(pending);
        pending = [];
        entry.rows = count;
        return count;
      },
    };
  }

  exec(sql: string): void {
    this.db.exec(sql);
  }

  finish(format: ImportFormat, warnings: string[]): ImportResult {
    const check = this.db.pragma('integrity_check', { simple: true });
    this.db.close();
    if (check !== 'ok') throw new Error(`output failed its integrity check: ${check}`);
    fs.renameSync(this.tmp, this.dest);
    return { output: this.dest, format, tables: this.tables, warnings };
  }

  abort(): void {
    try {
      this.db.close();
    } catch {
      /* closed */
    }
    for (const f of [this.tmp, `${this.tmp}-journal`]) if (fs.existsSync(f)) fs.unlinkSync(f);
  }
}

// ---------------------------------------------------------------- type inference

const INT_RE = /^[-+]?(0|[1-9][0-9]{0,15})$/;
const REAL_RE = /^[-+]?([0-9]+\.[0-9]*|\.[0-9]+|[0-9]+)([eE][-+]?[0-9]+)?$/;

class Inference {
  private kinds: number[] = []; // 0 = no data, 1 = integer, 2 = real, 3 = text

  see(i: number, v: string | null): void {
    if (v === null || v === '') return;
    const k = INT_RE.test(v) && Number.isSafeInteger(Number(v)) ? 1 : REAL_RE.test(v) && Number.isFinite(Number(v)) && !/^[-+]?0[0-9]/.test(v) ? 2 : 3;
    this.kinds[i] = Math.max(this.kinds[i] ?? 0, k);
  }

  type(i: number): ColType {
    const k = this.kinds[i] ?? 0;
    return k === 1 ? 'INTEGER' : k === 2 ? 'REAL' : 'TEXT';
  }
}

function convert(v: string, t: ColType, emptyAsNull: boolean): Cell {
  if (v === '') return emptyAsNull ? null : t === 'TEXT' ? '' : null;
  if (t === 'INTEGER' || t === 'REAL') return Number(v);
  return v;
}

// ---------------------------------------------------------------- CSV (RFC 4180, streaming)

export class CsvParser {
  private field = '';
  private row: string[] = [];
  private quoted = false;
  private afterQuote = false;
  private fieldStarted = false;
  private pendingCR = false;
  rows: string[][] = [];

  constructor(private readonly delim: string) {}

  push(text: string): void {
    const d = this.delim;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (this.pendingCR) {
        this.pendingCR = false;
        if (ch === '\n') continue;
      }
      if (this.quoted) {
        if (ch === '"') {
          if (text[i + 1] === '"') {
            this.field += '"';
            i++;
          } else if (i + 1 === text.length) {
            this.quoted = false; // decided by the next chunk: handled via afterQuote
            this.afterQuote = true;
          } else {
            this.quoted = false;
            this.afterQuote = true;
          }
        } else {
          this.field += ch;
        }
      } else if (this.afterQuote && ch === '"') {
        // "" split across chunks: still inside the quoted field
        this.field += '"';
        this.quoted = true;
        this.afterQuote = false;
      } else if (ch === d) {
        this.endField();
      } else if (ch === '\n' || ch === '\r') {
        this.endField();
        this.endRow();
        if (ch === '\r') this.pendingCR = true;
      } else if (ch === '"' && !this.fieldStarted) {
        this.quoted = true;
        this.fieldStarted = true;
      } else {
        // Characters after a closing quote are kept (lenient, like most spreadsheet tools).
        this.field += ch;
        this.fieldStarted = true;
        this.afterQuote = false;
      }
      if (this.field.length > MAX_FIELD) throw new Error('CSV field larger than 16 MiB');
    }
  }

  private endField(): void {
    this.row.push(this.field);
    if (this.row.length > MAX_COLUMNS) throw new Error(`CSV row has more than ${MAX_COLUMNS} columns`);
    this.field = '';
    this.fieldStarted = false;
    this.afterQuote = false;
  }

  private endRow(): void {
    if (!(this.row.length === 1 && this.row[0] === '')) this.rows.push(this.row);
    this.row = [];
  }

  end(): void {
    if (this.quoted) throw new Error('CSV ends inside a quoted field');
    if (this.fieldStarted || this.field !== '' || this.row.length > 0 || this.afterQuote) {
      this.endField();
      this.endRow();
    }
  }

  take(): string[][] {
    const r = this.rows;
    this.rows = [];
    return r;
  }
}

function detectDelimiter(sample: string): string {
  const line = sample.replace(/^﻿/, '').split(/\r?\n/).find((l) => l.trim() !== '') ?? '';
  let best = ',';
  let bestCount = 0;
  for (const d of [',', ';', '\t', '|']) {
    let n = 0;
    let inQ = false;
    for (const ch of line) {
      if (ch === '"') inQ = !inQ;
      else if (ch === d && !inQ) n++;
    }
    if (n > bestCount) {
      best = d;
      bestCount = n;
    }
  }
  return best;
}

function streamCsv(file: string, delim: string, onRows: (rows: string[][]) => void): void {
  const fd = fs.openSync(file, 'r');
  const dec = new StringDecoder('utf8');
  const p = new CsvParser(delim);
  const buf = Buffer.alloc(1 << 20);
  let first = true;
  try {
    for (let n; (n = fs.readSync(fd, buf, 0, buf.length, null)) > 0; ) {
      let text = dec.write(buf.slice(0, n));
      if (first) {
        text = text.replace(/^﻿/, '');
        first = false;
      }
      p.push(text);
      onRows(p.take());
    }
    p.push(dec.end());
    p.end();
    onRows(p.take());
  } finally {
    fs.closeSync(fd);
  }
}

function importCsv(file: string, out: OutputDb, o: ImportOptions, warnings: string[]): void {
  const fd = fs.openSync(file, 'r');
  const sample = Buffer.alloc(64 * 1024);
  const n = fs.readSync(fd, sample, 0, sample.length, 0);
  fs.closeSync(fd);
  const delim = o.delimiter === undefined ? (path.extname(file).toLowerCase() === '.tsv' ? '\t' : detectDelimiter(sample.slice(0, n).toString('utf8'))) : o.delimiter === '\\t' ? '\t' : o.delimiter;
  if (delim.length !== 1 || delim === '"' || delim === '\n' || delim === '\r') throw new Error('delimiter must be one character other than a quote or newline');
  const header = o.header !== false;
  const emptyAsNull = o.emptyAsNull !== false;

  // Pass 1: names, width and column types.
  let names: string[] | null = null;
  let width = 0;
  const inf = new Inference();
  streamCsv(file, delim, (rows) => {
    for (const r of rows) {
      if (names === null && header) {
        names = r;
        width = r.length;
        continue;
      }
      width = Math.max(width, r.length);
      r.forEach((v, i) => inf.see(i, v));
    }
  });
  if (width === 0) throw new Error('the CSV file is empty');
  const raw: string[] = names ?? [];
  const cols = uniqueNames(Array.from({ length: width }, (_, i) => raw[i] ?? ''), 'col').map((name, i) => ({ name, type: inf.type(i) }));
  const t = out.table(out.uniqueTable(o.table ?? path.basename(file, path.extname(file))), cols);

  // Pass 2: rows.
  let skipped = !header;
  let ragged = 0;
  streamCsv(file, delim, (rows) => {
    for (const r of rows) {
      if (!skipped) {
        skipped = true;
        continue;
      }
      if (r.length !== width) ragged++;
      t.insert(cols.map((c, i) => convert(r[i] ?? '', c.type, emptyAsNull)));
    }
  });
  t.done();
  if (ragged) warnings.push(`${ragged} CSV row(s) had a different number of fields than the header; missing values were left empty`);
  warnings.push(`delimiter: ${delim === '\t' ? 'TAB' : delim}`);
}

// ---------------------------------------------------------------- JSON / NDJSON

function jsonCell(v: unknown): { cell: Cell; kind: number } {
  if (v === null || v === undefined) return { cell: null, kind: 0 };
  if (typeof v === 'boolean') return { cell: v ? 1 : 0, kind: 1 };
  if (typeof v === 'number') return Number.isSafeInteger(v) ? { cell: v, kind: 1 } : { cell: v, kind: 2 };
  if (typeof v === 'string') return { cell: v, kind: 3 };
  return { cell: JSON.stringify(v), kind: 3 };
}

function writeJsonRows(out: OutputDb, tableName: string, rows: unknown[], warnings: string[]): void {
  const keys: string[] = [];
  const seen = new Set<string>();
  const kinds = new Map<string, number>();
  let scalars = 0;
  for (const r of rows) {
    if (r === null || typeof r !== 'object' || Array.isArray(r)) {
      scalars++;
      continue;
    }
    for (const [k, v] of Object.entries(r as object)) {
      if (!seen.has(k)) {
        seen.add(k);
        keys.push(k);
        if (keys.length > MAX_COLUMNS) throw new Error(`JSON objects have more than ${MAX_COLUMNS} distinct keys`);
      }
      kinds.set(k, Math.max(kinds.get(k) ?? 0, jsonCell(v).kind));
    }
  }
  const objectRows = rows.length - scalars;
  if (objectRows === 0) {
    const t = out.table(out.uniqueTable(tableName), [{ name: 'value', type: 'TEXT' }]);
    for (const r of rows) t.insert([jsonCell(r).cell]);
    t.done();
    return;
  }
  if (scalars) warnings.push(`${tableName}: ${scalars} non-object item(s) skipped`);
  const names = uniqueNames(keys, 'col');
  const cols = keys.map((k, i) => {
    const kind = kinds.get(k) ?? 0;
    return { name: names[i], type: (kind === 1 ? 'INTEGER' : kind === 2 ? 'REAL' : 'TEXT') as ColType };
  });
  const t = out.table(out.uniqueTable(tableName), cols);
  for (const r of rows) {
    if (r === null || typeof r !== 'object' || Array.isArray(r)) continue;
    const obj = r as Record<string, unknown>;
    t.insert(keys.map((k) => jsonCell(obj[k]).cell));
  }
  t.done();
}

function importJson(file: string, out: OutputDb, o: ImportOptions, warnings: string[]): void {
  const base = o.table ?? path.basename(file, path.extname(file));
  const ext = path.extname(file).toLowerCase();
  if (fs.statSync(file).size > MAX_TEXT_SOURCE) throw new Error('JSON file larger than 64 MiB; export it as CSV, which is read in a stream');
  if (ext === '.jsonl' || ext === '.ndjson') {
    const rows: unknown[] = [];
    let line = 0;
    for (const l of fs.readFileSync(file, 'utf8').replace(/^﻿/, '').split(/\r?\n/)) {
      line++;
      if (l.trim() === '') continue;
      try {
        rows.push(JSON.parse(l));
      } catch (e) {
        throw new Error(`line ${line}: ${(e as Error).message}`);
      }
    }
    writeJsonRows(out, base, rows, warnings);
    return;
  }
  const doc = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^﻿/, ''));
  if (Array.isArray(doc)) {
    writeJsonRows(out, base, doc, warnings);
  } else if (doc && typeof doc === 'object') {
    const entries = Object.entries(doc as Record<string, unknown>);
    const arrays = entries.filter(([, v]) => Array.isArray(v));
    if (arrays.length === 0) writeJsonRows(out, base, [doc], warnings);
    else {
      for (const [k, v] of arrays) writeJsonRows(out, k, v as unknown[], warnings);
      const rest = entries.length - arrays.length;
      if (rest) warnings.push(`${rest} top-level key(s) that are not arrays were skipped`);
    }
  } else {
    throw new Error('JSON must be an array of objects or an object of arrays');
  }
}

// ---------------------------------------------------------------- ZIP (for .xlsx)

const MAX_ZIP_ENTRY = 512 * 1024 * 1024;
const MAX_ZIP_TOTAL = 1024 * 1024 * 1024;

interface ZipEntry {
  name: string;
  method: number;
  compressed: number;
  size: number;
  offset: number;
}

export function readZipDirectory(file: string): { fd: number; entries: Map<string, ZipEntry> } {
  const fd = fs.openSync(file, 'r');
  try {
    const size = fs.fstatSync(fd).size;
    const tailLen = Math.min(size, 65557);
    const tail = Buffer.alloc(tailLen);
    fs.readSync(fd, tail, 0, tailLen, size - tailLen);
    let eocd = -1;
    for (let i = tailLen - 22; i >= 0; i--) if (tail.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
    if (eocd < 0) throw new Error('not a zip file (no end of central directory)');
    const count = tail.readUInt16LE(eocd + 10);
    const cdSize = tail.readUInt32LE(eocd + 12);
    const cdOff = tail.readUInt32LE(eocd + 16);
    if (count === 0xffff || cdOff === 0xffffffff) throw new Error('ZIP64 workbooks are not supported');
    if (cdOff + cdSize > size) throw new Error('corrupt zip directory');
    const cd = Buffer.alloc(cdSize);
    fs.readSync(fd, cd, 0, cdSize, cdOff);
    const entries = new Map<string, ZipEntry>();
    let p = 0;
    for (let i = 0; i < count; i++) {
      if (p + 46 > cd.length || cd.readUInt32LE(p) !== 0x02014b50) throw new Error('corrupt zip directory entry');
      const flags = cd.readUInt16LE(p + 8);
      if (flags & 1) throw new Error('encrypted workbooks are not supported; remove the password first');
      const nameLen = cd.readUInt16LE(p + 28);
      const e: ZipEntry = {
        method: cd.readUInt16LE(p + 10),
        compressed: cd.readUInt32LE(p + 20),
        size: cd.readUInt32LE(p + 24),
        offset: cd.readUInt32LE(p + 42),
        name: cd.slice(p + 46, p + 46 + nameLen).toString('utf8'),
      };
      entries.set(e.name.replace(/^\//, ''), e);
      p += 46 + nameLen + cd.readUInt16LE(p + 30) + cd.readUInt16LE(p + 32);
    }
    return { fd, entries };
  } catch (e) {
    fs.closeSync(fd);
    throw e;
  }
}

/** Inflate with a hard output limit (declared sizes in a zip can lie). */
function inflateBounded(data: Buffer, limit: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const inf = zlib.createInflateRaw();
    const parts: Buffer[] = [];
    let total = 0;
    inf.on('data', (c: Buffer) => {
      total += c.length;
      if (total > limit) {
        inf.destroy();
        reject(new Error('zip entry expands beyond its limit (possible zip bomb)'));
      } else parts.push(c);
    });
    inf.on('end', () => resolve(Buffer.concat(parts)));
    inf.on('error', reject);
    inf.end(data);
  });
}

export async function readZipEntry(z: { fd: number; entries: Map<string, ZipEntry> }, name: string, budget: { left: number }): Promise<Buffer | null> {
  const e = z.entries.get(name);
  if (!e) return null;
  const lh = Buffer.alloc(30);
  fs.readSync(z.fd, lh, 0, 30, e.offset);
  if (lh.readUInt32LE(0) !== 0x04034b50) throw new Error(`corrupt zip entry ${name}`);
  const start = e.offset + 30 + lh.readUInt16LE(26) + lh.readUInt16LE(28);
  // Sizes come from the zip directory, which the file's author controls: never allocate past the end of the file.
  const fileSize = fs.fstatSync(z.fd).size;
  if (!Number.isSafeInteger(e.compressed) || e.compressed < 0 || start + e.compressed > fileSize || e.compressed > MAX_ZIP_ENTRY)
    throw new Error(`corrupt zip entry ${name}`);
  const data = Buffer.alloc(e.compressed);
  if (fs.readSync(z.fd, data, 0, e.compressed, start) !== e.compressed) throw new Error(`corrupt zip entry ${name}`);
  const limit = Math.min(MAX_ZIP_ENTRY, budget.left);
  let out: Buffer;
  if (e.method === 0) out = data;
  else if (e.method === 8) out = await inflateBounded(data, limit);
  else throw new Error(`unsupported zip compression ${e.method} in ${name}`);
  if (out.length > limit) throw new Error('workbook expands beyond its limit');
  budget.left -= out.length;
  return out;
}

// ---------------------------------------------------------------- minimal XML scanning (OOXML)

export function xmlDecode(s: string): string {
  return s
    .replace(/&(#x[0-9a-fA-F]+|#[0-9]+|lt|gt|amp|quot|apos);/g, (_, e: string) =>
      e === 'lt' ? '<' : e === 'gt' ? '>' : e === 'amp' ? '&' : e === 'quot' ? '"' : e === 'apos' ? "'" : String.fromCodePoint(e[1] === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10)),
    )
    .replace(/_x([0-9A-Fa-f]{4})_/g, (_, h: string) => String.fromCharCode(parseInt(h, 16)));
}

function attrs(tag: string): Record<string, string> {
  const out: Record<string, string> = {};
  const re = /([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*("([^"]*)"|'([^']*)')/g;
  for (let m; (m = re.exec(tag)); ) out[m[1]] = xmlDecode(m[3] ?? m[4] ?? '');
  return out;
}

/** Text of all <t> elements inside a fragment, skipping phonetic runs (<rPh>). */
function textRuns(fragment: string): string {
  const noPh = fragment.replace(/<rPh\b[\s\S]*?<\/rPh>/g, '');
  let s = '';
  const re = /<t(?:\s[^>]*)?>([\s\S]*?)<\/t>|<t(?:\s[^>]*)?\/>/g;
  for (let m; (m = re.exec(noPh)); ) s += xmlDecode(m[1] ?? '');
  return s;
}

function colIndex(ref: string): number {
  let n = 0;
  for (const ch of ref) {
    const c = ch.charCodeAt(0);
    if (c < 65 || c > 90) break;
    n = n * 26 + (c - 64);
  }
  return n - 1;
}

const BUILTIN_DATE_FORMATS = new Set([14, 15, 16, 17, 18, 19, 20, 21, 22, 45, 46, 47]);

function dateStyles(stylesXml: string | null): Set<number> {
  const dates = new Set<number>();
  if (!stylesXml) return dates;
  const custom = new Map<number, string>();
  for (const m of stylesXml.matchAll(/<numFmt\b([^>]*)\/?>/g)) {
    const a = attrs(m[1]);
    custom.set(parseInt(a.numFmtId, 10), a.formatCode ?? '');
  }
  const xfs = /<cellXfs\b[^>]*>([\s\S]*?)<\/cellXfs>/.exec(stylesXml);
  if (!xfs) return dates;
  let i = 0;
  for (const m of xfs[1].matchAll(/<xf\b([^>]*?)\/?>/g)) {
    const id = parseInt(attrs(m[1]).numFmtId ?? '0', 10);
    const code = (custom.get(id) ?? '').replace(/"[^"]*"|\[[^\]]*\]|\\./g, '');
    if (BUILTIN_DATE_FORMATS.has(id) || (custom.has(id) && /[dmyhs]/i.test(code) && !/^[#0.,%E+\-\s]*$/.test(code))) dates.add(i);
    i++;
  }
  return dates;
}

function serialToIso(serial: number, date1904: boolean): string {
  const ms = Math.round((serial + (date1904 ? 1462 : 0) - 25569) * 86400000);
  const iso = new Date(ms).toISOString();
  return serial % 1 === 0 ? iso.slice(0, 10) : iso.slice(0, 19).replace('T', ' ');
}

async function importXlsx(file: string, out: OutputDb, o: ImportOptions, warnings: string[]): Promise<void> {
  const z = readZipDirectory(file);
  const budget = { left: MAX_ZIP_TOTAL };
  try {
    const text = async (name: string) => {
      const b = await readZipEntry(z, name, budget);
      return b ? b.toString('utf8') : null;
    };
    const wb = await text('xl/workbook.xml');
    if (!wb) throw new Error('not an Excel workbook (xl/workbook.xml missing)');
    const date1904 = /<workbookPr\b[^>]*date1904\s*=\s*"(1|true)"/.test(wb);
    const rels = (await text('xl/_rels/workbook.xml.rels')) ?? '';
    const targets = new Map<string, string>();
    for (const m of rels.matchAll(/<Relationship\b([^>]*)\/?>/g)) {
      const a = attrs(m[1]);
      targets.set(a.Id, a.Target);
    }
    const shared: string[] = [];
    const sst = await text('xl/sharedStrings.xml');
    if (sst) for (const m of sst.matchAll(/<si\b[^>]*>([\s\S]*?)<\/si>|<si\s*\/>/g)) shared.push(textRuns(m[1] ?? ''));
    const dates = dateStyles(await text('xl/styles.xml'));
    const header = o.header !== false;
    const emptyAsNull = o.emptyAsNull !== false;
    let sheets = 0;

    for (const m of wb.matchAll(/<sheet\b([^>]*)\/?>/g)) {
      const a = attrs(m[1]);
      const rid = a['r:id'] ?? Object.entries(a).find(([k]) => /:id$/.test(k))?.[1];
      const target = rid ? targets.get(rid) : undefined;
      if (!target) continue;
      const entry = target.startsWith('/') ? target.slice(1) : path.posix.normalize(`xl/${target}`);
      const xml = await text(entry);
      if (xml === null) {
        warnings.push(`sheet ${a.name}: part ${entry} missing`);
        continue;
      }
      const grid: Cell[][] = [];
      let width = 0;
      for (const rm of xml.matchAll(/<row\b([^>]*?)(?:\/>|>([\s\S]*?)<\/row>)/g)) {
        const rowNo = parseInt(attrs(rm[1]).r ?? String(grid.length + 1), 10) - 1;
        if (!(rowNo >= 0) || rowNo > 2_000_000) throw new Error(`sheet ${a.name}: bad row number`);
        const row: Cell[] = [];
        let next = 0;
        for (const cm of (rm[2] ?? '').matchAll(/<c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g)) {
          const ca = attrs(cm[1]);
          const idx = ca.r ? colIndex(ca.r) : next;
          if (idx < 0 || idx >= MAX_COLUMNS) throw new Error(`sheet ${a.name}: more than ${MAX_COLUMNS} columns`);
          next = idx + 1;
          const body = cm[2] ?? '';
          const v = /<v>([\s\S]*?)<\/v>/.exec(body)?.[1];
          let cell: Cell = null;
          if (ca.t === 's') cell = v !== undefined ? shared[parseInt(v, 10)] ?? null : null;
          else if (ca.t === 'inlineStr') cell = textRuns(body);
          else if (ca.t === 'str' || ca.t === 'e') cell = v !== undefined ? xmlDecode(v) : null;
          else if (ca.t === 'b') cell = v === undefined ? null : v === '1' ? 1 : 0;
          else if (v !== undefined) {
            const num = Number(v);
            cell = Number.isFinite(num) ? (dates.has(parseInt(ca.s ?? '-1', 10)) ? serialToIso(num, date1904) : num) : xmlDecode(v);
          }
          row[idx] = cell;
        }
        width = Math.max(width, row.length);
        grid[rowNo] = row;
      }
      sheets++;
      const rows = Array.from({ length: grid.length }, (_, i) => grid[i] ?? []).filter((r) => r.some((c) => c !== null && c !== undefined && c !== ''));
      if (rows.length === 0 || width === 0) {
        warnings.push(`sheet ${a.name} is empty and was skipped`);
        continue;
      }
      const head = header ? rows.shift() ?? [] : [];
      const kinds: number[] = [];
      for (const r of rows)
        for (let i = 0; i < width; i++) {
          const c = r[i];
          if (c === null || c === undefined || c === '') continue;
          const k = typeof c === 'number' ? (Number.isSafeInteger(c) ? 1 : 2) : 3;
          kinds[i] = Math.max(kinds[i] ?? 0, k);
        }
      const names = uniqueNames(Array.from({ length: width }, (_, i) => (head[i] === null || head[i] === undefined ? '' : String(head[i]))), 'col');
      const cols = names.map((name, i) => ({ name, type: (kinds[i] === 1 ? 'INTEGER' : kinds[i] === 2 ? 'REAL' : 'TEXT') as ColType }));
      const t = out.table(out.uniqueTable(a.name ?? `sheet${sheets}`), cols);
      for (const r of rows)
        t.insert(cols.map((c, i) => {
          const v = r[i];
          if (v === undefined || v === null) return null;
          if (v === '' && emptyAsNull) return null;
          return c.type === 'TEXT' && typeof v === 'number' ? String(v) : v;
        }));
      t.done();
    }
    if (sheets === 0) throw new Error('the workbook has no worksheets');
  } finally {
    fs.closeSync(z.fd);
  }
}

// ---------------------------------------------------------------- MySQL dump

/** Split a dump into statements, honouring quotes, comments and DELIMITER changes. Linear time. */
export function splitSqlStatements(sql: string): string[] {
  const s = new SqlSplitter();
  return [...s.push(sql), ...s.end()];
}

// The scanner looks at most this far ahead of a position (DELIMITER, doubled quotes, comment starts), so in the
// middle of a stream only statements that end at least this far before the end of the text read so far are final.
const SPLIT_LOOKAHEAD = 64;
// One statement held in memory at a time; mysqldump writes INSERTs of about 1 MiB (net_buffer_length).
const MAX_STATEMENT = 128 * 1024 * 1024;

const SQ_STOP = /['\\]/g;
const DQ_STOP = /["\\]/g;
const BQ_STOP = /`/g;

/** Statement splitter for text that arrives in pieces (a dump read in chunks). */
export class SqlSplitter {
  private carry = '';
  private delim = ';';

  push(text: string): string[] {
    return this.scan(this.carry + text, false);
  }

  end(): string[] {
    return this.scan(this.carry, true);
  }

  private scan(sql: string, final: boolean): string[] {
    const r = scanStatements(sql, this.delim, final);
    this.carry = sql.slice(r.consumed);
    this.delim = r.delim;
    if (this.carry.length > MAX_STATEMENT) throw new Error('a statement in the dump is larger than 128 MiB');
    return r.statements;
  }
}

function scanStatements(sql: string, startDelim: string, final: boolean): { statements: string[]; consumed: number; delim: string } {
  const out: string[] = [];
  let delim = startDelim;
  let parts: string[] = [];
  let hasContent = false;
  let i = 0;
  let stmtStart = 0;
  let stmtDelim = delim;
  const n = sql.length;
  const limit = final ? n : n - SPLIT_LOOKAHEAD;
  const special = /['"\x60#\-\/\n;]|DELIMITER/gi; // \x60 = backtick
  const emit = () => {
    const st = parts.join('').trim();
    if (st) out.push(st);
    parts = [];
    hasContent = false;
  };
  const unfinished = () => ({ statements: out, consumed: stmtStart, delim: stmtDelim });
  const add = (text: string) => {
    if (!text) return;
    parts.push(text);
    if (!hasContent && text.trim() !== '') hasContent = true;
  };
  while (i < n) {
    // Copy plain text up to the next character that may matter.
    special.lastIndex = i;
    let next = n;
    if (delim === ';') {
      const m = special.exec(sql);
      next = m ? m.index : n;
    } else {
      const j = sql.indexOf(delim, i);
      special.lastIndex = i;
      const m = special.exec(sql);
      next = Math.min(j < 0 ? n : j, m ? m.index : n);
    }
    if (next > i) {
      add(sql.slice(i, next));
      i = next;
      if (i >= n) break;
    }
    const ch = sql[i];
    if (!hasContent && /^DELIMITER\s/i.test(sql.slice(i, i + 10))) {
      const eol = sql.indexOf('\n', i);
      if (!final && (eol < 0 || eol + 1 > limit)) return unfinished();
      delim = sql.slice(i + 9, eol < 0 ? n : eol).trim() || ';';
      i = eol < 0 ? n : eol + 1;
      parts = [];
      stmtStart = i;
      stmtDelim = delim;
      continue;
    }
    if (ch === '-' && sql[i + 1] === '-' && (i + 2 >= n || /\s/.test(sql[i + 2]))) {
      const eol = sql.indexOf('\n', i);
      i = eol < 0 ? n : eol + 1;
      add(' ');
      continue;
    }
    if (ch === '#') {
      const eol = sql.indexOf('\n', i);
      i = eol < 0 ? n : eol + 1;
      add(' ');
      continue;
    }
    if (ch === '/' && sql[i + 1] === '*') {
      const end = sql.indexOf('*/', i + 2);
      i = end < 0 ? n : end + 2;
      add(' ');
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      const stop = ch === "'" ? SQ_STOP : ch === '"' ? DQ_STOP : BQ_STOP;
      let j = i + 1;
      for (;;) {
        stop.lastIndex = j;
        const m = stop.exec(sql);
        if (!m) {
          j = n;
          break;
        }
        j = m.index;
        if (sql[j] === '\\') j += 2;
        else if (sql[j + 1] === ch) j += 2;
        else break;
      }
      add(sql.slice(i, j + 1));
      i = j + 1;
      continue;
    }
    if (sql.startsWith(delim, i)) {
      if (!final && i + delim.length > limit) return unfinished();
      emit();
      i += delim.length;
      stmtStart = i;
      stmtDelim = delim;
      continue;
    }
    add(ch);
    i++;
  }
  if (!final) return unfinished();
  emit();
  return { statements: out, consumed: n, delim };
}

type Tok = { k: 'id' | 'str' | 'num' | 'hex' | 'punct' | 'word'; v: string; b?: Buffer };

// Sticky expressions match at lastIndex without copying the rest of the statement.
const QUOTE_STOP = /['\\]/g;
const BIT_LIT = /[bB]'([01]*)'/y;
const NUM_LIT = /[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?/y;
const WORD = /[A-Za-z_][A-Za-z0-9_$]*/y;
const HEX_DIGITS = /[0-9A-Fa-f]*/y;

function tokenize(s: string): Tok[] {
  const toks: Tok[] = [];
  let i = 0;
  const n = s.length;
  while (i < n) {
    const ch = s[i];
    if (ch === ' ' || ch === '\n' || ch === '\r' || ch === '\t' || /\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === '`' || ch === '"') {
      let j = i + 1;
      let v = '';
      for (; j < n; j++) {
        if (s[j] === ch) {
          if (s[j + 1] === ch) {
            v += ch;
            j++;
            continue;
          }
          break;
        }
        if (ch === '"' && s[j] === '\\') {
          v += unescapeMy(s[++j]);
          continue;
        }
        v += s[j];
      }
      toks.push(ch === '`' ? { k: 'id', v: utf8Of(v) } : { k: 'str', v });
      i = j + 1;
      continue;
    }
    if (ch === "'") {
      // Copies runs of plain characters at once; only escapes and doubled quotes are handled one by one.
      const parts: string[] = [];
      let j = i + 1;
      for (;;) {
        QUOTE_STOP.lastIndex = j;
        const m = QUOTE_STOP.exec(s);
        if (!m) throw new Error('unterminated string in SQL dump');
        if (m.index > j) parts.push(s.slice(j, m.index));
        j = m.index;
        if (s[j] === '\\') {
          parts.push(unescapeMy(s[j + 1]));
          j += 2;
        } else if (s[j + 1] === "'") {
          parts.push("'");
          j += 2;
        } else break;
      }
      toks.push({ k: 'str', v: parts.length === 1 ? parts[0] : parts.join('') });
      i = j + 1;
      continue;
    }
    if ((ch === '0' && s[i + 1] === 'x') || ((ch === 'x' || ch === 'X') && s[i + 1] === "'")) {
      const quoted = ch !== '0';
      HEX_DIGITS.lastIndex = i + 2;
      const j = i + 2 + HEX_DIGITS.exec(s)![0].length;
      if (quoted && s[j] !== "'") throw new Error('bad hex literal in SQL dump');
      const h = s.slice(i + 2, j);
      if (h.length > 2 * MAX_FIELD) throw new Error('hex literal larger than 16 MiB');
      toks.push({ k: 'hex', v: h, b: Buffer.from(h.length % 2 ? `0${h}` : h, 'hex') });
      i = quoted ? j + 1 : j;
      continue;
    }
    if ((ch === 'b' || ch === 'B') && s[i + 1] === "'") {
      BIT_LIT.lastIndex = i;
      const bit = BIT_LIT.exec(s);
      if (bit) {
        toks.push({ k: 'num', v: bit[1] ? BigInt(`0b${bit[1]}`).toString() : '0' }); // BIT(64) values exceed 2^53
        i += bit[0].length;
        continue;
      }
    }
    NUM_LIT.lastIndex = i;
    const num = NUM_LIT.exec(s);
    if (num && (ch !== '-' && ch !== '+' ? true : toks.length === 0 || ['(', ',', '='].includes(toks[toks.length - 1].v))) {
      toks.push({ k: 'num', v: num[0] });
      i += num[0].length;
      continue;
    }
    WORD.lastIndex = i;
    const word = WORD.exec(s);
    if (word) {
      toks.push({ k: 'word', v: word[0] });
      i += word[0].length;
      continue;
    }
    toks.push({ k: 'punct', v: ch });
    i++;
  }
  return toks;
}

/** Dumps are read as bytes (one char per byte, "latin1"), so binary strings survive; text is UTF-8 inside. */
function utf8Of(raw: string): string {
  return /[\x80-\xff]/.test(raw) ? Buffer.from(raw, 'latin1').toString('utf8') : raw;
}

function unescapeMy(c: string | undefined): string {
  switch (c) {
    case '0':
      return '\0';
    case 'b':
      return '\b';
    case 'n':
      return '\n';
    case 'r':
      return '\r';
    case 't':
      return '\t';
    case 'Z':
      return '\x1a';
    case undefined:
      return '';
    default:
      return c; // \' \" \\ \% \_ and anything else
  }
}

// SQLite keeps NUMERIC values as 64-bit floats, exact to 15 significant digits.
const EXACT_DIGITS = 15;

/** SQLite column type for a MySQL type name and its arguments, e.g. ('decimal', ['38', '10']). */
function mysqlType(t: string, args: string[] = []): ColType {
  const s = t.toLowerCase();
  // BIT(64) values reach 2^64-1, beyond SQLite's signed 64-bit integers: kept exactly, as decimal text.
  if (/^bit/.test(s)) return args.length && parseInt(args[0], 10) > 63 ? 'TEXT' : 'INTEGER';
  if (/^(tinyint|smallint|mediumint|int|integer|bigint|bool|boolean|year|serial)/.test(s)) return 'INTEGER';
  // DECIMAL(P,S) with P > 15 would lose digits as NUMERIC, so it is kept exactly, as text.
  if (/^(decimal|numeric|dec|fixed)/.test(s)) return (args.length ? parseInt(args[0], 10) : 10) > EXACT_DIGITS ? 'TEXT' : 'NUMERIC';
  if (/^(float|double|real)/.test(s)) return 'REAL';
  if (/^(tinyblob|blob|mediumblob|longblob|binary|varbinary|geometry|point|linestring|polygon)/.test(s)) return 'BLOB';
  return 'TEXT';
}

interface MyTable {
  name: string;
  cols: { name: string; type: ColType; notNull: boolean; mysql: string; gen?: string }[];
  pk: string[];
  uniques: string[][];
  indexes: string[][];
  fks: { cols: string[]; ref: string; refCols: string[] }[];
}

function parseParenList(t: Tok[], i: number): { items: string[]; next: number } {
  // expects t[i] = '('; returns identifier names (prefix lengths like `name`(10) dropped)
  const items: string[] = [];
  let depth = 0;
  let j = i;
  for (; j < t.length; j++) {
    const x = t[j];
    if (x.v === '(' && x.k === 'punct') {
      depth++;
      continue;
    }
    if (x.v === ')' && x.k === 'punct') {
      depth--;
      if (depth === 0) break;
      continue;
    }
    if (depth === 1 && (x.k === 'id' || x.k === 'word') && !/^(asc|desc)$/i.test(x.v)) items.push(x.v);
  }
  return { items, next: j + 1 };
}

function parseCreateTable(stmt: string): MyTable | null {
  const t = tokenize(stmt);
  let i = 0;
  const kw = (w: string) => t[i] && t[i].k === 'word' && t[i].v.toUpperCase() === w;
  if (!kw('CREATE')) return null;
  i++;
  if (kw('TEMPORARY')) i++;
  if (!kw('TABLE')) return null;
  i++;
  if (kw('IF')) i += 3;
  let name = t[i++].v;
  if (t[i] && t[i].v === '.') name = t[(i += 2) - 1].v; // db.table
  if (!t[i] || t[i].v !== '(') return null; // CREATE TABLE ... LIKE / AS SELECT
  const table: MyTable = { name, cols: [], pk: [], uniques: [], indexes: [], fks: [] };
  // split top-level definitions
  const defs: Tok[][] = [];
  let depth = 0;
  let cur: Tok[] = [];
  for (i = i + 1; i < t.length; i++) {
    const x = t[i];
    if (x.k === 'punct' && x.v === '(') depth++;
    if (x.k === 'punct' && x.v === ')') {
      if (depth === 0) break;
      depth--;
    }
    if (x.k === 'punct' && x.v === ',' && depth === 0) {
      defs.push(cur);
      cur = [];
      continue;
    }
    cur.push(x);
  }
  if (cur.length) defs.push(cur);
  for (const d of defs) {
    const head = d[0];
    const up = head.k === 'word' ? head.v.toUpperCase() : '';
    if (up === 'PRIMARY') table.pk = parseParenList(d, d.findIndex((x) => x.v === '(')).items;
    else if (up === 'UNIQUE') table.uniques.push(parseParenList(d, d.findIndex((x) => x.v === '(')).items);
    else if (up === 'KEY' || up === 'INDEX') table.indexes.push(parseParenList(d, d.findIndex((x) => x.v === '(')).items);
    else if (up === 'FULLTEXT' || up === 'SPATIAL' || up === 'CHECK') continue;
    else if (up === 'CONSTRAINT' || up === 'FOREIGN') {
      const fk = d.findIndex((x) => x.k === 'word' && x.v.toUpperCase() === 'FOREIGN');
      if (fk < 0) {
        const pk = d.findIndex((x) => x.k === 'word' && x.v.toUpperCase() === 'PRIMARY');
        const un = d.findIndex((x) => x.k === 'word' && x.v.toUpperCase() === 'UNIQUE');
        if (pk >= 0) table.pk = parseParenList(d, d.findIndex((x, k) => k > pk && x.v === '(')).items;
        else if (un >= 0) table.uniques.push(parseParenList(d, d.findIndex((x, k) => k > un && x.v === '(')).items);
        continue;
      }
      const a = parseParenList(d, d.findIndex((x, k) => k > fk && x.v === '('));
      const refAt = d.findIndex((x) => x.k === 'word' && x.v.toUpperCase() === 'REFERENCES');
      let ref = d[refAt + 1].v;
      let rp = refAt + 2;
      if (d[rp] && d[rp].v === '.') {
        ref = d[rp + 1].v;
        rp += 2;
      }
      const b = parseParenList(d, rp);
      table.fks.push({ cols: a.items, ref, refCols: b.items });
    } else if (head.k === 'id' || head.k === 'word') {
      const typeTok = d[1];
      const type = typeTok ? typeTok.v : 'text';
      const args: string[] = [];
      if (d[2] && d[2].k === 'punct' && d[2].v === '(') for (let k = 3; k < d.length && d[k].v !== ')'; k++) if (d[k].k === 'num') args.push(d[k].v);
      const rest = d.slice(2).map((x) => (x.k === 'word' ? x.v.toUpperCase() : x.v));
      const notNull = rest.some((w, k) => w === 'NOT' && rest[k + 1] === 'NULL');
      const mysql = `${type.toLowerCase()}${args.length ? `(${args.join(',')})` : ''}${rest.includes('UNSIGNED') ? ' unsigned' : ''}`;
      // Generated column: [GENERATED ALWAYS] AS (expr) [VIRTUAL|STORED]; the expression is kept as SQL text.
      let gen: string | undefined;
      const asAt = d.findIndex((x, k) => k > 1 && x.k === 'word' && x.v.toUpperCase() === 'AS' && d[k + 1] && d[k + 1].v === '(');
      if (asAt > 0) {
        let depth = 0;
        const parts: string[] = [];
        for (let k = asAt + 1; k < d.length; k++) {
          const x = d[k];
          if (x.k === 'punct' && x.v === '(') depth++;
          if (x.k === 'punct' && x.v === ')') depth--;
          parts.push(x.k === 'id' ? q(x.v) : x.k === 'str' ? `'${utf8Of(x.v).replace(/'/g, "''")}'` : x.k === 'hex' ? `X'${x.v}'` : x.v);
          if (depth === 0) break;
        }
        gen = parts.join(' ');
      }
      table.cols.push({ name: head.v, type: mysqlType(type, args), notNull: notNull && !gen, mysql, gen });
      if (rest.some((w, k) => w === 'PRIMARY' && rest[k + 1] === 'KEY')) table.pk = [head.v];
      else if (rest.includes('UNIQUE')) table.uniques.push([head.v]);
      const refAt = d.findIndex((x) => x.k === 'word' && x.v.toUpperCase() === 'REFERENCES');
      if (refAt > 0) table.fks.push({ cols: [head.v], ref: d[refAt + 1].v, refCols: parseParenList(d, refAt + 2).items });
    }
  }
  return table;
}

/** A value as written in an INSERT: converted only once the column type is known, so nothing is lost on the way. */
type RawValue = null | Buffer | { s: string } | { n: string } | { w: string };

const INT64_MAX = BigInt('9223372036854775807');
const INT64_MIN = BigInt('-9223372036854775808');

/** Converts a dump value for a column; strings in the dump are bytes (one char per byte). */
function myCell(v: RawValue, col: { name: string; type: ColType; mysql: string }, table: string): Cell {
  if (v === null) return null;
  const intText = (s: string): Cell => {
    if (s.length <= 15) return Number(s); // at most 15 digits: always a safe integer
    const big = BigInt(s);
    if (big > INT64_MAX || big < INT64_MIN)
      throw new Error(`${table}.${col.name} (${col.mysql}) holds ${s}, outside SQLite's 64-bit integer range; change the column to DECIMAL(20,0) in MySQL before dumping, and it is imported exactly as text`);
    return big >= BigInt(Number.MIN_SAFE_INTEGER) && big <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(big) : s; // SQLite reads the text as an exact integer
  };
  if (/^bit/.test(col.mysql) && (Buffer.isBuffer(v) || 's' in v)) {
    // BIT values arrive as bytes: 0x.. with --hex-blob, else a string of the raw bytes (big-endian).
    const bytes = Buffer.isBuffer(v) ? v : Buffer.from(v.s, 'latin1');
    const dec = bytes.length ? BigInt(`0x${bytes.toString('hex')}`).toString() : '0';
    return col.type === 'TEXT' ? dec : intText(dec);
  }
  if (Buffer.isBuffer(v)) {
    // Hex literals: bytes for BLOB columns, a number for numeric ones (BIT columns with --hex-blob), else UTF-8 text.
    if (col.type === 'BLOB') return v;
    if (col.type === 'INTEGER' || col.type === 'NUMERIC' || col.type === 'REAL') return v.length ? intText(BigInt(`0x${v.toString('hex')}`).toString()) : 0;
    return v.toString('utf8');
  }
  if ('s' in v) {
    if (col.type === 'BLOB') return Buffer.from(v.s, 'latin1');
    return utf8Of(v.s);
  }
  if ('n' in v) {
    if (col.type === 'TEXT') return v.n.replace(/^\+/, ''); // exact decimals, kept as written
    if (/^[-+]?\d+$/.test(v.n)) return intText(v.n.replace(/^\+/, ''));
    return Number(v.n);
  }
  const u = v.w.toUpperCase();
  return u === 'NULL' ? null : u === 'TRUE' ? 1 : u === 'FALSE' ? 0 : v.w;
}

function parseInsert(stmt: string): { table: string; cols: string[] | null; rows: RawValue[][] } | null {
  const t = tokenize(stmt);
  let i = 0;
  const kw = (w: string) => t[i] && t[i].k === 'word' && t[i].v.toUpperCase() === w;
  if (!(kw('INSERT') || kw('REPLACE'))) return null;
  i++;
  while (kw('IGNORE') || kw('LOW_PRIORITY') || kw('DELAYED') || kw('HIGH_PRIORITY')) i++;
  if (kw('INTO')) i++;
  let table = t[i++].v;
  if (t[i] && t[i].v === '.') table = t[(i += 2) - 1].v;
  let cols: string[] | null = null;
  if (t[i] && t[i].v === '(') {
    const p = parseParenList(t, i);
    cols = p.items;
    i = p.next;
  }
  if (!(kw('VALUES') || kw('VALUE'))) return null; // INSERT ... SELECT / SET: not data in the dump
  i++;
  const rows: RawValue[][] = [];
  while (i < t.length) {
    if (t[i].v !== '(') break;
    i++;
    const row: RawValue[] = [];
    let binary = false;
    while (i < t.length && t[i].v !== ')') {
      const x = t[i];
      if (x.k === 'punct' && x.v === ',') {
        i++;
        continue;
      }
      if (x.k === 'word' && /^_(binary|utf8mb4|utf8|latin1)$/i.test(x.v)) {
        binary = /^_binary$/i.test(x.v);
        i++;
        continue;
      }
      if (x.k === 'str') row.push(binary ? Buffer.from(x.v, 'latin1') : { s: x.v });
      else if (x.k === 'hex') row.push(x.b ?? Buffer.alloc(0));
      else if (x.k === 'num') row.push({ n: x.v });
      else if (x.k === 'word') row.push(x.v.toUpperCase() === 'NULL' ? null : { w: x.v });
      else if (x.k === 'punct' && x.v === '-' && t[i + 1] && t[i + 1].k === 'num') {
        const v = t[i + 1].v;
        row.push({ n: v.startsWith('-') ? v.slice(1) : `-${v.replace(/^\+/, '')}` });
        i++;
      } else throw new Error(`unexpected '${x.v}' in INSERT for ${table}`);
      binary = false;
      i++;
    }
    i++; // ')'
    rows.push(row);
    if (t[i] && t[i].v === ',') i++;
  }
  return { table, cols, rows };
}

function importMysql(file: string, out: OutputDb, warnings: string[]): void {
  const tables = new Map<string, { def: MyTable; name: string; colNames: string[]; supplied: Set<number>; insert: (r: Cell[]) => void; done: () => number }>();
  const indexSql: string[] = [];
  const exact: string[] = [];
  const stamps: string[] = [];
  let skipped = 0;
  // The dump is read in chunks as bytes (one char per byte), so it may be larger than memory allows for a whole
  // string, and binary column values written without --hex-blob keep their bytes. Text is decoded from UTF-8 per value.
  const fd = fs.openSync(file, 'r');
  const splitter = new SqlSplitter();
  const chunk = Buffer.alloc(4 * 1024 * 1024);
  let first = true;
  const statements = function* (): Generator<string, void, undefined> {
    for (;;) {
      const got = fs.readSync(fd, chunk, 0, chunk.length, null);
      if (got === 0) break;
      let text = chunk.toString('latin1', 0, got);
      if (first && text.startsWith('\xef\xbb\xbf')) text = text.slice(3);
      first = false;
      yield* splitter.push(text);
    }
    yield* splitter.end();
  };
  try {
    for (const stmt of statements()) handle(stmt);
  } finally {
    fs.closeSync(fd);
  }
  function handle(stmt: string): void {
    const head = stmt.slice(0, 30).toUpperCase();
    if (head.startsWith('CREATE TABLE') || head.startsWith('CREATE TEMPORARY TABLE')) {
      const def = parseCreateTable(stmt);
      if (!def) {
        warnings.push(`could not parse: ${utf8Of(stmt.slice(0, 60))}`);
        return;
      }
      if (def.cols.length === 0) return;
      for (const c of def.cols) {
        if (c.type === 'TEXT' && /^(decimal|numeric|dec|fixed|bit)/.test(c.mysql)) exact.push(`${def.name}.${c.name} (${c.mysql})`);
        if (/^timestamp/.test(c.mysql)) stamps.push(`${def.name}.${c.name}`);
      }
      const name = out.uniqueTable(def.name);
      const extra: string[] = [];
      if (def.pk.length) extra.push(`PRIMARY KEY (${def.pk.map(q).join(', ')})`);
      for (const fk of def.fks)
        extra.push(`FOREIGN KEY (${fk.cols.map(q).join(', ')}) REFERENCES ${q(sanitizeIdent(fk.ref, fk.ref))}${fk.refCols.length ? ` (${fk.refCols.map(q).join(', ')})` : ''}`);
      const t = out.table(name, def.cols, extra);
      def.uniques.forEach((u, k) => indexSql.push(`CREATE UNIQUE INDEX ${q(`${name}_uq${k + 1}`)} ON ${q(name)} (${u.map(q).join(', ')})`));
      def.indexes.forEach((u, k) => indexSql.push(`CREATE INDEX ${q(`${name}_ix${k + 1}`)} ON ${q(name)} (${u.map(q).join(', ')})`));
      tables.set(def.name.toLowerCase(), { def, name, colNames: def.cols.map((c) => c.name), supplied: new Set(), ...t });
    } else if (head.startsWith('INSERT') || head.startsWith('REPLACE')) {
      const ins = parseInsert(stmt);
      if (!ins) {
        skipped++;
        return;
      }
      const t = tables.get(ins.table.toLowerCase());
      if (!t) {
        warnings.push(`INSERT into ${ins.table} before its CREATE TABLE was skipped`);
        return;
      }
      const order = ins.cols ? ins.cols.map((c) => t.colNames.findIndex((n) => n.toLowerCase() === c.toLowerCase())) : null;
      if (order && order.some((k) => k < 0)) throw new Error(`INSERT into ${ins.table} names an unknown column`);
      const cols = t.def.cols;
      if (ins.rows.length) (order || cols.map((_, k) => k)).forEach((k) => t.supplied.add(k));
      for (const r of ins.rows) {
        if ((order ? order.length : t.colNames.length) !== r.length) throw new Error(`INSERT into ${ins.table}: ${r.length} values for ${order ? order.length : t.colNames.length} columns`);
        const full: Cell[] = cols.map(() => null);
        if (order) order.forEach((k, j) => (full[k] = myCell(r[j], cols[k], t.def.name)));
        else r.forEach((v, k) => (full[k] = myCell(v, cols[k], t.def.name)));
        t.insert(full);
      }
    } else if (/^(CREATE (DEFINER|OR REPLACE|ALGORITHM|VIEW|TRIGGER|PROCEDURE|FUNCTION|EVENT))/.test(head)) {
      skipped++;
    }
  }
  for (const t of tables.values()) t.done();
  // mysqldump from MySQL 8 leaves generated columns out of its INSERTs (MariaDB writes their values). Compute them
  // in SQLite from their expression where SQLite understands it.
  const computed: string[] = [];
  const empty: string[] = [];
  for (const t of tables.values())
    t.def.cols.forEach((c, k) => {
      if (!c.gen || t.supplied.has(k)) return;
      try {
        out.exec(`UPDATE ${q(t.name)} SET ${q(c.name)} = ${c.gen}`);
        computed.push(`${t.def.name}.${c.name} = ${c.gen}`);
      } catch (e) {
        empty.push(`${t.def.name}.${c.name}`);
      }
    });
  if (computed.length) warnings.push(`generated columns computed in SQLite from their MySQL expression (check that it means the same there): ${computed.join(', ')}`);
  if (empty.length) warnings.push(`generated columns left empty (the dump has no values and SQLite cannot evaluate the MySQL expression): ${empty.join(', ')}`);
  if (tables.size === 0) throw new Error('no CREATE TABLE statements found; is this a MySQL dump?');
  for (const s of indexSql) {
    try {
      out.exec(s);
    } catch (e) {
      warnings.push(`index not created: ${(e as Error).message}`);
    }
  }
  if (skipped) warnings.push(`${skipped} view, routine, trigger or non-data statement(s) skipped`);
  if (exact.length) warnings.push(`kept exactly as text (too many digits for SQLite numbers): ${exact.join(', ')}`);
  if (stamps.length) warnings.push(`TIMESTAMP values are kept as written in the dump, which mysqldump writes in UTC unless run with --skip-tz-utc: ${stamps.join(', ')}`);
}

// ---------------------------------------------------------------- entry point

export async function importToSqlite(src: string, dest: string, opts: ImportOptions = {}): Promise<ImportResult> {
  if (!fs.existsSync(src) || !fs.statSync(src).isFile()) throw new Error(`no such file: ${path.basename(src)}`);
  if (fs.statSync(src).size > MAX_SOURCE) throw new Error('source larger than 1 GiB');
  if (path.resolve(src) === path.resolve(dest)) throw new Error('output must differ from the source');
  const format = opts.format ?? detectFormat(src);
  const out = new OutputDb(dest);
  const warnings: string[] = [];
  try {
    if (format === 'csv') importCsv(src, out, opts, warnings);
    else if (format === 'json') importJson(src, out, opts, warnings);
    else if (format === 'xlsx') await importXlsx(src, out, opts, warnings);
    else if (format === 'mysql') importMysql(src, out, warnings);
    else throw new Error(`unknown format ${format}`);
    return out.finish(format, warnings);
  } catch (e) {
    out.abort();
    throw e;
  }
}
