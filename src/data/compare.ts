/**
 * Database version comparison (FR-037): what changed between two SQLite
 * databases, typically last year's product and this year's source.
 *
 * Schema: tables and columns added, removed or retyped.
 * Data: for tables with the same primary key in both versions, rows added,
 * removed and changed, found in one ordered pass over both (constant memory).
 * Tables without a primary key are compared as multisets of row hashes.
 * Both files are opened read-only.
 */
import * as crypto from 'crypto';
import { Db } from '../mgmt/db';
import { openSourceReadOnly, q } from './sqlite-tools';

export interface TableDiff {
  table: string;
  rowsA: number;
  rowsB: number;
  columnsAdded: string[];
  columnsRemoved: string[];
  columnsRetyped: { column: string; from: string; to: string }[];
  key: string[] | null; // primary key used to match rows
  added: number;
  removed: number;
  changed: number;
  unchanged: number;
  samples: { added: unknown[][]; removed: unknown[][]; changed: unknown[][] }; // primary key values
  note?: string;
}

export interface CompareResult {
  a: string;
  b: string;
  tablesAdded: string[];
  tablesRemoved: string[];
  tables: TableDiff[];
  identical: boolean;
}

const SAMPLE = 20;
const MAX_UNKEYED_ROWS = 2_000_000;

function tables(db: Db): string[] {
  return (db.prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`).all() as { name: string }[]).map((r) => r.name);
}

function columns(db: Db, t: string): { name: string; type: string; pk: number }[] {
  return (db.prepare(`PRAGMA table_info(${q(t)})`).all() as any[]).map((c) => ({ name: c.name, type: String(c.type || '').toUpperCase(), pk: c.pk }));
}

/** SQLite's ordering for values under the BINARY collation: NULL < numbers < text < blob. */
function cmpValue(a: unknown, b: unknown): number {
  const rank = (v: unknown) => (v === null || v === undefined ? 0 : typeof v === 'number' || typeof v === 'bigint' ? 1 : typeof v === 'string' ? 2 : 3);
  const ra = rank(a);
  const rb = rank(b);
  if (ra !== rb) return ra - rb;
  if (ra === 0) return 0;
  if (ra === 1) return (a as number) < (b as number) ? -1 : (a as number) > (b as number) ? 1 : 0;
  if (ra === 2) return Buffer.compare(Buffer.from(a as string, 'utf8'), Buffer.from(b as string, 'utf8'));
  return Buffer.compare(a as Buffer, b as Buffer);
}

function cmpKey(a: unknown[], b: unknown[]): number {
  for (let i = 0; i < a.length; i++) {
    const c = cmpValue(a[i], b[i]);
    if (c !== 0) return c;
  }
  return 0;
}

function sameValue(a: unknown, b: unknown): boolean {
  if (Buffer.isBuffer(a) && Buffer.isBuffer(b)) return a.equals(b);
  return a === b || (a === null && b === undefined) || (a === undefined && b === null);
}

function rowHash(row: unknown[]): string {
  const h = crypto.createHash('sha256');
  for (const v of row) {
    if (v === null || v === undefined) h.update('n;');
    else if (Buffer.isBuffer(v)) h.update(`b${v.length}:`).update(v);
    else {
      const s = String(v);
      h.update(`${typeof v === 'number' ? 'i' : 's'}${Buffer.byteLength(s)}:${s}`);
    }
  }
  return h.digest('hex');
}

function diffTable(da: Db, db: Db, t: string): TableDiff {
  const ca = columns(da, t);
  const cb = columns(db, t);
  const byName = (cs: typeof ca) => new Map(cs.map((c) => [c.name.toLowerCase(), c]));
  const ma = byName(ca);
  const mb = byName(cb);
  const common = ca.filter((c) => mb.has(c.name.toLowerCase())).map((c) => c.name);
  const d: TableDiff = {
    table: t,
    rowsA: (da.prepare(`SELECT count(*) AS n FROM ${q(t)}`).get() as { n: number }).n,
    rowsB: (db.prepare(`SELECT count(*) AS n FROM ${q(t)}`).get() as { n: number }).n,
    columnsAdded: cb.filter((c) => !ma.has(c.name.toLowerCase())).map((c) => c.name),
    columnsRemoved: ca.filter((c) => !mb.has(c.name.toLowerCase())).map((c) => c.name),
    columnsRetyped: ca
      .filter((c) => mb.has(c.name.toLowerCase()) && (mb.get(c.name.toLowerCase()) as { type: string }).type !== c.type)
      .map((c) => ({ column: c.name, from: c.type, to: (mb.get(c.name.toLowerCase()) as { type: string }).type })),
    key: null,
    added: 0,
    removed: 0,
    changed: 0,
    unchanged: 0,
    samples: { added: [], removed: [], changed: [] },
  };
  const pkA = ca.filter((c) => c.pk > 0).sort((x, y) => x.pk - y.pk).map((c) => c.name.toLowerCase());
  const pkB = cb.filter((c) => c.pk > 0).sort((x, y) => x.pk - y.pk).map((c) => c.name.toLowerCase());
  const colList = common.map(q).join(', ');
  if (common.length === 0) {
    d.note = 'no columns in common';
    return d;
  }

  if (pkA.length > 0 && pkA.join(',') === pkB.join(',')) {
    const key = pkA.map((k) => (ma.get(k) as { name: string }).name);
    d.key = key;
    const keyIdx = key.map((k) => common.findIndex((c) => c.toLowerCase() === k.toLowerCase()));
    const order = key.map((k) => `${q(k)} COLLATE BINARY`).join(', ');
    const ia = da.prepare(`SELECT ${colList} FROM ${q(t)} ORDER BY ${order}`).raw(true).iterate() as IterableIterator<unknown[]>;
    const ib = db.prepare(`SELECT ${colList} FROM ${q(t)} ORDER BY ${order}`).raw(true).iterate() as IterableIterator<unknown[]>;
    let ra = ia.next();
    let rb = ib.next();
    const keyOf = (r: unknown[]) => keyIdx.map((k) => r[k]);
    const sample = (list: unknown[][], r: unknown[]) => {
      if (list.length < SAMPLE) list.push(keyOf(r));
    };
    while (!ra.done || !rb.done) {
      if (rb.done || (!ra.done && cmpKey(keyOf(ra.value), keyOf(rb.value)) < 0)) {
        d.removed++;
        sample(d.samples.removed, ra.value);
        ra = ia.next();
      } else if (ra.done || cmpKey(keyOf(ra.value), keyOf(rb.value)) > 0) {
        d.added++;
        sample(d.samples.added, rb.value);
        rb = ib.next();
      } else {
        const x = ra.value;
        const y = rb.value;
        if (x.every((v, i) => sameValue(v, y[i]))) d.unchanged++;
        else {
          d.changed++;
          sample(d.samples.changed, x);
        }
        ra = ia.next();
        rb = ib.next();
      }
    }
    if (d.columnsAdded.length || d.columnsRemoved.length) d.note = 'rows compared on the columns both versions share';
    return d;
  }

  // No shared primary key: compare as multisets of row hashes.
  if (d.rowsA > MAX_UNKEYED_ROWS || d.rowsB > MAX_UNKEYED_ROWS) {
    d.note = 'table has no shared primary key and is too large for row matching; only counts compared';
    return d;
  }
  const counts = new Map<string, number>();
  for (const r of da.prepare(`SELECT ${colList} FROM ${q(t)}`).raw(true).iterate() as IterableIterator<unknown[]>) {
    const h = rowHash(r);
    counts.set(h, (counts.get(h) ?? 0) + 1);
  }
  for (const r of db.prepare(`SELECT ${colList} FROM ${q(t)}`).raw(true).iterate() as IterableIterator<unknown[]>) {
    const h = rowHash(r);
    const c = counts.get(h) ?? 0;
    if (c > 0) {
      d.unchanged++;
      counts.set(h, c - 1);
    } else d.added++;
  }
  for (const c of counts.values()) d.removed += c;
  d.note = 'no shared primary key: rows matched by content, so an edited row counts as one removed and one added';
  return d;
}

export function compareSqlite(fileA: string, fileB: string): CompareResult {
  const da = openSourceReadOnly(fileA);
  try {
    const db = openSourceReadOnly(fileB);
    try {
      const ta = tables(da);
      const tb = tables(db);
      const lb = new Set(tb.map((t) => t.toLowerCase()));
      const la = new Set(ta.map((t) => t.toLowerCase()));
      const res: CompareResult = {
        a: fileA,
        b: fileB,
        tablesAdded: tb.filter((t) => !la.has(t.toLowerCase())),
        tablesRemoved: ta.filter((t) => !lb.has(t.toLowerCase())),
        tables: ta.filter((t) => lb.has(t.toLowerCase())).map((t) => diffTable(da, db, t)),
        identical: false,
      };
      res.identical =
        res.tablesAdded.length === 0 &&
        res.tablesRemoved.length === 0 &&
        res.tables.every((t) => !t.added && !t.removed && !t.changed && !t.columnsAdded.length && !t.columnsRemoved.length && !t.columnsRetyped.length);
      return res;
    } finally {
      db.close();
    }
  } finally {
    da.close();
  }
}
