/** Source importers (FR-017, FR-023..026), version comparison (FR-037) and report documents. */
import * as assert from 'assert';
import * as fs from 'fs';
import * as path from 'path';
import * as zlib from 'zlib';
import Database = require('better-sqlite3-multiple-ciphers');
import { compareSqlite } from '../src/data/compare';
import { CsvParser, importToSqlite, readZipDirectory, readZipEntry, splitSqlStatements, SqlSplitter } from '../src/data/importers';
import { inspectSqlite } from '../src/data/sqlite-tools';
import { formatMoney, invoicePdf, reportPdf, reportXlsx } from '../src/reports/documents';
import { writeXlsx } from '../src/reports/xlsx';
import { zip } from '../src/reports/zip';
import { test, tmpdir } from './harness';

function rows(file: string, sql: string): any[] {
  const db = new Database(file, { readonly: true });
  try {
    return db.prepare(sql).all();
  } finally {
    db.close();
  }
}

test('CSV: quotes, embedded newlines, BOM, delimiter detection, types, chunk boundaries', async () => {
  const dir = tmpdir();
  const csv = '﻿id;name;price;code;note\r\n1;"Maize; white";12.5;007;"said ""hi""\nthen left"\r\n2;Beans;3;010;\r\n3;"";-4e2;x;plain\r\n';
  fs.writeFileSync(path.join(dir, 'Crop Prices 2026.csv'), csv);
  const res = await importToSqlite(path.join(dir, 'Crop Prices 2026.csv'), path.join(dir, 'out.sqlite'));
  assert.strictEqual(res.tables[0].name, 'Crop_Prices_2026');
  assert.deepStrictEqual(res.tables[0].columns.map((c) => c.type), ['INTEGER', 'TEXT', 'REAL', 'TEXT', 'TEXT']);
  const r = rows(res.output, 'SELECT * FROM Crop_Prices_2026 ORDER BY id');
  assert.deepStrictEqual(r[0], { id: 1, name: 'Maize; white', price: 12.5, code: '007', note: 'said "hi"\nthen left' });
  assert.deepStrictEqual(r[1], { id: 2, name: 'Beans', price: 3, code: '010', note: null });
  assert.strictEqual(r[2].price, -400);
  assert.strictEqual(r[2].name, null);
  assert.ok(res.warnings.includes('delimiter: ;'));

  // The streaming parser gives the same rows however the input is split.
  const text = csv.slice(1);
  const whole = new CsvParser(';');
  whole.push(text);
  whole.end();
  for (const step of [1, 2, 3, 7]) {
    const p = new CsvParser(';');
    for (let i = 0; i < text.length; i += step) p.push(text.slice(i, i + step));
    p.end();
    assert.deepStrictEqual(p.rows, whole.rows, `chunk size ${step}`);
  }
  const bad = new CsvParser(',');
  bad.push('a,"unterminated');
  assert.throws(() => bad.end(), /quoted field/);
  // Output is refused if it exists; nothing is left behind on failure.
  await assert.rejects(importToSqlite(path.join(dir, 'Crop Prices 2026.csv'), res.output), /output exists/);
  fs.writeFileSync(path.join(dir, 'bad.csv'), 'a,b\n1,"x');
  await assert.rejects(importToSqlite(path.join(dir, 'bad.csv'), path.join(dir, 'bad.sqlite')));
  assert.deepStrictEqual(fs.readdirSync(dir).filter((n) => n.includes('partial') || n.startsWith('bad.sqlite')), []);
});

test('JSON: array, object of arrays, NDJSON; nested values kept as JSON text', async () => {
  const dir = tmpdir();
  fs.writeFileSync(path.join(dir, 'regions.json'), JSON.stringify([{ id: 1, name: 'Nairobi', active: true, tags: ['a'] }, { id: 2, name: 'Mombasa', area: 212.5 }]));
  const a = await importToSqlite(path.join(dir, 'regions.json'), path.join(dir, 'a.sqlite'));
  assert.deepStrictEqual(rows(a.output, 'SELECT * FROM regions ORDER BY id'), [
    { id: 1, name: 'Nairobi', active: 1, tags: '["a"]', area: null },
    { id: 2, name: 'Mombasa', active: null, tags: null, area: 212.5 },
  ]);
  fs.writeFileSync(path.join(dir, 'multi.json'), JSON.stringify({ crops: [{ n: 'maize' }], farms: [{ n: 1 }, { n: 2 }], meta: 'x' }));
  const b = await importToSqlite(path.join(dir, 'multi.json'), path.join(dir, 'b.sqlite'));
  assert.deepStrictEqual(b.tables.map((t) => [t.name, t.rows]), [['crops', 1], ['farms', 2]]);
  fs.writeFileSync(path.join(dir, 'events.ndjson'), '{"t":1}\n\n{"t":2,"x":"y"}\n');
  const c = await importToSqlite(path.join(dir, 'events.ndjson'), path.join(dir, 'c.sqlite'));
  assert.strictEqual(c.tables[0].rows, 2);
});

test('Excel: sheets, shared strings, dates, numbers and booleans; zip expansion is bounded', async () => {
  const dir = tmpdir();
  const book = writeXlsx([
    {
      name: 'Prices',
      columns: [
        { key: 'crop', header: 'Crop name' },
        { key: 'price', header: 'Price', format: 'decimal' },
        { key: 'day', header: 'Market day' },
        { key: 'organic', header: 'Organic' },
      ],
      rows: [
        { crop: 'Maize & <beans>', price: 12.75, day: { date: '2026-03-01' }, organic: true },
        { crop: 'Kahawa ☕', price: 3, day: { date: '2026-03-02' }, organic: false },
      ],
    },
    { name: 'Regions', columns: [{ key: 'r', header: 'Region' }], rows: [{ r: 'Rift Valley' }] },
  ]);
  fs.writeFileSync(path.join(dir, 'market.xlsx'), book);
  const res = await importToSqlite(path.join(dir, 'market.xlsx'), path.join(dir, 'm.sqlite'));
  assert.deepStrictEqual(res.tables.map((t) => [t.name, t.rows]), [['Prices', 2], ['Regions', 1]]);
  assert.deepStrictEqual(rows(res.output, 'SELECT * FROM Prices'), [
    { Crop_name: 'Maize & <beans>', Price: 12.75, Market_day: '2026-03-01', Organic: 1 },
    { Crop_name: 'Kahawa ☕', Price: 3, Market_day: '2026-03-02', Organic: 0 },
  ]);

  // An entry that expands past its budget is refused (zip-bomb guard).
  const bomb = path.join(dir, 'bomb.zip');
  fs.writeFileSync(bomb, zip([{ name: 'x', data: Buffer.alloc(200_000) }]));
  const z = readZipDirectory(bomb);
  try {
    await assert.rejects(readZipEntry(z, 'x', { left: 10_000 }), /limit/);
    assert.strictEqual((await readZipEntry(z, 'x', { left: 1_000_000 }))!.length, 200_000);
  } finally {
    fs.closeSync(z.fd);
  }
  fs.writeFileSync(path.join(dir, 'notzip.xlsx'), 'hello');
  await assert.rejects(importToSqlite(path.join(dir, 'notzip.xlsx'), path.join(dir, 'n.sqlite')), /not a zip/);
});

const DUMP = `-- MySQL dump 10.13  Distrib 8.0.36
/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET NAMES utf8mb4 */;
DROP TABLE IF EXISTS \`regions\`;
CREATE TABLE \`regions\` (
  \`id\` int NOT NULL AUTO_INCREMENT,
  \`country\` char(2) NOT NULL DEFAULT 'KE',
  \`name\` varchar(100) COLLATE utf8mb4_unicode_ci DEFAULT NULL COMMENT 'display; name',
  PRIMARY KEY (\`id\`),
  UNIQUE KEY \`uq_name\` (\`country\`,\`name\`(50))
) ENGINE=InnoDB AUTO_INCREMENT=3 DEFAULT CHARSET=utf8mb4;
CREATE TABLE \`crops\` (
  \`id\` bigint unsigned NOT NULL,
  \`region_id\` int DEFAULT NULL,
  \`name\` text,
  \`yield\` decimal(10,2) DEFAULT NULL,
  \`photo\` blob,
  \`updated\` datetime DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (\`id\`),
  KEY \`idx_region\` (\`region_id\`),
  CONSTRAINT \`fk_region\` FOREIGN KEY (\`region_id\`) REFERENCES \`regions\` (\`id\`) ON DELETE SET NULL
) ENGINE=InnoDB;
LOCK TABLES \`regions\` WRITE;
INSERT INTO \`regions\` VALUES (1,'KE','Rift Valley'),(2,'TZ','Arusha; North');
UNLOCK TABLES;
INSERT INTO \`crops\` (\`id\`,\`region_id\`,\`name\`,\`yield\`,\`photo\`,\`updated\`) VALUES (10,1,'Maize \\'white\\'\\nline2',2.50,0x89504E47,'2026-01-02 03:04:05'),(11,NULL,'It''s -- not a comment',-1.25,NULL,NULL),(12,2,'back\\\\slash',0,_binary 'ab',NULL);
DELIMITER ;;
CREATE PROCEDURE p() BEGIN SELECT 1; SELECT 2; END ;;
DELIMITER ;
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
`;

test('MySQL dump: schema, keys, foreign keys, escapes, hex and binary values, DELIMITER blocks', async () => {
  const dir = tmpdir();
  assert.strictEqual(splitSqlStatements(DUMP).filter((s) => /^CREATE PROCEDURE/.test(s)).length, 1);
  fs.writeFileSync(path.join(dir, 'agri.sql'), DUMP);
  const res = await importToSqlite(path.join(dir, 'agri.sql'), path.join(dir, 'agri.sqlite'));
  assert.deepStrictEqual(res.tables.map((t) => [t.name, t.rows]), [['regions', 2], ['crops', 3]]);
  const ins = inspectSqlite(res.output);
  const crops = ins.tables.find((t) => t.name === 'crops')!;
  assert.deepStrictEqual(crops.foreignKeys, [{ column: 'region_id', refTable: 'regions', refColumn: 'id' }]);
  assert.deepStrictEqual(crops.columns.map((c) => c.type), ['INTEGER', 'INTEGER', 'TEXT', 'NUMERIC', 'BLOB', 'TEXT']);
  assert.ok(ins.tables.find((t) => t.name === 'regions')!.indexes.some((i) => i.unique && i.columns.join() === 'country,name'));
  assert.deepStrictEqual(ins.integrity, ['ok']);
  const r = rows(res.output, 'SELECT * FROM crops ORDER BY id');
  assert.strictEqual(r[0].name, "Maize 'white'\nline2");
  assert.ok(Buffer.from(r[0].photo).equals(Buffer.from('89504E47', 'hex')));
  assert.strictEqual(r[1].name, "It's -- not a comment");
  assert.strictEqual(r[1].yield, -1.25);
  assert.strictEqual(r[2].name, 'back\\slash');
  assert.ok(Buffer.from(r[2].photo).equals(Buffer.from('ab')));
  assert.strictEqual(rows(res.output, "SELECT name FROM regions WHERE id = 2")[0].name, 'Arusha; North');
  assert.ok(res.warnings.some((w) => /skipped/.test(w)));
});

test('MySQL dump: exact decimals, raw binary and BIT bytes, BIT(64), streaming across chunks, and integers SQLite cannot hold', async () => {
  const dir = tmpdir();
  // Raw bytes as mysqldump writes them without --hex-blob: a BLOB with bytes that are not UTF-8, a BIT(5) as one byte.
  const head = Buffer.from(`CREATE TABLE \`t\` (\`id\` int NOT NULL, \`money\` decimal(38,10), \`small\` decimal(5,2), \`b\` blob, \`flags\` bit(5), \`wide\` bit(64), \`ts\` timestamp NULL, \`txt\` text, PRIMARY KEY (\`id\`));\nINSERT INTO \`t\` VALUES (1,12345678901234567890.1234567890,-1.25,'`, 'latin1');
  const tail = Buffer.from(`','\x15',b'1111111111111111111111111111111111111111111111111111111111111111','2026-01-02 03:04:05','gr\xc3\xb6\xc3\x9fe \xf0\x9f\x8c\xb1'),(2,-0.0000000001,0,NULL,'\\0',0xFFFFFFFFFFFFFFFE,NULL,'a\\\\b');\n`, 'latin1');
  const blob = Buffer.from([0x00, 0xff, 0x80, 0xc3, 0x28, 0x0a, 0x0d]);
  const escaped = Buffer.from([0x5c, 0x30, 0xff, 0x80, 0xc3, 0x28, 0x5c, 0x6e, 0x5c, 0x72]); // \0 ff 80 c3 28 \n \r
  fs.writeFileSync(path.join(dir, 'raw.sql'), Buffer.concat([head, escaped, tail]));
  const res = await importToSqlite(path.join(dir, 'raw.sql'), path.join(dir, 'raw.sqlite'));
  const db = new Database(res.output, { readonly: true });
  db.defaultSafeIntegers(true);
  const r = db.prepare('SELECT * FROM t ORDER BY id').all();
  db.close();
  assert.strictEqual(r[0].money, '12345678901234567890.1234567890');
  assert.strictEqual(r[1].money, '-0.0000000001');
  assert.strictEqual(Number(r[0].small), -1.25);
  assert.ok(Buffer.from(r[0].b).equals(blob));
  assert.strictEqual(String(r[0].flags), '21');
  assert.strictEqual(String(r[1].flags), '0');
  assert.strictEqual(r[0].wide, '18446744073709551615'); // BIT(64): exact, as decimal text
  assert.strictEqual(r[1].wide, '18446744073709551614');
  assert.strictEqual(r[0].txt, 'größe 🌱');
  assert.strictEqual(r[1].txt, 'a\\b');
  assert.ok(res.warnings.some((w) => /exactly as text.*t\.money/.test(w)), res.warnings.join('; '));
  assert.ok(res.warnings.some((w) => /TIMESTAMP.*t\.ts/.test(w)), res.warnings.join('; '));

  // Splitting in pieces of any size gives the same statements as splitting the whole text.
  const sql = fs.readFileSync(path.join(dir, 'raw.sql'), 'latin1') + "DELIMITER ;;\nCREATE PROCEDURE p() BEGIN SELECT ';'; END ;;\nDELIMITER ;\nINSERT INTO `t` VALUES (3,1,1,NULL,NULL,NULL,NULL,'x''y');\n";
  const whole = splitSqlStatements(sql);
  for (const size of [1, 2, 3, 7, 64, 65, 1000]) {
    const s = new SqlSplitter();
    const got: string[] = [];
    for (let i = 0; i < sql.length; i += size) got.push(...s.push(sql.slice(i, i + size)));
    got.push(...s.end());
    assert.deepStrictEqual(got, whole, `pieces of ${size}`);
  }
  assert.strictEqual(whole.length, 4);

  // BIGINT UNSIGNED above SQLite's range is refused by name, not stored as a rounded float.
  fs.writeFileSync(path.join(dir, 'big.sql'), 'CREATE TABLE `c` (`id` bigint unsigned NOT NULL, PRIMARY KEY (`id`));\nINSERT INTO `c` VALUES (1),(18446744073709551615);\n');
  await assert.rejects(importToSqlite(path.join(dir, 'big.sql'), path.join(dir, 'big.sqlite')), /c\.id \(bigint unsigned\) holds 18446744073709551615.*DECIMAL\(20,0\)/);
  assert.ok(!fs.existsSync(path.join(dir, 'big.sqlite')));
  assert.deepStrictEqual(fs.readdirSync(dir).filter((f) => f.endsWith('.partial')), []);
});

test('Version comparison: tables, columns, added/removed/changed rows by key and by content', () => {
  const dir = tmpdir();
  const mk = (file: string, sql: string) => {
    const db = new Database(file);
    db.exec(sql);
    db.close();
  };
  const a = path.join(dir, 'v1.sqlite');
  const b = path.join(dir, 'v2.sqlite');
  mk(a, `CREATE TABLE crops (id INTEGER PRIMARY KEY, name TEXT, yield REAL);
         INSERT INTO crops VALUES (1,'maize',2.5),(2,'beans',1.0),(3,'rice',3.0),(10,'z',1);
         CREATE TABLE notes (txt TEXT); INSERT INTO notes VALUES ('a'),('a'),('b');
         CREATE TABLE old (x INTEGER);`);
  mk(b, `CREATE TABLE crops (id INTEGER PRIMARY KEY, name TEXT, yield REAL, season TEXT);
         INSERT INTO crops VALUES (1,'maize',2.5,'long'),(2,'beans',1.5,NULL),(4,'sorghum',0.9,NULL),(10,'z',1,NULL);
         CREATE TABLE notes (txt TEXT); INSERT INTO notes VALUES ('a'),('b'),('c');
         CREATE TABLE fresh (y INTEGER);`);
  const res = compareSqlite(a, b);
  assert.deepStrictEqual(res.tablesAdded, ['fresh']);
  assert.deepStrictEqual(res.tablesRemoved, ['old']);
  const crops = res.tables.find((t) => t.table === 'crops')!;
  assert.deepStrictEqual([crops.added, crops.removed, crops.changed, crops.unchanged], [1, 1, 1, 2]);
  assert.deepStrictEqual(crops.columnsAdded, ['season']);
  assert.deepStrictEqual(crops.samples, { added: [[4]], removed: [[3]], changed: [[2]] });
  const notes = res.tables.find((t) => t.table === 'notes')!;
  assert.deepStrictEqual([notes.added, notes.removed, notes.unchanged], [1, 1, 2]);
  assert.strictEqual(res.identical, false);
  assert.strictEqual(compareSqlite(a, a).identical, true);
});

test('Documents: invoice PDF is well-formed, report PDF/XLSX carry money in the right units', () => {
  assert.strictEqual(formatMoney(5220000, 'KES', 2), 'KES 52,200.00');
  assert.strictEqual(formatMoney(-5, 'USD', 2), '-USD 0.05');
  assert.strictEqual(formatMoney(1500, 'UGX', 0), 'UGX 1,500');
  const pdf = invoicePdf(
    {
      number: 'INV-2026-000001', issued_at: '2026-12-16T10:00:00Z', currency: 'KES',
      snapshot: {
        order: 'SO-2026-000001', customer: { code: 'CUST-1', name: 'Kilimo (Farmers) Co-op — Nyeri', taxId: 'P051' },
        lines: Array.from({ length: 60 }, (_, i) => ({ description: `Line ${i} € 中`, quantity: 1, unitPriceMinor: 100, discountMinor: 0, taxRateBp: 1600, taxMinor: 16, totalMinor: 116 })),
        subtotalMinor: 6000, discountMinor: 0, taxMinor: 960, totalMinor: 6960,
      },
      payments: [{ receipt_number: 'RCT-1', amount_minor: 1000, method: 'mobile-money', received_at: '2026-12-16T11:00:00Z', reference: 'MPESA' }],
      refundedMinor: 0,
    },
    { name: 'ACME Data', address: 'Nairobi' },
    () => 2,
  );
  const text = pdf.toString('latin1');
  assert.ok(text.startsWith('%PDF-1.4'));
  assert.ok(text.trimEnd().endsWith('%%EOF'));
  const pages = /\/Type \/Pages \/Kids \[[^\]]*\] \/Count (\d+)/.exec(text);
  assert.ok(pages && Number(pages[1]) >= 2, 'long invoices continue on a second page');
  // Every xref offset points at its object.
  const xref = text.slice(text.lastIndexOf('xref'));
  const offsets = xref.split('\n').slice(3).filter((l) => / n $/.test(l)).map((l) => parseInt(l.slice(0, 10), 10));
  offsets.forEach((o, i) => assert.ok(text.startsWith(`${i + 1} 0 obj`, o), `object ${i + 1}`));
  const startxref = parseInt(/startxref\n(\d+)/.exec(text)![1], 10);
  assert.ok(text.startsWith('xref', startxref));
  // The content streams decompress and contain the escaped customer name.
  const streams = [...text.matchAll(/stream\n([\s\S]*?)\nendstream/g)].map((m) => zlib.inflateSync(Buffer.from(m[1], 'latin1')).toString('latin1'));
  assert.ok(streams.some((s) => s.includes('Kilimo \\(Farmers\\) Co-op \\227')), 'parentheses escaped, em dash as WinAnsi octal');
  assert.ok(streams.some((s) => s.includes('KES 69.60')));

  const rowsIn = [{ period: '2026-12', product: 'agri', currency: 'KES', units: 2, net_minor: 9000000, tax_minor: 1440000, total_minor: 10440000 }];
  assert.ok(reportPdf('Sales', 'test', rowsIn, { name: 'ACME' }, () => 2).toString('latin1').startsWith('%PDF'));
});

test('Documents: report XLSX opens with the importer and keeps amounts as numbers', async () => {
  const dir = tmpdir();
  const x = reportXlsx('Outstanding', [{ invoice: 'INV-1', currency: 'KES', total_minor: 5220000, issued_at: '2026-12-01T09:00:00.000Z', not_after: 1798761600 }], (c) => (c === 'KES' ? 2 : 0));
  fs.writeFileSync(path.join(dir, 'r.xlsx'), x);
  const res = await importToSqlite(path.join(dir, 'r.xlsx'), path.join(dir, 'r.sqlite'));
  assert.deepStrictEqual(rows(res.output, 'SELECT * FROM Outstanding'), [
    { Invoice: 'INV-1', Currency: 'KES', Total_amount: 52200, Issued_at: '2026-12-01 09:00:00', Not_after: '2027-01-01' },
  ]);
});
