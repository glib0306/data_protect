/**
 * Minimal PDF 1.4 writer for invoices, receipts and printable reports
 * (FR-154, FR-226..237). Uses the standard Helvetica fonts (no embedding),
 * WinAnsi encoding, A4 pages, Flate-compressed content streams.
 * Characters outside Windows-1252 are printed as '?'.
 */
import * as zlib from 'zlib';

// Helvetica and Helvetica-Bold advance widths (1/1000 em) for ASCII 32..126, from the Adobe AFM files.
const W_REG = [
  278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
  1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
  333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];
const W_BOLD = [
  278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611,
  975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556,
  333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
];

const WIN1252_EXTRA: Record<number, number> = {
  0x20ac: 0x80, 0x201a: 0x82, 0x0192: 0x83, 0x201e: 0x84, 0x2026: 0x85, 0x2020: 0x86, 0x2021: 0x87, 0x02c6: 0x88, 0x2030: 0x89, 0x0160: 0x8a, 0x2039: 0x8b,
  0x0152: 0x8c, 0x017d: 0x8e, 0x2018: 0x91, 0x2019: 0x92, 0x201c: 0x93, 0x201d: 0x94, 0x2022: 0x95, 0x2013: 0x96, 0x2014: 0x97, 0x02dc: 0x98, 0x2122: 0x99,
  0x0161: 0x9a, 0x203a: 0x9b, 0x0153: 0x9c, 0x017e: 0x9e, 0x0178: 0x9f, 0x2192: 0x3e, 0x2212: 0x2d,
};

function toWinAnsi(s: string): number[] {
  const out: number[] = [];
  for (const ch of s) {
    const cp = ch.codePointAt(0) as number;
    if (cp === 0x09) out.push(0x20);
    else if (cp >= 0x20 && cp < 0x7f) out.push(cp);
    else if (cp >= 0xa0 && cp <= 0xff) out.push(cp);
    else if (WIN1252_EXTRA[cp] !== undefined) out.push(WIN1252_EXTRA[cp]);
    else if (cp >= 0x20) out.push(0x3f); // '?'
  }
  return out;
}

export function textWidth(s: string, size: number, bold = false): number {
  const w = bold ? W_BOLD : W_REG;
  let total = 0;
  for (const c of toWinAnsi(s)) total += c >= 32 && c <= 126 ? w[c - 32] : 556;
  return (total * size) / 1000;
}

function pdfString(s: string): string {
  let out = '(';
  for (const c of toWinAnsi(s)) {
    if (c === 0x28 || c === 0x29 || c === 0x5c) out += `\\${String.fromCharCode(c)}`;
    else if (c < 0x20 || c > 0x7e) out += `\\${c.toString(8).padStart(3, '0')}`;
    else out += String.fromCharCode(c);
  }
  return `${out})`;
}

export interface PdfColumn {
  header: string;
  width: number; // points
  align?: 'left' | 'right';
}

const A4 = { w: 595.28, h: 841.89 };
const MARGIN = 48;

/** A simple flowing document: headings, paragraphs, key/value blocks and tables with page breaks. */
export class PdfDoc {
  private pages: string[][] = [];
  private y = 0;
  private readonly footer: string;

  constructor(private readonly title: string, footer?: string) {
    this.footer = footer ?? title;
    this.newPage();
  }

  private get ops(): string[] {
    return this.pages[this.pages.length - 1];
  }

  private newPage(): void {
    this.pages.push([]);
    this.y = A4.h - MARGIN;
  }

  private ensure(height: number): void {
    if (this.y - height < MARGIN + 24) this.newPage();
  }

  text(x: number, y: number, s: string, size = 10, bold = false, color?: [number, number, number]): void {
    const c = color ? `${color.map((v) => v.toFixed(3)).join(' ')} rg ` : '';
    this.ops.push(`BT ${c}/${bold ? 'F2' : 'F1'} ${size} Tf ${x.toFixed(2)} ${y.toFixed(2)} Td ${pdfString(s)} Tj ET${color ? ' 0 0 0 rg' : ''}`);
  }

  line(x1: number, y1: number, x2: number, y2: number, width = 0.5, gray = 0.6): void {
    this.ops.push(`q ${gray} G ${width} w ${x1.toFixed(2)} ${y1.toFixed(2)} m ${x2.toFixed(2)} ${y2.toFixed(2)} l S Q`);
  }

  rect(x: number, y: number, w: number, h: number, gray: number): void {
    this.ops.push(`q ${gray} g ${x.toFixed(2)} ${y.toFixed(2)} ${w.toFixed(2)} ${h.toFixed(2)} re f Q`);
  }

  /** Cut text to fit a width, adding an ellipsis. */
  fit(s: string, width: number, size: number, bold = false): string {
    if (textWidth(s, size, bold) <= width) return s;
    let t = s;
    while (t.length > 0 && textWidth(`${t}…`, size, bold) > width) t = t.slice(0, -1);
    return `${t}…`;
  }

  wrap(s: string, width: number, size: number, bold = false): string[] {
    const lines: string[] = [];
    for (const para of s.split(/\r?\n/)) {
      let cur = '';
      for (const word of para.split(/\s+/)) {
        const next = cur ? `${cur} ${word}` : word;
        if (textWidth(next, size, bold) <= width || !cur) cur = next;
        else {
          lines.push(cur);
          cur = word;
        }
      }
      lines.push(this.fit(cur, width, size, bold));
    }
    return lines;
  }

  heading(s: string, size = 16): void {
    this.ensure(size + 10);
    this.y -= size;
    this.text(MARGIN, this.y, this.fit(s, A4.w - 2 * MARGIN, size, true), size, true);
    this.y -= 10;
  }

  paragraph(s: string, size = 10, bold = false): void {
    for (const l of this.wrap(s, A4.w - 2 * MARGIN, size, bold)) {
      this.ensure(size + 4);
      this.y -= size + 3;
      this.text(MARGIN, this.y, l, size, bold);
    }
    this.y -= 4;
  }

  space(h = 10): void {
    this.y -= h;
  }

  /** Two columns of label/value pairs side by side. */
  keyValues(left: [string, string][], right: [string, string][] = [], size = 9.5): void {
    const rows = Math.max(left.length, right.length);
    const colW = (A4.w - 2 * MARGIN) / 2;
    for (let i = 0; i < rows; i++) {
      this.ensure(size + 5);
      this.y -= size + 4;
      for (const [k, pair] of [left[i], right[i]].entries()) {
        if (!pair) continue;
        const x = MARGIN + k * colW;
        this.text(x, this.y, this.fit(pair[0], 95, size, true), size, true, [0.35, 0.35, 0.4]);
        this.text(x + 100, this.y, this.fit(pair[1], colW - 108, size), size);
      }
    }
    this.y -= 6;
  }

  table(columns: PdfColumn[], rows: string[][], opts: { size?: number; boldLast?: boolean; header?: boolean } = {}): void {
    const size = opts.size ?? 9;
    const rowH = size + 7;
    const total = columns.reduce((s, c) => s + c.width, 0);
    const scale = Math.min(1, (A4.w - 2 * MARGIN) / total);
    const cols = columns.map((c) => ({ ...c, width: c.width * scale }));
    const header = () => {
      this.ensure(rowH * 2);
      if (opts.header === false) return;
      this.rect(MARGIN, this.y - rowH, cols.reduce((s, c) => s + c.width, 0), rowH, 0.92);
      let x = MARGIN;
      for (const c of cols) {
        const t = this.fit(c.header, c.width - 8, size, true);
        this.text(c.align === 'right' ? x + c.width - 4 - textWidth(t, size, true) : x + 4, this.y - rowH + 5, t, size, true);
        x += c.width;
      }
      this.y -= rowH;
    };
    header();
    rows.forEach((r, ri) => {
      if (this.y - rowH < MARGIN + 24) {
        this.newPage();
        header();
      }
      const bold = !!opts.boldLast && ri === rows.length - 1;
      let x = MARGIN;
      cols.forEach((c, i) => {
        const t = this.fit(r[i] ?? '', c.width - 8, size, bold);
        this.text(c.align === 'right' ? x + c.width - 4 - textWidth(t, size, bold) : x + 4, this.y - rowH + 5, t, size, bold);
        x += c.width;
      });
      this.y -= rowH;
      this.line(MARGIN, this.y, MARGIN + cols.reduce((s, c) => s + c.width, 0), this.y, 0.3, 0.85);
    });
    this.y -= 8;
  }

  toBuffer(meta: { author?: string; created?: Date } = {}): Buffer {
    const objects: Buffer[] = [];
    const add = (body: Buffer | string) => {
      objects.push(Buffer.isBuffer(body) ? body : Buffer.from(body, 'latin1'));
      return objects.length;
    };
    const catalog = add('');
    const pagesObj = add('');
    const f1 = add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
    const f2 = add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>');
    const pageIds: number[] = [];
    this.pages.forEach((ops, i) => {
      const footer = [
        `q 0.5 g BT /F1 8 Tf ${MARGIN} 28 Td ${pdfString(this.footer)} Tj ET Q`,
        `q 0.5 g BT /F1 8 Tf ${(A4.w - MARGIN - textWidth(`${i + 1} / ${this.pages.length}`, 8)).toFixed(2)} 28 Td ${pdfString(`${i + 1} / ${this.pages.length}`)} Tj ET Q`,
      ];
      const content = zlib.deflateSync(Buffer.from([...ops, ...footer].join('\n'), 'latin1'));
      const stream = add(Buffer.concat([Buffer.from(`<< /Length ${content.length} /Filter /FlateDecode >>\nstream\n`, 'latin1'), content, Buffer.from('\nendstream', 'latin1')]));
      pageIds.push(
        add(`<< /Type /Page /Parent ${pagesObj} 0 R /MediaBox [0 0 ${A4.w} ${A4.h}] /Resources << /Font << /F1 ${f1} 0 R /F2 ${f2} 0 R >> >> /Contents ${stream} 0 R >>`),
      );
    });
    objects[catalog - 1] = Buffer.from(`<< /Type /Catalog /Pages ${pagesObj} 0 R >>`, 'latin1');
    objects[pagesObj - 1] = Buffer.from(`<< /Type /Pages /Kids [${pageIds.map((p) => `${p} 0 R`).join(' ')}] /Count ${pageIds.length} >>`, 'latin1');
    const d = meta.created ?? new Date();
    const pd = `D:${d.toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
    const info = add(`<< /Title ${pdfString(this.title)} /Producer (DPLS) /Author ${pdfString(meta.author ?? 'DPLS')} /CreationDate (${pd}) >>`);
    const parts: Buffer[] = [Buffer.from('%PDF-1.4\n%\xe2\xe3\xcf\xd3\n', 'latin1')];
    let offset = parts[0].length;
    const offsets: number[] = [];
    objects.forEach((o, i) => {
      offsets.push(offset);
      const b = Buffer.concat([Buffer.from(`${i + 1} 0 obj\n`, 'latin1'), o, Buffer.from('\nendobj\n', 'latin1')]);
      parts.push(b);
      offset += b.length;
    });
    const xref =
      `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n` +
      offsets.map((o) => `${String(o).padStart(10, '0')} 00000 n \n`).join('') +
      `trailer\n<< /Size ${objects.length + 1} /Root ${catalog} 0 R /Info ${info} 0 R >>\nstartxref\n${offset}\n%%EOF\n`;
    parts.push(Buffer.from(xref, 'latin1'));
    return Buffer.concat(parts);
  }
}

export const PAGE_WIDTH = A4.w - 2 * MARGIN;
