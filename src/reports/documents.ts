/**
 * Printable business documents (FR-154 invoices, FR-157 receipts) and report
 * exports in PDF and Excel (FR-226..237). Amounts stay integer minor units
 * until they are formatted with each currency's number of decimals.
 */
import { PdfDoc } from './pdf';
import { writeXlsx, XlsxColumn, XlsxValue } from './xlsx';

export interface Company {
  name: string;
  address?: string;
  taxId?: string;
  email?: string;
  phone?: string;
  footer?: string;
}

export type MinorUnits = (currency: string) => number;

export function formatMoney(minor: number, currency: string, units: number): string {
  const neg = minor < 0;
  const abs = Math.abs(minor);
  const div = 10 ** units;
  const whole = Math.floor(abs / div).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  const frac = units > 0 ? `.${String(abs % div).padStart(units, '0')}` : '';
  return `${neg ? '-' : ''}${currency} ${whole}${frac}`;
}

const pct = (bp: number) => `${(bp / 100).toFixed(bp % 100 === 0 ? 0 : 2)}%`;
const day = (iso: string) => (iso ? iso.slice(0, 10) : '');

export interface InvoiceData {
  number: string;
  issued_at: string;
  currency: string;
  snapshot: {
    order: string;
    customer: { code: string; name: string; taxId?: string | null; country?: string | null; email?: string | null };
    lines: { description: string; quantity: number; unitPriceMinor: number; discountMinor: number; taxRateBp: number; taxMinor: number; totalMinor: number }[];
    subtotalMinor: number;
    discountMinor: number;
    taxMinor: number;
    totalMinor: number;
  };
  payments: { receipt_number?: string; number?: string; amount_minor: number; method: string; received_at: string; reference?: string | null }[];
  refundedMinor: number;
}

export function invoicePdf(inv: InvoiceData, company: Company, units: MinorUnits): Buffer {
  const u = units(inv.currency);
  const m = (v: number) => formatMoney(v, inv.currency, u);
  const s = inv.snapshot;
  const doc = new PdfDoc(`Invoice ${inv.number}`, company.footer ?? `${company.name} — invoice ${inv.number}`);
  doc.heading(company.name, 18);
  const companyLines = [company.address, company.taxId ? `Tax ID ${company.taxId}` : '', company.email, company.phone].filter(Boolean).join('\n');
  if (companyLines) doc.paragraph(companyLines, 9);
  doc.space(6);
  doc.heading(`INVOICE ${inv.number}`, 14);
  const paid = inv.payments.reduce((t, p) => t + p.amount_minor, 0) - inv.refundedMinor;
  doc.keyValues(
    [
      ['Bill to', s.customer.name],
      ['Customer', s.customer.code],
      ...(s.customer.taxId ? [['Tax ID', s.customer.taxId] as [string, string]] : []),
      ...(s.customer.country ? [['Country', s.customer.country] as [string, string]] : []),
    ],
    [
      ['Invoice date', day(inv.issued_at)],
      ['Order', s.order],
      ['Currency', inv.currency],
      ['Status', paid >= s.totalMinor ? 'Paid' : paid > 0 ? 'Partly paid' : 'Unpaid'],
    ],
  );
  doc.table(
    [
      { header: 'Description', width: 160 },
      { header: 'Qty', width: 30, align: 'right' },
      { header: 'Unit price', width: 78, align: 'right' },
      { header: 'Discount', width: 66, align: 'right' },
      { header: 'Tax %', width: 40, align: 'right' },
      { header: 'Tax', width: 72, align: 'right' },
      { header: 'Amount', width: 82, align: 'right' },
    ],
    s.lines.map((l) => [l.description, String(l.quantity), m(l.unitPriceMinor), m(l.discountMinor), pct(l.taxRateBp), m(l.taxMinor), m(l.totalMinor)]),
  );
  doc.table(
    [
      { header: '', width: 360 },
      { header: '', width: 160, align: 'right' },
    ],
    [
      ['Subtotal', m(s.subtotalMinor)],
      ['Discount', m(-s.discountMinor)],
      ['Tax', m(s.taxMinor)],
      ['Total', m(s.totalMinor)],
      ['Paid', m(paid)],
      ['Balance due', m(s.totalMinor - paid)],
    ],
    { boldLast: true, header: false },
  );
  if (inv.payments.length) {
    doc.paragraph('Payments', 10, true);
    doc.table(
      [
        { header: 'Receipt', width: 120 },
        { header: 'Date', width: 80 },
        { header: 'Method', width: 100 },
        { header: 'Reference', width: 120 },
        { header: 'Amount', width: 100, align: 'right' },
      ],
      inv.payments.map((p) => [p.receipt_number ?? p.number ?? '', day(p.received_at), p.method, p.reference ?? '', m(p.amount_minor)]),
    );
  }
  doc.space(10);
  doc.paragraph('This invoice was issued from an offline system and is protected against alteration. Please quote the invoice number with your payment.', 8);
  return doc.toBuffer({ author: company.name });
}

export function receiptPdf(
  p: { receipt: string; amount_minor: number; currency: string; method: string; reference?: string | null; received_at: string; invoice: string; customer: string; balance_minor: number },
  company: Company,
  units: MinorUnits,
): Buffer {
  const m = (v: number) => formatMoney(v, p.currency, units(p.currency));
  const doc = new PdfDoc(`Receipt ${p.receipt}`, company.footer ?? `${company.name} — receipt ${p.receipt}`);
  doc.heading(company.name, 18);
  doc.heading(`RECEIPT ${p.receipt}`, 14);
  doc.keyValues(
    [
      ['Received from', p.customer],
      ['Amount', m(p.amount_minor)],
      ['Method', p.method],
      ...(p.reference ? [['Reference', p.reference] as [string, string]] : []),
    ],
    [
      ['Date', day(p.received_at)],
      ['Invoice', p.invoice],
      ['Balance due', m(p.balance_minor)],
    ],
  );
  return doc.toBuffer({ author: company.name });
}

// ---------------------------------------------------------------- generic report tables

interface ColSpec {
  key: string;
  header: string;
  kind: 'money' | 'date' | 'epoch' | 'int' | 'text';
}

function columnsOf(rows: Record<string, unknown>[]): ColSpec[] {
  if (rows.length === 0) return [];
  return Object.keys(rows[0]).map((key) => {
    const sample = rows.find((r) => r[key] !== null && r[key] !== undefined)?.[key];
    const kind: ColSpec['kind'] = key.endsWith('_minor')
      ? 'money'
      : /(_at|^period)$/.test(key) && typeof sample === 'string'
      ? 'date'
      : /^not_(after|before)$/.test(key) && typeof sample === 'number'
      ? 'epoch'
      : typeof sample === 'number'
      ? 'int'
      : 'text';
    const header = key.replace(/_minor$/, '').replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase());
    return { key, header, kind };
  });
}

export function reportPdf(title: string, subtitle: string, rows: Record<string, unknown>[], company: Company, units: MinorUnits): Buffer {
  const doc = new PdfDoc(title, `${company.name} — ${title}`);
  doc.heading(title, 16);
  doc.paragraph(subtitle, 9);
  const cols = columnsOf(rows);
  if (rows.length === 0) doc.paragraph('No data for this selection.');
  else {
    const width = (c: ColSpec) => (c.kind === 'money' ? 90 : c.kind === 'date' || c.kind === 'epoch' ? 70 : c.kind === 'int' ? 50 : 100);
    doc.table(
      cols.map((c) => ({ header: c.header, width: width(c), align: c.kind === 'money' || c.kind === 'int' ? 'right' : 'left' })),
      rows.map((r) =>
        cols.map((c) => {
          const v = r[c.key];
          if (v === null || v === undefined) return '';
          if (c.kind === 'money') return formatMoney(Number(v), String(r.currency ?? ''), units(String(r.currency ?? ''))).trim();
          if (c.kind === 'epoch') return new Date(Number(v) * 1000).toISOString().slice(0, 10);
          if (c.kind === 'date') return String(v).slice(0, 10);
          return String(v);
        }),
      ),
    );
  }
  return doc.toBuffer({ author: company.name });
}

export function reportXlsx(title: string, rows: Record<string, unknown>[], units: MinorUnits): Buffer {
  const cols = columnsOf(rows);
  const xcols: XlsxColumn[] = cols.map((c) => ({
    key: c.key,
    header: c.kind === 'money' ? `${c.header} (amount)` : c.header,
    format: c.kind === 'money' ? 'decimal' : c.kind === 'int' ? 'integer' : 'text',
    width: c.kind === 'text' ? 24 : 14,
  }));
  const xrows = rows.map((r) => {
    const o: Record<string, XlsxValue> = {};
    for (const c of cols) {
      const v = r[c.key];
      if (v === null || v === undefined) o[c.key] = null;
      else if (c.kind === 'money') o[c.key] = Number(v) / 10 ** units(String(r.currency ?? ''));
      else if (c.kind === 'epoch') o[c.key] = { date: new Date(Number(v) * 1000).toISOString().slice(0, 10) };
      else if (c.kind === 'date' && /^\d{4}-\d{2}-\d{2}/.test(String(v))) o[c.key] = { date: String(v).slice(0, 19) };
      else o[c.key] = typeof v === 'number' ? v : String(v);
    }
    return o;
  });
  return writeXlsx([{ name: title, columns: xcols.length ? xcols : [{ key: 'none', header: 'No data' }], rows: xrows }], { title });
}
