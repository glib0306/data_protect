/** Dashboard (FR-001..FR-015) and reports (FR-226..FR-237), computed locally (OFF-010). */
import { Db } from './db';

const DAY = 86400;

export class ReportService {
  constructor(private readonly db: Db) {}

  dashboard(now = Math.floor(Date.now() / 1000)) {
    const one = (sql: string, ...p: unknown[]) => (this.db.prepare(sql).get(...p) as { n: number }).n;
    const today = new Date().toISOString().slice(0, 10);
    const month = today.slice(0, 7);
    const year = today.slice(0, 4);
    // Sales are reported per currency: amounts in different currencies are never summed.
    const sales = (prefix: string) =>
      this.db
        .prepare(
          `SELECT i.currency, sum(p.amount_minor) AS received_minor FROM payments p JOIN invoices i ON i.id = p.invoice_id
           WHERE substr(p.received_at, 1, ?) = ? GROUP BY i.currency`,
        )
        .all(prefix.length, prefix);
    return {
      products: one(`SELECT count(*) AS n FROM products WHERE status = 'active'`),
      protectedAssets: one('SELECT count(*) AS n FROM database_assets'),
      licenses: {
        active: one(`SELECT count(*) AS n FROM licenses WHERE status = 'active' AND (not_after IS NULL OR not_after >= ?)`, now),
        expired: one(`SELECT count(*) AS n FROM licenses WHERE status = 'active' AND not_after < ?`, now),
        revoked: one(`SELECT count(*) AS n FROM licenses WHERE status = 'revoked'`),
        expiringIn30Days: one(`SELECT count(*) AS n FROM licenses WHERE status = 'active' AND not_after BETWEEN ? AND ?`, now, now + 30 * DAY),
      },
      customers: { total: one(`SELECT count(*) AS n FROM customers WHERE status <> 'anonymized'`), organizations: one(`SELECT count(*) AS n FROM customers WHERE kind = 'organization'`) },
      devices: one(`SELECT count(*) AS n FROM devices WHERE status = 'active'`),
      salesReceived: { today: sales(today), month: sales(month), year: sales(year) },
      outstanding: this.outstanding().reduce((acc: Record<string, number>, r: any) => ((acc[r.currency] = (acc[r.currency] ?? 0) + r.outstanding_minor), acc), {}),
      securityAlerts: this.db
        .prepare(`SELECT 'failed_logins' AS kind, count(*) AS n FROM users WHERE locked_until > ?`)
        .all(new Date().toISOString()),
    };
  }

  /** FR-011/168/234 */
  outstanding(): any[] {
    return this.db
      .prepare(
        `SELECT i.number AS invoice, o.number AS "order", c.code AS customer, c.name, i.currency, i.total_minor,
                i.total_minor - coalesce((SELECT sum(amount_minor) FROM payments WHERE invoice_id = i.id), 0)
                  + coalesce((SELECT sum(r.amount_minor) FROM refunds r JOIN payments p ON p.id = r.payment_id WHERE p.invoice_id = i.id), 0) AS outstanding_minor,
                i.issued_at
         FROM invoices i JOIN sales_orders o ON o.id = i.order_id JOIN customers c ON c.id = i.customer_id
         WHERE o.status IN ('invoiced', 'partially_paid') ORDER BY i.issued_at`,
      )
      .all();
  }

  /** FR-226..228: received payments per period (day|month|year), product and currency. */
  sales(period: 'day' | 'month' | 'year', from?: string, to?: string): any[] {
    const len = period === 'day' ? 10 : period === 'month' ? 7 : 4;
    return this.db
      .prepare(
        `SELECT substr(i.issued_at, 1, ?) AS period, p.code AS product, e.code AS edition, i.currency,
                sum(it.quantity) AS units, sum(it.line_total_minor - it.tax_minor) AS net_minor, sum(it.tax_minor) AS tax_minor, sum(it.line_total_minor) AS total_minor
         FROM invoices i
         JOIN sales_order_items it ON it.order_id = i.order_id
         JOIN product_editions e ON e.id = it.edition_id JOIN products p ON p.id = e.product_id
         JOIN sales_orders o ON o.id = i.order_id
         WHERE o.status NOT IN ('cancelled', 'refunded') AND (? IS NULL OR i.issued_at >= ?) AND (? IS NULL OR i.issued_at < ?)
         GROUP BY 1, 2, 3, 4 ORDER BY 1, 2, 3`,
      )
      .all(len, from ?? null, from ?? null, to ?? null, to ?? null);
  }

  /** FR-231/232 */
  licenseExpiry(withinDays = 60, now = Math.floor(Date.now() / 1000)): any[] {
    return this.db
      .prepare(
        `SELECT l.id, c.code AS customer, c.name, p.code AS product, l.edition_code, l.not_after
         FROM licenses l JOIN customers c ON c.id = l.customer_id JOIN products p ON p.id = l.product_id
         WHERE l.status = 'active' AND l.not_after IS NOT NULL AND l.not_after <= ? ORDER BY l.not_after`,
      )
      .all(now + withinDays * DAY);
  }

  /** FR-237: CSV export with formula-injection protection. */
  static toCsv(rows: any[]): string {
    if (rows.length === 0) return '';
    const cols = Object.keys(rows[0]);
    const cell = (v: unknown) => {
      let s = v === null || v === undefined ? '' : String(v);
      if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
      return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    return [cols.join(','), ...rows.map((r) => cols.map((c) => cell(r[c])).join(','))].join('\r\n') + '\r\n';
  }
}
