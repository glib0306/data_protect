/**
 * Sales management (FR-152..FR-174, SRS §14).
 *
 * Money is integer minor units. Tax is computed per line with half-up
 * rounding: tax = floor((net * rate_bp + 5000) / 10000).
 *
 * Order lifecycle: draft -> invoiced -> partially_paid -> paid
 *                                    \-> cancelled (only without payments)
 *                  paid/partially_paid -> refunded (when everything is refunded)
 * Invoices, payments and refunds are immutable (DB triggers); corrections are
 * new credit-note records (BR-006, BR-007).
 */
import { AuditLog } from '../core/audit';
import { CatalogService } from './catalog';
import { Db, nextNumber, nowIso, setting, uuid } from './db';

export interface OrderItemInput {
  editionId: string;
  quantity: number;
  discountMinor?: number;
  unitPriceMinor?: number; // override (promotional / customer-specific price, FR-146/162); audited
}

export function lineTax(netMinor: number, rateBp: number): number {
  if (!Number.isSafeInteger(netMinor * rateBp + 5000)) throw new Error('amount too large');
  return Math.floor((netMinor * rateBp + 5000) / 10000);
}

export class SalesService {
  constructor(private readonly db: Db, private readonly audit: AuditLog, private readonly catalog: CatalogService) {}

  createOrder(o: { customerId: string; currency: string; items: OrderItemInput[]; taxRuleId?: string; notes?: string }, actor: string): string {
    const customer = this.catalog.customer(o.customerId);
    if (customer.status !== 'active') throw new Error('customer is not active');
    if (!this.db.prepare('SELECT 1 FROM currencies WHERE code = ?').get(o.currency)) throw new Error(`unknown currency ${o.currency}`);
    if (o.items.length === 0) throw new Error('order needs at least one item');
    let rateBp = 0;
    if (o.taxRuleId) {
      const t = this.db.prepare('SELECT rate_bp, active FROM tax_rules WHERE id = ?').get(o.taxRuleId) as { rate_bp: number; active: number } | undefined;
      if (!t || !t.active) throw new Error('unknown or inactive tax rule');
      rateBp = t.rate_bp;
    }
    const lines = o.items.map((it) => {
      if (!Number.isInteger(it.quantity) || it.quantity < 1 || it.quantity > 100000) throw new Error('quantity must be 1..100000');
      const ed = this.catalog.edition(it.editionId);
      const product = this.catalog.product(ed.product_id);
      if (ed.status !== 'active' || product.status !== 'active') throw new Error(`${product.code}/${ed.code} is discontinued`);
      const listPrice = ed.is_trial ? 0 : this.catalog.currentPrice(ed.id, o.currency);
      if (listPrice === null) throw new Error(`no ${o.currency} price for ${product.code}/${ed.code}`);
      const unit = it.unitPriceMinor ?? listPrice;
      if (!Number.isSafeInteger(unit) || unit < 0) throw new Error('unit price must be a non-negative integer');
      const gross = unit * it.quantity;
      const discount = it.discountMinor ?? 0;
      if (!Number.isSafeInteger(discount) || discount < 0 || discount > gross) throw new Error('discount must be between 0 and the line amount');
      const net = gross - discount;
      const tax = lineTax(net, rateBp);
      return { id: uuid(), ed, product, unit, listPrice, quantity: it.quantity, discount, tax, total: net + tax, gross };
    });
    const id = uuid();
    const number = nextNumber(this.db, 'order', setting(this.db, 'order.number_format', 'SO-{YYYY}-{N:6}'));
    const sum = (f: (l: typeof lines[0]) => number) => lines.reduce((a, l) => a + f(l), 0);
    this.db.transaction(() => {
      this.db
        .prepare(`INSERT INTO sales_orders VALUES (?, ?, ?, ?, 'draft', ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)`)
        .run(id, number, customer.id, o.currency, o.taxRuleId ?? null, sum((l) => l.gross), sum((l) => l.discount), sum((l) => l.tax), sum((l) => l.total), o.notes ?? null, nowIso(), actor);
      for (const l of lines)
        this.db
          .prepare('INSERT INTO sales_order_items VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
          .run(l.id, id, l.ed.id, `${l.product.name} — ${l.ed.name}`, l.quantity, l.unit, l.discount, rateBp, l.tax, l.total);
    })();
    const overrides = lines.filter((l) => l.unit !== l.listPrice).map((l) => `${l.ed.code}:${l.listPrice}->${l.unit}`);
    this.audit.append(actor, 'sales.order.create', number, { customer: customer.code, currency: o.currency, total: sum((l) => l.total), priceOverrides: overrides.join(',') || null });
    return id;
  }

  order(idOrNumber: string): any {
    const o = this.db.prepare('SELECT * FROM sales_orders WHERE id = ? OR number = ?').get(idOrNumber, idOrNumber) as any;
    if (!o) throw new Error(`unknown order ${idOrNumber}`);
    const invoice = this.db.prepare('SELECT id, number, total_minor, issued_at FROM invoices WHERE order_id = ?').get(o.id) as any;
    return {
      ...o,
      items: this.db.prepare('SELECT * FROM sales_order_items WHERE order_id = ?').all(o.id),
      invoice: invoice ?? null,
      paidMinor: invoice ? this.netPaid(invoice.id) : 0,
      payments: invoice
        ? this.db.prepare('SELECT id, receipt_number, amount_minor, method, reference, received_at FROM payments WHERE invoice_id = ? ORDER BY received_at').all(invoice.id)
        : [],
    };
  }

  private netPaid(invoiceId: string): number {
    const r = this.db
      .prepare(
        `SELECT coalesce((SELECT sum(amount_minor) FROM payments WHERE invoice_id = ?), 0)
              - coalesce((SELECT sum(r.amount_minor) FROM refunds r JOIN payments p ON p.id = r.payment_id WHERE p.invoice_id = ?), 0) AS net`,
      )
      .get(invoiceId, invoiceId) as { net: number };
    return r.net;
  }

  /** FR-154: freeze the order into an immutable invoice with a full snapshot. */
  issueInvoice(orderId: string, actor: string): { id: string; number: string } {
    const o = this.order(orderId);
    if (o.status !== 'draft') throw new Error(`order is ${o.status}, not draft`);
    const customer = this.catalog.customer(o.customer_id);
    const id = uuid();
    const number = nextNumber(this.db, 'invoice', setting(this.db, 'invoice.number_format', 'INV-{YYYY}-{N:6}'));
    const snapshot = {
      order: o.number, currency: o.currency,
      customer: { code: customer.code, name: customer.name, taxId: customer.tax_id, country: customer.country, email: customer.email },
      lines: o.items.map((i: any) => ({ description: i.description, quantity: i.quantity, unitPriceMinor: i.unit_price_minor, discountMinor: i.discount_minor, taxRateBp: i.tax_rate_bp, taxMinor: i.tax_minor, totalMinor: i.line_total_minor })),
      subtotalMinor: o.subtotal_minor, discountMinor: o.discount_minor, taxMinor: o.tax_minor, totalMinor: o.total_minor,
    };
    this.db.transaction(() => {
      this.db.prepare('INSERT INTO invoices VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)').run(id, number, o.id, o.customer_id, o.currency, o.total_minor, JSON.stringify(snapshot), nowIso(), actor);
      this.db.prepare(`UPDATE sales_orders SET status = ? WHERE id = ?`).run(o.total_minor === 0 ? 'paid' : 'invoiced', o.id);
    })();
    this.audit.append(actor, 'sales.invoice.issue', number, { order: o.number, total: o.total_minor, currency: o.currency });
    return { id, number };
  }

  /** FR-155/157/174: record an offline payment (cash, transfer, mobile money ...). */
  recordPayment(p: { invoiceId: string; amountMinor: number; currency: string; method: string; reference?: string; receivedAt?: string }, actor: string): { id: string; receipt: string; orderStatus: string } {
    const inv = this.db.prepare('SELECT * FROM invoices WHERE id = ? OR number = ?').get(p.invoiceId, p.invoiceId) as any;
    if (!inv) throw new Error('unknown invoice');
    const order = this.db.prepare('SELECT * FROM sales_orders WHERE id = ?').get(inv.order_id) as any;
    if (order.status === 'cancelled' || order.status === 'refunded') throw new Error(`order is ${order.status}`);
    if (p.currency !== inv.currency) throw new Error(`invoice is in ${inv.currency}; convert before recording (FR-159)`);
    if (!Number.isSafeInteger(p.amountMinor) || p.amountMinor <= 0) throw new Error('amount must be a positive integer in minor units');
    const outstanding = inv.total_minor - this.netPaid(inv.id);
    if (p.amountMinor > outstanding) throw new Error(`payment exceeds outstanding amount ${outstanding}`);
    if (!p.method || p.method.length > 40) throw new Error('payment method required');
    const id = uuid();
    const receipt = nextNumber(this.db, 'receipt', setting(this.db, 'receipt.number_format', 'RCT-{YYYY}-{N:6}'));
    const status = p.amountMinor === outstanding ? 'paid' : 'partially_paid';
    this.db.transaction(() => {
      this.db
        .prepare('INSERT INTO payments VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
        .run(id, inv.id, p.amountMinor, p.currency, p.method, p.reference ?? null, p.receivedAt ?? nowIso(), nowIso(), actor, receipt);
      this.db.prepare('UPDATE sales_orders SET status = ? WHERE id = ?').run(status, order.id);
    })();
    this.audit.append(actor, 'sales.payment.record', receipt, { invoice: inv.number, amount: p.amountMinor, currency: p.currency, method: p.method, orderStatus: status });
    return { id, receipt, orderStatus: status };
  }

  /** FR-163/164: refund (part of) a payment; issues a credit note. */
  refund(r: { paymentId: string; amountMinor: number; reason: string }, actor: string): { id: string; creditNote: string; orderId: string; fullyRefunded: boolean } {
    const pay = this.db.prepare('SELECT * FROM payments WHERE id = ? OR receipt_number = ?').get(r.paymentId, r.paymentId) as any;
    if (!pay) throw new Error('unknown payment');
    if (!r.reason) throw new Error('refund reason required');
    const already = (this.db.prepare('SELECT coalesce(sum(amount_minor), 0) AS s FROM refunds WHERE payment_id = ?').get(pay.id) as { s: number }).s;
    if (!Number.isSafeInteger(r.amountMinor) || r.amountMinor <= 0 || r.amountMinor > pay.amount_minor - already)
      throw new Error(`refund must be between 1 and ${pay.amount_minor - already}`);
    const inv = this.db.prepare('SELECT * FROM invoices WHERE id = ?').get(pay.invoice_id) as any;
    const id = uuid();
    const creditNote = nextNumber(this.db, 'credit_note', setting(this.db, 'credit_note.number_format', 'CN-{YYYY}-{N:6}'));
    let fullyRefunded = false;
    this.db.transaction(() => {
      this.db.prepare('INSERT INTO refunds VALUES (?, ?, ?, ?, ?, ?, ?)').run(id, pay.id, creditNote, r.amountMinor, r.reason, nowIso(), actor);
      const net = this.netPaid(inv.id);
      fullyRefunded = net === 0;
      const status = fullyRefunded ? 'refunded' : net >= inv.total_minor ? 'paid' : 'partially_paid';
      this.db.prepare('UPDATE sales_orders SET status = ? WHERE id = ?').run(status, inv.order_id);
    })();
    this.audit.append(actor, 'sales.refund', creditNote, { payment: pay.receipt_number, amount: r.amountMinor, reason: r.reason, fullyRefunded });
    return { id, creditNote, orderId: inv.order_id, fullyRefunded };
  }

  /** FR-167: only orders without payments can be cancelled. */
  cancelOrder(orderId: string, reason: string, actor: string): void {
    const o = this.order(orderId);
    if (!['draft', 'invoiced'].includes(o.status)) throw new Error(`cannot cancel an order that is ${o.status}; refund it instead`);
    if (o.invoice && this.netPaid(o.invoice.id) !== 0) throw new Error('order has payments');
    this.db.prepare(`UPDATE sales_orders SET status = 'cancelled' WHERE id = ?`).run(o.id);
    this.audit.append(actor, 'sales.order.cancel', o.number, { reason });
  }

  /**
   * §14.2 "approved exception": allow licence issuance before payment.
   * Separation of duties (§20.2): the approver may not be the order's creator.
   */
  approveLicenseException(orderId: string, reason: string, actor: string): void {
    const o = this.order(orderId);
    if (!reason) throw new Error('reason required');
    if (o.created_by === actor) throw new Error('the person who created the order cannot approve its exception');
    if (!['invoiced', 'partially_paid'].includes(o.status)) throw new Error(`order is ${o.status}`);
    this.db.prepare('UPDATE sales_orders SET license_exception_by = ?, license_exception_reason = ? WHERE id = ?').run(actor, reason, o.id);
    this.audit.append(actor, 'sales.license_exception.approve', o.number, { reason });
  }

  listOrders(filter: { status?: string; customerId?: string; limit?: number } = {}): any[] {
    return this.db
      .prepare(
        `SELECT o.id, o.number, o.status, o.currency, o.total_minor, o.created_at, c.code AS customer_code, c.name AS customer_name
         FROM sales_orders o JOIN customers c ON c.id = o.customer_id
         WHERE (@status IS NULL OR o.status = @status) AND (@customer IS NULL OR o.customer_id = @customer)
         ORDER BY o.created_at DESC LIMIT @limit`,
      )
      .all({ status: filter.status ?? null, customer: filter.customerId ?? null, limit: Math.min(filter.limit ?? 100, 1000) });
  }
}
