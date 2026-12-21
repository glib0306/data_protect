/**
 * Product catalogue (FR-123..FR-137), currencies and tax (FR-158..FR-160),
 * and customers (FR-138..FR-151).
 */
import { AuditLog } from '../core/audit';
import { LicenseType, TablePermission } from '../core/license';
import { Db, nextNumber, nowIso, setting, uuid } from './db';

const LICENSE_TYPES: LicenseType[] = [
  'trial', 'permanent', 'subscription', 'device', 'user', 'organization', 'site', 'network', 'concurrent', 'feature',
  'table', 'record', 'field', 'geographic', 'version', 'usage', 'educational', 'developer', 'distributor', 'oem',
];

export interface EditionInput {
  code: string;
  name: string;
  licenseType: LicenseType;
  validityDays?: number | null;
  graceDays?: number;
  maxDevices?: number;
  features?: string[];
  tables?: { [t: string]: TablePermission };
  datasets?: string[];
  geo?: string[];
  minVersion?: string;
  maxVersion?: string;
  isTrial?: boolean;
  seats?: number | null; // concurrent / network editions (served by a site licence server)
  usageLimit?: number | null; // usage-limited editions (FR-094)
}

export interface Edition {
  id: string;
  product_id: string;
  code: string;
  name: string;
  license_type: LicenseType;
  validity_days: number | null;
  grace_days: number;
  max_devices: number;
  features: string[];
  tables: { [t: string]: TablePermission };
  datasets: string[];
  geo: string[];
  min_version: string | null;
  max_version: string | null;
  is_trial: boolean;
  status: string;
  seats: number | null;
  usage_limit: number | null;
}

const CODE_RE = /^[a-z0-9][a-z0-9._-]{1,63}$/;

export function seedReferenceData(db: Db): void {
  const currencies: [string, number, string][] = [
    ['USD', 2, 'US Dollar'], ['EUR', 2, 'Euro'], ['GBP', 2, 'Pound Sterling'], ['KES', 2, 'Kenyan Shilling'],
    ['ETB', 2, 'Ethiopian Birr'], ['JPY', 0, 'Yen'], ['KWD', 3, 'Kuwaiti Dinar'], ['CNY', 2, 'Yuan Renminbi'], ['INR', 2, 'Indian Rupee'],
  ];
  for (const c of currencies) db.prepare('INSERT OR IGNORE INTO currencies VALUES (?, ?, ?)').run(...c);
}

export class CatalogService {
  constructor(private readonly db: Db, private readonly audit: AuditLog) {}

  // ---------------------------------------------------------------- products

  createProduct(input: { code: string; name: string; category?: string; description?: string }, actor: string): string {
    if (!CODE_RE.test(input.code)) throw new Error('product code: lowercase letters, digits, . _ - (2-64 chars)');
    let categoryId: string | null = null;
    if (input.category) {
      this.db.prepare('INSERT OR IGNORE INTO product_categories VALUES (?, ?)').run(uuid(), input.category);
      categoryId = (this.db.prepare('SELECT id FROM product_categories WHERE name = ?').get(input.category) as { id: string }).id;
    }
    const id = uuid();
    this.db.prepare(`INSERT INTO products VALUES (?, ?, ?, ?, ?, 'active', ?)`).run(id, input.code, input.name, categoryId, input.description ?? '', nowIso());
    this.audit.append(actor, 'product.create', input.code, { name: input.name });
    return id;
  }

  listProducts(): any[] {
    return this.db
      .prepare(
        `SELECT p.*, c.name AS category, (SELECT count(*) FROM product_editions e WHERE e.product_id = p.id) AS editions
         FROM products p LEFT JOIN product_categories c ON c.id = p.category_id ORDER BY p.code`,
      )
      .all();
  }

  product(idOrCode: string): any {
    const p = this.db.prepare('SELECT * FROM products WHERE id = ? OR code = ?').get(idOrCode, idOrCode);
    if (!p) throw new Error(`unknown product ${idOrCode}`);
    return p;
  }

  discontinueProduct(id: string, actor: string): void {
    this.db.prepare(`UPDATE products SET status = 'discontinued' WHERE id = ?`).run(id);
    this.audit.append(actor, 'product.discontinue', id, {});
  }

  addEdition(productId: string, e: EditionInput, actor: string): string {
    this.product(productId);
    if (!CODE_RE.test(e.code)) throw new Error('edition code: lowercase letters, digits, . _ -');
    if (!LICENSE_TYPES.includes(e.licenseType)) throw new Error(`unknown licence type ${e.licenseType}`);
    for (const [k, v] of [['seats', e.seats], ['usageLimit', e.usageLimit]] as const)
      if (v !== undefined && v !== null && (!Number.isSafeInteger(v) || v < (k === 'seats' ? 1 : 0))) throw new Error(`${k} must be a whole number`);
    if ((e.licenseType === 'concurrent' || e.licenseType === 'network') && !e.seats) throw new Error(`${e.licenseType} editions need a number of seats`);
    const id = uuid();
    this.db
      .prepare(
        `INSERT INTO product_editions (id, product_id, code, name, license_type, validity_days, grace_days, max_devices, features, tables_json, datasets, geo,
                                       min_version, max_version, is_trial, status, seats, usage_limit)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)`,
      )
      .run(
        id, productId, e.code, e.name, e.licenseType, e.validityDays ?? null, e.graceDays ?? 0, e.maxDevices ?? 1,
        JSON.stringify(e.features ?? []), JSON.stringify(e.tables ?? {}), JSON.stringify(e.datasets ?? []), JSON.stringify(e.geo ?? []),
        e.minVersion ?? null, e.maxVersion ?? null, e.isTrial || e.licenseType === 'trial' ? 1 : 0, e.seats ?? null, e.usageLimit ?? null,
      );
    this.audit.append(actor, 'product.edition.create', e.code, { productId, licenseType: e.licenseType });
    return id;
  }

  edition(id: string): Edition {
    const r = this.db.prepare('SELECT * FROM product_editions WHERE id = ?').get(id) as any;
    if (!r) throw new Error(`unknown edition ${id}`);
    return {
      ...r, features: JSON.parse(r.features), tables: JSON.parse(r.tables_json), datasets: JSON.parse(r.datasets), geo: JSON.parse(r.geo), is_trial: !!r.is_trial,
    };
  }

  listEditions(productId: string): Edition[] {
    return (this.db.prepare('SELECT id FROM product_editions WHERE product_id = ? ORDER BY code').all(productId) as { id: string }[]).map((r) => this.edition(r.id));
  }

  addVersion(productId: string, version: string, notes: string, actor: string): string {
    if (!/^\d+\.\d+(\.\d+)?([.+-][0-9A-Za-z.-]+)?$/.test(version)) throw new Error('version must look like 1.2 or 1.2.3');
    const id = uuid();
    this.db.prepare('INSERT INTO product_versions VALUES (?, ?, ?, ?, ?)').run(id, productId, version, nowIso(), notes);
    this.audit.append(actor, 'product.version.release', version, { productId });
    return id;
  }

  /** FR-129: price lists are append-only; a new price closes the previous one. */
  setPrice(editionId: string, currency: string, amountMinor: number, actor: string): string {
    this.edition(editionId);
    if (!Number.isSafeInteger(amountMinor) || amountMinor < 0) throw new Error('amount must be a non-negative integer in minor units');
    if (!this.db.prepare('SELECT 1 FROM currencies WHERE code = ?').get(currency)) throw new Error(`unknown currency ${currency}`);
    const now = nowIso();
    const id = uuid();
    this.db.transaction(() => {
      this.db.prepare('UPDATE product_prices SET valid_to = ? WHERE edition_id = ? AND currency = ? AND valid_to IS NULL').run(now, editionId, currency);
      this.db.prepare('INSERT INTO product_prices VALUES (?, ?, ?, ?, ?, NULL)').run(id, editionId, currency, amountMinor, now);
    })();
    this.audit.append(actor, 'product.price.set', editionId, { currency, amountMinor });
    return id;
  }

  currentPrice(editionId: string, currency: string): number | null {
    const r = this.db
      .prepare('SELECT amount_minor FROM product_prices WHERE edition_id = ? AND currency = ? AND valid_to IS NULL ORDER BY valid_from DESC LIMIT 1')
      .get(editionId, currency) as { amount_minor: number } | undefined;
    return r ? r.amount_minor : null;
  }

  addTaxRule(name: string, rateBp: number, country: string | null, actor: string): string {
    if (!Number.isInteger(rateBp) || rateBp < 0 || rateBp > 10000) throw new Error('rate in basis points, 0..10000');
    const id = uuid();
    this.db.prepare('INSERT INTO tax_rules VALUES (?, ?, ?, ?, 1)').run(id, name, rateBp, country);
    this.audit.append(actor, 'tax.rule.create', name, { rateBp, country });
    return id;
  }

  // ---------------------------------------------------------------- customers

  createCustomer(
    c: { kind: 'individual' | 'organization'; name: string; email?: string; phone?: string; country?: string; taxId?: string; organizationId?: string; group?: string; notes?: string },
    actor: string,
  ): { id: string; code: string } {
    if (!c.name || c.name.length > 200) throw new Error('customer name required (max 200)');
    if (c.email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(c.email)) throw new Error('invalid email');
    const id = uuid();
    const code = nextNumber(this.db, 'customer', setting(this.db, 'customer.number_format', 'C-{N:6}'));
    const now = nowIso();
    this.db
      .prepare(`INSERT INTO customers VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)`)
      .run(id, code, c.kind, c.name, c.email ?? null, c.phone ?? null, c.country ?? null, c.taxId ?? null, c.organizationId ?? null, c.group ?? null, c.notes ?? null, now, now);
    this.audit.append(actor, 'customer.create', code, { kind: c.kind });
    return { id, code };
  }

  customer(idOrCode: string): any {
    const c = this.db.prepare('SELECT * FROM customers WHERE id = ? OR code = ?').get(idOrCode, idOrCode);
    if (!c) throw new Error(`unknown customer ${idOrCode}`);
    return c;
  }

  searchCustomers(term: string, limit = 50): any[] {
    const like = `%${term.replace(/[%_\\]/g, (m) => '\\' + m)}%`;
    return this.db
      .prepare(`SELECT * FROM customers WHERE name LIKE ? ESCAPE '\\' OR code LIKE ? ESCAPE '\\' OR email LIKE ? ESCAPE '\\' ORDER BY name LIMIT ?`)
      .all(like, like, like, Math.min(limit, 500));
  }

  /** FR-142..144: purchase, licence and device history. */
  customerHistory(id: string): { orders: any[]; licenses: any[]; devices: any[] } {
    return {
      orders: this.db.prepare('SELECT id, number, status, currency, total_minor, created_at FROM sales_orders WHERE customer_id = ? ORDER BY created_at').all(id),
      licenses: this.db.prepare('SELECT id, product_id, edition_code, license_type, status, not_after, issued_at FROM licenses WHERE customer_id = ? ORDER BY issued_at').all(id),
      devices: this.db.prepare('SELECT id, platform, status, first_seen_at FROM devices WHERE customer_id = ?').all(id),
    };
  }

  /** FR-151: anonymise personal data while keeping financial/licence history intact. */
  anonymizeCustomer(id: string, actor: string): void {
    const c = this.customer(id);
    this.db
      .prepare(`UPDATE customers SET name = ?, email = NULL, phone = NULL, tax_id = NULL, notes = NULL, status = 'anonymized', updated_at = ? WHERE id = ?`)
      .run(`Anonymized ${c.code}`, nowIso(), c.id);
    this.db.prepare('DELETE FROM customer_addresses WHERE customer_id = ?').run(c.id);
    this.audit.append(actor, 'customer.anonymize', c.code, {});
  }
}
