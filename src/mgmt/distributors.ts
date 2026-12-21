/**
 * Distributor management, publisher side (FR-175..FR-184, BR-013).
 */
import * as crypto from 'crypto';
import { AuditLog } from '../core/audit';
import { KitEdition, KitQuota, verifySales } from '../core/distribution';
import { verifyActivationRequest, verifyPermission } from '../core/license';
import { IssuerStudio, kitConstraints } from '../issuer/studio';
import { CatalogService } from './catalog';
import { Db, nowIso, uuid } from './db';
import { lineTax } from './sales';

export class DistributorService {
  constructor(private readonly db: Db, private readonly audit: AuditLog, private readonly studio: IssuerStudio, private readonly catalog: CatalogService) {}

  /** FR-175/176/178 */
  create(o: { id: string; name: string; email?: string; territories?: string[]; commissionBp?: number; currency: string }, actor: string): void {
    if (!/^[a-z0-9][a-z0-9-]{1,40}$/.test(o.id)) throw new Error('distributor id: lowercase letters, digits, -');
    for (const t of o.territories ?? []) if (!/^[A-Z]{2}$/.test(t)) throw new Error(`territory must be an ISO 3166 alpha-2 code: ${t}`);
    const bp = o.commissionBp ?? 0;
    if (!Number.isInteger(bp) || bp < 0 || bp > 10000) throw new Error('commission in basis points, 0..10000');
    this.db
      .prepare(`INSERT INTO distributors VALUES (?, ?, ?, ?, ?, ?, 'active', NULL, NULL, ?)`)
      .run(o.id, o.name, o.email ?? null, JSON.stringify(o.territories ?? []), bp, o.currency, nowIso());
    this.audit.append(actor, 'distributor.create', o.id, { territories: (o.territories ?? []).join(','), commissionBp: bp });
  }

  get(id: string): any {
    const d = this.db.prepare('SELECT * FROM distributors WHERE id = ?').get(id) as any;
    if (!d) throw new Error(`unknown distributor ${id}`);
    return { ...d, territories: JSON.parse(d.territories) };
  }

  list(): any[] {
    return (this.db.prepare('SELECT id FROM distributors ORDER BY id').all() as { id: string }[]).map((r) => this.get(r.id));
  }

  /** Bind the distributor's own key pair, from the registration request its tool produced. */
  registerKeys(id: string, registration: Buffer, actor: string): void {
    this.get(id);
    const r = verifyActivationRequest(registration);
    if (r.platform !== 'distributor' || r.customerRef !== id) throw new Error('not a registration request for this distributor');
    this.db.prepare('UPDATE distributors SET sign_public = ?, kx_public = ? WHERE id = ?').run(r.signPublic.toString('hex'), r.kxPublic.toString('hex'), id);
    this.audit.append(actor, 'distributor.keys.register', id, { keyId: r.deviceId });
  }

  /** FR-177 */
  setPricing(id: string, editionId: string, wholesaleMinor: number, actor: string): void {
    this.get(id);
    this.catalog.edition(editionId);
    if (!Number.isSafeInteger(wholesaleMinor) || wholesaleMinor < 0) throw new Error('wholesale price must be a non-negative integer');
    this.db
      .prepare('INSERT INTO distributor_pricing VALUES (?, ?, ?) ON CONFLICT(distributor_id, edition_id) DO UPDATE SET wholesale_minor = excluded.wholesale_minor')
      .run(id, editionId, wholesaleMinor);
    this.audit.append(actor, 'distributor.pricing.set', id, { editionId, wholesaleMinor });
  }

  /** FR-179 */
  allocateQuota(id: string, editionId: string, licenses: number, validUntil: string, actor: string): string {
    this.get(id);
    const ed = this.catalog.edition(editionId);
    if (ed.is_trial) throw new Error('trial editions are not distributed through quotas');
    if (!Number.isInteger(licenses) || licenses < 1) throw new Error('licences must be a positive integer');
    if (isNaN(Date.parse(validUntil)) || Date.parse(validUntil) < Date.now()) throw new Error('validUntil must be a future date');
    const qid = uuid();
    this.db.prepare('INSERT INTO distributor_quotas VALUES (?, ?, ?, ?, ?, ?, ?)').run(qid, id, editionId, licenses, new Date(validUntil).toISOString(), nowIso(), actor);
    this.audit.append(actor, 'distributor.quota.allocate', id, { editionId, licenses, validUntil });
    return qid;
  }

  private activeQuotas(id: string): { edition_id: string; licenses: number; valid_until: string }[] {
    return this.db
      .prepare(`SELECT edition_id, sum(licenses) AS licenses, max(valid_until) AS valid_until FROM distributor_quotas WHERE distributor_id = ? AND valid_until > ? GROUP BY edition_id`)
      .all(id, nowIso()) as any[];
  }

  /** FR-181: certificate + kit for the distributor's workstation. */
  /**
   * With the root key offline: a request for the distributor certificate the next kit will need (sign it with
   * 'dpls root-sign' on the offline machine, then import it with 'dpls cert-import').
   */
  requestCertificate(id: string, validDays: number, actor: string): { request: Buffer; fingerprint: string } {
    const d = this.get(id);
    if (!d.sign_public) throw new Error('register the distributor keys first');
    const { editions } = this.kitContents(id);
    return this.studio.requestDistributorCertificate(id, d.name, Buffer.from(d.sign_public, 'hex'), kitConstraints(editions), validDays, actor);
  }

  private kitContents(id: string): { editions: (KitEdition & { productId: string })[]; kitQuotas: KitQuota[] } {
    const quotas = this.activeQuotas(id);
    if (quotas.length === 0) throw new Error('allocate at least one quota first');
    const editions: (KitEdition & { productId: string })[] = [];
    const kitQuotas: KitQuota[] = [];
    for (const q of quotas) {
      const e = this.catalog.edition(q.edition_id);
      const p = this.catalog.product(e.product_id);
      editions.push({
        productId: p.id, productCode: p.code, code: e.code, name: e.name, licenseType: e.license_type, validityDays: e.validity_days, graceDays: e.grace_days,
        maxDevices: e.max_devices, features: e.features, tables: e.tables, datasets: e.datasets, geo: e.geo, minVersion: e.min_version, maxVersion: e.max_version,
      });
      kitQuotas.push({ productCode: p.code, editionCode: e.code, licenses: q.licenses, validUntil: Math.floor(Date.parse(q.valid_until) / 1000) });
    }
    return { editions, kitQuotas };
  }

  issueKit(id: string, validDays: number, actor: string): Buffer {
    const d = this.get(id);
    if (d.status !== 'active') throw new Error('distributor is suspended');
    if (!d.sign_public || !d.kx_public) throw new Error('register the distributor keys first');
    if (!Number.isInteger(validDays) || validDays < 1 || validDays > 730) throw new Error('validDays must be 1..730');
    const { editions, kitQuotas } = this.kitContents(id);
    const r = this.studio.buildDistributorKit({
      distributorId: id, name: d.name, signPublic: Buffer.from(d.sign_public, 'hex'), kxPublic: Buffer.from(d.kx_public, 'hex'),
      territories: d.territories, editions, quotas: kitQuotas, validDays, actor,
    });
    this.db
      .prepare('INSERT INTO distributor_certificates VALUES (?, ?, ?, ?, ?, ?, ?)')
      .run(uuid(), id, r.certificate, r.kit, new Date(r.notAfter * 1000).toISOString(), nowIso(), actor);
    return r.kit;
  }

  /**
   * FR-182/183: import a .sales file. Every licence is re-verified against the
   * root; quota and territory overruns are recorded and flagged, not hidden.
   */
  importSales(bytes: Buffer, actor: string): { seq: number; imported: number; duplicates: number; flagged: number } {
    const { file } = verifySales(bytes, this.studio.trustStore);
    const d = this.get(file.distributorId);
    const sha = crypto.createHash('sha256').update(bytes).digest('hex');
    if (this.db.prepare('SELECT 1 FROM distributor_sales_files WHERE distributor_id = ? AND seq = ?').get(d.id, file.seq))
      throw new Error(`sales file ${file.seq} from ${d.id} was already imported`);
    let imported = 0;
    let duplicates = 0;
    let flagged = 0;
    this.db.transaction(() => {
      for (const s of file.sales) {
        if (this.db.prepare('SELECT 1 FROM licenses WHERE id = ?').get(s.licenseId)) {
          duplicates++;
          continue;
        }
        const product = this.catalog.product(s.productCode);
        const v = verifyPermission(s.perm, { trust: this.studio.trustStore, productId: s.productCode, now: s.soldAt + 60 });
        if (v.issuer.issuerId !== `dist:${d.id}` || v.payload.licenseId !== s.licenseId) throw new Error(`licence ${s.licenseId} was not issued by ${d.id}`);
        const ed = this.db.prepare('SELECT id FROM product_editions WHERE product_id = ? AND code = ?').get(product.id, s.editionCode) as { id: string } | undefined;
        let customer = s.customer.ref ? (this.db.prepare(`SELECT id FROM customers WHERE notes = ?`).get(`dist:${d.id}:${s.customer.ref}`) as { id: string } | undefined) : undefined;
        if (!customer) {
          customer = this.catalog.createCustomer(
            { kind: 'individual', name: s.customer.name, email: s.customer.email, country: s.customer.country, group: `distributor:${d.id}`, notes: s.customer.ref ? `dist:${d.id}:${s.customer.ref}` : undefined },
            actor,
          );
        }
        this.studio.recordExternalLicense({
          licenseId: s.licenseId, perm: s.perm, customerId: customer.id, productId: product.id, editionId: ed?.id ?? null, editionCode: s.editionCode,
          licenseType: v.payload.licenseType, notBefore: v.payload.notBefore, notAfter: v.payload.notAfter, issuedAt: v.payload.issuedAt, issuerId: v.issuer.issuerId,
          devices: v.payload.devices, assetIds: Array.from(new Set(v.payload.keys.map((k) => k.assetId))), actor: `dist:${d.id}`,
        });
        const wholesale = ed ? ((this.db.prepare('SELECT wholesale_minor FROM distributor_pricing WHERE distributor_id = ? AND edition_id = ?').get(d.id, ed.id) as any)?.wholesale_minor ?? 0) : 0;
        const quotaTotal = ed ? ((this.db.prepare('SELECT coalesce(sum(licenses), 0) AS n FROM distributor_quotas WHERE distributor_id = ? AND edition_id = ?').get(d.id, ed.id) as any).n as number) : 0;
        const soldBefore = ed ? ((this.db.prepare('SELECT count(*) AS n FROM distributor_sales WHERE distributor_id = ? AND edition_id = ?').get(d.id, ed.id) as any).n as number) : 0;
        const overQuota = soldBefore + 1 > quotaTotal ? 1 : 0;
        const outside = d.territories.length && s.customer.country && !d.territories.includes(s.customer.country) ? 1 : 0;
        if (overQuota || outside) flagged++;
        this.db
          .prepare('INSERT INTO distributor_sales VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
          .run(s.licenseId, d.id, file.seq, ed?.id ?? null, customer.id, s.currency, s.priceMinor, wholesale, lineTax(s.priceMinor, d.commission_bp),
            new Date(s.soldAt * 1000).toISOString(), nowIso(), actor, overQuota, outside);
        imported++;
      }
      this.db.prepare('INSERT INTO distributor_sales_files VALUES (?, ?, ?, ?, ?, ?)').run(d.id, file.seq, sha, file.sales.length, nowIso(), actor);
    })();
    this.audit.append(actor, 'distributor.sales.import', d.id, { seq: file.seq, imported, duplicates, flagged, sha256: sha });
    if (flagged) this.audit.append('system', 'security.distributor.limit_exceeded', d.id, { seq: file.seq, flagged });
    return { seq: file.seq, imported, duplicates, flagged };
  }

  /** FR-183: per edition, quota vs. sold, and anything flagged. */
  reconcile(id: string): any[] {
    this.get(id);
    return this.db
      .prepare(
        `SELECT p.code AS product, e.code AS edition,
                (SELECT coalesce(sum(licenses), 0) FROM distributor_quotas q WHERE q.distributor_id = @d AND q.edition_id = e.id) AS quota,
                (SELECT count(*) FROM distributor_sales s WHERE s.distributor_id = @d AND s.edition_id = e.id) AS sold,
                (SELECT count(*) FROM distributor_sales s WHERE s.distributor_id = @d AND s.edition_id = e.id AND (s.over_quota = 1 OR s.outside_territory = 1)) AS flagged,
                (SELECT count(*) FROM distributor_sales s JOIN licenses l ON l.id = s.license_id WHERE s.distributor_id = @d AND s.edition_id = e.id AND l.status = 'revoked') AS revoked
         FROM product_editions e JOIN products p ON p.id = e.product_id
         WHERE e.id IN (SELECT edition_id FROM distributor_quotas WHERE distributor_id = @d UNION SELECT edition_id FROM distributor_sales WHERE distributor_id = @d)
         ORDER BY p.code, e.code`,
      )
      .all({ d: id });
  }

  /** FR-184: monthly statement per currency; recorded once per period. */
  commissionStatement(id: string, period: string, actor: string): any[] {
    this.get(id);
    if (!/^\d{4}-\d{2}$/.test(period)) throw new Error('period must be YYYY-MM');
    const rows = this.db
      .prepare(
        `SELECT currency, count(*) AS licenses, sum(price_minor) AS sales_minor, sum(wholesale_minor) AS wholesale_minor, sum(commission_minor) AS commission_minor
         FROM distributor_sales WHERE distributor_id = ? AND substr(sold_at, 1, 7) = ? GROUP BY currency`,
      )
      .all(id, period) as any[];
    this.db.transaction(() => {
      for (const r of rows)
        this.db
          .prepare(
            `INSERT INTO commissions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(distributor_id, period, currency) DO UPDATE SET licenses = excluded.licenses, wholesale_minor = excluded.wholesale_minor, commission_minor = excluded.commission_minor`,
          )
          .run(uuid(), id, period, r.currency, r.licenses, r.wholesale_minor, r.commission_minor, nowIso(), actor);
    })();
    this.audit.append(actor, 'distributor.commission.statement', id, { period, currencies: rows.map((r) => r.currency).join(',') });
    return rows;
  }

  suspend(id: string, actor: string): void {
    this.get(id);
    this.db.prepare(`UPDATE distributors SET status = 'suspended' WHERE id = ?`).run(id);
    this.audit.append(actor, 'distributor.suspend', id, {});
  }
}
