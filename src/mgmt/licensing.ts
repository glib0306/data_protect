/**
 * Connects commercial transactions to licence issuance (FR-170, FR-171,
 * BR-004, BR-005, SRS §14.2):
 *  - a licence needs a paid order item, an approved exception, or a free trial;
 *  - each order item unit yields at most one licence (renewals included);
 *  - entitlements come from the purchased edition, never from free-form input.
 */
import { AuditLog } from '../core/audit';
import { IssuerStudio } from '../issuer/studio';
import { CatalogService } from './catalog';
import { Db, setting } from './db';

export class LicensingService {
  constructor(private readonly db: Db, private readonly audit: AuditLog, private readonly studio: IssuerStudio, private readonly catalog: CatalogService) {}

  private loadItem(orderItemId: string) {
    const item = this.db.prepare('SELECT * FROM sales_order_items WHERE id = ?').get(orderItemId) as any;
    if (!item) throw new Error('unknown order item');
    const order = this.db.prepare('SELECT * FROM sales_orders WHERE id = ?').get(item.order_id) as any;
    const edition = this.catalog.edition(item.edition_id);
    const used = (this.db.prepare('SELECT count(*) AS n FROM licenses WHERE order_item_id = ?').get(item.id) as { n: number }).n;
    return { item, order, edition, used };
  }

  /** Throws unless the order item may produce another licence; returns the edition. */
  private authorise(orderItemId: string) {
    const x = this.loadItem(orderItemId);
    const freeTrial = x.edition.is_trial && x.order.total_minor === 0 && ['paid', 'invoiced'].includes(x.order.status);
    const paid = x.order.status === 'paid';
    const exception = !!x.order.license_exception_by && ['invoiced', 'partially_paid'].includes(x.order.status);
    if (!paid && !exception && !freeTrial) throw new Error(`order ${x.order.number} is ${x.order.status}; licences need payment or an approved exception (FR-170)`);
    if (x.used >= x.item.quantity) throw new Error(`order item already produced ${x.used} of ${x.item.quantity} licence(s) (FR-171)`);
    return x;
  }

  private bindDevices(deviceIds: string[], customerId: string, productId: string, maxDevices: number): void {
    if (deviceIds.length === 0) throw new Error('at least one device is required');
    if (deviceIds.length > maxDevices) throw new Error(`edition allows ${maxDevices} device(s)`);
    for (const id of deviceIds) {
      const d = this.db.prepare('SELECT * FROM devices WHERE id = ?').get(id) as any;
      if (!d) throw new Error(`unknown device ${id}`);
      if (d.product_id !== productId) throw new Error(`device ${id} requested a different product`);
      if (d.customer_id && d.customer_id !== customerId) throw new Error(`device ${id} belongs to another customer; transfer it first (BR-010)`);
    }
    for (const id of deviceIds) this.db.prepare('UPDATE devices SET customer_id = ? WHERE id = ? AND customer_id IS NULL').run(customerId, id);
  }

  /**
   * The assets a licence unlocks. An explicit list wins. By default a licence
   * covers every protected asset of the product: buying the product buys its
   * data, whether it is shipped as one database or as several files.
   */
  private assetsFor(productId: string, assetIds?: string[]): string[] {
    if (assetIds && assetIds.length) return assetIds;
    return (this.db.prepare('SELECT id FROM database_assets WHERE product_id = ? ORDER BY created_at, id').all(productId) as { id: string }[]).map((r) => r.id);
  }

  /** A renewal keeps the old licence's assets (which may have been narrowed on purpose) and adds those published since. */
  private renewalAssets(productId: string, old: { assets: string[]; issued_at: number }): string[] {
    const since = old.issued_at * 1000;
    const added = (this.db.prepare('SELECT id, created_at FROM database_assets WHERE product_id = ? ORDER BY created_at, id').all(productId) as { id: string; created_at: string }[])
      .filter((r) => Date.parse(r.created_at) > since)
      .map((r) => r.id);
    return Array.from(new Set([...old.assets, ...added]));
  }

  issueForOrderItem(o: { orderItemId: string; deviceIds: string[]; assetIds?: string[]; actor: string }): { licenseId: string; file: string; bytes: Buffer } {
    const x = this.authorise(o.orderItemId);
    const e = x.edition;
    this.bindDevices(o.deviceIds, x.order.customer_id, e.product_id, e.max_devices);
    return this.studio.issueLicense({
      orderItemId: x.item.id, customerId: x.order.customer_id, productId: e.product_id, editionId: e.id, editionCode: e.code, licenseType: e.license_type,
      deviceIds: o.deviceIds, maxDevices: e.max_devices, assetIds: this.assetsFor(e.product_id, o.assetIds), validDays: e.validity_days, graceDays: e.grace_days,
      seats: e.seats ?? undefined, usageLimit: e.usage_limit ?? undefined,
      versions: { min: e.min_version ?? undefined, max: e.max_version ?? undefined }, features: e.features, tables: e.tables, datasets: e.datasets, geo: e.geo,
      actor: o.actor,
    });
  }

  /**
   * FR-102/103/165/166: renewal or upgrade paid by another order item. The new
   * licence supersedes the old one and is valid immediately (so the customer
   * can install it right away); its end date extends from the old end date, so
   * early renewals do not lose time.
   */
  renewOrUpgrade(o: { licenseId: string; orderItemId: string; assetIds?: string[]; actor: string }): { licenseId: string; file: string; bytes: Buffer } {
    const old = this.studio.license(o.licenseId);
    if (old.status !== 'active') throw new Error(`licence is ${old.status}`);
    const x = this.authorise(o.orderItemId);
    const e = x.edition;
    if (e.product_id !== old.product_id) throw new Error('renewal must be for the same product');
    if (x.order.customer_id !== old.customer_id) throw new Error('renewal order belongs to another customer');
    if (old.devices.length > e.max_devices) throw new Error(`new edition allows only ${e.max_devices} device(s); deactivate some first`);
    const now = Math.floor(Date.now() / 1000);
    const extendFrom = old.not_after && old.not_after > now ? old.not_after : now;
    const notAfter = e.validity_days ? extendFrom + e.validity_days * 86400 : null;
    return this.studio.issueLicense({
      orderItemId: x.item.id, customerId: old.customer_id, productId: e.product_id, editionId: e.id, editionCode: e.code, licenseType: e.license_type,
      deviceIds: old.devices, maxDevices: e.max_devices, assetIds: o.assetIds && o.assetIds.length ? o.assetIds : this.renewalAssets(e.product_id, old),
      seats: e.seats ?? undefined, usageLimit: e.usage_limit ?? undefined,
      notBefore: now - 300, notAfter, graceDays: e.grace_days, versions: { min: e.min_version ?? undefined, max: e.max_version ?? undefined },
      features: e.features, tables: e.tables, datasets: e.datasets, geo: e.geo, supersedes: old.id, actor: o.actor,
    });
  }

  /** §14.2 "revocation shall follow configured commercial policy": optionally revoke on full refund. */
  applyRefundPolicy(orderId: string, actor: string): { revoked: string[]; rev: Buffer | null } {
    if (setting(this.db, 'policy.revoke_on_full_refund', 'true') !== 'true') return { revoked: [], rev: null };
    const ids = (
      this.db
        .prepare(`SELECT l.id FROM licenses l JOIN sales_order_items i ON i.id = l.order_item_id WHERE i.order_id = ? AND l.status = 'active'`)
        .all(orderId) as { id: string }[]
    ).map((r) => r.id);
    if (ids.length === 0) return { revoked: [], rev: null };
    const r = this.studio.revoke({ licenseIds: ids, reason: 'order fully refunded', actor });
    this.audit.append(actor, 'policy.revoke_on_refund', orderId, { licenses: ids.join(',') });
    return { revoked: ids, rev: r.bytes };
  }
}
