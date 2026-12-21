/**
 * Distributor workstation (FR-180, FR-182): issues licences offline within
 * the limits of its kit, keeps a local sales ledger and exports signed
 * .sales files for the publisher.
 *
 * Local quota counting is a convenience; the publisher re-checks quotas,
 * territories and certificate constraints on import, and every client
 * re-checks the certificate constraints on activation (BR-013).
 */
import * as fs from 'fs';
import * as path from 'path';
import { decode, encode } from '../core/cbor';
import { DistributorKit, DistributorSale, KitEdition, signSales, unwrapKitKey, verifyKit } from '../core/distribution';
import { DplsErrorCode, fail } from '../core/errors';
import { DeviceIdentity, createActivationRequest, deriveDeviceId, generateDeviceIdentity, issuePermission, verifyActivationRequest } from '../core/license';
import { wipe } from '../core/primitives';
import { IssuerCertificate, TrustAnchor } from '../core/trust';

interface Ledger {
  nextSeq: number;
  sales: (Omit<DistributorSale, 'perm'> & { perm: string; exportedSeq: number | null })[];
}

export class DistributorTool {
  private constructor(
    private readonly dir: string,
    private readonly id: DeviceIdentity,
    private readonly distributorId: string,
    private readonly anchors: TrustAnchor[],
    private kit: { bytes: Buffer; kit: DistributorKit; cert: IssuerCertificate } | null,
  ) {}

  /** First run: create the distributor's own key pair and a registration request for the publisher. */
  static create(dir: string, distributorId: string, anchors: TrustAnchor[]): { tool: DistributorTool; registration: Buffer } {
    if (!/^[a-z0-9][a-z0-9-]{1,40}$/.test(distributorId)) throw new Error('distributor id: lowercase letters, digits, -');
    fs.mkdirSync(dir, { recursive: true });
    if (fs.existsSync(path.join(dir, 'identity.cbor'))) throw new Error('distributor identity already exists');
    const id = generateDeviceIdentity();
    fs.writeFileSync(path.join(dir, 'identity.cbor'), encode({ distributorId, signPrivate: id.signPrivate, signPublic: id.signPublic, kxPrivate: id.kxPrivate, kxPublic: id.kxPublic }), { mode: 0o600 });
    const tool = new DistributorTool(dir, id, distributorId, anchors, null);
    tool.saveLedger({ nextSeq: 1, sales: [] });
    const registration = createActivationRequest(id, { productId: 'dpls-distributor', productVersion: '1.0.0', platform: 'distributor', customerRef: distributorId });
    return { tool, registration };
  }

  static open(dir: string, anchors: TrustAnchor[]): DistributorTool {
    const d = decode(fs.readFileSync(path.join(dir, 'identity.cbor'))) as any;
    const id: DeviceIdentity = { deviceId: deriveDeviceId(d.signPublic, d.kxPublic), signPublic: d.signPublic, signPrivate: d.signPrivate, kxPublic: d.kxPublic, kxPrivate: d.kxPrivate };
    const t = new DistributorTool(dir, id, d.distributorId, anchors, null);
    const kitFile = path.join(dir, 'kit.dkit');
    if (fs.existsSync(kitFile)) t.loadKit(fs.readFileSync(kitFile));
    return t;
  }

  private loadKit(bytes: Buffer): void {
    const { kit, distCert } = verifyKit(bytes, { anchors: this.anchors }, this.id.signPublic);
    if (kit.distributorId !== this.distributorId) fail(DplsErrorCode.ISSUER_UNTRUSTED, 'kit is for another distributor');
    this.kit = { bytes, kit, cert: distCert };
  }

  importKit(bytes: Buffer): { editions: KitEdition[]; validUntil: string } {
    this.loadKit(bytes);
    fs.writeFileSync(path.join(this.dir, 'kit.dkit'), bytes);
    return { editions: this.kit!.kit.editions, validUntil: new Date(this.kit!.cert.notAfter * 1000).toISOString() };
  }

  private ledger(): Ledger {
    return JSON.parse(fs.readFileSync(path.join(this.dir, 'ledger.json'), 'utf8'));
  }

  private saveLedger(l: Ledger): void {
    const f = path.join(this.dir, 'ledger.json');
    fs.writeFileSync(f + '.tmp', JSON.stringify(l, null, 2));
    fs.renameSync(f + '.tmp', f);
  }

  private requireKit() {
    if (!this.kit) fail(DplsErrorCode.ISSUER_UNTRUSTED, 'no distributor kit imported');
    return this.kit;
  }

  /** Remaining licences per edition under the kit's quotas. */
  quotaStatus(): { productCode: string; editionCode: string; allowed: number; used: number; validUntil: string }[] {
    const { kit } = this.requireKit();
    const l = this.ledger();
    return kit.quotas.map((q) => ({
      productCode: q.productCode, editionCode: q.editionCode, allowed: q.licenses,
      used: l.sales.filter((s) => s.productCode === q.productCode && s.editionCode === q.editionCode).length,
      validUntil: new Date(q.validUntil * 1000).toISOString(),
    }));
  }

  /** Issue a licence for a customer device from its .req, within quota and certificate limits. */
  issue(o: { request: Buffer; productCode: string; editionCode: string; customer: DistributorSale['customer']; priceMinor: number; currency: string }): { licenseId: string; perm: Buffer } {
    const { kit, cert } = this.requireKit();
    const now = Math.floor(Date.now() / 1000);
    const req = verifyActivationRequest(o.request, now);
    if (req.productId !== o.productCode) throw new Error(`request is for ${req.productId}`);
    const ed = kit.editions.find((e) => e.productCode === o.productCode && e.code === o.editionCode);
    if (!ed) throw new Error(`edition ${o.productCode}/${o.editionCode} is not in this kit`);
    const quota = kit.quotas.find((q) => q.productCode === o.productCode && q.editionCode === o.editionCode);
    const used = this.ledger().sales.filter((s) => s.productCode === o.productCode && s.editionCode === o.editionCode).length;
    if (!quota || used >= quota.licenses) throw new Error(`quota exhausted for ${o.productCode}/${o.editionCode}`);
    if (now > quota.validUntil) throw new Error('quota period has ended');
    if (kit.territories.length && o.customer.country && !kit.territories.includes(o.customer.country)) throw new Error(`customer country ${o.customer.country} is outside the territory`);
    if (!Number.isSafeInteger(o.priceMinor) || o.priceMinor < 0) throw new Error('price must be a non-negative integer in minor units');
    if (!o.customer?.name) throw new Error('customer name required');

    const keys = kit.keys.filter((k) => k.productCode === o.productCode);
    const dataKeys = keys.map((k) => ({ keyId: k.keyId, assetId: k.assetId, key: unwrapKitKey(kit, this.id.kxPrivate, k) }));
    try {
      const notBefore = now - 300;
      const { bytes, payload } = issuePermission(
        {
          customerId: `dist:${this.distributorId}:${o.customer.ref ?? o.customer.name}`, productId: o.productCode, edition: ed.code, licenseType: ed.licenseType,
          notBefore, notAfter: ed.validityDays ? notBefore + ed.validityDays * 86400 : null, graceDays: ed.graceDays,
          devices: [{ deviceId: req.deviceId, kxPublic: req.kxPublic }], maxDevices: ed.maxDevices, users: [],
          versions: { min: ed.minVersion ?? undefined, max: ed.maxVersion ?? undefined }, features: ed.features, tables: ed.tables,
          datasets: ed.datasets, geo: ed.geo, offline: { maxClockSkewHours: 24 },
        },
        dataKeys,
        { certificate: kit.certificate, cert, privateKey: this.id.signPrivate },
        now,
      );
      const l = this.ledger();
      l.sales.push({
        licenseId: payload.licenseId, perm: bytes.toString('base64'), productCode: o.productCode, editionCode: o.editionCode,
        customer: o.customer, priceMinor: o.priceMinor, currency: o.currency, soldAt: now, exportedSeq: null,
      });
      this.saveLedger(l);
      return { licenseId: payload.licenseId, perm: bytes };
    } finally {
      for (const k of dataKeys) wipe(k.key);
    }
  }

  /** FR-182: signed .sales file with every sale not yet reported. */
  exportSales(): { seq: number; count: number; bytes: Buffer } | null {
    const { kit } = this.requireKit();
    const l = this.ledger();
    const pending = l.sales.filter((s) => s.exportedSeq === null);
    if (pending.length === 0) return null;
    const seq = l.nextSeq;
    const bytes = signSales(
      {
        v: 1, distributorId: this.distributorId, kitId: kit.kitId, seq, createdAt: Math.floor(Date.now() / 1000),
        sales: pending.map(({ exportedSeq, perm, ...s }) => ({ ...s, perm: Buffer.from(perm, 'base64'), customer: { ...s.customer } })),
      },
      kit.certificate,
      this.id.signPublic,
      this.id.signPrivate,
    );
    for (const s of pending) s.exportedSeq = seq;
    l.nextSeq = seq + 1;
    this.saveLedger(l);
    return { seq, count: pending.length, bytes };
  }
}
