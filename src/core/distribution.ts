/**
 * Offline delegated distribution (FR-175..FR-184, BR-013).
 *
 *  .dkit   distributor kit, signed by the issuer's licence key. Carries the
 *          distributor certificate (constraints enforced by every client),
 *          the editions it may sell, its quotas, and the product DEKs
 *          HPKE-wrapped to the distributor's own X25519 key.
 *  .sales  sales exchange file, signed by the distributor's certified key,
 *          carrying every .perm it issued, for import and reconciliation.
 *
 * Trust note: delegated offline issuance means the distributor holds the DEKs
 * of the products it sells. Revocation (signed .rev) and certificate expiry
 * bound the damage of a compromised distributor; only grant kits to partners
 * you would trust with the data itself.
 */
import { CborValue } from './cbor';
import { parseSign1, sign1, verifySign1 } from './cose';
import { DplsErrorCode, fail } from './errors';
import { openBase, sealBase } from './hpke';
import { IssuerCredentials, TablePermission, LicenseType } from './license';
import { TrustStore, keyId, verifyCertificate, IssuerCertificate } from './trust';

export interface KitEdition {
  productCode: string;
  code: string;
  name: string;
  licenseType: LicenseType;
  validityDays: number | null;
  graceDays: number;
  maxDevices: number;
  features: string[];
  tables: { [t: string]: TablePermission };
  datasets: string[];
  geo: string[];
  minVersion: string | null;
  maxVersion: string | null;
}

export interface KitQuota {
  productCode: string;
  editionCode: string;
  licenses: number;
  validUntil: number; // unix seconds
}

export interface KitKey {
  productCode: string;
  assetId: string;
  keyId: string;
  enc: Buffer;
  ct: Buffer;
}

export interface DistributorKit {
  v: 1;
  kitId: string;
  distributorId: string;
  issuerId: string;
  issuedAt: number;
  certificate: Buffer; // distributor certificate (.cert) signed by the root
  territories: string[];
  editions: KitEdition[];
  quotas: KitQuota[];
  keys: KitKey[];
}

const kitInfo = (distributorId: string, k: { keyId: string; assetId: string }) =>
  Buffer.from(`dpls-dkit-v1\x00${distributorId}\x00${k.keyId}\x00${k.assetId}`, 'utf8');

export function wrapKitKey(distributorId: string, distributorKx: Buffer, k: { productCode: string; assetId: string; keyId: string; key: Buffer }): KitKey {
  const { enc, ct } = sealBase(distributorKx, kitInfo(distributorId, k), Buffer.alloc(0), k.key);
  return { productCode: k.productCode, assetId: k.assetId, keyId: k.keyId, enc, ct };
}

export function signKit(kit: DistributorKit, issuer: IssuerCredentials): Buffer {
  return sign1('application/dpls-dkit+cbor', kit as unknown as CborValue, keyId(issuer.cert.publicKey), issuer.privateKey, { 'dpls.cert': issuer.certificate });
}

/** Verify a kit (issuer signature) and that its distributor certificate is for `distributorSignPublic`. */
export function verifyKit(bytes: Buffer, trust: TrustStore, distributorSignPublic: Buffer, now = Math.floor(Date.now() / 1000)): { kit: DistributorKit; distCert: IssuerCertificate } {
  const msg = parseSign1(bytes, 'application/dpls-dkit+cbor');
  const issuerCertBytes = msg.unprotected['dpls.cert'];
  if (!Buffer.isBuffer(issuerCertBytes)) fail(DplsErrorCode.ISSUER_UNTRUSTED, 'kit carries no issuer certificate');
  const kit = msg.payload as any as DistributorKit;
  const issuer = verifyCertificate(issuerCertBytes, trust, 'license', typeof kit?.issuedAt === 'number' ? kit.issuedAt : now);
  if (issuer.issuerId.startsWith('dist:')) fail(DplsErrorCode.ISSUER_UNTRUSTED, 'kits must be signed by the publisher, not a distributor');
  if (!keyId(issuer.publicKey).equals(msg.kid)) fail(DplsErrorCode.SIGNATURE_INVALID, 'kid mismatch');
  verifySign1(msg, issuer.publicKey);
  if (kit.v !== 1 || !Array.isArray(kit.editions) || !Array.isArray(kit.quotas) || !Array.isArray(kit.keys) || !Buffer.isBuffer(kit.certificate))
    fail(DplsErrorCode.FORMAT_INVALID, 'malformed kit');
  const distCert = verifyCertificate(kit.certificate, trust, 'license', now);
  if (distCert.issuerId !== `dist:${kit.distributorId}`) fail(DplsErrorCode.ISSUER_UNTRUSTED, 'certificate is for another distributor');
  if (!distCert.publicKey.equals(distributorSignPublic)) fail(DplsErrorCode.ISSUER_UNTRUSTED, 'kit was made for a different distributor key');
  return { kit, distCert };
}

export function unwrapKitKey(kit: DistributorKit, distributorKxPrivate: Buffer, k: KitKey): Buffer {
  const dek = openBase(distributorKxPrivate, k.enc, kitInfo(kit.distributorId, k), Buffer.alloc(0), k.ct);
  if (!dek || dek.length !== 32) fail(DplsErrorCode.DECRYPTION_FAILED, `cannot unwrap kit key ${k.keyId}`);
  return dek;
}

// ---------------------------------------------------------------- .sales

export interface DistributorSale {
  licenseId: string;
  perm: Buffer;
  productCode: string;
  editionCode: string;
  customer: { name: string; email?: string; country?: string; ref?: string };
  priceMinor: number;
  currency: string;
  soldAt: number;
}

export interface SalesFile {
  v: 1;
  distributorId: string;
  kitId: string;
  seq: number;
  createdAt: number;
  sales: DistributorSale[];
}

export function signSales(file: SalesFile, certificate: Buffer, distributorSignPublic: Buffer, distributorSignPrivate: Buffer): Buffer {
  return sign1('application/dpls-sales+cbor', file as unknown as CborValue, keyId(distributorSignPublic), distributorSignPrivate, { 'dpls.cert': certificate });
}

/** FR-182: verify a .sales file came from the certified distributor. */
export function verifySales(bytes: Buffer, trust: TrustStore): { file: SalesFile; cert: IssuerCertificate } {
  const msg = parseSign1(bytes, 'application/dpls-sales+cbor');
  const certBytes = msg.unprotected['dpls.cert'];
  if (!Buffer.isBuffer(certBytes)) fail(DplsErrorCode.ISSUER_UNTRUSTED, 'sales file carries no certificate');
  const f = msg.payload as any as SalesFile;
  const cert = verifyCertificate(certBytes, trust, 'license', typeof f?.createdAt === 'number' ? f.createdAt : 0);
  if (!keyId(cert.publicKey).equals(msg.kid)) fail(DplsErrorCode.SIGNATURE_INVALID, 'kid mismatch');
  verifySign1(msg, cert.publicKey);
  if (f.v !== 1 || !Number.isSafeInteger(f.seq) || !Array.isArray(f.sales)) fail(DplsErrorCode.FORMAT_INVALID, 'malformed sales file');
  if (cert.issuerId !== `dist:${f.distributorId}`) fail(DplsErrorCode.ISSUER_UNTRUSTED, 'sales file signed by another distributor');
  return { file: f, cert };
}
