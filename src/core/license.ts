/**
 * Offline activation and licensing file formats (SRS §12, §13, FR-078..FR-113).
 *
 *  .req  activation request, self-signed by the device identity key (proof of possession)
 *  .perm permission file, signed by a licence-issuing key certified by a root
 *  .rev  cumulative revocation list, signed by a revocation-capable key
 */
import { CborValue } from './cbor';
import { parseSign1, sign1, verifySign1 } from './cose';
import { DplsErrorCode, fail } from './errors';
import { openBase, sealBase } from './hpke';
import { ed25519Generate, ed25519PublicFromPrivate, randomBytes, sha256, x25519Generate } from './primitives';
import { IssuerCertificate, TrustStore, keyId, verifyCertificate } from './trust';

export const PERM_FORMAT_VERSION = 1;
const DAY = 86400;

// ------------------------------------------------------------------ devices

export interface DeviceIdentity {
  deviceId: string;
  signPublic: Buffer;
  signPrivate: Buffer;
  kxPublic: Buffer;
  kxPrivate: Buffer;
}

export function deriveDeviceId(signPublic: Buffer, kxPublic: Buffer): string {
  return sha256(Buffer.from('dpls-device-v1'), signPublic, kxPublic).slice(0, 16).toString('hex');
}

/** FR-110: device-specific key pairs. On Windows/Android the private halves belong in TPM / Keystore. */
export function generateDeviceIdentity(): DeviceIdentity {
  const s = ed25519Generate();
  const k = x25519Generate();
  return { deviceId: deriveDeviceId(s.publicKey, k.publicKey), signPublic: s.publicKey, signPrivate: s.privateKey, kxPublic: k.publicKey, kxPrivate: k.privateKey };
}

// ------------------------------------------------------------------ .req

export interface ActivationRequest {
  v: 1;
  deviceId: string;
  signPublic: Buffer;
  kxPublic: Buffer;
  productId: string;
  productVersion: string;
  platform: string; // windows | android | linux | server ...
  hwHash?: Buffer; // optional salted hardware fingerprint, advisory only (FR-122)
  customerRef?: string; // order/customer reference the customer typed in
  createdAt: number;
  nonce: Buffer;
}

export function createActivationRequest(
  dev: DeviceIdentity,
  info: { productId: string; productVersion: string; platform: string; hwHash?: Buffer; customerRef?: string },
  now = Math.floor(Date.now() / 1000),
): Buffer {
  const req: ActivationRequest = {
    v: 1,
    deviceId: dev.deviceId,
    signPublic: dev.signPublic,
    kxPublic: dev.kxPublic,
    productId: info.productId,
    productVersion: info.productVersion,
    platform: info.platform,
    createdAt: now,
    nonce: randomBytes(16),
    ...(info.hwHash ? { hwHash: info.hwHash } : {}),
    ...(info.customerRef ? { customerRef: info.customerRef } : {}),
  };
  return sign1('application/dpls-req+cbor', req as unknown as CborValue, keyId(dev.signPublic), dev.signPrivate);
}

/** FR-112: validate an imported .req (signature, self-consistency, freshness). */
export function verifyActivationRequest(bytes: Buffer, now = Math.floor(Date.now() / 1000), maxAgeDays = 30): ActivationRequest {
  const msg = parseSign1(bytes, 'application/dpls-req+cbor');
  const r = msg.payload as any;
  if (!r || r.v !== 1 || !Buffer.isBuffer(r.signPublic) || r.signPublic.length !== 32 || !Buffer.isBuffer(r.kxPublic) || r.kxPublic.length !== 32)
    fail(DplsErrorCode.REQUEST_INVALID, 'malformed activation request');
  for (const f of ['deviceId', 'productId', 'productVersion', 'platform'])
    if (typeof r[f] !== 'string' || r[f].length === 0 || r[f].length > 200) fail(DplsErrorCode.REQUEST_INVALID, `bad field ${f}`);
  if (!keyId(r.signPublic).equals(msg.kid)) fail(DplsErrorCode.REQUEST_INVALID, 'kid does not match device key');
  verifySign1(msg, r.signPublic);
  if (deriveDeviceId(r.signPublic, r.kxPublic) !== r.deviceId) fail(DplsErrorCode.REQUEST_INVALID, 'device id does not match device keys');
  if (r.createdAt > now + DAY) fail(DplsErrorCode.REQUEST_INVALID, 'request is dated in the future');
  if (now - r.createdAt > maxAgeDays * DAY) fail(DplsErrorCode.REQUEST_INVALID, 'request has expired; generate a new one');
  return r as ActivationRequest;
}

// ------------------------------------------------------------------ .perm

export type LicenseType =
  | 'trial' | 'permanent' | 'subscription' | 'device' | 'user' | 'organization' | 'site' | 'network'
  | 'concurrent' | 'feature' | 'table' | 'record' | 'field' | 'geographic' | 'version' | 'usage'
  | 'educational' | 'developer' | 'distributor' | 'oem';

export interface TablePermission {
  access: 'read' | 'read-write';
  fields?: string[]; // field-level allow-list (FR-090); absent = all fields
  rowFilter?: string; // record-level restriction expression (FR-089), enforced by the data layer
}

export interface AuthorizedDevice {
  deviceId: string;
  kxPublic: Buffer;
}

export interface WrappedKey {
  keyId: string; // DEK id from the .edb header
  assetId: string;
  deviceId: string;
  enc: Buffer; // HPKE encapsulated key
  ct: Buffer; // HPKE ciphertext of the 32-byte DEK
}

export interface PermissionPayload {
  v: number;
  licenseId: string;
  issuerId: string;
  customerId: string;
  productId: string;
  edition: string;
  licenseType: LicenseType;
  issuedAt: number;
  notBefore: number; // activation date
  notAfter: number | null; // null = perpetual
  graceDays: number;
  devices: AuthorizedDevice[];
  maxDevices: number;
  users: string[];
  versions: { min?: string; max?: string };
  features: string[];
  tables: { [table: string]: TablePermission };
  datasets: string[];
  geo: string[]; // ISO 3166 codes or region ids
  usageLimit?: number;
  seats?: number; // concurrent / network licences: simultaneous leases a site licence server may grant (FR-085/086)
  offline: { maxClockSkewHours: number };
  keys: WrappedKey[];
  supersedes?: string; // previous licenseId on renewal / upgrade (BR-008)
}

export type PermissionSpec = Omit<PermissionPayload, 'v' | 'issuerId' | 'issuedAt' | 'keys' | 'licenseId'> & {
  licenseId?: string;
};

export interface DataKey {
  keyId: string;
  assetId: string;
  key: Buffer; // plaintext DEK, from the issuer's vault
}

function wrapInfo(licenseId: string, k: { keyId: string; assetId: string; deviceId: string }): Buffer {
  return Buffer.from(`dpls-perm-v1\x00${licenseId}\x00${k.keyId}\x00${k.assetId}\x00${k.deviceId}`, 'utf8');
}

export function newLicenseId(): string {
  const b = randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40; // UUIDv4 layout
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = b.toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export interface IssuerCredentials {
  certificate: Buffer; // .cert bytes
  cert: IssuerCertificate; // parsed
  privateKey: Buffer; // license signing key
}

/** FR-078 / FR-107: build and sign a .perm, wrapping each DEK for each authorised device. */
export function issuePermission(spec: PermissionSpec, dataKeys: DataKey[], issuer: IssuerCredentials, now = Math.floor(Date.now() / 1000)): { bytes: Buffer; payload: PermissionPayload } {
  if (!ed25519PublicFromPrivate(issuer.privateKey).equals(issuer.cert.publicKey)) throw new Error('issuer private key does not match certificate');
  if (!issuer.cert.usages.includes('license')) throw new Error('issuer certificate is not authorised to sign licences');
  if (spec.devices.length > spec.maxDevices) throw new Error(`devices (${spec.devices.length}) exceed maxDevices (${spec.maxDevices})`);
  if (spec.notAfter !== null && spec.notAfter <= spec.notBefore) throw new Error('notAfter must be after notBefore');
  enforceConstraints(issuer.cert, spec);
  const licenseId = spec.licenseId ?? newLicenseId();
  const keys: WrappedKey[] = [];
  for (const dev of spec.devices) {
    for (const dk of dataKeys) {
      if (dk.key.length !== 32) throw new Error('DEK must be 32 bytes');
      const meta = { keyId: dk.keyId, assetId: dk.assetId, deviceId: dev.deviceId };
      const { enc, ct } = sealBase(dev.kxPublic, wrapInfo(licenseId, meta), Buffer.alloc(0), dk.key);
      keys.push({ ...meta, enc, ct });
    }
  }
  const payload: PermissionPayload = { ...spec, v: PERM_FORMAT_VERSION, licenseId, issuerId: issuer.cert.issuerId, issuedAt: now, keys };
  if (payload.usageLimit === undefined) delete payload.usageLimit;
  if (payload.seats === undefined) delete payload.seats;
  if (payload.supersedes === undefined) delete payload.supersedes;
  const bytes = sign1('application/dpls-perm+cbor', payload as unknown as CborValue, keyId(issuer.cert.publicKey), issuer.privateKey, {
    'dpls.cert': issuer.certificate,
  });
  return { bytes, payload };
}

function enforceConstraints(cert: IssuerCertificate, p: Pick<PermissionPayload, 'productId' | 'maxDevices' | 'notBefore' | 'notAfter' | 'licenseType'>): void {
  const c = cert.constraints;
  if (!c) return;
  const deny = (m: string) => fail(DplsErrorCode.ISSUER_UNTRUSTED, `issuer ${cert.issuerId} not permitted: ${m}`);
  if (c.products && !c.products.includes(p.productId)) deny(`product ${p.productId}`);
  if (c.maxDevices !== undefined && p.maxDevices > c.maxDevices) deny(`maxDevices ${p.maxDevices} > ${c.maxDevices}`);
  if (c.licenseTypes && !c.licenseTypes.includes(p.licenseType)) deny(`license type ${p.licenseType}`);
  if (c.maxValidityDays !== undefined) {
    if (p.notAfter === null) deny('perpetual licences');
    else if ((p.notAfter - p.notBefore) / DAY > c.maxValidityDays) deny(`validity exceeds ${c.maxValidityDays} days`);
  }
}

export function compareVersions(a: string, b: string): number {
  const pa = a.split(/[.+-]/).slice(0, 3).map((x) => parseInt(x, 10) || 0);
  const pb = b.split(/[.+-]/).slice(0, 3).map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < 3; i++) if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) < (pb[i] ?? 0) ? -1 : 1;
  return 0;
}

export interface VerifyContext {
  trust: TrustStore;
  productId: string;
  productVersion?: string;
  deviceId?: string; // the verifying device; omit on the issuer side
  now?: number;
  revocations?: RevocationState;
}

export interface VerifiedPermission {
  payload: PermissionPayload;
  issuer: IssuerCertificate;
  status: 'valid' | 'grace';
  expiresAt: number | null;
}

function assertPermissionShape(p: any): void {
  const bad = (m: string) => fail(DplsErrorCode.FORMAT_INVALID, `permission payload: ${m}`);
  if (!p || typeof p !== 'object') bad('not a map');
  for (const f of ['licenseId', 'issuerId', 'customerId', 'productId', 'edition', 'licenseType']) if (typeof p[f] !== 'string') bad(f);
  for (const f of ['v', 'issuedAt', 'notBefore', 'graceDays', 'maxDevices']) if (!Number.isSafeInteger(p[f])) bad(f);
  if (p.notAfter !== null && !Number.isSafeInteger(p.notAfter)) bad('notAfter');
  for (const f of ['devices', 'users', 'features', 'datasets', 'geo', 'keys']) if (!Array.isArray(p[f])) bad(f);
  if (!p.versions || typeof p.versions !== 'object') bad('versions');
  if (!p.tables || typeof p.tables !== 'object' || Array.isArray(p.tables)) bad('tables');
  for (const d of p.devices) if (!d || typeof d.deviceId !== 'string' || !Buffer.isBuffer(d.kxPublic)) bad('devices[]');
  if (p.seats !== undefined && (!Number.isSafeInteger(p.seats) || p.seats < 1)) bad('seats');
  if (p.usageLimit !== undefined && (!Number.isSafeInteger(p.usageLimit) || p.usageLimit < 0)) bad('usageLimit');
  for (const k of p.keys)
    if (!k || typeof k.keyId !== 'string' || typeof k.assetId !== 'string' || typeof k.deviceId !== 'string' || !Buffer.isBuffer(k.enc) || !Buffer.isBuffer(k.ct)) bad('keys[]');
}

/** FR-101 / FR-200..FR-208 / §12.4: everything a client must check before granting access. */
export function verifyPermission(bytes: Buffer, ctx: VerifyContext): VerifiedPermission {
  const now = ctx.now ?? Math.floor(Date.now() / 1000);
  const msg = parseSign1(bytes, 'application/dpls-perm+cbor');
  const certBytes = msg.unprotected['dpls.cert'];
  if (!Buffer.isBuffer(certBytes)) fail(DplsErrorCode.ISSUER_UNTRUSTED, 'permission carries no issuer certificate');
  // The licence must have been issued while the issuer certificate was valid; check that against issuedAt after signature check.
  const p = msg.payload as any as PermissionPayload;
  assertPermissionShape(p);
  const trust: TrustStore = ctx.revocations
    ? { ...ctx.trust, revokedKeyIds: new Set([...(ctx.trust.revokedKeyIds ?? []), ...ctx.revocations.issuerKeyIds]) }
    : ctx.trust;
  const issuer = verifyCertificate(certBytes, trust, 'license', p.issuedAt);
  if (!keyId(issuer.publicKey).equals(msg.kid)) fail(DplsErrorCode.SIGNATURE_INVALID, 'kid does not match issuer certificate');
  verifySign1(msg, issuer.publicKey);

  if (p.v !== PERM_FORMAT_VERSION) fail(DplsErrorCode.FORMAT_UNSUPPORTED_VERSION, `perm v${p.v}`);
  if (p.issuerId !== issuer.issuerId) fail(DplsErrorCode.ISSUER_UNTRUSTED, 'issuerId does not match certificate');
  if (p.issuedAt > now + DAY) fail(DplsErrorCode.CLOCK_ROLLBACK, 'licence issued in the future: device clock is behind');
  enforceConstraints(issuer, p);
  if (p.productId !== ctx.productId) fail(DplsErrorCode.PRODUCT_MISMATCH, `licence is for ${p.productId}`);
  if (ctx.productVersion) {
    if (p.versions.min && compareVersions(ctx.productVersion, p.versions.min) < 0) fail(DplsErrorCode.VERSION_UNSUPPORTED, `requires >= ${p.versions.min}`);
    if (p.versions.max && compareVersions(ctx.productVersion, p.versions.max) > 0) fail(DplsErrorCode.VERSION_UNSUPPORTED, `licensed up to ${p.versions.max}`);
  }
  if (ctx.deviceId && !p.devices.some((d) => d.deviceId === ctx.deviceId)) fail(DplsErrorCode.DEVICE_UNAUTHORIZED, 'this device is not authorised by the licence');
  if (p.devices.length > p.maxDevices) fail(DplsErrorCode.FORMAT_INVALID, 'device list exceeds maxDevices');
  if (ctx.revocations?.licenses.has(p.licenseId)) fail(DplsErrorCode.LICENSE_REVOKED, `licence ${p.licenseId} has been revoked`);
  if (ctx.deviceId && ctx.revocations?.devices.has(ctx.deviceId)) fail(DplsErrorCode.LICENSE_REVOKED, 'this device has been deactivated');

  if (now < p.notBefore) fail(DplsErrorCode.LICENSE_NOT_YET_VALID, `valid from ${new Date(p.notBefore * 1000).toISOString()}`);
  let status: 'valid' | 'grace' = 'valid';
  if (p.notAfter !== null && now > p.notAfter) {
    if (now > p.notAfter + p.graceDays * DAY) fail(DplsErrorCode.LICENSE_EXPIRED, `expired ${new Date(p.notAfter * 1000).toISOString()}`);
    status = 'grace';
  }
  return { payload: p, issuer, status, expiresAt: p.notAfter };
}

/** FR-209: unwrap the DEK for `keyId` addressed to this device. Call only after verifyPermission. */
export function unwrapDataKey(p: PermissionPayload, dev: { deviceId: string; kxPrivate: Buffer }, dekId: string): Buffer {
  const w = p.keys.find((k) => k.keyId === dekId && k.deviceId === dev.deviceId);
  if (!w) fail(DplsErrorCode.PERMISSION_DENIED, `licence grants no key ${dekId} for this device`);
  const dek = openBase(dev.kxPrivate, w.enc, wrapInfo(p.licenseId, w), Buffer.alloc(0), w.ct);
  if (!dek || dek.length !== 32) fail(DplsErrorCode.DECRYPTION_FAILED, 'could not unwrap data key (wrong device key?)');
  return dek;
}

// ------------------------------------------------------------------ .rev

export interface RevocationList {
  v: 1;
  issuerId: string;
  seq: number; // strictly increasing; lists are cumulative
  issuedAt: number;
  licenses: string[];
  devices: string[];
  issuerKeyIds: string[]; // hex kids of compromised issuer keys (FR-070)
}

export interface RevocationState {
  seq: number;
  licenses: Set<string>;
  devices: Set<string>;
  issuerKeyIds: Set<string>;
}

export function emptyRevocationState(): RevocationState {
  return { seq: -1, licenses: new Set(), devices: new Set(), issuerKeyIds: new Set() };
}

export function issueRevocationList(list: Omit<RevocationList, 'v' | 'issuerId'>, issuer: IssuerCredentials): Buffer {
  if (!issuer.cert.usages.includes('revocation')) throw new Error('issuer certificate is not authorised to sign revocations');
  const payload: RevocationList = { v: 1, issuerId: issuer.cert.issuerId, ...list };
  return sign1('application/dpls-rev+cbor', payload as unknown as CborValue, keyId(issuer.cert.publicKey), issuer.privateKey, { 'dpls.cert': issuer.certificate });
}

/**
 * FR-208 / §13.2: verify a .rev and merge it into `state`.
 *
 * Merging is a set union, so an older or replayed list can never undo a
 * revocation, and a list with an inflated `seq` cannot shut out later lists
 * (security review finding 2). Issuer keys already revoked in `state` may not
 * sign further lists, and constrained (distributor) certificates may not sign
 * revocation lists at all. Returns `state` itself when nothing changed.
 */
export function importRevocationList(bytes: Buffer, trust: TrustStore, state: RevocationState, now = Math.floor(Date.now() / 1000)): RevocationState {
  const msg = parseSign1(bytes, 'application/dpls-rev+cbor');
  const certBytes = msg.unprotected['dpls.cert'];
  if (!Buffer.isBuffer(certBytes)) fail(DplsErrorCode.ISSUER_UNTRUSTED, 'revocation list carries no certificate');
  const r = msg.payload as any as RevocationList;
  const revokedKeyIds = new Set([...(trust.revokedKeyIds ?? []), ...state.issuerKeyIds]);
  const issuer = verifyCertificate(certBytes, { ...trust, revokedKeyIds }, 'revocation', typeof r?.issuedAt === 'number' ? r.issuedAt : now);
  if (issuer.constraints) fail(DplsErrorCode.ISSUER_UNTRUSTED, `constrained issuer ${issuer.issuerId} may not sign revocation lists`);
  if (!keyId(issuer.publicKey).equals(msg.kid)) fail(DplsErrorCode.SIGNATURE_INVALID, 'kid mismatch');
  verifySign1(msg, issuer.publicKey);
  if (r.v !== 1 || !Number.isSafeInteger(r.seq) || !Array.isArray(r.licenses) || !Array.isArray(r.devices) || !Array.isArray(r.issuerKeyIds))
    fail(DplsErrorCode.FORMAT_INVALID, 'malformed revocation list');
  for (const x of [...r.licenses, ...r.devices, ...r.issuerKeyIds]) if (typeof x !== 'string') fail(DplsErrorCode.FORMAT_INVALID, 'malformed revocation list');
  const adds = r.licenses.some((x) => !state.licenses.has(x)) || r.devices.some((x) => !state.devices.has(x)) || r.issuerKeyIds.some((x) => !state.issuerKeyIds.has(x));
  if (!adds && r.seq <= state.seq) return state;
  return {
    seq: Math.max(state.seq, r.seq),
    licenses: new Set([...state.licenses, ...r.licenses]),
    devices: new Set([...state.devices, ...r.devices]),
    issuerKeyIds: new Set([...state.issuerKeyIds, ...r.issuerKeyIds]),
  };
}

/** The `seq` of a signed list without verifying it (ordering only); -1 when unreadable. */
export function revocationSeq(bytes: Buffer): number {
  try {
    const r = parseSign1(bytes, 'application/dpls-rev+cbor').payload as any;
    return Number.isSafeInteger(r?.seq) ? r.seq : -1;
  } catch {
    return -1;
  }
}

/**
 * Rebuild revocation state from every stored list. Lists signed by a key that
 * some list revokes are dropped, so revoking a stolen issuer key also discards
 * whatever was signed with it. Returns the state and the lists that were used.
 */
export function rebuildRevocations(lists: Buffer[], trust: TrustStore, now = Math.floor(Date.now() / 1000)): { state: RevocationState; used: Buffer[] } {
  const ordered = [...lists].sort((a, b) => revocationSeq(a) - revocationSeq(b));
  let revoked = new Set(trust.revokedKeyIds ?? []);
  for (;;) {
    let state = emptyRevocationState();
    const used: Buffer[] = [];
    for (const b of ordered) {
      try {
        state = importRevocationList(b, { ...trust, revokedKeyIds: revoked }, state, now);
        used.push(b);
      } catch {
        // unverifiable, or signed by a revoked key: ignore
      }
    }
    const learned = [...state.issuerKeyIds].filter((k) => !revoked.has(k));
    if (learned.length === 0) return { state, used };
    revoked = new Set([...revoked, ...learned]);
  }
}
