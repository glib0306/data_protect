/**
 * Site licence leases (FR-085 concurrent, FR-086 network, FR-094 usage).
 *
 * A site licence server is an ordinary DPLS device that holds a .perm of type
 * network / concurrent (with `seats`). Workstations on the LAN ask it for a
 * short-lived lease:
 *
 *   lease request  COSE_Sign1 by the workstation's device key (proof of possession),
 *                  action: acquire | release | usage
 *   lease          COSE_Sign1 by the SERVER's device key, carrying in its
 *                  unprotected header the server's .perm, its public keys and
 *                  the newest .rev; the data keys are HPKE-wrapped to the
 *                  workstation's X25519 key.
 *
 * A workstation trusts a lease only if (1) the .perm verifies against its
 * root anchors for the server's device id, (2) that device id is derived from
 * the public keys that signed the lease, and (3) the lease names this
 * workstation and has not expired. Plain HTTP on the LAN is therefore enough:
 * an eavesdropper sees only wrapped keys, and a fake server cannot produce a
 * licence signed by the issuer.
 */
import { CborValue } from './cbor';
import { parseSign1, sign1, verifySign1 } from './cose';
import { DplsErrorCode, fail } from './errors';
import { openBase, sealBase } from './hpke';
import { DeviceIdentity, RevocationState, VerifiedPermission, deriveDeviceId, verifyPermission } from './license';
import { randomBytes } from './primitives';
import { TrustStore, keyId } from './trust';

export const LEASE_REQ_CTY = 'application/dpls-lease-req+cbor';
export const LEASE_CTY = 'application/dpls-lease+cbor';
const REQUEST_WINDOW = 300; // seconds a lease request stays valid (replay window)

export type LeaseAction = 'acquire' | 'release' | 'usage';

export interface LeaseRequest {
  v: 1;
  action: LeaseAction;
  deviceId: string;
  signPublic: Buffer;
  kxPublic: Buffer;
  productId: string;
  productVersion: string;
  user?: string;
  units?: number; // action 'usage'
  createdAt: number;
  nonce: Buffer;
}

export interface LeaseKey {
  keyId: string;
  assetId: string;
  enc: Buffer;
  ct: Buffer;
}

export interface Lease {
  v: 1;
  leaseId: string;
  licenseId: string;
  productId: string;
  serverDeviceId: string;
  clientDeviceId: string;
  user?: string;
  issuedAt: number;
  expiresAt: number;
  seats: number | null;
  seatsInUse: number;
  usageRemaining: number | null;
  keys: LeaseKey[];
}

export function createLeaseRequest(
  dev: DeviceIdentity,
  info: { action: LeaseAction; productId: string; productVersion: string; user?: string; units?: number },
  now = Math.floor(Date.now() / 1000),
): Buffer {
  const r: LeaseRequest = {
    v: 1, action: info.action, deviceId: dev.deviceId, signPublic: dev.signPublic, kxPublic: dev.kxPublic, productId: info.productId,
    productVersion: info.productVersion, createdAt: now, nonce: randomBytes(16),
    ...(info.user ? { user: info.user } : {}),
    ...(info.units !== undefined ? { units: info.units } : {}),
  };
  return sign1(LEASE_REQ_CTY, r as unknown as CborValue, keyId(dev.signPublic), dev.signPrivate);
}

/** Server side: authenticate a lease request. Replays are refused by the caller's nonce cache within the window. */
export function verifyLeaseRequest(bytes: Buffer, now = Math.floor(Date.now() / 1000)): LeaseRequest {
  const msg = parseSign1(bytes, LEASE_REQ_CTY);
  const r = msg.payload as any;
  if (!r || r.v !== 1 || !['acquire', 'release', 'usage'].includes(r.action) || !Buffer.isBuffer(r.signPublic) || r.signPublic.length !== 32 ||
      !Buffer.isBuffer(r.kxPublic) || r.kxPublic.length !== 32 || !Buffer.isBuffer(r.nonce) || r.nonce.length !== 16 || !Number.isSafeInteger(r.createdAt))
    fail(DplsErrorCode.REQUEST_INVALID, 'malformed lease request');
  for (const f of ['deviceId', 'productId', 'productVersion']) if (typeof r[f] !== 'string' || !r[f] || r[f].length > 200) fail(DplsErrorCode.REQUEST_INVALID, `bad field ${f}`);
  if (r.user !== undefined && (typeof r.user !== 'string' || r.user.length > 200)) fail(DplsErrorCode.REQUEST_INVALID, 'bad user');
  if (r.units !== undefined && (!Number.isSafeInteger(r.units) || r.units < 1 || r.units > 1_000_000)) fail(DplsErrorCode.REQUEST_INVALID, 'bad units');
  if (!keyId(r.signPublic).equals(msg.kid)) fail(DplsErrorCode.REQUEST_INVALID, 'kid does not match device key');
  verifySign1(msg, r.signPublic);
  if (deriveDeviceId(r.signPublic, r.kxPublic) !== r.deviceId) fail(DplsErrorCode.REQUEST_INVALID, 'device id does not match device keys');
  if (Math.abs(now - r.createdAt) > REQUEST_WINDOW) fail(DplsErrorCode.REQUEST_INVALID, 'lease request is too old or dated in the future (check the clocks)');
  return r as LeaseRequest;
}

function leaseInfo(leaseId: string, k: { keyId: string; assetId: string }, clientDeviceId: string): Buffer {
  return Buffer.from(`dpls-lease-v1\x00${leaseId}\x00${k.keyId}\x00${k.assetId}\x00${clientDeviceId}`, 'utf8');
}

/** Server side: sign a lease, wrapping each data key to the workstation. */
export function issueLease(
  server: DeviceIdentity,
  perm: Buffer,
  rev: Buffer | null,
  l: Omit<Lease, 'v' | 'keys' | 'leaseId'> & { leaseId?: string },
  dataKeys: { keyId: string; assetId: string; key: Buffer }[],
  clientKx: Buffer,
): Buffer {
  const leaseId = l.leaseId ?? randomBytes(16).toString('hex');
  const keys = dataKeys.map((k) => {
    const { enc, ct } = sealBase(clientKx, leaseInfo(leaseId, k, l.clientDeviceId), Buffer.alloc(0), k.key);
    return { keyId: k.keyId, assetId: k.assetId, enc, ct };
  });
  const lease: Lease = { ...l, v: 1, leaseId, keys };
  if (lease.user === undefined) delete lease.user;
  const unprotected: { [k: string]: CborValue } = { 'dpls.perm': perm, 'dpls.server': [server.signPublic, server.kxPublic] };
  if (rev) unprotected['dpls.rev'] = rev;
  return sign1(LEASE_CTY, lease as unknown as CborValue, keyId(server.signPublic), server.signPrivate, unprotected);
}

export interface VerifiedLease {
  lease: Lease;
  permission: VerifiedPermission;
  permBytes: Buffer;
  revBytes: Buffer | null;
}

/** Workstation side: everything that must hold before a lease is used. */
export function verifyLease(
  bytes: Buffer,
  ctx: { trust: TrustStore; productId: string; productVersion: string; clientDeviceId: string; revocations?: RevocationState; now?: number },
): VerifiedLease {
  const now = ctx.now ?? Math.floor(Date.now() / 1000);
  const msg = parseSign1(bytes, LEASE_CTY);
  const perm = msg.unprotected['dpls.perm'];
  const srv = msg.unprotected['dpls.server'] as unknown;
  const rev = msg.unprotected['dpls.rev'];
  if (!Buffer.isBuffer(perm) || !Array.isArray(srv) || srv.length !== 2 || !Buffer.isBuffer(srv[0]) || !Buffer.isBuffer(srv[1]))
    fail(DplsErrorCode.LEASE_INVALID, 'lease does not carry the server licence and keys');
  const [signPublic, kxPublic] = srv as [Buffer, Buffer];
  if (!keyId(signPublic).equals(msg.kid)) fail(DplsErrorCode.LEASE_INVALID, 'lease kid does not match the server key');
  verifySign1(msg, signPublic);
  const l = msg.payload as any as Lease;
  if (!l || l.v !== 1 || typeof l.leaseId !== 'string' || !Array.isArray(l.keys) || !Number.isSafeInteger(l.expiresAt) || !Number.isSafeInteger(l.issuedAt))
    fail(DplsErrorCode.LEASE_INVALID, 'malformed lease');
  const serverDeviceId = deriveDeviceId(signPublic, kxPublic);
  if (l.serverDeviceId !== serverDeviceId) fail(DplsErrorCode.LEASE_INVALID, 'lease server id does not match its keys');
  // The server's own licence: signed by the issuer, for this product and version, and naming the server device.
  const permission = verifyPermission(perm, { trust: ctx.trust, productId: ctx.productId, productVersion: ctx.productVersion, deviceId: serverDeviceId, revocations: ctx.revocations, now });
  const p = permission.payload;
  if ((p.licenseType !== 'network' && p.licenseType !== 'concurrent') || p.seats === undefined)
    fail(DplsErrorCode.LEASE_INVALID, `a ${p.licenseType} licence without a seat count cannot be shared over the network`);
  if (l.licenseId !== p.licenseId || l.productId !== p.productId) fail(DplsErrorCode.LEASE_INVALID, 'lease does not match the server licence');
  if (l.clientDeviceId !== ctx.clientDeviceId) fail(DplsErrorCode.LEASE_INVALID, 'lease was issued to another workstation');
  if (l.issuedAt > now + 300) fail(DplsErrorCode.CLOCK_ROLLBACK, 'lease issued in the future: check the clocks');
  if (now >= l.expiresAt) fail(DplsErrorCode.LEASE_INVALID, 'lease has expired');
  if (l.seatsInUse > p.seats) fail(DplsErrorCode.LEASE_INVALID, 'server reports more seats in use than licensed');
  return { lease: l, permission, permBytes: perm, revBytes: Buffer.isBuffer(rev) ? rev : null };
}

export function unwrapLeaseKey(l: Lease, dev: { deviceId: string; kxPrivate: Buffer }, dekId: string): Buffer {
  const k = l.keys.find((x) => x.keyId === dekId);
  if (!k) fail(DplsErrorCode.PERMISSION_DENIED, `lease grants no key ${dekId}`);
  const dek = openBase(dev.kxPrivate, k.enc, leaseInfo(l.leaseId, k, dev.deviceId), Buffer.alloc(0), k.ct);
  if (!dek || dek.length !== 32) fail(DplsErrorCode.DECRYPTION_FAILED, 'could not unwrap the leased key');
  return dek;
}
