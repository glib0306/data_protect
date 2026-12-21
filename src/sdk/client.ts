/**
 * DPLS Universal SDK — Node.js reference implementation (SRS §16, FR-200..FR-225).
 *
 * This is the customer-side half: it holds the device identity, imports
 * .perm / .rev files, enforces entitlements and decrypts protected content.
 * It contains NO issuer private keys; it trusts only the root public keys it
 * is configured with (§11.3).
 *
 * Device private keys are kept in `<stateDir>/device.cbor`, protected with
 * Windows DPAPI by default on Windows (see keystore.ts, FR-073).
 */
import * as fs from 'fs';
import * as http from 'http';
import * as path from 'path';
import { decode, encode } from '../core/cbor';
import { decryptFile, decryptToBuffer, readEdbHeader } from '../core/edb';
import { Lease, LeaseAction, VerifiedLease, createLeaseRequest, unwrapLeaseKey, verifyLease } from '../core/lease';
import { DplsError, DplsErrorCode, fail } from '../core/errors';
import {
  DeviceIdentity,
  PermissionPayload,
  RevocationState,
  VerifiedPermission,
  createActivationRequest as buildRequest,
  emptyRevocationState,
  generateDeviceIdentity,
  importRevocationList as mergeRevocations,
  rebuildRevocations,
  unwrapDataKey,
  verifyPermission as verifyPerm,
} from '../core/license';
import { InstallState, PackageManifest, installPackage, verifyPackage as verifyPkg } from '../core/pkg';
import { constantTimeEqual, hmacSha256, hkdf, sha256, wipe } from '../core/primitives';
import { TrustAnchor, keyId } from '../core/trust';
import { KeyProtection, loadDevice, saveDevice } from './keystore';

export interface SdkConfig {
  stateDir: string;
  productId: string;
  productVersion: string;
  platform?: string;
  trustAnchors: TrustAnchor[];
  /** Allowed backwards clock movement before CLOCK_ROLLBACK, seconds. Default 1 day. */
  clockTolerance?: number;
  /** Device key storage: 'auto' (DPAPI on Windows, else file), 'dpapi' or 'file'. Env DPLS_KEY_PROTECTION overrides the default. */
  keyProtection?: KeyProtection;
}

export type LicenseStatus = 'unlicensed' | 'valid' | 'grace' | 'expired' | 'revoked' | 'invalid';

function monotonicSeconds(): number {
  return Number(process.hrtime.bigint() / BigInt(1_000_000_000));
}

export interface LeaseInfo {
  server: string;
  leaseId: string;
  expiresAt: number;
  seats: number | null;
  seatsInUse: number;
  usageRemaining: number | null;
}

export interface OpenHandle {
  path: string;
  keyId: string;
}

export class DplsClient {
  private device: DeviceIdentity | null = null;
  private revocations: RevocationState = emptyRevocationState();
  private permBytes: Buffer | null = null;
  private verified: VerifiedPermission | null = null;
  private usage = 0;
  private open = new Map<string, Buffer>();
  private lease: (VerifiedLease & { server: string; user?: string; monoDeadline: number }) | null = null;

  private constructor(private readonly cfg: SdkConfig) {}

  // ---------------------------------------------------------------- lifecycle

  /** initialize(): load device identity, revocations and any installed licence. */
  static initialize(cfg: SdkConfig): DplsClient {
    const c = new DplsClient(cfg);
    fs.mkdirSync(cfg.stateDir, { recursive: true });
    c.device = c.loadDevice();
    c.revocations = c.loadRevocations();
    c.checkClock();
    if (fs.existsSync(c.p('license.perm'))) {
      c.permBytes = fs.readFileSync(c.p('license.perm'));
      try {
        c.verified = c.verify(c.permBytes);
      } catch {
        c.verified = null;
      }
    }
    return c;
  }

  shutdown(): void {
    for (const k of this.open.values()) wipe(k);
    this.open.clear();
    if (this.device) wipe(this.device.signPrivate, this.device.kxPrivate);
    this.device = null;
    this.verified = null;
  }

  private p(name: string): string {
    return path.join(this.cfg.stateDir, name);
  }

  // ---------------------------------------------------------------- device

  /** generateDeviceKeys(): create the device identity once (FR-110). */
  generateDeviceKeys(): string {
    if (this.device) return this.device.deviceId;
    const d = generateDeviceIdentity();
    saveDevice(this.p('device.cbor'), d, this.cfg.keyProtection);
    this.device = d;
    this.checkClock(); // start recording trusted time from first use
    return d.deviceId;
  }

  private loadDevice(): DeviceIdentity | null {
    if (!fs.existsSync(this.p('device.cbor'))) return null;
    return loadDevice(this.p('device.cbor'));
  }

  get deviceId(): string | null {
    return this.device?.deviceId ?? null;
  }

  private requireDevice(): DeviceIdentity {
    if (!this.device) fail(DplsErrorCode.DEVICE_UNAUTHORIZED, 'no device identity; call generateDeviceKeys() first');
    return this.device;
  }

  /** createActivationRequest(): bytes to save as .req and carry to the issuer (FR-111, FR-212). */
  createActivationRequest(customerRef?: string): Buffer {
    const d = this.requireDevice();
    return buildRequest(d, { productId: this.cfg.productId, productVersion: this.cfg.productVersion, platform: this.cfg.platform ?? process.platform, customerRef });
  }

  // ---------------------------------------------------------------- clock (FR-215)

  private clockKey(): Buffer {
    return hkdf(this.requireDevice().kxPrivate, Buffer.from('dpls-clock'), Buffer.from('v1'), 32);
  }

  /**
   * Records the latest time seen and fails if the clock moved back beyond the
   * tolerance. This is a mitigation only: an attacker who controls the device
   * and can read the state directory can defeat it (SRS §13.2, §26).
   */
  private checkClock(): number {
    const now = Math.floor(Date.now() / 1000);
    if (!this.device) return now;
    const f = this.p('clock.cbor');
    let last = 0;
    if (fs.existsSync(f)) {
      const s = decode(fs.readFileSync(f)) as any;
      const mac = hmacSha256(this.clockKey(), encode({ last: s.last }));
      if (!Buffer.isBuffer(s.mac) || !constantTimeEqual(mac, s.mac)) fail(DplsErrorCode.CLOCK_ROLLBACK, 'clock state has been tampered with');
      last = s.last;
    }
    if (now + (this.cfg.clockTolerance ?? 86400) < last) fail(DplsErrorCode.CLOCK_ROLLBACK, 'system clock has been moved backwards');
    const newest = Math.max(now, last);
    fs.writeFileSync(f, encode({ last: newest, mac: hmacSha256(this.clockKey(), encode({ last: newest })) }), { mode: 0o600 });
    return newest;
  }

  // ---------------------------------------------------------------- licences

  private verify(bytes: Buffer): VerifiedPermission {
    const now = this.checkClock();
    return verifyPerm(bytes, {
      trust: { anchors: this.cfg.trustAnchors },
      productId: this.cfg.productId,
      productVersion: this.cfg.productVersion,
      deviceId: this.requireDevice().deviceId,
      revocations: this.revocations,
      now,
    });
  }

  /** loadPermission() + verifyPermission(): verify without installing. */
  verifyPermission(bytes: Buffer): VerifiedPermission {
    return this.verify(bytes);
  }

  /** activateLicense() / importRenewedPermission(): verify, then install atomically (FR-213). */
  activateLicense(bytes: Buffer): VerifiedPermission {
    const v = this.verify(bytes);
    if (this.verified && v.payload.issuedAt < this.verified.payload.issuedAt && v.payload.licenseId !== this.verified.payload.licenseId)
      fail(DplsErrorCode.FORMAT_INVALID, 'refusing to replace the installed licence with an older one');
    const tmp = this.p('license.perm.tmp');
    fs.writeFileSync(tmp, bytes, { mode: 0o600 });
    fs.renameSync(tmp, this.p('license.perm'));
    this.permBytes = bytes;
    this.verified = v;
    return v;
  }

  /** importRevocationList(): merge a signed .rev and re-check the installed licence. */
  importRevocationList(bytes: Buffer): void {
    const next = mergeRevocations(bytes, { anchors: this.cfg.trustAnchors }, this.revocations);
    if (next === this.revocations) return; // adds nothing new (replay or older list)
    // Every list that added something is kept in revocations.d/, and the state is rebuilt from all of
    // them at start-up, so it can't be edited locally and a list with a huge seq can't hide later ones.
    const dir = this.p('revocations.d');
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const f = path.join(dir, `${sha256(bytes).toString('hex').slice(0, 32)}.rev`);
    fs.writeFileSync(f + '.tmp', bytes, { mode: 0o600 });
    fs.renameSync(f + '.tmp', f);
    if (next.seq > this.revocations.seq) {
      // The newest list is also forwarded to workstations by a site licence server.
      const top = this.p('revocations.rev');
      fs.writeFileSync(top + '.tmp', bytes, { mode: 0o600 });
      fs.renameSync(top + '.tmp', top);
    }
    this.revocations = this.loadRevocations();
    if (this.permBytes) {
      try {
        this.verified = this.verify(this.permBytes);
      } catch {
        this.verified = null;
        for (const k of this.open.values()) wipe(k);
        this.open.clear();
      }
    }
  }

  private loadRevocations(): RevocationState {
    // Only signed lists are stored; state is rebuilt from them so it cannot be edited locally.
    const lists: Buffer[] = [];
    const top = this.p('revocations.rev');
    if (fs.existsSync(top)) lists.push(fs.readFileSync(top));
    const dir = this.p('revocations.d');
    if (fs.existsSync(dir)) for (const n of fs.readdirSync(dir).sort()) if (n.endsWith('.rev')) lists.push(fs.readFileSync(path.join(dir, n)));
    return rebuildRevocations(lists, { anchors: this.cfg.trustAnchors }).state;
  }

  getLicenseStatus(): { status: LicenseStatus; code?: DplsErrorCode; source?: 'local' | 'lease' } {
    if (!this.permBytes) {
      if (this.leaseUsable()) return { status: this.leaseRevoked() ? 'revoked' : this.lease!.permission.status, source: 'lease' };
      return { status: 'unlicensed' };
    }
    try {
      const v = this.verify(this.permBytes);
      this.verified = v;
      return { status: v.status };
    } catch (e) {
      const code = e instanceof DplsError ? e.code : undefined;
      if (code === DplsErrorCode.LICENSE_EXPIRED) return { status: 'expired', code };
      if (code === DplsErrorCode.LICENSE_REVOKED) return { status: 'revoked', code };
      return { status: 'invalid', code };
    }
  }

  /** getLicenseInfo(): the entitlement summary, without key material. */
  getLicenseInfo(): Omit<PermissionPayload, 'keys' | 'devices'> & { deviceCount: number } {
    const p = this.requireLicense();
    const { keys, devices, ...rest } = p;
    return { ...rest, deviceCount: devices.length };
  }

  private requireLicense(): PermissionPayload {
    if (!this.permBytes && this.leaseUsable()) {
      if (this.leaseRevoked()) fail(DplsErrorCode.LICENSE_REVOKED, 'the site licence or this workstation has been revoked');
      return this.lease!.permission.payload;
    }
    const s = this.getLicenseStatus();
    if (!this.verified || (s.status !== 'valid' && s.status !== 'grace')) fail(s.code ?? DplsErrorCode.PERMISSION_DENIED, `no usable licence (${s.status})`);
    return this.verified.payload;
  }

  /**
   * checkPermission(): feature / table / field / dataset / region checks (FR-211).
   *   checkPermission({ feature: 'export' })
   *   checkPermission({ table: 'crops', field: 'yield', write: false })
   */
  checkPermission(q: { feature?: string; table?: string; field?: string; write?: boolean; dataset?: string; region?: string; user?: string }): boolean {
    const p = this.requireLicense();
    if (q.feature !== undefined && !p.features.includes(q.feature) && !p.features.includes('*')) return false;
    if (q.dataset !== undefined && !p.datasets.includes(q.dataset) && !p.datasets.includes('*')) return false;
    if (q.region !== undefined && p.geo.length > 0 && !p.geo.includes(q.region)) return false;
    if (q.user !== undefined && p.users.length > 0 && !p.users.includes(q.user)) return false;
    if (q.table !== undefined) {
      const t = p.tables[q.table] ?? p.tables['*'];
      if (!t) return false;
      if (q.write && t.access !== 'read-write') return false;
      if (q.field !== undefined && t.fields && !t.fields.includes(q.field)) return false;
    }
    return true;
  }

  /** Row filter (record-level permission) the data layer must apply for a table, if any. */
  rowFilter(table: string): string | undefined {
    const p = this.requireLicense();
    return (p.tables[table] ?? p.tables['*'])?.rowFilter;
  }

  /** Usage-limited licences (FR-094). Local counting only: not tamper-proof offline (§26). With a lease use reportUsage(). */
  consumeUsage(n = 1): number {
    const p = this.requireLicense();
    if (this.leaseMode() && p.usageLimit !== undefined) fail(DplsErrorCode.PERMISSION_DENIED, 'usage is counted by the site licence server: call reportUsage()');
    if (p.usageLimit !== undefined && this.usage + n > p.usageLimit) fail(DplsErrorCode.PERMISSION_DENIED, 'usage limit reached');
    this.usage += n;
    return p.usageLimit === undefined ? Infinity : p.usageLimit - this.usage;
  }

  // ---------------------------------------------------------------- protected content

  private dekFor(edbPath: string): { dek: Buffer; keyId: string } {
    const p = this.requireLicense();
    const { header } = readEdbHeader(edbPath);
    const cached = this.open.get(header.keyId);
    if (cached) return { dek: cached, keyId: header.keyId };
    const dek = this.leaseMode() ? unwrapLeaseKey(this.lease!.lease, this.requireDevice(), header.keyId) : unwrapDataKey(p, this.requireDevice(), header.keyId);
    this.open.set(header.keyId, dek);
    return { dek, keyId: header.keyId };
  }

  /** readProtectedResource(): authenticated in-memory decryption of a small .edb. */
  readProtectedResource(edbPath: string): Buffer {
    return decryptToBuffer(edbPath, this.dekFor(edbPath).dek);
  }

  /**
   * openEncryptedDatabase(): decrypts an .edb-wrapped SQLite file to `workPath`
   * (which the application should place on encrypted/ephemeral storage) and
   * returns a handle; closeProtectedDatabase() shreds it.
   *
   * With SQLCipher (SRS §11.1) the DEK is instead passed to the driver as its
   * raw key and no plaintext copy exists; see docs/ARCHITECTURE.md §5.
   */
  openEncryptedDatabase(edbPath: string, workPath: string): OpenHandle {
    const { dek, keyId } = this.dekFor(edbPath);
    decryptFile(edbPath, workPath, dek);
    return { path: workPath, keyId };
  }

  /**
   * Open a SQLCipher-protected product database (asset format "sqlcipher")
   * directly with the unwrapped key: no plaintext copy is ever written.
   * Returns a read-only better-sqlite3 handle; close it with db.close().
   * Use checkPermission()/rowFilter() to enforce table, field and record rights
   * in the queries the application runs.
   */
  openProtectedSqlite(dbPath: string, assetId: string): import('better-sqlite3').Database {
    const p = this.requireLicense();
    let dek: Buffer;
    if (this.leaseMode()) {
      const k = this.lease!.lease.keys.find((x) => x.assetId === assetId);
      if (!k) fail(DplsErrorCode.PERMISSION_DENIED, `lease grants no access to asset ${assetId}`);
      dek = unwrapLeaseKey(this.lease!.lease, this.requireDevice(), k.keyId);
    } else {
      const w = p.keys.find((k) => k.assetId === assetId && k.deviceId === this.requireDevice().deviceId);
      if (!w) fail(DplsErrorCode.PERMISSION_DENIED, `licence grants no access to asset ${assetId}`);
      dek = unwrapDataKey(p, this.requireDevice(), w.keyId);
    }
    // Loaded lazily so the SDK works without the native module when only .edb files are used.
    const { openEncryptedDb } = require('../mgmt/db') as typeof import('../mgmt/db');
    try {
      return openEncryptedDb(dbPath, dek, { readonly: true, fileMustExist: true });
    } catch (e) {
      fail(DplsErrorCode.DECRYPTION_FAILED, (e as Error).message);
    } finally {
      wipe(dek);
    }
  }

  // ---------------------------------------------------------------- packages (§16.2 verifyPackage / applyUpdate)

  /** Verify a .pkg/.upd: issuer chain, signature, product, SDK compatibility and every file hash. */
  verifyPackage(file: string, sdkVersion?: string): PackageManifest {
    return verifyPkg(file, { trust: { anchors: this.cfg.trustAnchors }, productId: this.cfg.productId, sdkVersion });
  }

  /** Install a full package or apply an update into `installDir`, atomically, with rollback protection. */
  applyUpdate(file: string, installDir: string, sdkVersion?: string): InstallState {
    return installPackage(file, installDir, { trust: { anchors: this.cfg.trustAnchors }, productId: this.cfg.productId, sdkVersion });
  }

  // ---------------------------------------------------------------- site licence server leases (FR-085/086/094)

  get stateDirectory(): string {
    return this.cfg.stateDir;
  }

  private leaseMode(): boolean {
    return !this.permBytes && this.leaseUsable();
  }

  private leaseRevoked(): boolean {
    const l = this.lease!;
    return (
      this.revocations.licenses.has(l.permission.payload.licenseId) ||
      this.revocations.devices.has(l.lease.clientDeviceId) ||
      this.revocations.devices.has(l.lease.serverDeviceId) ||
      this.revocations.issuerKeyIds.has(keyId(l.permission.issuer.publicKey).toString('hex'))
    );
  }

  private leaseUsable(): boolean {
    // Both clocks must agree: the wall clock against the lease's expiry, and a monotonic clock started when
    // the lease arrived, so setting the system clock back cannot stretch a lease (security review finding 6).
    return !!this.lease && Math.floor(Date.now() / 1000) < this.lease.lease.expiresAt && monotonicSeconds() < this.lease.monoDeadline;
  }

  private async leaseCall(server: string, action: LeaseAction, extra: { user?: string; units?: number } = {}): Promise<Buffer | null> {
    const dev = this.requireDevice();
    const body = createLeaseRequest(dev, { action, productId: this.cfg.productId, productVersion: this.cfg.productVersion, ...extra });
    const url = new URL('/v1/lease', server);
    if (url.protocol !== 'http:') throw new Error('licence server URL must be http://host:port (leases are signed and encrypted end to end)');
    const { status, type, data } = await new Promise<{ status: number; type: string; data: Buffer }>((resolve, reject) => {
      const req = http.request(
        { host: url.hostname, port: url.port || 80, path: url.pathname, method: 'POST', headers: { 'Content-Type': 'application/cbor', 'Content-Length': body.length }, timeout: 15_000 },
        (res) => {
          const chunks: Buffer[] = [];
          let size = 0;
          res.on('data', (c: Buffer) => {
            size += c.length;
            if (size > 4 * 1024 * 1024) req.destroy(new Error('licence server reply too large'));
            else chunks.push(c);
          });
          res.on('end', () => resolve({ status: res.statusCode ?? 0, type: String(res.headers['content-type'] ?? ''), data: Buffer.concat(chunks) }));
        },
      );
      req.on('timeout', () => req.destroy(new Error('licence server did not answer')));
      req.on('error', reject);
      req.end(body);
    });
    if (status !== 200) {
      let code = DplsErrorCode.LEASE_INVALID;
      let message = `licence server answered ${status}`;
      try {
        const e = JSON.parse(data.toString('utf8')).error;
        if (e && Object.values(DplsErrorCode).includes(e.code)) code = e.code;
        if (e && typeof e.message === 'string') message = e.message.slice(0, 300);
      } catch {
        /* not JSON */
      }
      fail(code, message);
    }
    return type.startsWith('application/cbor') ? data : null;
  }

  private acceptLease(bytes: Buffer, server: string, user?: string): LeaseInfo {
    const now = this.checkClock();
    const v = verifyLease(bytes, {
      trust: { anchors: this.cfg.trustAnchors }, productId: this.cfg.productId, productVersion: this.cfg.productVersion,
      clientDeviceId: this.requireDevice().deviceId, revocations: this.revocations, now,
    });
    // The server forwards the newest signed revocation list: apply it here too.
    if (v.revBytes) this.importRevocationList(v.revBytes);
    if (this.revocations.devices.has(this.requireDevice().deviceId)) fail(DplsErrorCode.LICENSE_REVOKED, 'this device has been deactivated');
    for (const k of this.open.values()) wipe(k);
    this.open.clear();
    this.lease = { ...v, server, user, monoDeadline: monotonicSeconds() + Math.max(0, v.lease.expiresAt - now) };
    return this.leaseInfo() as LeaseInfo;
  }

  /** Lease a seat from the site licence server, e.g. acquireLease('http://licence-pc:7450'). */
  async acquireLease(server: string, user?: string): Promise<LeaseInfo> {
    const bytes = await this.leaseCall(server, 'acquire', { user });
    if (!bytes) fail(DplsErrorCode.LEASE_INVALID, 'licence server returned no lease');
    return this.acceptLease(bytes, server, user);
  }

  /** Extend the current lease; call it well before leaseInfo().expiresAt (for example every third of the lease time). */
  async renewLease(): Promise<LeaseInfo> {
    if (!this.lease) fail(DplsErrorCode.LEASE_INVALID, 'no lease to renew');
    return this.acquireLease(this.lease.server, this.lease.user);
  }

  /** Give the seat back (call on application exit). */
  async releaseLease(): Promise<void> {
    if (!this.lease) return;
    const server = this.lease.server;
    for (const k of this.open.values()) wipe(k);
    this.open.clear();
    this.lease = null;
    await this.leaseCall(server, 'release');
  }

  /** Count usage against a usage-limited site licence; returns the units left (null = unlimited). */
  async reportUsage(units = 1): Promise<number | null> {
    if (!this.lease) fail(DplsErrorCode.LEASE_INVALID, 'acquire a lease first');
    const bytes = await this.leaseCall(this.lease.server, 'usage', { units, user: this.lease.user });
    this.acceptLease(bytes as Buffer, this.lease.server, this.lease.user);
    return this.lease!.lease.usageRemaining;
  }

  leaseInfo(): LeaseInfo | null {
    if (!this.lease) return null;
    const l: Lease = this.lease.lease;
    return { server: this.lease.server, leaseId: l.leaseId, expiresAt: l.expiresAt, seats: l.seats, seatsInUse: l.seatsInUse, usageRemaining: l.usageRemaining };
  }

  /**
   * @internal For the site licence server running on this device only: its
   * verified licence and the data keys addressed to it.
   */
  _siteServerContext() {
    const device = this.requireDevice();
    if (!this.permBytes) fail(DplsErrorCode.PERMISSION_DENIED, 'this machine has no licence installed');
    const payload = this.requireLicense();
    const revFile = this.p('revocations.rev');
    return {
      device,
      payload,
      permBytes: this.permBytes,
      revBytes: fs.existsSync(revFile) ? fs.readFileSync(revFile) : null,
      revokedDevices: this.revocations.devices,
      dataKeys: () =>
        payload.keys.filter((k) => k.deviceId === device.deviceId).map((k) => ({ keyId: k.keyId, assetId: k.assetId, key: unwrapDataKey(payload, device, k.keyId) })),
    };
  }

  closeProtectedDatabase(h: OpenHandle): void {
    try {
      const size = fs.statSync(h.path).size;
      const fd = fs.openSync(h.path, 'r+');
      const zero = Buffer.alloc(Math.min(size, 1 << 20));
      for (let off = 0; off < size; off += zero.length) fs.writeSync(fd, zero, 0, Math.min(zero.length, size - off), off);
      fs.closeSync(fd);
      fs.unlinkSync(h.path);
    } catch {
      /* already gone */
    }
    const k = this.open.get(h.keyId);
    if (k) wipe(k);
    this.open.delete(h.keyId);
  }
}
