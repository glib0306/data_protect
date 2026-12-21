/**
 * Site licence server (FR-085 concurrent, FR-086 network, FR-094 usage limits).
 *
 * Runs at the customer's site on one machine that holds a network/concurrent
 * .perm for its own device identity. Workstations lease seats from it over the
 * LAN (see core/lease.ts for the trust model). Leases are short (default 15
 * minutes) and renewed by the SDK; a crashed workstation's seat frees itself
 * when its lease runs out.
 *
 * State (leases, usage consumed) lives in <stateDir>/site-server.cbor under an
 * HMAC keyed from the server's device key. A local administrator who can read
 * that key could still reset it: like every offline control this raises the
 * bar but is not tamper-proof (SRS §26). Usage counts are only ever increased.
 */
import * as fs from 'fs';
import * as http from 'http';
import * as net from 'net';
import * as path from 'path';
import { decode, encode } from '../core/cbor';
import { DplsError, DplsErrorCode, fail } from '../core/errors';
import { LeaseRequest, issueLease, verifyLeaseRequest } from '../core/lease';
import { compareVersions } from '../core/license';
import { constantTimeEqual, hkdf, hmacSha256, randomBytes } from '../core/primitives';
import { DplsClient } from '../sdk/client';

interface LeaseRecord {
  leaseId: string;
  deviceId: string;
  user: string | null;
  issuedAt: number;
  expiresAt: number;
  host?: string; // client address the seat was taken from
}

interface State {
  leases: LeaseRecord[];
  usageUsed: number;
}

export interface LicenseServerOptions {
  leaseSeconds?: number; // default 900
  allowedDevices?: string[]; // optional allow-list of workstation device ids
  maxSeatsPerHost?: number; // seats one client address may hold at once (default 2)
}

export class LicenseServer {
  private state: State;
  private nonces = new Map<string, number>();
  private readonly leaseSeconds: number;
  private readonly file: string;

  constructor(private readonly client: DplsClient, private readonly opts: LicenseServerOptions = {}) {
    this.leaseSeconds = opts.leaseSeconds ?? 900;
    if (this.leaseSeconds < 30 || this.leaseSeconds > 86400) throw new Error('lease length must be 30 s .. 24 h');
    this.file = path.join(client.stateDirectory, 'site-server.cbor');
    this.state = this.load();
    const ctx = client._siteServerContext();
    const p = ctx.payload;
    // Only licences sold for sharing, with a seat count, may be served (security review finding 1).
    if (p.licenseType !== 'network' && p.licenseType !== 'concurrent')
      throw new Error(`this machine's licence is a ${p.licenseType} licence; a site licence server needs a network or concurrent licence`);
    if (p.seats === undefined) throw new Error('this machine\'s licence sets no seat count; ask the issuer for a licence with seats');
  }

  private macKey(): Buffer {
    return hkdf(this.client._siteServerContext().device.kxPrivate, Buffer.from('dpls-site-server'), Buffer.from('v1'), 32);
  }

  private load(): State {
    if (!fs.existsSync(this.file)) return { leases: [], usageUsed: 0 };
    const tampered = () => new Error('site licence server state has been tampered with; restore it from backup or contact the issuer');
    let doc: any;
    let mac: Buffer;
    try {
      doc = decode(fs.readFileSync(this.file));
      // Files written before nonces were persisted carry no "nonces" member.
      const body = doc.nonces === undefined ? { leases: doc.leases, usageUsed: doc.usageUsed } : { leases: doc.leases, usageUsed: doc.usageUsed, nonces: doc.nonces };
      mac = hmacSha256(this.macKey(), encode(body as any));
    } catch {
      throw tampered();
    }
    if (!Buffer.isBuffer(doc.mac) || !constantTimeEqual(mac, doc.mac) || !Array.isArray(doc.leases) || !Number.isSafeInteger(doc.usageUsed)) throw tampered();
    if (doc.nonces !== undefined) {
      if (!Array.isArray(doc.nonces)) throw tampered();
      for (const n of doc.nonces) if (Array.isArray(n) && typeof n[0] === 'string' && Number.isSafeInteger(n[1])) this.nonces.set(n[0], n[1]);
    }
    return { leases: doc.leases, usageUsed: doc.usageUsed };
  }

  private save(): void {
    // Seen request nonces are persisted too, so a restart does not reopen the replay window (e.g. a captured "release").
    const body = { leases: this.state.leases, usageUsed: this.state.usageUsed, nonces: Array.from(this.nonces.entries()) };
    const tmp = `${this.file}.${randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, encode({ ...body, mac: hmacSha256(this.macKey(), encode(body as any)) } as any), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }

  private prune(now: number): void {
    this.state.leases = this.state.leases.filter((l) => l.expiresAt > now);
    for (const [n, exp] of this.nonces) if (exp < now) this.nonces.delete(n);
  }

  status(now = Math.floor(Date.now() / 1000)) {
    this.prune(now);
    const p = this.client._siteServerContext().payload;
    return {
      licenseId: p.licenseId, productId: p.productId, licenseType: p.licenseType, seats: p.seats ?? null, notAfter: p.notAfter,
      seatsInUse: this.state.leases.length, usageLimit: p.usageLimit ?? null, usageUsed: this.state.usageUsed,
      leases: this.state.leases.map((l) => ({ deviceId: l.deviceId, user: l.user, expiresAt: l.expiresAt })),
    };
  }

  /** Remove a workstation's seat by hand (the administrator's tool against stuck or squatted seats). */
  evict(deviceId: string): boolean {
    const before = this.state.leases.length;
    this.state.leases = this.state.leases.filter((l) => l.deviceId !== deviceId);
    if (this.state.leases.length === before) return false;
    this.save();
    return true;
  }

  /** Handle one signed request; returns a signed lease (acquire, usage) or null (release). */
  handle(reqBytes: Buffer, now = Math.floor(Date.now() / 1000), host?: string): Buffer | null {
    const r: LeaseRequest = verifyLeaseRequest(reqBytes, now);
    const ctx = this.client._siteServerContext();
    const p = ctx.payload;
    // Cheap refusals first, so they cost no replay-cache space.
    if (r.productId !== p.productId) fail(DplsErrorCode.PRODUCT_MISMATCH, `this server licenses ${p.productId}`);
    if (p.versions.min && compareVersions(r.productVersion, p.versions.min) < 0) fail(DplsErrorCode.VERSION_UNSUPPORTED, `requires version ${p.versions.min} or later`);
    if (p.versions.max && compareVersions(r.productVersion, p.versions.max) > 0) fail(DplsErrorCode.VERSION_UNSUPPORTED, `licensed up to version ${p.versions.max}`);
    if (this.opts.allowedDevices && !this.opts.allowedDevices.includes(r.deviceId)) fail(DplsErrorCode.DEVICE_UNAUTHORIZED, 'workstation is not on this server\'s allow-list');
    if (ctx.revokedDevices.has(r.deviceId)) fail(DplsErrorCode.LICENSE_REVOKED, 'this workstation has been deactivated');
    const nonce = r.nonce.toString('hex');
    if (this.nonces.has(nonce)) fail(DplsErrorCode.REQUEST_INVALID, 'replayed lease request');
    this.prune(now);
    if (this.nonces.size >= 100_000) fail(DplsErrorCode.REQUEST_INVALID, 'too many recent lease requests; try again shortly');
    // A request is only accepted within 300 s of its createdAt, so its nonce need not be kept longer than that.
    // Nonces are written to disk with the next state change; a replayed request that changed nothing is harmless.
    this.nonces.set(nonce, Math.max(now, r.createdAt) + 360);
    const status = this.client.getLicenseStatus();
    if (status.status !== 'valid' && status.status !== 'grace') fail(status.code ?? DplsErrorCode.PERMISSION_DENIED, `server licence is ${status.status}`);

    const existing = this.state.leases.find((l) => l.deviceId === r.deviceId);
    if (r.action === 'release') {
      this.state.leases = this.state.leases.filter((l) => l !== existing);
      this.save(); // always: a captured release must not be replayable after a restart
      return null;
    }
    if (r.action === 'usage') {
      if (!existing) fail(DplsErrorCode.PERMISSION_DENIED, 'acquire a lease before reporting usage');
      const units = r.units ?? 1;
      if (p.usageLimit !== undefined && this.state.usageUsed + units > p.usageLimit) fail(DplsErrorCode.PERMISSION_DENIED, 'usage limit reached');
      this.state.usageUsed += units;
    }
    let rec = existing;
    if (!rec) {
      if (p.seats !== undefined && this.state.leases.length >= p.seats)
        fail(DplsErrorCode.SEATS_EXHAUSTED, `all ${p.seats} seats are in use; try again when another workstation closes the product`);
      const perHost = this.opts.maxSeatsPerHost ?? 2;
      if (host !== undefined && this.state.leases.filter((l) => l.host === host).length >= perHost)
        fail(DplsErrorCode.SEATS_EXHAUSTED, `this computer already holds ${perHost} seats`);
      rec = { leaseId: randomBytes(16).toString('hex'), deviceId: r.deviceId, user: r.user ?? null, issuedAt: now, expiresAt: 0, ...(host !== undefined ? { host } : {}) };
      this.state.leases.push(rec);
    }
    // A lease never outlives the server's own licence (plus grace).
    const limit = p.notAfter === null ? Infinity : p.notAfter + p.graceDays * 86400;
    rec.expiresAt = Math.min(now + this.leaseSeconds, limit);
    rec.user = r.user ?? rec.user;
    this.save();
    return issueLease(
      ctx.device, ctx.permBytes, ctx.revBytes,
      {
        leaseId: rec.leaseId, licenseId: p.licenseId, productId: p.productId, serverDeviceId: ctx.device.deviceId, clientDeviceId: r.deviceId,
        ...(rec.user ? { user: rec.user } : {}), issuedAt: now, expiresAt: rec.expiresAt, seats: p.seats ?? null, seatsInUse: this.state.leases.length,
        usageRemaining: p.usageLimit === undefined ? null : p.usageLimit - this.state.usageUsed,
      },
      ctx.dataKeys(),
      r.kxPublic,
    );
  }
}

// ---------------------------------------------------------------- HTTP transport

/** "192.168.1.0/24", "10.0.0.5", "::1". IPv4-mapped IPv6 addresses are matched as IPv4. */
export function ipAllowed(remote: string, rules: string[]): boolean {
  const ip = remote.startsWith('::ffff:') && net.isIPv4(remote.slice(7)) ? remote.slice(7) : remote;
  const v4 = (s: string) => s.split('.').reduce((a, o) => (a << 8) + parseInt(o, 10), 0) >>> 0;
  for (const rule of rules) {
    const [base, bitsStr] = rule.split('/');
    if (net.isIPv4(ip) && net.isIPv4(base)) {
      const bits = bitsStr === undefined ? 32 : parseInt(bitsStr, 10);
      if (!(bits >= 0 && bits <= 32)) continue;
      const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
      if (((v4(ip) & mask) >>> 0) === ((v4(base) & mask) >>> 0)) return true;
    } else if (net.isIPv6(ip) && bitsStr === undefined && ip === base) return true;
  }
  return false;
}

export function createLicenseHttpServer(srv: LicenseServer, opts: { allow: string[]; maxPerMinute?: number }): http.Server {
  const allow = ['127.0.0.1', '::1', ...opts.allow];
  const hits = new Map<string, { n: number; reset: number }>();
  const limit = opts.maxPerMinute ?? 120;
  const reply = (res: http.ServerResponse, status: number, body: Buffer | string, type: string) => {
    res.writeHead(status, { 'Content-Type': type, 'Content-Length': Buffer.byteLength(body), 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
    res.end(body);
  };
  const err = (res: http.ServerResponse, status: number, code: string, message: string) => reply(res, status, JSON.stringify({ error: { code, message } }), 'application/json');
  return http.createServer((req, res) => {
    const remote = req.socket.remoteAddress ?? '';
    if (!ipAllowed(remote, allow)) return err(res, 403, 'DPLS_E_CLIENT_NOT_ALLOWED', 'this computer is not allowed to use the licence server');
    const now = Date.now();
    if (hits.size > 10_000) for (const [k, v] of hits) if (v.reset < now) hits.delete(k);
    const h = hits.get(remote);
    if (!h || h.reset < now) hits.set(remote, { n: 1, reset: now + 60_000 });
    else if (++h.n > limit) return err(res, 429, 'DPLS_E_RATE_LIMITED', 'too many requests');
    const url = (req.url ?? '/').split('?')[0];
    if (req.method === 'GET' && url === '/v1/status') {
      if (!ipAllowed(remote, ['127.0.0.1', '::1'])) return err(res, 403, 'DPLS_E_CLIENT_NOT_ALLOWED', 'status is only available on the server itself');
      return reply(res, 200, JSON.stringify(srv.status()), 'application/json');
    }
    if (req.method === 'POST' && url === '/v1/evict') {
      if (!ipAllowed(remote, ['127.0.0.1', '::1'])) return err(res, 403, 'DPLS_E_CLIENT_NOT_ALLOWED', 'eviction is only available on the server itself');
      // A custom header forces a CORS preflight (never answered), so a web page on this machine cannot call it.
      if (req.headers['x-dpls-admin'] !== '1') return err(res, 403, 'DPLS_E_FORBIDDEN', 'send the X-DPLS-Admin: 1 header');
      const device = new URLSearchParams((req.url ?? '').split('?')[1] ?? '').get('device') ?? '';
      return reply(res, 200, JSON.stringify({ evicted: srv.evict(device) }), 'application/json');
    }
    if (req.method !== 'POST' || url !== '/v1/lease') return err(res, 404, 'DPLS_E_NOT_FOUND', 'not found');
    if (req.headers['content-type'] !== 'application/cbor') return err(res, 415, 'DPLS_E_FORMAT_INVALID', 'body must be application/cbor');
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (c: Buffer) => {
      size += c.length;
      if (size > 64 * 1024) {
        err(res, 413, 'DPLS_E_FORMAT_INVALID', 'request too large');
        req.destroy();
      } else chunks.push(c);
    });
    req.on('end', () => {
      if (size > 64 * 1024) return;
      try {
        const host = remote.startsWith('::ffff:') ? remote.slice(7) : remote;
        const out = srv.handle(Buffer.concat(chunks), undefined, host);
        if (out === null) return reply(res, 200, JSON.stringify({ released: true }), 'application/json');
        reply(res, 200, out, 'application/cbor');
      } catch (e) {
        if (e instanceof DplsError) return err(res, e.code === DplsErrorCode.SEATS_EXHAUSTED ? 409 : 400, e.code, e.message.replace(/^DPLS_E_[A-Z_]+: /, ''));
        err(res, 500, 'DPLS_E_INTERNAL', 'internal error');
      }
    });
  });
}
