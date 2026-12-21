/**
 * Site licence server (FR-085/086/094): seat counting, release, usage limits,
 * replay, forged servers, expiry, revocation propagation and the HTTP transport.
 */
import * as assert from 'assert';
import { execFile } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { AddressInfo } from 'net';
import * as nodeHttp from 'http';
import { createLeaseRequest, issueLease, verifyLeaseRequest } from '../src/core/lease';
import { randomBytes } from '../src/core/primitives';
import { DplsApp } from '../src/app';
import { IssueOptions } from '../src/issuer/studio';
import { LicenseServer, createLicenseHttpServer, ipAllowed } from '../src/lanserver/server';
import { DplsClient } from '../src/sdk/client';
import { buildCSdk } from './c.test';
import { compileJavaSdk, rejectsCode, test, throwsCode, tmpdir } from './harness';

const FAST_KDF = { m: 1024, t: 1, p: 1 };
const PRODUCT = 'agri-crops-db';

async function setup(extra: Partial<IssueOptions> = {}) {
  const dir = tmpdir();
  const app = await DplsApp.create(path.join(dir, 'issuer'), 'issuer passphrase 1', {
    issuerId: 'acme', issuerName: 'ACME Data', adminUsername: 'admin', adminPassword: 'admin password 123', kdf: FAST_KDF,
  });
  const studio = app.studio;
  const productId = app.catalog.createProduct({ code: PRODUCT, name: 'Crop database' }, 'pm');
  const customerId = app.catalog.createCustomer({ kind: 'organization', name: 'Kilimo Co-op' }, 'sales').id;
  const src = path.join(dir, 'crops.bin');
  fs.writeFileSync(src, Buffer.concat([Buffer.from('SQLite format 3 '), randomBytes(20_000)]));
  const asset = studio.encryptAsset(src, { assetId: 'crops-2026.1', productId, actor: 'dbeng' });
  const anchors = [{ name: 'acme-root', publicKey: studio.rootPublicKey }];
  const mkClient = (name: string) =>
    DplsClient.initialize({ stateDir: path.join(dir, name), productId: PRODUCT, productVersion: '2.1.0', trustAnchors: anchors });
  const issue = (client: DplsClient, o: Partial<IssueOptions>) => {
    client.generateDeviceKeys();
    const { device } = studio.importActivationRequest(client.createActivationRequest('ORDER-1'), 'licmgr');
    const lic = studio.issueLicense({
      customerId, productId, editionCode: 'site', licenseType: 'concurrent', deviceIds: [device.id], assetIds: ['crops-2026.1'],
      validDays: 365, graceDays: 7, versions: { min: '2.0.0', max: '2.99.99' }, features: ['query'], actor: 'licmgr', ...o,
    });
    client.activateLicense(lic.bytes);
    return { device, lic };
  };
  const serverClient = mkClient('server');
  const srv = issue(serverClient, { seats: 2, usageLimit: 5, ...extra });
  const workstation = (name: string) => {
    const c = mkClient(name);
    c.generateDeviceKeys();
    return c;
  };
  return { dir, app, studio, src, asset, mkClient, issue, serverClient, srv, workstation };
}

/** Routes the SDK's HTTP calls to an in-process server on a random loopback port. */
async function listen(server: LicenseServer) {
  const h = createLicenseHttpServer(server, { allow: [] });
  await new Promise<void>((r) => h.listen(0, '127.0.0.1', () => r()));
  const url = `http://127.0.0.1:${(h.address() as AddressInfo).port}`;
  return { url, close: () => new Promise<void>((r) => h.close(() => r())) };
}

test('Lease: seats are counted, released and reused; leased keys decrypt', async () => {
  const ctx = await setup();
  const server = new LicenseServer(ctx.serverClient, { leaseSeconds: 600 });
  const http = await listen(server);
  try {
    const a = ctx.workstation('ws-a');
    const b = ctx.workstation('ws-b');
    const c = ctx.workstation('ws-c');
    assert.strictEqual(a.getLicenseStatus().status, 'unlicensed');

    const la = await a.acquireLease(http.url, 'alice');
    assert.strictEqual(la.seats, 2);
    assert.strictEqual(la.seatsInUse, 1);
    assert.strictEqual(a.getLicenseStatus().status, 'valid');
    assert.strictEqual(a.getLicenseStatus().source, 'lease');
    assert.ok(a.readProtectedResource(ctx.asset.file).equals(fs.readFileSync(ctx.src)));
    assert.ok(a.checkPermission({ feature: 'query' }));

    await b.acquireLease(http.url, 'bob');
    await rejectsCode(c.acquireLease(http.url, 'carol'), 'DPLS_E_SEATS_EXHAUSTED');
    // Renewing an existing seat does not take another one.
    assert.strictEqual((await a.renewLease()).seatsInUse, 2);
    assert.strictEqual(server.status().seatsInUse, 2);

    await b.releaseLease();
    assert.strictEqual(b.getLicenseStatus().status, 'unlicensed');
    throwsCode(() => b.readProtectedResource(ctx.asset.file), 'DPLS_E_');
    await c.acquireLease(http.url, 'carol');
    assert.deepStrictEqual(server.status().leases.map((l) => l.user).sort(), ['alice', 'carol']);

    // Seats survive a server restart (HMAC-protected state file) ...
    const restarted = new LicenseServer(ctx.serverClient, { leaseSeconds: 600 });
    assert.strictEqual(restarted.status().seatsInUse, 2);
    // ... and a tampered state file is refused.
    const f = path.join(ctx.serverClient.stateDirectory, 'site-server.cbor');
    const bytes = fs.readFileSync(f);
    bytes[bytes.length - 40] ^= 1;
    fs.writeFileSync(f, bytes);
    assert.throws(() => new LicenseServer(ctx.serverClient), /tampered/);
  } finally {
    await http.close();
  }
});

test('Lease: usage limit, replay, expiry and allow-list', async () => {
  const ctx = await setup();
  const server = new LicenseServer(ctx.serverClient, { leaseSeconds: 60, allowedDevices: undefined });
  const http = await listen(server);
  try {
    const a = ctx.workstation('ws-a');
    await a.acquireLease(http.url);
    assert.strictEqual(a.leaseInfo()!.usageRemaining, 5);
    assert.strictEqual(await a.reportUsage(3), 2);
    await rejectsCode(a.reportUsage(3), 'DPLS_E_PERMISSION_DENIED');
    assert.strictEqual(await a.reportUsage(2), 0);
    throwsCode(() => a.consumeUsage(1), 'DPLS_E_PERMISSION_DENIED');

    // Replaying a captured request is rejected, as is a stale one.
    const dev = (a as any).requireDevice();
    const req = createLeaseRequest(dev, { action: 'acquire', productId: PRODUCT, productVersion: '2.1.0' });
    server.handle(req);
    throwsCode(() => server.handle(req), 'DPLS_E_REQUEST_INVALID');
    // ... also after the server restarts (seen nonces are kept in its HMAC-protected state).
    throwsCode(() => new LicenseServer(ctx.serverClient, { leaseSeconds: 60 }).handle(req), 'DPLS_E_REQUEST_INVALID');
    const now = Math.floor(Date.now() / 1000);
    throwsCode(() => server.handle(createLeaseRequest(dev, { action: 'acquire', productId: PRODUCT, productVersion: '2.1.0' }), now + 400), 'DPLS_E_');

    // A lease is useless once it has expired; the seat frees itself.
    const later = now + 120;
    assert.strictEqual(server.status(later).seatsInUse, 0);
    const realNow = Date.now;
    Date.now = () => later * 1000;
    try {
      assert.strictEqual(a.getLicenseStatus().status, 'unlicensed');
      throwsCode(() => a.readProtectedResource(ctx.asset.file), 'DPLS_E_');
    } finally {
      Date.now = realNow;
    }

    // Allow-list of workstations.
    const strict = new LicenseServer(ctx.serverClient, { allowedDevices: [a.deviceId!] });
    const b = ctx.workstation('ws-b');
    throwsCode(() => strict.handle(createLeaseRequest((b as any).requireDevice(), { action: 'acquire', productId: PRODUCT, productVersion: '2.1.0' })), 'DPLS_E_DEVICE_UNAUTHORIZED');
    assert.ok(strict.handle(createLeaseRequest(dev, { action: 'acquire', productId: PRODUCT, productVersion: '2.1.0' })));
  } finally {
    await http.close();
  }
});

test('Lease: forged servers and per-device licences are rejected', async () => {
  const ctx = await setup();
  // A machine holding an ordinary single-device licence cannot run a site server ...
  const single = ctx.mkClient('single');
  ctx.issue(single, { licenseType: 'subscription', seats: undefined, usageLimit: undefined });
  assert.throws(() => new LicenseServer(single), /network or concurrent/);
  // ... and a server that forges such a lease (bypassing its own check) is caught by the workstation.
  const forged = Object.create(LicenseServer.prototype);
  Object.assign(forged, { client: single, opts: {}, leaseSeconds: 600, file: path.join(ctx.dir, 'forged.cbor'), state: { leases: [], usageUsed: 0 }, nonces: new Map() });
  const a = ctx.workstation('ws-a');
  const bytes = (forged as LicenseServer).handle(createLeaseRequest((a as any).requireDevice(), { action: 'acquire', productId: PRODUCT, productVersion: '2.1.0' }))!;
  throwsCode(() => (a as any).acceptLease(bytes, 'http://x'), 'DPLS_E_LEASE_INVALID');

  // A machine that copies the real server's licence but has its own keys cannot use it.
  const thief = ctx.mkClient('thief');
  thief.generateDeviceKeys();
  fs.copyFileSync(path.join(ctx.serverClient.stateDirectory, 'license.perm'), path.join(thief.stateDirectory, 'license.perm'));
  const thief2 = ctx.mkClient('thief');
  assert.throws(() => new LicenseServer(thief2));

  // A lease issued to one workstation is useless on another.
  const server = new LicenseServer(ctx.serverClient);
  const lease = server.handle(createLeaseRequest((a as any).requireDevice(), { action: 'acquire', productId: PRODUCT, productVersion: '2.1.0' }))!;
  const b = ctx.workstation('ws-b');
  throwsCode(() => (b as any).acceptLease(lease, 'http://x'), 'DPLS_E_LEASE_INVALID');
  // A bit flip anywhere breaks the server signature.
  const bad = Buffer.from(lease);
  bad[bad.length - 70] ^= 1;
  throwsCode(() => (a as any).acceptLease(bad, 'http://x'), 'DPLS_E_');
});

test('Lease: only seat-counted network/concurrent licences are shared; per-host cap, versions, eviction', async () => {
  const ctx = await setup();
  // A usage-limited single-device licence cannot become a site licence (security review finding 1) ...
  const usage = ctx.mkClient('usage');
  ctx.issue(usage, { licenseType: 'usage', seats: undefined, usageLimit: 10 });
  assert.throws(() => new LicenseServer(usage), /network or concurrent/);
  // ... and a forged server holding one is refused by the workstation.
  const forged = Object.create(LicenseServer.prototype);
  Object.assign(forged, { client: usage, opts: {}, leaseSeconds: 600, file: path.join(ctx.dir, 'forged2.cbor'), state: { leases: [], usageUsed: 0 }, nonces: new Map() });
  const a = ctx.workstation('ws-a');
  const req = (c: DplsClient, version = '2.1.0') => createLeaseRequest((c as any).requireDevice(), { action: 'acquire', productId: PRODUCT, productVersion: version });
  throwsCode(() => (a as any).acceptLease((forged as LicenseServer).handle(req(a))!, 'http://x'), 'DPLS_E_LEASE_INVALID');

  const server = new LicenseServer(ctx.serverClient, { maxSeatsPerHost: 1 });
  const b = ctx.workstation('ws-b');
  // A workstation outside the licensed version range gets no lease.
  throwsCode(() => server.handle(req(a, '3.0.0')), 'DPLS_E_VERSION_UNSUPPORTED');
  // One address cannot take every seat.
  assert.ok(server.handle(req(a), undefined, '10.0.0.9'));
  throwsCode(() => server.handle(req(b), undefined, '10.0.0.9'), 'DPLS_E_SEATS_EXHAUSTED');
  assert.ok(server.handle(req(b), undefined, '10.0.0.8'));
  // The administrator can free a stuck seat.
  assert.strictEqual(server.evict(a.deviceId!), true);
  assert.strictEqual(server.status().seatsInUse, 1);
  assert.strictEqual(server.evict('nobody'), false);
});

test('Lease: revocations reach workstations through the server', async () => {
  const ctx = await setup();
  const server = new LicenseServer(ctx.serverClient);
  const http = await listen(server);
  try {
    const a = ctx.workstation('ws-a');
    // Register the workstation with the issuer so it can be deactivated by id.
    const { device } = ctx.studio.importActivationRequest(a.createActivationRequest('SITE'), 'licmgr');
    await a.acquireLease(http.url);
    const rev = ctx.studio.revoke({ deviceIds: [device.id], reason: 'stolen laptop', actor: 'licmgr' });
    // Only the server receives the new list; it forwards it inside the next lease.
    ctx.serverClient.importRevocationList(rev.bytes);
    await rejectsCode(a.renewLease(), 'DPLS_E_LICENSE_REVOKED');

    // Revoking the server's own licence stops every workstation.
    const b = ctx.workstation('ws-b');
    await b.acquireLease(http.url);
    const rev2 = ctx.studio.revoke({ licenseIds: [ctx.srv.lic.licenseId], reason: 'contract ended', actor: 'licmgr' });
    ctx.serverClient.importRevocationList(rev2.bytes);
    await rejectsCode(b.renewLease(), 'DPLS_E_LICENSE_REVOKED');
    // A workstation that already saw the list also refuses older leases carrying the revoked licence.
    b.importRevocationList(rev2.bytes);
    assert.notStrictEqual(b.getLicenseStatus().status, 'valid');
  } finally {
    await http.close();
  }
});

test('Lease: HTTP transport limits and CIDR allow-list', async () => {
  assert.ok(ipAllowed('192.168.1.40', ['192.168.1.0/24']));
  assert.ok(ipAllowed('::ffff:10.0.0.5', ['10.0.0.5']));
  assert.ok(!ipAllowed('192.168.2.40', ['192.168.1.0/24']));
  assert.ok(!ipAllowed('10.0.0.5', ['10.0.0.5/33']));
  assert.ok(ipAllowed('::1', ['::1']));

  const ctx = await setup();
  const http = await listen(new LicenseServer(ctx.serverClient));
  try {
    const post = (type: string, body: Buffer) =>
      new Promise<{ status: number; body: string }>((resolve, reject) => {
        const u = new URL('/v1/lease', http.url);
        const req = require('http').request({ host: u.hostname, port: u.port, path: u.pathname, method: 'POST', headers: { 'Content-Type': type } }, (res: any) => {
          const chunks: Buffer[] = [];
          res.on('data', (c: Buffer) => chunks.push(c));
          res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
        });
        req.on('error', reject);
        req.end(body);
      });
    assert.strictEqual((await post('application/json', Buffer.from('{}'))).status, 415);
    const junk = await post('application/cbor', Buffer.from('not cbor'));
    assert.strictEqual(junk.status, 400);
    assert.ok(JSON.parse(junk.body).error.code.startsWith('DPLS_E_'));
    assert.strictEqual((await post('application/cbor', randomBytes(70 * 1024))).status, 413);
  } finally {
    await http.close();
  }
});

test('Lease: the Python SDK borrows a seat from the Node server', async () => {
  const ROOT = path.resolve(__dirname, '..', '..');
  const PY = path.join(ROOT, 'python', '.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python');
  if (!fs.existsSync(PY)) {
    console.log('        (skipped: create python/.venv, see python/README.md)');
    return;
  }
  const ctx = await setup();
  const server = new LicenseServer(ctx.serverClient);
  const http = await listen(server);
  try {
    const args = { state: path.join(ctx.dir, 'py-ws'), product: PRODUCT, version: '2.1.0', root: ctx.studio.rootPublicKey.toString('hex'), server: http.url, edb: ctx.asset.file };
    // Asynchronous on purpose: the server runs on this process's event loop.
    const stdout = await new Promise<string>((resolve, reject) =>
      execFile(PY, ['tests/interop_tool.py', 'lease', JSON.stringify(args)], { cwd: path.join(ROOT, 'python'), timeout: 120_000 }, (e, so, se) =>
        e ? reject(new Error(`${e.message} ${se}`)) : resolve(so)),
    );
    const r = JSON.parse(stdout.trim().split(/\r?\n/).pop()!);
    assert.strictEqual(r.status, 'valid');
    assert.strictEqual(r.seats, 2);
    assert.strictEqual(r.seatsInUse, 1);
    assert.strictEqual(r.sha256, crypto.createHash('sha256').update(fs.readFileSync(ctx.src)).digest('hex'));
    assert.strictEqual(r.remaining, 3);
    assert.strictEqual(r.overLimit, 'DPLS_E_PERMISSION_DENIED');
    assert.strictEqual(r.after, 'unlicensed');
    assert.strictEqual(server.status().seatsInUse, 0);
    assert.strictEqual(server.status().usageUsed, 2);
  } finally {
    await http.close();
  }
});

test('Lease: the Java SDK borrows a seat from the Node server', async () => {
  const ctx = await setup();
  const built = compileJavaSdk(ctx.dir);
  if (!built) {
    console.log('        (skipped: no JDK found; set JAVA_HOME)');
    return;
  }
  const server = new LicenseServer(ctx.serverClient);
  const http = await listen(server);
  // Asynchronous on purpose: the server runs on this process's event loop.
  const java = (lines: string[][]) => {
    const f = path.join(ctx.dir, `batch-${crypto.randomBytes(3).toString('hex')}.txt`);
    fs.writeFileSync(f, lines.map((l) => l.join('\t')).join('\n'));
    return new Promise<any[]>((resolve, reject) =>
      execFile(path.join(built.jdk, 'java'), ['-cp', built.classes, 'com.dpls.sdk.Main', 'batch', f], { timeout: 300_000 }, (e, so, se) =>
        e ? reject(new Error(`${e.message} ${se}`)) : resolve(so.trim().split(/\r?\n/).map((x) => JSON.parse(x)))),
    );
  };
  try {
    const root = path.join(ctx.studio.dir, 'trust', 'root.pub.hex');
    const common = ['--state', path.join(ctx.dir, 'java-ws'), '--product', PRODUCT, '--root', root, '--version', '2.1.0', '--key-protection', 'file'];
    const lease = [...common, '--lease-server', http.url, '--user', 'java-user'];
    const out = path.join(ctx.dir, 'java-out.bin');
    const r = await java([
      ['device-init', ...common],
      ['status', ...common],
      ['status', ...lease],
      ['check', ...lease, '--feature', 'query'],
      ['check', ...lease, '--feature', 'export'],
      ['decrypt', ...lease, '--in', ctx.asset.file, '--out', out],
      ['usage', ...lease, '--units', '2'],
      ['usage', ...lease, '--units', '100'],
      ['decrypt', ...common, '--in', ctx.asset.file, '--out', out + '.2'],
    ]);
    assert.strictEqual(r[1].status, 'unlicensed');
    assert.strictEqual(r[2].status, 'valid');
    assert.strictEqual(r[2].edition, 'site');
    assert.deepStrictEqual([r[3].allowed, r[4].allowed], [true, false]);
    assert.ok(fs.readFileSync(out).equals(fs.readFileSync(ctx.src)));
    assert.strictEqual(r[6].usageRemaining, 3);
    assert.strictEqual(r[7].error, 'DPLS_E_PERMISSION_DENIED');
    assert.strictEqual(r[8].error, 'DPLS_E_PERMISSION_DENIED'); // no lease, no local licence
    assert.ok(!fs.existsSync(out + '.2'));
    // Every command gave its seat back.
    assert.strictEqual(server.status().seatsInUse, 0);
    assert.strictEqual(server.status().usageUsed, 2);

    // The server's refusal reaches the Java caller with its DPLS code.
    const a = ctx.workstation('ws-a');
    const b = ctx.workstation('ws-b');
    await a.acquireLease(http.url);
    await b.acquireLease(http.url);
    const [full] = await java([['check', ...lease, '--feature', 'query']]);
    assert.strictEqual(full.error, 'DPLS_E_SEATS_EXHAUSTED');
    await a.releaseLease();
    await b.releaseLease();
  } finally {
    await http.close();
  }
});

test('Lease: the C SDK borrows a seat from the Node server', async () => {
  const exe = buildCSdk();
  if (!exe) {
    console.log('        (skipped: no C compiler found; set DPLS_CC)');
    return;
  }
  const ctx = await setup();
  const server = new LicenseServer(ctx.serverClient);
  const http = await listen(server);
  // Asynchronous on purpose: the server runs on this process's event loop.
  const c = (lines: string[][]) => {
    const f = path.join(ctx.dir, `batch-${crypto.randomBytes(3).toString('hex')}.txt`);
    fs.writeFileSync(f, lines.map((l) => l.join('\t')).join('\n'));
    return new Promise<any[]>((resolve, reject) =>
      execFile(exe, ['batch', f], { timeout: 300_000 }, (e, so, se) =>
        e ? reject(new Error(`${e.message} ${se}`)) : resolve(so.trim().split(/\r?\n/).map((x) => JSON.parse(x)))),
    );
  };
  try {
    const root = path.join(ctx.studio.dir, 'trust', 'root.pub.hex');
    const common = ['--state', path.join(ctx.dir, 'c-ws'), '--product', PRODUCT, '--root', root, '--version', '2.1.0', '--key-protection', 'file'];
    const lease = [...common, '--lease-server', http.url, '--user', 'c-user'];
    const out = path.join(ctx.dir, 'c-out.bin');
    const r = await c([
      ['device-init', ...common],
      ['status', ...common],
      ['info', ...lease],
      ['check', ...lease, '--feature', 'query'],
      ['check', ...lease, '--feature', 'export'],
      ['decrypt', ...lease, '--in', ctx.asset.file, '--out', out],
      ['usage', ...lease, '--units', '2'],
      ['usage', ...lease, '--units', '100'],
      ['decrypt', ...common, '--in', ctx.asset.file, '--out', out + '.2'],
      ['status', ...common, '--lease-server', 'http://127.0.0.1:1'],
      ['status', ...common, '--lease-server', 'https://127.0.0.1:7450'],
      ['usage', ...common, '--units', '1'],
    ]);
    assert.strictEqual(r[1].status, 'unlicensed');
    assert.strictEqual(r[2].status, 'valid');
    assert.strictEqual(r[2].edition, 'site');
    assert.strictEqual(r[2].licenseType, 'concurrent');
    assert.deepStrictEqual([r[3].allowed, r[4].allowed], [true, false]);
    assert.ok(fs.readFileSync(out).equals(fs.readFileSync(ctx.src)));
    assert.strictEqual(r[6].usageRemaining, 3);
    assert.strictEqual(r[7].error, 'DPLS_E_PERMISSION_DENIED');
    assert.strictEqual(r[8].error, 'DPLS_E_PERMISSION_DENIED'); // no lease, no local licence
    assert.ok(!fs.existsSync(out + '.2'));
    assert.strictEqual(r[9].error, 'DPLS_E_IO'); // nothing listens there
    assert.strictEqual(r[10].error, 'DPLS_E_INVALID_ARGUMENT'); // leases travel over plain http by design
    assert.strictEqual(r[11].error, 'DPLS_E_INVALID_ARGUMENT'); // usage needs a server
    // Every command gave its seat back.
    assert.strictEqual(server.status().seatsInUse, 0);
    assert.strictEqual(server.status().usageUsed, 2);

    // The server's refusal reaches the C caller with its DPLS code.
    const a = ctx.workstation('ws-a');
    const b = ctx.workstation('ws-b');
    await a.acquireLease(http.url);
    await b.acquireLease(http.url);
    const [full] = await c([['check', ...lease, '--feature', 'query']]);
    assert.strictEqual(full.error, 'DPLS_E_SEATS_EXHAUSTED');
    await a.releaseLease();
    await b.releaseLease();
  } finally {
    await http.close();
  }
});

test('Lease: the Java and C SDKs refuse forged, misaddressed, tampered and expired leases', async () => {
  const ctx = await setup();
  const jar = compileJavaSdk(ctx.dir);
  const exe = buildCSdk();
  if (!jar && !exe) {
    console.log('        (skipped: no JDK and no C compiler found)');
    return;
  }
  const real = new LicenseServer(ctx.serverClient);
  const serverDev = (ctx.serverClient as any).requireDevice();
  const perm = fs.readFileSync(path.join(ctx.serverClient.stateDirectory, 'license.perm'));
  const licenseId = ctx.serverClient.getLicenseInfo().licenseId;
  const single = ctx.mkClient('single');
  ctx.issue(single, { licenseType: 'subscription', seats: undefined, usageLimit: undefined });
  const forged = Object.create(LicenseServer.prototype);
  Object.assign(forged, { client: single, opts: {}, leaseSeconds: 600, file: path.join(ctx.dir, 'forged.cbor'), state: { leases: [], usageUsed: 0 }, nonces: new Map() });
  const other = ctx.workstation('other');
  const craft = (req: Buffer, o: { issuedAt: number; expiresAt: number; seatsInUse: number }) => {
    const r = verifyLeaseRequest(req);
    return issueLease(serverDev, perm, null, {
      licenseId, productId: PRODUCT, serverDeviceId: serverDev.deviceId, clientDeviceId: r.deviceId, seats: 2, usageRemaining: null, ...o,
    }, [], r.kxPublic);
  };
  const now = () => Math.floor(Date.now() / 1000);
  // Each hostile server answers every request with one kind of bad reply.
  const modes: { [name: string]: (req: Buffer) => { type: string; body: Buffer } } = {
    forged: (req) => ({ type: 'application/cbor', body: (forged as LicenseServer).handle(req)! }),
    misaddressed: () => {
      const body = real.handle(createLeaseRequest((other as any).requireDevice(), { action: 'acquire', productId: PRODUCT, productVersion: '2.1.0' }))!;
      real.evict(other.deviceId!); // keep the seats free for the next case
      return { type: 'application/cbor', body };
    },
    tampered: (req) => {
      const b = Buffer.from(real.handle(req)!);
      real.evict(verifyLeaseRequest(req).deviceId);
      b[b.length - 70] ^= 1;
      return { type: 'application/cbor', body: b };
    },
    expired: (req) => ({ type: 'application/cbor', body: craft(req, { issuedAt: now() - 1000, expiresAt: now() - 10, seatsInUse: 1 }) }),
    overbooked: (req) => ({ type: 'application/cbor', body: craft(req, { issuedAt: now(), expiresAt: now() + 600, seatsInUse: 3 }) }),
    html: () => ({ type: 'text/html', body: Buffer.from('<html>captive portal</html>') }),
    huge: () => ({ type: 'application/cbor', body: Buffer.alloc(5 * 1024 * 1024) }),
  };
  const want: { [name: string]: RegExp } = {
    forged: /^DPLS_E_LEASE_INVALID$/, misaddressed: /^DPLS_E_LEASE_INVALID$/, tampered: /^DPLS_E_/, expired: /^DPLS_E_LEASE_INVALID$/,
    overbooked: /^DPLS_E_LEASE_INVALID$/, html: /^DPLS_E_LEASE_INVALID$/, huge: /^DPLS_E_LEASE_INVALID$/,
  };
  const servers: nodeHttp.Server[] = [];
  const urls: { [name: string]: string } = {};
  for (const name of Object.keys(modes)) {
    const h = nodeHttp.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const { type, body } = modes[name](Buffer.concat(chunks));
        res.writeHead(200, { 'Content-Type': type, 'Content-Length': body.length });
        res.end(body);
      });
    });
    await new Promise<void>((r) => h.listen(0, '127.0.0.1', () => r()));
    servers.push(h);
    urls[name] = `http://127.0.0.1:${(h.address() as AddressInfo).port}`;
  }
  const root = path.join(ctx.studio.dir, 'trust', 'root.pub.hex');
  const runBatch = (cmd: string, args: string[], lines: string[][]) => {
    const f = path.join(ctx.dir, `batch-${crypto.randomBytes(3).toString('hex')}.txt`);
    fs.writeFileSync(f, lines.map((l) => l.join('\t')).join('\n'));
    return new Promise<any[]>((resolve, reject) =>
      execFile(cmd, [...args, 'batch', f], { timeout: 300_000 }, (e, so, se) =>
        e ? reject(new Error(`${e.message} ${se}`)) : resolve(so.trim().split(/\r?\n/).map((x) => JSON.parse(x)))),
    );
  };
  try {
    const sdks: [string, string, string[]][] = [];
    if (jar) sdks.push(['java', path.join(jar.jdk, 'java'), ['-cp', jar.classes, 'com.dpls.sdk.Main']]);
    if (exe) sdks.push(['c', exe, []]);
    for (const [kind, cmd, args] of sdks) {
      const common = ['--state', path.join(ctx.dir, `${kind}-hostile`), '--product', PRODUCT, '--root', root, '--version', '2.1.0', '--key-protection', 'file'];
      const names = Object.keys(modes);
      const r = await runBatch(cmd, args, [['device-init', ...common], ...names.map((n) => ['status', ...common, '--lease-server', urls[n]]), ['status', ...common]]);
      names.forEach((n, i) => assert.ok(want[n].test(r[i + 1].error), `${kind} ${n}: ${JSON.stringify(r[i + 1])}`));
      assert.strictEqual(r[names.length + 1].status, 'unlicensed', kind);
    }
  } finally {
    for (const h of servers) await new Promise<void>((r) => h.close(() => r()));
  }
});
