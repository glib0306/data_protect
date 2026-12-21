/** REST API (SRS §17) over real HTTP: the commercial flow plus the §17.2 security controls. */
import * as assert from 'assert';
import * as fs from 'fs';
import * as http from 'http';
import * as path from 'path';
import { createServer } from '../src/server/http';
import { buildRouter } from '../src/server/routes';
import { DplsClient } from '../src/sdk/client';
import { test } from './harness';
import { makeApp } from './mgmt.test';

interface Resp {
  status: number;
  body: any;
  headers: http.IncomingHttpHeaders;
}

function call(port: number, method: string, url: string, opts: { token?: string; body?: unknown; headers?: Record<string, string>; raw?: string } = {}): Promise<Resp> {
  return new Promise((resolve, reject) => {
    const payload = opts.raw ?? (opts.body === undefined ? undefined : JSON.stringify(opts.body));
    const req = http.request(
      {
        host: '127.0.0.1', port, method, path: url,
        headers: {
          ...(payload !== undefined ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {}),
          ...(opts.token ? { Authorization: `Bearer ${opts.token}` } : {}),
          ...opts.headers,
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let body: any = text;
          try {
            body = JSON.parse(text);
          } catch {
            /* csv etc. */
          }
          resolve({ status: res.statusCode ?? 0, body, headers: res.headers });
        });
      },
    );
    req.on('error', (e: any) => (e.code === 'ECONNRESET' || e.code === 'EPIPE' ? resolve({ status: 413, body: null, headers: {} }) : reject(e)));
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

async function withServer(fn: (port: number, env: Awaited<ReturnType<typeof makeApp>>) => Promise<void>, opts = {}) {
  const env = await makeApp();
  const server = createServer(buildRouter(env.app), { port: 0, ...opts });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  const port = (server.address() as any).port as number;
  try {
    await fn(port, env);
  } finally {
    await new Promise((r) => server.close(r));
    await env.app.closeAsync();
  }
}

test('API: product → customer → order → invoice → payment → activation → licence, by role', async () => {
  await withServer(async (port, env) => {
    const ok = (r: Resp, what: string) => {
      assert.ok(r.status === 200, `${what}: ${r.status} ${JSON.stringify(r.body)}`);
      return r.body;
    };
    const admin = ok(await call(port, 'POST', '/api/v1/auth/login', { body: { username: 'admin', password: 'admin password 123' } }), 'login').token;
    for (const [u, role] of [['sally', 'sales_operator'], ['alex', 'accountant'], ['lena', 'license_manager']])
      ok(await call(port, 'POST', '/api/v1/users', { token: admin, body: { username: u, displayName: u, password: `${u} password 1`, roles: [role] } }), `user ${u}`);
    const login = async (u: string) => ok(await call(port, 'POST', '/api/v1/auth/login', { body: { username: u, password: `${u} password 1` } }), u).token as string;
    const sally = await login('sally');
    const alex = await login('alex');
    const lena = await login('lena');

    // product setup by admin
    const pid = ok(await call(port, 'POST', '/api/v1/products', { token: admin, body: { code: 'maps', name: 'Offline Maps' } }), 'product').id;
    const ed = ok(await call(port, 'POST', `/api/v1/products/maps/editions`, { token: admin, body: { code: 'std', name: 'Standard', licenseType: 'subscription', validityDays: 30, maxDevices: 1, features: ['view'] } }), 'edition').id;
    ok(await call(port, 'POST', `/api/v1/editions/${ed}/prices`, { token: admin, body: { currency: 'KES', amountMinor: 250000 } }), 'price');
    fs.mkdirSync(path.join(env.app.studio.dir, 'import'), { recursive: true });
    fs.writeFileSync(path.join(env.app.studio.dir, 'import', 'tiles.bin'), Buffer.alloc(5000, 7));
    const job = ok(await call(port, 'POST', '/api/v1/encryption/jobs', { token: admin, body: { file: 'tiles.bin', assetId: 'maps-tiles-1', productId: pid, format: 'edb' } }), 'encrypt');
    assert.ok(['queued', 'running'].includes(job.status), 'jobs return at once');
    let status = job.status;
    for (let i = 0; i < 200 && (status === 'queued' || status === 'running'); i++) {
      await new Promise((res) => setTimeout(res, 50));
      status = ok(await call(port, 'GET', `/api/v1/encryption/jobs/${job.id}`, { token: admin }), 'job').status;
    }
    assert.strictEqual(status, 'done');

    // sales operator: customer + order, but cannot issue licences or record payments
    const cust = ok(await call(port, 'POST', '/api/v1/customers', { token: sally, body: { kind: 'individual', name: 'Amina Otieno', email: 'amina@example.org' } }), 'customer');
    const order = ok(await call(port, 'POST', '/api/v1/orders', { token: sally, body: { customerId: cust.id, currency: 'KES', items: [{ editionId: ed, quantity: 1 }] } }), 'order');
    assert.strictEqual((await call(port, 'POST', '/api/v1/orders', { token: sally, body: { customerId: cust.id, currency: 'KES', items: [{ editionId: ed, quantity: 1, unitPriceMinor: 1 }] } })).status, 403);
    const inv = ok(await call(port, 'POST', `/api/v1/orders/${order.id}/invoice`, { token: sally, body: {} }), 'invoice');
    assert.strictEqual((await call(port, 'POST', '/api/v1/payments', { token: sally, body: { invoiceId: inv.id, amountMinor: 250000, currency: 'KES', method: 'cash' } })).status, 403);
    assert.strictEqual((await call(port, 'POST', '/api/v1/licenses/issue', { token: sally, body: { orderItemId: order.items[0].id, deviceIds: ['x'] } })).status, 403);

    // customer device creates an activation request
    const client = DplsClient.initialize({ stateDir: path.join(env.dir, 'kiosk'), productId: 'maps', productVersion: '1.0.0', trustAnchors: [{ name: 'r', publicKey: env.app.studio.rootPublicKey }] });
    client.generateDeviceKeys();
    const dev = ok(await call(port, 'POST', '/api/v1/activation-requests', { token: lena, body: { request: client.createActivationRequest().toString('base64'), customerId: cust.id } }), 'req');

    const early = await call(port, 'POST', '/api/v1/licenses/issue', { token: lena, body: { orderItemId: order.items[0].id, deviceIds: [dev.deviceId] } });
    assert.strictEqual(early.status, 400);
    assert.ok(/FR-170/.test(early.body.error.message));

    ok(await call(port, 'POST', '/api/v1/payments', { token: alex, body: { invoiceId: inv.number, amountMinor: 250000, currency: 'KES', method: 'mobile-money', reference: 'MPESA-QX1' } }), 'payment');
    const lic = ok(await call(port, 'POST', '/api/v1/licenses/issue', { token: lena, body: { orderItemId: order.items[0].id, deviceIds: [dev.deviceId] } }), 'issue');
    const v = client.activateLicense(Buffer.from(lic.perm, 'base64'));
    assert.strictEqual(v.status, 'valid');
    assert.ok(client.readProtectedResource(path.join(env.app.studio.dir, 'out', 'maps-tiles-1.edb')).equals(Buffer.alloc(5000, 7)));

    const verified = ok(await call(port, 'POST', '/api/v1/licenses/verify', { token: lena, body: { perm: lic.perm, productCode: 'maps', deviceId: dev.deviceId } }), 'verify');
    assert.strictEqual(verified.valid, true);
    assert.ok(!JSON.stringify(verified).includes('"ct"'), 'wrapped key material in API response');
    assert.strictEqual((await call(port, 'POST', '/api/v1/licenses/verify', { token: lena, body: { perm: lic.perm, productCode: 'other' } })).body.valid, false);

    // reports & audit
    const dash = ok(await call(port, 'GET', '/api/v1/reports/dashboard', { token: admin }), 'dashboard');
    assert.strictEqual(dash.licenses.active, 1);
    const csv = await call(port, 'GET', '/api/v1/reports/sales?period=day&format=csv', { token: admin });
    assert.ok(String(csv.headers['content-type']).startsWith('text/csv') && String(csv.body).startsWith('period,product'));
    assert.strictEqual((await call(port, 'GET', '/api/v1/audit', { token: sally })).status, 403);
    const trail = ok(await call(port, 'GET', '/api/v1/audit?action=license.issue', { token: admin }), 'audit');
    assert.strictEqual(trail[0].actor, 'lena');
    assert.strictEqual(ok(await call(port, 'GET', '/api/v1/audit/verify', { token: admin }), 'verify').ok, true);

    // revocation through the API reaches the client
    const rev = ok(await call(port, 'POST', '/api/v1/licenses/revoke', { token: lena, body: { licenseIds: [lic.licenseId], reason: 'fraud' } }), 'revoke');
    client.importRevocationList(Buffer.from(rev.rev, 'base64'));
    assert.strictEqual(client.getLicenseStatus().status, 'revoked');
  });
});

test('API security: auth, Host/Origin checks, JSON-only, size limit, path traversal, rate limit, headers', async () => {
  await withServer(
    async (port) => {
      const r401 = await call(port, 'GET', '/api/v1/products');
      assert.strictEqual(r401.status, 401);
      assert.strictEqual(r401.headers['cache-control'], 'no-store');
      assert.strictEqual(r401.headers['x-content-type-options'], 'nosniff');
      assert.strictEqual(r401.headers['access-control-allow-origin'], undefined);
      assert.strictEqual((await call(port, 'GET', '/api/v1/products', { token: 'f'.repeat(64) })).status, 401);
      assert.strictEqual((await call(port, 'GET', '/api/v1/products', { headers: { Host: 'evil.example:80' } })).status, 421);
      assert.strictEqual((await call(port, 'POST', '/api/v1/auth/login', { body: {}, headers: { Origin: 'http://evil.example' } })).status, 403);
      assert.strictEqual((await call(port, 'POST', '/api/v1/auth/login', { raw: 'username=a', headers: { 'Content-Type': 'application/x-www-form-urlencoded' } })).status, 415);
      assert.strictEqual((await call(port, 'POST', '/api/v1/auth/login', { raw: '{bad json' })).status, 400);
      // Malformed percent-encoding and odd paths must not crash the server (security review finding 3).
      assert.strictEqual((await call(port, 'GET', '/api/v1/invoices/%E0')).status, 404);
      assert.strictEqual((await call(port, 'GET', '/api/v1/customers/%')).status, 404);
      assert.ok([400, 404].includes((await call(port, 'GET', '//')).status));
      assert.strictEqual((await call(port, 'GET', '/api/v1/products')).status, 401); // still alive
      assert.strictEqual((await call(port, 'POST', '/api/v1/auth/login', { raw: JSON.stringify({ x: 'a'.repeat(2 * 1024 * 1024) }) })).status, 413);
      assert.strictEqual((await call(port, 'GET', '/api/v1/nope')).status, 404);
      assert.strictEqual((await call(port, 'DELETE', '/api/v1/products')).status, 405);

      const token = (await call(port, 'POST', '/api/v1/auth/login', { body: { username: 'admin', password: 'admin password 123' } })).body.token;
      for (const file of ['../vault.cbor', '..\\vault.cbor', '/etc/passwd', 'C:\\Windows\\win.ini', 'a/../../x'])
        assert.strictEqual((await call(port, 'POST', '/api/v1/assets/inspect', { token, body: { file } })).status, 400, file);
      const bad = await call(port, 'POST', '/api/v1/orders', { token, body: { customerId: 'x', currency: 'USD', items: 'nope' } });
      assert.strictEqual(bad.status, 400);
      assert.ok(!JSON.stringify(bad.body).includes('at '), 'stack trace leaked');
      const me = await call(port, 'GET', '/api/v1/auth/me', { token });
      assert.ok(!JSON.stringify(me.body).includes('password'));

      let limited = false;
      for (let i = 0; i < 8; i++) if ((await call(port, 'POST', '/api/v1/auth/login', { body: { username: 'x', password: 'y' } })).status === 429) limited = true;
      assert.ok(limited, 'login rate limit never triggered');
    },
    { loginRatePerMinute: 5 },
  );
});

test('UI: static files with strict CSP, client-side routes, no escape from the UI folder, same-origin writes only', async () => {
  const staticDir = path.join(__dirname, '..', '..', 'ui');
  const index = fs.readFileSync(path.join(staticDir, 'index.html'), 'utf8');
  await withServer(
    async (port) => {
      const root = await call(port, 'GET', '/');
      assert.strictEqual(root.status, 200);
      assert.ok(String(root.headers['content-type']).startsWith('text/html'));
      const csp = String(root.headers['content-security-policy']);
      assert.ok(csp.includes("script-src 'self'") && !csp.includes('unsafe-inline') && !csp.includes('unsafe-eval'), csp);
      assert.ok(csp.includes("frame-ancestors 'none'"));
      assert.strictEqual(root.headers['x-content-type-options'], 'nosniff');
      assert.ok(String((await call(port, 'GET', '/app.js')).headers['content-type']).includes('javascript'));
      assert.strictEqual((await call(port, 'GET', '/sales/123')).body, index, 'client route should fall back to index.html');

      // Nothing outside ui/ is reachable, however the path is spelled.
      for (const p of ['/../package.json', '/..%2fpackage.json', '/%2e%2e/%2e%2e/package.json', '/..%5c..%5cpackage.json', '/%00', '/%E0%A4%A'])
        assert.strictEqual((await call(port, 'GET', p)).body, index, p);
      // API paths never fall through to the UI.
      assert.strictEqual((await call(port, 'GET', '/api/v1/unknown')).status, 404);

      const creds = { username: 'admin', password: 'admin password 123' };
      const same = await call(port, 'POST', '/api/v1/auth/login', { body: creds, headers: { Origin: `http://127.0.0.1:${port}` } });
      assert.strictEqual(same.status, 200, 'same-origin login should work');
      for (const origin of ['http://evil.example', `http://localhost:${port}`, 'null', `https://127.0.0.1:${port}`])
        assert.strictEqual((await call(port, 'POST', '/api/v1/auth/login', { body: creds, headers: { Origin: origin } })).status, 403, origin);

      // The list endpoints the UI relies on.
      const token = same.body.token;
      for (const p of ['/api/v1/licenses', '/api/v1/devices', '/api/v1/assets', '/api/v1/roles', '/api/v1/users', '/api/v1/tax-rules', '/api/v1/currencies', '/api/v1/packages', '/api/v1/distributors'])
        assert.strictEqual((await call(port, 'GET', p, { token })).status, 200, p);
      assert.strictEqual((await call(port, 'GET', '/api/v1/users')).status, 401);
    },
    { staticDir },
  );
});

test('API: upload, convert, compare, and PDF / Excel documents', async () => {
  await withServer(async (port, env) => {
    const token = (await call(port, 'POST', '/api/v1/auth/login', { body: { username: 'admin', password: 'admin password 123' } })).body.token;
    const up = (name: string, data: string, type = 'application/octet-stream') =>
      call(port, 'PUT', `/api/v1/import-files/${encodeURIComponent(name)}`, { token, raw: data, headers: { 'Content-Type': type } });

    assert.strictEqual((await up('crops.csv', 'id,name\n1,maize\n2,beans\n')).status, 200);
    assert.strictEqual((await up('crops.csv', 'x')).status, 400, 'no overwrite');
    assert.strictEqual((await up('x.csv', 'a', 'application/json')).status, 415);
    assert.strictEqual((await call(port, 'PUT', '/api/v1/import-files/y.csv', { raw: 'a', headers: { 'Content-Type': 'application/octet-stream' } })).status, 401);
    for (const n of ['con.csv', 'NUL', 'com1.txt', '..%2Fx.csv', 'a.csv.'])
      assert.strictEqual((await up(n, 'a')).status, 400, n);
    const files = (await call(port, 'GET', '/api/v1/assets/files', { token })).body.map((f: any) => f.name);
    assert.deepStrictEqual(files, ['crops.csv']);

    const conv = await call(port, 'POST', '/api/v1/assets/convert', { token, body: { file: 'crops.csv' } });
    assert.strictEqual(conv.status, 200, JSON.stringify(conv.body));
    assert.strictEqual(conv.body.output, 'crops.sqlite');
    assert.ok(!JSON.stringify(conv.body).includes(env.app.studio.dir), 'server paths are not disclosed');
    await up('crops2.csv', 'id,name\n1,maize\n3,rice\n');
    await call(port, 'POST', '/api/v1/assets/convert', { token, body: { file: 'crops2.csv', table: 'crops' } });
    const cmp = await call(port, 'POST', '/api/v1/assets/compare', { token, body: { fileA: 'crops.sqlite', fileB: 'crops2.sqlite' } });
    assert.strictEqual(cmp.status, 200, JSON.stringify(cmp.body));
    assert.deepStrictEqual([cmp.body.tables[0].added, cmp.body.tables[0].removed, cmp.body.tables[0].unchanged], [1, 1, 1]);

    // Sale -> invoice PDF and receipt PDF; reports in xlsx and pdf.
    const orderId = env.app.sales.createOrder({ customerId: env.customer.id, currency: 'USD', taxRuleId: env.vat, items: [{ editionId: env.pro, quantity: 1 }] }, 'op1');
    const inv = env.app.sales.issueInvoice(orderId, 'op1');
    const pay = env.app.sales.recordPayment({ invoiceId: inv.id, amountMinor: 1000, currency: 'USD', method: 'cash' }, 'cashier');
    const pdf = await call(port, 'GET', `/api/v1/invoices/${inv.number}/pdf`, { token });
    assert.strictEqual(pdf.headers['content-type'], 'application/pdf');
    assert.ok(String(pdf.headers['content-disposition']).includes(`${inv.number}.pdf`));
    assert.ok(String(pdf.body).startsWith('%PDF-1.4'));
    assert.ok(String((await call(port, 'GET', `/api/v1/payments/${pay.receipt}/receipt`, { token })).body).startsWith('%PDF'));
    const xlsx = await call(port, 'GET', '/api/v1/reports/outstanding?format=xlsx', { token });
    assert.strictEqual(xlsx.status, 200);
    assert.ok(String(xlsx.headers['content-type']).includes('spreadsheetml'));
    assert.ok(String((await call(port, 'GET', '/api/v1/reports/sales?period=month&format=pdf', { token })).body).startsWith('%PDF'));
    assert.strictEqual((await call(port, 'GET', '/api/v1/reports/sales?format=doc', { token })).status, 400);

    assert.strictEqual((await call(port, 'PUT', '/api/v1/settings/company.name', { token, body: { value: 'ACME Data Ltd' } })).status, 200);
    assert.strictEqual((await call(port, 'GET', '/api/v1/settings', { token })).body['company.name'], 'ACME Data Ltd');
    assert.strictEqual((await call(port, 'PUT', '/api/v1/settings/backup.interval_hours', { token, body: { value: 'often' } })).status, 400);
    assert.strictEqual((await call(port, 'POST', '/api/v1/import-files/delete', { token, body: { file: 'crops2.csv' } })).status, 200);
  });
});

test('API: workspace backups are created, listed and verified by key managers only', async () => {
  await withServer(async (port, env) => {
    const token = (await call(port, 'POST', '/api/v1/auth/login', { body: { username: 'admin', password: 'admin password 123' } })).body.token;
    const recoveryPassphrase = 'recovery passphrase for tests';
    const made = await call(port, 'POST', '/api/v1/backups/workspace', { token, body: { name: 'nightly', recoveryPassphrase } });
    assert.strictEqual(made.status, 200, JSON.stringify(made.body));
    assert.strictEqual(made.body.file, 'nightly.dplsbak');
    assert.strictEqual((await call(port, 'POST', '/api/v1/backups/workspace', { token, body: { name: 'nightly', recoveryPassphrase } })).status, 400);
    assert.strictEqual((await call(port, 'POST', '/api/v1/backups/workspace', { token, body: { name: '../x', recoveryPassphrase } })).status, 400);
    const list = (await call(port, 'GET', '/api/v1/backups', { token })).body;
    assert.deepStrictEqual(list.map((b: any) => [b.name, b.kind]), [['nightly.dplsbak', 'workspace']]);
    const ok = await call(port, 'POST', '/api/v1/backups/verify', { token, body: { name: 'nightly.dplsbak', recoveryPassphrase } });
    assert.strictEqual(ok.status, 200, JSON.stringify(ok.body));
    assert.strictEqual(ok.body.ok, true);
    const wrong = await call(port, 'POST', '/api/v1/backups/verify', { token, body: { name: 'nightly.dplsbak', recoveryPassphrase: 'not the right passphrase' } });
    assert.strictEqual(wrong.status, 400);
    assert.strictEqual((await call(port, 'GET', '/api/v1/backups')).status, 401);
    assert.ok(env.app.studio.audit.search((r) => r.action === 'workspace.backup.verify').length === 2);
  });
});
