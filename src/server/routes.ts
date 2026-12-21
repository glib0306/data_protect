/** REST API v1 (SRS §17.1), every route behind authentication and an RBAC permission. */
import * as fs from 'fs';
import * as path from 'path';
import { DplsApp } from '../app';
import { AuditLog } from '../core/audit';
import { parseSign1 } from '../core/cose';
import { verifyPermission } from '../core/license';
import { randomBytes } from '../core/primitives';
import { compareSqlite } from '../data/compare';
import { verifyWorkspaceBackup } from '../issuer/backup';
import { ImportFormat, importToSqlite } from '../data/importers';
import { inspectSqlite, previewTable, TableSelection } from '../data/sqlite-tools';
import { Company, invoicePdf, receiptPdf, reportPdf, reportXlsx } from '../reports/documents';
import { AuthService, Principal } from '../mgmt/auth';
import { setSetting, setting } from '../mgmt/db';
import { ReportService } from '../mgmt/reports';
import { HttpError, Req, Router } from './http';

// ---------------------------------------------------------------- validation helpers

const bad = (m: string): never => {
  throw new HttpError(400, m);
};
function str(b: any, k: string, opt = false, max = 500): string {
  const v = b?.[k];
  if (v === undefined || v === null || v === '') return opt ? (undefined as any) : bad(`${k} is required`);
  if (typeof v !== 'string' || v.length > max) bad(`${k} must be a string of at most ${max} characters`);
  return v;
}
function int(b: any, k: string, opt = false): number {
  const v = b?.[k];
  if (v === undefined || v === null) return opt ? (undefined as any) : bad(`${k} is required`);
  if (!Number.isSafeInteger(v)) bad(`${k} must be an integer`);
  return v;
}
function strArr(b: any, k: string, opt = false): string[] {
  const v = b?.[k];
  if (v === undefined || v === null) return opt ? (undefined as any) : bad(`${k} is required`);
  if (!Array.isArray(v) || v.length > 1000 || !v.every((x) => typeof x === 'string' && x.length <= 200)) bad(`${k} must be an array of strings`);
  return v;
}
function b64(b: any, k: string, maxBytes = 256 * 1024): Buffer {
  const s = str(b, k, false, Math.ceil((maxBytes * 4) / 3) + 4);
  if (!/^[A-Za-z0-9+/=\s]+$/.test(s)) bad(`${k} must be base64`);
  return Buffer.from(s, 'base64');
}

/** Files the server reads/writes must sit inside the workspace's import/ or backups/ folder (§20.4). */
function workspaceFile(app: DplsApp, folder: 'import' | 'backups', name: string): string {
  if (!/^[A-Za-z0-9][A-Za-z0-9._ -]{0,200}$/.test(name) || name.includes('..')) bad('file name may not contain path separators');
  // Windows device names (con, nul, com1 ...) open devices, not files, whatever the extension.
  if (/^(con|prn|aux|nul|com[0-9]|lpt[0-9]|conin\$|conout\$)(\.|$)/i.test(name) || /[. ]$/.test(name)) bad('reserved file name');
  const dir = path.join(app.studio.dir, folder);
  fs.mkdirSync(dir, { recursive: true });
  const full = path.resolve(dir, name);
  if (path.dirname(full) !== path.resolve(dir)) bad('invalid file name');
  return full;
}

export function buildRouter(app: DplsApp): Router {
  const r = new Router();
  const audit = app.studio.audit;

  /** Wrap a handler with authentication + permission check. */
  const guard = (permission: string, fn: (req: Req, who: Principal) => unknown) => async (req: Req) => {
    const who = app.auth.authenticate(req.token);
    AuthService.require(who, permission);
    return fn(req, who);
  };

  const company = (): Company => {
    const db = app.studio.db;
    let name = setting(db, 'company.name', '');
    if (!name) name = String((parseSign1(app.studio.issuerCertificate, 'application/dpls-cert+cbor').payload as any).name ?? 'DPLS');
    const opt = (k: string) => setting(db, k, '') || undefined;
    return { name, address: opt('company.address'), taxId: opt('company.tax_id'), email: opt('company.email'), phone: opt('company.phone'), footer: opt('invoice.footer') };
  };
  const units = (currency: string): number => {
    const row = app.studio.db.prepare('SELECT minor_units FROM currencies WHERE code = ?').get(currency) as { minor_units: number } | undefined;
    return row ? row.minor_units : 2;
  };

  // ---------------------------------------------------------------- auth
  r.on('POST', '/api/v1/auth/login', async (req) => app.auth.login(str(req.body, 'username', false, 64), str(req.body, 'password', false, 1024), req.remote));
  r.on('POST', '/api/v1/auth/logout', (req) => {
    if (req.token) app.auth.logout(req.token);
    return { ok: true };
  });
  r.on('GET', '/api/v1/auth/me', (req) => {
    const p = app.auth.authenticate(req.token);
    return { userId: p.userId, username: p.username, permissions: [...p.permissions].sort() };
  });

  // ---------------------------------------------------------------- users
  r.on('POST', '/api/v1/users', guard('users.manage', async (req, who) => ({
    id: await app.auth.createUser(str(req.body, 'username', false, 64), str(req.body, 'displayName', false, 200), str(req.body, 'password', false, 1024), strArr(req.body, 'roles'), who.username),
  })));
  r.on('PUT', '/api/v1/users/:id/roles', guard('users.manage', (req, who) => (app.auth.setRoles(req.params.id, strArr(req.body, 'roles'), who.username), { ok: true })));

  // ---------------------------------------------------------------- settings
  const SETTINGS = [
    'invoice.number_format', 'order.number_format', 'receipt.number_format', 'credit_note.number_format', 'customer.number_format', 'policy.revoke_on_full_refund',
    'company.name', 'company.address', 'company.tax_id', 'company.email', 'company.phone', 'invoice.footer', 'backup.interval_hours', 'backup.keep',
  ];
  r.on('GET', '/api/v1/settings', guard('settings.manage', () => {
    const out: Record<string, string | null> = {};
    for (const k of SETTINGS) out[k] = setting(app.studio.db, k, '') || null;
    return out;
  }));
  r.on('PUT', '/api/v1/settings/:key', guard('settings.manage', (req, who) => {
    if (!SETTINGS.includes(req.params.key)) bad(`unknown setting; allowed: ${SETTINGS.join(', ')}`);
    const value = str(req.body, 'value', false, req.params.key === 'company.address' || req.params.key === 'invoice.footer' ? 500 : 100);
    if (req.params.key.startsWith('backup.') && !/^[0-9]{1,4}$/.test(value)) bad('a whole number is required');
    setSetting(app.studio.db, req.params.key, value);
    audit.append(who.username, 'settings.change', req.params.key, { value });
    return { ok: true };
  }));
  r.on('GET', '/api/v1/tax-rules', guard('sales.read', () => app.studio.db.prepare('SELECT id, name, rate_bp, country FROM tax_rules WHERE active = 1 ORDER BY name').all()));
  r.on('GET', '/api/v1/currencies', guard('sales.read', () => app.studio.db.prepare('SELECT code, minor_units, name FROM currencies ORDER BY code').all()));
  r.on('POST', '/api/v1/tax-rules', guard('settings.manage', (req, who) => ({
    id: app.catalog.addTaxRule(str(req.body, 'name'), int(req.body, 'rateBp'), str(req.body, 'country', true, 3) ?? null, who.username),
  })));

  // ---------------------------------------------------------------- products
  r.on('GET', '/api/v1/products', guard('products.read', () => app.catalog.listProducts()));
  r.on('POST', '/api/v1/products', guard('products.write', (req, who) => ({
    id: app.catalog.createProduct({ code: str(req.body, 'code', false, 64), name: str(req.body, 'name'), category: str(req.body, 'category', true), description: str(req.body, 'description', true, 5000) }, who.username),
  })));
  r.on('GET', '/api/v1/products/:id', guard('products.read', (req) => {
    const p = app.catalog.product(req.params.id);
    return {
      ...p,
      editions: app.catalog.listEditions(p.id).map((e) => ({ ...e, prices: app.studio.db.prepare('SELECT currency, amount_minor, valid_from FROM product_prices WHERE edition_id = ? AND valid_to IS NULL').all(e.id) })),
      versions: app.studio.db.prepare('SELECT version, released_at, notes FROM product_versions WHERE product_id = ? ORDER BY released_at').all(p.id),
      assets: app.studio.db.prepare('SELECT id, format, alg, output_sha256, created_at FROM database_assets WHERE product_id = ? ORDER BY created_at').all(p.id),
    };
  }));
  r.on('POST', '/api/v1/products/:id/editions', guard('products.write', (req, who) => {
    const b = req.body;
    if (b.tables !== undefined && (typeof b.tables !== 'object' || Array.isArray(b.tables))) bad('tables must be an object');
    return {
      id: app.catalog.addEdition(app.catalog.product(req.params.id).id, {
        code: str(b, 'code', false, 64), name: str(b, 'name'), licenseType: str(b, 'licenseType', false, 32) as any, validityDays: b.validityDays === null ? null : int(b, 'validityDays', true),
        graceDays: int(b, 'graceDays', true), maxDevices: int(b, 'maxDevices', true), features: strArr(b, 'features', true), tables: b.tables, datasets: strArr(b, 'datasets', true),
        geo: strArr(b, 'geo', true), minVersion: str(b, 'minVersion', true, 32), maxVersion: str(b, 'maxVersion', true, 32), isTrial: b.isTrial === true,
        seats: int(b, 'seats', true), usageLimit: int(b, 'usageLimit', true),
      }, who.username),
    };
  }));
  r.on('POST', '/api/v1/products/:id/versions', guard('products.write', (req, who) => ({
    id: app.catalog.addVersion(app.catalog.product(req.params.id).id, str(req.body, 'version', false, 32), str(req.body, 'notes', true, 5000) ?? '', who.username),
  })));
  r.on('POST', '/api/v1/editions/:id/prices', guard('products.write', (req, who) => ({
    id: app.catalog.setPrice(req.params.id, str(req.body, 'currency', false, 3), int(req.body, 'amountMinor'), who.username),
  })));

  // ---------------------------------------------------------------- customers
  r.on('POST', '/api/v1/customers', guard('customers.write', (req, who) => {
    const b = req.body;
    const kind = str(b, 'kind', false, 20) as 'individual' | 'organization';
    if (kind !== 'individual' && kind !== 'organization') bad('kind must be individual or organization');
    return app.catalog.createCustomer({
      kind, name: str(b, 'name', false, 200), email: str(b, 'email', true, 200), phone: str(b, 'phone', true, 50), country: str(b, 'country', true, 3),
      taxId: str(b, 'taxId', true, 50), organizationId: str(b, 'organizationId', true, 64), group: str(b, 'group', true, 64), notes: str(b, 'notes', true, 5000),
    }, who.username);
  }));
  r.on('GET', '/api/v1/customers', guard('customers.read', (req) => app.catalog.searchCustomers(req.query.get('q') ?? '', parseInt(req.query.get('limit') ?? '50', 10) || 50)));
  r.on('GET', '/api/v1/customers/:id', guard('customers.read', (req) => {
    const c = app.catalog.customer(req.params.id);
    return { ...c, history: app.catalog.customerHistory(c.id) };
  }));
  r.on('POST', '/api/v1/customers/:id/anonymize', guard('customers.write', (req, who) => (app.catalog.anonymizeCustomer(req.params.id, who.username), { ok: true })));

  // ---------------------------------------------------------------- sales
  r.on('POST', '/api/v1/orders', guard('sales.write', (req, who) => {
    const b = req.body;
    if (!Array.isArray(b.items) || b.items.length === 0 || b.items.length > 200) bad('items must be a non-empty array');
    const items = b.items.map((it: any) => ({
      editionId: str(it, 'editionId', false, 64), quantity: int(it, 'quantity'), discountMinor: int(it, 'discountMinor', true),
      unitPriceMinor: int(it, 'unitPriceMinor', true),
    }));
    if (items.some((i: any) => i.unitPriceMinor !== undefined)) AuthService.require(who, 'sales.price_override'); // FR-146/162
    const id = app.sales.createOrder({ customerId: str(b, 'customerId', false, 64), currency: str(b, 'currency', false, 3), items, taxRuleId: str(b, 'taxRuleId', true, 64), notes: str(b, 'notes', true, 2000) }, who.username);
    return app.sales.order(id);
  }));
  r.on('GET', '/api/v1/orders', guard('sales.read', (req) => app.sales.listOrders({ status: req.query.get('status') ?? undefined, customerId: req.query.get('customerId') ?? undefined })));
  r.on('GET', '/api/v1/orders/:id', guard('sales.read', (req) => app.sales.order(req.params.id)));
  r.on('POST', '/api/v1/orders/:id/invoice', guard('sales.write', (req, who) => app.sales.issueInvoice(req.params.id, who.username)));
  r.on('POST', '/api/v1/orders/:id/cancel', guard('sales.write', (req, who) => (app.sales.cancelOrder(req.params.id, str(req.body, 'reason'), who.username), { ok: true })));
  r.on('POST', '/api/v1/orders/:id/approve-license-exception', guard('licenses.approve_exception', (req, who) => (app.sales.approveLicenseException(req.params.id, str(req.body, 'reason'), who.username), { ok: true })));
  r.on('GET', '/api/v1/invoices/:id', guard('sales.read', (req) => {
    const inv = app.studio.db.prepare('SELECT * FROM invoices WHERE id = ? OR number = ?').get(req.params.id, req.params.id) as any;
    if (!inv) throw new HttpError(404, 'unknown invoice');
    return { ...inv, snapshot: JSON.parse(inv.snapshot) };
  }));
  r.on('GET', '/api/v1/invoices/:id/pdf', guard('sales.read', (req, who) => {
    const db = app.studio.db;
    const inv = db.prepare('SELECT * FROM invoices WHERE id = ? OR number = ?').get(req.params.id, req.params.id) as any;
    if (!inv) throw new HttpError(404, 'unknown invoice');
    const payments = db.prepare('SELECT receipt_number, amount_minor, method, received_at, reference FROM payments WHERE invoice_id = ? ORDER BY received_at').all(inv.id) as any[];
    const refunded = (db.prepare('SELECT coalesce(sum(r.amount_minor), 0) AS s FROM refunds r JOIN payments p ON p.id = r.payment_id WHERE p.invoice_id = ?').get(inv.id) as { s: number }).s;
    audit.append(who.username, 'sales.invoice.print', inv.number, {});
    return { text: invoicePdf({ ...inv, snapshot: JSON.parse(inv.snapshot), payments, refundedMinor: refunded }, company(), units), contentType: 'application/pdf', filename: `${inv.number}.pdf` };
  }));
  r.on('GET', '/api/v1/payments/:id/receipt', guard('sales.read', (req) => {
    const db = app.studio.db;
    const p = db.prepare('SELECT * FROM payments WHERE id = ? OR receipt_number = ?').get(req.params.id, req.params.id) as any;
    if (!p) throw new HttpError(404, 'unknown payment');
    const inv = db.prepare('SELECT * FROM invoices WHERE id = ?').get(p.invoice_id) as any;
    const paid = (db.prepare('SELECT coalesce(sum(amount_minor), 0) AS s FROM payments WHERE invoice_id = ? AND received_at <= ?').get(inv.id, p.received_at) as { s: number }).s;
    const snap = JSON.parse(inv.snapshot);
    const pdf = receiptPdf(
      { receipt: p.receipt_number, amount_minor: p.amount_minor, currency: p.currency, method: p.method, reference: p.reference, received_at: p.received_at, invoice: inv.number, customer: snap.customer.name, balance_minor: inv.total_minor - paid },
      company(), units,
    );
    return { text: pdf, contentType: 'application/pdf', filename: `${p.receipt_number}.pdf` };
  }));
  r.on('POST', '/api/v1/payments', guard('payments.write', (req, who) => app.sales.recordPayment({
    invoiceId: str(req.body, 'invoiceId', false, 64), amountMinor: int(req.body, 'amountMinor'), currency: str(req.body, 'currency', false, 3),
    method: str(req.body, 'method', false, 40), reference: str(req.body, 'reference', true, 200), receivedAt: str(req.body, 'receivedAt', true, 40),
  }, who.username)));
  r.on('POST', '/api/v1/refunds', guard('refunds.write', (req, who) => {
    const out = app.sales.refund({ paymentId: str(req.body, 'paymentId', false, 64), amountMinor: int(req.body, 'amountMinor'), reason: str(req.body, 'reason') }, who.username);
    const policy = out.fullyRefunded ? app.licensing.applyRefundPolicy(out.orderId, who.username) : { revoked: [], rev: null };
    return { ...out, revokedLicenses: policy.revoked, revocationList: policy.rev ? policy.rev.toString('base64') : null };
  }));

  // ---------------------------------------------------------------- database studio / encryption
  r.on('POST', '/api/v1/assets/inspect', guard('assets.read', (req) => inspectSqlite(workspaceFile(app, 'import', str(req.body, 'file')))));
  r.on('POST', '/api/v1/assets/preview', guard('assets.read', (req) =>
    previewTable(workspaceFile(app, 'import', str(req.body, 'file')), str(req.body, 'table', false, 200), int(req.body, 'limit', true) ?? 50, int(req.body, 'offset', true) ?? 0)));
  r.onRaw('PUT', '/api/v1/import-files/:name', async (req) => {
    const who = app.auth.authenticate(req.token);
    AuthService.require(who, 'assets.protect');
    const dest = workspaceFile(app, 'import', req.params.name);
    if (fs.existsSync(dest)) bad('a file with that name exists in import/');
    const limit = 2 * 1024 * 1024 * 1024;
    const tmp = path.join(path.dirname(dest), `.${path.basename(dest)}.${randomBytes(4).toString('hex')}.partial`);
    const out = fs.createWriteStream(tmp, { flags: 'wx', mode: 0o600 });
    let size = 0;
    try {
      await new Promise<void>((resolve, reject) => {
        const s = req.stream!;
        s.on('data', (c: Buffer) => {
          size += c.length;
          if (size > limit) {
            s.destroy();
            reject(new HttpError(413, 'upload larger than 2 GiB'));
          }
        });
        s.on('error', reject);
        out.on('error', reject);
        out.on('finish', () => resolve());
        s.pipe(out);
      });
      if (fs.existsSync(dest)) bad('a file with that name exists in import/');
      fs.renameSync(tmp, dest);
    } catch (e) {
      out.destroy();
      try {
        fs.unlinkSync(tmp);
      } catch {
        /* gone */
      }
      throw e;
    }
    audit.append(who.username, 'import.upload', req.params.name, { size });
    return { name: req.params.name, size };
  });
  r.on('POST', '/api/v1/import-files/delete', guard('assets.protect', (req, who) => {
    const f = workspaceFile(app, 'import', str(req.body, 'file'));
    if (!fs.existsSync(f)) throw new HttpError(404, 'no such file');
    fs.unlinkSync(f);
    audit.append(who.username, 'import.delete', path.basename(f), {});
    return { ok: true };
  }));
  r.on('POST', '/api/v1/assets/convert', guard('assets.protect', async (req, who) => {
    const b = req.body;
    const src = workspaceFile(app, 'import', str(b, 'file'));
    const format = str(b, 'format', true, 10) as ImportFormat | undefined;
    if (format && !['csv', 'json', 'xlsx', 'mysql'].includes(format)) bad('format must be csv, json, xlsx or mysql');
    const outName = str(b, 'output', true, 200) ?? `${path.basename(src, path.extname(src))}.sqlite`;
    const dest = workspaceFile(app, 'import', outName);
    if (b.header !== undefined && typeof b.header !== 'boolean') bad('header must be true or false');
    const res = await importToSqlite(src, dest, { format, table: str(b, 'table', true, 120), delimiter: str(b, 'delimiter', true, 2), header: b.header });
    audit.append(who.username, 'asset.convert', path.basename(src), { output: outName, format: res.format, tables: res.tables.map((t) => `${t.name}:${t.rows}`) });
    return { ...res, output: outName };
  }));
  r.on('POST', '/api/v1/assets/compare', guard('assets.read', (req) => {
    const res = compareSqlite(workspaceFile(app, 'import', str(req.body, 'fileA')), workspaceFile(app, 'import', str(req.body, 'fileB')));
    return { ...res, a: path.basename(res.a), b: path.basename(res.b) };
  }));
  const protectSpec = (req: Req, who: Principal) => {
    const b = req.body;
    const src = workspaceFile(app, 'import', str(b, 'file'));
    const productId = app.catalog.product(str(b, 'productId', false, 64)).id;
    const format = (str(b, 'format', true, 20) ?? 'sqlcipher') as 'sqlcipher' | 'edb';
    let selection: TableSelection[] | undefined;
    let alg: 'AES-256-GCM' | 'ChaCha20-Poly1305' | undefined;
    if (format === 'sqlcipher') {
      if (b.selection !== undefined) {
        if (!Array.isArray(b.selection)) bad('selection must be an array');
        selection = b.selection.map((s: any) => ({ table: str(s, 'table', false, 200), columns: strArr(s, 'columns', true), where: str(s, 'where', true, 2000) }));
      }
    } else if (format === 'edb') {
      alg = (str(b, 'alg', true, 32) ?? 'AES-256-GCM') as 'AES-256-GCM' | 'ChaCha20-Poly1305';
      if (alg !== 'AES-256-GCM' && alg !== 'ChaCha20-Poly1305') bad('alg must be AES-256-GCM or ChaCha20-Poly1305');
    } else bad('format must be sqlcipher or edb');
    return { format, src, assetId: str(b, 'assetId', false, 100), productId, alg, selection, actor: who.username };
  };
  // Synchronous for the caller, but the work runs in a worker thread so the server stays responsive.
  r.on('POST', '/api/v1/assets/import', guard('assets.protect', async (req, who) => {
    const asset = await app.studio.startProtection(protectSpec(req, who)).done;
    return { ...asset, file: path.basename(asset.file) };
  }));
  // Asynchronous: returns the job at once; poll GET /encryption/jobs/:id, cancel with POST .../cancel.
  r.on('POST', '/api/v1/encryption/jobs', guard('assets.protect', (req, who) => {
    const { jobId } = app.studio.startProtection(protectSpec(req, who));
    return app.studio.jobs.get(jobId);
  }));
  r.on('GET', '/api/v1/encryption/jobs', guard('assets.read', () => app.studio.jobs.list(100).map((j) => ({ ...j, source: path.basename(j.source) }))));
  r.on('POST', '/api/v1/encryption/jobs/:id/cancel', guard('assets.protect', (req, who) => {
    if (!app.studio.jobs.cancel(req.params.id)) throw new HttpError(409, 'job is not queued or running');
    audit.append(who.username, 'asset.job.cancel', req.params.id, {});
    return app.studio.jobs.get(req.params.id);
  }));
  r.on('GET', '/api/v1/encryption/jobs/:id', guard('assets.read', (req) => {
    const j = app.studio.jobs.get(req.params.id);
    if (!j) throw new HttpError(404, 'unknown job');
    return { ...j, source: path.basename(j.source) };
  }));

  // ---------------------------------------------------------------- devices & licences
  r.on('POST', '/api/v1/activation-requests', guard('devices.write', (req, who) => {
    const out = app.studio.importActivationRequest(b64(req.body, 'request', 64 * 1024), who.username, str(req.body, 'customerId', true, 64));
    return { deviceId: out.device.id, productCode: out.request.productId, platform: out.request.platform, customerRef: out.request.customerRef ?? null, isNew: out.isNew };
  }));
  r.on('POST', '/api/v1/licenses/issue', guard('licenses.issue', (req, who) => {
    const out = app.licensing.issueForOrderItem({ orderItemId: str(req.body, 'orderItemId', false, 64), deviceIds: strArr(req.body, 'deviceIds'), assetIds: strArr(req.body, 'assetIds', true), actor: who.username });
    return { licenseId: out.licenseId, perm: out.bytes.toString('base64') };
  }));
  r.on('POST', '/api/v1/licenses/verify', guard('licenses.read', (req) => {
    const productCode = str(req.body, 'productCode', false, 64);
    try {
      const v = verifyPermission(b64(req.body, 'perm', 1024 * 1024), {
        trust: { anchors: [{ name: 'root', publicKey: app.studio.rootPublicKey }] }, productId: productCode, deviceId: str(req.body, 'deviceId', true, 64),
      });
      const { keys, ...payload } = v.payload;
      return { valid: true, status: v.status, issuer: v.issuer.issuerId, payload: { ...payload, devices: payload.devices.map((d) => d.deviceId), wrappedKeys: keys.length } };
    } catch (e) {
      return { valid: false, error: (e as Error).message };
    }
  }));
  r.on('POST', '/api/v1/licenses/renew', guard('licenses.issue', (req, who) => {
    const out = app.licensing.renewOrUpgrade({ licenseId: str(req.body, 'licenseId', false, 64), orderItemId: str(req.body, 'orderItemId', false, 64), assetIds: strArr(req.body, 'assetIds', true), actor: who.username });
    return { licenseId: out.licenseId, perm: out.bytes.toString('base64') };
  }));
  r.on('POST', '/api/v1/licenses/revoke', guard('licenses.revoke', (req, who) => {
    const licenseIds = strArr(req.body, 'licenseIds', true) ?? [];
    const deviceIds = strArr(req.body, 'deviceIds', true) ?? [];
    if (!licenseIds.length && !deviceIds.length) bad('licenseIds or deviceIds required');
    const out = app.studio.revoke({ licenseIds, deviceIds, reason: str(req.body, 'reason'), actor: who.username });
    return { seq: out.seq, rev: out.bytes.toString('base64') };
  }));
  r.on('GET', '/api/v1/licenses', guard('licenses.read', (req) =>
    app.studio.db.prepare(
      `SELECT l.id, c.code AS customer, c.name AS customer_name, p.code AS product, l.edition_code, l.license_type, l.status, l.issuer_id,
              l.not_after, l.issued_at, (SELECT count(*) FROM license_devices d WHERE d.license_id = l.id) AS devices
       FROM licenses l JOIN customers c ON c.id = l.customer_id JOIN products p ON p.id = l.product_id
       WHERE (@status IS NULL OR l.status = @status) ORDER BY l.issued_at DESC LIMIT 500`,
    ).all({ status: req.query.get('status') || null })));
  r.on('GET', '/api/v1/devices', guard('licenses.read', () =>
    app.studio.db.prepare(
      `SELECT d.id, d.platform, d.status, d.first_seen_at, p.code AS product, c.code AS customer, c.name AS customer_name
       FROM devices d JOIN products p ON p.id = d.product_id LEFT JOIN customers c ON c.id = d.customer_id ORDER BY d.first_seen_at DESC LIMIT 500`,
    ).all()));
  r.on('GET', '/api/v1/assets', guard('assets.read', () =>
    app.studio.db.prepare(`SELECT a.id, p.code AS product, a.format, a.alg, a.output_sha256, a.created_at, a.created_by FROM database_assets a JOIN products p ON p.id = a.product_id ORDER BY a.created_at DESC`).all()));
  r.on('GET', '/api/v1/assets/files', guard('assets.read', () => {
    const dir = path.join(app.studio.dir, 'import');
    fs.mkdirSync(dir, { recursive: true });
    return fs.readdirSync(dir).filter((n) => !n.startsWith('.') && fs.statSync(path.join(dir, n)).isFile()).map((n) => ({ name: n, size: fs.statSync(path.join(dir, n)).size }));
  }));
  r.on('GET', '/api/v1/roles', guard('users.manage', () => app.studio.db.prepare('SELECT id, description FROM roles ORDER BY id').all()));
  r.on('GET', '/api/v1/users', guard('users.manage', () =>
    app.studio.db.prepare(`SELECT u.id, u.username, u.display_name, u.status, u.last_login_at, group_concat(ur.role_id) AS roles FROM users u LEFT JOIN user_roles ur ON ur.user_id = u.id GROUP BY u.id ORDER BY u.username`).all()));
  r.on('GET', '/api/v1/licenses/:id', guard('licenses.read', (req) => app.studio.license(req.params.id)));
  r.on('GET', '/api/v1/licenses/:id/perm', guard('licenses.read', (req) => {
    const row = app.studio.db.prepare('SELECT perm FROM licenses WHERE id = ?').get(req.params.id) as { perm: Buffer } | undefined;
    if (!row) throw new HttpError(404, 'unknown licence');
    return { json: { perm: row.perm.toString('base64') }, filename: `${req.params.id}.perm.json` };
  }));
  r.on('GET', '/api/v1/revocations/latest', guard('licenses.read', () => {
    const rev = app.studio.latestRevocationList();
    return { rev: rev ? rev.toString('base64') : null };
  }));

  // ---------------------------------------------------------------- packages
  r.on('POST', '/api/v1/packages/build', guard('packages.build', (req, who) => {
    const b = req.body;
    const kind = (str(b, 'kind', true, 10) ?? 'full') as 'full' | 'update';
    if (kind !== 'full' && kind !== 'update') bad('kind must be full or update');
    const extra = (strArr(b, 'documents', true) ?? []).map((name) => ({ path: workspaceFile(app, 'import', name), name: `docs/${name}`, role: 'document' as const }));
    const out = app.studio.buildProductPackage({
      productId: app.catalog.product(str(b, 'productId', false, 64)).id, kind, version: str(b, 'version', false, 32), previousVersion: str(b, 'previousVersion', true, 32),
      minSdkVersion: str(b, 'minSdkVersion', true, 32), allowRollback: b.allowRollback === true, assetIds: strArr(b, 'assetIds'), extraFiles: extra,
      removed: strArr(b, 'removed', true), notes: str(b, 'notes', true, 5000), actor: who.username,
    });
    return { packageId: out.packageId, file: path.basename(out.file), sha256: out.sha256, size: out.size };
  }));
  r.on('GET', '/api/v1/packages', guard('products.read', () =>
    app.studio.db.prepare(`SELECT k.id, p.code AS product, k.kind, k.version, k.previous_version, k.size_bytes, k.sha256, k.created_at FROM encrypted_packages k JOIN products p ON p.id = k.product_id ORDER BY k.created_at DESC`).all()));

  // ---------------------------------------------------------------- distributors
  const D = app.distributors;
  r.on('GET', '/api/v1/distributors', guard('distributors.manage', () => D.list()));
  r.on('POST', '/api/v1/distributors', guard('distributors.manage', (req, who) => {
    D.create({ id: str(req.body, 'id', false, 41), name: str(req.body, 'name'), email: str(req.body, 'email', true, 200), territories: strArr(req.body, 'territories', true),
      commissionBp: int(req.body, 'commissionBp', true), currency: str(req.body, 'currency', false, 3) }, who.username);
    return D.get(req.body.id);
  }));
  r.on('GET', '/api/v1/distributors/:id', guard('distributors.manage', (req) => ({ ...D.get(req.params.id), reconciliation: D.reconcile(req.params.id) })));
  r.on('POST', '/api/v1/distributors/:id/keys', guard('distributors.manage', (req, who) => (D.registerKeys(req.params.id, b64(req.body, 'registration', 64 * 1024), who.username), { ok: true })));
  r.on('POST', '/api/v1/distributors/:id/pricing', guard('distributors.manage', (req, who) => (D.setPricing(req.params.id, str(req.body, 'editionId', false, 64), int(req.body, 'wholesaleMinor'), who.username), { ok: true })));
  r.on('POST', '/api/v1/distributors/:id/quotas', guard('distributors.manage', (req, who) => ({ id: D.allocateQuota(req.params.id, str(req.body, 'editionId', false, 64), int(req.body, 'licenses'), str(req.body, 'validUntil', false, 40), who.username) })));
  r.on('POST', '/api/v1/distributors/:id/kit', guard('distributors.manage', (req, who) => {
    AuthService.require(who, 'keys.manage'); // a kit hands over product keys, so key-custody rights are needed too
    return { kit: D.issueKit(req.params.id, int(req.body, 'validDays'), who.username).toString('base64') };
  }));
  r.on('POST', '/api/v1/distributors/sales', guard('distributors.manage', (req, who) => D.importSales(b64(req.body, 'sales', 16 * 1024 * 1024), who.username)));
  r.on('POST', '/api/v1/distributors/:id/commissions', guard('distributors.manage', (req, who) => D.commissionStatement(req.params.id, str(req.body, 'period', false, 7), who.username)));
  r.on('POST', '/api/v1/distributors/:id/suspend', guard('distributors.manage', (req, who) => (D.suspend(req.params.id, who.username), { ok: true })));

  // ---------------------------------------------------------------- reports
  const asCsvOr = (req: Req, rows: any[], name: string) => {
    const format = req.query.get('format');
    const title = name.replace(/-/g, ' ').replace(/^./, (c) => c.toUpperCase());
    if (format === 'csv') return { text: ReportService.toCsv(rows), contentType: 'text/csv; charset=utf-8', filename: `${name}.csv` };
    if (format === 'xlsx') return { text: reportXlsx(title, rows, units), contentType: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', filename: `${name}.xlsx` };
    if (format === 'pdf') {
      const sub = `Generated ${new Date().toISOString().slice(0, 16).replace('T', ' ')} UTC${req.query.get('from') ? ` \u00b7 from ${req.query.get('from')}` : ''}${req.query.get('to') ? ` to ${req.query.get('to')}` : ''}`;
      return { text: reportPdf(title, sub, rows, company(), units), contentType: 'application/pdf', filename: `${name}.pdf` };
    }
    if (format && format !== 'json') bad('format must be json, csv, xlsx or pdf');
    return rows;
  };
  r.on('GET', '/api/v1/reports/dashboard', guard('reports.read', () => app.reports.dashboard()));
  r.on('GET', '/api/v1/reports/sales', guard('reports.read', (req) => {
    const period = (req.query.get('period') ?? 'month') as 'day' | 'month' | 'year';
    if (!['day', 'month', 'year'].includes(period)) bad('period must be day, month or year');
    return asCsvOr(req, app.reports.sales(period, req.query.get('from') ?? undefined, req.query.get('to') ?? undefined), `sales-${period}`);
  }));
  r.on('GET', '/api/v1/reports/outstanding', guard('reports.read', (req) => asCsvOr(req, app.reports.outstanding(), 'outstanding')));
  r.on('GET', '/api/v1/reports/expiry', guard('reports.read', (req) => asCsvOr(req, app.reports.licenseExpiry(parseInt(req.query.get('days') ?? '60', 10) || 60), 'license-expiry')));

  // ---------------------------------------------------------------- audit & backup
  r.on('GET', '/api/v1/audit', guard('audit.read', (req) => {
    const action = req.query.get('action');
    const actor = req.query.get('actor');
    const limit = Math.min(parseInt(req.query.get('limit') ?? '200', 10) || 200, 5000);
    return audit.search((x) => (!action || x.action.startsWith(action)) && (!actor || x.actor === actor)).slice(-limit).reverse();
  }));
  r.on('GET', '/api/v1/audit/verify', guard('audit.read', () => {
    const v = AuditLog.verifyFile(path.join(app.studio.dir, 'audit.log'));
    return { ok: true, records: v.records.length, head: v.head };
  }));
  r.on('POST', '/api/v1/backups', guard('keys.manage', async (req, who) => {
    const name = str(req.body, 'name', false, 100);
    const pass = str(req.body, 'recoveryPassphrase', false, 1024);
    if (pass.length < 16) bad('recovery passphrase must be at least 16 characters');
    const dest = workspaceFile(app, 'backups', `${name}.vault`);
    if (fs.existsSync(dest)) bad('a backup with that name exists');
    await app.studio.backupVault(dest, pass, who.username);
    return { file: path.basename(dest) };
  }));
  r.on('GET', '/api/v1/backups', guard('keys.manage', () => {
    const dir = path.join(app.studio.dir, 'backups');
    if (!fs.existsSync(dir)) return [];
    return fs.readdirSync(dir)
      .filter((f) => !f.startsWith('.') && (f.endsWith('.dplsbak') || f.endsWith('.vault')))
      .map((f) => {
        const st = fs.statSync(path.join(dir, f));
        return { name: f, kind: f.endsWith('.dplsbak') ? 'workspace' : 'vault', size: st.size, modifiedAt: st.mtime.toISOString() };
      })
      .sort((a, b) => (a.modifiedAt < b.modifiedAt ? 1 : -1));
  }));
  r.on('POST', '/api/v1/backups/workspace', guard('keys.manage', async (req, who) => {
    const name = str(req.body, 'name', false, 100);
    const pass = str(req.body, 'recoveryPassphrase', false, 1024);
    if (pass.length < 16) bad('recovery passphrase must be at least 16 characters');
    const dest = workspaceFile(app, 'backups', `${name}.dplsbak`);
    if (fs.existsSync(dest)) bad('a backup with that name exists');
    const h = await app.studio.backupWorkspace(dest, pass, who.username, { includeOutputs: req.body?.includeOutputs === true });
    return { file: path.basename(dest), files: h.files.length, size: fs.statSync(dest).size };
  }));
  r.on('POST', '/api/v1/backups/verify', guard('keys.manage', async (req, who) => {
    const name = str(req.body, 'name', false, 210);
    if (!name.endsWith('.dplsbak')) bad('only workspace backups (.dplsbak) can be verified here');
    const file = workspaceFile(app, 'backups', name);
    if (!fs.existsSync(file)) throw new HttpError(404, 'no such backup');
    try {
      const v = await verifyWorkspaceBackup(file, str(req.body, 'recoveryPassphrase', false, 1024));
      audit.append(who.username, 'workspace.backup.verify', name, { ok: true });
      return v;
    } catch (e) {
      audit.append(who.username, 'workspace.backup.verify', name, { ok: false });
      bad((e as Error).message);
    }
  }));

  return r;
}
