#!/usr/bin/env node
/**
 * dpls — workspace administration, the local API server, and the client SDK.
 *
 * Commercial operations (products, orders, payments, licence issuance) go
 * through the REST API (`dpls serve`) so that RBAC and the sales rules of
 * SRS §14.2 always apply; the CLI deliberately has no "issue without an order"
 * shortcut.
 *
 * Secrets come from environment variables, never argv (visible to other users):
 *   DPLS_PASSPHRASE           vault passphrase
 *   DPLS_ADMIN_PASSWORD       first administrator's password (init only)
 *   DPLS_RECOVERY_PASSPHRASE  passphrase for vault backups
 *   DPLS_ROOT_PASSPHRASE      passphrase of the offline root key file
 */
import * as fs from 'fs';
import * as path from 'path';
import { DplsApp } from './app';
import { AuditLog } from './core/audit';
import { DplsError } from './core/errors';
import { inspectSqlite } from './data/sqlite-tools';
import { IssuerStudio } from './issuer/studio';
import { LicenseServer, createLicenseHttpServer } from './lanserver/server';
import { DplsClient } from './sdk/client';
import { KeyProtection } from './sdk/keystore';
import { createServer } from './server/http';
import { BackupScheduler } from './server/schedule';
import { restoreWorkspaceBackup, verifyWorkspaceBackup } from './issuer/backup';
import { buildRouter } from './server/routes';
import { decodeCertRequest, describeRequest, signCertRequest } from './issuer/ceremony';
import { KeyVault } from './core/vault';

type Args = { _: string[]; [k: string]: string | string[] | boolean };

function parse(argv: string[]): Args {
  const a: Args = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i];
    if (t.startsWith('--')) {
      const k = t.slice(2);
      a[k] = argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[++i] : true;
    } else a._.push(t);
  }
  return a;
}

const str = (a: Args, k: string, def?: string): string => {
  const v = a[k];
  if (typeof v === 'string') return v;
  if (def !== undefined) return def;
  throw new Error(`missing --${k}`);
};

function env(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`set ${name}`);
  return v;
}

const actor = () => process.env.USERNAME || process.env.USER || 'cli';

/** The first line of stdin as {passphrase, recoveryPassphrase?}; stdin stays open afterwards. */
function readSecretsLine(): Promise<{ passphrase: string; recoveryPassphrase?: string }> {
  return new Promise((resolve, reject) => {
    let buf = '';
    // On any error the pipe is closed too: an open stdin would keep the failed process alive.
    const fail = (msg: string) => {
      process.stdin.removeListener('data', onData);
      process.stdin.destroy();
      buf = '';
      reject(new Error(msg));
    };
    const onData = (d: Buffer) => {
      buf += d.toString('utf8');
      const nl = buf.indexOf('\n');
      if (nl < 0) {
        if (buf.length > 64 * 1024) fail('secrets line too long');
        return;
      }
      process.stdin.removeListener('data', onData);
      process.stdin.pause();
      let o: any;
      try {
        o = JSON.parse(buf.slice(0, nl));
        if (!o || typeof o.passphrase !== 'string') throw new Error('no passphrase');
      } catch (e) {
        return fail(`--secrets-stdin expects one JSON line: ${(e as Error).message}`);
      }
      buf = '';
      resolve({ passphrase: o.passphrase, recoveryPassphrase: typeof o.recoveryPassphrase === 'string' && o.recoveryPassphrase ? o.recoveryPassphrase : undefined });
    };
    process.stdin.on('data', onData);
    process.stdin.once('end', () => reject(new Error('stdin closed before the secrets line')));
  });
}

/** With --lease-server, borrow a seat for the duration of one command. */
async function leased<T>(a: Args, c: DplsClient, fn: () => T): Promise<T> {
  const server = typeof a['lease-server'] === 'string' ? (a['lease-server'] as string) : null;
  if (!server) return fn();
  await c.acquireLease(server, typeof a.user === 'string' ? a.user : undefined);
  try {
    return fn();
  } finally {
    await c.releaseLease().catch(() => undefined);
  }
}

function client(a: Args): DplsClient {
  const root = fs.readFileSync(str(a, 'root'), 'utf8').trim();
  return DplsClient.initialize({
    stateDir: str(a, 'state'), productId: str(a, 'product'), productVersion: str(a, 'version', '1.0.0'),
    trustAnchors: [{ name: 'root', publicKey: Buffer.from(root, 'hex') }],
    keyProtection: str(a, 'key-protection', 'auto') as KeyProtection,
  });
}

const HELP = `dpls — DPLS command line

Workspace (vault passphrase in DPLS_PASSPHRASE):
  init        --ws DIR --issuer-id ID --name NAME [--admin USER]    (password in DPLS_ADMIN_PASSWORD)
  serve       --ws DIR [--port 7443] [--host 127.0.0.1] [--allow-clients IP,IP] [--secrets-stdin]
                                       (--port 0 picks a free port; --secrets-stdin: see desktop/README.md)
  keys        --ws DIR
  checkpoint  --ws DIR                 signed audit checkpoint into out/
  backup      --ws DIR --dest FILE.dplsbak [--include-outputs] [--vault-only]
                                       full workspace backup; vault re-sealed under DPLS_RECOVERY_PASSPHRASE
  backup-verify --in FILE.dplsbak      check a backup (DPLS_RECOVERY_PASSPHRASE)
  restore     --in FILE.dplsbak --ws NEW_DIR   rebuild a workspace; its vault gets DPLS_PASSPHRASE
  audit-verify --ws DIR
  inspect     --in FILE.sqlite         schema, row counts, integrity, checksum

Root key ceremony (root key file passphrase in DPLS_ROOT_PASSPHRASE; see docs/ROOT_KEY.md):
  root-export   --ws DIR --out root.dplskey     copy the root key into its own key file (the vault keeps it)
  root-remove   --ws DIR --key root.dplskey     remove it from the vault once the file is proven to hold it
  root-restore  --ws DIR --key root.dplskey     put it back into the vault
  root-info     --key root.dplskey              (offline machine) which key the file holds
  root-sign     --key root.dplskey --request FILE.certreq --fingerprint FP --out FILE.cert
                                                (offline machine) without --fingerprint: show the request only
  issuer-cert   --ws DIR                        the installed issuer certificate and its expiry
  issuer-renew  --ws DIR [--rotate-key] [--valid-days 1825] [--out FILE.certreq]
                                                new issuer certificate (and licence-signing key); a request when the root is offline
  cert-request  distributor --ws DIR --distributor ID [--valid-days 365] --out FILE.certreq
  cert-import   --ws DIR --in FILE.cert         a certificate signed on the offline machine
  revoke-key    --ws DIR --key-id HEX --reason TEXT   withdraw a compromised issuer or distributor key (new .rev)

Client SDK (--state DIR --product CODE --root root.pub.hex [--version V]):
  device-init [--key-protection auto|dpapi|tpm|file]   (auto = DPAPI on Windows; tpm = keys sealed by the TPM)
  request     --out FILE.req [--customer-ref REF]
  activate    --perm FILE.perm
  status
  import-rev  --rev FILE.rev
  check       [--feature F] [--table T] [--field F]
  decrypt     --in FILE.edb --out FILE                (.edb containers)
  query       --db FILE.db --asset ID --sql "SELECT ..."   (SQLCipher products, read-only)
  check, decrypt and query accept --lease-server http://HOST:7450 [--user NAME] to borrow
  a seat from a site licence server instead of using a licence installed on this computer.

Site licence server (this computer holds a network/concurrent licence; same SDK options):
  license-server --allow CIDR,CIDR [--port 7450] [--host 0.0.0.0] [--lease-minutes 15]
                 [--devices ID,ID] [--seats-per-host 2]   (device allow-list; seats one address may hold)

Commercial operations: start 'dpls serve' and use the REST API (docs/API.md).
`;

async function main(): Promise<void> {
  const a = parse(process.argv.slice(2));
  const cmd = a._[0];
  const out = (o: unknown) => console.log(typeof o === 'string' ? o : JSON.stringify(o, null, 2));

  switch (cmd) {
    case 'init': {
      const app = await DplsApp.create(str(a, 'ws'), env('DPLS_PASSPHRASE'), {
        issuerId: str(a, 'issuer-id'), issuerName: str(a, 'name'), adminUsername: str(a, 'admin', 'admin'), adminPassword: env('DPLS_ADMIN_PASSWORD'),
      });
      out({ workspace: app.studio.dir, rootPublicKey: app.studio.rootPublicKey.toString('hex'), trustAnchorFile: path.join(app.studio.dir, 'trust', 'root.pub.hex') });
      return app.close();
    }
    case 'serve': {
      // --secrets-stdin (used by the desktop app): the first stdin line is JSON {passphrase, recoveryPassphrase?}; the
      // server stops when stdin closes, so it never outlives the window that started it.
      const piped = a['secrets-stdin'] ? await readSecretsLine() : null;
      let app: DplsApp;
      try {
        app = await DplsApp.open(str(a, 'ws'), piped ? piped.passphrase : env('DPLS_PASSPHRASE'));
      } catch (e) {
        if (piped) process.stdin.destroy(); // the open pipe would otherwise keep a failed start alive
        throw e;
      }
      const port = parseInt(str(a, 'port', '7443'), 10);
      const host = str(a, 'host', '127.0.0.1');
      const allowed = typeof a['allow-clients'] === 'string' ? (a['allow-clients'] as string).split(',').map((s) => s.trim()) : [];
      if (host !== '127.0.0.1' && host !== '::1' && allowed.length === 0) throw new Error('LAN mode needs --allow-clients with the operator IPs');
      const server = createServer(buildRouter(app), { host, port, allowedClients: allowed, staticDir: path.resolve(__dirname, '../../ui') });
      server.listen(port, host, () => {
        const actual = (server.address() as { port: number }).port; // --port 0 picks a free port
        out(`DPLS Management Studio: http://${host === '0.0.0.0' ? '127.0.0.1' : host}:${actual}/  (API under /api/v1; Ctrl+C to stop)`);
      });
      const rp = piped ? piped.recoveryPassphrase : process.env.DPLS_RECOVERY_PASSPHRASE;
      const scheduler = rp ? new BackupScheduler(app, rp, (m) => out(m)).start() : null;
      if (!rp) out('automatic backups are off (start with DPLS_RECOVERY_PASSPHRASE set and backup.interval_hours > 0 to enable them)');
      let stopping = false;
      const stop = () => {
        if (stopping) return;
        stopping = true;
        setTimeout(() => process.exit(0), 10_000).unref(); // open keep-alive connections must not hold the exit forever
        server.close(async () => {
          if (scheduler) await scheduler.stop();
          await app.closeAsync();
          process.exit(0);
        });
        (server as any).closeIdleConnections?.();
        // Node 12 has no closeIdleConnections: idle keep-alive sockets end with their timeout or the 10 s limit
      };
      process.on('SIGINT', stop);
      process.on('SIGTERM', stop);
      if (piped) process.stdin.on('end', stop).on('close', stop).resume();
      return;
    }
    case 'keys': {
      const s = await IssuerStudio.open(str(a, 'ws'), env('DPLS_PASSPHRASE'));
      out(s.listKeys());
      return s.close();
    }
    case 'checkpoint': {
      const s = await IssuerStudio.open(str(a, 'ws'), env('DPLS_PASSPHRASE'));
      s.auditCheckpoint(actor());
      out('checkpoint written to out/');
      return s.close();
    }
    case 'backup': {
      const s = await IssuerStudio.open(str(a, 'ws'), env('DPLS_PASSPHRASE'));
      const dest = str(a, 'dest');
      if (a['vault-only']) await s.backupVault(dest, env('DPLS_RECOVERY_PASSPHRASE'), actor());
      else await s.backupWorkspace(dest, env('DPLS_RECOVERY_PASSPHRASE'), actor(), { includeOutputs: !!a['include-outputs'] });
      out({ backup: dest });
      return s.close();
    }
    case 'backup-verify':
      return out(await verifyWorkspaceBackup(str(a, 'in'), env('DPLS_RECOVERY_PASSPHRASE')));
    case 'restore': {
      const r = await restoreWorkspaceBackup(str(a, 'in'), env('DPLS_RECOVERY_PASSPHRASE'), str(a, 'ws'), env('DPLS_PASSPHRASE'));
      return out({ restored: str(a, 'ws'), ...r });
    }
    case 'audit-verify': {
      const r = AuditLog.verifyFile(path.join(str(a, 'ws'), 'audit.log'));
      return out({ ok: true, records: r.records.length, head: r.head });
    }
    case 'inspect':
      return out(inspectSqlite(str(a, 'in')));
    case 'root-export': {
      const s = await IssuerStudio.open(str(a, 'ws'), env('DPLS_PASSPHRASE'));
      try {
        await s.exportRootKey(str(a, 'out'), env('DPLS_ROOT_PASSPHRASE'), actor());
        out({ keyFile: str(a, 'out'), rootKeyId: s.rootKeyId, next: 'copy the file to the offline machine and to backup media, then run root-remove' });
      } finally {
        s.close();
      }
      return;
    }
    case 'root-remove':
    case 'root-restore': {
      const s = await IssuerStudio.open(str(a, 'ws'), env('DPLS_PASSPHRASE'));
      try {
        if (cmd === 'root-remove') await s.removeRootKey(str(a, 'key'), env('DPLS_ROOT_PASSPHRASE'), actor());
        else await s.restoreRootKey(str(a, 'key'), env('DPLS_ROOT_PASSPHRASE'), actor());
        out({ rootKeyId: s.rootKeyId, rootOffline: s.rootOffline });
      } finally {
        s.close();
      }
      return;
    }
    case 'root-info': {
      const v = await KeyVault.open(str(a, 'key'), env('DPLS_ROOT_PASSPHRASE'));
      out(v.list().map((k) => ({ id: k.id, kind: k.kind, publicKey: k.publicKey, status: k.status })));
      return v.lock();
    }
    case 'root-sign': {
      const req = fs.readFileSync(str(a, 'request'));
      if (typeof a.fingerprint !== 'string') {
        out({ ...describeRequest(decodeCertRequest(req), req), next: 'compare the fingerprint with the one the studio showed, then run again with --fingerprint and --out' });
        process.exitCode = 2;
        return;
      }
      const dest = str(a, 'out');
      if (fs.existsSync(dest)) throw new Error(`${dest} exists`);
      const { certificate, request } = await signCertRequest(str(a, 'key'), env('DPLS_ROOT_PASSPHRASE'), req, a.fingerprint);
      fs.writeFileSync(dest, certificate);
      return out({ certificate: dest, ...describeRequest(request, req) });
    }
    case 'issuer-cert': {
      const s = await IssuerStudio.open(str(a, 'ws'), env('DPLS_PASSPHRASE'));
      out(s.issuerCertificateInfo());
      return s.close();
    }
    case 'issuer-renew': {
      const s = await IssuerStudio.open(str(a, 'ws'), env('DPLS_PASSPHRASE'));
      try {
        const r = s.renewIssuerCertificate({ rotateKey: !!a['rotate-key'], validDays: parseInt(str(a, 'valid-days', '1825'), 10), actor: actor() });
        if (r.installed) out({ installed: true, ...r.info });
        else {
          const dest = str(a, 'out', path.join(s.dir, 'out', `issuer-${Date.now()}.certreq`));
          fs.writeFileSync(dest, r.request);
          out({ installed: false, request: dest, fingerprint: r.fingerprint, next: 'sign it with root-sign on the offline machine, then cert-import' });
        }
      } finally {
        s.close();
      }
      return;
    }
    case 'cert-request': {
      if (a._[1] !== 'distributor') throw new Error('usage: cert-request distributor --ws DIR --distributor ID --out FILE.certreq');
      const app = await DplsApp.open(str(a, 'ws'), env('DPLS_PASSPHRASE'));
      try {
        const r = app.distributors.requestCertificate(str(a, 'distributor'), parseInt(str(a, 'valid-days', '365'), 10), actor());
        fs.writeFileSync(str(a, 'out'), r.request);
        out({ request: str(a, 'out'), fingerprint: r.fingerprint, next: 'sign it with root-sign on the offline machine, then cert-import' });
      } finally {
        app.close();
      }
      return;
    }
    case 'cert-import': {
      const s = await IssuerStudio.open(str(a, 'ws'), env('DPLS_PASSPHRASE'));
      try {
        out(s.importCertificate(fs.readFileSync(str(a, 'in')), actor()));
      } finally {
        s.close();
      }
      return;
    }
    case 'revoke-key': {
      const s = await IssuerStudio.open(str(a, 'ws'), env('DPLS_PASSPHRASE'));
      try {
        const r = s.revoke({ issuerKeyIds: [str(a, 'key-id').toLowerCase()], reason: str(a, 'reason'), actor: actor() });
        out({ revocationList: r.file, seq: r.seq, next: 'distribute the .rev file to every client' });
      } finally {
        s.close();
      }
      return;
    }
    case 'device-init': {
      const c = client(a);
      out({ deviceId: c.generateDeviceKeys() });
      return c.shutdown();
    }
    case 'request': {
      const c = client(a);
      fs.writeFileSync(str(a, 'out'), c.createActivationRequest(typeof a['customer-ref'] === 'string' ? a['customer-ref'] : undefined));
      out({ deviceId: c.deviceId, request: str(a, 'out') });
      return c.shutdown();
    }
    case 'activate': {
      const c = client(a);
      const v = c.activateLicense(fs.readFileSync(str(a, 'perm')));
      out({ status: v.status, licenseId: v.payload.licenseId, issuer: v.issuer.issuerId, expiresAt: v.expiresAt ? new Date(v.expiresAt * 1000).toISOString() : 'never' });
      return c.shutdown();
    }
    case 'status': {
      const c = client(a);
      const st = c.getLicenseStatus();
      out(st.status === 'valid' || st.status === 'grace' ? { ...st, license: c.getLicenseInfo() } : st);
      return c.shutdown();
    }
    case 'import-rev': {
      const c = client(a);
      c.importRevocationList(fs.readFileSync(str(a, 'rev')));
      out(c.getLicenseStatus());
      return c.shutdown();
    }
    case 'check': {
      const c = client(a);
      const opt = (k: string) => (typeof a[k] === 'string' ? (a[k] as string) : undefined);
      out({ allowed: await leased(a, c, () => c.checkPermission({ feature: opt('feature'), table: opt('table'), field: opt('field') })) });
      return c.shutdown();
    }
    case 'decrypt': {
      const c = client(a);
      out({ decrypted: await leased(a, c, () => c.openEncryptedDatabase(str(a, 'in'), str(a, 'out')).path) });
      return c.shutdown();
    }
    case 'query': {
      const c = client(a);
      await leased(a, c, () => {
        const db = c.openProtectedSqlite(str(a, 'db'), str(a, 'asset'));
        try {
          const st = db.prepare(str(a, 'sql'));
          if (!(st as unknown as { readonly: boolean }).readonly) throw new Error('only statements that read are allowed'); // VACUUM INTO, writes
          out(st.all());
        } finally {
          db.close();
        }
      });
      return c.shutdown();
    }
    case 'license-server': {
      const c = client(a);
      const list = (k: string) => (typeof a[k] === 'string' ? (a[k] as string).split(',').map((x) => x.trim()).filter(Boolean) : []);
      const allow = list('allow');
      const host = str(a, 'host', '0.0.0.0');
      const port = parseInt(str(a, 'port', '7450'), 10);
      if (host !== '127.0.0.1' && host !== '::1' && allow.length === 0) throw new Error('give --allow with the workstation addresses, e.g. --allow 192.168.1.0/24');
      const devices = list('devices');
      const srv = new LicenseServer(c, { leaseSeconds: Math.round(parseFloat(str(a, 'lease-minutes', '15')) * 60), allowedDevices: devices.length ? devices : undefined,
        maxSeatsPerHost: parseInt(str(a, 'seats-per-host', '2'), 10),
      });
      const st = srv.status();
      const h = createLicenseHttpServer(srv, { allow });
      h.listen(port, host, () =>
        out(`DPLS site licence server for ${st.productId} (${st.seats} seats) on http://${host}:${port}/v1/lease  (status: http://127.0.0.1:${port}/v1/status; Ctrl+C to stop)`),
      );
      const stop = () => h.close(() => (c.shutdown(), process.exit(0)));
      process.on('SIGINT', stop);
      process.on('SIGTERM', stop);
      return;
    }
    default:
      process.stdout.write(HELP);
      if (cmd && cmd !== 'help') process.exitCode = 2;
  }
}

main().catch((e) => {
  console.error(e instanceof DplsError ? e.message : `error: ${(e as Error).message}`);
  process.exitCode = 1;
});
