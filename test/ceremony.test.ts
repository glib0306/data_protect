/**
 * Root key ceremony (SRS 11.2): the root key moves to an offline key file; certificates the root must sign travel as
 * requests and come back as certificates; issuer key rotation and withdrawal of a compromised key.
 */
import * as assert from 'assert';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { DistributorTool } from '../src/distributor/tool';
import { restoreWorkspaceBackup } from '../src/issuer/backup';
import { IssuerStudio } from '../src/issuer/studio';
import { requestFingerprint, signCertRequest } from '../src/issuer/ceremony';
import { parseSign1 } from '../src/core/cose';
import { decode, encode } from '../src/core/cbor';
import { keyId } from '../src/core/trust';
import { rejectsCode, test, throwsCode } from './harness';
import { makeApp } from './mgmt.test';

const FAST = { m: 1024, t: 1, p: 1 };
const ROOT_PASS = 'root key file passphrase 1';
const CLI = path.join(__dirname, '..', 'src', 'cli.js');

test('Root key ceremony: offline root, signed requests, distributor kits, issuer key rotation and key withdrawal', async () => {
  const env = await makeApp();
  const st = env.app.studio;
  const D = env.app.distributors;
  const keyFile = path.join(env.dir, 'root.dplskey');
  const anchors = [{ name: 'r', publicKey: st.rootPublicKey }];

  // 1. Export, prove, remove. A short passphrase, a wrong passphrase and someone else's key file are refused.
  await assert.rejects(st.exportRootKey(path.join(env.dir, 'short.dplskey'), 'too short', 'ceremony'), /16 characters/);
  await st.exportRootKey(keyFile, ROOT_PASS, 'ceremony');
  assert.strictEqual(st.rootOffline, false, 'exporting alone removes nothing');
  await rejectsCode(st.removeRootKey(keyFile, 'wrong passphrase 123', 'ceremony'), 'DPLS_E_VAULT_BAD_PASSPHRASE');
  const evil = await makeApp();
  const evilKey = path.join(evil.dir, 'evil.dplskey');
  await evil.app.studio.exportRootKey(evilKey, ROOT_PASS, 'x');
  await assert.rejects(st.removeRootKey(evilKey, ROOT_PASS, 'ceremony'), /DPLS_E_KEY_UNKNOWN|DPLS_E_INTEGRITY_FAILED/);
  await st.removeRootKey(keyFile, ROOT_PASS, 'ceremony');
  assert.strictEqual(st.rootOffline, true);
  const rootEntry = st.listKeys().find((k) => k.id === st.rootKeyId)!;
  assert.strictEqual(rootEntry.status, 'offline');
  assert.strictEqual(rootEntry.publicKey, st.rootPublicKey.toString('hex'), 'the public key stays');
  const vaultBytes = fs.readFileSync(path.join(env.dir, 'ws', 'vault.cbor'));
  assert.ok(st.issuerCertificateInfo().daysLeft > 1000);

  // 2. Day-to-day work does not need the root: licences, revocation lists, packages.
  const dev = env.device('ws1');
  const lic1 = st.issueLicense({ customerId: env.customer.id, productId: env.productId, editionCode: 'pro', licenseType: 'subscription', deviceIds: [dev.deviceId!], assetIds: ['agri-2026.1'], validDays: 30, actor: 'licmgr' });
  assert.strictEqual(dev.activateLicense(lic1.bytes).status, 'valid');
  st.buildProductPackage({ productId: env.productId, kind: 'full', version: '1.0.0', assetIds: ['agri-2026.1'], actor: 'pm' });

  // 3. A distributor kit needs a root-signed certificate: request, sign offline, import.
  D.create({ id: 'emea-01', name: 'EMEA Data Resellers', territories: ['KE'], commissionBp: 1500, currency: 'USD' }, 'salesmgr');
  D.setPricing('emea-01', env.pro, 9000, 'salesmgr');
  D.allocateQuota('emea-01', env.pro, 2, new Date(Date.now() + 90 * 86400_000).toISOString(), 'salesmgr');
  const { tool, registration } = DistributorTool.create(path.join(env.dir, 'distributor'), 'emea-01', anchors);
  D.registerKeys('emea-01', registration, 'salesmgr');
  throwsCode(() => D.issueKit('emea-01', 180, 'custodian'), 'DPLS_E_KEY_OFFLINE');
  const dreq = D.requestCertificate('emea-01', 365, 'custodian');
  await rejectsCode(signCertRequest(keyFile, ROOT_PASS, dreq.request, 'aaaa bbbb'), 'DPLS_E_INTEGRITY_FAILED');
  await rejectsCode(signCertRequest(evilKey, ROOT_PASS, dreq.request, dreq.fingerprint), 'DPLS_E_KEY_UNKNOWN');
  await rejectsCode(signCertRequest(keyFile, 'wrong passphrase 123', dreq.request, dreq.fingerprint), 'DPLS_E_VAULT_BAD_PASSPHRASE');
  // a request whose certificate was changed on the way (more devices per licence) has another fingerprint; if the
  // operator signs it anyway, the studio refuses the result because it never asked for that certificate
  const doc = decode(dreq.request) as any;
  doc.cert.constraints.maxDevices = 999;
  const altered = encode(doc);
  const sneaky = await signCertRequest(keyFile, ROOT_PASS, altered, requestFingerprint(altered));
  throwsCode(() => st.importCertificate(sneaky.certificate, 'custodian'), 'DPLS_E_ISSUER_UNTRUSTED');
  const dcert = await signCertRequest(keyFile, ROOT_PASS, dreq.request, dreq.fingerprint.replace(/ /g, '').toUpperCase());
  assert.strictEqual(st.importCertificate(dcert.certificate, 'custodian').purpose, 'distributor');
  throwsCode(() => st.importCertificate(dcert.certificate, 'custodian'), 'DPLS_E_ISSUER_UNTRUSTED'); // request already fulfilled
  const kit = D.issueKit('emea-01', 180, 'custodian');
  assert.ok(tool.importKit(kit).editions.length >= 1);

  // 4. Issuer key rotation with the root offline. Licences signed earlier keep working.
  const oldKey = st.issuerCertificateInfo().keyId;
  const r = st.renewIssuerCertificate({ rotateKey: true, validDays: 400, actor: 'ceremony' });
  assert.ok(!r.installed);
  if (r.installed) return;
  assert.strictEqual(st.issuerCertificateInfo().keyId, oldKey, 'nothing changes until the certificate comes back');
  assert.ok(st.issuerCertificateInfo().pendingKeyId);
  // asking again reuses the pending key, and replaces the first request
  const pending = st.issuerCertificateInfo().pendingKeyId;
  await new Promise((res) => setTimeout(res, 1100)); // a later second, so the two certificates differ
  const r2 = st.renewIssuerCertificate({ rotateKey: true, validDays: 400, actor: 'ceremony' });
  assert.ok(!r2.installed);
  if (r2.installed) return;
  assert.strictEqual(st.issuerCertificateInfo().pendingKeyId, pending);
  const stale = await signCertRequest(keyFile, ROOT_PASS, r.request, r.fingerprint);
  throwsCode(() => st.importCertificate(stale.certificate, 'ceremony'), 'DPLS_E_ISSUER_UNTRUSTED');
  const icert = await signCertRequest(keyFile, ROOT_PASS, r2.request, r2.fingerprint);
  st.importCertificate(icert.certificate, 'ceremony');
  const info = st.issuerCertificateInfo();
  assert.notStrictEqual(info.keyId, oldKey);
  assert.strictEqual(info.pendingKeyId, null);
  assert.ok(info.daysLeft >= 399 && info.daysLeft <= 400, String(info.daysLeft));
  assert.ok(fs.readdirSync(path.join(env.dir, 'ws', 'trust', 'history')).some((n) => n.startsWith(`issuer-${oldKey}-`)));
  throwsCode(() => st.importCertificate(icert.certificate, 'x'), 'DPLS_E_ISSUER_UNTRUSTED'); // already imported
  const dev2 = env.device('ws2');
  const lic2 = st.issueLicense({ customerId: env.customer.id, productId: env.productId, editionCode: 'pro', licenseType: 'subscription', deviceIds: [dev2.deviceId!], assetIds: ['agri-2026.1'], validDays: 30, actor: 'licmgr' });
  assert.strictEqual(dev2.activateLicense(lic2.bytes).status, 'valid');
  assert.strictEqual(dev.getLicenseStatus().status, 'valid', 'a licence from the old key is still valid');

  // 5. Withdraw the old key (as after a compromise): its licences stop working, the new key's do not.
  throwsCode(() => st.revoke({ issuerKeyIds: [info.keyId], reason: 'x', actor: 'admin' }), 'rotate it first');
  assert.throws(() => st.revoke({ issuerKeyIds: [keyId(st.rootPublicKey).toString('hex')], reason: 'x', actor: 'admin' }), /root key/);
  const rev = st.revoke({ issuerKeyIds: [oldKey], reason: 'licence key exposed', actor: 'admin' });
  dev.importRevocationList(rev.bytes);
  assert.notStrictEqual(dev.getLicenseStatus().status, 'valid');
  dev2.importRevocationList(rev.bytes);
  assert.strictEqual(dev2.getLicenseStatus().status, 'valid');
  // the withdrawal stays in every later list
  const rev2 = st.revoke({ licenseIds: [], reason: 'routine', actor: 'admin' });
  assert.ok((parseSign1(rev2.bytes, 'application/dpls-rev+cbor').payload as any).issuerKeyIds.includes(oldKey));

  // 6. A backup of a workspace with an offline root restores with the root still offline.
  const bak = path.join(env.dir, 'ws.dplsbak');
  await st.backupWorkspace(bak, 'recovery passphrase 1', 'admin', { kdf: FAST });
  const restored = path.join(env.dir, 'restored');
  await restoreWorkspaceBackup(bak, 'recovery passphrase 1', restored, 'restored passphrase 1', FAST);
  const rs = await IssuerStudio.open(restored, 'restored passphrase 1');
  assert.strictEqual(rs.rootOffline, true);
  assert.strictEqual(rs.issuerCertificateInfo().keyId, info.keyId);
  rs.close();

  // 7. The offline machine's command line: show the request without signing, then sign it.
  const node = process.execPath;
  const req3 = D.requestCertificate('emea-01', 30, 'custodian');
  const reqFile = path.join(env.dir, 'd3.certreq');
  fs.writeFileSync(reqFile, req3.request);
  const envp = { ...process.env, DPLS_ROOT_PASSPHRASE: ROOT_PASS };
  const show = spawnSync(node, [CLI, 'root-sign', '--key', keyFile, '--request', reqFile], { encoding: 'utf8', env: envp });
  assert.strictEqual(show.status, 2, show.stderr);
  assert.strictEqual(JSON.parse(show.stdout).fingerprint, req3.fingerprint);
  assert.strictEqual(JSON.parse(show.stdout).subject, 'emea-01');
  const certFile = path.join(env.dir, 'd3.cert');
  const signed = spawnSync(node, [CLI, 'root-sign', '--key', keyFile, '--request', reqFile, '--fingerprint', req3.fingerprint, '--out', certFile], { encoding: 'utf8', env: envp });
  assert.strictEqual(signed.status, 0, signed.stderr);
  assert.strictEqual(st.importCertificate(fs.readFileSync(certFile), 'custodian').subject, 'emea-01');
  const info2 = spawnSync(node, [CLI, 'root-info', '--key', keyFile], { encoding: 'utf8', env: envp });
  assert.strictEqual(JSON.parse(info2.stdout)[0].publicKey, st.rootPublicKey.toString('hex'));

  // 8. Bringing the root back: certificates are signed in the studio again.
  await st.restoreRootKey(keyFile, ROOT_PASS, 'ceremony');
  assert.strictEqual(st.rootOffline, false);
  const now = st.renewIssuerCertificate({ validDays: 365, actor: 'ceremony' });
  assert.ok(now.installed);
  assert.ok(!vaultBytes.equals(fs.readFileSync(path.join(env.dir, 'ws', 'vault.cbor'))));
  env.app.close();
  evil.app.close();
});
