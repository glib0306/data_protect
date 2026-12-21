/**
 * Revocation list merging (security review finding 2): union semantics, revoked
 * keys cannot sign further lists, constrained certificates cannot revoke, and an
 * inflated seq cannot shut out later lists, also after a restart.
 */
import * as assert from 'assert';
import * as path from 'path';
import { emptyRevocationState, importRevocationList, issueRevocationList, rebuildRevocations, IssuerCredentials } from '../src/core/license';
import { ed25519Generate } from '../src/core/primitives';
import { IssuerCertificate, TrustStore, issueCertificate, keyId } from '../src/core/trust';
import { DplsClient } from '../src/sdk/client';
import { test, throwsCode, tmpdir } from './harness';

function keys() {
  const root = ed25519Generate();
  const now = Math.floor(Date.now() / 1000);
  const cred = (issuerId: string, constraints?: IssuerCertificate['constraints']): IssuerCredentials => {
    const k = ed25519Generate();
    const cert: IssuerCertificate = {
      v: 1, issuerId, name: issuerId, publicKey: k.publicKey, usages: ['license', 'revocation'], notBefore: now - 86400, notAfter: now + 86400 * 365,
      ...(constraints ? { constraints } : {}),
    };
    return { certificate: issueCertificate(cert, root.privateKey, root.publicKey), cert, privateKey: k.privateKey };
  };
  const trust: TrustStore = { anchors: [{ name: 'root', publicKey: root.publicKey }] };
  return { root, now, cred, trust };
}

const list = (c: IssuerCredentials, seq: number, o: { licenses?: string[]; devices?: string[]; issuerKeyIds?: string[] }, issuedAt = Math.floor(Date.now() / 1000)) =>
  issueRevocationList({ seq, issuedAt, licenses: o.licenses ?? [], devices: o.devices ?? [], issuerKeyIds: o.issuerKeyIds ?? [] }, c);

test('Revocation: lists merge as a union; an inflated seq cannot shut out later lists', () => {
  const { cred, trust } = keys();
  const k = cred('acme-k');
  const l = cred('acme-l');
  // A stolen key signs a list with a huge seq before its revocation reaches the device ...
  let s = importRevocationList(list(k, Number.MAX_SAFE_INTEGER, { licenses: ['lic-victim'] }), trust, emptyRevocationState());
  // ... the genuine list (lower seq) is still applied.
  const kid = keyId(k.cert.publicKey).toString('hex');
  s = importRevocationList(list(l, 7, { licenses: ['lic-stolen'], issuerKeyIds: [kid] }), trust, s);
  assert.ok(s.licenses.has('lic-stolen') && s.issuerKeyIds.has(kid));
  // Replaying a list that adds nothing returns the same state object.
  assert.strictEqual(importRevocationList(list(l, 7, { licenses: ['lic-stolen'] }), trust, s), s);
  // The revoked key cannot sign anything further.
  throwsCode(() => importRevocationList(list(k, 9, { licenses: ['x'] }), trust, s), 'DPLS_E_KEY_REVOKED');

  // Rebuilding from storage drops whatever the revoked key signed (its bogus revocation of lic-victim too).
  const rebuilt = rebuildRevocations([list(k, Number.MAX_SAFE_INTEGER, { licenses: ['lic-victim'] }), list(l, 7, { licenses: ['lic-stolen'], issuerKeyIds: [kid] })], trust).state;
  assert.ok(rebuilt.licenses.has('lic-stolen'));
  assert.ok(!rebuilt.licenses.has('lic-victim'));
  assert.strictEqual(rebuilt.seq, 7);
});

test('Revocation: constrained (distributor) certificates cannot sign revocation lists', () => {
  const { cred, trust } = keys();
  const dist = cred('dist:emea', { products: ['agri'] });
  throwsCode(() => importRevocationList(list(dist, 1, { issuerKeyIds: ['00'] }), trust, emptyRevocationState()), 'DPLS_E_ISSUER_UNTRUSTED');
});

test('Revocation: the SDK keeps every list and rebuilds the union after a restart', () => {
  const { cred, root } = keys();
  const k = cred('acme-k');
  const l = cred('acme-l');
  const dir = path.join(tmpdir(), 'client');
  const cfg = { stateDir: dir, productId: 'agri', productVersion: '1.0.0', trustAnchors: [{ name: 'root', publicKey: root.publicKey }] };
  const c = DplsClient.initialize(cfg);
  c.importRevocationList(list(k, 1_000_000, { devices: ['dev-1'] }));
  c.importRevocationList(list(l, 2, { licenses: ['lic-2'] }));
  const again = DplsClient.initialize(cfg);
  const st = (again as any).revocations;
  assert.ok(st.devices.has('dev-1') && st.licenses.has('lic-2'));
  // Revoking k later discards what k signed, after a restart as well.
  again.importRevocationList(list(l, 3, { issuerKeyIds: [keyId(k.cert.publicKey).toString('hex')] }));
  const third = (DplsClient.initialize(cfg) as any).revocations;
  assert.ok(!third.devices.has('dev-1') && third.licenses.has('lic-2'));
});
