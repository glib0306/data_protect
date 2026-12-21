/**
 * Issuer certificates (.cert) and the trust chain (SRS §11.2, FR-181, FR-203).
 *
 *   Offline root key  --signs-->  issuer certificate  --authorises-->  license / product / distributor signing key
 *
 * Clients ship only root *public* keys (trust anchors). Every signed DPLS file
 * carries its issuer certificate in the unprotected header ("dpls.cert"), so
 * an air-gapped client can verify it with nothing but the anchor.
 *
 * Distributor certificates (FR-180, BR-013) are ordinary issuer certificates
 * whose `constraints` limit what they may sign; verifiers enforce them.
 */
import { CborValue } from './cbor';
import { parseSign1, sign1, verifySign1 } from './cose';
import { DplsErrorCode, fail } from './errors';
import { sha256 } from './primitives';

export type KeyUsage = 'license' | 'revocation' | 'package' | 'audit';

export interface IssuerConstraints {
  products?: string[]; // allowed product ids
  maxDevices?: number; // per license
  maxValidityDays?: number; // per license
  licenseTypes?: string[];
}

export interface IssuerCertificate {
  v: 1;
  issuerId: string; // e.g. "acme-licensing-2026" or "dist:emea-01"
  name: string;
  publicKey: Buffer; // Ed25519 raw
  usages: KeyUsage[];
  notBefore: number; // unix seconds
  notAfter: number;
  constraints?: IssuerConstraints;
}

/** Key identifier = first 16 bytes of SHA-256 over the raw public key (FR-067). */
export function keyId(publicKey: Buffer): Buffer {
  return sha256(Buffer.from('dpls-kid-v1'), publicKey).slice(0, 16);
}

export function issueCertificate(cert: IssuerCertificate, rootPrivateKey: Buffer, rootPublicKey: Buffer): Buffer {
  return sign1('application/dpls-cert+cbor', cert as unknown as CborValue, keyId(rootPublicKey), rootPrivateKey);
}

export interface TrustAnchor {
  name: string;
  publicKey: Buffer;
}

export interface TrustStore {
  anchors: TrustAnchor[];
  /** kids (hex) of revoked issuer keys, learned from signed .rev files */
  revokedKeyIds?: Set<string>;
}

/** Verify a certificate against the trust anchors and return the authorised signing key. */
export function verifyCertificate(certBytes: Buffer, trust: TrustStore, usage: KeyUsage, at: number): IssuerCertificate {
  const msg = parseSign1(certBytes, 'application/dpls-cert+cbor');
  const anchor = trust.anchors.find((a) => keyId(a.publicKey).equals(msg.kid));
  if (!anchor) fail(DplsErrorCode.ISSUER_UNTRUSTED, 'certificate not signed by a trusted root');
  verifySign1(msg, anchor.publicKey);
  const c = msg.payload as any;
  if (!c || c.v !== 1 || typeof c.issuerId !== 'string' || !Buffer.isBuffer(c.publicKey) || c.publicKey.length !== 32 || !Array.isArray(c.usages))
    fail(DplsErrorCode.FORMAT_INVALID, 'malformed certificate');
  if (!c.usages.includes(usage)) fail(DplsErrorCode.ISSUER_UNTRUSTED, `certificate not authorised for '${usage}'`);
  if (at < c.notBefore || at > c.notAfter) fail(DplsErrorCode.ISSUER_UNTRUSTED, 'issuer certificate outside its validity period');
  if (trust.revokedKeyIds?.has(keyId(c.publicKey).toString('hex'))) fail(DplsErrorCode.KEY_REVOKED, `issuer key ${c.issuerId} has been revoked`);
  return c as IssuerCertificate;
}
