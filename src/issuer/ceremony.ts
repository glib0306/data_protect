/**
 * Root key ceremony (SRS §11.2, §24): the root signing key lives on an offline machine, in a key file of its own
 * (an ordinary vault file holding that one key, under its own passphrase). The studio keeps only its public key.
 *
 * Whenever the root has to sign (a renewed or rotated issuer certificate, a distributor certificate), the studio
 * writes a certificate request (.certreq) and shows its fingerprint. On the offline machine,
 * `dpls root-sign --key root.dplskey --request X.certreq --fingerprint FP` checks the request, signs exactly the
 * certificate it describes, and writes X.cert. Back in the studio, `dpls cert-import` accepts the certificate only if
 * it is signed by this workspace's root and is exactly one the studio asked for.
 *
 * .certreq: deterministic CBOR { v: 1, type: "dpls-cert-request", purpose: "issuer" | "distributor", subject,
 * rootKeyId, cert: <the certificate payload to sign>, createdAt, requestedBy }. It is not signed: the operator compares
 * the fingerprint (SHA-256 of the file) shown by the studio with the one typed on the offline machine.
 */
import { CborValue, decode, encode } from '../core/cbor';
import { DplsErrorCode, fail } from '../core/errors';
import { sha256 } from '../core/primitives';
import { IssuerCertificate, KeyUsage, issueCertificate, keyId } from '../core/trust';
import { KeyVault } from '../core/vault';

export type CertPurpose = 'issuer' | 'distributor';

export interface CertRequest {
  v: 1;
  type: 'dpls-cert-request';
  purpose: CertPurpose;
  subject: string; // issuerId, or the distributor id
  rootKeyId: string;
  cert: IssuerCertificate;
  createdAt: number;
  requestedBy: string;
}

const MAX_VALIDITY_DAYS = 10 * 366;
const DAY = 86400;

export function encodeCertRequest(r: CertRequest): Buffer {
  return encode(r as unknown as CborValue);
}

/** 64 hex characters, shown in groups of four so two people can read it to each other. */
export function requestFingerprint(bytes: Buffer): string {
  return sha256(bytes).toString('hex').replace(/(.{4})(?!$)/g, '$1 ');
}

const normFp = (s: string) => s.replace(/[\s:-]/g, '').toLowerCase();

/** Parses a request and checks that it describes a certificate the root may sign for its purpose. */
export function decodeCertRequest(bytes: Buffer): CertRequest {
  let r: any;
  try {
    r = decode(bytes);
  } catch (e) {
    fail(DplsErrorCode.FORMAT_INVALID, `not a certificate request: ${(e as Error).message}`);
  }
  const c = r?.cert;
  if (!r || r.v !== 1 || r.type !== 'dpls-cert-request' || (r.purpose !== 'issuer' && r.purpose !== 'distributor') || typeof r.subject !== 'string' ||
      typeof r.rootKeyId !== 'string' || !Number.isSafeInteger(r.createdAt) || typeof r.requestedBy !== 'string' || !c || c.v !== 1 ||
      typeof c.issuerId !== 'string' || typeof c.name !== 'string' || !Buffer.isBuffer(c.publicKey) || c.publicKey.length !== 32 || !Array.isArray(c.usages) ||
      !Number.isSafeInteger(c.notBefore) || !Number.isSafeInteger(c.notAfter))
    fail(DplsErrorCode.FORMAT_INVALID, 'malformed certificate request');
  if (c.notAfter <= c.notBefore || c.notAfter - c.notBefore > MAX_VALIDITY_DAYS * DAY) fail(DplsErrorCode.FORMAT_INVALID, 'certificate validity must be positive and at most 10 years');
  const usages = c.usages as KeyUsage[];
  if (r.purpose === 'issuer') {
    if (c.issuerId !== r.subject || c.issuerId.startsWith('dist:') || c.constraints !== undefined) fail(DplsErrorCode.FORMAT_INVALID, 'an issuer certificate names the issuer and has no constraints');
    if (!usages.every((u) => u === 'license' || u === 'revocation' || u === 'package') || usages.length === 0) fail(DplsErrorCode.FORMAT_INVALID, 'issuer certificate usages');
  } else {
    if (c.issuerId !== `dist:${r.subject}`) fail(DplsErrorCode.FORMAT_INVALID, 'a distributor certificate is issued to dist:<distributor id>');
    if (usages.length !== 1 || usages[0] !== 'license') fail(DplsErrorCode.FORMAT_INVALID, 'a distributor may only sign licences');
    const k = c.constraints;
    if (!k || !Array.isArray(k.products) || k.products.length === 0) fail(DplsErrorCode.FORMAT_INVALID, 'a distributor certificate must be limited to named products');
  }
  return r as CertRequest;
}

/** What the operator should read before signing. */
export function describeRequest(r: CertRequest, bytes: Buffer): Record<string, unknown> {
  const c = r.cert;
  return {
    fingerprint: requestFingerprint(bytes),
    purpose: r.purpose,
    subject: r.subject,
    issuerId: c.issuerId,
    name: c.name,
    keyId: keyId(c.publicKey).toString('hex'),
    usages: c.usages,
    notBefore: new Date(c.notBefore * 1000).toISOString(),
    notAfter: new Date(c.notAfter * 1000).toISOString(),
    ...(c.constraints ? { constraints: c.constraints } : {}),
    requestedBy: r.requestedBy,
    requestedAt: new Date(r.createdAt * 1000).toISOString(),
  };
}

/**
 * Offline signing. The fingerprint the operator typed must match the request file, and the key file must hold the
 * root key the request names.
 */
export async function signCertRequest(keyFile: string, passphrase: string, requestBytes: Buffer, fingerprint: string): Promise<{ certificate: Buffer; request: CertRequest }> {
  if (normFp(fingerprint) !== normFp(requestFingerprint(requestBytes)))
    fail(DplsErrorCode.INTEGRITY_FAILED, 'the fingerprint does not match this request: it is not the file the studio produced');
  const r = decodeCertRequest(requestBytes);
  const vault = await KeyVault.open(keyFile, passphrase);
  try {
    if (!vault.list().some((k) => k.id === r.rootKeyId && k.kind === 'root-signing'))
      fail(DplsErrorCode.KEY_UNKNOWN, `this key file does not hold root key ${r.rootKeyId}, the one the request names`);
    const certificate = vault.withSigningKey(r.rootKeyId, (sk, pk) => issueCertificate(r.cert, sk, pk));
    return { certificate, request: r };
  } finally {
    vault.lock();
  }
}
