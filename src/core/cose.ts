/**
 * COSE_Sign1 (RFC 9052 §4.2) with Ed25519 (alg -8, EdDSA), untagged.
 *
 *   COSE_Sign1 = [ protected: bstr .cbor header_map, unprotected: map, payload: bstr, signature: bstr ]
 *   Sig_structure = [ "Signature1", protected, external_aad, payload ]
 *
 * The protected header carries alg, kid and a DPLS content type so a
 * signature made for one file type (.perm) can never be replayed as another
 * (.rev, .req, .cert, .pkg manifest).
 */
import { CborValue, decode, encode } from './cbor';
import { DplsErrorCode, fail } from './errors';
import { ed25519Sign, ed25519Verify } from './primitives';

const ALG_EDDSA = -8;
const H_ALG = 1;
const H_CTY = 3;
const H_KID = 4;

export type DplsContentType =
  | 'application/dpls-perm+cbor'
  | 'application/dpls-req+cbor'
  | 'application/dpls-rev+cbor'
  | 'application/dpls-cert+cbor'
  | 'application/dpls-manifest+cbor'
  | 'application/dpls-audit-checkpoint+cbor'
  | 'application/dpls-dkit+cbor'
  | 'application/dpls-sales+cbor'
  | 'application/dpls-lease-req+cbor'
  | 'application/dpls-lease+cbor';

export interface Sign1 {
  kid: Buffer;
  cty: DplsContentType;
  payload: CborValue;
  payloadBytes: Buffer;
  unprotected: { [k: string]: CborValue };
  protectedBytes: Buffer;
  signature: Buffer;
}

function sigStructure(protectedBytes: Buffer, payload: Buffer, externalAad: Buffer): Buffer {
  return encode(['Signature1', protectedBytes, externalAad, payload]);
}

export function sign1(
  cty: DplsContentType,
  payload: CborValue,
  kid: Buffer,
  signingKey: Buffer,
  unprotected: { [k: string]: CborValue } = {},
  externalAad: Buffer = Buffer.alloc(0),
): Buffer {
  const prot = encode(
    new Map<number, CborValue>([
      [H_ALG, ALG_EDDSA],
      [H_CTY, cty],
      [H_KID, kid],
    ]),
  );
  const payloadBytes = encode(payload);
  const sig = ed25519Sign(signingKey, sigStructure(prot, payloadBytes, externalAad));
  return encode([prot, unprotected, payloadBytes, sig]);
}

/** Parse without verifying. Callers must then call verifySign1 with a trusted key. */
export function parseSign1(bytes: Buffer, expectedCty: DplsContentType): Sign1 {
  let arr: any;
  try {
    arr = decode(bytes);
  } catch (e) {
    fail(DplsErrorCode.FORMAT_INVALID, `not deterministic CBOR: ${(e as Error).message}`);
  }
  if (!Array.isArray(arr) || arr.length !== 4) fail(DplsErrorCode.FORMAT_INVALID, 'not a COSE_Sign1 structure');
  const [prot, unprot, payloadBytes, sig] = arr;
  if (!Buffer.isBuffer(prot) || !Buffer.isBuffer(payloadBytes) || !Buffer.isBuffer(sig)) fail(DplsErrorCode.FORMAT_INVALID, 'COSE_Sign1 field types');
  if (unprot === null || typeof unprot !== 'object' || Array.isArray(unprot) || unprot instanceof Map || Buffer.isBuffer(unprot))
    fail(DplsErrorCode.FORMAT_INVALID, 'unprotected header must be a text-keyed map');
  let ph: any;
  try {
    ph = decode(prot);
  } catch {
    fail(DplsErrorCode.FORMAT_INVALID, 'protected header');
  }
  if (!(ph instanceof Map) || ph.size !== 3) fail(DplsErrorCode.FORMAT_INVALID, 'protected header contents');
  if (ph.get(H_ALG) !== ALG_EDDSA) fail(DplsErrorCode.FORMAT_INVALID, 'unsupported COSE algorithm');
  const cty = ph.get(H_CTY);
  if (cty !== expectedCty) fail(DplsErrorCode.FORMAT_INVALID, `content type ${cty} where ${expectedCty} expected`);
  const kid = ph.get(H_KID);
  if (!Buffer.isBuffer(kid)) fail(DplsErrorCode.FORMAT_INVALID, 'missing kid');
  let payload: CborValue;
  try {
    payload = decode(payloadBytes);
  } catch (e) {
    fail(DplsErrorCode.FORMAT_INVALID, `payload: ${(e as Error).message}`);
  }
  return { kid, cty, payload, payloadBytes, unprotected: unprot, protectedBytes: prot, signature: sig };
}

export function verifySign1(msg: Sign1, publicKey: Buffer, externalAad: Buffer = Buffer.alloc(0)): void {
  if (!ed25519Verify(publicKey, sigStructure(msg.protectedBytes, msg.payloadBytes, externalAad), msg.signature)) {
    fail(DplsErrorCode.SIGNATURE_INVALID, 'signature verification failed');
  }
}
