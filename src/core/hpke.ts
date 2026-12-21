/**
 * HPKE base mode (RFC 9180) single-shot seal/open, used to wrap database keys
 * for a specific device (FR-107, SRS §11.1 "Key wrapping: standard HPKE").
 *
 * Ciphersuite: DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM
 *   kem_id 0x0020, kdf_id 0x0001, aead_id 0x0002.
 *
 * Only the base mode and sequence number 0 are implemented, which is all a
 * one-message key wrap needs. Keep the RFC 9180 Appendix A test vectors for
 * this suite in test/ before relying on cross-language interoperability.
 */
import { aeadOpen, aeadSeal, hkdfExpand, hkdfExtract, x25519, x25519Generate, x25519PublicFromPrivate, wipe } from './primitives';

const KEM_ID = 0x0020;
const KDF_ID = 0x0001;
const AEAD_ID = 0x0002;

const u16 = (n: number) => {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n, 0);
  return b;
};
const HPKE_V1 = Buffer.from('HPKE-v1');
const SUITE_KEM = Buffer.concat([Buffer.from('KEM'), u16(KEM_ID)]);
const SUITE_HPKE = Buffer.concat([Buffer.from('HPKE'), u16(KEM_ID), u16(KDF_ID), u16(AEAD_ID)]);

function labeledExtract(suite: Buffer, salt: Buffer, label: string, ikm: Buffer): Buffer {
  return hkdfExtract(salt, Buffer.concat([HPKE_V1, suite, Buffer.from(label), ikm]));
}

function labeledExpand(suite: Buffer, prk: Buffer, label: string, info: Buffer, len: number): Buffer {
  return hkdfExpand(prk, Buffer.concat([u16(len), HPKE_V1, suite, Buffer.from(label), info]), len);
}

function extractAndExpand(dh: Buffer, kemContext: Buffer): Buffer {
  const prk = labeledExtract(SUITE_KEM, Buffer.alloc(0), 'eae_prk', dh);
  return labeledExpand(SUITE_KEM, prk, 'shared_secret', kemContext, 32);
}

function keySchedule(sharedSecret: Buffer, info: Buffer): { key: Buffer; nonce: Buffer } {
  const empty = Buffer.alloc(0);
  const pskIdHash = labeledExtract(SUITE_HPKE, empty, 'psk_id_hash', empty);
  const infoHash = labeledExtract(SUITE_HPKE, empty, 'info_hash', info);
  const ctx = Buffer.concat([Buffer.from([0x00]), pskIdHash, infoHash]);
  const secret = labeledExtract(SUITE_HPKE, sharedSecret, 'secret', empty);
  const key = labeledExpand(SUITE_HPKE, secret, 'key', ctx, 32);
  const nonce = labeledExpand(SUITE_HPKE, secret, 'base_nonce', ctx, 12);
  wipe(secret);
  return { key, nonce };
}

export interface HpkeSealed {
  enc: Buffer; // ephemeral X25519 public key
  ct: Buffer; // ciphertext || tag
}

/** Test hook: lets known-answer tests inject the ephemeral key. */
export function sealBaseWithEphemeral(pkR: Buffer, info: Buffer, aad: Buffer, pt: Buffer, skE: Buffer): HpkeSealed {
  const pkE = x25519PublicFromPrivate(skE);
  const dh = x25519(skE, pkR);
  const shared = extractAndExpand(dh, Buffer.concat([pkE, pkR]));
  const { key, nonce } = keySchedule(shared, info);
  const ct = aeadSeal('AES-256-GCM', key, nonce, pt, aad);
  wipe(dh, shared, key);
  return { enc: pkE, ct };
}

export function sealBase(pkR: Buffer, info: Buffer, aad: Buffer, pt: Buffer): HpkeSealed {
  const eph = x25519Generate();
  try {
    return sealBaseWithEphemeral(pkR, info, aad, pt, eph.privateKey);
  } finally {
    wipe(eph.privateKey);
  }
}

export function openBase(skR: Buffer, enc: Buffer, info: Buffer, aad: Buffer, ct: Buffer): Buffer | null {
  let dh: Buffer | undefined;
  try {
    dh = x25519(skR, enc);
  } catch {
    return null;
  }
  const pkR = x25519PublicFromPrivate(skR);
  const shared = extractAndExpand(dh, Buffer.concat([enc, pkR]));
  const { key, nonce } = keySchedule(shared, info);
  const pt = aeadOpen('AES-256-GCM', key, nonce, ct, aad);
  wipe(dh, shared, key);
  return pt;
}
