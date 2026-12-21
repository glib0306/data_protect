/**
 * Thin, typed wrappers over Node's OpenSSL-backed crypto for the algorithms
 * named in SRS §11.1. Keys cross module boundaries as raw 32-byte Buffers so
 * the same formats can be produced by libsodium / Rust / Android SDKs.
 */
import * as crypto from 'crypto';

// DER prefixes for wrapping raw RFC 8032 / RFC 7748 keys (Node 12 cannot import raw keys directly).
const ED25519_PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI = Buffer.from('302a300506032b6570032100', 'hex');
const X25519_PKCS8 = Buffer.from('302e020100300506032b656e04220420', 'hex');
const X25519_SPKI = Buffer.from('302a300506032b656e032100', 'hex');

export interface RawKeyPair {
  publicKey: Buffer;
  privateKey: Buffer;
}

export function randomBytes(n: number): Buffer {
  return crypto.randomBytes(n); // OS CSPRNG
}

function check32(b: Buffer, what: string): void {
  if (!Buffer.isBuffer(b) || b.length !== 32) throw new TypeError(`${what} must be 32 bytes`);
}

function rawFromKeyObject(k: crypto.KeyObject, kind: 'public' | 'private'): Buffer {
  const der = kind === 'public' ? k.export({ type: 'spki', format: 'der' }) : k.export({ type: 'pkcs8', format: 'der' });
  return Buffer.from((der as Buffer).slice(-32));
}

// ---------- Ed25519 ----------
export function ed25519Generate(): RawKeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return { publicKey: rawFromKeyObject(publicKey, 'public'), privateKey: rawFromKeyObject(privateKey, 'private') };
}

export function ed25519PublicFromPrivate(priv: Buffer): Buffer {
  check32(priv, 'Ed25519 private key');
  const k = crypto.createPrivateKey({ key: Buffer.concat([ED25519_PKCS8, priv]), format: 'der', type: 'pkcs8' });
  return rawFromKeyObject(crypto.createPublicKey(k), 'public');
}

export function ed25519Sign(priv: Buffer, msg: Buffer): Buffer {
  check32(priv, 'Ed25519 private key');
  const k = crypto.createPrivateKey({ key: Buffer.concat([ED25519_PKCS8, priv]), format: 'der', type: 'pkcs8' });
  return crypto.sign(null, msg, k);
}

export function ed25519Verify(pub: Buffer, msg: Buffer, sig: Buffer): boolean {
  if (!Buffer.isBuffer(pub) || pub.length !== 32 || !Buffer.isBuffer(sig) || sig.length !== 64) return false;
  try {
    const k = crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI, pub]), format: 'der', type: 'spki' });
    return crypto.verify(null, msg, k, sig) as unknown as boolean;
  } catch {
    return false;
  }
}

// ---------- X25519 ----------
export function x25519Generate(): RawKeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  return { publicKey: rawFromKeyObject(publicKey, 'public'), privateKey: rawFromKeyObject(privateKey, 'private') };
}

export function x25519PublicFromPrivate(priv: Buffer): Buffer {
  check32(priv, 'X25519 private key');
  const k = crypto.createPrivateKey({ key: Buffer.concat([X25519_PKCS8, priv]), format: 'der', type: 'pkcs8' });
  return rawFromKeyObject(crypto.createPublicKey(k), 'public');
}

export function x25519(priv: Buffer, pub: Buffer): Buffer {
  check32(priv, 'X25519 private key');
  check32(pub, 'X25519 public key');
  const privateKey = crypto.createPrivateKey({ key: Buffer.concat([X25519_PKCS8, priv]), format: 'der', type: 'pkcs8' });
  const publicKey = crypto.createPublicKey({ key: Buffer.concat([X25519_SPKI, pub]), format: 'der', type: 'spki' });
  const shared = (crypto as any).diffieHellman({ privateKey, publicKey }) as Buffer;
  // RFC 7748 §6.1: reject the all-zero output produced by small-order points.
  if (shared.every((b) => b === 0)) throw new Error('X25519: low-order public key');
  return shared;
}

// ---------- Hashes / MAC / HKDF (RFC 5869) ----------
export function sha256(...parts: Buffer[]): Buffer {
  const h = crypto.createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
}

export function hmacSha256(key: Buffer, ...parts: Buffer[]): Buffer {
  const h = crypto.createHmac('sha256', key);
  for (const p of parts) h.update(p);
  return h.digest();
}

export function hkdfExtract(salt: Buffer, ikm: Buffer): Buffer {
  return hmacSha256(salt.length ? salt : Buffer.alloc(32), ikm);
}

export function hkdfExpand(prk: Buffer, info: Buffer, length: number): Buffer {
  if (length > 255 * 32) throw new RangeError('HKDF: length too large');
  const out: Buffer[] = [];
  let t = Buffer.alloc(0);
  for (let i = 1; Buffer.concat(out).length < length; i++) {
    t = hmacSha256(prk, t, info, Buffer.from([i]));
    out.push(t);
  }
  return Buffer.concat(out).slice(0, length);
}

export function hkdf(ikm: Buffer, salt: Buffer, info: Buffer, length: number): Buffer {
  return hkdfExpand(hkdfExtract(salt, ikm), info, length);
}

// ---------- AEAD ----------
export type AeadAlg = 'AES-256-GCM' | 'ChaCha20-Poly1305';

const NODE_AEAD: Record<AeadAlg, string> = { 'AES-256-GCM': 'aes-256-gcm', 'ChaCha20-Poly1305': 'chacha20-poly1305' };
export const AEAD_TAG_LEN = 16;
export const AEAD_NONCE_LEN = 12;

export function aeadSeal(alg: AeadAlg, key: Buffer, nonce: Buffer, plaintext: Buffer, aad: Buffer): Buffer {
  check32(key, 'AEAD key');
  if (nonce.length !== AEAD_NONCE_LEN) throw new TypeError('AEAD nonce must be 12 bytes');
  const c = crypto.createCipheriv(NODE_AEAD[alg] as any, key, nonce, { authTagLength: AEAD_TAG_LEN } as any) as crypto.CipherGCM;
  c.setAAD(aad, { plaintextLength: plaintext.length } as any);
  return Buffer.concat([c.update(plaintext), c.final(), c.getAuthTag()]);
}

/** Returns null on authentication failure (never partial plaintext). */
export function aeadOpen(alg: AeadAlg, key: Buffer, nonce: Buffer, sealed: Buffer, aad: Buffer): Buffer | null {
  check32(key, 'AEAD key');
  if (nonce.length !== AEAD_NONCE_LEN || sealed.length < AEAD_TAG_LEN) return null;
  const ct = sealed.slice(0, sealed.length - AEAD_TAG_LEN);
  const tag = sealed.slice(sealed.length - AEAD_TAG_LEN);
  try {
    const d = crypto.createDecipheriv(NODE_AEAD[alg] as any, key, nonce, { authTagLength: AEAD_TAG_LEN } as any) as crypto.DecipherGCM;
    d.setAAD(aad, { plaintextLength: ct.length } as any);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(ct), d.final()]);
  } catch {
    return null;
  }
}

/** Best-effort zeroisation of key material held in Buffers (FR-224). */
export function wipe(...bufs: (Buffer | undefined | null)[]): void {
  for (const b of bufs) if (b) b.fill(0);
}

export function constantTimeEqual(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
