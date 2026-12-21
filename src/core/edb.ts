/**
 * .edb — DPLS encrypted data container (FR-041..FR-061).
 *
 * Streaming chunked AEAD ("STREAM" construction, Hoang/Reyhanitabar/Rogaway/
 * Vizár 2015) so files of any size (NFR-006/007) are processed in constant
 * memory, and chunk truncation, reordering or splicing is detected.
 *
 * Layout v1:
 *   magic      8  "DPLSEDB\x01"
 *   hdrLen     4  uint32 BE, length of the CBOR header
 *   header     n  deterministic CBOR map (see EdbHeader)
 *   chunks     *  [ciphertext(chunkSize) || tag(16)] ... last chunk may be shorter
 *
 * Nonce for chunk i = noncePrefix(7) || uint32BE(i) || lastFlag(1).
 * AAD for every chunk = magic || hdrLen || header, binding all metadata.
 * The data key is never stored in the file; it is identified by keyId and is
 * delivered separately (vault on the issuer side, HPKE-wrapped in a .perm on
 * the client side).
 */
import * as fs from 'fs';
import * as path from 'path';
import { decode, encode } from './cbor';
import { DplsErrorCode, fail } from './errors';
import { AEAD_TAG_LEN, AeadAlg, aeadOpen, aeadSeal, randomBytes, sha256 } from './primitives';

export const EDB_MAGIC = Buffer.from('DPLSEDB\x01', 'binary');
export const EDB_FORMAT_VERSION = 1;
const DEFAULT_CHUNK = 1024 * 1024;
const MAX_CHUNK = 16 * 1024 * 1024;
const MAX_HEADER = 64 * 1024;

export interface EdbHeader {
  v: number; // format version
  alg: AeadAlg;
  keyId: string; // identifies the DEK
  assetId: string; // product/asset this content belongs to
  chunk: number; // plaintext chunk size
  np: Buffer; // 7-byte nonce prefix, random per file
  size: number; // plaintext length (also authenticated)
  ptSha256: Buffer; // plaintext digest, for FR-038 checksums
  meta?: { [k: string]: string };
}

function nonce(prefix: Buffer, index: number, last: boolean): Buffer {
  const n = Buffer.alloc(12);
  prefix.copy(n, 0);
  n.writeUInt32BE(index, 7);
  n[11] = last ? 1 : 0;
  return n;
}

function hashFile(file: string): { size: number; digest: Buffer } {
  const fd = fs.openSync(file, 'r');
  const h = require('crypto').createHash('sha256');
  const buf = Buffer.alloc(DEFAULT_CHUNK);
  let size = 0;
  try {
    for (;;) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      h.update(buf.slice(0, n));
      size += n;
    }
  } finally {
    fs.closeSync(fd);
  }
  return { size, digest: h.digest() };
}

/** Write via a temp file in the destination folder, then rename: no half-written outputs (FR-058). */
function atomicWrite(dest: string, writer: (fd: number) => void): void {
  const tmp = path.join(path.dirname(dest), `.${path.basename(dest)}.${randomBytes(6).toString('hex')}.partial`);
  const fd = fs.openSync(tmp, 'wx', 0o600);
  try {
    writer(fd);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fs.renameSync(tmp, dest);
  } catch (e) {
    try {
      fs.closeSync(fd);
    } catch {
      /* already closed */
    }
    try {
      fs.unlinkSync(tmp);
    } catch {
      /* best effort */
    }
    throw e;
  }
}

export interface EncryptOptions {
  alg?: AeadAlg;
  chunkSize?: number;
  assetId: string;
  keyId: string;
  meta?: { [k: string]: string };
  onProgress?: (done: number, total: number) => void;
}

/**
 * Encrypt `src` to `dest`. The source file is only ever opened read-only
 * (BR-016 / FR-040). Plaintext is never written to disk (FR-059).
 */
export function encryptFile(src: string, dest: string, dek: Buffer, opts: EncryptOptions): EdbHeader {
  if (path.resolve(src) === path.resolve(dest)) throw new Error('Refusing to overwrite the source file');
  const chunk = opts.chunkSize ?? DEFAULT_CHUNK;
  if (chunk < 1 || chunk > MAX_CHUNK) throw new RangeError('chunk size out of range');
  const { size, digest } = hashFile(src);
  const header: EdbHeader = {
    v: EDB_FORMAT_VERSION,
    alg: opts.alg ?? 'AES-256-GCM',
    keyId: opts.keyId,
    assetId: opts.assetId,
    chunk,
    np: randomBytes(7),
    size,
    ptSha256: digest,
    ...(opts.meta ? { meta: opts.meta } : {}),
  };
  const hdr = encode(header as any);
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(hdr.length, 0);
  const aad = Buffer.concat([EDB_MAGIC, lenBuf, hdr]);
  const chunks = Math.max(1, Math.ceil(size / chunk));
  if (chunks > 0xffffffff) throw new RangeError('file too large for chunk size');

  atomicWrite(dest, (out) => {
    fs.writeSync(out, aad);
    const inFd = fs.openSync(src, 'r');
    const buf = Buffer.alloc(chunk);
    let done = 0;
    try {
      for (let i = 0; i < chunks; i++) {
        const n = fs.readSync(inFd, buf, 0, chunk, null);
        const last = i === chunks - 1;
        fs.writeSync(out, aeadSeal(header.alg, dek, nonce(header.np, i, last), buf.slice(0, n), aad));
        done += n;
        opts.onProgress?.(done, size);
      }
      if (done !== size) throw new Error('source file changed during encryption');
    } finally {
      buf.fill(0);
      fs.closeSync(inFd);
    }
  });
  return header;
}

export function readEdbHeader(file: string): { header: EdbHeader; aad: Buffer } {
  const fd = fs.openSync(file, 'r');
  try {
    const pre = Buffer.alloc(12);
    if (fs.readSync(fd, pre, 0, 12, 0) !== 12 || !pre.slice(0, 8).equals(EDB_MAGIC)) fail(DplsErrorCode.FORMAT_INVALID, 'not a DPLS .edb file');
    const len = pre.readUInt32BE(8);
    if (len > MAX_HEADER) fail(DplsErrorCode.FORMAT_INVALID, 'header too large');
    const hdr = Buffer.alloc(len);
    if (fs.readSync(fd, hdr, 0, len, 12) !== len) fail(DplsErrorCode.FORMAT_INVALID, 'truncated header');
    let h: any;
    try {
      h = decode(hdr);
    } catch (e) {
      fail(DplsErrorCode.FORMAT_INVALID, `bad header: ${(e as Error).message}`);
    }
    if (h.v !== EDB_FORMAT_VERSION) fail(DplsErrorCode.FORMAT_UNSUPPORTED_VERSION, `edb version ${h.v}`);
    if (h.alg !== 'AES-256-GCM' && h.alg !== 'ChaCha20-Poly1305') fail(DplsErrorCode.FORMAT_INVALID, 'unknown algorithm');
    if (!Number.isSafeInteger(h.chunk) || h.chunk < 1 || h.chunk > MAX_CHUNK) fail(DplsErrorCode.FORMAT_INVALID, 'bad chunk size');
    if (!Buffer.isBuffer(h.np) || h.np.length !== 7) fail(DplsErrorCode.FORMAT_INVALID, 'bad nonce prefix');
    if (!Number.isSafeInteger(h.size) || h.size < 0) fail(DplsErrorCode.FORMAT_INVALID, 'bad size');
    return { header: h as EdbHeader, aad: Buffer.concat([pre, hdr]) };
  } finally {
    fs.closeSync(fd);
  }
}

/** Authenticated streaming decryption core: every chunk is verified before it reaches `sink`. */
function decryptStream(src: string, dek: Buffer, sink: ((pt: Buffer) => void) | null): EdbHeader {
  const { header, aad } = readEdbHeader(src);
  const chunks = Math.max(1, Math.ceil(header.size / header.chunk));
  const fd = fs.openSync(src, 'r');
  const buf = Buffer.alloc(header.chunk + AEAD_TAG_LEN);
  const h = require('crypto').createHash('sha256');
  let pos = aad.length;
  let total = 0;
  try {
    for (let i = 0; i < chunks; i++) {
      const last = i === chunks - 1;
      const want = last ? header.size - header.chunk * (chunks - 1) + AEAD_TAG_LEN : header.chunk + AEAD_TAG_LEN;
      const n = fs.readSync(fd, buf, 0, want, pos);
      if (n !== want) fail(DplsErrorCode.INTEGRITY_FAILED, 'truncated ciphertext');
      pos += n;
      const pt = aeadOpen(header.alg, dek, nonce(header.np, i, last), buf.slice(0, n), aad);
      if (!pt) fail(DplsErrorCode.DECRYPTION_FAILED, `chunk ${i} failed authentication (wrong key or tampered data)`);
      h.update(pt);
      total += pt.length;
      if (sink) sink(pt);
    }
    if (fs.fstatSync(fd).size !== pos) fail(DplsErrorCode.INTEGRITY_FAILED, 'trailing data after final chunk');
    if (total !== header.size || !h.digest().equals(header.ptSha256)) fail(DplsErrorCode.INTEGRITY_FAILED, 'plaintext digest mismatch');
  } finally {
    buf.fill(0);
    fs.closeSync(fd);
  }
  return header;
}

/**
 * Decrypt and authenticate to a file. Output goes to a temp file that is only
 * renamed into place after every chunk, the end-of-stream marker, the length
 * and the plaintext digest all verify. Pass `dest = null` to verify only (FR-055).
 */
export function decryptFile(src: string, dest: string | null, dek: Buffer): EdbHeader {
  if (dest === null) return decryptStream(src, dek, null);
  let header!: EdbHeader;
  atomicWrite(dest, (out) => {
    header = decryptStream(src, dek, (pt) => {
      fs.writeSync(out, pt);
      pt.fill(0);
    });
  });
  return header;
}

/** In-memory decryption for protected resources (SDK readProtectedResource); never touches disk. */
export function decryptToBuffer(src: string, dek: Buffer, maxBytes = 256 * 1024 * 1024): Buffer {
  const { header } = readEdbHeader(src);
  if (header.size > maxBytes) fail(DplsErrorCode.FORMAT_INVALID, 'resource too large for in-memory read');
  const out = Buffer.alloc(header.size);
  let off = 0;
  try {
    decryptStream(src, dek, (pt) => {
      pt.copy(out, off);
      off += pt.length;
      pt.fill(0);
    });
  } catch (e) {
    out.fill(0);
    throw e;
  }
  return out;
}

export function fileSha256(file: string): Buffer {
  return hashFile(file).digest;
}

export { sha256 };
