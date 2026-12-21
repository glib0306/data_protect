/**
 * Signed commercial packages (.pkg) and updates (.upd) — FR-185..FR-198, BR-014.
 *
 * Layout v1 (one file, streamable, no third-party archive format to parse):
 *   magic        8  "DPLSPKG\x01"
 *   manifestLen  4  uint32 BE
 *   manifest     n  COSE_Sign1, content type application/dpls-manifest+cbor,
 *                   signed by a key certified for usage "package"
 *   payload      *  the files, concatenated in manifest order
 *
 * The manifest lists every file's name, size and SHA-256, so the payload
 * needs no framing of its own; the signature therefore covers every byte.
 * Contents are already encrypted (.edb / SQLCipher), so a package can be
 * shipped on USB or a LAN share without further protection (FR-196/197).
 *
 * Installation verifies everything into a staging folder first and only then
 * moves files into place, so a tampered or truncated package changes nothing.
 */
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { CborValue } from './cbor';
import { parseSign1, sign1, verifySign1 } from './cose';
import { DplsErrorCode, fail } from './errors';
import { compareVersions, IssuerCredentials } from './license';
import { randomBytes } from './primitives';
import { TrustStore, keyId, verifyCertificate } from './trust';

export const PKG_MAGIC = Buffer.from('DPLSPKG\x01', 'binary');
const MAX_MANIFEST = 4 * 1024 * 1024;
const MAX_FILES = 10_000;

export type ResourceRole = 'database' | 'resource' | 'document' | 'model' | 'map';

export interface PackageFile {
  name: string; // relative, forward slashes
  size: number;
  sha256: Buffer;
  role: ResourceRole;
  assetId?: string;
}

export interface PackageManifest {
  v: 1;
  packageId: string;
  kind: 'full' | 'update';
  productId: string; // product code
  version: string;
  previousVersion?: string; // required for updates
  minSdkVersion?: string; // compatibility (FR-190)
  allowRollback: boolean; // FR-198
  issuerId: string;
  issuedAt: number;
  files: PackageFile[];
  removed: string[]; // updates: files to delete
  notes?: string;
}

/** Reject absolute paths, drive letters, "..", backslashes, control chars and reserved names (§20.4). */
export function safeRelativeName(name: string): boolean {
  if (typeof name !== 'string' || name.length === 0 || name.length > 240) return false;
  if (/[\\:*?"<>|\x00-\x1f]/.test(name) || name.startsWith('/')) return false;
  return name.split('/').every((seg) => seg.length > 0 && seg !== '.' && seg !== '..' && !/^(con|prn|aux|nul|com\d|lpt\d)(\..*)?$/i.test(seg) && !/[. ]$/.test(seg));
}

function sha256File(file: string): Buffer {
  const h = crypto.createHash('sha256');
  const fd = fs.openSync(file, 'r');
  const buf = Buffer.alloc(1 << 20);
  try {
    for (let n; (n = fs.readSync(fd, buf, 0, buf.length, null)) > 0; ) h.update(buf.slice(0, n));
  } finally {
    fs.closeSync(fd);
  }
  return h.digest();
}

export interface BuildInput {
  kind: 'full' | 'update';
  productId: string;
  version: string;
  previousVersion?: string;
  minSdkVersion?: string;
  allowRollback?: boolean;
  files: { path: string; name: string; role: ResourceRole; assetId?: string }[];
  removed?: string[];
  notes?: string;
}

/** FR-185/186/193/194: build and sign a package. */
export function buildPackage(input: BuildInput, dest: string, issuer: IssuerCredentials): { manifest: PackageManifest; sha256: string; size: number } {
  if (!issuer.cert.usages.includes('package')) throw new Error('issuer certificate is not authorised to sign packages');
  if (input.kind === 'update' && !input.previousVersion) throw new Error('an update needs previousVersion');
  if (input.previousVersion && compareVersions(input.version, input.previousVersion) <= 0) throw new Error('version must be newer than previousVersion');
  const names = new Set<string>();
  for (const f of input.files) {
    if (!safeRelativeName(f.name)) throw new Error(`unsafe file name in package: ${f.name}`);
    if (names.has(f.name.toLowerCase())) throw new Error(`duplicate file name: ${f.name}`);
    names.add(f.name.toLowerCase());
  }
  for (const r of input.removed ?? []) if (!safeRelativeName(r)) throw new Error(`unsafe removed name: ${r}`);
  const manifest: PackageManifest = {
    v: 1, packageId: randomBytes(16).toString('hex'), kind: input.kind, productId: input.productId, version: input.version,
    ...(input.previousVersion ? { previousVersion: input.previousVersion } : {}),
    ...(input.minSdkVersion ? { minSdkVersion: input.minSdkVersion } : {}),
    allowRollback: input.allowRollback ?? false, issuerId: issuer.cert.issuerId, issuedAt: Math.floor(Date.now() / 1000),
    files: input.files.map((f) => ({ name: f.name, size: fs.statSync(f.path).size, sha256: sha256File(f.path), role: f.role, ...(f.assetId ? { assetId: f.assetId } : {}) })),
    removed: input.removed ?? [],
    ...(input.notes ? { notes: input.notes } : {}),
  };
  const signed = sign1('application/dpls-manifest+cbor', manifest as unknown as CborValue, keyId(issuer.cert.publicKey), issuer.privateKey, { 'dpls.cert': issuer.certificate });
  const len = Buffer.alloc(4);
  len.writeUInt32BE(signed.length, 0);
  const tmp = `${dest}.${randomBytes(4).toString('hex')}.partial`;
  const out = fs.openSync(tmp, 'wx');
  try {
    fs.writeSync(out, Buffer.concat([PKG_MAGIC, len, signed]));
    const buf = Buffer.alloc(1 << 20);
    for (const f of input.files) {
      const fd = fs.openSync(f.path, 'r');
      try {
        for (let n; (n = fs.readSync(fd, buf, 0, buf.length, null)) > 0; ) fs.writeSync(out, buf, 0, n);
      } finally {
        fs.closeSync(fd);
      }
    }
    fs.fsyncSync(out);
    fs.closeSync(out);
    // re-hash the sources: a file changing while we copied it would otherwise ship unsigned bytes
    input.files.forEach((f, i) => {
      if (!sha256File(f.path).equals(manifest.files[i].sha256)) throw new Error(`${f.name} changed while the package was built`);
    });
    fs.renameSync(tmp, dest);
  } catch (e) {
    try {
      fs.closeSync(out);
    } catch {
      /* closed */
    }
    if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    throw e;
  }
  return { manifest, sha256: sha256File(dest).toString('hex'), size: fs.statSync(dest).size };
}

function readManifest(file: string): { manifest: PackageManifest; signed: ReturnType<typeof parseSign1>; payloadOffset: number } {
  const fd = fs.openSync(file, 'r');
  try {
    const head = Buffer.alloc(12);
    if (fs.readSync(fd, head, 0, 12, 0) !== 12 || !head.slice(0, 8).equals(PKG_MAGIC)) fail(DplsErrorCode.FORMAT_INVALID, 'not a DPLS package');
    const len = head.readUInt32BE(8);
    if (len > MAX_MANIFEST) fail(DplsErrorCode.FORMAT_INVALID, 'manifest too large');
    const mb = Buffer.alloc(len);
    if (fs.readSync(fd, mb, 0, len, 12) !== len) fail(DplsErrorCode.FORMAT_INVALID, 'truncated manifest');
    const signed = parseSign1(mb, 'application/dpls-manifest+cbor');
    return { manifest: signed.payload as any as PackageManifest, signed, payloadOffset: 12 + len };
  } finally {
    fs.closeSync(fd);
  }
}

export interface PackageCheck {
  trust: TrustStore;
  productId: string;
  sdkVersion?: string;
}

/** FR-195 / BR-014: authenticate the manifest and every payload byte. */
export function verifyPackage(file: string, ctx: PackageCheck): PackageManifest {
  return verifyAndMaybeExtract(file, ctx, null);
}

function verifyAndMaybeExtract(file: string, ctx: PackageCheck, stagingDir: string | null): PackageManifest {
  const { manifest: m, signed, payloadOffset } = readManifest(file);
  const certBytes = signed.unprotected['dpls.cert'];
  if (!Buffer.isBuffer(certBytes)) fail(DplsErrorCode.ISSUER_UNTRUSTED, 'package carries no issuer certificate');
  const issuer = verifyCertificate(certBytes, ctx.trust, 'package', typeof m?.issuedAt === 'number' ? m.issuedAt : 0);
  if (!keyId(issuer.publicKey).equals(signed.kid)) fail(DplsErrorCode.SIGNATURE_INVALID, 'kid does not match certificate');
  verifySign1(signed, issuer.publicKey);

  if (m.v !== 1 || !Array.isArray(m.files) || !Array.isArray(m.removed) || m.files.length > MAX_FILES) fail(DplsErrorCode.FORMAT_INVALID, 'malformed manifest');
  if (m.issuerId !== issuer.issuerId) fail(DplsErrorCode.ISSUER_UNTRUSTED, 'issuerId does not match certificate');
  if (m.productId !== ctx.productId) fail(DplsErrorCode.PRODUCT_MISMATCH, `package is for ${m.productId}`);
  if (ctx.sdkVersion && m.minSdkVersion && compareVersions(ctx.sdkVersion, m.minSdkVersion) < 0) fail(DplsErrorCode.VERSION_UNSUPPORTED, `package needs SDK >= ${m.minSdkVersion}`);
  const seen = new Set<string>();
  let total = 0;
  for (const f of m.files) {
    if (!safeRelativeName(f.name) || seen.has(f.name.toLowerCase())) fail(DplsErrorCode.FORMAT_INVALID, `unsafe or duplicate file name: ${f.name}`);
    if (!Number.isSafeInteger(f.size) || f.size < 0 || !Buffer.isBuffer(f.sha256) || f.sha256.length !== 32) fail(DplsErrorCode.FORMAT_INVALID, `bad entry ${f.name}`);
    seen.add(f.name.toLowerCase());
    total += f.size;
  }
  for (const r of m.removed) if (!safeRelativeName(r)) fail(DplsErrorCode.FORMAT_INVALID, `unsafe removed name: ${r}`);
  if (fs.statSync(file).size !== payloadOffset + total) fail(DplsErrorCode.INTEGRITY_FAILED, 'package size does not match its manifest (truncated or padded)');

  const fd = fs.openSync(file, 'r');
  const buf = Buffer.alloc(1 << 20);
  let pos = payloadOffset;
  try {
    for (const f of m.files) {
      const h = crypto.createHash('sha256');
      let out: number | null = null;
      if (stagingDir) {
        const target = path.join(stagingDir, ...f.name.split('/'));
        fs.mkdirSync(path.dirname(target), { recursive: true });
        out = fs.openSync(target, 'wx');
      }
      try {
        for (let left = f.size; left > 0; ) {
          const n = fs.readSync(fd, buf, 0, Math.min(buf.length, left), pos);
          if (n <= 0) fail(DplsErrorCode.INTEGRITY_FAILED, 'unexpected end of package');
          h.update(buf.slice(0, n));
          if (out !== null) fs.writeSync(out, buf, 0, n);
          pos += n;
          left -= n;
        }
      } finally {
        if (out !== null) fs.closeSync(out);
      }
      if (!h.digest().equals(f.sha256)) fail(DplsErrorCode.INTEGRITY_FAILED, `${f.name} does not match its signed hash`);
    }
  } finally {
    fs.closeSync(fd);
  }
  return m;
}

export interface InstallState {
  productId: string;
  version: string;
  packageId: string;
  files: string[];
  installedAt: string;
}

/**
 * FR-193/198, §16.2 applyUpdate(): verify, stage, then swap into `installDir`.
 * Rules: updates must start from the installed version; versions may not go
 * backwards unless the manifest says allowRollback; a failure leaves the
 * existing installation untouched.
 */
export function installPackage(file: string, installDir: string, ctx: PackageCheck): InstallState {
  fs.mkdirSync(installDir, { recursive: true });
  const stateFile = path.join(installDir, '.dpls-install.json');
  const current: InstallState | null = fs.existsSync(stateFile) ? JSON.parse(fs.readFileSync(stateFile, 'utf8')) : null;
  // The state file says what a full install moves away: a name that escapes the folder is never acted on.
  if (current && (!Array.isArray(current.files) || typeof current.version !== 'string' || !current.files.every((n) => safeRelativeName(n))))
    fail(DplsErrorCode.FORMAT_INVALID, '.dpls-install.json is malformed or lists an unsafe file name');
  const { manifest: preview } = readManifest(file); // cheap pre-checks before copying anything
  if (current) {
    if (current.packageId === preview.packageId) fail(DplsErrorCode.FORMAT_INVALID, 'this package is already installed');
    const cmp = compareVersions(preview.version, current.version);
    if (cmp <= 0 && !preview.allowRollback) fail(DplsErrorCode.VERSION_UNSUPPORTED, `refusing to replace ${current.version} with ${preview.version} (rollback not allowed)`);
  }
  if (preview.kind === 'update' && (!current || current.version !== preview.previousVersion))
    fail(DplsErrorCode.VERSION_UNSUPPORTED, `update applies to ${preview.previousVersion}; installed: ${current ? current.version : 'nothing'}`);

  const staging = path.join(installDir, `.staging-${randomBytes(4).toString('hex')}`);
  fs.mkdirSync(staging);
  try {
    const m = verifyAndMaybeExtract(file, ctx, staging);
    if (m.packageId !== preview.packageId) fail(DplsErrorCode.INTEGRITY_FAILED, 'package changed during installation');
    const backup = path.join(installDir, `.previous-${randomBytes(4).toString('hex')}`);
    fs.mkdirSync(backup);
    const moved: { from: string; to: string }[] = [];
    try {
      const replaceSet = m.kind === 'full' ? current?.files ?? [] : [...m.removed, ...m.files.map((f) => f.name)];
      for (const name of replaceSet) {
        const p = path.join(installDir, ...name.split('/'));
        if (!fs.existsSync(p)) continue;
        const b = path.join(backup, ...name.split('/'));
        fs.mkdirSync(path.dirname(b), { recursive: true });
        fs.renameSync(p, b);
        moved.push({ from: b, to: p });
      }
      for (const f of m.files) {
        const to = path.join(installDir, ...f.name.split('/'));
        fs.mkdirSync(path.dirname(to), { recursive: true });
        fs.renameSync(path.join(staging, ...f.name.split('/')), to);
      }
    } catch (e) {
      for (const mv of moved.reverse()) fs.renameSync(mv.from, mv.to); // restore previous installation
      throw e;
    }
    rmrf(backup);
    const files =
      m.kind === 'full'
        ? m.files.map((f) => f.name)
        : Array.from(new Set([...(current?.files ?? []).filter((n) => !m.removed.includes(n)), ...m.files.map((f) => f.name)]));
    const state: InstallState = { productId: m.productId, version: m.version, packageId: m.packageId, files, installedAt: new Date().toISOString() };
    fs.writeFileSync(stateFile + '.tmp', JSON.stringify(state, null, 2));
    fs.renameSync(stateFile + '.tmp', stateFile);
    return state;
  } finally {
    rmrf(staging);
  }
}

function rmrf(dir: string): void {
  if (!fs.existsSync(dir)) return;
  for (const e of fs.readdirSync(dir)) {
    const p = path.join(dir, e);
    if (fs.lstatSync(p).isDirectory()) rmrf(p);
    else fs.unlinkSync(p);
  }
  fs.rmdirSync(dir);
}
