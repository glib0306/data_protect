/**
 * Full workspace backups (FR-071/072, BRK-006, §20.6).
 *
 * One `.dplsbak` file holds everything needed to rebuild the issuer workspace:
 *
 *   "DPLSBAK1" | u32 header length | CBOR header | file bodies ... | HMAC-SHA256 (32 bytes)
 *
 *   header  { v:1, createdAt, issuerId, dbKeyId, iv, files: [{ name, size, sha256 }] }
 *   files   workspace.json, vault.backup (the key vault re-sealed under the
 *           RECOVERY passphrase), dpls.db (the SQLCipher file as stored, i.e.
 *           still encrypted), audit.log, trust/root.pub.hex, trust/issuer.cert,
 *           and optionally every file under out/.
 *
 * Every member except vault.backup (already sealed under Argon2id) is
 * encrypted with AES-256-CTR, and an HMAC-SHA256 covers the whole file
 * (encrypt-then-MAC). Both keys are derived from the management-database
 * key, which only the vault copy inside the backup can reveal: reading,
 * verifying or restoring a backup needs the recovery passphrase, a backup
 * taken off site discloses nothing (not even the plaintext audit log), and
 * one altered anywhere is refused before anything is written.
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { AuditLog } from '../core/audit';
import { decode, encode } from '../core/cbor';
import { constantTimeEqual, hkdf, randomBytes, wipe } from '../core/primitives';
import { KdfParams, KeyVault } from '../core/vault';
import { openManagementDb } from '../mgmt/db';
import * as crypto from 'crypto';

const MAGIC = Buffer.from('DPLSBAK1', 'ascii');
const MAX_HEADER = 1024 * 1024;
const CHUNK = 1024 * 1024;

export interface BackupEntry {
  name: string;
  size: number;
  sha256: Buffer;
}

export interface BackupHeader {
  v: 1;
  createdAt: number;
  issuerId: string;
  dbKeyId: string;
  iv: Buffer;
  files: BackupEntry[];
}

const PLAIN_MEMBER = 'vault.backup';

function backupKeys(dbKey: Buffer): { mac: Buffer; enc: Buffer } {
  return {
    mac: hkdf(dbKey, Buffer.from('dpls-workspace-backup'), Buffer.from('v1 mac'), 32),
    enc: hkdf(dbKey, Buffer.from('dpls-workspace-backup'), Buffer.from('v1 enc'), 32),
  };
}

/** Each member has its own CTR stream: IV = SHA-256(iv || index)[0..16). */
function memberCipher(encKey: Buffer, iv: Buffer, index: number): crypto.Cipher {
  const idx = Buffer.alloc(4);
  idx.writeUInt32BE(index, 0);
  return crypto.createCipheriv('aes-256-ctr', encKey, crypto.createHash('sha256').update(iv).update(idx).digest().subarray(0, 16));
}

function sha256File(file: string): Buffer {
  const h = crypto.createHash('sha256');
  const fd = fs.openSync(file, 'r');
  try {
    const buf = Buffer.allocUnsafe(CHUNK);
    let n: number;
    while ((n = fs.readSync(fd, buf, 0, CHUNK, null)) > 0) h.update(buf.subarray(0, n));
  } finally {
    fs.closeSync(fd);
  }
  return h.digest();
}

/** A backup member name: forward slashes, no "..", no absolute paths, no Windows device names. */
function safeMember(name: string): string {
  if (typeof name !== 'string' || !name || name.length > 300 || name.includes('\\') || name.startsWith('/') || /[\x00-\x1f:*?"<>|]/.test(name))
    throw new Error(`unsafe file name in backup: ${JSON.stringify(name)}`);
  for (const part of name.split('/')) {
    if (!part || part === '.' || part === '..' || /^(con|prn|aux|nul|com\d|lpt\d)(\..*)?$/i.test(part) || /[. ]$/.test(part))
      throw new Error(`unsafe file name in backup: ${JSON.stringify(name)}`);
  }
  return name;
}

export interface CreateBackupInput {
  dir: string; // workspace directory
  issuerId: string;
  vault: KeyVault;
  dbKeyId: string;
  /** Called synchronously right before dpls.db is copied; must leave the DB file consistent (WAL checkpoint). */
  checkpoint: () => void;
  recoveryPassphrase: string;
  includeOutputs?: boolean;
  kdf?: KdfParams;
}

/** Writes `dest` (atomically) and returns its header. */
export async function createWorkspaceBackup(dest: string, o: CreateBackupInput): Promise<BackupHeader> {
  if (o.recoveryPassphrase.length < 16) throw new Error('recovery passphrase must be at least 16 characters');
  const tmpDir = `${dest}.${randomBytes(4).toString('hex')}.parts`;
  fs.mkdirSync(tmpDir, { recursive: true });
  const tmp = `${dest}.${randomBytes(4).toString('hex')}.tmp`;
  try {
    const vaultCopy = path.join(tmpDir, 'vault.backup');
    await o.vault.exportBackup(vaultCopy, o.recoveryPassphrase, o.kdf);
    // Snapshot the database: no await between the checkpoint and the copy, so no write can slip in.
    const dbCopy = path.join(tmpDir, 'dpls.db');
    o.checkpoint();
    fs.copyFileSync(path.join(o.dir, 'dpls.db'), dbCopy);
    const auditCopy = path.join(tmpDir, 'audit.log');
    fs.copyFileSync(path.join(o.dir, 'audit.log'), auditCopy);

    const members: { name: string; file: string }[] = [
      { name: 'workspace.json', file: path.join(o.dir, 'workspace.json') },
      { name: 'vault.backup', file: vaultCopy },
      { name: 'dpls.db', file: dbCopy },
      { name: 'audit.log', file: auditCopy },
      { name: 'trust/root.pub.hex', file: path.join(o.dir, 'trust', 'root.pub.hex') },
      { name: 'trust/issuer.cert', file: path.join(o.dir, 'trust', 'issuer.cert') },
    ];
    if (o.includeOutputs) {
      const out = path.join(o.dir, 'out');
      if (fs.existsSync(out))
        for (const f of fs.readdirSync(out).sort()) {
          const full = path.join(out, f);
          if (fs.statSync(full).isFile() && !f.startsWith('.')) members.push({ name: `out/${f}`, file: full });
        }
    }
    const header: BackupHeader = {
      v: 1, createdAt: Math.floor(Date.now() / 1000), issuerId: o.issuerId, dbKeyId: o.dbKeyId, iv: randomBytes(16),
      files: members.map((m) => ({ name: safeMember(m.name), size: fs.statSync(m.file).size, sha256: sha256File(m.file) })),
    };
    const dbKey = o.vault.getDataKey(o.dbKeyId);
    const keys = backupKeys(dbKey);
    wipe(dbKey);
    const mac = crypto.createHmac('sha256', keys.mac);
    const fd = fs.openSync(tmp, 'wx', 0o600);
    try {
      const write = (b: Buffer) => {
        mac.update(b);
        fs.writeSync(fd, b);
      };
      const hb = encode(header as any);
      const len = Buffer.alloc(4);
      len.writeUInt32BE(hb.length, 0);
      write(MAGIC);
      write(len);
      write(hb);
      const buf = Buffer.allocUnsafe(CHUNK);
      for (const [i, m] of members.entries()) {
        const src = fs.openSync(m.file, 'r');
        const cipher = m.name === PLAIN_MEMBER ? null : memberCipher(keys.enc, header.iv, i);
        try {
          let left = header.files[i].size;
          while (left > 0) {
            const n = fs.readSync(src, buf, 0, Math.min(CHUNK, left), null);
            if (n <= 0) throw new Error(`${m.name} changed while it was being backed up`);
            write(cipher ? cipher.update(buf.subarray(0, n)) : buf.subarray(0, n));
            left -= n;
          }
          if (cipher) cipher.final();
        } finally {
          fs.closeSync(src);
        }
      }
      fs.writeSync(fd, mac.digest());
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
      wipe(keys.mac, keys.enc);
    }
    fs.renameSync(tmp, dest);
    return header;
  } finally {
    if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    fs.rmdirSync(tmpDir, { recursive: true });
  }
}

interface Parsed {
  header: BackupHeader;
  offsets: number[]; // start of each file body
  bodyEnd: number;
  prefix: Buffer; // magic, length and header exactly as parsed; the HMAC pass must see the same bytes
}

function parse(file: string): Parsed {
  const size = fs.statSync(file).size;
  const fd = fs.openSync(file, 'r');
  try {
    const head = Buffer.alloc(12);
    if (size < 12 + 32 || fs.readSync(fd, head, 0, 12, 0) !== 12 || !head.subarray(0, 8).equals(MAGIC)) throw new Error('not a DPLS workspace backup');
    const hl = head.readUInt32BE(8);
    if (hl > MAX_HEADER || 12 + hl + 32 > size) throw new Error('backup header is damaged');
    const hb = Buffer.alloc(hl);
    fs.readSync(fd, hb, 0, hl, 12);
    const h = decode(hb) as any;
    if (!h || h.v !== 1 || typeof h.issuerId !== 'string' || typeof h.dbKeyId !== 'string' || !Buffer.isBuffer(h.iv) || h.iv.length !== 16 ||
        !Array.isArray(h.files) || h.files.length > 100_000) throw new Error('backup header is damaged');
    const offsets: number[] = [];
    let pos = 12 + hl;
    const seen = new Set<string>();
    for (const f of h.files) {
      if (!f || !Number.isSafeInteger(f.size) || f.size < 0 || !Buffer.isBuffer(f.sha256) || f.sha256.length !== 32) throw new Error('backup header is damaged');
      safeMember(f.name);
      if (seen.has(f.name.toLowerCase())) throw new Error(`duplicate file in backup: ${f.name}`);
      seen.add(f.name.toLowerCase());
      offsets.push(pos);
      pos += f.size;
    }
    if (pos + 32 !== size) throw new Error('backup is truncated or has extra data');
    for (const n of ['workspace.json', 'vault.backup', 'dpls.db', 'audit.log', 'trust/root.pub.hex', 'trust/issuer.cert'])
      if (!seen.has(n)) throw new Error(`backup lacks ${n}`);
    return { header: h as BackupHeader, offsets, bodyEnd: pos, prefix: Buffer.concat([head, hb]) };
  } finally {
    fs.closeSync(fd);
  }
}

function extract(file: string, p: Parsed, name: string, dest: string, encKey: Buffer | null): void {
  const i = p.header.files.findIndex((f) => f.name === name);
  const f = p.header.files[i];
  if (name !== PLAIN_MEMBER && !encKey) throw new Error('internal: no backup key');
  const decipher = name === PLAIN_MEMBER ? null : memberCipher(encKey!, p.header.iv, i);
  const src = fs.openSync(file, 'r');
  const out = fs.openSync(dest, 'wx', 0o600);
  try {
    const buf = Buffer.allocUnsafe(CHUNK);
    let pos = p.offsets[i];
    let left = f.size;
    const h = crypto.createHash('sha256');
    while (left > 0) {
      const n = fs.readSync(src, buf, 0, Math.min(CHUNK, left), pos);
      if (n <= 0) throw new Error('backup is truncated');
      const plain = decipher ? decipher.update(buf.subarray(0, n)) : buf.subarray(0, n);
      h.update(plain);
      fs.writeSync(out, plain);
      pos += n;
      left -= n;
    }
    if (!constantTimeEqual(h.digest(), f.sha256)) throw new Error(`${name} in the backup is damaged`);
  } finally {
    fs.closeSync(src);
    fs.closeSync(out);
  }
}

export interface VerifyResult {
  ok: true;
  issuerId: string;
  createdAt: string;
  files: { name: string; size: number }[];
  auditRecords: number;
}

/**
 * Checks the HMAC over the whole file, every file hash, that the vault copy
 * opens with the recovery passphrase, that the database opens with the key
 * it holds, and the audit hash chain. Uses (and removes) a scratch folder.
 */
export async function verifyWorkspaceBackup(file: string, recoveryPassphrase: string, scratch?: string): Promise<VerifyResult> {
  // Scratch goes to the system temp folder, not next to the backup: backups/ may be synced off-site,
  // and the decrypted members (audit log, licences) must not land there even briefly (review finding 7).
  const work = scratch ?? path.join(os.tmpdir(), `dpls-verify-${randomBytes(8).toString('hex')}`);
  fs.mkdirSync(work, { recursive: true });
  try {
    return await withOpenedBackup(file, recoveryPassphrase, work, async (p, vault, ws) => {
      const dbKey = vault.getDataKey(ws.dbKeyId);
      try {
        const db = openManagementDb(path.join(work, 'dpls.db'), dbKey);
        const ok = (db.pragma('integrity_check', { simple: true }) as string) === 'ok';
        db.close();
        if (!ok) throw new Error('the database in the backup fails its integrity check');
      } finally {
        wipe(dbKey);
      }
      const audit = AuditLog.verifyFile(path.join(work, 'audit.log'));
      return {
        ok: true as const, issuerId: p.header.issuerId, createdAt: new Date(p.header.createdAt * 1000).toISOString(),
        files: p.header.files.map((f) => ({ name: f.name, size: f.size })), auditRecords: audit.records.length,
      };
    });
  } finally {
    fs.rmdirSync(work, { recursive: true });
  }
}

async function withOpenedBackup<T>(
  file: string, recoveryPassphrase: string, work: string,
  fn: (p: Parsed, vault: KeyVault, ws: { issuerId: string; dbKeyId: string }) => Promise<T>,
): Promise<T> {
  const p = parse(file);
  fs.mkdirSync(work, { recursive: true });
  extract(file, p, PLAIN_MEMBER, path.join(work, PLAIN_MEMBER), null);
  let vault: KeyVault;
  try {
    vault = await KeyVault.open(path.join(work, 'vault.backup'), recoveryPassphrase);
  } catch {
    throw new Error('wrong recovery passphrase, or the vault in the backup is damaged');
  }
  let keys: { mac: Buffer; enc: Buffer } | null = null;
  try {
    // Whole-file HMAC, keyed by the database key held in the vault copy; checked before anything is decrypted.
    let dbKey: Buffer;
    try {
      dbKey = vault.getDataKey(p.header.dbKeyId);
    } catch {
      throw new Error('the backup has been altered or damaged (its database key is missing)');
    }
    keys = backupKeys(dbKey);
    wipe(dbKey);
    const mac = crypto.createHmac('sha256', keys.mac);
    const fd = fs.openSync(file, 'r');
    try {
      const buf = Buffer.allocUnsafe(CHUNK);
      const seenPrefix = Buffer.alloc(p.prefix.length);
      let pos = 0;
      while (pos < p.bodyEnd) {
        const n = fs.readSync(fd, buf, 0, Math.min(CHUNK, p.bodyEnd - pos), pos);
        if (n <= 0) throw new Error('backup is truncated');
        if (pos < seenPrefix.length) buf.copy(seenPrefix, pos, 0, Math.min(n, seenPrefix.length - pos));
        mac.update(buf.subarray(0, n));
        pos += n;
      }
      // The header used for extraction must be the one the HMAC covers (the file could change between reads).
      if (!seenPrefix.equals(p.prefix)) throw new Error('the backup changed while it was being read');
      const tag = Buffer.alloc(32);
      fs.readSync(fd, tag, 0, 32, p.bodyEnd);
      if (!constantTimeEqual(mac.digest(), tag)) throw new Error('the backup has been altered or damaged (authentication failed)');
    } finally {
      fs.closeSync(fd);
    }
    for (const f of p.header.files) {
      if (f.name === PLAIN_MEMBER) continue;
      const dest = path.join(work, ...f.name.split('/'));
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      extract(file, p, f.name, dest, keys.enc);
    }
    const ws = JSON.parse(fs.readFileSync(path.join(work, 'workspace.json'), 'utf8'));
    if (ws.issuerId !== p.header.issuerId || ws.dbKeyId !== p.header.dbKeyId) throw new Error('workspace.json does not match the backup header');
    return await fn(p, vault, ws);
  } finally {
    if (keys) wipe(keys.mac, keys.enc);
    vault.lock();
  }
}

/**
 * Rebuilds a workspace in `targetDir` (which must not exist or be empty).
 * The restored vault is re-sealed under `newPassphrase`, the day-to-day
 * passphrase; the recovery passphrase is only needed to read the backup.
 */
export async function restoreWorkspaceBackup(
  file: string, recoveryPassphrase: string, targetDir: string, newPassphrase: string, kdf?: KdfParams,
): Promise<VerifyResult> {
  if (fs.existsSync(targetDir) && fs.readdirSync(targetDir).length > 0) throw new Error(`restore target ${targetDir} is not empty`);
  if (newPassphrase.length < 12) throw new Error('the new vault passphrase must be at least 12 characters');
  const parent = path.dirname(path.resolve(targetDir));
  const work = path.join(parent, `.dpls-restore-${randomBytes(4).toString('hex')}`);
  fs.mkdirSync(work, { recursive: true });
  try {
    const result = await verifyWorkspaceBackup(file, recoveryPassphrase, path.join(work, 'check'));
    await withOpenedBackup(file, recoveryPassphrase, path.join(work, 'ws'), async (_p, vault) => {
      await vault.exportBackup(path.join(work, 'ws', 'vault.cbor'), newPassphrase, kdf);
      fs.unlinkSync(path.join(work, 'ws', 'vault.backup'));
      fs.mkdirSync(path.join(work, 'ws', 'out'), { recursive: true });
    });
    // Move into place only once everything has been checked.
    if (fs.existsSync(targetDir)) fs.rmdirSync(targetDir);
    fs.renameSync(path.join(work, 'ws'), targetDir);
    return result;
  } finally {
    fs.rmdirSync(work, { recursive: true });
  }
}

/** Remove the oldest automatic backups beyond `keep`. */
export function pruneBackups(dir: string, prefix: string, keep: number): string[] {
  if (!fs.existsSync(dir) || keep < 1) return [];
  const all = fs.readdirSync(dir).filter((f) => f.startsWith(prefix) && f.endsWith('.dplsbak')).sort();
  const gone = all.slice(0, Math.max(0, all.length - keep));
  for (const f of gone) fs.unlinkSync(path.join(dir, f));
  return gone;
}
