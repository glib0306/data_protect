/**
 * Local protected key vault (FR-063..FR-077, SRS §11.2).
 *
 * File format (.vault, deterministic CBOR):
 *   { v, kdf: { alg: "argon2id", salt, m, t, p }, entries: [...], mac }
 * KEK material = Argon2id(passphrase, salt). From it HKDF derives:
 *   - an AES-256-GCM key that seals each entry's secret (AAD binds id + kind + publicKey)
 *   - an HMAC key covering the whole vault, so metadata edits (status, expiry,
 *     deleting a revocation) are detected.
 *
 * Private signing keys never leave the vault through the public API
 * (FR-076): callers get `sign()`; only DEKs can be retrieved, because the
 * issuer has to wrap them for devices. TPM / PKCS#11 / Android Keystore
 * backends (FR-073..075) should implement the same `KeyVault` surface.
 *
 * A key can be moved out to its own vault file (`exportKey`) and then removed
 * (`removeOffline`): the entry keeps its id and public key, status 'offline',
 * and no secret. This is how the root key goes to an offline machine.
 */
import * as fs from 'fs';
import { argon2id } from 'hash-wasm';
import { CborValue, decode, encode } from './cbor';
import { DplsErrorCode, fail } from './errors';
import { aeadOpen, aeadSeal, constantTimeEqual, ed25519Generate, ed25519Sign, ed25519Verify, hkdf, hmacSha256, randomBytes, wipe } from './primitives';
import { keyId } from './trust';

export type KeyKind = 'root-signing' | 'license-signing' | 'product-signing' | 'audit-signing' | 'dek';
export type KeyStatus = 'active' | 'retired' | 'revoked' | 'offline';

export interface KdfParams {
  m: number; // KiB
  t: number;
  p: number;
}

export const DEFAULT_KDF: KdfParams = { m: 64 * 1024, t: 3, p: 1 };

interface Entry {
  id: string;
  kind: KeyKind;
  label: string;
  publicKey: Buffer | null;
  createdAt: number;
  expiresAt: number | null;
  status: KeyStatus;
  replaces: string | null; // rotation lineage (FR-068)
  nonce: Buffer;
  sealed: Buffer;
}

export interface KeyInfo {
  id: string;
  kind: KeyKind;
  label: string;
  publicKey: string | null;
  createdAt: string;
  expiresAt: string | null;
  status: KeyStatus;
  replaces: string | null;
}

async function deriveKeys(passphrase: string, salt: Buffer, k: KdfParams): Promise<{ enc: Buffer; mac: Buffer }> {
  if (passphrase.length < 12) fail(DplsErrorCode.VAULT_BAD_PASSPHRASE, 'vault passphrase must be at least 12 characters');
  const raw = Buffer.from(
    (await argon2id({ password: passphrase, salt, parallelism: k.p, iterations: k.t, memorySize: k.m, hashLength: 32, outputType: 'binary' })) as Uint8Array,
  );
  const enc = hkdf(raw, salt, Buffer.from('dpls-vault-v1 enc'), 32);
  const mac = hkdf(raw, salt, Buffer.from('dpls-vault-v1 mac'), 32);
  wipe(raw);
  return { enc, mac };
}

function entryAad(e: Pick<Entry, 'id' | 'kind' | 'publicKey'>): Buffer {
  return encode(['dpls-vault-entry-v1', e.id, e.kind, e.publicKey ?? Buffer.alloc(0)]);
}

export class KeyVault {
  private constructor(
    private readonly file: string,
    private readonly salt: Buffer,
    private readonly kdf: KdfParams,
    private encKey: Buffer | null,
    private macKey: Buffer | null,
    private entries: Entry[],
  ) {}

  static async create(file: string, passphrase: string, kdf: KdfParams = DEFAULT_KDF): Promise<KeyVault> {
    if (fs.existsSync(file)) throw new Error(`vault already exists: ${file}`);
    const salt = randomBytes(16);
    const { enc, mac } = await deriveKeys(passphrase, salt, kdf);
    const v = new KeyVault(file, salt, kdf, enc, mac, []);
    v.save();
    return v;
  }

  static async open(file: string, passphrase: string): Promise<KeyVault> {
    let doc: any;
    try {
      doc = decode(fs.readFileSync(file));
    } catch (e) {
      fail(DplsErrorCode.FORMAT_INVALID, `vault unreadable: ${(e as Error).message}`);
    }
    if (doc.v !== 1 || doc.kdf?.alg !== 'argon2id') fail(DplsErrorCode.FORMAT_UNSUPPORTED_VERSION, 'vault format');
    const kdf: KdfParams = { m: doc.kdf.m, t: doc.kdf.t, p: doc.kdf.p };
    const { enc, mac } = await deriveKeys(passphrase, doc.kdf.salt, kdf);
    const expect = hmacSha256(mac, encode(KeyVault.body(doc.kdf.salt, kdf, doc.entries)));
    if (!Buffer.isBuffer(doc.mac) || !constantTimeEqual(expect, doc.mac)) {
      wipe(enc, mac);
      fail(DplsErrorCode.VAULT_BAD_PASSPHRASE, 'wrong passphrase or vault has been modified');
    }
    return new KeyVault(file, doc.kdf.salt, kdf, enc, mac, doc.entries as Entry[]);
  }

  private static body(salt: Buffer, kdf: KdfParams, entries: Entry[]): CborValue {
    return { v: 1, kdf: { alg: 'argon2id', salt, m: kdf.m, t: kdf.t, p: kdf.p }, entries: entries as unknown as CborValue };
  }

  private unlocked(): { enc: Buffer; mac: Buffer } {
    if (!this.encKey || !this.macKey) fail(DplsErrorCode.VAULT_LOCKED, 'vault is locked');
    return { enc: this.encKey, mac: this.macKey };
  }

  private save(): void {
    const { mac } = this.unlocked();
    const body = KeyVault.body(this.salt, this.kdf, this.entries) as { [k: string]: CborValue };
    const doc = { ...body, mac: hmacSha256(mac, encode(body)) };
    const tmp = `${this.file}.${randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, encode(doc), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }

  lock(): void {
    wipe(this.encKey, this.macKey);
    this.encKey = this.macKey = null;
  }

  private add(kind: KeyKind, label: string, secret: Buffer, publicKey: Buffer | null, opts: { expiresAt?: number; replaces?: string; id?: string }): string {
    const { enc } = this.unlocked();
    const id = opts.id ?? (publicKey ? keyId(publicKey).toString('hex') : randomBytes(16).toString('hex'));
    if (this.entries.some((e) => e.id === id)) throw new Error(`key id collision: ${id}`);
    const nonce = randomBytes(12);
    const sealed = aeadSeal('AES-256-GCM', enc, nonce, secret, entryAad({ id, kind, publicKey }));
    this.entries.push({
      id, kind, label, publicKey, createdAt: Math.floor(Date.now() / 1000), expiresAt: opts.expiresAt ?? null,
      status: 'active', replaces: opts.replaces ?? null, nonce, sealed,
    });
    this.save();
    return id;
  }

  private secret(id: string): { entry: Entry; secret: Buffer } {
    const { enc } = this.unlocked();
    const entry = this.entries.find((e) => e.id === id);
    if (!entry) fail(DplsErrorCode.KEY_UNKNOWN, `no key ${id}`);
    if (entry.status === 'offline') fail(DplsErrorCode.KEY_OFFLINE, `key ${id} (${entry.label}) is held offline; sign with it on the offline machine`);
    const secret = aeadOpen('AES-256-GCM', enc, entry.nonce, entry.sealed, entryAad(entry));
    if (!secret) fail(DplsErrorCode.INTEGRITY_FAILED, `key ${id} failed integrity check`);
    return { entry, secret };
  }

  private usable(e: Entry, forNewWork: boolean): void {
    if (e.status === 'revoked') fail(DplsErrorCode.KEY_REVOKED, `key ${e.id} is revoked`);
    if (forNewWork && e.status === 'retired') fail(DplsErrorCode.KEY_REVOKED, `key ${e.id} is retired; use its replacement`);
    if (forNewWork && e.expiresAt !== null && Date.now() / 1000 > e.expiresAt) fail(DplsErrorCode.KEY_REVOKED, `key ${e.id} has expired`);
  }

  /** FR-064: generate an Ed25519 signing key; returns its id and public key. */
  generateSigningKey(kind: Exclude<KeyKind, 'dek'>, label: string, opts: { expiresAt?: number; replaces?: string } = {}): { id: string; publicKey: Buffer } {
    const kp = ed25519Generate();
    try {
      return { id: this.add(kind, label, kp.privateKey, kp.publicKey, opts), publicKey: kp.publicKey };
    } finally {
      wipe(kp.privateKey);
    }
  }

  /** FR-045/046: independent random 256-bit data encryption key. */
  generateDataKey(label: string): string {
    const k = randomBytes(32);
    try {
      return this.add('dek', label, k, null, {});
    } finally {
      wipe(k);
    }
  }

  /** Sign without exposing the private key (FR-076). */
  sign(id: string, message: Buffer): Buffer {
    const { entry, secret } = this.secret(id);
    try {
      if (entry.kind === 'dek') throw new Error('cannot sign with a data key');
      this.usable(entry, true);
      return ed25519Sign(secret, message);
    } finally {
      wipe(secret);
    }
  }

  /**
   * Borrow a signing key for a callback (needed by the COSE layer), wiping it afterwards.
   * Prefer `sign` where possible.
   */
  withSigningKey<T>(id: string, fn: (privateKey: Buffer, publicKey: Buffer) => T): T {
    const { entry, secret } = this.secret(id);
    try {
      if (entry.kind === 'dek' || !entry.publicKey) throw new Error('not a signing key');
      this.usable(entry, true);
      return fn(secret, entry.publicKey);
    } finally {
      wipe(secret);
    }
  }

  /** Data keys may be read (retired ones too) so existing products stay decryptable. Caller must wipe. */
  getDataKey(id: string): Buffer {
    const { entry, secret } = this.secret(id);
    if (entry.kind !== 'dek') {
      wipe(secret);
      throw new Error('not a data key');
    }
    this.usable(entry, false);
    return secret;
  }

  /** FR-068: rotate a signing key. The old key is retired (still verifiable, no new signatures). */
  rotateSigningKey(oldId: string, opts: { expiresAt?: number } = {}): { id: string; publicKey: Buffer } {
    const old = this.entries.find((e) => e.id === oldId);
    if (!old || old.kind === 'dek') fail(DplsErrorCode.KEY_UNKNOWN, `no signing key ${oldId}`);
    const kp = ed25519Generate();
    try {
      const id = this.add(old.kind, old.label, kp.privateKey, kp.publicKey, { ...opts, replaces: oldId });
      old.status = 'retired';
      this.save();
      return { id, publicKey: kp.publicKey };
    } finally {
      wipe(kp.privateKey);
    }
  }

  /** No new signatures from this key (its replacement took over); existing signatures stay valid. */
  retire(id: string): void {
    const e = this.entries.find((x) => x.id === id);
    if (!e || e.kind === 'dek') fail(DplsErrorCode.KEY_UNKNOWN, `no signing key ${id}`);
    if (e.status === 'active') e.status = 'retired';
    this.save();
  }

  /**
   * Copy one signing key into a new vault file of its own, sealed under its own passphrase (for an offline machine).
   * The file is reopened and its key checked against this one before this returns. Nothing is removed here.
   */
  async exportKey(id: string, dest: string, passphrase: string, kdf: KdfParams = this.kdf): Promise<void> {
    const { entry, secret } = this.secret(id);
    try {
      if (entry.kind === 'dek' || !entry.publicKey) throw new Error('only signing keys can be moved offline');
      const out = await KeyVault.create(dest, passphrase, kdf);
      try {
        out.add(entry.kind, entry.label, secret, entry.publicKey, { id: entry.id, expiresAt: entry.expiresAt ?? undefined, replaces: entry.replaces ?? undefined });
      } finally {
        out.lock();
      }
    } finally {
      wipe(secret);
    }
    await KeyVault.checkHolds(dest, passphrase, id, this.publicKey(id));
  }

  /** Opens a key file and proves it holds the private key of publicKey under id (sign and verify). */
  static async checkHolds(file: string, passphrase: string, id: string, publicKey: Buffer): Promise<void> {
    const v = await KeyVault.open(file, passphrase);
    try {
      const probe = randomBytes(32);
      const sig = v.withSigningKeyAnyStatus(id, (sk) => ed25519Sign(sk, probe));
      if (!v.publicKey(id).equals(publicKey) || !ed25519Verify(publicKey, probe, sig)) fail(DplsErrorCode.INTEGRITY_FAILED, `${file} does not hold key ${id}`);
    } finally {
      v.lock();
    }
  }

  private withSigningKeyAnyStatus<T>(id: string, fn: (privateKey: Buffer) => T): T {
    const { secret } = this.secret(id);
    try {
      return fn(secret);
    } finally {
      wipe(secret);
    }
  }

  /**
   * Removes a key's secret after it was exported, once the export is proven to hold it (checkFile and its
   * passphrase). The entry stays with its public key and status 'offline'.
   */
  async removeOffline(id: string, checkFile: string, checkPassphrase: string): Promise<void> {
    const e = this.entries.find((x) => x.id === id);
    if (!e || e.kind === 'dek' || !e.publicKey) fail(DplsErrorCode.KEY_UNKNOWN, `no signing key ${id}`);
    if (e.status === 'offline') return;
    await KeyVault.checkHolds(checkFile, checkPassphrase, id, e.publicKey);
    e.status = 'offline';
    e.nonce = Buffer.alloc(0);
    e.sealed = Buffer.alloc(0);
    this.save();
  }

  /** Puts an offline key back (from its key file), e.g. to retire the offline machine. */
  async restoreOffline(id: string, keyFile: string, passphrase: string): Promise<void> {
    const e = this.entries.find((x) => x.id === id);
    if (!e || e.status !== 'offline' || !e.publicKey) fail(DplsErrorCode.KEY_UNKNOWN, `key ${id} is not offline`);
    await KeyVault.checkHolds(keyFile, passphrase, id, e.publicKey);
    const src = await KeyVault.open(keyFile, passphrase);
    try {
      const { enc } = this.unlocked();
      src.withSigningKeyAnyStatus(id, (sk) => {
        e.nonce = randomBytes(12);
        e.sealed = aeadSeal('AES-256-GCM', enc, e.nonce, sk, entryAad(e));
      });
      e.status = 'active';
      this.save();
    } finally {
      src.lock();
    }
  }

  isOffline(id: string): boolean {
    return this.entries.some((x) => x.id === id && x.status === 'offline');
  }

  revoke(id: string): void {
    const e = this.entries.find((x) => x.id === id);
    if (!e) fail(DplsErrorCode.KEY_UNKNOWN, `no key ${id}`);
    e.status = 'revoked';
    this.save();
  }

  list(): KeyInfo[] {
    const iso = (t: number | null) => (t === null ? null : new Date(t * 1000).toISOString());
    return this.entries.map((e) => ({
      id: e.id, kind: e.kind, label: e.label, publicKey: e.publicKey ? e.publicKey.toString('hex') : null,
      createdAt: iso(e.createdAt) as string, expiresAt: iso(e.expiresAt), status: e.status, replaces: e.replaces,
    }));
  }

  publicKey(id: string): Buffer {
    const e = this.entries.find((x) => x.id === id);
    if (!e || !e.publicKey) fail(DplsErrorCode.KEY_UNKNOWN, `no signing key ${id}`);
    return e.publicKey;
  }

  /**
   * FR-071/072, BRK-006: write an encrypted backup re-sealed under a separate
   * recovery passphrase (keep it offline, ideally split between custodians).
   */
  async exportBackup(dest: string, recoveryPassphrase: string, kdf: KdfParams = this.kdf): Promise<void> {
    const backup = await KeyVault.create(dest, recoveryPassphrase, kdf);
    try {
      for (const e of this.entries) {
        if (e.status === 'offline') { // no secret to copy: keep the record (id, public key) only
          backup.entries.push({ ...e, nonce: Buffer.alloc(0), sealed: Buffer.alloc(0) });
          continue;
        }
        const { secret } = this.secret(e.id);
        try {
          backup.add(e.kind, e.label, secret, e.publicKey, { id: e.id, expiresAt: e.expiresAt ?? undefined, replaces: e.replaces ?? undefined });
          const copy = backup.entries[backup.entries.length - 1];
          copy.status = e.status;
          copy.createdAt = e.createdAt;
        } finally {
          wipe(secret);
        }
      }
      backup.save();
    } finally {
      backup.lock();
    }
  }
}
