/**
 * Issuer workspace: owns the key vault, the SQLCipher management database and
 * the audit log, and performs every operation that touches key material
 * (Encryption Studio, Permission Studio, Device Management).
 *
 * Business rules (who may issue, whether an order is paid) live in
 * src/mgmt/*; this class enforces only cryptographic and integrity rules.
 *
 * Workspace layout:
 *   workspace.json       non-secret ids (issuer id, vault key ids)
 *   vault.cbor           protected key vault (private keys, DEKs, DB key)
 *   dpls.db              SQLCipher management database
 *   audit.log            hash-chained audit log
 *   trust/root.pub.hex   trust anchor to embed in client applications
 *   trust/issuer.cert    certificate of the licence-signing key
 *   out/                 generated .edb / .db / .perm / .rev / .audit files
 */
import * as fs from 'fs';
import * as path from 'path';
import { AuditLog } from '../core/audit';
import { BackupHeader, createWorkspaceBackup } from './backup';
import { DistributorKit, KitEdition, KitQuota, signKit, wrapKitKey } from '../core/distribution';
import { BuildInput, buildPackage } from '../core/pkg';
import { encryptFile, fileSha256 } from '../core/edb';
import { DplsErrorCode, fail } from '../core/errors';
import {
  ActivationRequest,
  IssuerCredentials,
  LicenseType,
  PermissionSpec,
  TablePermission,
  issuePermission,
  issueRevocationList,
  verifyActivationRequest,
  verifyPermission,
} from '../core/license';
import { AeadAlg, sha256, wipe } from '../core/primitives';
import { parseSign1 } from '../core/cose';
import { encode } from '../core/cbor';
import { CertPurpose, CertRequest, decodeCertRequest, encodeCertRequest, requestFingerprint } from './ceremony';
import { IssuerCertificate, IssuerConstraints, issueCertificate, keyId, verifyCertificate } from '../core/trust';
import { KdfParams, KeyVault } from '../core/vault';
import { TableSelection, extractToSqlcipher, inspectSqlite } from '../data/sqlite-tools';
import { JobManager } from '../jobs/manager';
import { WorkerResult } from '../jobs/worker';
import { Db, nowIso, openManagementDb, uuid } from '../mgmt/db';

const DAY = 86400;

interface WorkspaceFile {
  v: 1;
  issuerId: string;
  rootKeyId: string;
  issuerKeyId: string;
  auditKeyId: string;
  dbKeyId: string;
  /** a new licence-signing key waiting for its root-signed certificate (issuer key rotation with an offline root) */
  pendingIssuerKeyId?: string;
}

/** The limits a distributor certificate carries for a kit of these editions (FR-180, BR-013). */
export function kitConstraints(editions: KitEdition[]): IssuerConstraints {
  if (editions.length === 0) throw new Error('a kit needs at least one edition');
  const validities = editions.map((e) => e.validityDays);
  return {
    products: Array.from(new Set(editions.map((e) => e.productCode))),
    maxDevices: Math.max(...editions.map((e) => e.maxDevices)),
    licenseTypes: Array.from(new Set(editions.map((e) => e.licenseType))),
    ...(validities.every((v) => v !== null) ? { maxValidityDays: Math.max(...(validities as number[])) } : {}),
  };
}

/** What a distributor certificate must allow for a kit (FR-180). */
function constraintsCover(have: IssuerConstraints | undefined, need: IssuerConstraints): boolean {
  if (!have) return false;
  const sub = (a: string[] | undefined, b: string[] | undefined) => !b || (!!a && b.every((x) => a.includes(x)));
  if (!sub(have.products, need.products) || !sub(have.licenseTypes, need.licenseTypes)) return false;
  if (need.maxDevices !== undefined && (have.maxDevices === undefined || have.maxDevices < need.maxDevices)) return false;
  if (have.maxValidityDays !== undefined && (need.maxValidityDays === undefined || need.maxValidityDays > have.maxValidityDays)) return false;
  return true;
}

export interface AssetRow {
  id: string;
  product_id: string;
  key_id: string;
  format: 'edb' | 'sqlcipher';
  file: string;
  source_sha256: string;
  output_sha256: string;
  alg: string;
  details: string;
  created_at: string;
  created_by: string;
}

export interface DeviceRow {
  id: string;
  kx_public: string;
  sign_public: string;
  platform: string;
  product_id: string;
  customer_id: string | null;
  status: 'active' | 'deactivated';
  first_seen_at: string;
}

export interface LicenseRow {
  id: string;
  order_item_id: string | null;
  customer_id: string;
  product_id: string;
  edition_id: string | null;
  edition_code: string;
  license_type: string;
  not_before: number;
  not_after: number | null;
  issued_at: number;
  issued_by: string;
  issuer_id: string;
  supersedes: string | null;
  status: 'active' | 'superseded' | 'revoked';
  file: string;
}

export interface IssueOptions {
  customerId: string; // customers.id
  productId: string; // products.id
  editionCode: string;
  editionId?: string;
  orderItemId?: string;
  licenseType: LicenseType;
  deviceIds: string[];
  maxDevices?: number;
  assetIds: string[];
  validDays?: number | null; // null/undefined = perpetual
  notBefore?: number;
  notAfter?: number | null; // explicit end; overrides validDays (renewals extend the old end date)
  graceDays?: number;
  versions?: { min?: string; max?: string };
  features?: string[];
  tables?: { [t: string]: TablePermission };
  datasets?: string[];
  geo?: string[];
  users?: string[];
  usageLimit?: number;
  seats?: number;
  supersedes?: string;
  actor: string;
}

export class IssuerStudio {
  private constructor(
    readonly dir: string,
    private readonly vault: KeyVault,
    readonly db: Db,
    readonly audit: AuditLog,
    private readonly ws: WorkspaceFile,
  ) {}

  private jobManager: JobManager | null = null;

  /** Background job queue (worker threads) for protection jobs. */
  get jobs(): JobManager {
    if (!this.jobManager) this.jobManager = new JobManager(this.db);
    return this.jobManager;
  }

  static async init(dir: string, passphrase: string, opts: { issuerId: string; issuerName: string; kdf?: KdfParams; actor: string }): Promise<IssuerStudio> {
    if (fs.existsSync(path.join(dir, 'workspace.json'))) throw new Error(`workspace already exists: ${dir}`);
    fs.mkdirSync(path.join(dir, 'trust'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'out'), { recursive: true });
    const vault = await KeyVault.create(path.join(dir, 'vault.cbor'), passphrase, opts.kdf);
    const audit = new AuditLog(path.join(dir, 'audit.log'));
    const root = vault.generateSigningKey('root-signing', 'Offline root signing key');
    const lic = vault.generateSigningKey('license-signing', 'Licence signing key');
    const aud = vault.generateSigningKey('audit-signing', 'Audit checkpoint key');
    const dbKeyId = vault.generateDataKey('Management database (SQLCipher)');
    const now = Math.floor(Date.now() / 1000);
    const cert: IssuerCertificate = {
      v: 1, issuerId: opts.issuerId, name: opts.issuerName, publicKey: lic.publicKey,
      usages: ['license', 'revocation', 'package'], notBefore: now - DAY, notAfter: now + 5 * 365 * DAY,
    };
    fs.writeFileSync(path.join(dir, 'trust', 'issuer.cert'), vault.withSigningKey(root.id, (sk, pk) => issueCertificate(cert, sk, pk)));
    fs.writeFileSync(path.join(dir, 'trust', 'root.pub.hex'), root.publicKey.toString('hex') + '\n');
    const ws: WorkspaceFile = { v: 1, issuerId: opts.issuerId, rootKeyId: root.id, issuerKeyId: lic.id, auditKeyId: aud.id, dbKeyId };
    fs.writeFileSync(path.join(dir, 'workspace.json'), JSON.stringify(ws, null, 2));
    const s = new IssuerStudio(dir, vault, IssuerStudio.openDb(dir, vault, dbKeyId), audit, ws);
    audit.append(opts.actor, 'workspace.init', opts.issuerId, { rootKeyId: root.id, licenseKeyId: lic.id });
    return s;
  }

  static async open(dir: string, passphrase: string): Promise<IssuerStudio> {
    const ws = JSON.parse(fs.readFileSync(path.join(dir, 'workspace.json'), 'utf8')) as WorkspaceFile;
    const vault = await KeyVault.open(path.join(dir, 'vault.cbor'), passphrase);
    const audit = new AuditLog(path.join(dir, 'audit.log')); // verifies the hash chain
    return new IssuerStudio(dir, vault, IssuerStudio.openDb(dir, vault, ws.dbKeyId), audit, ws);
  }

  private static openDb(dir: string, vault: KeyVault, dbKeyId: string): Db {
    const key = vault.getDataKey(dbKeyId);
    try {
      return openManagementDb(path.join(dir, 'dpls.db'), key);
    } finally {
      wipe(key);
    }
  }

  close(): void {
    if (this.jobManager && this.jobManager.active > 0) throw new Error('protection jobs are still running; call closeAsync()');
    this.db.close();
    this.vault.lock();
  }

  /** Cancel running jobs, wait for their workers to stop, then close. */
  async closeAsync(): Promise<void> {
    if (this.jobManager) await this.jobManager.close();
    this.jobManager = null;
    this.db.close();
    this.vault.lock();
  }

  get issuerId(): string {
    return this.ws.issuerId;
  }

  get rootPublicKey(): Buffer {
    return this.vault.publicKey(this.ws.rootKeyId);
  }

  get issuerCertificate(): Buffer {
    return fs.readFileSync(path.join(this.dir, 'trust', 'issuer.cert'));
  }

  get auditPublicKey(): Buffer {
    return this.vault.publicKey(this.ws.auditKeyId);
  }

  private get trust() {
    return { anchors: [{ name: 'root', publicKey: this.rootPublicKey }] };
  }

  private credentials<T>(fn: (c: IssuerCredentials) => T): T {
    const certificate = this.issuerCertificate;
    const cert = verifyCertificate(certificate, this.trust, 'license', Math.floor(Date.now() / 1000));
    return this.vault.withSigningKey(this.ws.issuerKeyId, (privateKey) => fn({ certificate, cert, privateKey }));
  }

  private productCode(productId: string): string {
    const p = this.db.prepare('SELECT code, status FROM products WHERE id = ?').get(productId) as { code: string; status: string } | undefined;
    if (!p) throw new Error(`unknown product ${productId}`);
    return p.code;
  }

  // ------------------------------------------------------------ distributors (FR-180/181)

  issueDistributorCertificate(distributorId: string, name: string, distributorPublicKey: Buffer, constraints: IssuerConstraints, validDays: number, actor: string): Buffer {
    const now = Math.floor(Date.now() / 1000);
    if (this.rootOffline) {
      // The root is offline: use a certificate it signed for this distributor key earlier that allows everything the kit needs.
      const rows = this.db
        .prepare(`SELECT certificate, not_after FROM root_certificates WHERE purpose = 'distributor' AND subject = ? AND key_id = ? AND not_after > ? ORDER BY not_after DESC`)
        .all(distributorId, keyId(distributorPublicKey).toString('hex'), now + DAY) as { certificate: Buffer; not_after: number }[];
      for (const r of rows) {
        const c = verifyCertificate(r.certificate, this.trust, 'license', now);
        if (constraintsCover(c.constraints, constraints)) {
          this.audit.append(actor, 'distributor.certificate.use', distributorId, { notAfter: r.not_after });
          return r.certificate;
        }
      }
      fail(DplsErrorCode.KEY_OFFLINE,
        `the root key is offline and no root-signed certificate for distributor ${distributorId} covers this kit (${JSON.stringify(constraints)}): ` +
        `create one with 'dpls cert-request distributor', sign it with 'dpls root-sign' on the offline machine and import it with 'dpls cert-import'`);
    }
    const cert: IssuerCertificate = {
      v: 1, issuerId: `dist:${distributorId}`, name, publicKey: distributorPublicKey, usages: ['license'], notBefore: now, notAfter: now + validDays * DAY, constraints,
    };
    const bytes = this.vault.withSigningKey(this.ws.rootKeyId, (sk, pk) => issueCertificate(cert, sk, pk));
    this.audit.append(actor, 'distributor.certificate.issue', distributorId, { constraints: JSON.stringify(constraints), validDays });
    return bytes;
  }

  // ------------------------------------------------------------ root key ceremony (SRS 11.2)

  get rootKeyId(): string {
    return this.ws.rootKeyId;
  }

  /** True once the root key has been moved to an offline machine. */
  get rootOffline(): boolean {
    return this.vault.isOffline(this.ws.rootKeyId);
  }

  private saveWorkspace(): void {
    const f = path.join(this.dir, 'workspace.json');
    fs.writeFileSync(`${f}.tmp`, JSON.stringify(this.ws, null, 2));
    fs.renameSync(`${f}.tmp`, f);
  }

  /** Step 1: copy the root key into its own key file (own passphrase). The vault still holds it. */
  async exportRootKey(dest: string, passphrase: string, actor: string): Promise<void> {
    if (passphrase.length < 16) throw new Error('use a passphrase of at least 16 characters for the root key file');
    await this.vault.exportKey(this.ws.rootKeyId, dest, passphrase);
    this.audit.append(actor, 'root.export', this.ws.rootKeyId, { file: path.basename(dest) });
  }

  /** Step 2 (after copying the file to the offline machine and its backup media): remove the root key from this vault. */
  async removeRootKey(checkFile: string, passphrase: string, actor: string): Promise<void> {
    await this.vault.removeOffline(this.ws.rootKeyId, checkFile, passphrase);
    this.audit.append(actor, 'root.remove', this.ws.rootKeyId, {});
  }

  /** Brings the root key back into the vault from its key file. */
  async restoreRootKey(keyFile: string, passphrase: string, actor: string): Promise<void> {
    await this.vault.restoreOffline(this.ws.rootKeyId, keyFile, passphrase);
    this.audit.append(actor, 'root.restore', this.ws.rootKeyId, {});
  }

  /** The installed issuer certificate (validity, key) and any rotation waiting for its certificate. */
  issuerCertificateInfo(): { issuerId: string; name: string; keyId: string; notBefore: string; notAfter: string; daysLeft: number; rootOffline: boolean; pendingKeyId: string | null } {
    const c = parseSign1(this.issuerCertificate, 'application/dpls-cert+cbor').payload as unknown as IssuerCertificate;
    return {
      issuerId: c.issuerId, name: c.name, keyId: keyId(c.publicKey).toString('hex'), notBefore: new Date(c.notBefore * 1000).toISOString(),
      notAfter: new Date(c.notAfter * 1000).toISOString(), daysLeft: Math.floor((c.notAfter - Date.now() / 1000) / DAY), rootOffline: this.rootOffline,
      pendingKeyId: this.ws.pendingIssuerKeyId ?? null,
    };
  }

  private createRequest(purpose: CertPurpose, subject: string, cert: IssuerCertificate, actor: string): { request: Buffer; fingerprint: string } {
    const r: CertRequest = { v: 1, type: 'dpls-cert-request', purpose, subject, rootKeyId: this.ws.rootKeyId, cert, createdAt: Math.floor(Date.now() / 1000), requestedBy: actor };
    const request = encodeCertRequest(r);
    decodeCertRequest(request); // the offline machine will apply the same checks
    const fingerprint = requestFingerprint(request);
    // a new request replaces any earlier one for the same subject that has not come back yet
    this.db.prepare(`UPDATE cert_requests SET status = 'cancelled' WHERE status = 'open' AND purpose = ? AND subject = ?`).run(purpose, subject);
    this.db
      .prepare(`INSERT INTO cert_requests VALUES (?, ?, ?, ?, ?, 'open', ?, ?)`)
      .run(fingerprint, purpose, subject, request, encode(cert as any), nowIso(), actor);
    this.audit.append(actor, 'certificate.request', subject, { purpose, fingerprint, notAfter: cert.notAfter });
    return { request, fingerprint };
  }

  /**
   * Renews the issuer certificate, optionally for a new licence-signing key (rotateKey: after a suspected compromise,
   * or by policy). Licences, revocation lists and packages signed earlier stay valid: each carries the certificate it
   * was signed under. With the root in the vault the new certificate is installed at once; with the root offline this
   * returns a request to sign on the offline machine (then cert-import).
   */
  renewIssuerCertificate(o: { rotateKey?: boolean; validDays?: number; actor: string }): { installed: true; info: ReturnType<IssuerStudio['issuerCertificateInfo']> } | { installed: false; request: Buffer; fingerprint: string } {
    const validDays = o.validDays ?? 5 * 365;
    if (!Number.isInteger(validDays) || validDays < 30 || validDays > 3650) throw new Error('validDays must be 30..3650');
    const current = parseSign1(this.issuerCertificate, 'application/dpls-cert+cbor').payload as unknown as IssuerCertificate;
    let keyIdToCertify = this.ws.issuerKeyId;
    if (o.rotateKey) {
      if (!this.ws.pendingIssuerKeyId) {
        this.ws.pendingIssuerKeyId = this.vault.generateSigningKey('license-signing', 'Licence signing key', { replaces: this.ws.issuerKeyId }).id;
        this.saveWorkspace();
        this.audit.append(o.actor, 'issuer.key.generate', this.ws.pendingIssuerKeyId, { replaces: this.ws.issuerKeyId });
      }
      keyIdToCertify = this.ws.pendingIssuerKeyId;
    }
    const now = Math.floor(Date.now() / 1000);
    const cert: IssuerCertificate = {
      v: 1, issuerId: this.ws.issuerId, name: current.name, publicKey: this.vault.publicKey(keyIdToCertify),
      usages: ['license', 'revocation', 'package'], notBefore: now - DAY, notAfter: now + validDays * DAY,
    };
    if (this.rootOffline) return { installed: false, ...this.createRequest('issuer', this.ws.issuerId, cert, o.actor) };
    const bytes = this.vault.withSigningKey(this.ws.rootKeyId, (sk, pk) => issueCertificate(cert, sk, pk));
    this.installCertificate(bytes, null, o.actor);
    return { installed: true, info: this.issuerCertificateInfo() };
  }

  /** A distributor certificate request for a kit with these constraints, for when the root is offline. */
  requestDistributorCertificate(distributorId: string, name: string, distributorPublicKey: Buffer, constraints: IssuerConstraints, validDays: number, actor: string): { request: Buffer; fingerprint: string } {
    if (!Number.isInteger(validDays) || validDays < 1 || validDays > 3650) throw new Error('validDays must be 1..3650');
    const now = Math.floor(Date.now() / 1000);
    const cert: IssuerCertificate = {
      v: 1, issuerId: `dist:${distributorId}`, name, publicKey: distributorPublicKey, usages: ['license'], notBefore: now, notAfter: now + validDays * DAY, constraints,
    };
    return this.createRequest('distributor', distributorId, cert, actor);
  }

  /**
   * Imports a certificate the offline root signed. It must verify against this workspace's root and be exactly the
   * certificate of an open request. An issuer certificate is installed (and a pending key rotation completed); a
   * distributor certificate is kept for the next kit.
   */
  importCertificate(bytes: Buffer, actor: string): { purpose: CertPurpose; subject: string; keyId: string; notAfter: string } {
    const msg = parseSign1(bytes, 'application/dpls-cert+cbor');
    const payload = encode(msg.payload);
    const req = (this.db.prepare(`SELECT * FROM cert_requests WHERE status = 'open'`).all() as { fingerprint: string; purpose: CertPurpose; subject: string; cert_payload: Buffer }[])
      .find((r) => r.cert_payload.equals(payload));
    if (!req) fail(DplsErrorCode.ISSUER_UNTRUSTED, 'this certificate does not match any open certificate request of this workspace');
    const c = verifyCertificate(bytes, this.trust, 'license', Math.floor(Date.now() / 1000));
    if (req.purpose === 'issuer') this.installCertificate(bytes, req.fingerprint, actor);
    else {
      this.db
        .prepare(`INSERT INTO root_certificates VALUES (?, 'distributor', ?, ?, ?, ?, ?, ?, ?, ?)`)
        .run(uuid(), req.subject, keyId(c.publicKey).toString('hex'), bytes, c.notBefore, c.notAfter, req.fingerprint, nowIso(), actor);
      this.audit.append(actor, 'distributor.certificate.import', req.subject, { notAfter: c.notAfter, fingerprint: req.fingerprint });
    }
    this.db.prepare(`UPDATE cert_requests SET status = 'fulfilled' WHERE status = 'open' AND cert_payload = ?`).run(payload);
    return { purpose: req.purpose, subject: req.subject, keyId: keyId(c.publicKey).toString('hex'), notAfter: new Date(c.notAfter * 1000).toISOString() };
  }

  /** Installs a root-signed issuer certificate for the current or the pending licence-signing key. */
  private installCertificate(bytes: Buffer, fingerprint: string | null, actor: string): void {
    const now = Math.floor(Date.now() / 1000);
    const c = verifyCertificate(bytes, this.trust, 'license', now);
    if (c.issuerId !== this.ws.issuerId || c.constraints !== undefined) fail(DplsErrorCode.ISSUER_UNTRUSTED, 'not an issuer certificate for this workspace');
    if (!['license', 'revocation', 'package'].every((u) => c.usages.includes(u as any))) fail(DplsErrorCode.ISSUER_UNTRUSTED, 'issuer certificate lacks a usage');
    const pending = this.ws.pendingIssuerKeyId;
    const rotating = !!pending && this.vault.publicKey(pending).equals(c.publicKey);
    if (!rotating && !this.vault.publicKey(this.ws.issuerKeyId).equals(c.publicKey)) fail(DplsErrorCode.ISSUER_UNTRUSTED, 'the certificate is for a key this workspace does not use');
    const trustDir = path.join(this.dir, 'trust');
    const old = this.issuerCertificate;
    const oldCert = parseSign1(old, 'application/dpls-cert+cbor').payload as unknown as IssuerCertificate;
    fs.mkdirSync(path.join(trustDir, 'history'), { recursive: true });
    fs.writeFileSync(path.join(trustDir, 'history', `issuer-${keyId(oldCert.publicKey).toString('hex')}-${oldCert.notAfter}.cert`), old);
    fs.writeFileSync(path.join(trustDir, 'issuer.cert.tmp'), bytes);
    fs.renameSync(path.join(trustDir, 'issuer.cert.tmp'), path.join(trustDir, 'issuer.cert'));
    this.db
      .prepare(`INSERT INTO root_certificates VALUES (?, 'issuer', ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(uuid(), c.issuerId, keyId(c.publicKey).toString('hex'), bytes, c.notBefore, c.notAfter, fingerprint, nowIso(), actor);
    if (rotating) {
      const previous = this.ws.issuerKeyId;
      this.ws.issuerKeyId = pending as string;
      delete this.ws.pendingIssuerKeyId;
      this.saveWorkspace();
      this.vault.retire(previous);
      this.audit.append(actor, 'issuer.key.rotate', this.ws.issuerKeyId, { previous });
    }
    this.audit.append(actor, 'issuer.certificate.install', c.issuerId, { keyId: keyId(c.publicKey).toString('hex'), notAfter: c.notAfter, sha256: sha256(bytes).toString('hex') });
  }

  // ------------------------------------------------------------ assets (Encryption Studio)

  private assertNewAsset(assetId: string): void {
    if (!/^[A-Za-z0-9._-]{1,100}$/.test(assetId)) throw new Error('asset id may contain only letters, digits, . _ -');
    if (this.db.prepare('SELECT 1 FROM database_assets WHERE id = ?').get(assetId)) throw new Error(`asset ${assetId} already exists (use a new id per version)`);
  }

  private job<T>(kind: 'edb' | 'sqlcipher', productId: string, assetId: string, source: string, actor: string, fn: () => T): T {
    const id = uuid();
    this.db
      .prepare(`INSERT INTO encryption_jobs (id, asset_id, product_id, kind, source, status, started_at, started_by) VALUES (?, ?, ?, ?, ?, 'running', ?, ?)`)
      .run(id, assetId, productId, kind, source, nowIso(), actor);
    try {
      const r = fn();
      this.db.prepare(`UPDATE encryption_jobs SET status='done', finished_at=? WHERE id=?`).run(nowIso(), id);
      return r;
    } catch (e) {
      this.db.prepare(`UPDATE encryption_jobs SET status='failed', error=?, finished_at=? WHERE id=?`).run((e as Error).message, nowIso(), id);
      throw e;
    }
  }

  /** Encrypt any file into an .edb container (FR-042, FR-050..054). */
  encryptAsset(src: string, opts: { assetId: string; productId: string; alg?: AeadAlg; actor: string; dest?: string; onProgress?: (d: number, t: number) => void }): AssetRow {
    this.assertNewAsset(opts.assetId);
    this.productCode(opts.productId);
    const dest = opts.dest ?? path.join(this.dir, 'out', `${opts.assetId}.edb`);
    return this.job('edb', opts.productId, opts.assetId, src, opts.actor, () => {
      const keyIdStr = this.vault.generateDataKey(`DEK for ${opts.assetId}`);
      const dek = this.vault.getDataKey(keyIdStr);
      try {
        const before = fileSha256(src);
        encryptFile(src, dest, dek, { assetId: opts.assetId, keyId: keyIdStr, alg: opts.alg, onProgress: opts.onProgress });
        if (!fileSha256(src).equals(before)) throw new Error('source changed during encryption');
        return this.recordAsset(opts.assetId, opts.productId, keyIdStr, 'edb', dest, before.toString('hex'), opts.alg ?? 'AES-256-GCM', {}, opts.actor);
      } finally {
        wipe(dek);
      }
    });
  }

  /**
   * Protect a SQLite product as a SQLCipher database containing only the
   * selected tables / columns / rows (FR-035, FR-036, FR-041, FR-048).
   * Clients open it directly with the unwrapped DEK; no plaintext copy exists.
   */
  protectSqlite(src: string, opts: { assetId: string; productId: string; selection?: TableSelection[]; actor: string; dest?: string }): AssetRow {
    this.assertNewAsset(opts.assetId);
    this.productCode(opts.productId);
    const dest = opts.dest ?? path.join(this.dir, 'out', `${opts.assetId}.db`);
    return this.job('sqlcipher', opts.productId, opts.assetId, src, opts.actor, () => {
      const info = inspectSqlite(src);
      if (info.integrity[0] !== 'ok') throw new Error(`source database failed integrity check: ${info.integrity.slice(0, 3).join('; ')}`);
      const selection = opts.selection ?? info.tables.map((t) => ({ table: t.name }));
      const keyIdStr = this.vault.generateDataKey(`SQLCipher key for ${opts.assetId}`);
      const dek = this.vault.getDataKey(keyIdStr);
      try {
        const r = extractToSqlcipher(src, dest, dek, selection);
        if (fileSha256(src).toString('hex') !== info.sha256) throw new Error('source changed during protection');
        return this.recordAsset(opts.assetId, opts.productId, keyIdStr, 'sqlcipher', dest, info.sha256, 'SQLCipher4-AES-256', { tables: r.tables, selection }, opts.actor);
      } finally {
        wipe(dek);
      }
    });
  }

  /**
   * Background variant of encryptAsset / protectSqlite: the work runs in a
   * worker thread and the call returns at once with a job id (FR-057/058).
   * On failure or cancellation the unused DEK is revoked and no output remains.
   */
  startProtection(o: {
    format: 'edb' | 'sqlcipher'; src: string; assetId: string; productId: string; alg?: AeadAlg; selection?: TableSelection[]; actor: string;
  }): { jobId: string; done: Promise<AssetRow> } {
    this.assertNewAsset(o.assetId);
    this.productCode(o.productId);
    if (this.db.prepare(`SELECT 1 FROM encryption_jobs WHERE asset_id = ? AND status IN ('queued', 'running')`).get(o.assetId))
      throw new Error(`a job for asset ${o.assetId} is already in progress`);
    if (!fs.existsSync(o.src) || !fs.statSync(o.src).isFile()) throw new Error(`no such file: ${path.basename(o.src)}`);
    const dest = path.join(this.dir, 'out', `${o.assetId}.${o.format === 'edb' ? 'edb' : 'db'}`);
    if (fs.existsSync(dest)) throw new Error(`output exists: ${path.basename(dest)}`);
    const keyIdStr = this.vault.generateDataKey(`${o.format === 'edb' ? 'DEK' : 'SQLCipher key'} for ${o.assetId}`);
    const dek = this.vault.getDataKey(keyIdStr);
    const alg = o.format === 'edb' ? o.alg ?? 'AES-256-GCM' : 'SQLCipher4-AES-256';
    const job = this.jobs.submit(
      { assetId: o.assetId, productId: o.productId, source: o.src, actor: o.actor },
      { kind: o.format, src: o.src, dest, dek, assetId: o.assetId, keyId: keyIdStr, alg: o.format === 'edb' ? o.alg : undefined, selection: o.selection },
      (r) => {
        const w = r as WorkerResult;
        return this.recordAsset(o.assetId, o.productId, keyIdStr, o.format, dest, w.sourceSha256, alg, w.details, o.actor, w.outputSha256);
      },
      (ok) => {
        if (ok) return;
        this.vault.revoke(keyIdStr);
        if (fs.existsSync(dest) && !this.db.prepare('SELECT 1 FROM database_assets WHERE id = ?').get(o.assetId)) fs.unlinkSync(dest);
        this.audit.append(o.actor, 'asset.protect.abort', o.assetId, { keyId: keyIdStr });
      },
    );
    // The manager wipes `dek` once a worker has its own copy (queued jobs still need it).
    return { jobId: job.id, done: job.done as Promise<AssetRow> };
  }

  private recordAsset(id: string, productId: string, keyIdStr: string, format: 'edb' | 'sqlcipher', file: string, srcSha: string, alg: string, details: object, actor: string, outputSha?: string): AssetRow {
    const row: AssetRow = {
      id, product_id: productId, key_id: keyIdStr, format, file, source_sha256: srcSha, output_sha256: outputSha ?? fileSha256(file).toString('hex'),
      alg, details: JSON.stringify(details), created_at: nowIso(), created_by: actor,
    };
    this.db
      .prepare(`INSERT INTO database_assets VALUES (@id, @product_id, @key_id, @format, @file, @source_sha256, @output_sha256, @alg, @details, @created_at, @created_by)`)
      .run(row);
    this.audit.append(actor, 'asset.protect', id, { productId, format, keyId: keyIdStr, sourceSha256: srcSha, outputSha256: row.output_sha256 });
    return row;
  }

  // ------------------------------------------------------------ devices (FR-109..FR-122)

  importActivationRequest(reqBytes: Buffer, actor: string, customerId?: string): { request: ActivationRequest; device: DeviceRow; isNew: boolean; productId: string } {
    const r = verifyActivationRequest(reqBytes);
    const product = this.db.prepare('SELECT id, status FROM products WHERE code = ?').get(r.productId) as { id: string; status: string } | undefined;
    if (!product) throw new Error(`activation request is for unknown product ${r.productId}`);
    const existing = this.db.prepare('SELECT * FROM devices WHERE id = ?').get(r.deviceId) as DeviceRow | undefined;
    if (existing?.status === 'deactivated') fail(DplsErrorCode.DEVICE_UNAUTHORIZED, `device ${r.deviceId} was deactivated`);
    if (existing && existing.kx_public !== r.kxPublic.toString('hex')) fail(DplsErrorCode.REQUEST_INVALID, 'device identity inconsistency (FR-122)');
    this.db.transaction(() => {
      if (!existing)
        this.db
          .prepare(`INSERT INTO devices VALUES (?, ?, ?, ?, ?, ?, 'active', ?)`)
          .run(r.deviceId, r.kxPublic.toString('hex'), r.signPublic.toString('hex'), r.platform, product.id, customerId ?? null, nowIso());
      else if (customerId && !existing.customer_id) this.db.prepare('UPDATE devices SET customer_id = ? WHERE id = ?').run(customerId, r.deviceId);
      this.db
        .prepare(`INSERT INTO activation_requests VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
        .run(uuid(), r.deviceId, r.productId, r.productVersion, r.platform, r.customerRef ?? null, r.createdAt, nowIso(), actor, reqBytes);
    })();
    this.audit.append(actor, 'activation.request.import', r.deviceId, { productId: r.productId, platform: r.platform, customerRef: r.customerRef ?? null, isNew: !existing });
    return { request: r, device: this.db.prepare('SELECT * FROM devices WHERE id = ?').get(r.deviceId) as DeviceRow, isNew: !existing, productId: product.id };
  }

  // ------------------------------------------------------------ licences (Permission Studio)

  issueLicense(o: IssueOptions): { licenseId: string; file: string; bytes: Buffer } {
    const productCode = this.productCode(o.productId);
    const devices = o.deviceIds.map((id) => {
      const d = this.db.prepare('SELECT * FROM devices WHERE id = ?').get(id) as DeviceRow | undefined;
      if (!d) throw new Error(`unknown device ${id}: import its .req first`);
      if (d.status !== 'active') throw new Error(`device ${id} is deactivated`);
      if (d.product_id !== o.productId) throw new Error(`device ${id} was activated for a different product`);
      return { deviceId: d.id, kxPublic: Buffer.from(d.kx_public, 'hex') };
    });
    const assets = o.assetIds.map((id) => {
      const a = this.db.prepare('SELECT * FROM database_assets WHERE id = ?').get(id) as AssetRow | undefined;
      if (!a) throw new Error(`unknown asset ${id}`);
      if (a.product_id !== o.productId) throw new Error(`asset ${id} belongs to another product`);
      return a;
    });
    const now = Math.floor(Date.now() / 1000);
    const notBefore = o.notBefore ?? now - 300;
    const spec: PermissionSpec = {
      customerId: o.customerId, productId: productCode, edition: o.editionCode, licenseType: o.licenseType,
      notBefore, notAfter: o.notAfter !== undefined ? o.notAfter : o.validDays ? notBefore + o.validDays * DAY : null, graceDays: o.graceDays ?? 0,
      devices, maxDevices: o.maxDevices ?? Math.max(1, devices.length), users: o.users ?? [], versions: o.versions ?? {},
      features: o.features ?? [], tables: o.tables ?? {}, datasets: o.datasets ?? [], geo: o.geo ?? [],
      offline: { maxClockSkewHours: 24 }, usageLimit: o.usageLimit, seats: o.seats, supersedes: o.supersedes,
    };
    const dataKeys = assets.map((a) => ({ keyId: a.key_id, assetId: a.id, key: this.vault.getDataKey(a.key_id) }));
    try {
      const { bytes, payload } = this.credentials((c) => issuePermission(spec, dataKeys, c, now));
      for (const d of devices) verifyPermission(bytes, { trust: this.trust, productId: productCode, deviceId: d.deviceId, now }); // BR-015
      const file = path.join(this.dir, 'out', `${payload.licenseId}.perm`);
      fs.writeFileSync(file, bytes);
      this.db.transaction(() => {
        this.db
          .prepare(`INSERT INTO licenses VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)`)
          .run(
            payload.licenseId, o.orderItemId ?? null, o.customerId, o.productId, o.editionId ?? null, o.editionCode, o.licenseType,
            payload.notBefore, payload.notAfter, payload.issuedAt, o.actor, payload.issuerId, o.supersedes ?? null, file, bytes,
          );
        for (const d of o.deviceIds) this.db.prepare('INSERT INTO license_devices VALUES (?, ?)').run(payload.licenseId, d);
        for (const a of o.assetIds) this.db.prepare('INSERT INTO license_assets VALUES (?, ?)').run(payload.licenseId, a);
        if (o.supersedes) this.db.prepare(`UPDATE licenses SET status = 'superseded' WHERE id = ? AND status = 'active'`).run(o.supersedes);
      })();
      this.audit.append(o.actor, 'license.issue', payload.licenseId, {
        orderItemId: o.orderItemId ?? null, customerId: o.customerId, productId: productCode, licenseType: o.licenseType,
        devices: o.deviceIds.join(','), assets: o.assetIds.join(','), notAfter: payload.notAfter, supersedes: o.supersedes ?? null,
      });
      return { licenseId: payload.licenseId, file, bytes };
    } finally {
      for (const k of dataKeys) wipe(k.key);
    }
  }

  license(id: string): LicenseRow & { devices: string[]; assets: string[] } {
    const l = this.db.prepare('SELECT * FROM licenses WHERE id = ?').get(id) as LicenseRow | undefined;
    if (!l) throw new Error(`unknown licence ${id}`);
    delete (l as any).perm;
    return {
      ...l,
      devices: (this.db.prepare('SELECT device_id FROM license_devices WHERE license_id = ?').all(id) as any[]).map((r) => r.device_id),
      assets: (this.db.prepare('SELECT asset_id FROM license_assets WHERE license_id = ?').all(id) as any[]).map((r) => r.asset_id),
    };
  }

  /** FR-105 / BR-009: revoke licences and/or devices; returns a cumulative signed .rev. */
  /**
   * Revokes licences and devices, and (issuerKeyIds: hex key ids, FR-070) withdraws issuer or distributor keys after a
   * compromise: every licence, list and package signed by such a key is refused from then on, so rotate the issuer key
   * first (renewIssuerCertificate with rotateKey) and reissue what customers still need.
   */
  revoke(o: { licenseIds?: string[]; deviceIds?: string[]; issuerKeyIds?: string[]; reason: string; actor: string }): { file: string; bytes: Buffer; seq: number } {
    if (!o.reason) throw new Error('a revocation reason is required');
    const inUse = [this.ws.issuerKeyId, this.ws.pendingIssuerKeyId].filter((x): x is string => !!x).map((id) => keyId(this.vault.publicKey(id)).toString('hex'));
    for (const k of o.issuerKeyIds ?? []) {
      if (!/^[0-9a-f]{32}$/.test(k)) throw new Error(`issuer key ids are 32 hex characters: ${k}`);
      if (inUse.includes(k)) throw new Error('that is the licence-signing key this workspace uses: rotate it first (issuer-renew --rotate-key)');
      if (k === keyId(this.rootPublicKey).toString('hex')) throw new Error('the root key cannot be revoked by a revocation list');
    }
    const seqRow = this.db.prepare('SELECT coalesce(max(seq), 0) AS s FROM revocation_lists').get() as { s: number };
    const seq = seqRow.s + 1;
    const at = nowIso();
    let result!: { file: string; bytes: Buffer; seq: number };
    this.db.transaction(() => {
      for (const id of o.licenseIds ?? []) {
        if (!this.db.prepare('SELECT 1 FROM licenses WHERE id = ?').get(id)) throw new Error(`unknown licence ${id}`);
        this.db.prepare(`UPDATE licenses SET status = 'revoked' WHERE id = ?`).run(id);
        this.db.prepare('INSERT INTO license_revocations VALUES (?, ?, NULL, ?, ?, ?, ?)').run(uuid(), id, o.reason, seq, at, o.actor);
      }
      for (const id of o.deviceIds ?? []) {
        if (!this.db.prepare('SELECT 1 FROM devices WHERE id = ?').get(id)) throw new Error(`unknown device ${id}`);
        this.db.prepare(`UPDATE devices SET status = 'deactivated' WHERE id = ?`).run(id);
        this.db.prepare('INSERT INTO license_revocations VALUES (?, NULL, ?, ?, ?, ?, ?)').run(uuid(), id, o.reason, seq, at, o.actor);
      }
      for (const k of o.issuerKeyIds ?? []) this.db.prepare('INSERT OR IGNORE INTO revoked_issuer_keys VALUES (?, ?, ?, ?, ?)').run(k, o.reason, seq, at, o.actor);
      const issuerKeyIds = (this.db.prepare('SELECT key_id FROM revoked_issuer_keys ORDER BY key_id').all() as { key_id: string }[]).map((r) => r.key_id);
      const licenses = (this.db.prepare(`SELECT id FROM licenses WHERE status = 'revoked' ORDER BY id`).all() as any[]).map((r) => r.id);
      const devices = (this.db.prepare(`SELECT id FROM devices WHERE status = 'deactivated' ORDER BY id`).all() as any[]).map((r) => r.id);
      const bytes = this.credentials((c) => issueRevocationList({ seq, issuedAt: Math.floor(Date.now() / 1000), licenses, devices, issuerKeyIds }, c));
      const file = path.join(this.dir, 'out', `revocations-${String(seq).padStart(6, '0')}.rev`);
      fs.writeFileSync(file, bytes);
      this.db.prepare('INSERT INTO revocation_lists VALUES (?, ?, ?, ?)').run(seq, at, file, bytes);
      result = { file, bytes, seq };
    })();
    this.audit.append(o.actor, 'license.revoke', (o.licenseIds ?? []).join(',') || null, { devices: (o.deviceIds ?? []).join(','), issuerKeys: (o.issuerKeyIds ?? []).join(','), reason: o.reason, seq });
    return result;
  }

  // ------------------------------------------------------------ packages (FR-185..FR-199)

  /**
   * Build a signed .pkg (full) or .upd (update) from protected assets plus
   * optional extra files (documentation etc.). Only encrypted assets and
   * explicitly listed files are included (BR-014: verified before release).
   */
  buildProductPackage(o: {
    productId: string; kind: 'full' | 'update'; version: string; previousVersion?: string; minSdkVersion?: string; allowRollback?: boolean;
    assetIds: string[]; extraFiles?: { path: string; name: string; role: 'document' | 'resource' | 'model' | 'map' }[]; removed?: string[]; notes?: string; actor: string;
  }): { packageId: string; file: string; sha256: string; size: number } {
    const productCode = this.productCode(o.productId);
    const files: BuildInput['files'] = o.assetIds.map((id) => {
      const a = this.db.prepare('SELECT * FROM database_assets WHERE id = ?').get(id) as AssetRow | undefined;
      if (!a || a.product_id !== o.productId) throw new Error(`unknown asset ${id} for this product`);
      if (fileSha256(a.file).toString('hex') !== a.output_sha256) throw new Error(`asset ${id} changed on disk since it was protected`);
      return { path: a.file, name: `data/${path.basename(a.file)}`, role: 'database' as const, assetId: a.id };
    });
    for (const f of o.extraFiles ?? []) files.push(f);
    const ext = o.kind === 'full' ? 'pkg' : 'upd';
    const file = path.join(this.dir, 'out', `${productCode}-${o.version}.${ext}`);
    if (fs.existsSync(file)) throw new Error(`package already exists: ${path.basename(file)}`);
    const certificate = this.issuerCertificate;
    const cert = verifyCertificate(certificate, this.trust, 'package', Math.floor(Date.now() / 1000));
    const r = this.vault.withSigningKey(this.ws.issuerKeyId, (privateKey) =>
      buildPackage(
        { kind: o.kind, productId: productCode, version: o.version, previousVersion: o.previousVersion, minSdkVersion: o.minSdkVersion, allowRollback: o.allowRollback, files, removed: o.removed, notes: o.notes },
        file, { certificate, cert, privateKey },
      ),
    );
    const manifestBytes = (() => {
      const fd = fs.openSync(file, 'r');
      try {
        const head = Buffer.alloc(12);
        fs.readSync(fd, head, 0, 12, 0);
        const m = Buffer.alloc(head.readUInt32BE(8));
        fs.readSync(fd, m, 0, m.length, 12);
        return m;
      } finally {
        fs.closeSync(fd);
      }
    })();
    this.db.transaction(() => {
      this.db
        .prepare('INSERT INTO encrypted_packages VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
        .run(r.manifest.packageId, o.productId, o.kind, o.version, o.previousVersion ?? null, file, r.sha256, r.size, manifestBytes, nowIso(), o.actor);
      for (const f of r.manifest.files)
        this.db.prepare('INSERT INTO package_resources VALUES (?, ?, ?, ?, ?, ?)').run(r.manifest.packageId, f.name, f.role, f.assetId ?? null, f.size, f.sha256.toString('hex'));
    })();
    this.audit.append(o.actor, 'package.build', r.manifest.packageId, { product: productCode, kind: o.kind, version: o.version, files: r.manifest.files.length, sha256: r.sha256 });
    return { packageId: r.manifest.packageId, file, sha256: r.sha256, size: r.size };
  }

  // ------------------------------------------------------------ distributor kits (FR-180/181)

  /**
   * Certify a distributor key and give it what it needs to sell offline: the
   * editions, quotas and the product DEKs wrapped to its own X25519 key.
   */
  buildDistributorKit(o: {
    distributorId: string; name: string; signPublic: Buffer; kxPublic: Buffer; territories: string[];
    editions: (KitEdition & { productId: string })[]; quotas: KitQuota[]; validDays: number; actor: string;
  }): { kit: Buffer; certificate: Buffer; notAfter: number } {
    const constraints = kitConstraints(o.editions);
    const products = constraints.products as string[];
    const certificate = this.issueDistributorCertificate(o.distributorId, o.name, o.signPublic, constraints, o.validDays, o.actor);
    const productIds = Array.from(new Set(o.editions.map((e) => e.productId)));
    const assets = productIds.flatMap((pid) => this.db.prepare('SELECT * FROM database_assets WHERE product_id = ?').all(pid) as AssetRow[]);
    const keys = assets.map((a) => {
      const key = this.vault.getDataKey(a.key_id);
      try {
        return wrapKitKey(o.distributorId, o.kxPublic, { productCode: this.productCode(a.product_id), assetId: a.id, keyId: a.key_id, key });
      } finally {
        wipe(key);
      }
    });
    const kit: DistributorKit = {
      v: 1, kitId: uuid(), distributorId: o.distributorId, issuerId: this.ws.issuerId, issuedAt: Math.floor(Date.now() / 1000), certificate,
      territories: o.territories, editions: o.editions.map(({ productId, ...e }) => e), quotas: o.quotas, keys,
    };
    const bytes = this.credentials((c) => signKit(kit, c));
    this.audit.append(o.actor, 'distributor.kit.issue', o.distributorId, { kitId: kit.kitId, products: products.join(','), assets: assets.map((a) => a.id).join(','), validDays: o.validDays });
    const certNotAfter = (parseSign1(certificate, 'application/dpls-cert+cbor').payload as unknown as IssuerCertificate).notAfter;
    return { kit: bytes, certificate, notAfter: Math.min(Math.floor(Date.now() / 1000) + o.validDays * DAY, certNotAfter) };
  }

  /** Record a licence that a distributor issued offline (verified by the caller). */
  recordExternalLicense(o: {
    licenseId: string; perm: Buffer; customerId: string; productId: string; editionId: string | null; editionCode: string; licenseType: string;
    notBefore: number; notAfter: number | null; issuedAt: number; issuerId: string; devices: { deviceId: string; kxPublic: Buffer }[]; assetIds: string[]; actor: string;
  }): void {
    const file = path.join(this.dir, 'out', `${o.licenseId}.perm`);
    fs.writeFileSync(file, o.perm);
    for (const d of o.devices)
      this.db
        .prepare(`INSERT OR IGNORE INTO devices VALUES (?, ?, '', 'distributor', ?, ?, 'active', ?)`)
        .run(d.deviceId, d.kxPublic.toString('hex'), o.productId, o.customerId, nowIso());
    this.db
      .prepare(`INSERT INTO licenses VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'active', ?, ?)`)
      .run(o.licenseId, o.customerId, o.productId, o.editionId, o.editionCode, o.licenseType, o.notBefore, o.notAfter, o.issuedAt, o.actor, o.issuerId, file, o.perm);
    for (const d of o.devices) this.db.prepare('INSERT OR IGNORE INTO license_devices VALUES (?, ?)').run(o.licenseId, d.deviceId);
    for (const a of o.assetIds)
      if (this.db.prepare('SELECT 1 FROM database_assets WHERE id = ?').get(a)) this.db.prepare('INSERT OR IGNORE INTO license_assets VALUES (?, ?)').run(o.licenseId, a);
  }

  get trustStore() {
    return this.trust;
  }

  latestRevocationList(): Buffer | null {
    const r = this.db.prepare('SELECT rev FROM revocation_lists ORDER BY seq DESC LIMIT 1').get() as { rev: Buffer } | undefined;
    return r ? r.rev : null;
  }

  auditCheckpoint(actor: string): Buffer {
    this.audit.append(actor, 'audit.checkpoint', null, {});
    const cp = this.vault.withSigningKey(this.ws.auditKeyId, (sk, pk) => this.audit.checkpoint(sk, pk));
    fs.writeFileSync(path.join(this.dir, 'out', `audit-checkpoint-${Date.now()}.audit`), cp);
    return cp;
  }

  /** Full workspace backup (.dplsbak): vault under the recovery passphrase, DB snapshot, audit log, trust files. */
  async backupWorkspace(dest: string, recoveryPassphrase: string, actor: string, opts: { includeOutputs?: boolean; kdf?: KdfParams } = {}): Promise<BackupHeader> {
    const header = await createWorkspaceBackup(dest, {
      dir: this.dir, issuerId: this.ws.issuerId, vault: this.vault, dbKeyId: this.ws.dbKeyId, recoveryPassphrase,
      includeOutputs: opts.includeOutputs, kdf: opts.kdf,
      checkpoint: () => {
        const r = this.db.pragma('wal_checkpoint(TRUNCATE)') as { busy: number }[];
        if (r[0] && r[0].busy) throw new Error('the database is busy; try the backup again');
      },
    });
    this.audit.append(actor, 'workspace.backup', path.basename(dest), { files: header.files.length, outputs: !!opts.includeOutputs });
    return header;
  }

  /** Encrypted vault backup under a separate recovery passphrase (FR-071, BRK-006). */
  async backupVault(dest: string, recoveryPassphrase: string, actor: string, kdf?: KdfParams): Promise<void> {
    await this.vault.exportBackup(dest, recoveryPassphrase, kdf);
    this.audit.append(actor, 'key.backup', null, { dest });
  }

  listKeys() {
    return this.vault.list();
  }

  static kid(pub: Buffer): string {
    return keyId(pub).toString('hex');
  }
}
