/**
 * Tamper-evident audit log (FR-241..FR-252, SRS §20.5).
 *
 * Append-only JSON Lines. Each record carries `prev` (hash of the previous
 * record) and `hash` = SHA-256(deterministic CBOR of the record without
 * `hash`). Editing, deleting or reordering any record breaks the chain.
 * Truncating the tail is caught by signed checkpoints (FR-251): an
 * audit-signing key periodically signs {seq, hash}; keep checkpoints on
 * separate media.
 *
 * Secrets are scrubbed before writing (FR-252).
 */
import * as fs from 'fs';
import { CborValue, encode } from './cbor';
import { parseSign1, sign1, verifySign1 } from './cose';
import { DplsErrorCode, fail } from './errors';
import { sha256 } from './primitives';
import { keyId } from './trust';

export interface AuditRecord {
  seq: number;
  ts: string; // ISO-8601 UTC
  actor: string;
  action: string; // e.g. "license.issue", "key.rotate", "auth.login.failed"
  target: string | null;
  details: { [k: string]: string | number | boolean | null };
  prev: string;
  hash: string;
}

const GENESIS = '0'.repeat(64);
const SECRET_KEY_RE = /(pass(word|phrase)?|secret|private|priv|token|dek|kek|^key$|seed)/i;

export function scrub(details: { [k: string]: unknown }): AuditRecord['details'] {
  const out: AuditRecord['details'] = {};
  for (const [k, v] of Object.entries(details)) {
    if (SECRET_KEY_RE.test(k)) out[k] = '[REDACTED]';
    else if (typeof v === 'number' && !Number.isSafeInteger(v)) out[k] = String(v);
    else if (v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') out[k] = typeof v === 'string' && v.length > 2000 ? v.slice(0, 2000) + '…' : v;
    else if (Buffer.isBuffer(v)) out[k] = `<${v.length} bytes>`;
    else out[k] = JSON.stringify(v)?.slice(0, 2000) ?? null;
  }
  return out;
}

function recordHash(r: Omit<AuditRecord, 'hash'>): string {
  return sha256(encode(r as unknown as CborValue)).toString('hex');
}

export class AuditLog {
  private seq = -1;
  private head = GENESIS;

  constructor(private readonly file: string) {
    if (fs.existsSync(file)) {
      const r = AuditLog.verifyFile(file);
      this.seq = r.lastSeq;
      this.head = r.head;
    }
  }

  append(actor: string, action: string, target: string | null = null, details: { [k: string]: unknown } = {}): AuditRecord {
    const base = { seq: this.seq + 1, ts: new Date().toISOString(), actor, action, target, details: scrub(details), prev: this.head };
    const rec: AuditRecord = { ...base, hash: recordHash(base) };
    fs.appendFileSync(this.file, JSON.stringify(rec) + '\n', { mode: 0o600 });
    this.seq = rec.seq;
    this.head = rec.hash;
    return rec;
  }

  /** FR-251: signed checkpoint of the current head. */
  checkpoint(signingKey: Buffer, signingPublic: Buffer): Buffer {
    return sign1('application/dpls-audit-checkpoint+cbor', { seq: this.seq, hash: this.head, at: new Date().toISOString() }, keyId(signingPublic), signingKey);
  }

  static verifyFile(file: string): { lastSeq: number; head: string; records: AuditRecord[] } {
    const lines = fs.readFileSync(file, 'utf8').split('\n').filter((l) => l.length > 0);
    let prev = GENESIS;
    const records: AuditRecord[] = [];
    lines.forEach((line, i) => {
      let r: AuditRecord;
      try {
        r = JSON.parse(line);
      } catch {
        fail(DplsErrorCode.AUDIT_CHAIN_BROKEN, `line ${i + 1} is not valid JSON`);
      }
      const { hash, ...rest } = r;
      if (r.seq !== i) fail(DplsErrorCode.AUDIT_CHAIN_BROKEN, `record ${i}: sequence ${r.seq}`);
      if (r.prev !== prev) fail(DplsErrorCode.AUDIT_CHAIN_BROKEN, `record ${i}: chain link broken`);
      if (recordHash(rest) !== hash) fail(DplsErrorCode.AUDIT_CHAIN_BROKEN, `record ${i}: contents modified`);
      prev = hash;
      records.push(r);
    });
    return { lastSeq: records.length - 1, head: prev, records };
  }

  /** Verify the chain and that it still contains the signed checkpoint (detects truncation). */
  static verifyAgainstCheckpoint(file: string, checkpoint: Buffer, auditPublicKey: Buffer): void {
    const { records } = AuditLog.verifyFile(file);
    const msg = parseSign1(checkpoint, 'application/dpls-audit-checkpoint+cbor');
    verifySign1(msg, auditPublicKey);
    const cp = msg.payload as any;
    const at = records[cp.seq];
    if (!at || at.hash !== cp.hash) fail(DplsErrorCode.AUDIT_CHAIN_BROKEN, `log no longer contains checkpoint seq ${cp.seq}`);
  }

  search(pred: (r: AuditRecord) => boolean): AuditRecord[] {
    return AuditLog.verifyFile(this.file).records.filter(pred);
  }
}
