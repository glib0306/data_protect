/**
 * Worker thread for long protection jobs (FR-057/058, NFR-006/007): the API's
 * event loop stays responsive while large assets are encrypted.
 *
 * Messages to the parent: {type:'progress', done, total} | {type:'done', result} | {type:'error', message}.
 * Cancellation is cooperative: the parent sets cancel[0] = 1 in a shared
 * buffer; the next progress callback throws, and the normal error paths
 * delete partial output, so nothing half-written is ever left behind.
 */
import { parentPort, workerData } from 'worker_threads';
import { encryptFile, fileSha256 } from '../core/edb';
import { wipe } from '../core/primitives';
import { extractToSqlcipher, inspectSqlite, TableSelection } from '../data/sqlite-tools';

export interface WorkerResult {
  sourceSha256: string;
  outputSha256: string;
  details: object;
}

export interface WorkerTask {
  kind: 'edb' | 'sqlcipher';
  src: string;
  dest: string;
  dek: Uint8Array;
  assetId: string;
  keyId: string;
  alg?: 'AES-256-GCM' | 'ChaCha20-Poly1305';
  selection?: TableSelection[];
  cancel: SharedArrayBuffer;
}

export class CancelledError extends Error {
  constructor() {
    super('cancelled');
  }
}

if (parentPort && workerData && workerData.dplsJob) {
  const t = workerData.task as WorkerTask;
  const flag = new Int32Array(t.cancel);
  const dek = Buffer.from(t.dek);
  let last = 0;
  const progress = (done: number, total: number) => {
    if (Atomics.load(flag, 0) === 1) throw new CancelledError();
    const now = Date.now();
    if (now - last > 200 || done === total) {
      last = now;
      parentPort!.postMessage({ type: 'progress', done, total });
    }
  };
  try {
    let result: WorkerResult;
    if (t.kind === 'edb') {
      const h = encryptFile(t.src, t.dest, dek, { assetId: t.assetId, keyId: t.keyId, alg: t.alg, chunkSize: 1024 * 1024, onProgress: progress });
      if (!fileSha256(t.src).equals(h.ptSha256)) throw new Error('source changed during encryption');
      result = { sourceSha256: h.ptSha256.toString('hex'), outputSha256: fileSha256(t.dest).toString('hex'), details: { size: h.size } };
    } else {
      const info = inspectSqlite(t.src);
      if (info.integrity[0] !== 'ok') throw new Error(`source database failed integrity check: ${info.integrity.slice(0, 3).join('; ')}`);
      const selection = t.selection && t.selection.length ? t.selection : info.tables.map((x) => ({ table: x.name }));
      const r = extractToSqlcipher(t.src, t.dest, dek, selection, progress);
      if (fileSha256(t.src).toString('hex') !== info.sha256) throw new Error('source changed during protection');
      result = { sourceSha256: info.sha256, outputSha256: fileSha256(t.dest).toString('hex'), details: { tables: r.tables, selection } };
    }
    parentPort.postMessage({ type: 'done', result });
  } catch (e) {
    parentPort.postMessage({ type: 'error', message: e instanceof CancelledError ? 'cancelled' : (e as Error).message });
  } finally {
    wipe(dek);
  }
}
