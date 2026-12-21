/**
 * Background protection jobs: a small queue that runs at most `concurrency`
 * worker threads, records progress in encryption_jobs, and supports
 * cancellation. Jobs still marked queued or running when the server starts
 * were interrupted by a shutdown and are marked failed.
 */
import * as path from 'path';
import { Worker } from 'worker_threads';
import { Db, nowIso, uuid } from '../mgmt/db';
import { WorkerTask } from './worker';

export type JobStatus = 'queued' | 'running' | 'done' | 'failed' | 'cancelled';

export interface JobRow {
  id: string;
  asset_id: string | null;
  product_id: string | null;
  kind: string;
  source: string;
  status: JobStatus;
  progress_done: number;
  progress_total: number;
  error: string | null;
  started_at: string;
  finished_at: string | null;
  started_by: string;
}

interface Pending {
  id: string;
  task: Omit<WorkerTask, 'cancel'>;
  cancel: SharedArrayBuffer;
  finish: (r: unknown) => unknown; // runs on the main thread after the worker succeeds
  cleanup: (ok: boolean) => void;
  resolve: (v: unknown) => void;
  reject: (e: Error) => void;
}

export class JobManager {
  private queue: Pending[] = [];
  private running = new Map<string, { p: Pending; worker: Worker }>();

  constructor(private readonly db: Db, private readonly concurrency = 1) {
    db.prepare(`UPDATE encryption_jobs SET status = 'failed', error = 'interrupted by a server restart', finished_at = ? WHERE status IN ('queued', 'running')`).run(nowIso());
  }

  /** Queue a task; the promise settles when the job ends. Returns the job id synchronously. */
  submit(
    meta: { assetId: string; productId: string; source: string; actor: string },
    task: Omit<WorkerTask, 'cancel'>,
    finish: (r: unknown) => unknown,
    cleanup: (ok: boolean) => void,
  ): { id: string; done: Promise<unknown> } {
    const id = uuid();
    this.db
      .prepare(`INSERT INTO encryption_jobs (id, asset_id, product_id, kind, source, status, started_at, started_by) VALUES (?, ?, ?, ?, ?, 'queued', ?, ?)`)
      .run(id, meta.assetId, meta.productId, task.kind, meta.source, nowIso(), meta.actor);
    let resolve!: (v: unknown) => void;
    let reject!: (e: Error) => void;
    const done = new Promise<unknown>((res, rej) => {
      resolve = res;
      reject = rej;
    });
    done.catch(() => undefined); // callers that only poll must not trigger unhandled rejections
    this.queue.push({ id, task, cancel: new SharedArrayBuffer(4), finish, cleanup, resolve, reject });
    this.pump();
    return { id, done };
  }

  get(id: string): JobRow | undefined {
    return this.db.prepare('SELECT * FROM encryption_jobs WHERE id = ?').get(id) as JobRow | undefined;
  }

  list(limit = 100): JobRow[] {
    return this.db.prepare('SELECT * FROM encryption_jobs ORDER BY started_at DESC LIMIT ?').all(limit) as JobRow[];
  }

  /** Request cancellation. Queued jobs stop at once; running ones at their next progress check. */
  cancel(id: string): boolean {
    const qi = this.queue.findIndex((p) => p.id === id);
    if (qi >= 0) {
      const [p] = this.queue.splice(qi, 1);
      this.end(p, 'cancelled', 'cancelled before it started');
      return true;
    }
    const r = this.running.get(id);
    if (!r) return false;
    Atomics.store(new Int32Array(r.p.cancel), 0, 1);
    return true;
  }

  /** Stop all workers (server shutdown). */
  async close(): Promise<void> {
    for (const p of this.queue.splice(0)) this.end(p, 'cancelled', 'server shutting down');
    await Promise.all(
      [...this.running.values()].map(async ({ p, worker }) => {
        Atomics.store(new Int32Array(p.cancel), 0, 1);
        await new Promise((r) => {
          const t = setTimeout(() => worker.terminate().then(r, r), 5000);
          worker.once('exit', () => {
            clearTimeout(t);
            r(undefined);
          });
        });
      }),
    );
  }

  get active(): number {
    return this.running.size + this.queue.length;
  }

  private end(p: Pending, status: JobStatus, error: string | null): void {
    this.db.prepare('UPDATE encryption_jobs SET status = ?, error = ?, finished_at = ? WHERE id = ?').run(status, error, nowIso(), p.id);
    try {
      p.cleanup(status === 'done');
    } catch {
      /* best effort */
    }
    if (status === 'done') return;
    p.reject(new Error(status === 'cancelled' ? 'job cancelled' : error ?? 'job failed'));
  }

  private pump(): void {
    while (this.running.size < this.concurrency && this.queue.length > 0) {
      const p = this.queue.shift() as Pending;
      this.db.prepare(`UPDATE encryption_jobs SET status = 'running' WHERE id = ?`).run(p.id);
      const worker = new Worker(path.join(__dirname, 'worker.js'), {
        workerData: { dplsJob: true, task: { ...p.task, cancel: p.cancel } },
      });
      // The DEK was copied into the worker; wipe the parent's copy now.
      p.task.dek.fill(0);
      this.running.set(p.id, { p, worker });
      let settled = false;
      const finish = (fn: () => void) => {
        if (settled) return;
        settled = true;
        this.running.delete(p.id);
        fn();
        this.pump();
      };
      worker.on('message', (m: any) => {
        if (m.type === 'progress') this.db.prepare('UPDATE encryption_jobs SET progress_done = ?, progress_total = ? WHERE id = ?').run(m.done, m.total, p.id);
        else if (m.type === 'done')
          finish(() => {
            try {
              const out = p.finish(m.result);
              this.db.prepare(`UPDATE encryption_jobs SET status = 'done', finished_at = ?, progress_done = progress_total WHERE id = ?`).run(nowIso(), p.id);
              try {
                p.cleanup(true);
              } catch {
                /* best effort */
              }
              p.resolve(out);
            } catch (e) {
              this.end(p, 'failed', (e as Error).message);
            }
          });
        else if (m.type === 'error') finish(() => this.end(p, m.message === 'cancelled' ? 'cancelled' : 'failed', m.message));
      });
      worker.on('error', (e) => finish(() => this.end(p, 'failed', e.message)));
      worker.on('exit', (code) => finish(() => this.end(p, 'failed', `worker exited (${code})`)));
    }
  }
}
