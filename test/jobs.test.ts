/** Background protection jobs in worker threads: progress, cancellation, cleanup (FR-057/058). */
import * as assert from 'assert';
import * as fs from 'fs';
import * as path from 'path';
import Database = require('better-sqlite3-multiple-ciphers');
import { randomBytes } from '../src/core/primitives';
import { openEncryptedDb } from '../src/mgmt/db';
import { test } from './harness';
import { makeApp } from './mgmt.test';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

test('Jobs: worker-thread encryption with progress; queued and running jobs cancel cleanly', async () => {
  const env = await makeApp();
  const studio = env.app.studio;
  try {
    const big = path.join(env.dir, 'big.bin');
    const fd = fs.openSync(big, 'w');
    for (let i = 0; i < 48; i++) fs.writeSync(fd, randomBytes(1024 * 1024));
    fs.closeSync(fd);

    // 1. A full job completes; the main thread keeps running timers meanwhile.
    let maxLag = 0;
    let ticking = true;
    const tick = async () => {
      while (ticking) {
        const t = Date.now();
        await sleep(20);
        maxLag = Math.max(maxLag, Date.now() - t - 20);
      }
    };
    const ticker = tick();
    const started = Date.now();
    const a = studio.startProtection({ format: 'edb', src: big, assetId: 'big-1', productId: env.productId, actor: 'dbeng' });
    assert.strictEqual(studio.jobs.get(a.jobId)!.status, 'running');
    const asset = await a.done;
    ticking = false;
    await ticker;
    const job = studio.jobs.get(a.jobId)!;
    assert.strictEqual(job.status, 'done');
    assert.strictEqual(job.progress_total, 48 * 1024 * 1024);
    assert.strictEqual(job.progress_done, job.progress_total);
    assert.ok(fs.existsSync(asset.file));
    // Synchronous encryption would stall the loop for (nearly) the whole job; allow short stalls from GC
    // or a busy machine, but never one longer than half the job.
    const elapsed = Date.now() - started;
    if (elapsed > 600) assert.ok(maxLag < Math.max(400, elapsed / 2), `event loop blocked for ${maxLag} ms of a ${elapsed} ms job`);

    // 2. Cancel a running job and a queued one behind it. The running one gets a larger file and is cancelled as soon
    // as it reports progress, so a fast machine cannot finish it first.
    const bigger = path.join(env.dir, 'bigger.bin');
    const fd2 = fs.openSync(bigger, 'w');
    for (let i = 0; i < 160; i++) fs.writeSync(fd2, randomBytes(1024 * 1024));
    fs.closeSync(fd2);
    const b = studio.startProtection({ format: 'edb', src: bigger, assetId: 'big-2', productId: env.productId, actor: 'dbeng' });
    const c = studio.startProtection({ format: 'edb', src: big, assetId: 'big-3', productId: env.productId, actor: 'dbeng' });
    assert.strictEqual(studio.jobs.get(c.jobId)!.status, 'queued');
    assert.throws(() => studio.startProtection({ format: 'edb', src: big, assetId: 'big-2', productId: env.productId, actor: 'dbeng' }), /already in progress/);
    for (let i = 0; i < 5000 && studio.jobs.get(b.jobId)!.progress_done === 0; i++) await sleep(1);
    assert.ok(studio.jobs.cancel(c.jobId));
    assert.ok(studio.jobs.cancel(b.jobId));
    await assert.rejects(b.done, /cancelled/);
    await assert.rejects(c.done, /cancelled/);
    assert.strictEqual(studio.jobs.get(b.jobId)!.status, 'cancelled');
    assert.strictEqual(studio.jobs.get(c.jobId)!.status, 'cancelled');
    const out = fs.readdirSync(path.join(studio.dir, 'out'));
    assert.ok(!out.some((n) => n.includes('big-2') || n.includes('big-3') || n.endsWith('.partial')), out.join(','));
    assert.ok(!studio.db.prepare(`SELECT 1 FROM database_assets WHERE id IN ('big-2','big-3')`).get());
    const keys = (studio as any).vault.list().filter((k: any) => /big-2|big-3/.test(k.label));
    assert.deepStrictEqual(keys.map((k: any) => k.status), ['revoked', 'revoked'], 'unused DEKs are revoked');
    assert.strictEqual(studio.jobs.cancel(a.jobId), false, 'finished jobs cannot be cancelled');

    // 3. SQLCipher extraction in a worker, with a row filter.
    const src = path.join(env.dir, 'crops.sqlite');
    const db = new Database(src);
    db.exec('CREATE TABLE crops (id INTEGER PRIMARY KEY, name TEXT, country TEXT)');
    const ins = db.prepare('INSERT INTO crops (name, country) VALUES (?, ?)');
    db.transaction(() => {
      for (let i = 0; i < 5000; i++) ins.run(`crop ${i}`, i % 2 ? 'KE' : 'TZ');
    })();
    db.close();
    const s = await studio.startProtection({ format: 'sqlcipher', src, assetId: 'crops-ke', productId: env.productId, selection: [{ table: 'crops', where: "country = 'KE'" }], actor: 'dbeng' }).done;
    const key = (studio as any).vault.getDataKey(s.key_id);
    const enc = openEncryptedDb(s.file, key, { readonly: true });
    assert.strictEqual((enc.prepare('SELECT count(*) AS n FROM crops').get() as any).n, 2500);
    enc.close();
    await assert.rejects(studio.startProtection({ format: 'sqlcipher', src: big, assetId: 'not-a-db', productId: env.productId, actor: 'dbeng' }).done, /not a plaintext SQLite/);
  } finally {
    await env.app.closeAsync();
  }
});

test('Jobs: work left running by a crash is marked failed when the studio reopens', async () => {
  const env = await makeApp();
  const db = env.app.studio.db;
  db.prepare(`INSERT INTO encryption_jobs (id, asset_id, kind, source, status, started_at, started_by) VALUES ('j1', 'x', 'edb', 's', 'running', '2026-01-01', 'op')`).run();
  const { JobManager } = require('../src/jobs/manager');
  const m = new JobManager(db);
  assert.strictEqual(m.get('j1').status, 'failed');
  assert.ok(/restart/.test(m.get('j1').error));
  await env.app.closeAsync();
});
