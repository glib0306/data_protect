/** Full workspace backups: round trip, tamper detection, restore rules and the scheduler. */
import * as assert from 'assert';
import * as fs from 'fs';
import * as path from 'path';
import { DplsApp } from '../src/app';
import { AuditLog } from '../src/core/audit';
import { restoreWorkspaceBackup, verifyWorkspaceBackup } from '../src/issuer/backup';
import { setSetting } from '../src/mgmt/db';
import { BackupScheduler } from '../src/server/schedule';
import { rejectsCode, test, tmpdir } from './harness';

const FAST_KDF = { m: 1024, t: 1, p: 1 };
const PASS = 'issuer passphrase 1';
const RECOVERY = 'recovery passphrase, kept offline';

async function makeApp() {
  const dir = tmpdir();
  const app = await DplsApp.create(path.join(dir, 'ws'), PASS, {
    issuerId: 'acme', issuerName: 'ACME Data', adminUsername: 'admin', adminPassword: 'admin password 123', kdf: FAST_KDF,
  });
  const productId = app.catalog.createProduct({ code: 'crops', name: 'Crop database' }, 'pm');
  const src = path.join(dir, 'crops.bin');
  fs.writeFileSync(src, Buffer.alloc(5000, 7));
  app.studio.encryptAsset(src, { assetId: 'crops-1', productId, actor: 'dbeng' });
  return { dir, app, productId };
}

test('Backup: workspace backup verifies, restores under a new passphrase, and keeps every record', async () => {
  const { dir, app, productId } = await makeApp();
  const bak = path.join(dir, 'full.dplsbak');
  try {
    const h = await app.studio.backupWorkspace(bak, RECOVERY, 'admin', { includeOutputs: true, kdf: FAST_KDF });
    assert.ok(h.files.some((f) => f.name === 'out/crops-1.edb'));
    // Changes after the backup are not in it.
    app.catalog.createProduct({ code: 'later', name: 'Added after the backup' }, 'pm');
    const raw = fs.readFileSync(bak);
    assert.ok(!raw.includes(Buffer.from('Crop database')), 'database content stays encrypted inside the backup');

    const v = await verifyWorkspaceBackup(bak, RECOVERY);
    assert.strictEqual(v.issuerId, 'acme');
    assert.ok(v.auditRecords >= 3);

    const target = path.join(dir, 'restored');
    await restoreWorkspaceBackup(bak, RECOVERY, target, 'new day-to-day passphrase', FAST_KDF);
    assert.ok(!fs.existsSync(path.join(target, 'vault.backup')));
    assert.ok(fs.existsSync(path.join(target, 'out', 'crops-1.edb')));
    await rejectsCode(DplsApp.open(target, PASS), '');
    const restored = await DplsApp.open(target, 'new day-to-day passphrase');
    try {
      assert.deepStrictEqual(restored.catalog.listProducts().map((p: any) => p.code), ['crops']);
      assert.strictEqual(restored.catalog.product(productId).name, 'Crop database');
      assert.ok(restored.studio.rootPublicKey.equals(app.studio.rootPublicKey));
      assert.ok(restored.studio.listKeys().length >= 4);
      AuditLog.verifyFile(path.join(target, 'audit.log'));
    } finally {
      restored.close();
    }
    // The backup itself is in the live workspace's audit trail.
    assert.ok(app.studio.audit.search((r) => r.action === 'workspace.backup').length === 1);
  } finally {
    await app.closeAsync();
  }
});

test('Backup: tampering, truncation, a wrong passphrase and a non-empty target are refused', async () => {
  const { dir, app } = await makeApp();
  const bak = path.join(dir, 'b.dplsbak');
  try {
    await app.studio.backupWorkspace(bak, RECOVERY, 'admin', { kdf: FAST_KDF });
    await assert.rejects(verifyWorkspaceBackup(bak, 'wrong recovery passphrase!!'), /wrong recovery passphrase/);
    await assert.rejects(app.studio.backupWorkspace(path.join(dir, 'short.dplsbak'), 'short', 'admin'), /at least 16/);

    const good = fs.readFileSync(bak);
    const flip = (at: number) => {
      const b = Buffer.from(good);
      b[at] ^= 0x20;
      fs.writeFileSync(bak, b);
    };
    // A byte in the audit log body (it is the last member, just before the MAC).
    flip(good.length - 32 - 10);
    await assert.rejects(verifyWorkspaceBackup(bak, RECOVERY), /altered|damaged/);
    flip(good.length - 1); // the MAC itself
    await assert.rejects(verifyWorkspaceBackup(bak, RECOVERY), /altered|damaged/);
    flip(3); // magic
    await assert.rejects(verifyWorkspaceBackup(bak, RECOVERY), /not a DPLS workspace backup/);
    fs.writeFileSync(bak, good.subarray(0, good.length - 100));
    await assert.rejects(verifyWorkspaceBackup(bak, RECOVERY), /truncated|damaged/);

    fs.writeFileSync(bak, good);
    const target = path.join(dir, 'busy');
    fs.mkdirSync(target);
    fs.writeFileSync(path.join(target, 'keep.txt'), 'x');
    await assert.rejects(restoreWorkspaceBackup(bak, RECOVERY, target, 'new day-to-day passphrase'), /not empty/);
    assert.deepStrictEqual(fs.readdirSync(target), ['keep.txt']);
    // A failed restore leaves nothing behind.
    flip(good.length - 32 - 10);
    await assert.rejects(restoreWorkspaceBackup(bak, RECOVERY, path.join(dir, 'fresh'), 'new day-to-day passphrase'));
    assert.ok(!fs.existsSync(path.join(dir, 'fresh')));
    assert.deepStrictEqual(fs.readdirSync(dir).filter((f) => f.startsWith('.dpls-restore')), []);
  } finally {
    await app.closeAsync();
  }
});

test('Backup: the scheduler writes automatic backups when due and keeps the newest N', async () => {
  const { app } = await makeApp();
  try {
    const s = new BackupScheduler(app, RECOVERY);
    assert.strictEqual(await s.tick(), null, 'off by default');
    setSetting(app.studio.db, 'backup.interval_hours', '6');
    setSetting(app.studio.db, 'backup.keep', '2');
    const t0 = Date.now();
    const first = await s.tick(new Date(t0));
    assert.ok(first && first.startsWith('auto-'));
    assert.strictEqual(await s.tick(new Date(t0 + 3600_000)), null, 'not due yet');
    const names = [first];
    for (const h of [7, 14, 21]) names.push((await s.tick(new Date(t0 + h * 3600_000)))!);
    const dir = path.join(app.studio.dir, 'backups');
    assert.deepStrictEqual(fs.readdirSync(dir).sort(), names.slice(-2).sort());
    await s.stop();
  } finally {
    await app.closeAsync();
  }
});
