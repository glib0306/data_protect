/**
 * Automatic workspace backups for `dpls serve` (settings backup.interval_hours,
 * backup.keep). The recovery passphrase is never stored: the scheduler runs
 * only when the operator starts the server with DPLS_RECOVERY_PASSPHRASE set.
 */
import * as fs from 'fs';
import * as path from 'path';
import { DplsApp } from '../app';
import { pruneBackups } from '../issuer/backup';
import { setting } from '../mgmt/db';

export const AUTO_PREFIX = 'auto-';

function stamp(d: Date): string {
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}-${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}`;
}

export class BackupScheduler {
  private timer: NodeJS.Timeout | null = null;
  private running: Promise<string | null> | null = null;

  constructor(private readonly app: DplsApp, private readonly recoveryPassphrase: string, private readonly log: (m: string) => void = () => undefined) {
    if (recoveryPassphrase.length < 16) throw new Error('DPLS_RECOVERY_PASSPHRASE must be at least 16 characters');
  }

  start(everyMs = 10 * 60 * 1000): this {
    this.timer = setInterval(() => void this.tick(), everyMs);
    this.timer.unref();
    void this.tick();
    return this;
  }

  async stop(): Promise<void> {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    if (this.running) await this.running.catch(() => undefined);
  }

  /** Runs one backup if one is due; returns the file name, or null. */
  tick(now = new Date()): Promise<string | null> {
    if (this.running) return this.running;
    this.running = this.run(now).finally(() => (this.running = null));
    return this.running;
  }

  private async run(now: Date): Promise<string | null> {
    const db = this.app.studio.db;
    const hours = parseInt(setting(db, 'backup.interval_hours', '0'), 10) || 0;
    if (hours <= 0) return null;
    const keep = Math.max(1, parseInt(setting(db, 'backup.keep', '7'), 10) || 7);
    const dir = path.join(this.app.studio.dir, 'backups');
    fs.mkdirSync(dir, { recursive: true });
    const last = fs
      .readdirSync(dir)
      .filter((f) => f.startsWith(AUTO_PREFIX) && f.endsWith('.dplsbak'))
      .map((f) => fs.statSync(path.join(dir, f)).mtimeMs)
      .reduce((a, b) => Math.max(a, b), 0);
    if (now.getTime() - last < hours * 3600 * 1000) return null;
    const name = `${AUTO_PREFIX}${stamp(now)}.dplsbak`;
    try {
      await this.app.studio.backupWorkspace(path.join(dir, name), this.recoveryPassphrase, 'scheduler');
      const gone = pruneBackups(dir, AUTO_PREFIX, keep);
      this.log(`automatic backup ${name} written${gone.length ? `; removed ${gone.join(', ')}` : ''}`);
      return name;
    } catch (e) {
      this.app.studio.audit.append('scheduler', 'workspace.backup.failed', name, { error: (e as Error).message.slice(0, 200) });
      this.log(`automatic backup failed: ${(e as Error).message}`);
      return null;
    }
  }
}
