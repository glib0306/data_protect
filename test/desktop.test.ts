/**
 * The Electron 22 desktop shell (desktop/): runs its built-in self-test against a fresh workspace. The self-test
 * drives the real window: unlock page, wrong passphrase, a folder that is not a workspace, unlock, sign-in, the
 * sandbox (no Node and no desktop API on Studio pages), blocked navigation and pop-ups, and the server stopping on
 * lock. Skipped with a notice when Electron is not installed or this is not Windows.
 */
import * as assert from 'assert';
import { spawn } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { test, tmpdir } from './harness';
import { makeApp } from './mgmt.test';

const ROOT = path.resolve(__dirname, '..', '..');

function electronExe(): string | null {
  if (process.platform !== 'win32') return null;
  const exe = path.join(ROOT, 'node_modules', 'electron', 'dist', 'electron.exe');
  return fs.existsSync(exe) ? exe : null;
}

test('desktop app (Electron 22): unlock, sign-in, sandbox, navigation limits and lock', async () => {
  const exe = electronExe();
  if (!exe) {
    console.log('        (skipped: Electron is not installed or this is not Windows)');
    return;
  }
  const env = await makeApp();
  env.app.close();
  const ws = path.join(env.dir, 'ws');
  const userData = tmpdir();
  const childEnv: NodeJS.ProcessEnv = {
    ...process.env,
    DPLS_NODE: process.execPath,
    DPLS_CLI: path.join(ROOT, 'dist', 'src', 'cli.js'),
    DPLS_DESKTOP_TEST_WS: ws,
    DPLS_DESKTOP_TEST_PASSPHRASE: 'vault passphrase 1',
    DPLS_DESKTOP_TEST_ADMIN_PASSWORD: 'admin password 123',
    DPLS_DESKTOP_TEST_USER_DATA: userData,
  };
  delete childEnv.ELECTRON_RUN_AS_NODE;
  delete childEnv.DPLS_PASSPHRASE;
  const out = await new Promise<string>((resolve, reject) => {
    const p = spawn(exe, [path.join(ROOT, 'desktop'), '--selftest'], { env: childEnv, stdio: ['ignore', 'pipe', 'pipe'] });
    let s = '';
    p.stdout.on('data', (d) => (s += d));
    p.stderr.on('data', (d) => (s += d));
    const t = setTimeout(() => {
      p.kill();
      reject(new Error(`desktop self-test timed out:\n${s}`));
    }, 180000);
    p.on('error', reject);
    p.on('close', () => {
      clearTimeout(t);
      resolve(s);
    });
  });
  const line = out.split(/\r?\n/).find((l) => l.startsWith('DPLS-SELFTEST '));
  assert.ok(line, `no self-test report:\n${out}`);
  const r = JSON.parse(line!.slice('DPLS-SELFTEST '.length));
  assert.strictEqual(r.electron, '22.3.27');
  assert.strictEqual(r.unlockPage, true);
  assert.strictEqual(r.unlockApi, true);
  assert.strictEqual(r.nodeInUnlockPage, false);
  assert.strictEqual(r.wrongPassphrase.ok, false);
  assert.ok(/BAD_PASSPHRASE/.test(r.wrongPassphrase.error), r.wrongPassphrase.error);
  assert.strictEqual(r.notAWorkspace.ok, false);
  assert.deepStrictEqual(r.unlock, { ok: true });
  assert.strictEqual(r.studioUrl, true);
  assert.strictEqual(r.title, 'DPLS Management Studio');
  assert.strictEqual(r.unlockApiOnStudio, 'undefined');
  assert.strictEqual(r.nodeInStudio, false);
  assert.strictEqual(r.apiBeforeSignIn, 401);
  assert.strictEqual(r.signedInAs, 'admin');
  assert.strictEqual(r.blockedNavigation, true);
  assert.strictEqual(r.popupBlocked, true);
  // Two overlapping unlocks leave one server, Lock leaves none, and a runtime that cannot start is reported.
  assert.deepStrictEqual(r.overlappingUnlocks, { results: [true, true], liveServers: 1 });
  assert.strictEqual(r.liveServersAfterLock, 0);
  assert.strictEqual(r.missingRuntime.ok, false);
  assert.ok(/cannot start/.test(r.missingRuntime.error), r.missingRuntime.error);
  assert.strictEqual(r.serverStoppedOnLock, true);
  assert.strictEqual(r.serverExitCode, 0);
  // The workspace is remembered (folder path only, never the passphrase).
  const settings = fs.readFileSync(path.join(userData, 'settings.json'), 'utf8');
  assert.ok(!settings.includes('vault passphrase 1'));
  assert.strictEqual(path.resolve(JSON.parse(settings).lastWorkspace), path.resolve(ws));
});
