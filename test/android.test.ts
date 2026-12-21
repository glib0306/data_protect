/**
 * Java SDK on Android with device keys in the Android Keystore (device.cbor v4). Builds a small test app (the SDK plus
 * sdk-java/android/AndroidRunner, an instrumentation) with the Android SDK's build tools, installs it on a connected
 * device or emulator, and runs SDK commands inside the app process: activation against the Node issuer, decryption,
 * a tampered device.cbor, a deleted Keystore key, and revocation. The app is uninstalled at the end, which also removes
 * its Keystore keys. Skipped without ANDROID_HOME (or ANDROID_SDK_ROOT), a JDK, or a device in "adb devices"
 * (pick one with DPLS_ANDROID_SERIAL).
 */
import * as assert from 'assert';
import { spawnSync, SpawnSyncReturns } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { DplsApp } from '../src/app';
import { decode } from '../src/core/cbor';
import { randomBytes } from '../src/core/primitives';
import { DplsClient } from '../src/sdk/client';
import { buildCSdk } from './c.test';
import { compileJavaSdk, test, tmpdir } from './harness';

const ROOT = path.resolve(__dirname, '..', '..');
const PKG = 'com.dpls.sdktest';
const RUNNER = `${PKG}/com.dpls.sdk.AndroidRunner`;
const exe = (n: string) => (process.platform === 'win32' ? `${n}.exe` : n);

function androidSdk(): { adb: string; tools: string; androidJar: string } | null {
  const home = process.env.ANDROID_HOME || process.env.ANDROID_SDK_ROOT;
  if (!home || !fs.existsSync(home)) return null;
  const adb = path.join(home, 'platform-tools', exe('adb'));
  const bt = path.join(home, 'build-tools');
  const plat = path.join(home, 'platforms');
  if (!fs.existsSync(adb) || !fs.existsSync(bt) || !fs.existsSync(plat)) return null;
  const num = (s: string) => s.split(/[.-]/).map((x) => parseInt(x, 10) || 0).reduce((a, b) => a * 1000 + b, 0);
  const tools = fs.readdirSync(bt).filter((d) => fs.existsSync(path.join(bt, d, 'lib', 'd8.jar'))).sort((a, b) => num(b) - num(a))[0];
  const platform = fs.readdirSync(plat).filter((d) => fs.existsSync(path.join(plat, d, 'android.jar'))).sort((a, b) => num(b.replace('android-', '')) - num(a.replace('android-', '')))[0];
  if (!tools || !platform) return null;
  return { adb, tools: path.join(bt, tools), androidJar: path.join(plat, platform, 'android.jar') };
}

function device(adb: string): string | null {
  const r = spawnSync(adb, ['devices'], { encoding: 'utf8', timeout: 60_000 });
  if (r.status !== 0) return null;
  const serials = r.stdout.split(/\r?\n/).slice(1).map((l) => l.trim().split(/\s+/)).filter((p) => p[1] === 'device').map((p) => p[0]);
  const want = process.env.DPLS_ANDROID_SERIAL;
  return want ? (serials.includes(want) ? want : null) : serials[0] || null;
}

const ok = (r: SpawnSyncReturns<string | Buffer>, what: string) => {
  assert.strictEqual(r.status, 0, `${what} failed (${r.status} ${r.error || ''}):\n${r.stdout}\n${r.stderr}`);
  return r;
};

/** Builds the signed test APK: SDK classes + AndroidRunner, dexed with d8, packaged with aapt2, aligned and signed. */
function buildApk(jdk: string, classes: string, sdk: { tools: string; androidJar: string }, dir: string): string {
  const java = path.join(jdk, 'java');
  // -Xverify:none: JDK 8 builds before 8u40 wrongly reject some of d8's own bytecode.
  const tool = (jar: string, args: string[], what: string) => ok(spawnSync(java, ['-Xverify:none', '-cp', path.join(sdk.tools, 'lib', jar), ...args], { encoding: 'utf8', timeout: 600_000 }), what);
  const runnerClasses = path.join(dir, 'runner-classes');
  fs.mkdirSync(runnerClasses, { recursive: true });
  ok(spawnSync(path.join(jdk, 'javac'), ['-encoding', 'UTF-8', '-source', '1.8', '-target', '1.8', '-nowarn', '-cp', [sdk.androidJar, classes].join(path.delimiter), '-d', runnerClasses,
    path.join(ROOT, 'sdk-java', 'android', 'AndroidRunner.java')], { encoding: 'utf8' }), 'javac AndroidRunner');
  const dex = path.join(dir, 'dex');
  fs.mkdirSync(dex, { recursive: true });
  const jarOf = (from: string, to: string) => ok(spawnSync(path.join(jdk, 'jar'), ['cf', to, '-C', from, '.'], { encoding: 'utf8' }), 'jar');
  jarOf(classes, path.join(dir, 'sdk.jar'));
  jarOf(runnerClasses, path.join(dir, 'runner.jar'));
  tool('d8.jar', ['com.android.tools.r8.D8', '--min-api', '26', '--lib', sdk.androidJar, '--output', dex, path.join(dir, 'sdk.jar'), path.join(dir, 'runner.jar')], 'd8');
  const base = path.join(dir, 'base.apk');
  ok(spawnSync(path.join(sdk.tools, exe('aapt2')), ['link', '-o', base, '--manifest', path.join(ROOT, 'sdk-java', 'android', 'AndroidManifest.xml'), '-I', sdk.androidJar,
    '--min-sdk-version', '26', '--target-sdk-version', '32'], { encoding: 'utf8' }), 'aapt2 link');
  ok(spawnSync(path.join(sdk.tools, exe('aapt')), ['add', '-k', base, path.join(dex, 'classes.dex')], { encoding: 'utf8', cwd: dex }), 'aapt add');
  const aligned = path.join(dir, 'aligned.apk');
  ok(spawnSync(path.join(sdk.tools, exe('zipalign')), ['-f', '4', base, aligned], { encoding: 'utf8' }), 'zipalign');
  const ks = path.join(dir, 'test.jks');
  ok(spawnSync(path.join(jdk, 'keytool'), ['-genkeypair', '-keystore', ks, '-storepass', 'dpls-test', '-keypass', 'dpls-test', '-alias', 'test', '-keyalg', 'RSA', '-keysize', '2048',
    '-validity', '3650', '-dname', 'CN=DPLS test'], { encoding: 'utf8' }), 'keytool');
  const apk = path.join(dir, 'dpls-sdktest.apk');
  tool('apksigner.jar', ['com.android.apksigner.ApkSignerTool', 'sign', '--ks', ks, '--ks-pass', 'pass:dpls-test', '--out', apk, aligned], 'apksigner');
  return apk;
}

test('Java SDK on Android: device keys in the Android Keystore, activation, decryption, tampering, key loss and revocation', async () => {
  const sdk = androidSdk();
  const serial = sdk && device(sdk.adb);
  const dir = tmpdir();
  const built = sdk && serial ? compileJavaSdk(dir) : null;
  if (!sdk || !serial || !built) {
    console.log('        (skipped: needs ANDROID_HOME with build-tools and a platform, a device in "adb devices", and a JDK)');
    return;
  }
  const adb = (args: string[], input?: Buffer) => spawnSync(sdk.adb, ['-s', serial, ...args], { input, timeout: 300_000, maxBuffer: 64 * 1024 * 1024 });
  const push = (name: string, data: Buffer) => ok(adb(['exec-in', 'run-as', PKG, 'sh', '-c', `cat > files/${name}`], data), `push ${name}`);
  const pull = (name: string) => ok(adb(['exec-out', 'run-as', PKG, 'cat', `files/${name}`]), `pull ${name}`).stdout as Buffer;
  let n = 0;
  const run = (lines: string[][]): any[] => {
    const name = `batch-${++n}.txt`;
    push(name, Buffer.from(lines.map((l) => l.join('\t')).join('\n'), 'utf8'));
    const r = ok(adb(['shell', 'am', 'instrument', '-w', '-e', 'batch', name, RUNNER]), 'am instrument');
    const text = r.stdout.toString('utf8');
    const m = /INSTRUMENTATION_RESULT: out=([A-Za-z0-9+/=]+)/.exec(text);
    assert.ok(m, `no result from the test app:\n${text}`);
    return Buffer.from(m![1], 'base64').toString('utf8').trim().split('\n').map((l) => JSON.parse(l));
  };

  const apk = buildApk(built.jdk, built.classes, sdk, dir);
  adb(['uninstall', PKG]);
  ok(adb(['install', '-r', '-t', apk]), 'adb install');
  const app = await DplsApp.create(path.join(dir, 'issuer'), 'issuer passphrase 1', {
    issuerId: 'acme', issuerName: 'ACME Data', adminUsername: 'admin', adminPassword: 'admin password 123', kdf: { m: 1024, t: 1, p: 1 },
  });
  try {
    ok(adb(['shell', 'run-as', PKG, 'mkdir', '-p', 'files']), 'mkdir');
    const studio = app.studio;
    const productId = app.catalog.createProduct({ code: 'crops', name: 'Crops' }, 'pm');
    const customerId = app.catalog.createCustomer({ kind: 'organization', name: 'Kilimo' }, 'sales').id;
    const plain = randomBytes(150_000);
    const src = path.join(dir, 'crops.bin');
    fs.writeFileSync(src, plain);
    studio.encryptAsset(src, { assetId: 'crops-gcm', productId, actor: 'dbeng' });
    push('root.pub.hex', fs.readFileSync(path.join(studio.dir, 'trust', 'root.pub.hex')));
    push('crops.edb', fs.readFileSync(path.join(studio.dir, 'out', 'crops-gcm.edb')));
    const common = ['--state', '@DIR@/state', '--product', 'crops', '--root', '@DIR@/root.pub.hex', '--version', '2.1.0'];

    // auto = Android Keystore on Android.
    const [android, init, made] = run([['#android'], ['device-init', ...common], ['request', ...common, '--out', '@DIR@/device.req']]);
    assert.deepStrictEqual(android, { android: true });
    assert.ok(/^[0-9a-f]{32}$/.test(init.deviceId), JSON.stringify(init));
    const deviceCbor = pull('state/device.cbor');
    const doc = decode(deviceCbor) as any;
    assert.strictEqual(doc.v, 4);
    assert.strictEqual(doc.protection, 'android-keystore');
    assert.strictEqual(doc.keyAlias, `dpls-device-${init.deviceId}`);
    assert.strictEqual(doc.iv.length, 12);
    assert.strictEqual(doc.signPrivate, undefined);
    assert.strictEqual(doc.kxPrivate, undefined);
    const [info] = run([['#keyinfo', doc.keyAlias]]);
    assert.strictEqual(info.algorithm, 'AES');
    assert.strictEqual(info.size, 256);
    assert.strictEqual(info.exportable, false);
    console.log(`        (device ${serial}: Keystore key held in ${info.level})`);

    // Activation with the Node issuer, then decryption on the device.
    const { device: dev, request } = studio.importActivationRequest(pull('device.req'), 'licmgr');
    assert.strictEqual(dev.id, made.deviceId);
    assert.strictEqual(request.platform, 'android');
    const lic = studio.issueLicense({
      customerId, productId, editionCode: 'pro', licenseType: 'subscription', deviceIds: [dev.id], assetIds: ['crops-gcm'],
      validDays: 30, graceDays: 0, features: ['query'], actor: 'licmgr',
    });
    push('lic.perm', lic.bytes);
    const r = run([
      ['activate', ...common, '--perm', '@DIR@/lic.perm'],
      ['status', ...common],
      ['check', ...common, '--feature', 'query'],
      ['check', ...common, '--feature', 'export'],
      ['decrypt', ...common, '--in', '@DIR@/crops.edb', '--out', '@DIR@/crops.out'],
    ]);
    assert.deepStrictEqual(r.slice(0, 4).map((x) => x.status ?? x.allowed), ['valid', 'valid', true, false], JSON.stringify(r));
    assert.ok(r[4].decrypted, JSON.stringify(r[4]));
    assert.ok(pull('crops.out').equals(plain), 'decrypted on the device');

    // The state folder is useless elsewhere: every desktop SDK refuses it with DEVICE_UNAUTHORIZED.
    const copy = path.join(dir, 'copied-state');
    fs.mkdirSync(copy);
    fs.writeFileSync(path.join(copy, 'device.cbor'), deviceCbor);
    assert.throws(() => DplsClient.initialize({ stateDir: copy, productId: 'crops', productVersion: '2.1.0', trustAnchors: [{ name: 'r', publicKey: studio.rootPublicKey }] }),
      (e: any) => e.code === 'DPLS_E_DEVICE_UNAUTHORIZED' && /Android Keystore/.test(e.message));
    const root = path.join(studio.dir, 'trust', 'root.pub.hex');
    const desk = spawnSync(path.join(built.jdk, 'java'), ['-cp', built.classes, 'com.dpls.sdk.Main', 'status', '--state', copy, '--product', 'crops', '--root', root, '--version', '2.1.0'], { encoding: 'utf8' });
    assert.strictEqual(desk.status, 1);
    assert.ok(/DEVICE_UNAUTHORIZED|Android Keystore/.test(desk.stderr), desk.stderr);
    const py = path.join(ROOT, 'python', '.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python');
    if (fs.existsSync(py)) {
      const p = spawnSync(py, ['-m', 'dpls', 'status', '--state', copy, '--product', 'crops', '--root', root, '--version', '2.1.0'], { cwd: path.join(ROOT, 'python'), encoding: 'utf8' });
      assert.ok(/DPLS_E_DEVICE_UNAUTHORIZED/.test(p.stderr) && /Android Keystore/.test(p.stderr), `python: ${p.stdout}${p.stderr}`);
    }
    const cExe = buildCSdk();
    if (cExe) {
      const c = spawnSync(cExe, ['status', '--state', copy, '--product', 'crops', '--root', root, '--version', '2.1.0'], { encoding: 'utf8' });
      assert.ok(/DPLS_E_DEVICE_UNAUTHORIZED/.test(c.stdout + c.stderr) && /Android Keystore/.test(c.stdout + c.stderr), `C: ${c.stdout}${c.stderr}`);
    }

    // A changed blob or IV fails authentication; the original works again.
    const tampered = Buffer.from(deviceCbor);
    tampered[tampered.length - 5] ^= 1;
    push('state/device.cbor', tampered);
    const [bad] = run([['status', ...common]]);
    assert.strictEqual(bad.error, 'DPLS_E_DEVICE_UNAUTHORIZED', JSON.stringify(bad));
    push('state/device.cbor', deviceCbor);
    assert.strictEqual(run([['status', ...common]])[0].status, 'valid');

    // Losing the Keystore key (app reinstalled, state restored from a backup, copied to another phone) loses the identity.
    const [, lost] = run([['#delete-key', doc.keyAlias], ['status', ...common]]);
    assert.strictEqual(lost.error, 'DPLS_E_DEVICE_UNAUTHORIZED', JSON.stringify(lost));
    assert.ok(/not on this device/.test(lost.message), lost.message);

    // A fresh identity in a new folder, then revocation reaches it.
    const common2 = ['--state', '@DIR@/state2', '--product', 'crops', '--root', '@DIR@/root.pub.hex', '--version', '2.1.0', '--key-protection', 'android-keystore'];
    const [init2] = run([['device-init', ...common2], ['request', ...common2, '--out', '@DIR@/device2.req']]);
    const { device: dev2 } = studio.importActivationRequest(pull('device2.req'), 'licmgr');
    assert.strictEqual(dev2.id, init2.deviceId);
    const lic2 = studio.issueLicense({ customerId, productId, editionCode: 'pro', licenseType: 'subscription', deviceIds: [dev2.id], assetIds: ['crops-gcm'], validDays: 30, graceDays: 0, actor: 'licmgr' });
    push('lic2.perm', lic2.bytes);
    const rev = studio.revoke({ licenseIds: [lic2.licenseId], reason: 'test', actor: 'licmgr' });
    push('lic2.rev', fs.readFileSync(rev.file));
    const after = run([
      ['activate', ...common2, '--perm', '@DIR@/lic2.perm'],
      ['import-rev', ...common2, '--rev', '@DIR@/lic2.rev'],
      ['decrypt', ...common2, '--in', '@DIR@/crops.edb', '--out', '@DIR@/crops2.out'],
    ]);
    assert.strictEqual(after[0].status, 'valid');
    assert.strictEqual(after[1].status, 'revoked');
    assert.strictEqual(after[2].error, 'DPLS_E_LICENSE_REVOKED', JSON.stringify(after[2]));
  } finally {
    app.close();
    adb(['uninstall', PKG]);
  }
});
