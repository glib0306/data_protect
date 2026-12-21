/**
 * Device private key protection (FR-073), shared format with python/dpls/keystore.py.
 *
 *   device.cbor v1: { v: 1, signPrivate, signPublic, kxPrivate, kxPublic }   file permissions only
 *   device.cbor v2: { v: 2, protection: 'dpapi', signPublic, kxPublic, blob }
 *       blob = DPAPI(CurrentUser, entropy "dpls-device-v2") over CBOR { signPrivate, kxPrivate }
 *   device.cbor v3: { v: 3, protection: 'tpm', signPublic, kxPublic, keyName, blob }
 *       keyName = "dpls-device-" + deviceId, a non-exportable RSA-2048 key of the
 *       current user in the Microsoft Platform Crypto Provider (the TPM);
 *       blob = RSA-OAEP-SHA256 under that key over CBOR { signPrivate, kxPrivate }
 *
 * DPAPI ties the keys to the Windows account on this machine: copying the state
 * folder to another account or computer leaves the keys unreadable. Node 12 has
 * no DPAPI binding and native modules cannot be built here, so the call goes
 * through Windows PowerShell's ProtectedData class over stdin/stdout (no
 * secrets on the command line). The TPM option uses the same route through .NET
 * CNG. 'auto' picks DPAPI; TPM binding is opt-in because the key cannot be backed
 * up and is lost if the TPM is cleared. Android Keystore needs an Android SDK
 * (docs/ARCHITECTURE.md).
 */
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import { decode, encode } from '../core/cbor';
import { DeviceIdentity, deriveDeviceId } from '../core/license';
import { DplsError, DplsErrorCode } from '../core/errors';
import { wipe } from '../core/primitives';

export type KeyProtection = 'auto' | 'dpapi' | 'tpm' | 'file';
type Resolved = 'dpapi' | 'tpm' | 'file';

const PS_SCRIPT = (op: 'Protect' | 'Unprotect') =>
  'Add-Type -AssemblyName System.Security;' +
  '$d=[Convert]::FromBase64String([Console]::In.ReadToEnd().Trim());' +
  "$e=[Text.Encoding]::ASCII.GetBytes('dpls-device-v2');" +
  `$o=[Security.Cryptography.ProtectedData]::${op}($d,$e,[Security.Cryptography.DataProtectionScope]::CurrentUser);` +
  '[Console]::Out.Write([Convert]::ToBase64String($o))';

export function dpapiAvailable(): boolean {
  return process.platform === 'win32';
}

function dpapi(op: 'Protect' | 'Unprotect', data: Buffer): Buffer {
  if (!dpapiAvailable()) throw new Error('DPAPI is only available on Windows');
  const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', PS_SCRIPT(op)], {
    input: data.toString('base64'),
    encoding: 'utf8',
    windowsHide: true,
    timeout: 60_000,
  });
  if (r.status !== 0 || !r.stdout) throw new Error(`DPAPI ${op.toLowerCase()} failed: ${(r.stderr || String(r.error || '')).trim().split('\n')[0]}`);
  return Buffer.from(r.stdout.trim(), 'base64');
}

export const dpapiProtect = (data: Buffer) => dpapi('Protect', data);

const TPM_PROVIDER = 'Microsoft Platform Crypto Provider';
const KEY_NAME = /^dpls-device-[0-9a-f]{32}$/;

function tpmScript(op: 'encrypt' | 'decrypt' | 'delete', keyName: string): string {
  if (!KEY_NAME.test(keyName)) throw new Error('invalid TPM key name');
  const prov = `[Security.Cryptography.CngProvider]::new('${TPM_PROVIDER}')`;
  const open = `$k=[Security.Cryptography.CngKey]::Open('${keyName}',${prov});`;
  if (op === 'delete') return `${open}$k.Delete()`;
  const get =
    op === 'encrypt'
      ? `$p=[Security.Cryptography.CngKeyCreationParameters]::new();$p.Provider=${prov};` +
        `$p.KeyCreationOptions=[Security.Cryptography.CngKeyCreationOptions]::OverwriteExistingKey;` +
        `$p.Parameters.Add([Security.Cryptography.CngProperty]::new('Length',[BitConverter]::GetBytes(2048),'None'));` +
        `$k=[Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::Rsa,'${keyName}',$p);`
      : open;
  const fn = op === 'encrypt' ? 'Encrypt' : 'Decrypt';
  return (
    'Add-Type -AssemblyName System.Core;' +
    '$d=[Convert]::FromBase64String([Console]::In.ReadToEnd().Trim());' +
    get +
    '$r=[Security.Cryptography.RSACng]::new($k);' +
    `try{$o=$r.${fn}($d,[Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)}` +
    (op === 'encrypt' ? 'catch{$k.Delete();throw}' : 'catch{throw}') +
    ';[Console]::Out.Write([Convert]::ToBase64String($o))'
  );
}

function tpm(op: 'encrypt' | 'decrypt' | 'delete', keyName: string, data: Buffer = Buffer.alloc(0)): Buffer {
  if (process.platform !== 'win32') throw new Error('TPM key protection needs Windows with a TPM');
  const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', tpmScript(op, keyName)], {
    input: data.toString('base64'),
    encoding: 'utf8',
    windowsHide: true,
    timeout: 60_000,
  });
  if (r.status !== 0 || (op !== 'delete' && !r.stdout))
    throw new Error(`TPM ${op} failed: ${(r.stderr || String(r.error || '')).trim().split('\n')[0]}`);
  return Buffer.from((r.stdout || '').trim(), 'base64');
}

export const tpmKeyName = (deviceId: string) => `dpls-device-${deviceId}`;
export const tpmSeal = (keyName: string, data: Buffer) => tpm('encrypt', keyName, data);
export const tpmUnseal = (keyName: string, data: Buffer) => tpm('decrypt', keyName, data);
/** Deletes the TPM key that seals a device (for uninstall and tests); the device keys become unreadable. */
export const tpmDeleteKey = (keyName: string) => void tpm('delete', keyName);
export const dpapiUnprotect = (data: Buffer) => dpapi('Unprotect', data);

export function resolveProtection(p?: KeyProtection): Resolved {
  const want = p ?? ((process.env.DPLS_KEY_PROTECTION as KeyProtection | undefined) || 'auto');
  if (want === 'auto') return dpapiAvailable() ? 'dpapi' : 'file';
  if (want !== 'dpapi' && want !== 'tpm' && want !== 'file') throw new Error(`unknown key protection ${want}`);
  return want;
}

export function saveDevice(file: string, d: DeviceIdentity, protection?: KeyProtection): Resolved {
  const mode = resolveProtection(protection);
  let doc;
  if (mode === 'dpapi') {
    const secret = encode({ signPrivate: d.signPrivate, kxPrivate: d.kxPrivate });
    try {
      doc = { v: 2, protection: 'dpapi', signPublic: d.signPublic, kxPublic: d.kxPublic, blob: dpapiProtect(secret) };
    } finally {
      wipe(secret);
    }
  } else if (mode === 'tpm') {
    const secret = encode({ signPrivate: d.signPrivate, kxPrivate: d.kxPrivate });
    const keyName = tpmKeyName(d.deviceId);
    try {
      doc = { v: 3, protection: 'tpm', signPublic: d.signPublic, kxPublic: d.kxPublic, keyName, blob: tpmSeal(keyName, secret) };
    } finally {
      wipe(secret);
    }
    try {
      fs.writeFileSync(file, encode(doc), { mode: 0o600, flag: 'wx' });
    } catch (e) {
      try {
        tpmDeleteKey(keyName);
      } catch {
        /* keep the original error */
      }
      throw e;
    }
    return mode;
  } else {
    doc = { v: 1, signPrivate: d.signPrivate, signPublic: d.signPublic, kxPrivate: d.kxPrivate, kxPublic: d.kxPublic };
  }
  fs.writeFileSync(file, encode(doc), { mode: 0o600, flag: 'wx' });
  return mode;
}

export function loadDevice(file: string): DeviceIdentity {
  const d = decode(fs.readFileSync(file)) as any;
  let signPrivate: Buffer;
  let kxPrivate: Buffer;
  if (d.v === 2 && d.protection === 'dpapi') {
    const s = decode(dpapiUnprotect(d.blob)) as any;
    signPrivate = s.signPrivate;
    kxPrivate = s.kxPrivate;
  } else if (d.v === 3 && d.protection === 'tpm' && typeof d.keyName === 'string' && Buffer.isBuffer(d.blob)) {
    let opened: Buffer;
    try {
      opened = tpmUnseal(d.keyName, d.blob);
    } catch (e) {
      throw new DplsError(DplsErrorCode.DEVICE_UNAUTHORIZED, `device keys are sealed by a TPM key that is not on this computer (the state folder was copied from another computer, or the key was deleted); create new device keys and activate again (${String((e as Error).message).split(':')[0]})`);
    }
    const s = decode(opened) as any;
    signPrivate = s.signPrivate;
    kxPrivate = s.kxPrivate;
  } else if (d.v === 1) {
    signPrivate = d.signPrivate;
    kxPrivate = d.kxPrivate;
  } else if (d.v === 4 && d.protection === 'android-keystore') {
    throw new DplsError(DplsErrorCode.DEVICE_UNAUTHORIZED, 'device keys are sealed by the Android Keystore of the Android device that created this state folder (device.cbor v4, written by the Java SDK on Android); create new device keys and activate again');
  } else {
    throw new Error('unsupported device key file');
  }
  if (!Buffer.isBuffer(signPrivate) || !Buffer.isBuffer(kxPrivate) || !Buffer.isBuffer(d.signPublic) || !Buffer.isBuffer(d.kxPublic))
    throw new Error('device key file is malformed');
  return { deviceId: deriveDeviceId(d.signPublic, d.kxPublic), signPublic: d.signPublic, signPrivate, kxPublic: d.kxPublic, kxPrivate };
}
