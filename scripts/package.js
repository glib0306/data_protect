#!/usr/bin/env node
/**
 * Builds a portable, offline Windows distribution (no admin rights). It runs in
 * place (from any folder or a USB stick), or install.cmd installs it for the
 * current user with Start-menu shortcuts and an uninstaller:
 *
 *   release/dpls-<version>-win-x64/
 *     node.exe                 the Node runtime this script runs on (Node 12 LTS)
 *     dpls.cmd                 command line:   dpls <command> ...
 *     start-studio.cmd         Management Studio on http://127.0.0.1:7443/
 *     install.cmd, install.ps1 per-user installer (checks SHA256SUMS.txt first)
 *     uninstall.ps1            copied into the install folder by install.ps1
 *     app/                     compiled code, UI, production modules only
 *     python/                  Python SDK source (pip install ./python), without the venv
 *     sdk-java/                Java SDK source, plus dpls-sdk.jar and dpls_jni.dll (SQLCipher) when a JDK is available
 *     sdk-c/                   C SDK source, plus bin/dpls-c.exe, dpls.dll, dpls.lib when a C compiler is available
 *     desktop/                 DPLS Studio desktop app (Electron 22 window; the server runs on node.exe)
 *     dpls-studio.cmd          starts the desktop app
 *     docs/, README.md, userguide.pdf
 *     SHA256SUMS.txt           checksum of every file, for transfer by USB
 *   release/dpls-<version>-win-x64.zip   (with --zip; uses PowerShell Compress-Archive)
 *
 * Usage:  npm run build && node scripts/package.js [--zip] [--no-desktop]
 * Nothing is downloaded: everything comes from this checkout and its node_modules.
 */
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const pkg = require(path.join(ROOT, 'package.json'));
const name = `dpls-${pkg.version}-win-x64`;
const OUT = path.join(ROOT, 'release', name);

function copy(src, dest, filter = () => true) {
  const st = fs.statSync(src);
  if (st.isDirectory()) {
    for (const e of fs.readdirSync(src)) {
      const s = path.join(src, e);
      if (filter(s)) copy(s, path.join(dest, e), filter);
    }
  } else {
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(src, dest);
  }
}

/** Removes a folder and waits until Windows has really deleted it (antivirus scanners can hold new files briefly). */
function removeDir(dir) {
  for (let i = 0; i < 50 && fs.existsSync(dir); i++) {
    try {
      fs.rmdirSync(dir, { recursive: true });
    } catch (e) {
      // retried below
    }
    if (fs.existsSync(dir)) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
  }
  if (fs.existsSync(dir)) throw new Error(`cannot remove ${dir}`);
}

function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

function walk(dir, base = dir, out = []) {
  for (const e of fs.readdirSync(dir).sort()) {
    const f = path.join(dir, e);
    if (fs.statSync(f).isDirectory()) walk(f, base, out);
    else out.push(path.relative(base, f).split(path.sep).join('/'));
  }
  return out;
}

if (process.platform !== 'win32') throw new Error('this script builds the Windows distribution; run it on Windows');
if (!fs.existsSync(path.join(ROOT, 'dist', 'src', 'cli.js'))) throw new Error('run "npm run build" first');
removeDir(OUT);
fs.mkdirSync(OUT, { recursive: true });

// Application code (no tests, no source maps of tests) and the UI.
copy(path.join(ROOT, 'dist', 'src'), path.join(OUT, 'app', 'dist', 'src'));
copy(path.join(ROOT, 'ui'), path.join(OUT, 'app', 'ui'));
fs.writeFileSync(
  path.join(OUT, 'app', 'package.json'),
  JSON.stringify({ name: pkg.name, version: pkg.version, private: true, main: 'dist/src/index.js', license: pkg.license }, null, 2),
);

// Production modules only: the native SQLite3 Multiple Ciphers build and its loader, and hash-wasm.
const nm = (m) => path.join(ROOT, 'node_modules', m);
const keepNative = (f) => !/[\\/](src|deps|test|docs)$/.test(f) && !/\.(pdb|ilk|obj|lib|exp|tlog|iobj|ipdb)$/i.test(f) && !/[\\/]build[\\/](?!Release)/.test(f) && !/[\\/]obj[\\/]/.test(f);
copy(nm('better-sqlite3-multiple-ciphers'), path.join(OUT, 'app', 'node_modules', 'better-sqlite3-multiple-ciphers'), keepNative);
for (const m of ['bindings', 'file-uri-to-path', 'hash-wasm']) copy(nm(m), path.join(OUT, 'app', 'node_modules', m));
if (!fs.existsSync(path.join(OUT, 'app', 'node_modules', 'better-sqlite3-multiple-ciphers', 'build', 'Release', 'better_sqlite3.node')))
  throw new Error('native SQLCipher module missing from the package');

// Runtime.
fs.copyFileSync(process.execPath, path.join(OUT, 'node.exe'));

// Launchers. %~dp0 = folder of the .cmd file, so the package can live anywhere (USB stick included).
fs.writeFileSync(path.join(OUT, 'dpls.cmd'), '@echo off\r\n"%~dp0node.exe" "%~dp0app\\dist\\src\\cli.js" %*\r\n');
fs.writeFileSync(
  path.join(OUT, 'start-studio.cmd'),
  [
    '@echo off',
    'setlocal',
    'set "WS=%~1"',
    'if not defined WS set /p WS=Workspace folder: ',
    'if not defined WS (echo Usage: start-studio.cmd WORKSPACE_FOLDER & exit /b 2)',
    'if not defined DPLS_PASSPHRASE set /p DPLS_PASSPHRASE=Vault passphrase (input is visible; set DPLS_PASSPHRASE to avoid this): ',
    'start "" http://127.0.0.1:7443/',
    '"%~dp0node.exe" "%~dp0app\\dist\\src\\cli.js" serve --ws "%WS%"',
    '',
  ].join('\r\n'),
);

// Per-user installer (no admin rights): shortcuts, PATH, Settings > Apps entry, uninstaller.
for (const f of ['install.cmd', 'install.ps1', 'uninstall.ps1']) {
  fs.writeFileSync(path.join(OUT, f), fs.readFileSync(path.join(ROOT, 'installer', f), 'utf8').replace(/\r?\n/g, '\r\n'));
}

// Python SDK (source; pip install works offline once its wheels are available locally).
copy(path.join(ROOT, 'python'), path.join(OUT, 'python'), (f) => !/[\\/](\.venv|__pycache__|build|dist|.*\.egg-info)$/.test(f));
// Java SDK: sources and build script, plus a prebuilt jar when a JDK is available here.
copy(path.join(ROOT, 'sdk-java'), path.join(OUT, 'sdk-java'), (f) => !/[\\/]build$/.test(f));
const jdk = process.env.JAVA_HOME ? path.join(process.env.JAVA_HOME, 'bin') : (() => {
  const base = 'C:/Program Files/Java';
  const d = fs.existsSync(base) ? fs.readdirSync(base).filter((x) => x.startsWith('jdk')).sort().pop() : null;
  return d ? path.join(base, d, 'bin') : null;
})();
if (jdk && fs.existsSync(path.join(jdk, 'javac.exe'))) {
  const r = spawnSync('cmd.exe', ['/c', path.join(OUT, 'sdk-java', 'build.cmd')], { cwd: path.join(OUT, 'sdk-java'), env: { ...process.env, JAVA_HOME: path.dirname(jdk) }, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`Java SDK build failed:\n${r.stdout}\n${r.stderr}`);
  fs.copyFileSync(path.join(OUT, 'sdk-java', 'build', 'dpls-sdk.jar'), path.join(OUT, 'sdk-java', 'dpls-sdk.jar'));
  removeDir(path.join(OUT, 'sdk-java', 'build'));
} else console.log('  (no JDK found: the Java SDK is included as source only)');
// C SDK: sources and build scripts, plus a prebuilt dpls-c.exe and dpls.dll when a C compiler is available here.
copy(path.join(ROOT, 'sdk-c'), path.join(OUT, 'sdk-c'), (f) => !/[\\/]build$/.test(f));
{
  const r = spawnSync('cmd.exe', ['/c', path.join(ROOT, 'sdk-c', 'build.cmd')], { cwd: path.join(ROOT, 'sdk-c'), encoding: 'utf8' });
  if (r.status === 0) {
    fs.mkdirSync(path.join(OUT, 'sdk-c', 'bin'));
    for (const f of ['dpls-c.exe', 'dpls.dll', 'dpls.lib']) fs.copyFileSync(path.join(ROOT, 'sdk-c', 'build', f), path.join(OUT, 'sdk-c', 'bin', f));
    // build.cmd includes SQLite3 Multiple Ciphers from node_modules: ship its header and licence with the binaries.
    const mc = nm(path.join('better-sqlite3-multiple-ciphers', 'deps', 'sqlite3'));
    if (/With SQLite3 Multiple Ciphers/.test(r.stdout) && fs.existsSync(path.join(mc, 'sqlite3.h'))) {
      fs.copyFileSync(path.join(mc, 'sqlite3.h'), path.join(OUT, 'sdk-c', 'include', 'sqlite3.h'));
      fs.writeFileSync(path.join(OUT, 'sdk-c', 'bin', 'THIRD-PARTY.txt'), [
        'dpls-c.exe and dpls.dll include SQLite (public domain, https://sqlite.org/copyright.html) and',
        'SQLite3 Multiple Ciphers (https://github.com/utelle/SQLite3MultipleCiphers), under the MIT licence:',
        '',
        'Copyright (c) 2006-2021 Ulrich Telle',
        '',
        'Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated',
        'documentation files (the "Software"), to deal in the Software without restriction, including without limitation',
        'the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to',
        'permit persons to whom the Software is furnished to do so, subject to the following conditions:',
        '',
        'The above copyright notice and this permission notice shall be included in all copies or substantial portions of',
        'the Software.',
        '',
        'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO',
        'THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE',
        'AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF',
        'CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS',
        'IN THE SOFTWARE.',
        '',
      ].join('\r\n'));
    }
  } else console.log(`  (C SDK not built, included as source only: ${(r.stderr || r.stdout).trim().split(/\r?\n/).pop()})`);
}
// Java SDK's optional native library for SQLCipher products (ProtectedDatabase), next to the jar where it is looked for.
if (fs.existsSync(path.join(OUT, 'sdk-java', 'dpls-sdk.jar'))) {
  const n = spawnSync('cmd.exe', ['/c', path.join(ROOT, 'sdk-java', 'native', 'build.cmd')], { cwd: path.join(ROOT, 'sdk-java', 'native'), env: { ...process.env, JAVA_HOME: path.dirname(jdk) }, encoding: 'utf8' });
  const notice = path.join(OUT, 'sdk-c', 'bin', 'THIRD-PARTY.txt');
  if (n.status === 0 && fs.existsSync(notice)) {
    fs.copyFileSync(path.join(ROOT, 'sdk-java', 'build', 'dpls_jni.dll'), path.join(OUT, 'sdk-java', 'dpls_jni.dll'));
    fs.writeFileSync(path.join(OUT, 'sdk-java', 'THIRD-PARTY.txt'), fs.readFileSync(notice, 'utf8').replace('dpls-c.exe and dpls.dll include', 'dpls_jni.dll includes'));
  } else console.log(`  (dpls_jni.dll not built; Java needs it only for SQLCipher products: ${(n.stderr || n.stdout).trim().split(/\r?\n/).pop()})`);
}
copy(path.join(ROOT, 'docs'), path.join(OUT, 'docs'));
fs.copyFileSync(path.join(ROOT, 'README.md'), path.join(OUT, 'README.md'));
if (fs.existsSync(path.join(ROOT, 'userguide.pdf'))) fs.copyFileSync(path.join(ROOT, 'userguide.pdf'), path.join(OUT, 'userguide.pdf'));

// Smoke test of the packaged copy, with the bundled runtime.
const smoke = spawnSync(path.join(OUT, 'node.exe'), ['-e', "const D=require('./app/node_modules/better-sqlite3-multiple-ciphers');const d=new D(':memory:');d.pragma(\"cipher='sqlcipher'\");console.log(d.prepare('select sqlite_version() v').get().v);require('./app/dist/src/core/vault');"], { cwd: OUT, encoding: 'utf8' });
if (smoke.status !== 0) throw new Error(`packaged copy does not start:\n${smoke.stderr}`);

// Desktop app: the Electron 22 window shell (desktop/), unless --no-desktop or Electron is not installed.
// Electron only draws the window; the Studio server still runs on node.exe above, so nothing native is rebuilt.
const electronDist = nm(path.join('electron', 'dist'));
if (!process.argv.includes('--no-desktop')) {
  if (fs.existsSync(path.join(electronDist, 'electron.exe'))) {
    const D = path.join(OUT, 'desktop');
    copy(electronDist, D, (f) => !/default_app\.asar$/i.test(f));
    fs.renameSync(path.join(D, 'electron.exe'), path.join(D, 'DPLS Studio.exe'));
    // Electron fuses (the byte switches @electron/fuses edits): turn off RunAsNode (ELECTRON_RUN_AS_NODE would make the
    // signed-looking exe a plain Node), NODE_OPTIONS and --inspect, so nothing outside the app can run code in it.
    // Layout after the sentinel: version 1, count, then one '0'/'1' per fuse in a fixed order.
    const exe = path.join(D, 'DPLS Studio.exe');
    const bin = fs.readFileSync(exe);
    const sentinel = Buffer.from('dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX');
    const at = bin.indexOf(sentinel);
    if (at < 0 || bin.indexOf(sentinel, at + 1) >= 0 || bin[at + sentinel.length] !== 1) throw new Error('Electron fuse wire not found (unexpected Electron build)');
    const fuses = at + sentinel.length + 2;
    if (bin[at + sentinel.length + 1] < 4) throw new Error('Electron fuse wire too short');
    for (const i of [0, 2, 3]) bin[fuses + i] = 0x30; // 0 RunAsNode, 2 EnableNodeOptionsEnvironmentVariable, 3 EnableNodeCliInspectArguments
    fs.writeFileSync(exe, bin);
    for (const f of ['main.js', 'preload.js', 'unlock.html', 'unlock.js', 'unlock.css', 'package.json']) {
      copy(path.join(ROOT, 'desktop', f), path.join(D, 'resources', 'app', f));
    }
    fs.writeFileSync(path.join(OUT, 'dpls-studio.cmd'), '@echo off\r\nstart "" "%~dp0desktop\\DPLS Studio.exe" %*\r\n');
    console.log(`  desktop app: Electron ${fs.readFileSync(path.join(electronDist, 'version'), 'utf8').trim()}`);
  } else console.log('  (Electron is not installed: the desktop app is left out; "npm install" adds it)');
}

// Checksums last, over everything else.
const files = walk(OUT);
fs.writeFileSync(path.join(OUT, 'SHA256SUMS.txt'), files.map((f) => `${sha256(path.join(OUT, f))}  ${f}`).join('\n') + '\n');
const bytes = files.reduce((n, f) => n + fs.statSync(path.join(OUT, f)).size, 0);
console.log(`${OUT}\n  ${files.length} files, ${(bytes / 1048576).toFixed(1)} MiB, SQLite ${smoke.stdout.trim()}, Node ${process.version}`);

if (process.argv.includes('--zip')) {
  const zip = `${OUT}.zip`;
  if (fs.existsSync(zip)) fs.unlinkSync(zip);
  const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', `Compress-Archive -Path '${OUT.replace(/'/g, "''")}' -DestinationPath '${zip.replace(/'/g, "''")}'`], { stdio: 'inherit' });
  if (r.status !== 0) throw new Error('Compress-Archive failed');
  console.log(`${zip}  sha256 ${sha256(zip)}`);
}
