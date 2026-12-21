/**
 * DPLS Management Studio, desktop edition (SRS §23): an Electron 22 window around the local Management Studio.
 *
 * Electron only draws the window. The Studio server runs as it always does, on the Node 12 runtime that ships with
 * DPLS (`dpls serve --port 0 --secrets-stdin`), so the native SQLCipher module never has to be rebuilt for Electron.
 * The vault passphrase goes to the server through a pipe, never the command line or the environment, and the server
 * stops when that pipe closes: closing or locking the window always shuts it down.
 *
 * Window security: sandboxed renderers, context isolation, no Node in pages; navigation is limited to the unlock page
 * and the local server; new windows are refused (https links open in the default browser); permission requests
 * (camera, notifications, ...) are refused; the unlock API answers only the unlock page.
 *
 * Plain JavaScript on purpose: it runs on Electron's own Node, outside the TypeScript build.
 */
'use strict';
const { app, BrowserWindow, Menu, dialog, ipcMain, session, shell } = require('electron');
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');

const UNLOCK_PAGE = path.join(__dirname, 'unlock.html');
const { fileURLToPath } = require('url');

/** True for the unlock page itself (file URLs differ in drive-letter case and escaping, so compare as paths). */
function isUnlockUrl(url) {
  if (typeof url !== 'string' || !/^file:/i.test(url)) return false;
  try {
    const p = path.resolve(fileURLToPath(url.replace(/[?#].*$/, '')));
    return process.platform === 'win32' ? p.toLowerCase() === UNLOCK_PAGE.toLowerCase() : p === UNLOCK_PAGE;
  } catch (e) {
    return false;
  }
}
const SELFTEST = process.argv.includes('--selftest');
// The self-test keeps its settings out of the user's profile when asked to.
if (SELFTEST && process.env.DPLS_DESKTOP_TEST_USER_DATA) app.setPath('userData', process.env.DPLS_DESKTOP_TEST_USER_DATA);

app.enableSandbox();
if (!SELFTEST && !app.requestSingleInstanceLock()) app.quit();

/** Where the Node 12 runtime and the DPLS command line are: the portable package, or a source checkout. */
function runtime() {
  const pkgRoot = path.resolve(__dirname, '..', '..', '..'); // <package>\desktop\resources\app
  const nodeExe = path.join(pkgRoot, 'node.exe');
  const pkgCli = path.join(pkgRoot, 'app', 'dist', 'src', 'cli.js');
  if (fs.existsSync(nodeExe) && fs.existsSync(pkgCli)) return { node: nodeExe, cli: pkgCli, guide: path.join(pkgRoot, 'userguide.pdf') };
  const repo = path.resolve(__dirname, '..');
  return {
    node: process.env.DPLS_NODE || 'node',
    cli: process.env.DPLS_CLI || path.join(repo, 'dist', 'src', 'cli.js'),
    guide: path.join(repo, 'userguide.pdf'),
  };
}

// ------------------------------------------------------------ settings (last workspace only)

const settingsFile = () => path.join(app.getPath('userData'), 'settings.json');
function loadSettings() {
  try {
    return JSON.parse(fs.readFileSync(settingsFile(), 'utf8'));
  } catch (e) {
    return {};
  }
}
function saveSettings(s) {
  try {
    fs.mkdirSync(path.dirname(settingsFile()), { recursive: true });
    fs.writeFileSync(settingsFile(), JSON.stringify(s, null, 2));
  } catch (e) {
    // not worth failing for
  }
}

// ------------------------------------------------------------ the Studio server (child process)

let server = null; // { child, url, stopping }
const liveChildren = new Set(); // every server process still running (the self-test checks none is left behind)
let win = null;

function isWorkspace(dir) {
  return typeof dir === 'string' && fs.existsSync(path.join(dir, 'workspace.json')) && fs.existsSync(path.join(dir, 'vault.cbor'));
}

function startServer(workspace, passphrase, recoveryPassphrase) {
  return new Promise((resolve, reject) => {
    const rt = runtime();
    const child = spawn(rt.node, [rt.cli, 'serve', '--ws', workspace, '--port', '0', '--host', '127.0.0.1', '--secrets-stdin'], {
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
      env: Object.assign({}, process.env, { DPLS_PASSPHRASE: '', DPLS_RECOVERY_PASSPHRASE: '' }),
    });
    let out = '';
    let err = '';
    let done = false;
    // A child that failed to start (or died) makes writes to its stdin fail with EPIPE/EOF. Without a listener that
    // error would be an uncaught exception in the main process; the 'error' and 'exit' handlers below report it.
    child.stdin.on('error', () => undefined);
    liveChildren.add(child);
    child.on('exit', () => liveChildren.delete(child));
    child.on('error', () => liveChildren.delete(child));
    const timer = setTimeout(() => finish(new Error('the Studio did not start within two minutes')), 120000);
    function finish(e, url) {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (e) {
        try {
          child.stdin.end();
        } catch (x) {
          // already gone
        }
        setTimeout(() => child.exitCode === null && child.kill(), 3000);
        reject(e);
      } else resolve({ child, url, stopping: false });
    }
    child.on('error', (e) => finish(new Error(`cannot start ${rt.node}: ${e.message}`)));
    child.stdout.on('data', (d) => {
      out += d.toString('utf8');
      const m = /DPLS Management Studio: (http:\/\/127\.0\.0\.1:\d+)\//.exec(out);
      if (m) finish(null, m[1]);
    });
    child.stderr.on('data', (d) => {
      err += d.toString('utf8');
    });
    child.on('exit', (code) => {
      if (!done) finish(new Error((err || out).trim().split(/\r?\n/).pop() || `the Studio stopped (exit code ${code})`));
      else if (server && server.child === child && !server.stopping) {
        server = null;
        if (win && !win.isDestroyed()) {
          win.loadFile(UNLOCK_PAGE);
          dialog.showMessageBox(win, { type: 'error', title: 'DPLS Studio', message: 'The Studio server stopped unexpectedly.', detail: (err || '').trim().slice(-2000) });
        }
      }
    });
    child.stdin.write(JSON.stringify({ passphrase, recoveryPassphrase: recoveryPassphrase || '' }) + '\n');
  });
}

/** Closes the server's stdin (it shuts down cleanly) and waits for it to exit; kills it after 15 s. */
function stopServer() {
  const s = server;
  server = null;
  if (!s) return Promise.resolve();
  s.stopping = true;
  return new Promise((resolve) => {
    if (s.child.exitCode !== null) return resolve();
    const t = setTimeout(() => {
      s.child.kill();
      resolve();
    }, 15000);
    s.child.once('exit', () => {
      clearTimeout(t);
      resolve();
    });
    s.child.stdin.end();
  });
}

// ------------------------------------------------------------ window

function allowedUrl(url) {
  if (isUnlockUrl(url)) return true;
  return !!server && (url === server.url || url.startsWith(server.url + '/'));
}

function hardenSession() {
  session.defaultSession.setPermissionRequestHandler((wc, permission, cb) => cb(false));
  session.defaultSession.setPermissionCheckHandler(() => false);
  app.on('web-contents-created', (e, wc) => {
    wc.on('will-navigate', (ev, url) => {
      if (!allowedUrl(url)) ev.preventDefault();
    });
    wc.on('will-redirect', (ev, url) => {
      if (!allowedUrl(url)) ev.preventDefault();
    });
    wc.on('will-attach-webview', (ev) => ev.preventDefault());
    wc.setWindowOpenHandler(({ url }) => {
      if (/^https:\/\//i.test(url)) shell.openExternal(url);
      return { action: 'deny' };
    });
  });
}

function createWindow() {
  win = new BrowserWindow({
    width: 1320,
    height: 880,
    minWidth: 900,
    minHeight: 600,
    title: 'DPLS Management Studio',
    show: !SELFTEST,
    backgroundColor: '#f6f7f9',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webviewTag: false,
      spellcheck: false,
      devTools: !!process.env.DPLS_DESKTOP_DEBUG,
    },
  });
  win.loadFile(UNLOCK_PAGE);
  win.on('closed', () => {
    win = null;
  });
}

async function lock() {
  await unlocking; // an unlock still in progress must not leave a server running behind the lock
  await stopServer();
  if (win && !win.isDestroyed()) win.loadFile(UNLOCK_PAGE);
}

function buildMenu() {
  const rt = runtime();
  Menu.setApplicationMenu(
    Menu.buildFromTemplate([
      {
        label: '&File',
        submenu: [
          { label: 'Lock', accelerator: 'CmdOrCtrl+L', click: () => lock() },
          { type: 'separator' },
          { role: 'quit', label: 'Exit' },
        ],
      },
      { label: '&Edit', submenu: [{ role: 'undo' }, { role: 'redo' }, { type: 'separator' }, { role: 'cut' }, { role: 'copy' }, { role: 'paste' }, { role: 'selectAll' }] },
      {
        label: '&View',
        submenu: [
          { role: 'reload' },
          { type: 'separator' },
          { role: 'resetZoom' },
          { role: 'zoomIn' },
          { role: 'zoomOut' },
          { type: 'separator' },
          { role: 'togglefullscreen' },
        ].concat(process.env.DPLS_DESKTOP_DEBUG ? [{ role: 'toggleDevTools' }] : []),
      },
      {
        label: '&Help',
        submenu: [
          { label: 'User guide', enabled: fs.existsSync(rt.guide), click: () => shell.openPath(rt.guide) },
          { label: 'About', click: () => dialog.showMessageBox(win, { title: 'DPLS Studio', message: `DPLS Management Studio ${app.getVersion()}`, detail: `Electron ${process.versions.electron}` }) },
        ],
      },
    ]),
  );
}

// ------------------------------------------------------------ the unlock page's API

function fromUnlockPage(event) {
  return !!event.senderFrame && event.senderFrame === win.webContents.mainFrame && isUnlockUrl(event.senderFrame.url);
}

ipcMain.handle('dpls:state', (event) => {
  if (!fromUnlockPage(event)) throw new Error('not allowed');
  return { lastWorkspace: loadSettings().lastWorkspace || '' };
});

ipcMain.handle('dpls:choose-workspace', async (event) => {
  if (!fromUnlockPage(event)) throw new Error('not allowed');
  const r = await dialog.showOpenDialog(win, { title: 'Choose the DPLS workspace folder', properties: ['openDirectory'] });
  if (r.canceled || !r.filePaths[0]) return null;
  return { path: r.filePaths[0], valid: isWorkspace(r.filePaths[0]) };
});

// One unlock at a time: two overlapping calls would otherwise start two servers, and the first one would keep running
// with the vault open, out of reach of File > Lock.
let unlocking = Promise.resolve();

ipcMain.handle('dpls:unlock', (event, req) => {
  if (!fromUnlockPage(event)) throw new Error('not allowed');
  return unlock(req);
});

async function unlock(req) {
  if (!req || typeof req.workspace !== 'string' || typeof req.passphrase !== 'string') return { ok: false, error: 'missing workspace or passphrase' };
  if (!isWorkspace(req.workspace)) return { ok: false, error: 'that folder is not a DPLS workspace (no workspace.json and vault.cbor)' };
  const run = unlocking.then(async () => {
    if (server) await stopServer();
    try {
      server = await startServer(req.workspace, req.passphrase, typeof req.recoveryPassphrase === 'string' ? req.recoveryPassphrase : '');
    } catch (e) {
      return { ok: false, error: e.message };
    }
    saveSettings(Object.assign(loadSettings(), { lastWorkspace: req.workspace }));
    // Navigate after the reply has gone back to the unlock page (setImmediate runs after the IPC reply is sent).
    const url = server.url + '/';
    setImmediate(() => win && !win.isDestroyed() && server && server.url + '/' === url && win.loadURL(url));
    return { ok: true };
  });
  unlocking = run.then(() => undefined);
  return run;
}

// ------------------------------------------------------------ self-test (automated check of the packaged app)

const trace = (step) => process.env.DPLS_DESKTOP_DEBUG && process.stderr.write(`selftest: ${step}
`);

async function selftest() {
  const report = { electron: process.versions.electron, chrome: process.versions.chrome };
  const ws = process.env.DPLS_DESKTOP_TEST_WS;
  const pass = process.env.DPLS_DESKTOP_TEST_PASSPHRASE;
  const wc = win.webContents;
  const waitLoad = () => new Promise((r) => wc.once('did-finish-load', r));
  const shots = process.env.DPLS_DESKTOP_TEST_SCREENSHOTS;
  const shot = async (name) => {
    if (!shots) return;
    await new Promise((r) => setTimeout(r, 700));
    fs.writeFileSync(path.join(shots, name + '.png'), (await wc.capturePage()).toPNG());
  };
  try {
    await waitLoad();
    trace('unlockPage');
    report.unlockPage = isUnlockUrl(wc.getURL());
    trace('unlockApi');
    report.unlockApi = await wc.executeJavaScript('typeof window.dplsDesktop === "object" && typeof window.dplsDesktop.unlock === "function"');
    await shot('unlock');
    trace('nodeInUnlockPage');
    report.nodeInUnlockPage = await wc.executeJavaScript('typeof require !== "undefined" || typeof process !== "undefined"');
    trace('wrongPassphrase');
    report.wrongPassphrase = await wc.executeJavaScript(`window.dplsDesktop.unlock(${JSON.stringify({ workspace: ws, passphrase: 'not the passphrase 1' })})`);
    trace('notAWorkspace');
    report.notAWorkspace = await wc.executeJavaScript(`window.dplsDesktop.unlock(${JSON.stringify({ workspace: path.dirname(ws), passphrase: pass })})`);
    const loaded = waitLoad();
    trace('unlock');
    report.unlock = await wc.executeJavaScript(`window.dplsDesktop.unlock(${JSON.stringify({ workspace: ws, passphrase: pass })})`);
    await loaded;
    trace('studioUrl');
    report.studioUrl = /^http:\/\/127\.0\.0\.1:\d+\/$/.test(wc.getURL());
    trace('title');
    report.title = await wc.executeJavaScript('document.title');
    await shot('studio');
    trace('unlockApiOnStudio');
    report.unlockApiOnStudio = await wc.executeJavaScript('typeof window.dplsDesktop');
    trace('nodeInStudio');
    report.nodeInStudio = await wc.executeJavaScript('typeof require !== "undefined" || typeof process !== "undefined"');
    trace('apiBeforeSignIn');
    report.apiBeforeSignIn = await wc.executeJavaScript('fetch("/api/v1/auth/me").then((r) => r.status)');
    if (process.env.DPLS_DESKTOP_TEST_ADMIN_PASSWORD) {
      const login = JSON.stringify({ username: 'admin', password: process.env.DPLS_DESKTOP_TEST_ADMIN_PASSWORD });
      report.signedInAs = await wc.executeJavaScript(`fetch("/api/v1/auth/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: ${JSON.stringify(login)} })
        .then((r) => r.json()).then((j) => fetch("/api/v1/auth/me", { headers: { Authorization: "Bearer " + (j.token || (j.data && j.data.token)) } }))
        .then((r) => r.json()).then((j) => (j.username || (j.data && j.data.username) || JSON.stringify(j)))`);
    }
    await wc.executeJavaScript('location.href = "https://example.com/"; 1');
    await new Promise((r) => setTimeout(r, 500));
    trace('blockedNavigation');
    report.blockedNavigation = /^http:\/\/127\.0\.0\.1:\d+\//.test(wc.getURL());
    trace('popupBlocked');
    report.popupBlocked = await wc.executeJavaScript('window.open("http://127.0.0.1:1/") === null');
    // Two overlapping unlocks leave exactly one server; a runtime that cannot start is reported, not a crash.
    const both = await Promise.all([unlock({ workspace: ws, passphrase: pass }), unlock({ workspace: ws, passphrase: pass })]);
    trace('overlappingUnlocks');
    report.overlappingUnlocks = { results: both.map((r) => r.ok), liveServers: liveChildren.size };
    await new Promise((r) => setTimeout(r, 1500));
    const child = server.child;
    await lock();
    trace('liveServersAfterLock');
    report.liveServersAfterLock = liveChildren.size;
    const saved = process.env.DPLS_NODE;
    process.env.DPLS_NODE = path.join(__dirname, 'no-such-node.exe');
    // (only from a source checkout: the packaged app always uses its own node.exe)
    trace('missingRuntime');
    report.missingRuntime = runtime().node === process.env.DPLS_NODE ? await unlock({ workspace: ws, passphrase: pass }) : 'packaged';
    if (saved === undefined) delete process.env.DPLS_NODE;
    else process.env.DPLS_NODE = saved;
    trace('serverStoppedOnLock');
    report.serverStoppedOnLock = child.exitCode !== null;
    trace('serverExitCode');
    report.serverExitCode = child.exitCode;
  } catch (e) {
    trace('error');
    report.error = e.stack || e.message;
  }
  process.stdout.write('DPLS-SELFTEST ' + JSON.stringify(report) + '\n');
  app.exit(0);
}

// ------------------------------------------------------------ lifecycle

app.on('second-instance', () => {
  if (win) {
    if (win.isMinimized()) win.restore();
    win.focus();
  }
});

app.whenReady().then(() => {
  hardenSession();
  buildMenu();
  createWindow();
  if (SELFTEST) selftest();
});

let quitting = false;
app.on('before-quit', (e) => {
  if (quitting || !server) return;
  e.preventDefault();
  quitting = true;
  stopServer().then(() => app.quit());
});

app.on('window-all-closed', () => app.quit());
