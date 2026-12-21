# DPLS Studio desktop app

A desktop window for the Management Studio, built on **Electron 22.3.27** (Chromium 108). It runs alongside the Node 12 runtime and does not replace it.

## How it works

```
DPLS Studio.exe (Electron main process, desktop/main.js)
  │  1. shows desktop/unlock.html: choose the workspace folder, type the vault passphrase
  │  2. starts   node.exe app\dist\src\cli.js serve --ws <folder> --port 0 --secrets-stdin
  │     and writes one JSON line on the server's stdin: {"passphrase": "..."}
  │  3. reads "DPLS Management Studio: http://127.0.0.1:<port>/" from its stdout
  └─ 4. loads that URL in the window; the usual sign-in page follows
```

- **The Studio server is the ordinary `dpls serve`.** It runs on the Node 12 runtime that ships in the package, so the native SQLCipher module is used as built. Nothing is rebuilt for Electron's ABI.
- **The passphrase is never put on a command line or in the environment.** The server reads it from the first stdin line (`--secrets-stdin`). `DPLS_PASSPHRASE` and `DPLS_RECOVERY_PASSPHRASE` are cleared in the child's environment. Only the folder path is remembered (`%APPDATA%\DPLS Studio\settings.json`).
- **The server runs on a free port bound to 127.0.0.1** (`--port 0`). It stops when the window locks (File > Lock, Ctrl+L) or closes: the app closes the server's stdin and the server shuts down cleanly. It is killed only if it has not exited after 15 seconds.

Any supervising program can use `--secrets-stdin` the same way. It writes one line `{"passphrase":"...","recoveryPassphrase":"..."}` and keeps the pipe open. `recoveryPassphrase` is optional and turns on scheduled backups, the same as `DPLS_RECOVERY_PASSPHRASE`. **The server stops when its stdin closes.** So `echo ... | dpls serve` starts the server and then stops it straight away.

## Hardening

- Every renderer runs sandboxed (`app.enableSandbox()`), with `contextIsolation` on and `nodeIntegration` off.
- The preload script exposes `window.dplsDesktop` (state, choose workspace, unlock) **only on the local unlock page**. Studio pages get no desktop API. Every IPC call is checked to come from the main frame of the unlock page.
- The window can only show the unlock page and the server's own origin. Other navigation is blocked, pop-ups are denied, and `https:` links open in the default browser. Permission requests (camera, notifications and so on) are refused.
- The unlock page has a strict CSP: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'`. The Studio pages keep the server's own CSP.
- Developer tools are off unless `DPLS_DESKTOP_DEBUG=1` is set.
- In the packaged `DPLS Studio.exe`, `scripts/package.js` turns off three Electron fuses: `RunAsNode`, `EnableNodeOptionsEnvironmentVariable` and `EnableNodeCliInspectArguments`. So `ELECTRON_RUN_AS_NODE`, `NODE_OPTIONS` and `--inspect` cannot turn the signed app into a general Node runtime or attach a debugger to it.
- Unlocking twice at once (a double click) starts only one server, and Lock stops every server the app started. If the server cannot start, the unlock page shows the error.

**Support status.** Electron 22 reached end of life in October 2023 and gets no more security fixes. The risk is limited because the window shows only local content: the bundled unlock page and the Studio served from 127.0.0.1. It never loads remote pages. Current Electron releases need a newer Node on the build machine for `npm install` (Electron 45 needs Node 22.12 or later). The packaged server would stay on Node 12, and `main.js` uses no API specific to Electron 22. See `docs/SECURITY_REVIEW.md`.

## Running it

| From | Command |
|---|---|
| Portable package | `dpls-studio.cmd`, or `desktop\DPLS Studio.exe` |
| Installed package | Start menu > DPLS > **DPLS Studio** |
| Source checkout | `npm run build`, then `npm run desktop` at the root, `npm start` in `desktop/`, or `npx electron desktop` (uses `node` on PATH and `dist/src/cli.js`; override with `DPLS_NODE` and `DPLS_CLI`) |

This folder has no dependencies and no `node_modules` of its own. Electron and everything else come from the project's root `node_modules`, so run `npm install` at the root, never here. See "One shared node_modules" in the [main README](../README.md).

`node scripts/package.js` adds the app to the package when Electron is installed in the root `node_modules` (`--no-desktop` leaves it out; it adds about 220 MB). The executable keeps Electron's icon, because changing it would need another tool (rcedit).

## Self-test

```sh
DPLS_DESKTOP_TEST_WS=<workspace> DPLS_DESKTOP_TEST_PASSPHRASE=<passphrase> \
DPLS_DESKTOP_TEST_ADMIN_PASSWORD=<admin password> npx electron desktop --selftest
```

`npm run desktop:selftest` at the root, or `npm run selftest` in `desktop/`, runs the same command.

It drives the real window and prints one line `DPLS-SELFTEST {...}` with the results:

- the unlock page and its API;
- no Node in any page;
- a wrong passphrase and a folder that is not a workspace are refused;
- unlock and sign-in work;
- the API returns 401 before sign-in;
- navigation and pop-ups are blocked;
- the server stops on lock.

`DPLS_DESKTOP_TEST_SCREENSHOTS=<folder>` also saves screenshots. `test/desktop.test.ts` runs it as part of `npm test` on Windows.
