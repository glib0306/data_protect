/**
 * The unlock page's only bridge to the main process. Exposed on the local unlock page alone: the Management Studio
 * pages (served by the local server) get nothing, and the main process checks the sender of every call as well.
 */
'use strict';
const { contextBridge, ipcRenderer } = require('electron');

if (location.protocol === 'file:' && /\/unlock\.html$/.test(location.pathname)) {
  contextBridge.exposeInMainWorld('dplsDesktop', {
    state: () => ipcRenderer.invoke('dpls:state'),
    chooseWorkspace: () => ipcRenderer.invoke('dpls:choose-workspace'),
    unlock: (req) => ipcRenderer.invoke('dpls:unlock', {
      workspace: String(req && req.workspace),
      passphrase: String(req && req.passphrase),
      recoveryPassphrase: req && req.recoveryPassphrase ? String(req.recoveryPassphrase) : '',
    }),
  });
}
