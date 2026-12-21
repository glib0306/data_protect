'use strict';
(function () {
  const $ = (id) => document.getElementById(id);
  const api = window.dplsDesktop;
  const error = (msg) => {
    $('error').textContent = msg || '';
    $('error').hidden = !msg;
  };
  if (!api) {
    error('This page only works inside the DPLS desktop app.');
    return;
  }
  api.state().then((s) => {
    if (s.lastWorkspace) $('ws').value = s.lastWorkspace;
    (s.lastWorkspace ? $('pass') : $('ws')).focus();
  });
  $('browse').addEventListener('click', async () => {
    const r = await api.chooseWorkspace();
    if (!r) return;
    $('ws').value = r.path;
    error(r.valid ? '' : 'That folder is not a DPLS workspace (it has no workspace.json and vault.cbor).');
    $('pass').focus();
  });
  $('form').addEventListener('submit', async (e) => {
    e.preventDefault();
    error('');
    $('unlock').disabled = true;
    $('unlock').textContent = 'Unlocking…';
    try {
      const r = await api.unlock({ workspace: $('ws').value.trim(), passphrase: $('pass').value, recoveryPassphrase: $('rec').value });
      if (!r.ok) {
        error(/BAD_PASSPHRASE/.test(r.error) ? 'Wrong passphrase, or the vault has been modified.' : r.error);
        $('pass').select();
      }
    } catch (x) {
      error(x.message);
    } finally {
      $('pass').value = '';
      $('rec').value = '';
      $('unlock').disabled = false;
      $('unlock').textContent = 'Unlock';
    }
  });
})();
