/* DPLS Management Studio — single-page UI over the local REST API.
 * Rules: no innerHTML with data (XSS), no inline handlers (strict CSP), token kept in sessionStorage only. */
'use strict';
(function () {
  const API = '/api/v1';
  const state = {
    token: sessionStorage.getItem('dpls.token'),
    user: null,
    lang: localStorage.getItem('dpls.lang') || 'en',
    currencies: {},
  };
  const T = (k) => (window.DPLS_I18N[state.lang] || window.DPLS_I18N.en)[k] || window.DPLS_I18N.en[k] || k;
  const can = (p) => !!state.user && state.user.permissions.includes(p);

  // ------------------------------------------------------------------ DOM helpers
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else if (k === 'value') el.value = v;
      else if (k === 'style') el.style.cssText = v; // CSSOM, permitted by the strict CSP (attributes are not)
      else el.setAttribute(k, v === true ? '' : String(v));
    }
    for (const kid of kids.flat(Infinity)) if (kid !== null && kid !== undefined && kid !== false) el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    return el;
  }
  const $app = () => document.getElementById('app');
  function toast(msg, kind) {
    document.querySelectorAll('.toast').forEach((t) => t.remove());
    const t = h('div', { class: `toast ${kind || 'ok'}`, role: kind === 'err' ? 'alert' : 'status' }, msg);
    document.body.append(t);
    setTimeout(() => t.remove(), kind === 'err' ? 8000 : 3500);
  }
  const fmtDate = (v) => (v === null || v === undefined ? '—' : new Date(typeof v === 'number' ? v * 1000 : v).toLocaleString());
  const fmtDay = (v) => (v === null || v === undefined ? 'never' : new Date(typeof v === 'number' ? v * 1000 : v).toLocaleDateString());
  function money(minor, cur) {
    const d = state.currencies[cur] ?? 2;
    try {
      return new Intl.NumberFormat(state.lang, { style: 'currency', currency: cur, minimumFractionDigits: d, maximumFractionDigits: d }).format(minor / 10 ** d);
    } catch (e) {
      return `${(minor / 10 ** d).toFixed(d)} ${cur}`;
    }
  }
  const toMinor = (text, cur) => Math.round(parseFloat(String(text).replace(',', '.')) * 10 ** (state.currencies[cur] ?? 2));
  const statusChip = (s) => h('span', { class: `chip ${['active', 'paid', 'valid', 'done', 'ok'].includes(s) ? 'ok' : ['revoked', 'cancelled', 'failed', 'deactivated', 'suspended', 'refunded'].includes(s) ? 'bad' : 'warn'}` }, s);

  function table(cols, rows, empty) {
    if (!rows || rows.length === 0) return h('p', { class: 'muted' }, empty || T('none'));
    return h('div', { style: 'overflow-x:auto' }, h('table', {},
      h('thead', {}, h('tr', {}, cols.map((c) => h('th', { class: c.num ? 'num' : '' }, c.label)))),
      h('tbody', {}, rows.map((r) => h('tr', {}, cols.map((c) => h('td', { class: (c.num ? 'num ' : '') + (c.mono ? 'mono' : '') }, c.render ? c.render(r) : r[c.key] ?? '—')))))));
  }
  const panel = (title, ...kids) => h('section', { class: 'panel' }, title ? h('h2', {}, title) : null, ...kids);
  const field = (label, input) => h('label', {}, label, input);
  function formValues(form) {
    const o = {};
    for (const el of form.elements) if (el.name) o[el.name] = el.type === 'checkbox' ? el.checked : el.value.trim();
    return o;
  }
  function busyForm(form, fn) {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const btns = form.querySelectorAll('button');
      btns.forEach((b) => (b.disabled = true));
      try {
        await fn(formValues(form), form);
      } catch (err) {
        toast(err.message, 'err');
      } finally {
        btns.forEach((b) => (b.disabled = false));
      }
    });
    return form;
  }
  const b64 = (buf) => { let s = ''; const a = new Uint8Array(buf); for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode.apply(null, a.subarray(i, i + 0x8000)); return btoa(s); };
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  function download(name, data, type) {
    const url = URL.createObjectURL(new Blob([data], { type: type || 'application/octet-stream' }));
    const a = h('a', { href: url, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  const readFile = (input) => new Promise((res, rej) => {
    const f = input.files && input.files[0];
    if (!f) return rej(new Error('choose a file first'));
    const r = new FileReader();
    r.onload = () => res(b64(r.result));
    r.onerror = () => rej(r.error);
    r.readAsArrayBuffer(f);
  });

  // ------------------------------------------------------------------ API
  async function api(method, path, body, raw) {
    const res = await fetch(API + path, {
      method,
      headers: { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...(state.token ? { Authorization: 'Bearer ' + state.token } : {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      cache: 'no-store',
    });
    if (res.status === 401 && path !== '/auth/login') {
      logout(true);
      throw new Error('Your session ended. Please sign in again.');
    }
    if (raw && res.ok) return res;
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error((data.error && data.error.message) || `HTTP ${res.status}`);
    return data;
  }
  const GET = (p) => api('GET', p);
  /** Download a document the server renders (PDF, Excel, CSV). */
  async function fetchDoc(path, name) {
    const res = await api('GET', path, undefined, true);
    download(name, await res.blob(), res.headers.get('Content-Type') || 'application/octet-stream');
  }
  const docBtn = (label, path, name) => h('button', { type: 'button', onclick: () => fetchDoc(path, name).catch((e) => toast(e.message, 'err')) }, label);
  async function upload(file) {
    const res = await fetch(`${API}/import-files/${encodeURIComponent(file.name)}`, {
      method: 'PUT', body: file, cache: 'no-store', headers: { 'Content-Type': 'application/octet-stream', Authorization: 'Bearer ' + state.token },
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error((data.error && data.error.message) || `HTTP ${res.status}`);
    return data;
  }
  const fmtSize = (n) => (n >= 1 << 30 ? (n / (1 << 30)).toFixed(2) + ' GiB' : n >= 1 << 20 ? (n / (1 << 20)).toFixed(1) + ' MiB' : n >= 1024 ? (n / 1024).toFixed(1) + ' KiB' : n + ' B');
  const POST = (p, b) => api('POST', p, b || {});

  function logout(expired) {
    if (state.token && !expired) api('POST', '/auth/logout', {}).catch(() => {});
    state.token = null;
    state.user = null;
    sessionStorage.removeItem('dpls.token');
    render();
  }

  // ------------------------------------------------------------------ shell
  const PAGES = [
    { id: 'dashboard', label: 'dashboard', perm: 'reports.read', view: viewDashboard },
    { id: 'studio', label: 'databaseStudio', perm: 'assets.read', view: viewStudio },
    { id: 'products', label: 'products', perm: 'products.read', view: viewProducts },
    { id: 'customers', label: 'customers', perm: 'customers.read', view: viewCustomers },
    { id: 'sales', label: 'sales', perm: 'sales.read', view: viewSales },
    { id: 'licensing', label: 'devices', perm: 'licenses.read', view: viewLicensing },
    { id: 'packages', label: 'packages', perm: 'products.read', view: viewPackages },
    { id: 'distributors', label: 'distributors', perm: 'distributors.manage', view: viewDistributors },
    { id: 'reports', label: 'reports', perm: 'reports.read', view: viewReports },
    { id: 'audit', label: 'audit', perm: 'audit.read', view: viewAudit },
    { id: 'users', label: 'users', perm: 'users.manage', view: viewUsers },
    { id: 'settings', label: 'settings', perm: 'settings.manage', view: viewSettings },
    { id: 'backups', label: 'backups', perm: 'keys.manage', view: viewBackups },
  ];

  function applyTheme() {
    const t = localStorage.getItem('dpls.theme') || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    document.documentElement.dataset.theme = t;
    document.documentElement.lang = state.lang;
  }

  async function render() {
    applyTheme();
    const root = $app();
    root.replaceChildren();
    if (!state.token) return root.append(viewLogin());
    if (!state.user) {
      try {
        state.user = await GET('/auth/me');
        if (state.user.permissions.includes('sales.read')) for (const c of await GET('/currencies')) state.currencies[c.code] = c.minor_units;
      } catch (e) {
        return;
      }
    }
    const pages = PAGES.filter((p) => can(p.perm));
    const current = (location.hash.slice(2).split('/')[0]) || (pages[0] && pages[0].id);
    const page = pages.find((p) => p.id === current) || pages[0];
    const main = h('main', { class: 'main', id: 'main' });
    root.append(h('div', { class: 'layout' },
      h('nav', { class: 'side', 'aria-label': 'Main' },
        h('div', { class: 'brand' }, 'DPLS', h('small', {}, 'Management Studio')),
        h('div', { class: 'nav' }, pages.map((p) => h('a', { href: `#/${p.id}`, class: p === page ? 'active' : '', 'aria-current': p === page ? 'page' : null }, T(p.label))))),
      main));
    if (!page) return main.append(panel(null, h('p', {}, 'Your account has no permissions yet. Ask an administrator to assign a role.')));
    const lang = h('select', { 'aria-label': T('language'), onchange: (e) => { state.lang = e.target.value; localStorage.setItem('dpls.lang', state.lang); render(); } },
      Object.keys(window.DPLS_I18N).map((l) => h('option', { value: l, selected: l === state.lang }, l.toUpperCase())));
    const theme = h('button', { type: 'button', title: T('theme'), onclick: () => { localStorage.setItem('dpls.theme', document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'); applyTheme(); } }, '◐');
    main.append(h('div', { class: 'topbar' }, h('h1', {}, T(page.label)), h('span', { class: 'who' }, state.user.username), lang, theme, h('button', { type: 'button', onclick: () => logout() }, T('signOut'))));
    const body = h('div', {});
    main.append(body);
    try {
      await page.view(body, location.hash.slice(2).split('/').slice(1));
    } catch (e) {
      body.append(panel(null, h('p', { class: 'chip bad' }, e.message)));
    }
  }
  window.addEventListener('hashchange', render);

  function viewLogin() {
    const form = busyForm(h('form', {},
      field(T('username'), h('input', { name: 'username', autocomplete: 'username', required: true, autofocus: true })),
      field(T('password'), h('input', { name: 'password', type: 'password', autocomplete: 'current-password', required: true })),
      h('button', { class: 'primary', type: 'submit' }, T('signIn'))), async (v) => {
      const r = await api('POST', '/auth/login', v);
      state.token = r.token;
      sessionStorage.setItem('dpls.token', r.token);
      location.hash = '#/';
      render();
    });
    return h('div', { class: 'login' }, h('div', { class: 'panel' }, h('h1', { style: 'margin-top:0' }, 'DPLS'), h('p', { class: 'muted' }, 'Management Studio — offline'), form));
  }

  // ------------------------------------------------------------------ pages
  async function viewDashboard(el) {
    const d = await GET('/reports/dashboard');
    const sum = (list) => (list.length ? list.map((x) => money(x.received_minor, x.currency)).join(' · ') : '—');
    const kpi = (l, v) => h('div', { class: 'kpi' }, h('div', { class: 'l' }, l), h('div', { class: 'v' }, v));
    el.append(h('div', { class: 'grid kpis' },
      kpi(T('activeLicenses'), d.licenses.active), kpi(T('expiring30'), d.licenses.expiringIn30Days), kpi(T('expiredLicenses'), d.licenses.expired),
      kpi(T('revokedLicenses'), d.licenses.revoked), kpi(T('customersTotal'), d.customers.total), kpi(T('productsTotal'), d.products),
      kpi(T('protectedAssets'), d.protectedAssets), kpi(T('activeDevices'), d.devices)));
    el.append(h('div', { class: 'grid kpis', style: 'margin-top:12px' },
      kpi(T('receivedToday'), sum(d.salesReceived.today)), kpi(T('receivedMonth'), sum(d.salesReceived.month)),
      kpi(T('outstanding'), Object.keys(d.outstanding).length ? Object.entries(d.outstanding).map(([c, v]) => money(v, c)).join(' · ') : '—')));
    const exp = await GET('/reports/expiry?days=30');
    el.append(h('div', { style: 'height:16px' }), panel(T('expiring30'), table([
      { label: 'Licence', key: 'id', mono: true }, { label: 'Customer', key: 'name' }, { label: 'Product', key: 'product' }, { label: 'Edition', key: 'edition_code' },
      { label: 'Expires', render: (r) => fmtDay(r.not_after) }], exp)));
  }

  async function viewStudio(el) {
    const [files, assets, products] = await Promise.all([GET('/assets/files'), GET('/assets'), GET('/products')]);
    const isDb = (n) => /\.(sqlite|sqlite3|db)$/i.test(n);
    const convertible = (n) => /\.(csv|tsv|txt|json|ndjson|jsonl|xlsx|sql)$/i.test(n);
    const act = (label, fn, cls) => h('button', { type: 'button', class: cls, onclick: () => fn().catch((e) => toast(e.message, 'err')) }, label);
    const uploadForm = can('assets.protect') ? busyForm(h('form', { class: 'row' },
      field('Add files (SQLite, CSV, JSON, Excel .xlsx, MySQL dump .sql)', h('input', { type: 'file', name: 'files', multiple: true, required: true })),
      h('button', { class: 'primary' }, 'Upload')), async (v, form) => {
      for (const f of Array.from(form.elements.files.files)) {
        toast(`Uploading ${f.name} (${fmtSize(f.size)})…`);
        await upload(f);
      }
      toast('Upload complete');
      render();
    }) : null;
    el.append(panel('Source files', h('p', { class: 'muted' }, 'Files in the workspace folder ', h('span', { class: 'mono' }, 'import/'), '. Sources are opened read-only and never modified. Convert CSV, JSON, Excel or MySQL dumps to SQLite before protecting them.'),
      uploadForm, h('div', { style: 'height:10px' }),
      table([{ label: 'File', key: 'name', mono: true }, { label: 'Size', num: true, render: (r) => fmtSize(r.size) },
        { label: '', render: (r) => h('span', { class: 'tools' },
          isDb(r.name) ? h('button', { type: 'button', onclick: () => inspect(r.name) }, 'Inspect') : null,
          convertible(r.name) && can('assets.protect') ? act('Convert to SQLite', async () => {
            const c = await POST('/assets/convert', { file: r.name });
            toast(`${c.output}: ${c.tables.map((t) => `${t.name} (${t.rows} rows)`).join(', ')}${c.warnings && c.warnings.length ? ` — ${c.warnings.length} warning(s)` : ''}`);
            render();
          }) : null,
          can('assets.protect') ? act('Delete', async () => { if (confirm(`Delete ${r.name} from import/?`)) { await POST('/import-files/delete', { file: r.name }); render(); } }, 'danger') : null) }], files)));
    const dbFiles = files.filter((f) => isDb(f.name));
    if (dbFiles.length >= 2) {
      const cmpOut = h('div', {});
      el.append(panel('Compare two databases', busyForm(h('form', { class: 'row' },
        field('Older', h('select', { name: 'fileA' }, dbFiles.map((f) => h('option', {}, f.name)))),
        field('Newer', h('select', { name: 'fileB' }, dbFiles.map((f, i) => h('option', { selected: i === 1 }, f.name)))),
        h('button', { class: 'primary' }, 'Compare')), async (v) => {
        const c = await POST('/assets/compare', v);
        cmpOut.replaceChildren(
          h('p', {}, c.identical ? statusChip('ok') : statusChip('changed'), c.identical ? '  The databases hold the same data.' : '',
            c.tablesAdded.length ? `  New tables: ${c.tablesAdded.join(', ')}.` : '', c.tablesRemoved.length ? `  Removed tables: ${c.tablesRemoved.join(', ')}.` : ''),
          table([{ label: 'Table', key: 'table', mono: true }, { label: 'Rows before', key: 'rowsA', num: true }, { label: 'Rows after', key: 'rowsB', num: true },
            { label: 'Added', key: 'added', num: true }, { label: 'Removed', key: 'removed', num: true }, { label: 'Changed', key: 'changed', num: true }, { label: 'Unchanged', key: 'unchanged', num: true },
            { label: 'Schema', render: (t) => [t.columnsAdded.length ? `+${t.columnsAdded.join(', +')}` : '', t.columnsRemoved.length ? `−${t.columnsRemoved.join(', −')}` : '',
              t.columnsRetyped.map((x) => `${x.column}: ${x.from}→${x.to}`).join(', ')].filter(Boolean).join('  ') || '—' },
            { label: 'Matched by', render: (t) => t.key ? t.key.join(', ') : (t.note || 'whole row') }], c.tables, 'The two databases have no tables in common.'));
      }), cmpOut));
    }
    const out = h('div', {});
    el.append(out);
    if (can('assets.protect')) {
      const productSel = h('select', { name: 'productId', required: true }, products.map((p) => h('option', { value: p.id }, `${p.code} — ${p.name}`)));
      el.append(panel('Encrypt a file (.edb)', busyForm(h('form', { class: 'row' },
        field('File in import/', h('select', { name: 'file', required: true }, files.map((f) => h('option', {}, f.name)))),
        field('Asset id', h('input', { name: 'assetId', required: true, pattern: '[A-Za-z0-9._\\-]+', placeholder: 'maps-2026.1' })),
        field('Product', productSel),
        field('Algorithm', h('select', { name: 'alg' }, h('option', {}, 'AES-256-GCM'), h('option', {}, 'ChaCha20-Poly1305'))),
        h('button', { class: 'primary' }, 'Encrypt')), async (v) => {
        await POST('/encryption/jobs', { ...v, format: 'edb' });
        toast(`Encryption of ${v.assetId} started; follow it under Jobs`);
        render();
      })));
    }
    const jobs = await GET('/encryption/jobs');
    const pct = (j) => (j.progress_total > 0 ? Math.min(100, Math.floor((j.progress_done / j.progress_total) * 100)) : 0);
    el.append(panel('Jobs', table([{ label: 'Asset', key: 'asset_id', mono: true }, { label: 'Kind', key: 'kind' }, { label: 'Source', key: 'source', mono: true },
      { label: T('status'), render: (j) => statusChip(j.status) },
      { label: 'Progress', render: (j) => j.status === 'running' || j.status === 'queued' ? h('progress', { max: 100, value: pct(j), 'aria-label': `progress of ${j.asset_id}` }) : j.error ? h('span', { class: 'muted' }, j.error) : '—' },
      { label: 'Started', render: (j) => fmtDate(j.started_at) }, { label: 'By', key: 'started_by' },
      { label: '', render: (j) => (j.status === 'running' || j.status === 'queued') && can('assets.protect') ? act('Cancel', async () => { await POST(`/encryption/jobs/${j.id}/cancel`); render(); }, 'danger') : '' }], jobs.slice(0, 20))));
    if (jobs.some((j) => j.status === 'running' || j.status === 'queued')) {
      const here = location.hash;
      setTimeout(() => { if (location.hash === here && el.isConnected) render(); }, 1500);
    }
    el.append(panel('Protected assets', table([{ label: 'Asset', key: 'id', mono: true }, { label: 'Product', key: 'product' }, { label: 'Format', key: 'format' },
      { label: 'Algorithm', key: 'alg' }, { label: 'SHA-256', render: (r) => r.output_sha256.slice(0, 16) + '…', mono: true }, { label: 'Created', render: (r) => fmtDate(r.created_at) }], assets)));

    async function inspect(name) {
      const info = await POST('/assets/inspect', { file: name }).catch((e) => toast(e.message, 'err'));
      if (!info) return;
      out.replaceChildren();
      const checks = {};
      const rows = info.tables.map((t) => {
        const cb = h('input', { type: 'checkbox', checked: true, 'aria-label': `include ${t.name}` });
        const cols = h('input', { placeholder: 'all columns', 'aria-label': `columns of ${t.name}`, style: 'min-width:200px' });
        const where = h('input', { placeholder: "e.g. country = 'KE'", 'aria-label': `row filter for ${t.name}`, style: 'min-width:200px' });
        checks[t.name] = { cb, cols, where };
        return { ...t, cb, cols, where };
      });
      const productSel = h('select', {}, products.map((p) => h('option', { value: p.id }, `${p.code} — ${p.name}`)));
      const assetId = h('input', { placeholder: 'agri-db-2026.1', pattern: '[A-Za-z0-9._\\-]+' });
      const protect = h('button', { class: 'primary', type: 'button', onclick: async () => {
        const selection = rows.filter((r) => r.cb.checked).map((r) => ({
          table: r.name, ...(r.cols.value.trim() ? { columns: r.cols.value.split(',').map((s) => s.trim()).filter(Boolean) } : {}), ...(r.where.value.trim() ? { where: r.where.value.trim() } : {}),
        }));
        protect.disabled = true;
        try {
          await POST('/encryption/jobs', { file: name, assetId: assetId.value.trim(), productId: productSel.value, format: 'sqlcipher', selection });
          toast(`Protection of ${assetId.value.trim()} started; follow it under Jobs`);
          render();
        } catch (e) {
          toast(e.message, 'err');
        } finally {
          protect.disabled = false;
        }
      } }, 'Protect selected data (SQLCipher)');
      out.append(panel(`Inspection: ${name}`,
        h('p', {}, 'Integrity: ', statusChip(info.integrity[0] === 'ok' ? 'ok' : 'failed'), '  SQLite ', info.sqliteVersion, '  ·  ', info.sizeBytes.toLocaleString(), ' bytes  ·  FK violations: ', info.foreignKeyViolations),
        h('p', { class: 'mono' }, 'SHA-256 ', info.sha256),
        table([{ label: 'Ship', render: (r) => r.cb }, { label: 'Table', key: 'name', mono: true }, { label: 'Rows', key: 'rowCount', num: true },
          { label: 'Columns', render: (r) => r.columns.map((c) => c.name + (c.primaryKey ? '*' : '')).join(', ') },
          { label: 'Relations', render: (r) => r.foreignKeys.map((f) => `${f.column} → ${f.refTable}`).join(', ') || '—' },
          { label: 'Only columns', render: (r) => r.cols }, { label: 'Only rows where', render: (r) => r.where }], rows),
        can('assets.protect') ? h('div', { class: 'row', style: 'margin-top:12px' }, field('Asset id', assetId), field('Product', productSel), protect) : null,
        h('p', { class: 'muted' }, 'Only checked tables, listed columns and matching rows are copied into the encrypted product. Ship only what was purchased.')));
      out.scrollIntoView({ behavior: 'smooth' });
    }
  }

  async function viewProducts(el, [id]) {
    if (id) return viewProduct(el, id);
    const list = await GET('/products');
    el.append(panel(null, table([{ label: T('code'), render: (r) => h('a', { href: `#/products/${r.id}` }, r.code), mono: true }, { label: T('name'), key: 'name' },
      { label: 'Category', key: 'category' }, { label: 'Editions', key: 'editions', num: true }, { label: T('status'), render: (r) => statusChip(r.status) }], list)));
    if (can('products.write'))
      el.append(panel('New product', busyForm(h('form', { class: 'row' },
        field(T('code'), h('input', { name: 'code', required: true, pattern: '[a-z0-9][a-z0-9._\\-]+', placeholder: 'agri-db' })), field(T('name'), h('input', { name: 'name', required: true })),
        field('Category', h('input', { name: 'category' })), h('button', { class: 'primary' }, T('create'))), async (v) => {
        const r = await POST('/products', v);
        location.hash = `#/products/${r.id}`;
      })));
  }

  async function viewProduct(el, id) {
    const p = await GET(`/products/${encodeURIComponent(id)}`);
    el.append(panel(`${p.code} — ${p.name}`, h('p', {}, statusChip(p.status), ' ', p.description || '')));
    el.append(panel('Editions', table([{ label: T('code'), key: 'code', mono: true }, { label: T('name'), key: 'name' }, { label: 'Type', key: 'license_type' },
      { label: 'Days', render: (e) => e.validity_days ?? 'perpetual' }, { label: 'Devices', key: 'max_devices', num: true },
      { label: 'Seats', render: (e) => e.seats ?? '—', num: true }, { label: 'Usage limit', render: (e) => e.usage_limit ?? '—', num: true }, { label: 'Features', render: (e) => e.features.join(', ') },
      { label: 'Tables', render: (e) => Object.keys(e.tables).join(', ') || '—' },
      { label: 'Price', render: (e) => e.is_trial ? 'free trial' : e.prices.map((x) => money(x.amount_minor, x.currency)).join(' · ') || '—' },
      { label: 'Id', key: 'id', mono: true }], p.editions)));
    if (can('products.write')) {
      el.append(panel('New edition', busyForm(h('form', { class: 'row' },
        field(T('code'), h('input', { name: 'code', required: true, placeholder: 'pro' })), field(T('name'), h('input', { name: 'name', required: true })),
        field('Licence type', h('select', { name: 'licenseType' }, ['subscription', 'permanent', 'trial', 'organization', 'site', 'network', 'concurrent', 'usage', 'educational', 'developer', 'oem'].map((t) => h('option', {}, t)))),
        field('Validity (days, blank = perpetual)', h('input', { name: 'validityDays', type: 'number', min: 1 })), field('Grace days', h('input', { name: 'graceDays', type: 'number', min: 0, value: '0' })),
        field('Max devices', h('input', { name: 'maxDevices', type: 'number', min: 1, value: '1' })), field('Features (comma)', h('input', { name: 'features' })),
        field('Seats (network / concurrent)', h('input', { name: 'seats', type: 'number', min: 1 })), field('Usage limit', h('input', { name: 'usageLimit', type: 'number', min: 1 })),
        field('Readable tables (comma)', h('input', { name: 'tables' })), h('button', { class: 'primary' }, T('create'))), async (v) => {
        const tables = {};
        for (const t of v.tables.split(',').map((s) => s.trim()).filter(Boolean)) tables[t] = { access: 'read' };
        await POST(`/products/${p.id}/editions`, {
          code: v.code, name: v.name, licenseType: v.licenseType, validityDays: v.validityDays ? parseInt(v.validityDays, 10) : null, graceDays: parseInt(v.graceDays || '0', 10),
          maxDevices: parseInt(v.maxDevices || '1', 10), features: v.features.split(',').map((s) => s.trim()).filter(Boolean), tables, isTrial: v.licenseType === 'trial',
          ...(v.seats ? { seats: parseInt(v.seats, 10) } : {}), ...(v.usageLimit ? { usageLimit: parseInt(v.usageLimit, 10) } : {}),
        });
        toast('Edition created');
        render();
      })));
      if (p.editions.some((e) => e.seats))
      el.append(panel(null, h('p', { class: 'muted' }, 'Editions with seats are network / concurrent licences: issue the licence to the customer\'s licence-server computer, which runs ', h('span', { class: 'mono' }, 'dpls license-server'), ' and lends seats to workstations on the LAN.')));
    if (p.editions.length)
        el.append(panel('Set price', busyForm(h('form', { class: 'row' },
          field('Edition', h('select', { name: 'editionId' }, p.editions.map((e) => h('option', { value: e.id }, e.code)))),
          field('Currency', h('select', { name: 'currency' }, Object.keys(state.currencies).map((c) => h('option', { selected: c === 'USD' }, c)))),
          field('Price', h('input', { name: 'amount', required: true, inputmode: 'decimal', placeholder: '123.45' })), h('button', { class: 'primary' }, T('save'))), async (v) => {
          await POST(`/editions/${v.editionId}/prices`, { currency: v.currency, amountMinor: toMinor(v.amount, v.currency) });
          toast('Price saved');
          render();
        })));
    }
    el.append(panel('Protected assets', table([{ label: 'Asset', key: 'id', mono: true }, { label: 'Format', key: 'format' }, { label: 'Created', render: (r) => fmtDate(r.created_at) }], p.assets)));
  }

  async function viewCustomers(el, [id]) {
    if (id) {
      const c = await GET(`/customers/${encodeURIComponent(id)}`);
      el.append(panel(`${c.code} — ${c.name}`, h('p', {}, statusChip(c.status), ' ', c.kind, ' · ', c.email || 'no email', ' · ', c.country || '—', c.customer_group ? ` · ${c.customer_group}` : '')));
      el.append(panel('Orders', table([{ label: 'Order', key: 'number', mono: true }, { label: T('status'), render: (r) => statusChip(r.status) }, { label: 'Total', num: true, render: (r) => money(r.total_minor, r.currency) }, { label: 'Date', render: (r) => fmtDate(r.created_at) }], c.history.orders)));
      el.append(panel('Licences', table([{ label: 'Licence', key: 'id', mono: true }, { label: 'Edition', key: 'edition_code' }, { label: T('status'), render: (r) => statusChip(r.status) }, { label: 'Expires', render: (r) => fmtDay(r.not_after) }], c.history.licenses)));
      el.append(panel('Devices', table([{ label: 'Device', key: 'id', mono: true }, { label: 'Platform', key: 'platform' }, { label: T('status'), render: (r) => statusChip(r.status) }], c.history.devices)));
      if (can('customers.write') && c.status !== 'anonymized')
        el.append(panel('Data protection', h('p', { class: 'muted' }, 'Anonymising removes personal data. Invoices keep their legal snapshot.'),
          h('button', { class: 'danger', type: 'button', onclick: async () => { if (confirm(`Anonymise ${c.code}? This cannot be undone.`)) { await POST(`/customers/${c.id}/anonymize`); render(); } } }, 'Anonymise customer')));
      return;
    }
    const results = h('div', {});
    const search = async (q) => results.replaceChildren(table([{ label: T('code'), render: (r) => h('a', { href: `#/customers/${r.id}` }, r.code), mono: true }, { label: T('name'), key: 'name' },
      { label: 'Type', key: 'kind' }, { label: 'Email', key: 'email' }, { label: 'Country', key: 'country' }, { label: T('status'), render: (r) => statusChip(r.status) }], await GET(`/customers?q=${encodeURIComponent(q)}`)));
    el.append(panel(null, busyForm(h('form', { class: 'row' }, h('input', { name: 'q', placeholder: T('search'), 'aria-label': T('search') }), h('button', {}, T('search'))), (v) => search(v.q)), h('div', { style: 'height:10px' }), results));
    await search('');
    if (can('customers.write'))
      el.append(panel('New customer', busyForm(h('form', { class: 'row' },
        field('Type', h('select', { name: 'kind' }, h('option', { value: 'organization' }, 'Organisation'), h('option', { value: 'individual' }, 'Individual'))),
        field(T('name'), h('input', { name: 'name', required: true })), field('Email', h('input', { name: 'email', type: 'email' })),
        field('Country (ISO)', h('input', { name: 'country', maxlength: 2, placeholder: 'KE' })), field('Tax id', h('input', { name: 'taxId' })),
        h('button', { class: 'primary' }, T('create'))), async (v) => {
        const body = { kind: v.kind, name: v.name };
        for (const k of ['email', 'taxId']) if (v[k]) body[k] = v[k];
        if (v.country) body.country = v.country.toUpperCase();
        const r = await POST('/customers', body);
        location.hash = `#/customers/${r.id}`;
      })));
  }

  async function viewSales(el, [id]) {
    if (id) return viewOrder(el, id);
    const orders = await GET('/orders');
    el.append(panel('Orders', table([{ label: 'Order', render: (r) => h('a', { href: `#/sales/${r.id}` }, r.number), mono: true }, { label: 'Customer', render: (r) => `${r.customer_code} ${r.customer_name}` },
      { label: T('status'), render: (r) => statusChip(r.status) }, { label: 'Total', num: true, render: (r) => money(r.total_minor, r.currency) }, { label: 'Date', render: (r) => fmtDate(r.created_at) }], orders)));
    if (!can('sales.write')) return;
    const [products, taxes] = await Promise.all([GET('/products'), GET('/tax-rules')]);
    const editions = [];
    for (const p of products) for (const e of (await GET(`/products/${p.id}`)).editions) editions.push({ ...e, product: p.code });
    el.append(panel('New order', busyForm(h('form', { class: 'row' },
      field('Customer code', h('input', { name: 'customerId', required: true, placeholder: 'C-000001' })),
      field('Edition', h('select', { name: 'editionId' }, editions.map((e) => h('option', { value: e.id }, `${e.product} / ${e.code}${e.is_trial ? ' (trial)' : ''}`)))),
      field('Quantity', h('input', { name: 'quantity', type: 'number', min: 1, value: '1' })),
      field('Currency', h('select', { name: 'currency' }, Object.keys(state.currencies).map((c) => h('option', { selected: c === 'USD' }, c)))),
      field('Discount', h('input', { name: 'discount', inputmode: 'decimal', placeholder: '0' })),
      field('Tax', h('select', { name: 'taxRuleId' }, h('option', { value: '' }, 'No tax'), taxes.map((t) => h('option', { value: t.id }, `${t.name} (${t.rate_bp / 100}%)`)))),
      h('button', { class: 'primary' }, T('create'))), async (v) => {
      const item = { editionId: v.editionId, quantity: parseInt(v.quantity, 10) };
      if (v.discount) item.discountMinor = toMinor(v.discount, v.currency);
      const o = await POST('/orders', { customerId: v.customerId, currency: v.currency, items: [item], ...(v.taxRuleId ? { taxRuleId: v.taxRuleId } : {}) });
      location.hash = `#/sales/${o.id}`;
    })));
  }

  async function viewOrder(el, id) {
    const o = await GET(`/orders/${encodeURIComponent(id)}`);
    const outstanding = o.total_minor - o.paidMinor;
    el.append(panel(`Order ${o.number}`,
      h('p', {}, statusChip(o.status), '  Total ', h('strong', {}, money(o.total_minor, o.currency)), '  ·  paid ', money(o.paidMinor, o.currency), '  ·  outstanding ', money(outstanding, o.currency),
        o.invoice ? `  ·  invoice ${o.invoice.number}  ` : '', o.invoice ? docBtn('Invoice PDF', `/invoices/${encodeURIComponent(o.invoice.number)}/pdf`, `${o.invoice.number}.pdf`) : null),
      o.license_exception_by ? h('div', { class: 'warnbox' }, `Licence exception approved by ${o.license_exception_by}: ${o.license_exception_reason}`) : null,
      table([{ label: 'Item', key: 'description' }, { label: 'Qty', key: 'quantity', num: true }, { label: 'Unit', num: true, render: (r) => money(r.unit_price_minor, o.currency) },
        { label: 'Discount', num: true, render: (r) => money(r.discount_minor, o.currency) }, { label: 'Tax', num: true, render: (r) => money(r.tax_minor, o.currency) },
        { label: 'Line total', num: true, render: (r) => money(r.line_total_minor, o.currency) }, { label: 'Item id', key: 'id', mono: true }], o.items),
      h('div', { class: 'row', style: 'margin-top:12px' },
        o.status === 'draft' && can('sales.write') ? h('button', { class: 'primary', type: 'button', onclick: async () => { await POST(`/orders/${o.id}/invoice`).catch((e) => toast(e.message, 'err')); render(); } }, 'Issue invoice') : null,
        ['draft', 'invoiced'].includes(o.status) && can('sales.write') ? h('button', { class: 'danger', type: 'button', onclick: async () => { const r = prompt('Reason for cancelling?'); if (r) { await POST(`/orders/${o.id}/cancel`, { reason: r }).catch((e) => toast(e.message, 'err')); render(); } } }, 'Cancel order') : null,
        ['invoiced', 'partially_paid'].includes(o.status) && can('licenses.approve_exception') && !o.license_exception_by ? h('button', { type: 'button', onclick: async () => { const r = prompt('Why may licences be issued before payment?'); if (r) { await POST(`/orders/${o.id}/approve-license-exception`, { reason: r }).catch((e) => toast(e.message, 'err')); render(); } } }, 'Approve licence exception') : null)));
    if (o.payments && o.payments.length)
      el.append(panel('Payments', table([{ label: 'Receipt', key: 'receipt_number', mono: true }, { label: 'Amount', num: true, render: (r) => money(r.amount_minor, o.currency) },
        { label: 'Method', key: 'method' }, { label: 'Reference', key: 'reference' }, { label: 'Received', render: (r) => fmtDate(r.received_at) },
        { label: '', render: (r) => docBtn('Receipt PDF', `/payments/${encodeURIComponent(r.receipt_number)}/receipt`, `${r.receipt_number}.pdf`) }], o.payments)));
    if (o.invoice && outstanding > 0 && ['invoiced', 'partially_paid'].includes(o.status) && can('payments.write'))
      el.append(panel('Record payment', busyForm(h('form', { class: 'row' },
        field('Amount', h('input', { name: 'amount', required: true, inputmode: 'decimal', value: (outstanding / 10 ** (state.currencies[o.currency] ?? 2)).toFixed(state.currencies[o.currency] ?? 2) })),
        field('Method', h('select', { name: 'method' }, ['bank-transfer', 'cash', 'mobile-money', 'cheque', 'card-offline'].map((m) => h('option', {}, m)))),
        field('Reference', h('input', { name: 'reference' })), h('button', { class: 'primary' }, 'Record')), async (v) => {
        const r = await POST('/payments', { invoiceId: o.invoice.id, amountMinor: toMinor(v.amount, o.currency), currency: o.currency, method: v.method, ...(v.reference ? { reference: v.reference } : {}) });
        toast(`Receipt ${r.receipt}`);
        render();
      })));
    if (can('licenses.issue') && (o.status === 'paid' || o.license_exception_by)) {
      const devices = (await GET('/devices')).filter((d) => d.status === 'active');
      el.append(panel('Issue licence', busyForm(h('form', { class: 'row' },
        field('Order item', h('select', { name: 'orderItemId' }, o.items.map((i) => h('option', { value: i.id }, `${i.description} ×${i.quantity}`)))),
        field('Device', h('select', { name: 'deviceId' }, devices.map((d) => h('option', { value: d.id }, `${d.id.slice(0, 12)}… ${d.product} ${d.customer_name || ''}`)))),
        h('button', { class: 'primary' }, 'Issue & download .perm')), async (v) => {
        const r = await POST('/licenses/issue', { orderItemId: v.orderItemId, deviceIds: [v.deviceId] });
        download(`${r.licenseId}.perm`, unb64(r.perm));
        toast(`Licence ${r.licenseId} issued`);
      }), h('p', { class: 'muted' }, 'Import the customer\'s activation request (.req) under Devices & Licences first.')));
    }
  }

  async function viewLicensing(el) {
    if (can('devices.write'))
      el.append(panel('Import activation request (.req)', busyForm(h('form', { class: 'row' },
        field('Request file', h('input', { type: 'file', name: 'file', accept: '.req', required: true })), field('Customer code (optional)', h('input', { name: 'customerId' })),
        h('button', { class: 'primary' }, 'Import')), async (v, form) => {
        const request = await readFile(form.elements.file);
        const r = await POST('/activation-requests', { request, ...(v.customerId ? { customerId: v.customerId } : {}) });
        toast(`Device ${r.deviceId} (${r.platform}) ${r.isNew ? 'registered' : 'already known'}`);
        render();
      })));
    const [licenses, devices] = await Promise.all([GET('/licenses'), GET('/devices')]);
    const revoke = async (body) => {
      const reason = prompt('Reason for revocation?');
      if (!reason) return;
      const r = await POST('/licenses/revoke', { ...body, reason }).catch((e) => toast(e.message, 'err'));
      if (r) {
        download(`revocations-${String(r.seq).padStart(6, '0')}.rev`, unb64(r.rev));
        toast('Revoked. Distribute the downloaded .rev file to customer devices.');
        render();
      }
    };
    el.append(panel('Licences', table([{ label: 'Licence', key: 'id', mono: true }, { label: 'Customer', render: (r) => `${r.customer} ${r.customer_name}` }, { label: 'Product', render: (r) => `${r.product}/${r.edition_code}` },
      { label: 'Issuer', key: 'issuer_id' }, { label: T('status'), render: (r) => statusChip(r.status) }, { label: 'Expires', render: (r) => fmtDay(r.not_after) },
      { label: '', render: (r) => h('span', { class: 'tools' },
        h('button', { type: 'button', onclick: async () => { const x = await GET(`/licenses/${r.id}/perm`); download(`${r.id}.perm`, unb64(x.perm)); } }, '.perm'),
        r.status === 'active' && can('licenses.revoke') ? h('button', { class: 'danger', type: 'button', onclick: () => revoke({ licenseIds: [r.id] }) }, 'Revoke') : null) }], licenses)));
    el.append(panel('Devices', table([{ label: 'Device', key: 'id', mono: true }, { label: 'Product', key: 'product' }, { label: 'Customer', render: (r) => r.customer ? `${r.customer} ${r.customer_name}` : '—' },
      { label: 'Platform', key: 'platform' }, { label: T('status'), render: (r) => statusChip(r.status) }, { label: 'First seen', render: (r) => fmtDate(r.first_seen_at) },
      { label: '', render: (r) => r.status === 'active' && can('licenses.revoke') ? h('button', { class: 'danger', type: 'button', onclick: () => revoke({ deviceIds: [r.id] }) }, 'Deactivate') : '' }], devices)));
  }

  async function viewPackages(el) {
    const pk = await GET('/packages');
    el.append(panel('Packages', table([{ label: 'Product', key: 'product' }, { label: 'Kind', key: 'kind' }, { label: 'Version', key: 'version' }, { label: 'From', key: 'previous_version' },
      { label: 'Size', num: true, render: (r) => r.size_bytes.toLocaleString() }, { label: 'SHA-256', mono: true, render: (r) => r.sha256.slice(0, 16) + '…' }, { label: 'Built', render: (r) => fmtDate(r.created_at) }], pk),
      h('p', { class: 'muted' }, 'Built packages are in the workspace folder out/. Copy them to USB or a LAN share; clients verify every byte before installing.')));
    if (!can('packages.build')) return;
    const products = await GET('/products');
    el.append(panel('Build package', busyForm(h('form', { class: 'row' },
      field('Product', h('select', { name: 'productId' }, products.map((p) => h('option', { value: p.id }, p.code)))),
      field('Kind', h('select', { name: 'kind' }, h('option', { value: 'full' }, 'Full (.pkg)'), h('option', { value: 'update' }, 'Update (.upd)'))),
      field('Version', h('input', { name: 'version', required: true, placeholder: '1.0.0' })), field('Previous version (updates)', h('input', { name: 'previousVersion' })),
      field('Asset ids (comma)', h('input', { name: 'assetIds', required: true })), field('Remove from install (comma)', h('input', { name: 'removed' })),
      h('button', { class: 'primary' }, 'Build & sign')), async (v) => {
      const list = (s) => s.split(',').map((x) => x.trim()).filter(Boolean);
      const r = await POST('/packages/build', { productId: v.productId, kind: v.kind, version: v.version, ...(v.previousVersion ? { previousVersion: v.previousVersion } : {}), assetIds: list(v.assetIds), removed: list(v.removed) });
      toast(`Built ${r.file}`);
      render();
    })));
  }

  async function viewDistributors(el, [id]) {
    if (id) {
      const d = await GET(`/distributors/${encodeURIComponent(id)}`);
      el.append(panel(`${d.id} — ${d.name}`, h('p', {}, statusChip(d.status), ` · territories ${d.territories.join(', ') || 'any'} · commission ${d.commission_bp / 100}% · ${d.currency} · keys ${d.sign_public ? 'registered' : 'not registered'}`),
        table([{ label: 'Product', key: 'product' }, { label: 'Edition', key: 'edition' }, { label: 'Quota', key: 'quota', num: true }, { label: 'Sold', key: 'sold', num: true },
          { label: 'Flagged', num: true, render: (r) => r.flagged ? h('span', { class: 'chip bad' }, r.flagged) : '0' }, { label: 'Revoked', key: 'revoked', num: true }], d.reconciliation)));
      const products = await GET('/products');
      const editions = [];
      for (const p of products) for (const e of (await GET(`/products/${p.id}`)).editions) if (!e.is_trial) editions.push({ ...e, product: p.code });
      const edSel = () => h('select', { name: 'editionId' }, editions.map((e) => h('option', { value: e.id }, `${e.product}/${e.code}`)));
      el.append(panel('Registration', busyForm(h('form', { class: 'row' }, field('Distributor registration (.req)', h('input', { type: 'file', name: 'file', required: true })), h('button', { class: 'primary' }, 'Register keys')),
        async (v, form) => { await POST(`/distributors/${d.id}/keys`, { registration: await readFile(form.elements.file) }); toast('Keys registered'); render(); })));
      el.append(panel('Wholesale price', busyForm(h('form', { class: 'row' }, field('Edition', edSel()), field(`Price (${d.currency})`, h('input', { name: 'amount', required: true, inputmode: 'decimal' })), h('button', { class: 'primary' }, T('save'))),
        async (v) => { await POST(`/distributors/${d.id}/pricing`, { editionId: v.editionId, wholesaleMinor: toMinor(v.amount, d.currency) }); toast('Saved'); })));
      el.append(panel('Allocate quota', busyForm(h('form', { class: 'row' }, field('Edition', edSel()), field('Licences', h('input', { name: 'licenses', type: 'number', min: 1, required: true })),
        field('Valid until', h('input', { name: 'validUntil', type: 'date', required: true })), h('button', { class: 'primary' }, 'Allocate')),
        async (v) => { await POST(`/distributors/${d.id}/quotas`, { editionId: v.editionId, licenses: parseInt(v.licenses, 10), validUntil: new Date(v.validUntil + 'T23:59:59Z').toISOString() }); toast('Quota allocated'); render(); })));
      el.append(panel('Distributor kit', h('div', { class: 'warnbox' }, 'A kit contains the product keys for the editions in its quotas, wrapped for this distributor. Only issue kits to partners you trust with the data. Requires key-custody rights.'),
        busyForm(h('form', { class: 'row' }, field('Valid for (days)', h('input', { name: 'days', type: 'number', min: 1, max: 730, value: '180' })), h('button', { class: 'primary' }, 'Issue & download .dkit')),
          async (v) => { const r = await POST(`/distributors/${d.id}/kit`, { validDays: parseInt(v.days, 10) }); download(`${d.id}.dkit`, unb64(r.kit)); toast('Kit issued'); })));
      el.append(panel('Commission statement', busyForm(h('form', { class: 'row' }, field('Month', h('input', { name: 'period', type: 'month', required: true })), h('button', { class: 'primary' }, 'Generate')),
        async (v, form) => {
          const rows = await POST(`/distributors/${d.id}/commissions`, { period: v.period });
          const out = form.parentElement.querySelector('.stmt') || form.parentElement.appendChild(h('div', { class: 'stmt', style: 'margin-top:10px' }));
          out.replaceChildren(table([{ label: 'Currency', key: 'currency' }, { label: 'Licences', key: 'licenses', num: true }, { label: 'Sales', num: true, render: (r) => money(r.sales_minor, r.currency) },
            { label: 'Wholesale owed', num: true, render: (r) => money(r.wholesale_minor, r.currency) }, { label: 'Commission', num: true, render: (r) => money(r.commission_minor, r.currency) }], rows));
        })));
      return;
    }
    const list = await GET('/distributors');
    el.append(panel('Distributors', table([{ label: 'Id', render: (r) => h('a', { href: `#/distributors/${r.id}` }, r.id), mono: true }, { label: T('name'), key: 'name' },
      { label: 'Territories', render: (r) => r.territories.join(', ') || 'any' }, { label: 'Commission', render: (r) => `${r.commission_bp / 100}%` }, { label: T('status'), render: (r) => statusChip(r.status) }], list)));
    el.append(panel('Import distributor sales (.sales)', busyForm(h('form', { class: 'row' }, field('Sales file', h('input', { type: 'file', name: 'file', accept: '.sales', required: true })), h('button', { class: 'primary' }, 'Import')),
      async (v, form) => { const r = await POST('/distributors/sales', { sales: await readFile(form.elements.file) }); toast(`File #${r.seq}: ${r.imported} imported, ${r.duplicates} duplicates, ${r.flagged} flagged`, r.flagged ? 'err' : 'ok'); render(); })));
    el.append(panel('New distributor', busyForm(h('form', { class: 'row' },
      field('Id', h('input', { name: 'id', required: true, pattern: '[a-z0-9][a-z0-9\\-]+', placeholder: 'emea-01' })), field(T('name'), h('input', { name: 'name', required: true })),
      field('Territories (ISO, comma)', h('input', { name: 'territories', placeholder: 'KE,TZ,UG' })), field('Commission %', h('input', { name: 'commission', inputmode: 'decimal', value: '0' })),
      field('Currency', h('select', { name: 'currency' }, Object.keys(state.currencies).map((c) => h('option', { selected: c === 'USD' }, c)))), h('button', { class: 'primary' }, T('create'))), async (v) => {
      await POST('/distributors', { id: v.id, name: v.name, currency: v.currency, commissionBp: Math.round(parseFloat(v.commission || '0') * 100),
        territories: v.territories.split(',').map((s) => s.trim().toUpperCase()).filter(Boolean) });
      location.hash = `#/distributors/${v.id}`;
    })));
  }

  async function viewReports(el) {
    const REPORTS = [
      ['Sales by day', '/reports/sales?period=day', 'sales-daily'], ['Sales by month', '/reports/sales?period=month', 'sales-monthly'],
      ['Sales by year', '/reports/sales?period=year', 'sales-annual'], ['Outstanding invoices', '/reports/outstanding?x=1', 'outstanding'],
      ['Licences expiring in 90 days', '/reports/expiry?days=90', 'license-expiry'],
    ];
    el.append(panel('Exports', table([{ label: 'Report', key: 0 }, { label: 'Download', render: (r) => h('span', { class: 'tools' },
      docBtn('CSV', `${r[1]}&format=csv`, `${r[2]}.csv`), docBtn('Excel', `${r[1]}&format=xlsx`, `${r[2]}.xlsx`), docBtn('PDF', `${r[1]}&format=pdf`, `${r[2]}.pdf`)) }], REPORTS)));
    const sales = await GET('/reports/sales?period=month');
    el.append(panel('Sales by month', table([{ label: 'Month', key: 'period' }, { label: 'Product', key: 'product' }, { label: 'Edition', key: 'edition' }, { label: 'Units', key: 'units', num: true },
      { label: 'Net', num: true, render: (r) => money(r.net_minor, r.currency) }, { label: 'Tax', num: true, render: (r) => money(r.tax_minor, r.currency) }, { label: 'Total', num: true, render: (r) => money(r.total_minor, r.currency) }], sales)));
    const out = await GET('/reports/outstanding');
    el.append(panel('Outstanding invoices', table([{ label: 'Invoice', key: 'invoice', mono: true }, { label: 'Customer', render: (r) => `${r.customer} ${r.name}` },
      { label: 'Total', num: true, render: (r) => money(r.total_minor, r.currency) }, { label: 'Outstanding', num: true, render: (r) => money(r.outstanding_minor, r.currency) }, { label: 'Issued', render: (r) => fmtDay(r.issued_at) }], out)));
  }

  async function viewAudit(el) {
    const v = await GET('/audit/verify');
    el.append(panel('Integrity', h('p', {}, statusChip(v.ok ? 'ok' : 'failed'), `  ${v.records} records, hash chain intact. Head `, h('span', { class: 'mono' }, v.head))));
    const results = h('div', {});
    const load = async (q) => {
      const p = new URLSearchParams();
      if (q.action) p.set('action', q.action);
      if (q.actor) p.set('actor', q.actor);
      results.replaceChildren(table([{ label: '#', key: 'seq', num: true }, { label: 'Time', render: (r) => fmtDate(r.ts) }, { label: 'Actor', key: 'actor' }, { label: 'Action', key: 'action', mono: true },
        { label: 'Target', key: 'target', mono: true }, { label: 'Details', render: (r) => Object.entries(r.details).filter(([, x]) => x !== null && x !== '').map(([k, x]) => `${k}=${x}`).join('  ') }], await GET(`/audit?${p}`)));
    };
    el.append(panel('Events', busyForm(h('form', { class: 'row' }, field('Action starts with', h('input', { name: 'action', placeholder: 'license.' })), field('Actor', h('input', { name: 'actor' })), h('button', {}, T('search'))), load),
      h('div', { style: 'height:10px' }), results));
    await load({});
  }

  async function viewUsers(el) {
    const [users, roles] = await Promise.all([GET('/users'), GET('/roles')]);
    el.append(panel(null, table([{ label: T('username'), key: 'username' }, { label: T('name'), key: 'display_name' }, { label: 'Roles', key: 'roles' }, { label: T('status'), render: (r) => statusChip(r.status) },
      { label: 'Last login', render: (r) => fmtDate(r.last_login_at) }], users)));
    el.append(panel('New user', busyForm(h('form', { class: 'row' },
      field(T('username'), h('input', { name: 'username', required: true, pattern: '[a-zA-Z0-9._\\-]{3,64}' })), field(T('name'), h('input', { name: 'displayName', required: true })),
      field(`${T('password')} (12+)`, h('input', { name: 'password', type: 'password', minlength: 12, required: true, autocomplete: 'new-password' })),
      field('Role', h('select', { name: 'role' }, roles.map((r) => h('option', { value: r.id }, `${r.id} — ${r.description}`)))), h('button', { class: 'primary' }, T('create'))), async (v) => {
      await POST('/users', { username: v.username, displayName: v.displayName, password: v.password, roles: [v.role] });
      toast('User created');
      render();
    }), h('p', { class: 'muted' }, 'Keep key custody, licence issuing and sales in different hands (separation of duties).')));
  }

  async function viewSettings(el) {
    const cur = await GET('/settings');
    const groups = [
      ['Company (printed on invoices, receipts and reports)', [['company.name', 'Company name'], ['company.address', 'Address', true], ['company.tax_id', 'Tax id'], ['company.email', 'Email'], ['company.phone', 'Phone'], ['invoice.footer', 'Invoice footer', true]]],
      ['Numbering', [['invoice.number_format', 'Invoice numbers'], ['order.number_format', 'Order numbers'], ['receipt.number_format', 'Receipt numbers'], ['credit_note.number_format', 'Credit note numbers'], ['customer.number_format', 'Customer codes']]],
      ['Automatic backups', [['backup.interval_hours', 'Every N hours (0 = off)'], ['backup.keep', 'Keep the newest N']]],
    ];
    for (const [title, keys] of groups) {
      el.append(panel(title, busyForm(h('form', {},
        h('div', { class: 'row' }, keys.map(([k, label, long]) => field(label, long ? h('textarea', { name: k, maxlength: 500 }, cur[k] || '') : h('input', { name: k, value: cur[k] || '', maxlength: 100, inputmode: k.startsWith('backup.') ? 'numeric' : null })))),
        h('div', { style: 'height:10px' }), h('button', { class: 'primary' }, T('save'))), async (v) => {
        let n = 0;
        for (const [k] of keys) if ((v[k] || '') !== (cur[k] || '') && v[k] !== '') { await api('PUT', `/settings/${encodeURIComponent(k)}`, { value: v[k] }); cur[k] = v[k]; n++; }
        toast(n ? `Saved ${n} setting(s)` : 'Nothing changed');
      }), title === 'Automatic backups' ? h('p', { class: 'muted' }, 'Automatic backups run while the server was started with DPLS_RECOVERY_PASSPHRASE set; the passphrase is never stored.') : null));
    }
  }

  async function viewBackups(el) {
    const list = await GET('/backups');
    el.append(panel('Backups', h('p', { class: 'muted' }, 'Backups are written to the workspace folder ', h('span', { class: 'mono' }, 'backups/'),
      '. A workspace backup (.dplsbak) holds the key vault, the management database, the audit log and the trust files, all encrypted; reading it needs the recovery passphrase. Copy backups to offline media and keep the passphrase apart from them.'),
      table([{ label: 'File', key: 'name', mono: true }, { label: 'Kind', key: 'kind' }, { label: 'Size', num: true, render: (r) => fmtSize(r.size) }, { label: 'Written', render: (r) => fmtDate(r.modifiedAt) }], list)));
    const verifyOut = h('div', {});
    el.append(panel('New workspace backup', busyForm(h('form', { class: 'row' },
      field('Name', h('input', { name: 'name', required: true, pattern: '[A-Za-z0-9][A-Za-z0-9._ \\-]*', value: `backup-${new Date(Date.now() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 10)}` })),
      field('Recovery passphrase (16+)', h('input', { name: 'recoveryPassphrase', type: 'password', minlength: 16, required: true, autocomplete: 'new-password' })),
      field('Repeat passphrase', h('input', { name: 'repeat', type: 'password', minlength: 16, required: true, autocomplete: 'new-password' })),
      h('label', { style: 'flex-direction:row;align-items:center;gap:6px' }, h('input', { type: 'checkbox', name: 'includeOutputs', style: 'min-width:0' }), 'Include generated files (out/)'),
      h('button', { class: 'primary' }, 'Back up now')), async (v, form) => {
      if (v.recoveryPassphrase !== v.repeat) throw new Error('the passphrases differ');
      const r = await POST('/backups/workspace', { name: v.name, recoveryPassphrase: v.recoveryPassphrase, includeOutputs: v.includeOutputs });
      form.reset();
      toast(`Wrote ${r.file} (${fmtSize(r.size)})`);
      render();
    })));
    const ws = list.filter((b) => b.kind === 'workspace');
    if (ws.length)
      el.append(panel('Verify a backup', busyForm(h('form', { class: 'row' },
        field('Backup', h('select', { name: 'name' }, ws.map((b) => h('option', {}, b.name)))),
        field('Recovery passphrase', h('input', { name: 'recoveryPassphrase', type: 'password', required: true, autocomplete: 'off' })),
        h('button', { class: 'primary' }, 'Verify')), async (v, form) => {
        const r = await POST('/backups/verify', v);
        form.elements.recoveryPassphrase.value = '';
        verifyOut.replaceChildren(h('p', {}, statusChip('ok'), `  ${v.name}: written ${fmtDate(r.createdAt)} for issuer ${r.issuerId}; ${r.files.length} files intact, database opens, audit chain of ${r.auditRecords} records verifies.`));
      }), verifyOut, h('p', { class: 'muted' }, 'To restore, stop the server and run: dpls restore --in FILE.dplsbak --ws NEW_FOLDER (DPLS_RECOVERY_PASSPHRASE and a new DPLS_PASSPHRASE set).')));
  }

  render();
})();
