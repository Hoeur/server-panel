// ServerPanel frontend — vanilla JS SPA (hash routing). All dynamic text goes
// through DOM textContent (h()), never innerHTML, to avoid XSS.

// ---------- tiny DOM helper ----------
function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else if (k === 'checked') el.checked = !!v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}
const $app = document.getElementById('app');

// ---------- API ----------
async function api(method, url, body, { raw = false } = {}) {
  const opts = { method, headers: { 'X-Requested-With': 'ServerPanel' }, credentials: 'same-origin' };
  if (body instanceof Blob || body instanceof ArrayBuffer) {
    opts.headers['Content-Type'] = 'application/octet-stream';
    opts.body = body;
  } else if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch('/api' + url, opts);
  if (raw) return res;
  let data = null;
  try { data = await res.json(); } catch {}
  if (res.status === 401 && !url.startsWith('/login') && !url.startsWith('/state')) { boot(); throw new Error('Session expired'); }
  if (!res.ok) throw new Error(data?.error || `HTTP ${res.status}`);
  return data;
}
const GET = (u) => api('GET', u);
const POST = (u, b = {}) => api('POST', u, b);

// ---------- utils ----------
function toast(msg, kind = '') {
  const t = h('div', { class: `toast ${kind}` }, msg);
  document.getElementById('toasts').append(t);
  setTimeout(() => t.remove(), kind === 'bad' ? 8000 : 4000);
}
const fmtPct = (v) => (v == null ? '—' : `${(+v).toFixed(1)}%`);
function fmtBytes(b, digits = 1) {
  if (b == null || isNaN(b)) return '—';
  const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; b = +b;
  while (Math.abs(b) >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return `${b.toFixed(i ? digits : 0)} ${u[i]}`;
}
function fmtDur(s) {
  if (s == null) return '—';
  const d = Math.floor(s / 86400), hh = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d ? `${d}d ${hh}h` : hh ? `${hh}h ${m}m` : `${m}m ${Math.floor(s % 60)}s`;
}
const fmtTime = (ts) => (ts ? new Date(ts).toLocaleString() : '—');
const levelClass = (v) => (v == null ? '' : v >= 90 ? 'bad' : v >= 75 ? 'warn' : '');
const enc = encodeURIComponent;
async function withBusy(btn, fn) {
  const label = btn?.textContent; if (btn) { btn.disabled = true; btn.textContent = '…'; }
  try { return await fn(); } catch (e) { toast(e.message, 'bad'); } finally { if (btn) { btn.disabled = false; btn.textContent = label; } }
}
function modal(title, body, actions = []) {
  const bg = h('div', { class: 'modal-bg', onclick: (e) => { if (e.target === bg) close(); } });
  const close = () => { bg.remove(); document.removeEventListener('keydown', onKey); };
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  document.addEventListener('keydown', onKey);
  bg.append(h('div', { class: 'modal' },
    h('div', { class: 'mh' }, h('h3', { style: { margin: 0 } }, title), h('span', { class: 'spacer' }), ...actions, h('button', { class: 'ghost', onclick: close }, '✕')),
    h('div', { class: 'mb' }, body)));
  document.body.append(bg);
  return close;
}

// ---------- page lifecycle (timers/ws/charts cleanup on navigation) ----------
let cleanups = [];
function onLeave(fn) { cleanups.push(fn); }
function leave() { for (const f of cleanups) { try { f(); } catch {} } cleanups = []; }
function every(ms, fn) { fn(); const t = setInterval(fn, ms); onLeave(() => clearInterval(t)); }

let me = null;

// ---------- boot / auth ----------
async function boot() {
  leave();
  let st;
  try { st = await GET('/state'); } catch (e) { $app.replaceChildren(h('div', { class: 'boot' }, `Cannot reach panel: ${e.message}`)); return; }
  me = st.user;
  if (!st.setupDone) return renderSetup();
  if (!me) return renderLogin();
  route();
}

function authShell(title, subtitle, form) {
  $app.replaceChildren(h('div', { class: 'auth' }, h('div', { class: 'panel' },
    h('div', { class: 'brand' }, h('span', { class: 'logo' }, '▣'), 'ServerPanel'),
    h('h2', { style: { textAlign: 'center' } }, title),
    subtitle ? h('p', { class: 'muted small', style: { textAlign: 'center' } }, subtitle) : null,
    form)));
}

function renderSetup() {
  const err = h('div', { class: 'error' });
  const form = h('form', {
    onsubmit: async (e) => {
      e.preventDefault();
      const f = new FormData(form);
      if (f.get('password') !== f.get('password2')) { err.textContent = 'Passwords do not match'; return; }
      try { await POST('/setup', { username: f.get('username'), password: f.get('password') }); boot(); } catch (x) { err.textContent = x.message; }
    },
  },
  h('div', { class: 'field' }, h('label', {}, 'Admin username'), h('input', { name: 'username', value: 'admin', required: true, autocomplete: 'username' })),
  h('div', { class: 'field' }, h('label', {}, 'Password (min. 10 chars)'), h('input', { name: 'password', type: 'password', required: true, minlength: 10, autocomplete: 'new-password' })),
  h('div', { class: 'field' }, h('label', {}, 'Repeat password'), h('input', { name: 'password2', type: 'password', required: true, autocomplete: 'new-password' })),
  err, h('button', { class: 'primary', style: { width: '100%', justifyContent: 'center' } }, 'Create admin account'));
  authShell('First-run setup', 'Create the single admin account for this panel.', form);
}

function renderLogin() {
  const err = h('div', { class: 'error' });
  const form = h('form', {
    onsubmit: async (e) => {
      e.preventDefault();
      const f = new FormData(form);
      err.textContent = '';
      try {
        const r = await POST('/login', { username: f.get('username'), password: f.get('password') });
        if (r.twoFactor) return renderLogin2fa(r.pendingToken);
        boot();
      } catch (x) { err.textContent = x.message; }
    },
  },
  h('div', { class: 'field' }, h('label', {}, 'Username'), h('input', { name: 'username', required: true, autocomplete: 'username', autofocus: true })),
  h('div', { class: 'field' }, h('label', {}, 'Password'), h('input', { name: 'password', type: 'password', required: true, autocomplete: 'current-password' })),
  err, h('button', { class: 'primary', style: { width: '100%', justifyContent: 'center' } }, 'Sign in'));
  authShell('Sign in', null, form);
}

function renderLogin2fa(pendingToken) {
  const err = h('div', { class: 'error' });
  const code = h('input', { name: 'code', required: true, autocomplete: 'one-time-code', inputmode: 'text', autofocus: true, placeholder: '123456 or XXXX-XXXX-XXXX-XXXX', maxlength: 24 });
  const form = h('form', {
    onsubmit: async (e) => {
      e.preventDefault();
      err.textContent = '';
      try { await POST('/login/2fa', { pendingToken, code: code.value.trim() }); boot(); } catch (x) {
        err.textContent = x.message;
        code.value = ''; code.focus();
        if (/expired|sign in again|Too many/i.test(x.message)) setTimeout(renderLogin, 2500);
      }
    },
  },
  h('div', { class: 'field' }, h('label', {}, 'Authentication code'), code),
  h('p', { class: 'muted small' }, 'Enter the 6-digit code from your authenticator app, or one of your recovery codes.'),
  err, h('button', { class: 'primary', style: { width: '100%', justifyContent: 'center' } }, 'Verify'),
  h('div', { style: { textAlign: 'center', marginTop: '10px' } }, h('a', { href: '#', onclick: (e) => { e.preventDefault(); renderLogin(); } }, '← Back')));
  authShell('Two-factor authentication', null, form);
  code.focus();
}

// ---------- shell layout ----------
const NAV = [
  ['#/', '▦', 'Dashboard'], ['#/add', '＋', 'Add server'], ['#/alerts', '⚠', 'Alerts'], ['#/audit', '☰', 'Audit log'], ['#/settings', '⚙', 'Settings'],
];
let alertCountEl;
function layout(content) {
  const sidebar = h('aside', { class: 'sidebar' },
    h('div', { class: 'brand' }, h('span', { class: 'logo' }, '▣'), 'ServerPanel'),
    h('nav', { class: 'nav' }, NAV.map(([href, icon, label]) => {
      const active = href === '#/' ? (location.hash === '' || location.hash === '#/' || location.hash.startsWith('#/server/')) : location.hash.startsWith(href);
      return h('a', { href, class: active ? 'active' : '', onclick: () => sidebar.classList.remove('open') }, h('span', {}, icon), label,
        label === 'Alerts' ? (alertCountEl = h('span', { class: 'count hidden' })) : null);
    })),
    h('div', { class: 'foot' },
      h('div', {}, 'Signed in as ', h('b', {}, me)),
      h('a', { href: '#', onclick: async (e) => { e.preventDefault(); await POST('/logout'); boot(); } }, 'Sign out')));
  $app.replaceChildren(h('div', { class: 'layout' }, sidebar,
    h('div', {},
      h('div', { class: 'topbar' }, h('button', { class: 'ghost', onclick: () => sidebar.classList.toggle('open') }, '☰'), h('b', {}, 'ServerPanel')),
      h('main', { class: 'main' }, content))));
}
function setAlertCount(n) { if (alertCountEl) { alertCountEl.textContent = n; alertCountEl.classList.toggle('hidden', !n); } }

// ---------- router ----------
window.addEventListener('hashchange', () => { if (me) route(); });
function route() {
  leave();
  const parts = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean);
  const [p0, p1, p2] = parts;
  if (!p0) return pageDashboard();
  if (p0 === 'add') return pageServerForm(null);
  if (p0 === 'edit' && p1) return pageServerForm(p1);
  if (p0 === 'server' && p1) return pageServer(p1, p2 || 'monitoring');
  if (p0 === 'alerts') return pageAlerts();
  if (p0 === 'audit') return pageAudit();
  if (p0 === 'settings') return pageSettings();
  location.hash = '#/';
}

// ---------- dashboard ----------
function meter(label, v, extra = '') {
  return h('div', { class: 'meter' },
    h('div', { class: 'lbl' }, h('span', {}, label), h('span', {}, h('b', {}, fmtPct(v)), extra ? ` · ${extra}` : '')),
    h('div', { class: 'bar' }, h('i', { class: levelClass(v), style: { width: `${Math.min(100, v || 0)}%` } })));
}
function statusBadges(s) {
  const out = [];
  for (const a of s.alerts || []) out.push(h('span', { class: 'badge bad', title: a.message }, a.kind === 'offline' ? 'OFFLINE' : `${a.kind.toUpperCase()} HIGH`));
  return out;
}
function serverCard(s) {
  const m = s.metrics;
  return h('div', { class: 'card', onclick: () => { location.hash = `#/server/${s.id}`; } },
    h('div', { class: 'head' }, h('span', { class: `dot ${s.status}` }), h('span', { class: 'name' }, s.name), h('span', { class: 'spacer' }), statusBadges(s)),
    h('div', { class: 'host' }, `${s.username}@${s.host}:${s.port}`, s.tags.length ? ' ' : '', s.tags.map((t) => h('span', { class: 'tag' }, t))),
    s.status === 'offline' && !m ? h('div', { class: 'error small' }, s.error || 'Offline') : null,
    s.status === 'unknown' && !m ? h('div', { class: 'muted small' }, 'Connecting…') : null,
    m ? [
      meter('CPU', m.cpu, m.cores ? `${m.cores} cores` : ''),
      meter('RAM', m.mem, `${fmtBytes(m.memUsed)} / ${fmtBytes(m.memTotal)}`),
      meter('Disk /', m.disk, `${fmtBytes(m.diskUsed)} / ${fmtBytes(m.diskTotal)}`),
      h('div', { class: 'foot' },
        h('span', {}, 'Load ', h('b', {}, m.load1?.toFixed(2) ?? '—'), ' ', m.load5?.toFixed(2) ?? '', ' ', m.load15?.toFixed(2) ?? ''),
        h('span', {}, 'Up ', h('b', {}, fmtDur(m.uptime))),
        m.stale ? h('span', { class: 'badge muted' }, 'stale') : null),
    ] : null);
}
function pageDashboard() {
  const grid = h('div', { class: 'cards' });
  const summary = h('span', { class: 'muted' });
  layout([h('div', { class: 'row', style: { marginBottom: '14px' } }, h('h1', { style: { margin: 0 } }, 'Servers'), summary, h('span', { class: 'spacer' }), h('a', { class: 'btn primary', href: '#/add' }, '＋ Add server')), grid]);
  every(5000, async () => {
    try {
      const list = await GET('/servers');
      const on = list.filter((s) => s.status === 'online').length;
      summary.textContent = list.length ? `${on}/${list.length} online` : '';
      setAlertCount(list.reduce((n, s) => n + (s.alerts?.length || 0), 0));
      grid.replaceChildren(...(list.length ? list.map(serverCard) : [h('div', { class: 'empty panel', style: { gridColumn: '1/-1' } }, h('p', {}, 'No servers yet.'), h('a', { class: 'btn primary', href: '#/add' }, 'Add your first server'))]));
    } catch (e) { summary.textContent = e.message; }
  });
}

// ---------- server form ----------
async function pageServerForm(id) {
  let s = null;
  if (id) { try { s = await GET(`/servers/${id}`); } catch (e) { toast(e.message, 'bad'); location.hash = '#/'; return; } }
  const t = s?.thresholds || { cpu: 90, mem: 90, disk: 90, offline: true };
  const result = h('div', {});
  const f = {
    name: h('input', { value: s?.name || '', placeholder: 'web-1', required: true }),
    host: h('input', { value: s?.host || '', placeholder: '203.0.113.10 or host.example.com', required: true }),
    port: h('input', { type: 'number', value: s?.port || 22, min: 1, max: 65535 }),
    username: h('input', { value: s?.username || 'root', required: true, autocomplete: 'off' }),
    authType: h('select', {}, h('option', { value: 'password' }, 'Password'), h('option', { value: 'key' }, 'Private key')),
    password: h('input', { type: 'password', autocomplete: 'new-password', placeholder: s?.hasPassword ? '•••••• (unchanged)' : '' }),
    privateKey: h('textarea', { class: 'code', rows: 6, placeholder: s?.hasKey ? '(stored key unchanged — paste to replace)' : '-----BEGIN OPENSSH PRIVATE KEY-----\n…', spellcheck: 'false' }),
    passphrase: h('input', { type: 'password', autocomplete: 'new-password', placeholder: s?.hasPassphrase ? '•••••• (unchanged)' : 'optional' }),
    useSudo: h('input', { type: 'checkbox', checked: s?.useSudo }),
    sudoPassword: h('input', { type: 'password', autocomplete: 'new-password', placeholder: s?.hasSudoPassword ? '•••••• (unchanged)' : 'leave empty for NOPASSWD sudo' }),
    tags: h('input', { value: (s?.tags || []).join(', '), placeholder: 'prod, web' }),
    cpu: h('input', { type: 'number', value: t.cpu, min: 1, max: 100 }),
    mem: h('input', { type: 'number', value: t.mem, min: 1, max: 100 }),
    disk: h('input', { type: 'number', value: t.disk, min: 1, max: 100 }),
    offline: h('input', { type: 'checkbox', checked: t.offline }),
    resetHostKey: h('input', { type: 'checkbox' }),
  };
  f.authType.value = s?.authType || 'password';
  const pwBox = h('div', { class: 'field' }, h('label', {}, 'SSH password'), f.password);
  const keyBox = h('div', {}, h('div', { class: 'field' }, h('label', {}, 'Private key (OpenSSH / PEM)'), f.privateKey), h('div', { class: 'field' }, h('label', {}, 'Key passphrase'), f.passphrase));
  const sudoBox = h('div', { class: 'field' }, h('label', {}, 'Sudo password (stored encrypted, sent via sudo -S)'), f.sudoPassword);
  const sync = () => {
    pwBox.classList.toggle('hidden', f.authType.value !== 'password');
    keyBox.classList.toggle('hidden', f.authType.value !== 'key');
    sudoBox.classList.toggle('hidden', !f.useSudo.checked);
  };
  f.authType.onchange = sync; f.useSudo.onchange = sync; sync();
  const body = () => ({
    id: s?.id, name: f.name.value, host: f.host.value, port: +f.port.value, username: f.username.value, authType: f.authType.value,
    password: f.password.value, privateKey: f.privateKey.value, passphrase: f.passphrase.value,
    useSudo: f.useSudo.checked, sudoPassword: f.sudoPassword.value, tags: f.tags.value,
    thresholds: { cpu: +f.cpu.value, mem: +f.mem.value, disk: +f.disk.value, offline: f.offline.checked },
    resetHostKey: f.resetHostKey.checked,
  });
  const testBtn = h('button', { type: 'button', onclick: () => withBusy(testBtn, async () => {
    result.replaceChildren(h('span', { class: 'muted' }, 'Testing…'));
    try {
      const r = await POST('/servers/test', body());
      result.replaceChildren(h('div', { class: 'panel' }, h('div', { class: 'row' }, h('span', { class: 'badge ok' }, 'CONNECTED'), h('span', { class: 'muted' }, `${r.latencyMs} ms`)),
        h('dl', { class: 'kv', style: { marginTop: '10px' } },
          h('dt', {}, 'Hostname'), h('dd', {}, r.hostname), h('dt', {}, 'Kernel'), h('dd', {}, r.uname),
          h('dt', {}, 'Host key'), h('dd', {}, r.fingerprint), h('dt', {}, 'systemd'), h('dd', {}, r.systemd ? 'yes' : 'no'),
          h('dt', {}, 'docker'), h('dd', {}, r.docker ? 'yes' : 'no'), r.sudo ? [h('dt', {}, 'sudo'), h('dd', {}, r.sudo)] : null)));
    } catch (e) { result.replaceChildren(h('div', { class: 'error' }, e.message)); }
  }) }, '⚡ Test connection');
  const saveBtn = h('button', { class: 'primary', type: 'submit' }, s ? 'Save changes' : 'Add server');
  const form = h('form', { onsubmit: (e) => { e.preventDefault(); withBusy(saveBtn, async () => {
    const r = s ? await api('PUT', `/servers/${s.id}`, body()) : await POST('/servers', body());
    toast(s ? 'Server updated' : 'Server added', 'ok'); location.hash = `#/server/${r.id}`;
  }); } },
  h('div', { class: 'panel' }, h('h2', {}, 'Connection'),
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Name'), f.name), h('div', { class: 'field' }, h('label', {}, 'Tags (comma separated)'), f.tags)),
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Host'), f.host), h('div', { class: 'field' }, h('label', {}, 'Port'), f.port)),
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Username'), f.username), h('div', { class: 'field' }, h('label', {}, 'Authentication'), f.authType)),
    pwBox, keyBox,
    h('div', { class: 'field row' }, f.useSudo, h('span', {}, 'Use sudo for privileged actions (services, kill, protected files, docker)')),
    sudoBox,
    s?.hostFingerprint ? h('div', { class: 'field row small muted' }, f.resetHostKey, h('span', {}, 'Reset pinned host key ', h('span', { class: 'mono' }, s.hostFingerprint))) : null),
  h('div', { class: 'panel' }, h('h2', {}, 'Alert thresholds'),
    h('div', { class: 'grid4' },
      h('div', { class: 'field' }, h('label', {}, 'CPU %'), f.cpu), h('div', { class: 'field' }, h('label', {}, 'RAM %'), f.mem),
      h('div', { class: 'field' }, h('label', {}, 'Disk %'), f.disk), h('div', { class: 'field' }, h('label', {}, 'Offline alert'), h('div', { class: 'row', style: { height: '36px' } }, f.offline, 'enabled')))),
  h('div', { class: 'row', style: { marginTop: '14px' } }, saveBtn, testBtn, h('a', { class: 'btn', href: s ? `#/server/${s.id}` : '#/' }, 'Cancel')),
  h('div', { style: { marginTop: '14px' } }, result));
  layout([h('h1', {}, s ? `Edit ${s.name}` : 'Add server'), form]);
}

// ---------- server detail ----------
const TABS = [['monitoring', 'Monitoring'], ['terminal', 'Terminal'], ['services', 'Services'], ['processes', 'Processes'], ['files', 'Files'], ['docker', 'Docker'], ['logs', 'Logs']];
async function pageServer(id, tab) {
  let s;
  try { s = await GET(`/servers/${id}`); } catch (e) { toast(e.message, 'bad'); location.hash = '#/'; return; }
  const content = h('div', {});
  const dot = h('span', { class: `dot ${s.status}` });
  const badges = h('span', {}, statusBadges(s));
  const testBtn = h('button', { onclick: () => withBusy(testBtn, async () => { const r = await POST(`/servers/${s.id}/test`); toast(`Connected in ${r.latencyMs} ms — ${r.uname}`, 'ok'); }) }, '⚡ Test');
  const tabLink = ([k, label]) => h('a', { href: `#/server/${s.id}/${k}`, class: k === tab ? 'active' : '' }, label);
  const tabsNav = h('nav', { class: 'tabs' }, TABS.map(tabLink));
  let nginxShown = false;
  const showNginxTab = () => {
    if (nginxShown) return; nginxShown = true;
    const logs = [...tabsNav.children].find((a) => a.getAttribute('href').endsWith('/logs'));
    tabsNav.insertBefore(tabLink(['nginx', 'Nginx']), logs || null);
  };
  if (tab === 'nginx') showNginxTab();
  layout([
    h('div', { class: 'detail-head' }, h('a', { href: '#/', class: 'muted' }, '← Servers'), dot, h('h1', {}, s.name),
      h('span', { class: 'muted mono small' }, `${s.username}@${s.host}:${s.port}`), s.tags.map((t) => h('span', { class: 'tag' }, t)), badges,
      h('span', { class: 'spacer' }), testBtn, h('a', { class: 'btn', href: `#/edit/${s.id}` }, '✎ Edit'),
      h('button', { class: 'danger', onclick: async () => {
        if (!confirm(`Delete server "${s.name}"? Its stored credentials, metrics and alerts will be removed.`)) return;
        try { await api('DELETE', `/servers/${s.id}`); toast('Server deleted', 'ok'); location.hash = '#/'; } catch (e) { toast(e.message, 'bad'); }
      } }, 'Delete')),
    tabsNav,
    content]);
  // The Nginx tab only appears when the server has nginx (always shown if opened directly).
  GET(`/servers/${s.id}/nginx/detect`).then((r) => { if (r.available) showNginxTab(); }).catch(() => {});
  const refreshHead = async () => {
    try { const x = await GET(`/servers/${id}`); dot.className = `dot ${x.status}`; badges.replaceChildren(...statusBadges(x)); } catch {}
  };
  const t = setInterval(refreshHead, 10000); onLeave(() => clearInterval(t));
  const fn = { monitoring: tabMonitoring, terminal: tabTerminal, services: tabServices, processes: tabProcesses, files: tabFiles, docker: tabDocker, nginx: tabNginx, logs: tabLogs }[tab] || tabMonitoring;
  fn(s, content);
}

// --- monitoring ---
Chart.defaults.color = '#8a97b0';
Chart.defaults.borderColor = '#243049';
Chart.defaults.font.size = 11;
function mkChart(canvas, datasets, { pct = false, unit = '' } = {}) {
  return new Chart(canvas, {
    type: 'line',
    data: { labels: [], datasets: datasets.map(([label, color]) => ({ label, data: [], borderColor: color, backgroundColor: color + '22', fill: true, pointRadius: 0, borderWidth: 1.5, tension: 0.25 })) },
    options: {
      responsive: true, maintainAspectRatio: false, animation: false, interaction: { mode: 'index', intersect: false },
      scales: {
        x: { ticks: { maxTicksLimit: 6, maxRotation: 0 }, grid: { display: false } },
        y: { beginAtZero: true, ...(pct ? { max: 100 } : {}), ticks: { callback: (v) => (pct ? `${v}%` : unit === 'B/s' ? fmtBytes(v, 0) + '/s' : v) } },
      },
      plugins: { legend: { display: datasets.length > 1, labels: { boxWidth: 10 } }, tooltip: { callbacks: { label: (c) => `${c.dataset.label}: ${pct ? fmtPct(c.parsed.y) : unit === 'B/s' ? fmtBytes(c.parsed.y) + '/s' : c.parsed.y}` } } },
    },
  });
}
function tabMonitoring(s, el) {
  const rangeSel = h('select', { style: { width: 'auto' } }, h('option', { value: 900 }, 'Last 15 min'), h('option', { value: 3600 }, 'Last 1 h'), h('option', { value: 21600 }, 'Last 6 h'), h('option', { value: 86400 }, 'Last 24 h'));
  rangeSel.value = '3600';
  const stats = h('div', { class: 'stats' });
  const cv = () => h('canvas');
  const c = { cpu: cv(), mem: cv(), net: cv(), disk: cv() };
  const box = (title, canvas) => h('div', { class: 'panel' }, h('h3', {}, title), h('div', { class: 'chart-box' }, canvas));
  el.replaceChildren(h('div', { class: 'row', style: { marginBottom: '12px' } }, h('h2', { style: { margin: 0 } }, 'Live metrics'), h('span', { class: 'muted small' }, 'polled every 5 s via SSH'), h('span', { class: 'spacer' }), rangeSel),
    stats, h('div', { class: 'charts' }, box('CPU', c.cpu), box('Memory', c.mem), box('Network', c.net), box('Disk I/O', c.disk)));
  const charts = {
    cpu: mkChart(c.cpu, [['CPU %', '#4f8cff']], { pct: true }),
    mem: mkChart(c.mem, [['RAM %', '#a855f7'], ['Disk %', '#f59e0b']], { pct: true }),
    net: mkChart(c.net, [['RX', '#22d3ee'], ['TX', '#22c55e']], { unit: 'B/s' }),
    disk: mkChart(c.disk, [['Read', '#f472b6'], ['Write', '#f59e0b']], { unit: 'B/s' }),
  };
  onLeave(() => Object.values(charts).forEach((ch) => ch.destroy()));
  let rows = []; let lastTs = 0;
  const label = (ts) => new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: rangeSel.value <= 3600 ? '2-digit' : undefined });
  const draw = () => {
    const cutoff = Date.now() - rangeSel.value * 1000;
    rows = rows.filter((r) => r.ts > cutoff);
    let pts = rows;
    if (pts.length > 720) { const step = Math.ceil(pts.length / 720); pts = pts.filter((_, i) => i % step === 0); }
    const labels = pts.map((r) => label(r.ts));
    const set = (ch, ...keys) => { ch.data.labels = labels; keys.forEach((k, i) => { ch.data.datasets[i].data = pts.map((r) => r[k]); }); ch.update('none'); };
    set(charts.cpu, 'cpu'); set(charts.mem, 'mem', 'disk'); set(charts.net, 'rx', 'tx'); set(charts.disk, 'rd', 'wr');
  };
  const statBox = (k, v) => h('div', { class: 'stat' }, h('div', { class: 'k' }, k), h('div', { class: 'v' }, v));
  const load = async (full) => {
    try {
      const q = full ? `range=${rangeSel.value}` : `since=${lastTs}`;
      const r = await GET(`/servers/${s.id}/metrics?${q}`);
      if (full) rows = r.history; else rows.push(...r.history);
      if (rows.length) lastTs = rows[rows.length - 1].ts;
      draw();
      const m = r.metrics;
      stats.replaceChildren(...(m ? [
        statBox('Status', h('span', { class: `badge ${r.status === 'online' ? 'ok' : 'bad'}` }, r.status.toUpperCase())),
        statBox('CPU', fmtPct(m.cpu)), statBox('RAM', `${fmtPct(m.mem)}`), statBox('Disk /', fmtPct(m.disk)),
        statBox('Load (1/5/15)', `${m.load1?.toFixed(2)} ${m.load5?.toFixed(2)} ${m.load15?.toFixed(2)}`),
        statBox('Net ↓ / ↑', `${fmtBytes(m.rx)}/s · ${fmtBytes(m.tx)}/s`),
        statBox('Uptime', fmtDur(m.uptime)), statBox('Host', h('span', { class: 'small mono' }, m.hostname)), statBox('Kernel', h('span', { class: 'small mono' }, m.kernel)),
      ] : [h('div', { class: 'error' }, r.error || 'No data yet')]));
    } catch (e) { stats.replaceChildren(h('div', { class: 'error' }, e.message)); }
  };
  rangeSel.onchange = () => load(true);
  load(true);
  const t = setInterval(() => load(false), 5000); onLeave(() => clearInterval(t));
}

// --- terminal ---
function tabTerminal(s, el) {
  const wrap = h('div', { class: 'term-wrap' });
  const status = h('span', { class: 'muted small' }, 'Connecting…');
  const reconnect = h('button', { class: 'sm hidden', onclick: () => { leave(); route(); } }, 'Reconnect');
  el.replaceChildren(h('div', { class: 'row', style: { marginBottom: '8px' } }, h('h2', { style: { margin: 0 } }, 'Terminal'), status, h('span', { class: 'spacer' }), reconnect), wrap);
  const term = new Terminal({ cursorBlink: true, fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace', fontSize: 13, theme: { background: '#000000' }, scrollback: 5000 });
  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open(wrap);
  try { fit.fit(); } catch {}
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  const ws = new WebSocket(`${proto}://${location.host}/ws/terminal?server=${s.id}&cols=${term.cols}&rows=${term.rows}`);
  ws.binaryType = 'arraybuffer';
  const dec = new TextDecoder();
  ws.onopen = () => { status.textContent = 'Connected'; term.focus(); };
  ws.onmessage = (e) => term.write(typeof e.data === 'string' ? e.data : new Uint8Array(e.data));
  ws.onclose = (e) => {
    status.textContent = 'Disconnected'; reconnect.classList.remove('hidden'); term.write('\r\n\x1b[90m[connection closed]\x1b[0m\r\n');
    if (e.code === 4401) { toast(`${e.reason || 'Session ended'} — please sign in again`, 'bad'); setTimeout(boot, 1500); }
  };
  term.onData((d) => { if (ws.readyState === 1) ws.send(JSON.stringify({ t: 'd', d })); });
  term.onResize(({ cols, rows }) => { if (ws.readyState === 1) ws.send(JSON.stringify({ t: 'r', c: cols, r: rows })); });
  const ro = new ResizeObserver(() => { try { fit.fit(); } catch {} });
  ro.observe(wrap);
  onLeave(() => { ro.disconnect(); ws.close(); term.dispose(); void dec; });
}

// --- services ---
function unavailable(msg) { return h('div', { class: 'notice' }, msg); }
function logModal(title, loader) {
  const pre = h('pre', { class: 'log' }, 'Loading…');
  const reload = async () => { try { pre.textContent = await loader(); pre.scrollTop = pre.scrollHeight; } catch (e) { pre.textContent = e.message; } };
  modal(title, pre, [h('button', { class: 'sm', onclick: reload }, '↻ Refresh')]);
  reload();
}
function tabServices(s, el) {
  const filter = h('input', { placeholder: 'Filter services…', style: { maxWidth: '280px' } });
  const stateSel = h('select', { style: { width: 'auto' } }, h('option', { value: '' }, 'All'), h('option', { value: 'active' }, 'Active'), h('option', { value: 'failed' }, 'Failed'), h('option', { value: 'inactive' }, 'Inactive'));
  const body = h('div', {}, h('span', { class: 'muted' }, 'Loading…'));
  let services = [];
  const draw = () => {
    const q = filter.value.toLowerCase();
    const list = services.filter((x) => (!q || x.unit.toLowerCase().includes(q) || x.description.toLowerCase().includes(q)) && (!stateSel.value || x.active === stateSel.value));
    const act = (x, a) => async (e) => {
      if (['stop', 'restart', 'disable'].includes(a) && !confirm(`${a} ${x.unit}?`)) return;
      await withBusy(e.target, async () => { await POST(`/servers/${s.id}/services/${enc(x.unit)}/${a}`); toast(`${a} ${x.unit}: OK`, 'ok'); load(); });
    };
    body.replaceChildren(h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Unit'), h('th', {}, 'State'), h('th', {}, 'Enabled'), h('th', {}, 'Description'), h('th', {}))),
      h('tbody', {}, list.map((x) => h('tr', {},
        h('td', { class: 'mono' }, x.unit),
        h('td', {}, h('span', { class: `badge ${x.active === 'active' ? 'ok' : x.active === 'failed' ? 'bad' : 'muted'}` }, `${x.active} / ${x.sub}`)),
        h('td', { class: 'muted' }, x.enabled || '—'),
        h('td', { class: 'muted', style: { maxWidth: '320px', overflow: 'hidden', textOverflow: 'ellipsis' } }, x.description),
        h('td', { class: 'actions' },
          x.active === 'active' ? [h('button', { class: 'sm', onclick: act(x, 'restart') }, 'Restart'), h('button', { class: 'sm danger', onclick: act(x, 'stop') }, 'Stop')] : h('button', { class: 'sm', onclick: act(x, 'start') }, 'Start'),
          x.enabled === 'enabled' ? h('button', { class: 'sm', onclick: act(x, 'disable') }, 'Disable') : x.enabled === 'disabled' ? h('button', { class: 'sm', onclick: act(x, 'enable') }, 'Enable') : null,
          h('button', { class: 'sm', onclick: () => logModal(`journalctl -u ${x.unit}`, async () => { const r = await GET(`/servers/${s.id}/services/${enc(x.unit)}/logs?lines=300`); return r.available ? `${r.status}\n──────────\n${r.text}` : r.message; }) }, 'Logs'))))))),
    h('div', { class: 'muted small', style: { marginTop: '6px' } }, `${list.length} of ${services.length} services`));
  };
  const load = async () => {
    try {
      const r = await GET(`/servers/${s.id}/services`);
      if (!r.available) { body.replaceChildren(unavailable(r.message)); return; }
      services = r.services; draw();
    } catch (e) { body.replaceChildren(h('div', { class: 'error' }, e.message)); }
  };
  filter.oninput = draw; stateSel.onchange = draw;
  el.replaceChildren(h('div', { class: 'row', style: { marginBottom: '12px' } }, h('h2', { style: { margin: 0 } }, 'systemd services'), h('span', { class: 'spacer' }), filter, stateSel, h('button', { onclick: load }, '↻')), body);
  load();
}

// --- processes ---
function tabProcesses(s, el) {
  const sortSel = h('select', { style: { width: 'auto' } }, h('option', { value: 'cpu' }, 'Sort by CPU'), h('option', { value: 'mem' }, 'Sort by memory'));
  const auto = h('input', { type: 'checkbox', checked: true });
  const body = h('div', {}, h('span', { class: 'muted' }, 'Loading…'));
  const load = async () => {
    try {
      const r = await GET(`/servers/${s.id}/processes?sort=${sortSel.value}&limit=60`);
      if (!r.available) { body.replaceChildren(unavailable(r.message)); return; }
      body.replaceChildren(h('div', { class: 'table-wrap' }, h('table', {},
        h('thead', {}, h('tr', {}, ['PID', 'User', 'CPU %', 'Mem %', 'RSS', 'Time', 'Command', ''].map((x) => h('th', {}, x)))),
        h('tbody', {}, r.processes.map((p) => h('tr', {},
          h('td', { class: 'mono' }, p.pid), h('td', {}, p.user), h('td', {}, p.cpu.toFixed(1)), h('td', {}, p.mem.toFixed(1)),
          h('td', {}, fmtBytes(p.rss)), h('td', { class: 'muted' }, fmtDur(p.elapsed)),
          h('td', { class: 'mono small', title: p.args, style: { maxWidth: '460px', overflow: 'hidden', textOverflow: 'ellipsis' } }, p.args || p.comm),
          h('td', { class: 'actions' },
            h('button', { class: 'sm danger', onclick: (e) => killProc(e, p, 'TERM') }, 'Kill'),
            h('button', { class: 'sm danger', title: 'SIGKILL', onclick: (e) => killProc(e, p, 'KILL') }, '-9'))))))));
    } catch (e) { body.replaceChildren(h('div', { class: 'error' }, e.message)); }
  };
  const killProc = async (e, p, sig) => {
    if (!confirm(`Send SIG${sig} to PID ${p.pid} (${p.comm})?`)) return;
    await withBusy(e.target, async () => { await POST(`/servers/${s.id}/processes/${p.pid}/kill`, { signal: sig }); toast(`SIG${sig} sent to ${p.pid}`, 'ok'); load(); });
  };
  sortSel.onchange = load;
  el.replaceChildren(h('div', { class: 'row', style: { marginBottom: '12px' } }, h('h2', { style: { margin: 0 } }, 'Top processes'), h('span', { class: 'spacer' }),
    h('label', { class: 'row', style: { margin: 0 } }, auto, 'auto-refresh'), sortSel, h('button', { onclick: load }, '↻')), body);
  load();
  const t = setInterval(() => { if (auto.checked) load(); }, 5000); onLeave(() => clearInterval(t));
}

// --- files ---
function tabFiles(s, el) {
  const key = `sp-files-${s.id}`;
  let cwd = sessionStorage.getItem(key) || '/etc';
  const pathInput = h('input', { class: 'mono', style: { maxWidth: '420px' } });
  const crumbs = h('div', { class: 'crumbs' });
  const body = h('div', {});
  const fileInput = h('input', { type: 'file', class: 'hidden', multiple: true, onchange: () => upload(fileInput.files) });
  const join = (d, n) => (d === '/' ? '/' + n : `${d}/${n}`);
  const parent = (p) => (p === '/' ? '/' : p.replace(/\/[^/]+$/, '') || '/');

  const list = async (dir) => {
    body.replaceChildren(h('span', { class: 'muted' }, 'Loading…'));
    try {
      const r = await GET(`/servers/${s.id}/files?path=${enc(dir)}`);
      cwd = r.path; sessionStorage.setItem(key, cwd); pathInput.value = cwd;
      const segs = cwd.split('/').filter(Boolean);
      crumbs.replaceChildren(h('a', { href: '#', onclick: (e) => { e.preventDefault(); list('/'); } }, '/'),
        ...segs.flatMap((seg, i) => [h('a', { href: '#', onclick: (e) => { e.preventDefault(); list('/' + segs.slice(0, i + 1).join('/')); } }, seg), i < segs.length - 1 ? '/' : '']));
      const rows = r.entries.map((f) => {
        const isDir = f.type === 'dir' || f.target === 'dir';
        const p = join(cwd, f.name);
        return h('tr', {},
          h('td', { class: 'clickable', onclick: () => (isDir ? list(p) : openFile(p)) }, isDir ? '📁 ' : f.type === 'link' ? '🔗 ' : '📄 ', h('span', { class: 'mono' }, f.name)),
          h('td', { class: 'muted' }, isDir ? '' : fmtBytes(f.size)), h('td', { class: 'mono muted small' }, f.mode), h('td', { class: 'muted small' }, `${f.uid}:${f.gid}`),
          h('td', { class: 'muted small' }, fmtTime(f.mtime)),
          h('td', { class: 'actions' },
            !isDir ? h('button', { class: 'sm', onclick: () => openFile(p) }, 'Edit') : null,
            !isDir ? h('a', { class: 'btn sm', style: { padding: '3px 8px', fontSize: '12px' }, href: `/api/servers/${s.id}/files/download?path=${enc(p)}` }, 'Download') : null,
            h('button', { class: 'sm danger', onclick: async () => {
              if (!confirm(`Delete ${isDir ? 'directory (must be empty)' : 'file'} ${p}? This cannot be undone.`)) return;
              try { await POST(`/servers/${s.id}/files/delete`, { path: p }); toast(`Deleted ${p}`, 'ok'); list(cwd); } catch (e) { toast(e.message, 'bad'); }
            } }, 'Delete')));
      });
      body.replaceChildren(h('div', { class: 'table-wrap' }, h('table', {},
        h('thead', {}, h('tr', {}, ['Name', 'Size', 'Mode', 'Owner', 'Modified', ''].map((x) => h('th', {}, x)))),
        h('tbody', {}, cwd !== '/' ? h('tr', {}, h('td', { class: 'clickable', colspan: 6, onclick: () => list(parent(cwd)) }, '⬆ ..')) : null, rows))));
    } catch (e) { body.replaceChildren(h('div', { class: 'error' }, e.message)); }
  };

  const openFile = async (p) => {
    body.replaceChildren(h('span', { class: 'muted' }, 'Loading…'));
    let r;
    try { r = await GET(`/servers/${s.id}/files/read?path=${enc(p)}`); } catch (e) { toast(e.message, 'bad'); return list(cwd); }
    const ta = h('textarea', { class: 'code editor', spellcheck: 'false', value: r.content });
    let dirty = false;
    ta.addEventListener('input', () => { dirty = true; info.textContent = 'modified'; });
    ta.addEventListener('keydown', (e) => {
      if (e.key === 'Tab') { e.preventDefault(); const { selectionStart: a, selectionEnd: b } = ta; ta.setRangeText('\t', a, b, 'end'); dirty = true; }
      if ((e.ctrlKey || e.metaKey) && e.key === 's') { e.preventDefault(); save.click(); }
    });
    const info = h('span', { class: 'muted small' }, `${fmtBytes(r.size)}`);
    const save = h('button', { class: 'primary', onclick: () => withBusy(save, async () => {
      if (!confirm(`Save ${p}?\nA backup copy (${p}.bak.<timestamp>) will be created first.`)) return;
      const w = await POST(`/servers/${s.id}/files/write`, { path: p, content: ta.value });
      dirty = false; info.textContent = w.backup ? `saved · backup: ${w.backup}` : 'saved (new file)';
      toast(w.backup ? `Saved. Backup: ${w.backup}` : 'Saved', 'ok');
    }) }, '💾 Save');
    const back = h('button', { onclick: () => { if (dirty && !confirm('Discard unsaved changes?')) return; list(cwd); } }, '← Back');
    body.replaceChildren(h('div', { class: 'row', style: { marginBottom: '8px' } }, back, h('span', { class: 'mono' }, p), info, h('span', { class: 'spacer' }),
      h('a', { class: 'btn', href: `/api/servers/${s.id}/files/download?path=${enc(p)}` }, 'Download'), save), ta);
    ta.focus();
  };

  const upload = async (files) => {
    for (const file of files) {
      try {
        let res = await api('POST', `/servers/${s.id}/files/upload?dir=${enc(cwd)}&name=${enc(file.name)}`, file, { raw: true });
        if (res.status === 409 && confirm(`${file.name} exists. Overwrite (a backup will be kept)?`)) {
          res = await api('POST', `/servers/${s.id}/files/upload?dir=${enc(cwd)}&name=${enc(file.name)}&overwrite=1`, file, { raw: true });
        }
        const j = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(j.error || `HTTP ${res.status}`);
        toast(`Uploaded ${file.name}`, 'ok');
      } catch (e) { toast(`${file.name}: ${e.message}`, 'bad'); }
    }
    fileInput.value = ''; list(cwd);
  };

  pathInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') list(pathInput.value.trim() || '/'); });
  el.replaceChildren(
    h('div', { class: 'row', style: { marginBottom: '6px' } }, h('h2', { style: { margin: 0 } }, 'Files'), crumbs),
    h('div', { class: 'row', style: { marginBottom: '10px' } }, pathInput,
      h('button', { onclick: () => list(pathInput.value.trim() || '/') }, 'Go'),
      h('button', { onclick: () => { const n = prompt('New file name'); if (n) openNew(join(cwd, n)); } }, '＋ File'),
      h('button', { onclick: async () => { const n = prompt('New folder name'); if (!n) return; try { await POST(`/servers/${s.id}/files/mkdir`, { path: join(cwd, n) }); list(cwd); } catch (e) { toast(e.message, 'bad'); } } }, '＋ Folder'),
      h('button', { onclick: () => fileInput.click() }, '⬆ Upload'), fileInput),
    body);
  const openNew = async (p) => {
    try { await POST(`/servers/${s.id}/files/write`, { path: p, content: '' }); openFile(p); } catch (e) { toast(e.message, 'bad'); }
  };
  list(cwd);
}

// --- docker ---
function tabDocker(s, el) {
  const body = h('div', {}, h('span', { class: 'muted' }, 'Loading…'));
  const load = async () => {
    try {
      const r = await GET(`/servers/${s.id}/docker`);
      if (!r.available) { body.replaceChildren(unavailable(r.message)); return; }
      if (!r.containers.length) { body.replaceChildren(h('div', { class: 'empty panel' }, 'No containers.')); return; }
      const act = (c, a) => async (e) => {
        if (a !== 'start' && !confirm(`${a} container ${c.name}?`)) return;
        await withBusy(e.target, async () => { await POST(`/servers/${s.id}/docker/${enc(c.id)}/${a}`); toast(`${a} ${c.name}: OK`, 'ok'); load(); });
      };
      body.replaceChildren(h('div', { class: 'table-wrap' }, h('table', {},
        h('thead', {}, h('tr', {}, ['Name', 'Image', 'State', 'Status', 'Ports', ''].map((x) => h('th', {}, x)))),
        h('tbody', {}, r.containers.map((c) => h('tr', {},
          h('td', { class: 'mono' }, c.name), h('td', { class: 'muted small' }, c.image),
          h('td', {}, h('span', { class: `badge ${c.state === 'running' ? 'ok' : c.state === 'exited' ? 'muted' : 'warn'}` }, c.state)),
          h('td', { class: 'muted small' }, c.status), h('td', { class: 'mono small wrap', style: { maxWidth: '260px' } }, c.ports),
          h('td', { class: 'actions' },
            c.state === 'running' ? [h('button', { class: 'sm', onclick: act(c, 'restart') }, 'Restart'), h('button', { class: 'sm danger', onclick: act(c, 'stop') }, 'Stop')] : h('button', { class: 'sm', onclick: act(c, 'start') }, 'Start'),
            h('button', { class: 'sm', onclick: () => logModal(`docker logs ${c.name}`, async () => (await GET(`/servers/${s.id}/docker/${enc(c.id)}/logs?lines=500`)).text || '(no output)') }, 'Logs'))))))));
    } catch (e) { body.replaceChildren(h('div', { class: 'error' }, e.message)); }
  };
  el.replaceChildren(h('div', { class: 'row', style: { marginBottom: '12px' } }, h('h2', { style: { margin: 0 } }, 'Docker containers'), h('span', { class: 'spacer' }), h('button', { onclick: load }, '↻')), body);
  load();
}

// --- nginx ---
function tabNginx(s, el) {
  const N = `/servers/${s.id}/nginx`;
  const statusBox = h('div', { class: 'panel' }, h('span', { class: 'muted' }, 'Loading…'));
  const sitesBox = h('div', {}, h('span', { class: 'muted' }, 'Loading sites…'));
  const view = h('div', {});
  let info = null;
  const outPre = (text, kind = '') => h('pre', { class: `log ngx-out ${kind}` }, text);

  const loadStatus = async () => {
    try {
      info = await GET(N);
      if (!info.available) { el.replaceChildren(unavailable(info.message)); return false; }
      const svc = info.systemdUnit ? `systemd: ${info.active || 'unknown'}` : `no systemd — ${info.running ? 'running' : 'stopped'}${info.initd ? ' (init.d)' : ''}`;
      const testOut = outPre(info.test.output, info.test.ok ? 'ok' : 'bad');
      testOut.classList.toggle('hidden', info.test.ok);
      const testBadge = h('span', { class: `badge ${info.test.ok ? 'ok' : 'bad'} clickable`, title: 'Show nginx -t output', onclick: () => testOut.classList.toggle('hidden') }, info.test.ok ? 'nginx -t OK' : 'nginx -t FAILED');
      const act = (label, path, { danger = false, confirmMsg = null } = {}) => {
        const b = h('button', { class: danger ? 'danger' : '', onclick: () => withBusy(b, async () => {
          if (confirmMsg && !confirm(confirmMsg)) return;
          const r = await POST(`${N}/${path}`);
          if (path === 'test') {
            testOut.textContent = r.output; testOut.className = `log ngx-out ${r.ok ? 'ok' : 'bad'}`;
            testBadge.className = `badge ${r.ok ? 'ok' : 'bad'} clickable`; testBadge.textContent = r.ok ? 'nginx -t OK' : 'nginx -t FAILED';
            toast(r.ok ? 'nginx -t: configuration OK' : 'nginx -t FAILED — see output', r.ok ? 'ok' : 'bad');
          } else { toast(`${label}: OK (${r.how})`, 'ok'); loadStatus(); }
        }) }, label);
        return b;
      };
      statusBox.replaceChildren(
        h('div', { class: 'row', style: { marginBottom: '10px' } },
          h('h3', { style: { margin: 0 } }, 'Status'), testBadge,
          h('span', { class: `badge ${info.running ? 'ok' : 'bad'}` }, info.running ? 'running' : 'stopped'),
          h('span', { class: 'spacer' }),
          act('Test config', 'test'),
          act('Reload', 'reload', { confirmMsg: 'Reload nginx? (nginx -t runs first; reload is refused if it fails)' }),
          act('Restart', 'restart', { danger: true, confirmMsg: 'Restart nginx? Open connections will be dropped. (nginx -t runs first)' })),
        h('dl', { class: 'kv' },
          h('dt', {}, 'Version'), h('dd', {}, info.version || '—'),
          h('dt', {}, 'Service'), h('dd', {}, svc),
          h('dt', {}, 'Config'), h('dd', {}, info.confPath),
          h('dt', {}, 'Layout'), h('dd', {}, info.layout === 'debian' ? `${info.sitesAvailable} → ${info.sitesEnabled}` : `${info.confD}/*.conf (disabled: *.conf.disabled)`),
          h('dt', {}, 'SSL'), h('dd', {}, info.certbot ? 'certbot available' : 'certbot not installed')),
        testOut);
      return true;
    } catch (e) { statusBox.replaceChildren(h('div', { class: 'error' }, e.message)); return false; }
  };

  const loadSites = async () => {
    try {
      const r = await GET(`${N}/sites`);
      const rows = r.sites.map((x) => {
        const toggle = h('button', { class: `sm ${x.enabled ? 'danger' : ''}`, disabled: !x.toggle, title: x.toggle ? '' : 'Cannot be toggled from the panel', onclick: () => withBusy(toggle, async () => {
          const a = x.enabled ? 'disable' : 'enable';
          if (!confirm(`${a} site "${x.name}"? nginx -t runs and nginx is reloaded; the change is rolled back if the test fails.`)) return;
          const res = await POST(`${N}/sites/${enc(x.name)}/${a}`);
          toast(`${x.name}: ${a}d (${res.how})`, 'ok'); loadSites();
        }) }, x.enabled ? 'Disable' : 'Enable');
        const del = h('button', { class: 'sm danger', disabled: !x.managed, onclick: () => withBusy(del, async () => {
          if (!confirm(`Delete site "${x.name}" (${x.path})?\nA backup copy (.bak.<timestamp>) is kept on the server. nginx -t runs afterwards and the deletion is rolled back if it fails.`)) return;
          const res = await POST(`${N}/sites/${enc(x.name)}/delete`);
          toast(`Deleted ${x.name}. Backup: ${res.backup}`, 'ok'); loadSites();
        }) }, 'Delete');
        return h('tr', {},
          h('td', { class: 'mono' }, x.name, x.kind === 'enabled-only' ? h('span', { class: 'badge muted', style: { marginLeft: '6px' } }, 'sites-enabled only') : null),
          h('td', {}, h('span', { class: `badge ${x.enabled ? 'ok' : 'muted'}` }, x.enabled ? 'enabled' : 'disabled')),
          h('td', { class: 'mono small ngx-names', style: { maxWidth: '280px' } }, x.serverNames.join(' ') || '—'),
          h('td', { class: 'mono small' }, x.listen.join(', ') || '—', x.ssl ? h('span', { class: 'badge ok', style: { marginLeft: '6px' } }, 'TLS') : null),
          h('td', { class: 'actions' },
            h('button', { class: 'sm', disabled: !x.managed, onclick: () => openEditor(x.name) }, 'Edit'),
            toggle,
            h('button', { class: 'sm', disabled: !x.managed, onclick: () => sslModal(x) }, '🔒 SSL'),
            del));
      });
      sitesBox.replaceChildren(...[
        rows.length ? h('div', { class: 'table-wrap' }, h('table', {},
          h('thead', {}, h('tr', {}, ['Site', 'State', 'server_name', 'Listen', ''].map((t) => h('th', {}, t)))),
          h('tbody', {}, rows))) : h('div', { class: 'empty panel' }, 'No sites yet.'),
        r.brokenLinks.length ? h('div', { class: 'notice small', style: { marginTop: '8px' } }, `Dangling symlinks in sites-enabled: ${r.brokenLinks.join(', ')}`) : null].filter(Boolean));
    } catch (e) { sitesBox.replaceChildren(h('div', { class: 'error' }, e.message)); }
  };

  const showMain = () => {
    view.replaceChildren(statusBox,
      h('div', { class: 'row', style: { margin: '16px 0 10px' } }, h('h3', { style: { margin: 0 } }, 'Sites'), h('span', { class: 'spacer' }),
        h('button', { class: 'primary', onclick: () => wizard() }, '＋ New site'),
        h('button', { onclick: () => openEditor('@main') }, 'Edit nginx.conf'),
        h('button', { onclick: () => logsModal() }, 'Logs')),
      sitesBox);
  };

  // --- editor (site file or nginx.conf): save = backup + write + nginx -t; auto-rollback on failure ---
  const openEditor = async (name) => {
    let r;
    try { r = await GET(`${N}/file?name=${enc(name)}`); } catch (e) { toast(e.message, 'bad'); return; }
    const ta = h('textarea', { class: 'code editor ngx-editor', spellcheck: 'false', value: r.content });
    const result = h('div', {});
    const reload = h('input', { type: 'checkbox', checked: true });
    let dirty = false;
    const info2 = h('span', { class: 'muted small' }, r.enabled ? '' : '(site disabled — nginx -t does not cover it)');
    ta.addEventListener('input', () => { dirty = true; info2.textContent = 'modified'; });
    ta.addEventListener('keydown', (e) => {
      if (e.key === 'Tab') { e.preventDefault(); const { selectionStart: a, selectionEnd: b } = ta; ta.setRangeText('    ', a, b, 'end'); dirty = true; }
      if ((e.ctrlKey || e.metaKey) && e.key === 's') { e.preventDefault(); save.click(); }
    });
    const save = h('button', { class: 'primary', onclick: () => withBusy(save, async () => {
      if (!confirm(`Save ${r.path}?\nA backup (.bak.<timestamp>) is made first, then nginx -t runs. If the test fails the backup is restored automatically.`)) return;
      result.replaceChildren(h('span', { class: 'muted' }, 'Saving and testing…'));
      try {
        const w = await POST(`${N}/file`, { name, content: ta.value, reload: reload.checked });
        dirty = false; info2.textContent = 'saved';
        result.replaceChildren(h('div', { class: 'row small', style: { margin: '8px 0 4px' } }, h('span', { class: 'badge ok' }, 'saved'), `backup: ${w.backup}`, h('span', { class: 'muted' }, `· ${w.how}`)), outPre(w.test.output, 'ok'));
        toast(`Saved — nginx -t OK — ${w.how}`, 'ok');
      } catch (e) {
        result.replaceChildren(h('div', { class: 'row small', style: { margin: '8px 0 4px' } }, h('span', { class: 'badge bad' }, 'not saved — rolled back')), outPre(e.message, 'bad'));
        throw e;
      }
    }) }, '💾 Save & test');
    const back = h('button', { onclick: () => { if (dirty && !confirm('Discard unsaved changes?')) return; showMain(); loadStatus(); loadSites(); } }, '← Back');
    view.replaceChildren(
      h('div', { class: 'row', style: { marginBottom: '8px' } }, back, h('span', { class: 'mono' }, r.path), info2, h('span', { class: 'spacer' }),
        h('label', { class: 'row', style: { margin: 0 } }, reload, 'reload after successful test'), save),
      ta, result);
    ta.focus();
  };

  // --- new site wizard ---
  const wizard = () => {
    const f = {
      template: h('select', {}, h('option', { value: 'proxy' }, 'Reverse proxy'), h('option', { value: 'static' }, 'Static site')),
      serverName: h('input', { placeholder: 'example.com www.example.com', autocomplete: 'off' }),
      name: h('input', { placeholder: '(default: first domain)', autocomplete: 'off' }),
      listen: h('input', { type: 'number', value: 80, min: 1, max: 65535 }),
      ipv6: h('input', { type: 'checkbox', checked: true }),
      upstream: h('input', { placeholder: '127.0.0.1:3000', autocomplete: 'off' }),
      upstreamScheme: h('select', {}, h('option', { value: 'http' }, 'http'), h('option', { value: 'https' }, 'https')),
      websocket: h('input', { type: 'checkbox' }),
      maxBodySize: h('input', { value: '10m' }),
      root: h('input', { placeholder: '/var/www/example' }),
      index: h('input', { value: 'index.html index.htm' }),
      spa: h('input', { type: 'checkbox' }),
    };
    const fld = (label, input) => h('div', { class: 'field' }, h('label', {}, label), input);
    const chk = (input, label) => h('label', { class: 'row', style: { margin: '0 0 12px', color: 'var(--text)', fontSize: '13px' } }, input, label);
    const proxyBox = h('div', {},
      h('div', { class: 'grid2' }, fld('Upstream (host:port)', f.upstream), fld('Upstream scheme', f.upstreamScheme)),
      h('div', { class: 'grid2' }, fld('client_max_body_size', f.maxBodySize), h('div', { style: { paddingTop: '22px' } }, chk(f.websocket, 'WebSocket support (Upgrade headers)'))));
    const staticBox = h('div', {},
      h('div', { class: 'grid2' }, fld('Document root', f.root), fld('Index files', f.index)),
      chk(f.spa, 'SPA fallback (try_files … /index.html)'));
    const preview = h('pre', { class: 'log ngx-out hidden' });
    const err = h('div', { class: 'error' });
    const target = h('div', { class: 'muted small mono' });
    const body = () => ({
      template: f.template.value, serverName: f.serverName.value, name: f.name.value.trim(), listen: f.listen.value, ipv6: f.ipv6.checked,
      upstream: f.upstream.value, upstreamScheme: f.upstreamScheme.value, websocket: f.websocket.checked, maxBodySize: f.maxBodySize.value,
      root: f.root.value, index: f.index.value, spa: f.spa.checked,
    });
    let previewed = null;
    const sync = () => {
      proxyBox.classList.toggle('hidden', f.template.value !== 'proxy');
      staticBox.classList.toggle('hidden', f.template.value !== 'static');
      previewed = null; create.disabled = true; preview.classList.add('hidden'); target.textContent = '';
    };
    const previewBtn = h('button', { onclick: () => withBusy(previewBtn, async () => {
      err.textContent = '';
      try {
        const b = body();
        const r = await POST(`${N}/preview`, b);
        preview.textContent = r.config; preview.classList.remove('hidden');
        target.textContent = `→ ${r.path}${r.exists ? '  (EXISTS — choose another name)' : ''}`;
        previewed = JSON.stringify(b); create.disabled = r.exists;
      } catch (e) { err.textContent = e.message; preview.classList.add('hidden'); create.disabled = true; }
    }) }, '👁 Preview');
    const create = h('button', { class: 'primary', disabled: true, onclick: () => withBusy(create, async () => {
      const b = body();
      if (JSON.stringify(b) !== previewed) { err.textContent = 'Inputs changed — preview again.'; return; }
      err.textContent = '';
      try {
        const r = await POST(`${N}/sites`, b);
        close(); toast(`Site ${r.name} created, enabled and ${r.reloaded ? 'reloaded' : 'tested'} (${r.how})`, 'ok'); loadSites();
      } catch (e) { err.textContent = e.message; throw e; }
    }) }, 'Create & enable');
    for (const inp of Object.values(f)) { inp.addEventListener('input', sync); inp.addEventListener('change', sync); }
    const close = modal('New nginx site', h('div', { class: 'ngx-wizard' },
      h('div', { class: 'grid2' }, fld('Template', f.template), fld('Site / file name', f.name)),
      h('div', { class: 'grid2' }, fld('server_name (space separated)', f.serverName), fld('Listen port', f.listen)),
      chk(f.ipv6, 'Also listen on IPv6 ([::])'),
      proxyBox, staticBox,
      h('p', { class: 'muted small' }, 'Inputs are validated strictly on the server. Creating writes the file, enables it, runs nginx -t and reloads; everything is rolled back if the test fails.'),
      h('div', { class: 'row' }, previewBtn, create, target), err, preview), []);
    sync();
    f.serverName.focus();
  };

  // --- SSL via certbot ---
  const sslModal = (site) => {
    if (!info?.certbot) {
      modal(`SSL for ${site.name}`, h('div', { class: 'notice' }, 'certbot is not installed on this server. Install it (e.g. ', h('span', { class: 'mono' }, 'apt install certbot python3-certbot-nginx'), ') and reload this tab.'));
      return;
    }
    const domains = site.serverNames.filter((d) => d !== '_' && !d.startsWith('*.') && !/^\d+\.\d+\.\d+\.\d+$/.test(d) && d !== 'localhost');
    const boxes = domains.map((d) => [d, h('input', { type: 'checkbox', checked: true })]);
    const email = h('input', { type: 'email', placeholder: 'you@example.com (Let\'s Encrypt account / expiry notices)', autocomplete: 'email' });
    const out = h('pre', { class: 'log ngx-out hidden' });
    const run = h('button', { class: 'primary', disabled: !domains.length, onclick: () => withBusy(run, async () => {
      const sel = boxes.filter(([, b]) => b.checked).map(([d]) => d);
      if (!sel.length) throw new Error('Select at least one domain');
      if (!confirm(`Run certbot --nginx for ${sel.join(', ')}?\nThe domains must already resolve to this server and port 80 must be reachable from the internet.`)) return;
      out.classList.remove('hidden'); out.className = 'log ngx-out'; out.textContent = 'Running certbot (this can take a minute)…';
      try {
        const r = await POST(`${N}/certbot`, { site: site.name, domains: sel, email: email.value.trim() });
        out.textContent = r.output; out.className = `log ngx-out ${r.ok ? 'ok' : 'bad'}`;
        toast(r.ok ? 'Certificate installed' : `certbot failed (exit ${r.code})`, r.ok ? 'ok' : 'bad');
        if (r.ok) loadSites();
      } catch (e) { out.textContent = e.message; out.className = 'log ngx-out bad'; }
    }) }, 'Run certbot');
    modal(`SSL for ${site.name}`, h('div', {},
      domains.length ? h('div', { class: 'field' }, h('label', {}, 'Domains'), h('div', { class: 'checks' }, boxes.map(([d, b]) => h('label', { class: 'row small', style: { color: 'var(--text)' } }, b, d))))
        : h('div', { class: 'notice' }, 'This site has no certifiable server_name (catch-all, wildcard or IP only).'),
      h('div', { class: 'field' }, h('label', {}, 'E-mail'), email),
      h('p', { class: 'muted small mono' }, 'certbot --nginx -d … --non-interactive --agree-tos -m <email> --redirect'),
      h('div', { class: 'row' }, run), out));
  };

  // --- logs (same endpoint as the Logs tab) ---
  const logsModal = () => {
    const files = info?.logs || [];
    if (!files.length) { toast('No nginx log files found under /var/log/nginx', 'bad'); return; }
    const sel = h('select', { style: { width: 'auto', maxWidth: '100%' } }, files.map((f) => h('option', { value: f }, f)));
    sel.value = files.find((f) => /\/error\.log$/.test(f)) || files[0];
    const lines = h('select', { style: { width: 'auto' } }, [100, 200, 500, 1000].map((n) => h('option', { value: n }, `${n} lines`)));
    lines.value = '200';
    const follow = h('input', { type: 'checkbox' });
    const pre = h('pre', { class: 'log' }, 'Loading…');
    const load = async (quiet = false) => {
      try {
        const r = await GET(`/servers/${s.id}/logs/tail?file=${enc(sel.value)}&lines=${lines.value}${quiet ? '&quiet=1' : ''}`);
        const atBottom = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 30;
        pre.textContent = r.text || '(empty)';
        if (atBottom || !quiet) pre.scrollTop = pre.scrollHeight;
      } catch (e) { pre.textContent = e.message; }
    };
    sel.onchange = () => load(); lines.onchange = () => load();
    const t = setInterval(() => { if (follow.checked && document.body.contains(pre)) load(true); else if (!document.body.contains(pre)) clearInterval(t); }, 3000);
    onLeave(() => clearInterval(t));
    modal('Nginx logs', h('div', {}, h('div', { class: 'row', style: { marginBottom: '8px' } }, sel, lines, h('label', { class: 'row', style: { margin: 0 } }, follow, 'follow (3 s)')), pre),
      [h('button', { class: 'sm', onclick: () => load() }, '↻ Refresh')]);
    load();
  };

  el.replaceChildren(h('div', { class: 'row', style: { marginBottom: '12px' } }, h('h2', { style: { margin: 0 } }, 'Nginx'), h('span', { class: 'spacer' }),
    h('button', { onclick: async () => { showMain(); if (await loadStatus()) loadSites(); } }, '↻')), view);
  showMain();
  loadStatus().then((ok) => { if (ok) loadSites(); });
}

// --- logs ---
function tabLogs(s, el) {
  const src = h('select', { style: { maxWidth: '360px' } }, h('option', { value: '' }, 'Loading sources…'));
  const unit = h('input', { placeholder: 'unit (optional)', style: { maxWidth: '180px' } });
  const lines = h('select', { style: { width: 'auto' } }, [100, 200, 500, 1000, 2000].map((n) => h('option', { value: n }, `${n} lines`)));
  lines.value = '200';
  const follow = h('input', { type: 'checkbox' });
  const pre = h('pre', { class: 'log' }, 'Select a log source.');
  const load = async (quiet = false) => {
    if (!src.value) return;
    const params = src.value === '@journal' ? `journal=1${unit.value ? `&unit=${enc(unit.value.trim())}` : ''}` : `file=${enc(src.value)}`;
    try {
      const r = await GET(`/servers/${s.id}/logs/tail?${params}&lines=${lines.value}${quiet ? '&quiet=1' : ''}`);
      const atBottom = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 30;
      pre.textContent = r.text || '(empty)';
      if (atBottom || !quiet) pre.scrollTop = pre.scrollHeight;
    } catch (e) { pre.textContent = e.message; }
  };
  const syncUnit = () => unit.classList.toggle('hidden', src.value !== '@journal');
  src.onchange = () => { syncUnit(); load(); }; lines.onchange = () => load();
  unit.addEventListener('keydown', (e) => { if (e.key === 'Enter') load(); });
  el.replaceChildren(h('div', { class: 'row', style: { marginBottom: '12px' } }, h('h2', { style: { margin: 0 } }, 'Logs'), h('span', { class: 'spacer' }),
    src, unit, lines, h('label', { class: 'row', style: { margin: 0 } }, follow, 'follow (3 s)'), h('button', { onclick: () => load() }, '↻')), pre);
  (async () => {
    try {
      const r = await GET(`/servers/${s.id}/logs/files`);
      src.replaceChildren(...[h('option', { value: '' }, '— choose a log —'), r.journal ? h('option', { value: '@journal' }, 'systemd journal (journalctl)') : null, ...r.files.map((f) => h('option', { value: f }, f))].filter(Boolean));
      const pref = r.journal ? '@journal' : r.files.find((f) => /syslog$|messages$/.test(f)) || '';
      if (pref) { src.value = pref; syncUnit(); load(); } else syncUnit();
    } catch (e) { pre.textContent = e.message; }
  })();
  const t = setInterval(() => { if (follow.checked) load(true); }, 3000); onLeave(() => clearInterval(t));
}

// ---------- alerts ----------
function pageAlerts() {
  const body = h('div', {}, 'Loading…');
  layout([h('div', { class: 'row', style: { marginBottom: '12px' } }, h('h1', { style: { margin: 0 } }, 'Alerts'), h('span', { class: 'muted small' }, 'thresholds are set per server (Edit → Alert thresholds)')), body]);
  every(10000, async () => {
    try {
      const rows = await GET('/alerts');
      setAlertCount(rows.filter((a) => !a.resolved_at).length);
      body.replaceChildren(rows.length ? h('div', { class: 'table-wrap' }, h('table', {},
        h('thead', {}, h('tr', {}, ['State', 'Server', 'Kind', 'Message', 'Started', 'Resolved'].map((x) => h('th', {}, x)))),
        h('tbody', {}, rows.map((a) => h('tr', {},
          h('td', {}, h('span', { class: `badge ${a.resolved_at ? 'ok' : 'bad'}` }, a.resolved_at ? 'resolved' : 'ACTIVE')),
          h('td', {}, a.server_name ? h('a', { href: `#/server/${a.server_id}` }, a.server_name) : `#${a.server_id}`),
          h('td', {}, a.kind), h('td', { class: 'wrap' }, a.message), h('td', { class: 'muted small' }, fmtTime(a.started_at)), h('td', { class: 'muted small' }, fmtTime(a.resolved_at)))))))
        : h('div', { class: 'empty panel' }, 'No alerts. 🎉'));
    } catch (e) { body.replaceChildren(h('div', { class: 'error' }, e.message)); }
  });
}

// ---------- audit ----------
function pageAudit() {
  const tbody = h('tbody', {});
  let lastId = null;
  const more = h('button', { onclick: () => load() }, 'Load more');
  const load = async (reset = false) => {
    try {
      if (reset) { tbody.replaceChildren(); lastId = null; }
      const rows = await GET(`/audit?limit=100${lastId ? `&before=${lastId}` : ''}`);
      if (rows.length) lastId = rows[rows.length - 1].id;
      more.classList.toggle('hidden', rows.length < 100);
      tbody.append(...rows.map((r) => h('tr', {},
        h('td', { class: 'muted small' }, fmtTime(r.ts)), h('td', {}, r.username || '—'), h('td', { class: 'mono small muted' }, r.ip || ''),
        h('td', {}, r.server_id ? h('a', { href: `#/server/${r.server_id}` }, r.server_name || `#${r.server_id}`) : '—'),
        h('td', { class: 'mono small' }, r.action), h('td', {}, h('span', { class: `badge ${r.ok ? 'ok' : 'bad'}` }, r.ok ? 'ok' : 'failed')),
        h('td', { class: 'wrap mono small', style: { maxWidth: '420px' } }, r.detail || ''))));
    } catch (e) { toast(e.message, 'bad'); }
  };
  layout([h('div', { class: 'row', style: { marginBottom: '12px' } }, h('h1', { style: { margin: 0 } }, 'Audit log'), h('span', { class: 'spacer' }), h('button', { onclick: () => load(true) }, '↻')),
    h('div', { class: 'table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Time', 'User', 'IP', 'Server', 'Action', 'Result', 'Detail'].map((x) => h('th', {}, x)))), tbody)),
    h('div', { style: { marginTop: '10px' } }, more)]);
  load(true);
}

// ---------- settings ----------
function showRecoveryCodes(codes) {
  const text = codes.join('\n');
  const copy = h('button', { onclick: async () => { try { await navigator.clipboard.writeText(text); toast('Copied', 'ok'); } catch { toast('Copy failed — select and copy manually', 'bad'); } } }, 'Copy');
  const dl = h('button', { onclick: () => {
    const a = h('a', { href: URL.createObjectURL(new Blob([`ServerPanel recovery codes (${new Date().toISOString()})\nEach code works once.\n\n${text}\n`], { type: 'text/plain' })), download: 'serverpanel-recovery-codes.txt' });
    document.body.append(a); a.click(); a.remove();
  } }, 'Download');
  modal('Recovery codes', h('div', {},
    h('p', { class: 'notice' }, 'Save these codes somewhere safe (e.g. a password manager). Each one can be used once instead of an authenticator code. They will NOT be shown again.'),
    h('pre', { class: 'log recovery' }, text)), [copy, dl]);
}

function panel2fa(container) {
  const render = async () => {
    let st;
    try { st = await GET('/2fa'); } catch (e) { container.replaceChildren(h('div', { class: 'error' }, e.message)); return; }
    const head = h('h2', {}, 'Two-factor authentication (TOTP) ', st.enabled ? h('span', { class: 'badge ok' }, 'enabled') : h('span', { class: 'badge' }, 'disabled'));
    if (!st.enabled) {
      const pw = h('input', { type: 'password', autocomplete: 'current-password' });
      const area = h('div', {});
      const start = h('button', { class: 'primary', onclick: () => withBusy(start, async () => {
        const r = await POST('/2fa/setup', { password: pw.value });
        pw.value = '';
        const code = h('input', { autocomplete: 'one-time-code', inputmode: 'numeric', maxlength: 6, placeholder: '123456' });
        const confirm = h('button', { class: 'primary', onclick: () => withBusy(confirm, async () => {
          const e = await POST('/2fa/enable', { code: code.value.trim() });
          toast(`2FA enabled${e.revokedSessions ? ` — ${e.revokedSessions} other session(s) signed out` : ''}`, 'ok');
          showRecoveryCodes(e.recoveryCodes);
          render(); renderSessions();
        }) }, 'Confirm & enable');
        area.replaceChildren(h('div', { class: 'totp-setup' },
          h('img', { src: r.qr, alt: 'TOTP QR code', class: 'qr', width: 200, height: 200 }),
          h('div', {},
            h('p', { class: 'small' }, '1. Scan the QR code with an authenticator app (Aegis, 2FAS, Google Authenticator, 1Password, …), or enter this secret manually:'),
            h('div', { class: 'mono secret' }, r.secret.match(/.{1,4}/g).join(' ')),
            h('p', { class: 'small' }, '2. Enter the 6-digit code shown by the app to confirm.'),
            h('div', { class: 'row' }, h('div', { style: { width: '140px' } }, code), confirm))));
        code.focus();
      }) }, 'Enable 2FA');
      container.replaceChildren(head,
        h('p', { class: 'muted small' }, 'Adds a second login step with a time-based one-time code (RFC 6238). The secret is stored encrypted; 8 single-use recovery codes are generated.'),
        h('div', { class: 'row' }, h('div', { style: { width: '260px' } }, pw), start), area);
      pw.setAttribute('placeholder', 'Current password');
      return;
    }
    const pw = h('input', { type: 'password', autocomplete: 'current-password', placeholder: 'Current password' });
    const code = h('input', { autocomplete: 'one-time-code', placeholder: 'Code or recovery code', maxlength: 24 });
    const disable = h('button', { class: 'danger', onclick: () => withBusy(disable, async () => {
      if (!confirm('Disable two-factor authentication?')) return;
      const r = await POST('/2fa/disable', { password: pw.value, code: code.value.trim() });
      toast(`2FA disabled${r.revokedSessions ? ` — ${r.revokedSessions} other session(s) signed out` : ''}`, 'ok'); render(); renderSessions();
    }) }, 'Disable 2FA');
    const regen = h('button', { onclick: () => withBusy(regen, async () => {
      const r = await POST('/2fa/recovery-codes', { password: pw.value, code: code.value.trim() });
      pw.value = ''; code.value = ''; showRecoveryCodes(r.recoveryCodes); render();
    }) }, 'New recovery codes');
    container.replaceChildren(head,
      h('p', { class: 'muted small' }, `Recovery codes remaining: ${st.recoveryCodesRemaining}. Disabling 2FA or generating new recovery codes requires your password and a current code.`),
      h('div', { class: 'grid2' }, h('div', { class: 'field' }, pw), h('div', { class: 'field' }, code)),
      h('div', { class: 'row' }, disable, regen));
  };
  render();
}

let renderSessions = () => {};
function panelSessions(container) {
  renderSessions = async () => {
    let list;
    try { list = await GET('/sessions'); } catch (e) { container.replaceChildren(h('div', { class: 'error' }, e.message)); return; }
    const tbody = h('tbody', {}, list.map((x) => {
      const rv = h('button', { class: 'sm danger', onclick: () => withBusy(rv, async () => {
        const r = await api('DELETE', `/sessions/${x.id}`);
        if (r.self) return boot();
        toast('Session revoked', 'ok'); renderSessions();
      }) }, x.current ? 'Sign out' : 'Revoke');
      return h('tr', {},
        h('td', {}, x.current ? h('span', { class: 'badge ok' }, 'this device') : ''),
        h('td', { class: 'mono small' }, x.ip || '—'),
        h('td', { class: 'small ua', title: x.userAgent || '' }, x.userAgent || '—'),
        h('td', { class: 'small' }, fmtTime(x.createdAt)),
        h('td', { class: 'small' }, fmtTime(x.lastSeen)),
        h('td', {}, rv));
    }));
    const others = h('button', { class: 'danger', disabled: list.length < 2, onclick: () => withBusy(others, async () => {
      const r = await POST('/sessions/revoke-others');
      toast(`${r.revoked} other session(s) signed out`, 'ok'); renderSessions();
    }) }, 'Log out all other devices');
    container.replaceChildren(h('h2', {}, 'Active sessions'),
      h('p', { class: 'muted small' }, 'Sessions expire after inactivity and after an absolute lifetime. Changing the password or enabling/disabling 2FA signs out all other sessions.'),
      h('div', { class: 'table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['', 'IP', 'Browser', 'Signed in', 'Last active', ''].map((t) => h('th', {}, t)))), tbody)),
      h('div', { class: 'row', style: { marginTop: '10px' } }, others));
  };
  renderSessions();
}

async function pageSettings() {
  let st = {};
  try { st = await GET('/settings'); } catch (e) { toast(e.message, 'bad'); }
  const tgEnabled = h('input', { type: 'checkbox', checked: st.telegramEnabled });
  const tgToken = h('input', { type: 'password', autocomplete: 'off', placeholder: st.telegramTokenSet ? '•••••• (stored — paste to replace)' : '123456:ABC-…' });
  const tgChat = h('input', { value: st.telegramChatId || '', placeholder: 'e.g. 123456789' });
  const secBoxes = Object.entries(st.securityAlerts || {}).map(([k, v]) => [k, h('input', { type: 'checkbox', checked: v.enabled }), v.label]);
  const saveTg = h('button', { class: 'primary', onclick: () => withBusy(saveTg, async () => {
    await api('PUT', '/settings', {
      telegramEnabled: tgEnabled.checked, telegramToken: tgToken.value, telegramChatId: tgChat.value,
      securityAlerts: Object.fromEntries(secBoxes.map(([k, cb]) => [k, cb.checked])),
    });
    tgToken.value = ''; toast('Settings saved', 'ok');
  }) }, 'Save');
  const testTg = h('button', { onclick: () => withBusy(testTg, async () => { await POST('/settings/telegram-test'); toast('Test message sent', 'ok'); }) }, 'Send test');
  const cur = h('input', { type: 'password', autocomplete: 'current-password' });
  const nw = h('input', { type: 'password', autocomplete: 'new-password', minlength: 10 });
  const nw2 = h('input', { type: 'password', autocomplete: 'new-password' });
  const chg = h('button', { class: 'primary', onclick: () => withBusy(chg, async () => {
    if (nw.value !== nw2.value) throw new Error('New passwords do not match');
    const r = await POST('/password', { current: cur.value, next: nw.value });
    cur.value = nw.value = nw2.value = '';
    toast(`Password changed${r.revokedSessions ? ` — ${r.revokedSessions} other session(s) signed out` : ''}`, 'ok'); renderSessions();
  }) }, 'Change password');
  const p2fa = h('div', { class: 'panel' });
  const psess = h('div', { class: 'panel' });
  layout([h('h1', {}, 'Settings'),
    h('div', { class: 'panel' }, h('h2', {}, 'Telegram notifications'),
      h('p', { class: 'muted small' }, 'Server alert start/resolve events and the security events selected below are sent to this chat when enabled. Security events are always recorded in the audit log. The bot token is stored encrypted (AES-256-GCM).'),
      h('div', { class: 'field row' }, tgEnabled, 'Enable Telegram notifications'),
      h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Bot token'), tgToken), h('div', { class: 'field' }, h('label', {}, 'Chat ID'), tgChat)),
      h('div', { class: 'field' }, h('label', {}, 'Security alerts'),
        h('div', { class: 'checks' }, secBoxes.map(([, cb, label]) => h('label', { class: 'row small' }, cb, label)))),
      h('div', { class: 'row' }, saveTg, testTg)),
    p2fa, psess,
    h('div', { class: 'panel' }, h('h2', {}, 'Admin password'),
      h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Current password'), cur), h('div', {})),
      h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'New password (min. 10)'), nw), h('div', { class: 'field' }, h('label', {}, 'Repeat new password'), nw2)),
      chg)]);
  panel2fa(p2fa);
  panelSessions(psess);
}

boot();
