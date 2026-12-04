// End-to-end smoke test against a running panel and a disposable SSH target.
// Usage: node scripts/smoke-test.mjs
// Env: PANEL_URL (default http://127.0.0.1:8088), ADMIN_USER, ADMIN_PASS,
//      SSH_HOST, SSH_PORT, SSH_USER, SSH_PASS and/or SSH_KEY_FILE, SSH_SUDO_PASS
import fs from 'node:fs';
import WebSocket from 'ws';

const BASE = process.env.PANEL_URL || 'http://127.0.0.1:8088';
let cookie = '';
let failures = 0;
const ok = (name, cond, extra = '') => { console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? '  — ' + extra : ''}`); if (!cond) failures++; };

async function call(method, path, body, headers = {}) {
  const opts = { method, headers: { 'X-Requested-With': 'ServerPanel', cookie, ...headers } };
  if (body !== undefined) {
    if (Buffer.isBuffer(body)) { opts.body = body; opts.headers['Content-Type'] = 'application/octet-stream'; }
    else { opts.body = JSON.stringify(body); opts.headers['Content-Type'] = 'application/json'; }
  }
  const r = await fetch(BASE + '/api' + path, opts);
  const sc = r.headers.get('set-cookie');
  if (sc) cookie = sc.split(';')[0];
  const text = await r.text();
  let json; try { json = JSON.parse(text); } catch { json = text; }
  return { status: r.status, json };
}

const user = process.env.ADMIN_USER || 'admin';
const pass = process.env.ADMIN_PASS;
if (!pass) throw new Error('ADMIN_PASS required');

// --- auth ---
let st = await call('GET', '/state');
if (!st.json.setupDone) {
  const r = await call('POST', '/setup', { username: user, password: pass });
  ok('first-run setup', r.status === 200);
}
ok('unauthenticated /servers is 401', (await fetch(BASE + '/api/servers')).status === 401);
const noHdr = await fetch(BASE + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: user, password: pass }) });
ok('POST without X-Requested-With rejected (CSRF)', noHdr.status === 403);
const form = await fetch(BASE + '/api/login', { method: 'POST', headers: { 'X-Requested-With': 'ServerPanel', 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'a=b' });
ok('form-encoded POST rejected', form.status === 415);
const login = await call('POST', '/login', { username: user, password: pass });
ok('login', login.status === 200);

// --- add server ---
const sshCfg = {
  name: 'test-container', host: process.env.SSH_HOST || '127.0.0.1', port: +(process.env.SSH_PORT || 2222),
  username: process.env.SSH_USER || 'tester', tags: 'test, docker',
  useSudo: !!process.env.SSH_SUDO_PASS, sudoPassword: process.env.SSH_SUDO_PASS || '',
};
if (process.env.SSH_KEY_FILE) Object.assign(sshCfg, { authType: 'key', privateKey: fs.readFileSync(process.env.SSH_KEY_FILE, 'utf8') });
else Object.assign(sshCfg, { authType: 'password', password: process.env.SSH_PASS });

const test = await call('POST', '/servers/test', sshCfg);
ok('test connection (unsaved)', test.status === 200 && test.json.ok, `${test.json.hostname} ${test.json.uname} sudo=${test.json.sudo} systemd=${test.json.systemd}`);
const created = await call('POST', '/servers', sshCfg);
ok('create server', created.status === 201);
const id = created.json.id;
ok('no secrets returned', !JSON.stringify(created.json).includes(sshCfg.password || '-----BEGIN') && !('secrets' in created.json));

// password auth too (if both given)
if (process.env.SSH_KEY_FILE && process.env.SSH_PASS) {
  const t2 = await call('POST', '/servers/test', { ...sshCfg, authType: 'password', password: process.env.SSH_PASS });
  ok('test connection with password auth', t2.status === 200 && t2.json.ok);
}

const t3 = await call('POST', `/servers/${id}/test`);
ok('test connection (saved)', t3.status === 200 && t3.json.ok, `fp=${t3.json.fingerprint}`);

// --- metrics ---
await new Promise((r) => setTimeout(r, 11000));
const m = await call('GET', `/servers/${id}/metrics?range=600`);
const mm = m.json.metrics || {};
ok('metrics: online', m.json.status === 'online', m.json.error || '');
ok('metrics: numbers', [mm.cpu, mm.mem, mm.disk, mm.load1, mm.uptime].every((v) => typeof v === 'number'),
  `cpu=${mm.cpu}% mem=${mm.mem}% disk=${mm.disk}% load=${mm.load1} up=${mm.uptime}s rx=${mm.rx}B/s`);
ok('metrics: history rows stored', m.json.history.length >= 1, `${m.json.history.length} rows`);
const list = await call('GET', '/servers');
ok('dashboard list shows server online', list.json.find((x) => x.id === id)?.status === 'online');

// --- terminal ---
const termOut = await new Promise((resolve) => {
  const ws = new WebSocket(`${BASE.replace(/^http/, 'ws')}/ws/terminal?server=${id}&cols=100&rows=30`, { headers: { cookie, origin: BASE } });
  let buf = '';
  const done = (v) => { try { ws.close(); } catch {} resolve(v); };
  ws.on('open', () => {
    ws.send(JSON.stringify({ t: 'r', c: 120, r: 40 }));
    setTimeout(() => ws.send(JSON.stringify({ t: 'd', d: 'echo SP_$((40+2))_OK; stty size\n' })), 500);
  });
  ws.on('message', (d) => { buf += d.toString(); if (/SP_42_OK[\s\S]*40 120/.test(buf)) done(buf); });
  ws.on('error', (e) => done('ERR ' + e.message));
  setTimeout(() => done(buf), 8000);
});
ok('terminal echoes command', termOut.includes('SP_42_OK'));
ok('terminal resize applied (stty size = 40 120)', /40 120/.test(termOut));
const badOrigin = await new Promise((resolve) => {
  const ws = new WebSocket(`${BASE.replace(/^http/, 'ws')}/ws/terminal?server=${id}`, { headers: { cookie, origin: 'http://evil.example' } });
  ws.on('open', () => { ws.close(); resolve('opened'); });
  ws.on('error', () => resolve('rejected'));
});
ok('terminal rejects cross-origin WS', badOrigin === 'rejected');

// --- files ---
const ls = await call('GET', `/servers/${id}/files?path=/etc`);
ok('SFTP list /etc', ls.status === 200 && ls.json.entries.some((e) => e.name === 'passwd'), `${ls.json.entries?.length} entries`);
const rd = await call('GET', `/servers/${id}/files/read?path=/etc/hostname`);
ok('SFTP read /etc/hostname', rd.status === 200 && rd.json.content.trim().length > 0);
const p = `/home/${sshCfg.username}/sp-test-${Date.now()}.conf`;
const w1 = await call('POST', `/servers/${id}/files/write`, { path: p, content: 'v1\n' });
ok('SFTP write new file', w1.status === 200 && w1.json.backup === null);
const w2 = await call('POST', `/servers/${id}/files/write`, { path: p, content: 'v2\n' });
ok('SFTP overwrite creates .bak.<ts>', w2.status === 200 && /\.bak\.\d{14}$/.test(w2.json.backup || ''), w2.json.backup);
const rd2 = await call('GET', `/servers/${id}/files/read?path=${encodeURIComponent(p)}`);
ok('SFTP read back', rd2.json.content === 'v2\n');
const bak = await call('GET', `/servers/${id}/files/read?path=${encodeURIComponent(w2.json.backup)}`);
ok('backup contains old content', bak.json.content === 'v1\n');
const up = await call('POST', `/servers/${id}/files/upload?dir=${encodeURIComponent('/home/' + sshCfg.username)}&name=upload.bin`, Buffer.from([1, 2, 3, 0, 255]));
ok('upload', up.status === 200);
const dl = await fetch(`${BASE}/api/servers/${id}/files/download?path=${encodeURIComponent('/home/' + sshCfg.username + '/upload.bin')}`, { headers: { cookie } });
const dlb = Buffer.from(await dl.arrayBuffer());
ok('download', dl.status === 200 && dlb.equals(Buffer.from([1, 2, 3, 0, 255])));
const del = await call('POST', `/servers/${id}/files/delete`, { path: `/home/${sshCfg.username}/upload.bin` });
ok('delete', del.status === 200);
const trav = await call('GET', `/servers/${id}/files?path=relative/path`);
ok('relative path rejected', trav.status === 400);
if (sshCfg.useSudo) {
  const nginx = await call('POST', `/servers/${id}/files/write`, { path: '/etc/nginx/nginx.conf', content: 'server {\n  listen 8080;\n}\n' });
  ok('sudo write to root-owned /etc/nginx/nginx.conf (+backup)', nginx.status === 200 && !!nginx.json.backup, nginx.json.backup || nginx.json.error);
  const sec = await call('GET', `/servers/${id}/files/read?path=/root/secret.txt`);
  ok('sudo read of /root/secret.txt', sec.status === 200 && sec.json.content.includes('root only'), sec.json.error || '');
  const lg = await call('GET', `/servers/${id}/logs/tail?file=/var/log/test.log&lines=10`);
  ok('logs: tail root-only /var/log/test.log via sudo', lg.status === 200 && lg.json.text.includes('hello') && lg.json.usedSudo, lg.json.error || '');
}

// --- services / processes / docker / logs ---
const sv = await call('GET', `/servers/${id}/services`);
ok('services endpoint responds', sv.status === 200, sv.json.available ? `${sv.json.services.length} services` : `unavailable: ${sv.json.message}`);
const svAct = await call('POST', `/servers/${id}/services/ssh.service/restart`);
ok('service action handled gracefully w/o systemd', sv.json.available ? svAct.status === 200 : svAct.status === 409, svAct.json.error || '');
const badUnit = await call('POST', `/servers/${id}/services/${encodeURIComponent('x;rm -rf /')}/restart`);
ok('invalid unit name rejected', badUnit.status === 400);
const ps = await call('GET', `/servers/${id}/processes?sort=cpu`);
ok('processes list', ps.status === 200 && ps.json.available && ps.json.processes.length > 0, `${ps.json.processes?.length} procs, top=${ps.json.processes?.[0]?.comm}`);
const sleeper = await (async () => {
  const ws = new WebSocket(`${BASE.replace(/^http/, 'ws')}/ws/terminal?server=${id}`, { headers: { cookie, origin: BASE } });
  await new Promise((r) => ws.on('open', r));
  ws.send(JSON.stringify({ t: 'd', d: '(sleep 777 &)\n' }));
  await new Promise((r) => setTimeout(r, 1500));
  ws.close();
  const l = await call('GET', `/servers/${id}/processes?sort=cpu&limit=500`);
  return l.json.processes.find((x) => x.args === 'sleep 777');
})();
ok('found test process to kill', !!sleeper);
if (sleeper) {
  const k = await call('POST', `/servers/${id}/processes/${sleeper.pid}/kill`, { signal: 'TERM' });
  ok('kill process', k.status === 200, k.json.error || '');
}
ok('kill PID 1 refused', (await call('POST', `/servers/${id}/processes/1/kill`, {})).status === 400);
const dk = await call('GET', `/servers/${id}/docker`);
ok('docker endpoint responds', dk.status === 200, dk.json.available ? `${dk.json.containers.length} containers` : dk.json.message);
const lf = await call('GET', `/servers/${id}/logs/files`);
ok('log file list', lf.status === 200 && Array.isArray(lf.json.files), `${lf.json.files?.length} files, journal=${lf.json.journal}`);

// --- alerts & audit ---
const upd = await call('PUT', `/servers/${id}`, { ...sshCfg, password: '', privateKey: '', sudoPassword: '', thresholds: { cpu: 90, mem: 1, disk: 90, offline: true } });
ok('update server keeping stored secrets', upd.status === 200, upd.json.error || '');
await new Promise((r) => setTimeout(r, 7000));
const al = await call('GET', '/alerts');
ok('RAM alert raised with 1% threshold', al.json.some((a) => a.kind === 'mem' && !a.resolved_at));
await call('PUT', `/servers/${id}`, { ...sshCfg, password: '', privateKey: '', sudoPassword: '', thresholds: { cpu: 90, mem: 90, disk: 90, offline: true } });
await new Promise((r) => setTimeout(r, 7000));
const al2 = await call('GET', '/alerts');
ok('RAM alert resolved after threshold restored', al2.json.some((a) => a.kind === 'mem' && a.resolved_at));
const au = await call('GET', '/audit?limit=200');
const acts = new Set(au.json.map((a) => a.action));
ok('audit log records actions', ['auth.login', 'server.create', 'terminal.open', 'file.write', 'process.kill'].every((a) => acts.has(a)), [...acts].join(','));
ok('audit has no secrets', !JSON.stringify(au.json).includes(process.env.SSH_PASS || 'zzzz-never') && !JSON.stringify(au.json).includes(pass));

console.log(`\nServer id ${id} left in place for screenshots.`);
console.log(failures ? `${failures} FAILURE(S)` : 'ALL PASSED');
process.exit(failures ? 1 : 0);
