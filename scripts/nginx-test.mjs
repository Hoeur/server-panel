// End-to-end test of the Nginx tab API against a running panel and a disposable SSH host that has
// nginx installed (Debian layout or conf.d). It CHANGES the target's nginx config — never point it
// at a real server.
// Usage: node scripts/nginx-test.mjs
// Env: PANEL_URL (default http://127.0.0.1:8088), ADMIN_USER, ADMIN_PASS,
//      SSH_HOST, SSH_PORT, SSH_USER, SSH_PASS, SSH_SUDO_PASS (sudo is needed unless SSH_USER is root),
//      SERVER_ID (optional: reuse an already-added server instead of creating one)
import WebSocket from 'ws';

const BASE = process.env.PANEL_URL || 'http://127.0.0.1:8088';
let cookie = '';
let failures = 0, passes = 0;
const ok = (name, cond, extra = '') => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? '  — ' + String(extra).replace(/\s+/g, ' ').slice(0, 300) : ''}`);
  if (cond) passes++; else failures++;
};
const section = (s) => console.log(`\n== ${s} ==`);

async function call(method, path, body) {
  const opts = { method, headers: { 'X-Requested-With': 'ServerPanel', cookie } };
  if (body !== undefined) { opts.body = JSON.stringify(body); opts.headers['Content-Type'] = 'application/json'; }
  const r = await fetch(BASE + '/api' + path, opts);
  const sc = r.headers.get('set-cookie');
  if (sc) cookie = sc.split(';')[0];
  const text = await r.text();
  let json; try { json = JSON.parse(text); } catch { json = { raw: text }; }
  return { status: r.status, json };
}

/** Run a shell command on the target through the panel's terminal WebSocket; returns its output. */
function shell(id, cmd, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`${BASE.replace(/^http/, 'ws')}/ws/terminal?server=${id}&cols=250&rows=50`, { headers: { cookie, origin: BASE } });
    let buf = '';
    const t = setTimeout(() => { ws.close(); reject(new Error(`shell timeout; got: ${buf.slice(-300)}`)); }, timeoutMs);
    // The echoed command line contains __SP''END__, only the real output contains __SPEND__.
    ws.on('open', () => ws.send(JSON.stringify({ t: 'd', d: `${cmd}; echo; echo __SP''END__\n` })));
    ws.on('message', (d) => {
      buf += d.toString();
      const i = buf.indexOf('__SPEND__');
      if (i >= 0) { clearTimeout(t); ws.close(); resolve(buf.slice(0, i)); }
    });
    ws.on('error', (e) => { clearTimeout(t); reject(e); });
  });
}

const user = process.env.ADMIN_USER || 'admin';
const pass = process.env.ADMIN_PASS;
if (!pass) throw new Error('ADMIN_PASS required');
const st0 = await call('GET', '/state');
if (!st0.json.setupDone) await call('POST', '/setup', { username: user, password: pass });
ok('login', (await call('POST', '/login', { username: user, password: pass })).status === 200);
ok('nginx endpoints require auth', (await fetch(`${BASE}/api/servers/1/nginx`)).status === 401);

let id = process.env.SERVER_ID ? +process.env.SERVER_ID : null;
if (!id) {
  const c = await call('POST', '/servers', {
    name: 'nginx-test', host: process.env.SSH_HOST || '127.0.0.1', port: +(process.env.SSH_PORT || 2222), username: process.env.SSH_USER || 'tester',
    authType: 'password', password: process.env.SSH_PASS, useSudo: !!process.env.SSH_SUDO_PASS, sudoPassword: process.env.SSH_SUDO_PASS || '', tags: 'test',
  });
  ok('create server', c.status === 201, c.json.error);
  id = c.json.id;
}
const N = `/servers/${id}/nginx`;
const stamp = Date.now().toString(36);
const proxyName = `sp-proxy-${stamp}`, staticName = `sp-static-${stamp}`;
const proxyHost = `proxy-${stamp}.test`, staticHost = `static-${stamp}.test`;

section('detection & status');
const det = await call('GET', `${N}/detect`);
ok('detect: nginx available', det.status === 200 && det.json.available === true, JSON.stringify(det.json));
const st = await call('GET', N);
ok('status: version / layout / test', st.status === 200 && st.json.available && !!st.json.version && st.json.test?.ok,
  `v=${st.json.version} layout=${st.json.layout} systemd=${st.json.systemd} running=${st.json.running} certbot=${st.json.certbot} test=${st.json.test?.ok}`);
const info = st.json;
ok('status: log files listed', Array.isArray(info.logs) && info.logs.some((l) => /error\.log$/.test(l)), (info.logs || []).join(' '));
const t1 = await call('POST', `${N}/test`);
ok('test config button', t1.status === 200 && t1.json.ok, t1.json.output);

section('sites list');
const s1 = await call('GET', `${N}/sites`);
ok('list sites', s1.status === 200 && Array.isArray(s1.json.sites), s1.json.sites?.map((x) => `${x.name}:${x.enabled ? 'on' : 'off'}:${x.listen.join(',')}:${x.serverNames.join(',')}`).join(' '));

section('injection / validation');
const bad = [
  ['server_name with ;', { template: 'proxy', serverName: 'a.com; include /etc/passwd', upstream: '127.0.0.1:9000' }],
  ['server_name with newline', { template: 'proxy', serverName: 'a.com\n}', upstream: '127.0.0.1:9000' }],
  ['server_name with braces', { template: 'proxy', serverName: 'a.com{', upstream: '127.0.0.1:9000' }],
  ['upstream with ;', { template: 'proxy', serverName: 'a.com', upstream: '127.0.0.1:9000; }' }],
  ['upstream with $()', { template: 'proxy', serverName: 'a.com', upstream: '$(id):80' }],
  ['bad listen port', { template: 'proxy', serverName: 'a.com', upstream: '127.0.0.1:9000', listen: '70000' }],
  ['bad body size', { template: 'proxy', serverName: 'a.com', upstream: '127.0.0.1:9000', maxBodySize: '10m; root /' }],
  ['static root traversal', { template: 'static', serverName: 'a.com', root: '/var/www/../../etc' }],
  ['static root with ;', { template: 'static', serverName: 'a.com', root: '/var/www/x;' }],
  ['static root with space', { template: 'static', serverName: 'a.com', root: '/var/www/x y' }],
  ['index with ;', { template: 'static', serverName: 'a.com', root: '/var/www/x', index: 'index.html;' }],
  ['site name traversal', { template: 'proxy', name: '../../tmp/x', serverName: 'a.com', upstream: '127.0.0.1:9000' }],
  ['site name with quote', { template: 'proxy', name: "x'y", serverName: 'a.com', upstream: '127.0.0.1:9000' }],
  ['unknown template', { template: 'php', serverName: 'a.com' }],
];
for (const [label, body] of bad) {
  const r = await call('POST', `${N}/preview`, body);
  ok(`rejected: ${label}`, r.status === 400, r.json.error);
}
const c400 = await call('POST', `${N}/sites`, bad[0][1]);
ok('create with injected server_name rejected', c400.status === 400);
ok('site name traversal in URL rejected', (await call('POST', `${N}/sites/..%2F..%2Fetc%2Fpasswd/disable`)).status === 400);
ok('file read outside nginx dir rejected', (await call('GET', `${N}/file?name=${encodeURIComponent('../../etc/shadow')}`)).status === 400);
const cb = await call('POST', `${N}/certbot`, { domains: ['a.com'], email: 'x@y.com; rm -rf /' });
ok('certbot: injected e-mail rejected', cb.status === 400, cb.json.error);
const cb2 = await call('POST', `${N}/certbot`, { domains: ['a.com --staging'], email: 'x@y.com' });
ok('certbot: injected domain rejected', cb2.status === 400, cb2.json.error);
ok('mutating call without X-Requested-With rejected', (await fetch(`${BASE}/api${N}/reload`, { method: 'POST', headers: { cookie } })).status === 403);

section('new reverse-proxy site');
const proxyBody = { template: 'proxy', name: proxyName, serverName: `${proxyHost} www.${proxyHost}`, listen: 80, upstream: '127.0.0.1:9000', websocket: true, maxBodySize: '25m' };
const pv = await call('POST', `${N}/preview`, proxyBody);
ok('preview proxy config', pv.status === 200 && pv.json.config.includes('proxy_pass http://127.0.0.1:9000;') && pv.json.config.includes('Upgrade $http_upgrade') && pv.json.config.includes('client_max_body_size 25m;'), pv.json.path);
const cp = await call('POST', `${N}/sites`, proxyBody);
ok('create proxy site (enable + test + reload)', cp.status === 201 && cp.json.test?.ok && cp.json.reloaded, `${cp.json.path} reload=${cp.json.how} ${cp.json.error || ''}`);
const dup = await call('POST', `${N}/sites`, proxyBody);
ok('duplicate site name refused', dup.status === 409, dup.json.error);
const out = await shell(id, `curl -s -m 5 -H 'Host: ${proxyHost}' http://127.0.0.1/`);
ok('proxy actually proxies to upstream (curl on target)', out.includes('hello from upstream backend'), out.split('\n').slice(-3).join(' | '));

section('new static site');
const staticRoot = `/var/www/${staticName}`;
const staticBody = { template: 'static', name: staticName, serverName: staticHost, listen: 8081, root: staticRoot, index: 'index.html', spa: true, ipv6: false };
const ps = await call('POST', `${N}/preview`, staticBody);
ok('preview static config (SPA fallback)', ps.status === 200 && ps.json.config.includes(`root ${staticRoot};`) && ps.json.config.includes('try_files $uri $uri/ /index.html;'));
const cs = await call('POST', `${N}/sites`, staticBody);
ok('create static site', cs.status === 201 && cs.json.test?.ok, cs.json.error || cs.json.path);
const idx = await call('POST', `/servers/${id}/files/write`, { path: `${staticRoot}/index.html`, content: `static ok ${stamp}\n` });
ok('write index.html into new root (Files API, sudo)', idx.status === 200, idx.json.error);
const sOut = await shell(id, `curl -s -m 5 -H 'Host: ${staticHost}' http://127.0.0.1:8081/some/spa/route`);
ok('static site serves SPA fallback', sOut.includes(`static ok ${stamp}`), sOut.split('\n').slice(-3).join(' | '));

section('enable / disable');
const s2 = await call('GET', `${N}/sites`);
const ps2 = s2.json.sites.find((x) => x.name === proxyName);
ok('new site listed as enabled with server_name/listen', ps2?.enabled && ps2.serverNames.includes(proxyHost) && ps2.listen.includes(80), JSON.stringify(ps2));
const dis = await call('POST', `${N}/sites/${proxyName}/disable`);
ok('disable site (test + reload)', dis.status === 200 && dis.json.test?.ok, dis.json.error || dis.json.how);
await new Promise((r) => setTimeout(r, 1000)); // nginx -s reload is asynchronous (old workers drain)
const out2 = await shell(id, `curl -s -m 5 -H 'Host: ${proxyHost}' http://127.0.0.1/`);
ok('disabled site no longer proxies', !out2.includes('hello from upstream backend'));
ok('state shows disabled', (await call('GET', `${N}/sites`)).json.sites.find((x) => x.name === proxyName)?.enabled === false);
const en = await call('POST', `${N}/sites/${proxyName}/enable`);
ok('enable site again', en.status === 200 && en.json.test?.ok, en.json.error);
ok('enable an enabled site → 409', (await call('POST', `${N}/sites/${proxyName}/enable`)).status === 409);

section('edit config');
const rd = await call('GET', `${N}/file?name=${proxyName}`);
ok('read site config', rd.status === 200 && rd.json.content.includes('proxy_pass'), rd.json.path);
const edited = rd.json.content.replace('client_max_body_size 25m;', 'client_max_body_size 30m;');
const wv = await call('POST', `${N}/file`, { name: proxyName, content: edited });
ok('edit valid → saved, backup, test ok, reloaded', wv.status === 200 && /\.bak\.\d{14}$/.test(wv.json.backup) && wv.json.test?.ok && wv.json.reloaded, `${wv.json.backup} ${wv.json.how}`);
ok('edited content persisted', (await call('GET', `${N}/file?name=${proxyName}`)).json.content.includes('client_max_body_size 30m;'));
const broken = edited.replace('proxy_http_version 1.1;', 'proxy_http_version 1.1;\n        this_is_not_a_directive on;');
const wi = await call('POST', `${N}/file`, { name: proxyName, content: broken });
ok('edit invalid → 422 with nginx -t output', wi.status === 422 && /unknown directive/.test(wi.json.error) && /rolled back/.test(wi.json.error), wi.json.error);
const after = await call('GET', `${N}/file?name=${proxyName}`);
ok('invalid edit auto-rolled back (file unchanged)', after.json.content === edited);
ok('config still valid after rollback', (await call('POST', `${N}/test`)).json.ok);
const mainConf = await call('GET', `${N}/file?name=%40main`);
ok('read nginx.conf', mainConf.status === 200 && /http\s*\{/.test(mainConf.json.content), mainConf.json.path);
const mw = await call('POST', `${N}/file`, { name: '@main', content: mainConf.json.content.replace(/(http\s*\{)/, '$1\n\tbroken_main_directive;') });
ok('nginx.conf invalid edit rolled back', mw.status === 422 && (await call('GET', `${N}/file?name=%40main`)).json.content === mainConf.json.content);

section('reload / restart guarded by nginx -t');
const rl = await call('POST', `${N}/reload`);
ok('reload (valid config)', rl.status === 200 && rl.json.reloaded, rl.json.how || rl.json.error);
// Break the config out-of-band (as an admin would by hand), then try to reload.
const brokenPath = `${info.layout === 'debian' ? info.sitesEnabled : info.confD}/zz-sp-broken-${stamp}.conf`;
await call('POST', `/servers/${id}/files/write`, { path: brokenPath, content: 'server { listen 80; bogus_directive; }\n' });
const rlBad = await call('POST', `${N}/reload`);
ok('reload refused while nginx -t fails', rlBad.status === 422 && /refusing to reload/.test(rlBad.json.error), rlBad.json.error);
const rsBad = await call('POST', `${N}/restart`);
ok('restart refused while nginx -t fails', rsBad.status === 422 && /refusing to restart/.test(rsBad.json.error));
const stBad = await call('GET', N);
ok('status shows failing test', stBad.json.test && stBad.json.test.ok === false);
const pre = (await call('GET', `${N}/file?name=${proxyName}`)).json.content;
const wPre = await call('POST', `${N}/file`, { name: proxyName, content: pre.replace('30m', '31m') });
ok('save while config already broken → rolled back with note', wPre.status === 422 && /already failing/.test(wPre.json.error));
await call('POST', `/servers/${id}/files/delete`, { path: brokenPath });
ok('config valid again', (await call('POST', `${N}/test`)).json.ok);
const rs = await call('POST', `${N}/restart`);
ok('restart', rs.status === 200, rs.json.how || rs.json.error);
await new Promise((r) => setTimeout(r, 1000));
const out3 = await shell(id, `curl -s -m 5 -H 'Host: ${proxyHost}' http://127.0.0.1/`);
ok('proxy works after restart', out3.includes('hello from upstream backend'));

section('logs (reuses Logs tab endpoint)');
const logFile = `${info.logDir || '/var/log/nginx'}/${proxyName}.access.log`;
const lg = await call('GET', `/servers/${id}/logs/tail?file=${encodeURIComponent(logFile)}&lines=20`);
ok('tail per-site access log', lg.status === 200 && lg.json.text.includes('GET / '), `${logFile} usedSudo=${lg.json.usedSudo}`);
const le = await call('GET', `/servers/${id}/logs/tail?file=${encodeURIComponent((info.logDir || '/var/log/nginx') + '/error.log')}&lines=20`);
ok('tail nginx error.log', le.status === 200, le.json.error || `${le.json.text.split('\n').length} lines`);

section('certbot');
const cbr = await call('POST', `${N}/certbot`, { site: proxyName, domains: [proxyHost], email: 'admin@example.com' });
if (info.certbot) ok('certbot ran and returned output', cbr.status === 200 && typeof cbr.json.output === 'string', `exit=${cbr.json.code} ${cbr.json.output?.split('\n').slice(-2).join(' | ')}`);
else ok('certbot missing → 409 with note', cbr.status === 409 && /not installed/.test(cbr.json.error), cbr.json.error);

section('delete');
const del = await call('POST', `${N}/sites/${proxyName}/delete`);
ok('delete proxy site (backup first)', del.status === 200 && /\.bak\.\d{14}$/.test(del.json.backup) && del.json.test?.ok, `${del.json.backup} ${del.json.error || ''}`);
const bk = await shell(id, `test -f '${del.json.backup}' && echo BAK''EXISTS`);
ok('deleted site backup exists on target', bk.includes('BAKEXISTS'), del.json.backup);
const del2 = await call('POST', `${N}/sites/${staticName}/delete`);
ok('delete static site', del2.status === 200, del2.json.error);
const s3 = await call('GET', `${N}/sites`);
ok('deleted sites gone from list (backups hidden)', !s3.json.sites.some((x) => x.name === proxyName || x.name === staticName));
ok('delete missing site → 404', (await call('POST', `${N}/sites/${proxyName}/delete`)).status === 404);

section('audit');
const au = await call('GET', `/audit?limit=300&server=${id}`);
const acts = new Set(au.json.map((a) => a.action));
for (const a of ['nginx.status', 'nginx.test', 'nginx.reload', 'nginx.restart', 'nginx.site_create', 'nginx.site_enable', 'nginx.site_disable', 'nginx.file_write', 'nginx.file_read', 'nginx.site_delete', 'nginx.certbot']) {
  ok(`audit has ${a}`, acts.has(a));
}
ok('failed actions audited as failed', au.json.some((a) => a.action === 'nginx.file_write' && !a.ok) && au.json.some((a) => a.action === 'nginx.reload' && !a.ok));
const secrets = [process.env.SSH_PASS, process.env.SSH_SUDO_PASS].filter(Boolean);
ok('no secrets in audit log', !secrets.some((s) => JSON.stringify(au.json).includes(s)));

console.log(`\n${passes} passed, ${failures} failed`);
process.exit(failures ? 1 : 0);
