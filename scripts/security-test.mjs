// End-to-end security test. Spawns its own panel instances on a throwaway DATA_DIR and HOME
// (so the master key lands in <tmp>/home/.config/serverpanel, never in your real ~/.config),
// plus a mock Telegram Bot API (TELEGRAM_API_BASE). Nothing is sent to real Telegram.
//
// Usage:
//   SSH_HOST=127.0.0.1 SSH_PORT=2222 SSH_USER=tester SSH_PASS=... [SSH_SUDO_PASS=...] \
//   [LIVE_DATA_DIR=./data]   # optional: dry-run the key migration on a snapshot COPY of a live data dir
//   node scripts/security-test.mjs
//
// Never prints passwords, TOTP secrets, recovery codes or tokens.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import WebSocket from 'ws';
import { hotp, base32Decode, currentStep } from '../src/totp.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const T = fs.mkdtempSync(path.join(os.tmpdir(), 'sp-sec-'));
const HOME = path.join(T, 'home');
const DATA = path.join(T, 'data');
fs.mkdirSync(HOME, { recursive: true });
const PORT = +(process.env.TEST_PORT || 18291);
const BASE = `http://127.0.0.1:${PORT}`;
const KEY_DIR = path.join(HOME, '.config', 'serverpanel');
const NEW_KEY = path.join(KEY_DIR, 'secret.key');
const LEGACY_KEY = path.join(DATA, 'secret.key');

const SSH = {
  host: process.env.SSH_HOST || '127.0.0.1', port: +(process.env.SSH_PORT || 2222),
  user: process.env.SSH_USER || 'tester', pass: process.env.SSH_PASS, sudo: process.env.SSH_SUDO_PASS || '',
};
if (!SSH.pass) throw new Error('SSH_PASS required');
const ADMIN = 'admin';
let adminPass = crypto.randomBytes(12).toString('base64url');
const TG_TOKEN = `123456:${crypto.randomBytes(18).toString('base64url')}`;
const SECRETS = [adminPass, SSH.pass, SSH.sudo, TG_TOKEN].filter(Boolean); // never allowed in audit / alerts

let failures = 0, passes = 0;
const ok = (name, cond, extra = '') => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? '  — ' + extra : ''}`);
  if (cond) passes++; else failures++;
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const section = (s) => console.log(`\n== ${s} ==`);

// ---------------- mock Telegram ----------------
const tg = [];
const mock = http.createServer((req, res) => {
  let b = '';
  req.on('data', (d) => (b += d));
  req.on('end', () => {
    let body = {}; try { body = JSON.parse(b); } catch {}
    tg.push({ url: req.url, tokenOk: req.url === `/bot${TG_TOKEN}/sendMessage`, text: String(body.text || ''), chat: body.chat_id });
    res.setHeader('content-type', 'application/json');
    res.end('{"ok":true,"result":{}}');
  });
});
await new Promise((r) => mock.listen(0, '127.0.0.1', r));
const TG_BASE = `http://127.0.0.1:${mock.address().port}`;
async function waitTg(pred, ms = 5000, from = 0) {
  const end = Date.now() + ms;
  while (Date.now() < end) { const m = tg.slice(from).find(pred); if (m) return m; await sleep(100); }
  return null;
}

// ---------------- panel process control ----------------
let proc = null, procOut = '';
const panelLog = fs.createWriteStream(path.join(T, 'panel.log'));
function baseEnv(extra) {
  return {
    PATH: process.env.PATH, HOME, DATA_DIR: DATA, PORT: String(PORT), HOST: '127.0.0.1', TRUST_PROXY: '1',
    TELEGRAM_API_BASE: TG_BASE, POLL_INTERVAL_MS: '60000', LOGIN_LOCK_MINUTES: '0.1', ...extra,
  };
}
async function startPanel(extra = {}, { expectFail = false } = {}) {
  procOut = '';
  const p = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'src/index.js'], { cwd: ROOT, env: baseEnv(extra), stdio: ['ignore', 'pipe', 'pipe'] });
  const onData = (d) => { procOut += d; panelLog.write(d); };
  p.stdout.on('data', onData); p.stderr.on('data', onData);
  const exited = new Promise((r) => p.on('exit', (code) => r(code)));
  const res = await Promise.race([
    exited.then((code) => ({ exited: true, code })),
    (async () => { while (!/listening on/.test(procOut)) await sleep(50); return { exited: false }; })(),
    sleep(15000).then(() => ({ timeout: true })),
  ]);
  if (res.exited) { if (!expectFail) throw new Error(`panel exited (${res.code}): ${procOut.slice(-500)}`); return { ...res, out: procOut }; }
  if (res.timeout) throw new Error('panel did not start');
  proc = p; proc.exitedP = exited;
  return { exited: false, out: procOut };
}
async function stopPanel() {
  if (!proc) return;
  proc.kill('SIGTERM');
  await proc.exitedP;
  proc = null;
}

// ---------------- HTTP client (one per "device") ----------------
class Client {
  constructor(ip, name) { this.ip = ip; this.cookie = ''; this.ua = `SecTest/1.0 (${name})`; }
  async call(method, p, body, extraHeaders = {}) {
    const headers = { 'X-Requested-With': 'ServerPanel', 'X-Forwarded-For': this.ip, 'User-Agent': this.ua, ...extraHeaders };
    if (this.cookie) headers.cookie = this.cookie;
    const opts = { method, headers };
    if (body !== undefined) { opts.body = JSON.stringify(body); headers['Content-Type'] = 'application/json'; }
    const r = await fetch(BASE + '/api' + p, opts);
    const sc = r.headers.get('set-cookie');
    if (sc) this.cookie = /sp_session=;/.test(sc) ? '' : sc.split(';')[0];
    const text = await r.text();
    let json; try { json = JSON.parse(text); } catch { json = text; }
    return { status: r.status, json, headers: r.headers, setCookie: sc };
  }
  login(user = ADMIN, pass = adminPass) { return this.call('POST', '/login', { username: user, password: pass }); }
  async login2(code, user = ADMIN, pass = adminPass) {
    const r1 = await this.login(user, pass);
    if (r1.status !== 200 || !r1.json.twoFactor) return { first: r1, second: null };
    return { first: r1, second: await this.call('POST', '/login/2fa', { pendingToken: r1.json.pendingToken, code }) };
  }
}

function openTerm(client, serverId) {
  const ws = new WebSocket(`ws://127.0.0.1:${PORT}/ws/terminal?server=${serverId}&cols=100&rows=30`, { headers: { cookie: client.cookie, origin: BASE } });
  const t = { ws, buf: '', closed: null };
  t.closedP = new Promise((r) => ws.on('close', (code, reason) => { t.closed = { code, reason: reason.toString() }; r(t.closed); }));
  t.openP = new Promise((r) => { ws.on('open', () => r(true)); ws.on('error', () => r(false)); });
  ws.on('message', (d) => (t.buf += d.toString()));
  t.waitFor = async (re, ms = 8000) => { const end = Date.now() + ms; while (Date.now() < end) { if (re.test(t.buf)) return true; await sleep(100); } return false; };
  return t;
}
const withTimeout = (p, ms) => Promise.race([p, sleep(ms).then(() => null)]);

// TOTP helpers: wait until a fresh step so the code was never used before.
async function freshCode(secret, lastStepUsed) {
  while (currentStep() <= lastStepUsed) await sleep(250);
  const step = currentStep();
  return { code: hotp(base32Decode(secret), step), step };
}

try {
  // =====================================================================
  section('TOTP implementation vs RFC test vectors');
  const rfcKey = Buffer.from('12345678901234567890');
  const hotpVec = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
  ok('RFC 4226 HOTP vectors (10)', hotpVec.every((v, i) => hotp(rfcKey, i) === v));
  const totpVec = [[59, '94287082'], [1111111109, '07081804'], [1111111111, '14050471'], [1234567890, '89005924'], [2000000000, '69279037'], [20000000000, '65353130']];
  ok('RFC 6238 TOTP SHA1 vectors (6)', totpVec.every(([t, v]) => hotp(rfcKey, Math.floor(t / 30), { digits: 8 }) === v));

  // =====================================================================
  section('Key migration: legacy data/secret.key -> ~/.config/serverpanel/secret.key');
  // 1) Build a "legacy" install: key file inside the data dir.
  let r0 = await startPanel({ PANEL_SECRET_FILE: LEGACY_KEY });
  ok('legacy-layout panel starts with key in data dir', fs.existsSync(LEGACY_KEY) && !fs.existsSync(NEW_KEY));
  const A = new Client('10.0.0.1', 'device-A');
  ok('first-run setup', (await A.call('POST', '/setup', { username: ADMIN, password: adminPass })).status === 200);
  const sshCfg = { name: 'sec-test', host: SSH.host, port: SSH.port, username: SSH.user, authType: 'password', password: SSH.pass, useSudo: !!SSH.sudo, sudoPassword: SSH.sudo, tags: 'test' };
  const created = await A.call('POST', '/servers', sshCfg);
  ok('create server with encrypted credentials', created.status === 201);
  const sid = created.json.id;
  const st = await A.call('PUT', '/settings', { telegramEnabled: true, telegramToken: TG_TOKEN, telegramChatId: '424242' });
  ok('configure Telegram (mock endpoint)', st.status === 200);
  await stopPanel();
  const legacyKeyHex = fs.readFileSync(LEGACY_KEY, 'utf8').trim();

  // 2) Wrong key must refuse to start, without creating/removing key files.
  r0 = await startPanel({ PANEL_SECRET: 'definitely-the-wrong-key' }, { expectFail: true });
  ok('wrong PANEL_SECRET -> refuses to start', r0.exited && r0.code !== 0 && /Refusing to start/.test(r0.out), `exit ${r0.code}`);
  const badData = path.join(T, 'data-badkey');
  fs.cpSync(DATA, badData, { recursive: true });
  fs.writeFileSync(path.join(badData, 'secret.key'), crypto.randomBytes(32).toString('hex') + '\n', { mode: 0o600 });
  r0 = await startPanel({ DATA_DIR: badData }, { expectFail: true });
  ok('mismatched legacy key -> refuses to start', r0.exited && r0.code !== 0 && /cannot decrypt/.test(r0.out));
  ok('failed migration leaves no new key and keeps legacy key', !fs.existsSync(NEW_KEY) && fs.existsSync(path.join(badData, 'secret.key')));

  // 3) Real migration.
  r0 = await startPanel();
  ok('startup migrates key', /Migrated master key/.test(r0.out));
  ok('legacy data/secret.key removed', !fs.existsSync(LEGACY_KEY));
  ok('new key file exists with same key', fs.existsSync(NEW_KEY) && fs.readFileSync(NEW_KEY, 'utf8').trim() === legacyKeyHex);
  ok('key file mode 0600', (fs.statSync(NEW_KEY).mode & 0o777) === 0o600, (fs.statSync(NEW_KEY).mode & 0o777).toString(8));
  ok('key dir mode 0700', (fs.statSync(KEY_DIR).mode & 0o777) === 0o700, (fs.statSync(KEY_DIR).mode & 0o777).toString(8));
  ok('login after migration', (await A.login()).status === 200);
  const tconn = await A.call('POST', `/servers/${sid}/test`);
  ok('stored SSH credentials still decrypt (test connection)', tconn.status === 200 && tconn.json.ok, tconn.json.error || '');
  const sset = await A.call('GET', '/settings');
  ok('Telegram token still decrypts', sset.json.telegramTokenSet === true);
  let mark = tg.length;
  const tt = await A.call('POST', '/settings/telegram-test');
  ok('Telegram test goes to mock API base with stored token', tt.status === 200 && !!(await waitTg((m) => m.tokenOk && /test notification/.test(m.text), 3000, mark)));
  await stopPanel();
  r0 = await startPanel();
  ok('restart after migration: loads key from new location', /master key: file: .*\.config\/serverpanel\/secret\.key/.test(r0.out) && !/Migrated/.test(r0.out));

  // =====================================================================
  section('Security headers');
  const hr = await fetch(BASE + '/');
  ok('nosniff / no-referrer / Permissions-Policy present', hr.headers.get('x-content-type-options') === 'nosniff' && hr.headers.get('referrer-policy') === 'no-referrer' && /camera=\(\)/.test(hr.headers.get('permissions-policy') || ''));
  ok('no HSTS without COOKIE_SECURE', !hr.headers.get('strict-transport-security'));

  // =====================================================================
  section('Login alerts');
  await A.login();
  mark = tg.length;
  const B = new Client('10.0.0.2', 'device-B');
  ok('login from new IP', (await B.login()).status === 200);
  ok('Telegram: successful-login alert with IP + UA', !!(await waitTg((m) => /Successful login/.test(m.text) && m.text.includes('10.0.0.2') && m.text.includes('device-B'), 5000, mark)));
  ok('Telegram: new-IP alert', !!(await waitTg((m) => /new IP/.test(m.text) && m.text.includes('10.0.0.2'), 5000, mark)));
  mark = tg.length;
  await A.login();
  await sleep(800);
  ok('no new-IP alert for a known IP', !tg.slice(mark).some((m) => /new IP/.test(m.text)));

  // =====================================================================
  section('TOTP 2FA');
  ok('2FA setup requires password', (await A.call('POST', '/2fa/setup', { password: 'wrong-password-x' })).status === 403);
  const setup = await A.call('POST', '/2fa/setup', { password: adminPass });
  ok('2FA setup returns QR (SVG data URL) + secret', setup.status === 200 && /^data:image\/svg\+xml;base64,/.test(setup.json.qr) && /^[A-Z2-7]{32}$/.test(setup.json.secret) && setup.json.otpauthUrl.startsWith('otpauth://totp/'));
  const SECRET = setup.json.secret;
  SECRETS.push(SECRET);
  const key = base32Decode(SECRET);
  const valid = new Set([-1, 0, 1].map((d) => hotp(key, currentStep() + d)));
  let wrong = '000000'; while (valid.has(wrong)) wrong = String(Math.floor(Math.random() * 1e6)).padStart(6, '0');
  ok('enable rejects wrong code', (await A.call('POST', '/2fa/enable', { code: wrong })).status === 400);
  let step = currentStep();
  mark = tg.length;
  const en = await A.call('POST', '/2fa/enable', { code: hotp(key, step) });
  ok('enable with valid code', en.status === 200 && en.json.recoveryCodes?.length === 8, `revoked ${en.json.revokedSessions} other session(s)`);
  const RC = en.json.recoveryCodes || [];
  SECRETS.push(...RC);
  let lastStep = step;
  ok('enabling 2FA revoked other sessions (B -> 401)', (await B.call('GET', '/servers')).status === 401);
  ok('current session kept', (await A.call('GET', '/servers')).status === 200);
  ok('Telegram: 2FA-enabled alert', !!(await waitTg((m) => /2FA enabled/.test(m.text), 5000, mark)));
  const s2 = await A.call('GET', '/2fa');
  ok('2FA status enabled, 8 recovery codes', s2.json.enabled && s2.json.recoveryCodesRemaining === 8);

  const C = new Client('10.0.0.3', 'device-C');
  const c1 = await C.login();
  ok('password step returns twoFactor + pending token, no session cookie', c1.status === 200 && c1.json.twoFactor && !!c1.json.pendingToken && !c1.setCookie);
  ok('no access with only the password step', (await C.call('GET', '/servers')).status === 401);
  ok('wrong TOTP code rejected', (await C.call('POST', '/login/2fa', { pendingToken: c1.json.pendingToken, code: wrong })).status === 401);
  ok('bogus pending token rejected', (await C.call('POST', '/login/2fa', { pendingToken: 'nope', code: hotp(key, currentStep()) })).status === 401);
  const fc = await freshCode(SECRET, lastStep);
  const c2 = await C.call('POST', '/login/2fa', { pendingToken: c1.json.pendingToken, code: fc.code });
  ok('valid TOTP code accepted', c2.status === 200 && !!C.cookie && (await C.call('GET', '/servers')).status === 200);
  lastStep = fc.step;
  const D = new Client('10.0.0.4', 'device-D');
  const d1 = await D.login2(fc.code);
  ok('reused TOTP code rejected', d1.second?.status === 401);
  const d2 = await D.login2(RC[0]);
  ok('recovery code accepted', d2.second?.status === 200);
  const E = new Client('10.0.0.5', 'device-E');
  ok('same recovery code rejected the 2nd time', (await E.login2(RC[0])).second?.status === 401);
  ok('recovery code is case/format-insensitive', (await E.login2(RC[1].toLowerCase().replaceAll('-', ''))).second?.status === 200);
  ok('recovery codes remaining = 6', (await A.call('GET', '/2fa')).json.recoveryCodesRemaining === 6);

  section('TOTP step is rate-limited like the password step');
  const F = new Client('10.0.0.6', 'device-F');
  const f1 = await F.login();
  mark = tg.length;
  const fr = [];
  for (let i = 0; i < 5; i++) fr.push((await F.call('POST', '/login/2fa', { pendingToken: f1.json.pendingToken, code: wrong })).status);
  ok('5 wrong codes -> 401s', fr.every((x) => x === 401), fr.join(','));
  const f6 = await F.call('POST', '/login/2fa', { pendingToken: f1.json.pendingToken, code: wrong });
  ok('6th 2FA attempt locked (429)', f6.status === 429 && +f6.headers.get('retry-after') > 0);
  ok('password step also locked for that IP', (await F.login()).status === 429);
  ok('Telegram: lockout alert', !!(await waitTg((m) => /lockout/i.test(m.text) && m.text.includes('10.0.0.6'), 5000, mark)));
  await sleep(6500); // LOGIN_LOCK_MINUTES=0.1 in this phase
  ok('lock expires; login with recovery code works', (await F.login2(RC[2])).second?.status === 200);

  // =====================================================================
  section('Session management');
  const sl = await A.call('GET', '/sessions');
  const cur = sl.json.find((x) => x.current);
  ok('sessions list has current session with ip + user agent + timestamps', !!cur && cur.ip === '10.0.0.1' && cur.userAgent.includes('device-A') && cur.createdAt > 0 && cur.lastSeen > 0, `${sl.json.length} sessions`);
  const G = new Client('10.0.0.7', 'device-G');
  ok('G logs in', (await G.login2(RC[3])).second?.status === 200);
  const term = openTerm(G, sid);
  ok('G terminal opens', await term.openP);
  term.ws.send(JSON.stringify({ t: 'd', d: 'echo SP_$((6*7))_SEC\n' }));
  ok('G terminal echoes', await term.waitFor(/SP_42_SEC/));
  const gs = (await A.call('GET', '/sessions')).json.find((x) => x.ip === '10.0.0.7');
  const t0 = Date.now();
  ok('revoke G session', (await A.call('DELETE', `/sessions/${gs.id}`)).status === 200);
  const closed = await withTimeout(term.closedP, 3000);
  ok('revoked session closes open terminal WS', closed?.code === 4401, closed ? `code ${closed.code} "${closed.reason}" after ${Date.now() - t0} ms` : 'not closed');
  ok('revoked session gets 401 on API', (await G.call('GET', '/servers')).status === 401);
  const g2 = openTerm(G, sid);
  ok('revoked session cannot open new terminal', !(await g2.openP));
  const H = new Client('10.0.0.8', 'device-H');
  await H.login2(RC[4]);
  ok('H logged in', (await H.call('GET', '/servers')).status === 200);
  const ro = await A.call('POST', '/sessions/revoke-others');
  ok('log out all other devices', ro.status === 200 && ro.json.revoked >= 1, `${ro.json.revoked} revoked`);
  ok('H -> 401, A still 200', (await H.call('GET', '/servers')).status === 401 && (await A.call('GET', '/servers')).status === 200);
  ok('only current session remains', (await A.call('GET', '/sessions')).json.length === 1);

  // =====================================================================
  if (SSH.sudo) {
    section('sudo actions -> audit + alert');
    mark = tg.length;
    const sr = await A.call('GET', `/servers/${sid}/files/read?path=/root/secret.txt`);
    ok('sudo-backed file read works', sr.status === 200, sr.json.error || '');
    const sm = await waitTg((m) => /sudo used: file\.read/.test(m.text), 5000, mark);
    ok('Telegram: sudo alert with server + action', !!sm && sm.text.includes('sec-test') && sm.text.includes('/root/secret.txt'));
    const lr = await A.call('GET', `/servers/${sid}/logs/tail?file=/var/log/test.log&lines=5`);
    ok('sudo log tail alert', lr.status === 200 && !!(await waitTg((m) => /sudo used: logs\.view/.test(m.text), 5000, mark)));
    const au = await A.call('GET', '/audit?limit=50');
    ok('audit marks sudo actions', au.json.some((a) => a.action === 'file.read' && /\[sudo\]/.test(a.detail || '')));
  }

  // =====================================================================
  section('Password change');
  const I = new Client('10.0.0.9', 'device-I');
  await I.login2(RC[5]);
  ok('I logged in', (await I.call('GET', '/servers')).status === 200);
  ok('wrong current password rejected', (await A.call('POST', '/password', { current: 'nope-nope-nope', next: 'x'.repeat(12) })).status === 403);
  const newPass = crypto.randomBytes(12).toString('base64url');
  SECRETS.push(newPass);
  mark = tg.length;
  const pc = await A.call('POST', '/password', { current: adminPass, next: newPass });
  adminPass = newPass;
  ok('password changed', pc.status === 200 && pc.json.revokedSessions >= 1);
  ok('other session revoked, current kept', (await I.call('GET', '/servers')).status === 401 && (await A.call('GET', '/servers')).status === 200);
  ok('Telegram: password-changed alert', !!(await waitTg((m) => /password changed/i.test(m.text), 5000, mark)));

  // =====================================================================
  section('Disable 2FA');
  const J = new Client('10.0.0.10', 'device-J');
  await J.login2(RC[6]);
  ok('disable rejects missing/wrong code', (await A.call('POST', '/2fa/disable', { password: adminPass, code: wrong })).status === 403);
  ok('disable rejects wrong password', (await A.call('POST', '/2fa/disable', { password: 'wrong-wrong-1', code: RC[7] })).status === 403);
  mark = tg.length;
  const fc2 = await freshCode(SECRET, lastStep);
  const dis = await A.call('POST', '/2fa/disable', { password: adminPass, code: fc2.code });
  ok('disable with password + current TOTP code', dis.status === 200);
  ok('disabling revoked other sessions', (await J.call('GET', '/servers')).status === 401);
  ok('Telegram: 2FA-disabled alert', !!(await waitTg((m) => /2FA disabled/.test(m.text), 5000, mark)));
  const K = new Client('10.0.0.1', 'device-K');
  const k1 = await K.login();
  ok('login is single-step again', k1.status === 200 && !k1.json.twoFactor && !!K.cookie);

  section('Per-category alert toggle');
  await A.call('PUT', '/settings', { securityAlerts: { login: false } });
  mark = tg.length;
  await new Client('10.0.0.1', 'device-L').login();
  await sleep(1000);
  ok('login alert suppressed when category disabled', !tg.slice(mark).some((m) => /Successful login/.test(m.text)));
  const gs2 = await A.call('GET', '/settings');
  ok('settings expose toggles', gs2.json.securityAlerts?.login?.enabled === false && gs2.json.securityAlerts?.sudo?.enabled === true);
  await A.call('PUT', '/settings', { securityAlerts: { login: true } });

  // =====================================================================
  section('No secrets in audit log or alerts');
  const auAll = JSON.stringify((await A.call('GET', '/audit?limit=1000')).json);
  ok('audit contains security events', ['auth.2fa_enabled', 'auth.2fa_disabled', 'auth.password_changed', 'security.lockout', 'security.new_ip', 'session.revoke'].every((a) => auAll.includes(`"${a}"`)));
  ok('audit has no secrets', SECRETS.every((s) => !auAll.includes(s)));
  const allTg = tg.map((m) => m.text).join('\n');
  ok('Telegram messages have no secrets', SECRETS.every((s) => !allTg.includes(s)), `${tg.length} messages`);
  ok('all Telegram calls used the stored token + chat id', tg.every((m) => m.tokenOk && m.chat === '424242'));
  const lg = fs.readFileSync(path.join(T, 'panel.log'), 'utf8');
  ok('panel stdout/stderr has no secrets', SECRETS.every((s) => !lg.includes(s)));

  // =====================================================================
  section('Idle timeout (SESSION_IDLE_MINUTES=0.05 = 3 s)');
  await stopPanel();
  await startPanel({ SESSION_IDLE_MINUTES: '0.05' });
  const M = new Client('10.0.0.1', 'device-M');
  ok('login', (await M.login()).status === 200);
  let alive = true;
  for (let i = 0; i < 4; i++) { await sleep(1500); alive = alive && (await M.call('GET', '/servers')).status === 200; }
  ok('activity keeps session alive past the idle limit (6 s)', alive);
  await sleep(4500);
  ok('idle session expires (401)', (await M.call('GET', '/servers')).status === 401);
  const N = new Client('10.0.0.1', 'device-N');
  await N.login();
  const nt = openTerm(N, sid);
  await nt.openP;
  const ntc = await withTimeout(nt.closedP, 9000);
  ok('idle terminal WS closed when session idles out', ntc?.code === 4401 && /expired/.test(ntc.reason), ntc ? `"${ntc.reason}"` : 'still open');

  // =====================================================================
  section('Persistent lockout (per IP and per username) survives restart');
  await stopPanel();
  await startPanel({ LOGIN_LOCK_MINUTES: '10' });
  const P = new Client('10.0.3.1', 'device-P');
  const pr = [];
  for (let i = 0; i < 5; i++) pr.push((await P.login('nobody', 'wrong-password')).status);
  ok('5 failures from one IP -> 401s', pr.every((x) => x === 401));
  ok('IP locked even with correct credentials', (await P.login()).status === 429);
  ok('other IP unaffected by IP lock', (await new Client('10.0.3.2', 'x').login()).status === 200);
  for (let i = 0; i < 5; i++) await new Client(`10.0.5.${i + 1}`, 'spray').login(ADMIN, 'wrong-password');
  const u1 = await new Client('10.0.6.1', 'fresh').login();
  ok('username locked after failures from 5 different IPs', u1.status === 429);
  await stopPanel();
  await startPanel({ LOGIN_LOCK_MINUTES: '10' });
  const p2 = await P.login();
  ok('IP lock persists across restart', p2.status === 429 && +p2.headers.get('retry-after') > 500, `retry-after ${p2.headers.get('retry-after')}s`);
  ok('username lock persists across restart', (await new Client('10.0.6.2', 'fresh2').login()).status === 429);
  await stopPanel();

  // =====================================================================
  if (process.env.LIVE_DATA_DIR) {
    section('Dry run: key migration on a snapshot COPY of the live data dir');
    const live = path.resolve(process.env.LIVE_DATA_DIR);
    const copy = path.join(T, 'live-copy');
    const home2 = path.join(T, 'home-live');
    fs.mkdirSync(copy, { mode: 0o700 }); fs.mkdirSync(home2);
    const src = new DatabaseSync(path.join(live, 'panel.db'), { readOnly: true });
    src.exec(`VACUUM INTO '${path.join(copy, 'panel.db').replaceAll("'", "''")}'`);
    src.close();
    fs.copyFileSync(path.join(live, 'secret.key'), path.join(copy, 'secret.key'));
    const rl = await startPanel({ DATA_DIR: copy, HOME: home2 }, { expectFail: true });
    const m = rl.out.match(/verified (\d+) encrypted record/);
    ok('live-copy: migration + full decrypt verification succeeded', !rl.exited && !!m, m ? `${m[1]} encrypted record(s) verified` : rl.out.slice(-300));
    ok('live-copy: key moved out of the copied data dir', !fs.existsSync(path.join(copy, 'secret.key')) && fs.existsSync(path.join(home2, '.config/serverpanel/secret.key')));
    ok('live data dir untouched', fs.existsSync(path.join(live, 'secret.key')));
    await stopPanel();
  }
} catch (e) {
  failures++;
  console.log(`FAIL  unexpected error: ${e.stack}`);
} finally {
  await stopPanel().catch(() => {});
  mock.close();
  panelLog.end();
  if (!failures) fs.rmSync(T, { recursive: true, force: true });
  else console.log(`(kept ${T} for debugging)`);
}

console.log(`\n${passes} passed, ${failures} failed`);
console.log(failures ? `${failures} FAILURE(S)` : 'ALL PASSED');
process.exit(failures ? 1 : 0);
