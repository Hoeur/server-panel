import express from 'express';
import crypto from 'node:crypto';
import path from 'node:path';
import * as auth from './auth.js';
import { audit, listAudit } from './audit.js';
import { db, getSetting, setSetting } from './db.js';
import { encrypt } from './crypto.js';
import {
  listServers, requireServer, getServerWithSecrets, normalizeInput, createServer, updateServer, deleteServer,
} from './servers.js';
import { run, runOk, getSftp, sftpCall, isPermErr, testConnection, dropClient } from './ssh.js';
import { getStatus, getHistory, forget, pollNow } from './monitor.js';
import { sendTelegram, securityAlert, SECURITY_CATEGORIES, securityAlertEnabled } from './notify.js';
import { requestContext } from './context.js';
import { getServer } from './servers.js';
import QRCode from 'qrcode';
import { registerNginxRoutes } from './nginx.js';
import {
  HttpError, q, validUnit, validPid, validSignal, validPath, validFileName, validContainer, clampInt, joinPath, timestampSuffix,
} from './util.js';

export const api = express.Router();

const MAX_EDIT_BYTES = 2 * 1024 * 1024;

// ---------- helpers ----------
const ip = (req) => req.ip || req.socket.remoteAddress;
const ua = (req) => String(req.get('user-agent') || '').slice(0, 300);

/** If the current request used sudo and it has not been reported yet, alert (Telegram) once. */
function reportSudo(req, action, server, detail, ok) {
  const ctx = req.ctx;
  if (!ctx?.sudo || ctx.sudoReported) return false;
  ctx.sudoReported = true;
  const srv = server || (ctx.sudoServers?.[0] != null ? getServer(ctx.sudoServers[0]) : null);
  securityAlert('sudo', { title: `sudo used: ${action}${ok ? '' : ' (failed)'}`, user: req.user, ip: ip(req), server: srv, detail });
  return true;
}

function log(req, action, server = null, detail = null, ok = true) {
  const sudo = reportSudo(req, action, server, detail, ok);
  audit({ user: req.user || null, ip: ip(req), server, action, detail: sudo ? `${detail ?? ''} [sudo]`.trim() : detail, ok });
}
/** Run an action and audit both success and failure. */
async function audited(req, action, server, detail, fn) {
  try {
    const r = await fn();
    log(req, action, server, detail, true);
    return r;
  } catch (e) {
    log(req, action, server, `${detail ?? ''} → ${String(e.message).slice(0, 200)}`.trim(), false);
    throw e;
  }
}

// ---------- per-request context (sudo tracking) ----------
api.use((req, res, next) => {
  const store = {};
  req.ctx = store;
  res.on('finish', () => {
    // Sudo used by a request that has no explicit audit entry (e.g. a sudo-backed read): record it now.
    if (store.sudo && !store.sudoReported && req.query?.quiet !== '1') {
      const srv = store.sudoServers?.[0] != null ? getServer(store.sudoServers[0]) : null;
      const action = `${req.method} ${req.baseUrl}${req.route?.path || ''}`.slice(0, 120);
      reportSudo(req, action, srv, null, res.statusCode < 400);
      audit({ user: req.user || null, ip: ip(req), server: srv, action: 'sudo.used', detail: action, ok: res.statusCode < 400 });
    }
  });
  requestContext.run(store, next);
});

// ---------- CSRF: JSON-only mutating requests + custom header ----------
api.use((req, res, next) => {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    if (req.get('x-requested-with') !== 'ServerPanel') return next(new HttpError(403, 'Missing X-Requested-With header'));
    const ct = (req.get('content-type') || '').split(';')[0].trim();
    const hasBody = +(req.headers['content-length'] || 0) > 0 || req.headers['transfer-encoding'] !== undefined;
    if (hasBody) {
      if (ct !== 'application/json' && ct !== 'application/octet-stream') return next(new HttpError(415, 'JSON (or octet-stream upload) only'));
    }
  }
  next();
});
api.use(express.json({ limit: '4mb' }));

// ---------- public auth endpoints ----------
api.use((req, _res, next) => {
  req.session = auth.sessionFromToken(auth.parseCookies(req.headers.cookie)[auth.COOKIE]);
  req.user = req.session?.username ?? null;
  next();
});

api.get('/state', (req, res) => {
  res.json({ setupDone: auth.isSetupDone(), user: req.user || null });
});

api.post('/setup', (req, res) => {
  const { username, password } = req.body || {};
  auth.createAdmin(username, password);
  const { token } = auth.createSession(username, { ip: ip(req), ua: ua(req) });
  auth.noteLoginIp(ip(req));
  res.setHeader('Set-Cookie', auth.sessionCookie(token));
  audit({ user: username, ip: ip(req), action: 'setup.admin_created' });
  res.json({ ok: true, user: username });
});

/** Count a failed authentication step against the IP and username; alert on new lockouts. */
function authFailure(req, username, stage, action) {
  const who = ip(req);
  const locked = auth.recordFailure(who, username);
  audit({ user: String(username || '').slice(0, 64) || null, ip: who, action, detail: stage, ok: false });
  for (const l of locked) {
    securityAlert('lockout', {
      title: `Login lockout (${l.kind === 'ip' ? 'IP address' : 'username'})`, user: String(username || '').slice(0, 64), ip: who, ua: ua(req),
      detail: `${l.kind} locked for ${l.minutes} min after ${stage} failures (level ${l.level})`, auditAction: 'security.lockout', ok: false,
    });
  }
}

function completeLogin(req, res, user, method) {
  const who = ip(req);
  auth.recordSuccess(who, user);
  const { token } = auth.createSession(user, { ip: who, ua: ua(req) });
  res.setHeader('Set-Cookie', auth.sessionCookie(token));
  audit({ user, ip: who, action: 'auth.login', detail: method });
  securityAlert('login', { title: 'Successful login', user, ip: who, ua: ua(req), detail: `method: ${method}` });
  if (auth.noteLoginIp(who)) securityAlert('new_ip', { title: 'New session from a new IP address', user, ip: who, ua: ua(req), auditAction: 'security.new_ip' });
  res.json({ ok: true, user });
}

api.post('/login', (req, res) => {
  const who = ip(req);
  const { username, password } = req.body || {};
  const uname = String(username || '').slice(0, 64);
  auth.assertNotLocked(who, uname, res);
  const user = auth.checkCredentials(uname, String(password || ''));
  if (!user) {
    authFailure(req, uname, 'password', 'auth.login');
    throw new HttpError(401, 'Invalid username or password');
  }
  if (auth.totpEnabled()) {
    const p = auth.createPending(user, { ip: who, ua: ua(req) });
    audit({ user, ip: who, action: 'auth.login_password_ok', detail: 'awaiting 2FA code' });
    return res.json({ ok: true, twoFactor: true, pendingToken: p.token, expiresIn: p.expiresIn });
  }
  completeLogin(req, res, user, 'password');
});

api.post('/login/2fa', (req, res) => {
  const who = ip(req);
  const token = req.body?.pendingToken;
  auth.assertNotLocked(who, null, res);
  const p = auth.getPending(token);
  if (!p || p.ip !== who) {
    authFailure(req, null, '2fa (invalid/expired step token)', 'auth.login_2fa');
    throw new HttpError(401, 'Login step expired — please sign in again');
  }
  auth.assertNotLocked(who, p.username, res);
  const method = auth.verifySecondFactor(req.body?.code);
  if (!method) {
    auth.bumpPending(token);
    authFailure(req, p.username, '2fa', 'auth.login_2fa');
    throw new HttpError(401, 'Invalid authentication code');
  }
  auth.deletePending(token);
  completeLogin(req, res, p.username, method === 'totp' ? 'password + TOTP' : 'password + recovery code');
});

api.post('/logout', (req, res) => {
  auth.destroySession(auth.parseCookies(req.headers.cookie)[auth.COOKIE]);
  res.setHeader('Set-Cookie', auth.sessionCookie('', { clear: true }));
  if (req.user) log(req, 'auth.logout');
  res.json({ ok: true });
});

// ---------- everything below requires a session ----------
api.use((req, _res, next) => (req.user ? next() : next(new HttpError(401, 'Not authenticated'))));

/** Re-authenticate a sensitive action: password (+ optional 2FA code). Failures count toward lockout. */
function reauth(req, res, { password, code, needCode }) {
  const who = ip(req);
  auth.assertNotLocked(who, req.user, res);
  if (!auth.verifyAdminPassword(password)) {
    authFailure(req, req.user, 'reauth password', 'auth.reauth');
    throw new HttpError(403, 'Current password is wrong');
  }
  if (needCode && !auth.verifySecondFactor(code)) {
    authFailure(req, req.user, 'reauth 2fa', 'auth.reauth');
    throw new HttpError(403, 'Invalid authentication code');
  }
}

api.post('/password', (req, res) => {
  reauth(req, res, { password: req.body?.current });
  const revoked = auth.changePassword(req.body?.current, req.body?.next, req.session.token_hash);
  securityAlert('password', { title: 'Admin password changed', user: req.user, ip: ip(req), ua: ua(req), detail: `${revoked} other session(s) revoked`, auditAction: 'auth.password_changed' });
  res.json({ ok: true, revokedSessions: revoked });
});

// ---------- 2FA ----------
api.get('/2fa', (_req, res) => res.json(auth.totpStatus()));

api.post('/2fa/setup', async (req, res) => {
  reauth(req, res, { password: req.body?.password });
  const s = auth.startTotpSetup();
  const svg = await QRCode.toString(s.otpauthUrl, { type: 'svg', margin: 1, errorCorrectionLevel: 'M', color: { dark: '#000000', light: '#ffffff' } });
  log(req, 'auth.2fa_setup_started');
  res.json({ secret: s.secret, otpauthUrl: s.otpauthUrl, qr: `data:image/svg+xml;base64,${Buffer.from(svg).toString('base64')}` });
});

api.post('/2fa/enable', (req, res) => {
  const codes = auth.confirmTotpSetup(req.body?.code);
  const revoked = auth.revokeOtherSessions(req.session.token_hash);
  securityAlert('twofa', { title: '2FA enabled', user: req.user, ip: ip(req), ua: ua(req), detail: `${revoked} other session(s) revoked`, auditAction: 'auth.2fa_enabled' });
  res.json({ ok: true, recoveryCodes: codes, revokedSessions: revoked });
});

api.post('/2fa/disable', (req, res) => {
  if (!auth.totpEnabled()) throw new HttpError(409, '2FA is not enabled');
  reauth(req, res, { password: req.body?.password, code: req.body?.code, needCode: true });
  auth.disableTotp();
  const revoked = auth.revokeOtherSessions(req.session.token_hash);
  securityAlert('twofa', { title: '2FA disabled', user: req.user, ip: ip(req), ua: ua(req), detail: `${revoked} other session(s) revoked`, auditAction: 'auth.2fa_disabled' });
  res.json({ ok: true, revokedSessions: revoked });
});

api.post('/2fa/recovery-codes', (req, res) => {
  if (!auth.totpEnabled()) throw new HttpError(409, '2FA is not enabled');
  reauth(req, res, { password: req.body?.password, code: req.body?.code, needCode: true });
  const codes = auth.regenerateRecoveryCodes();
  securityAlert('twofa', { title: '2FA recovery codes regenerated', user: req.user, ip: ip(req), ua: ua(req), auditAction: 'auth.2fa_recovery_regenerated' });
  res.json({ ok: true, recoveryCodes: codes });
});

// ---------- sessions ----------
api.get('/sessions', (req, res) => res.json(auth.listSessions(req.session.token_hash)));

api.delete('/sessions/:sid', (req, res) => {
  const sid = String(req.params.sid);
  if (!/^[0-9a-f]{24}$/.test(sid)) throw new HttpError(400, 'Invalid session id');
  const n = auth.revokeSession(sid);
  if (!n) throw new HttpError(404, 'Session not found');
  const self = sid === req.session.sid;
  if (self) res.setHeader('Set-Cookie', auth.sessionCookie('', { clear: true }));
  log(req, 'session.revoke', null, self ? 'current session' : `session ${sid.slice(0, 8)}…`);
  res.json({ ok: true, self });
});

api.post('/sessions/revoke-others', (req, res) => {
  const n = auth.revokeOtherSessions(req.session.token_hash);
  log(req, 'session.revoke_others', null, `${n} session(s)`);
  res.json({ ok: true, revoked: n });
});

// ---------- servers ----------
api.get('/servers', (_req, res) => {
  res.json(listServers().map((s) => ({ ...s, ...getStatus(s.id) })));
});

api.get('/servers/:id', (req, res) => {
  const s = requireServer(req.params.id);
  res.json({ ...s, ...getStatus(s.id) });
});

api.post('/servers', async (req, res) => {
  const input = normalizeInput(req.body || {});
  const s = createServer(input);
  log(req, 'server.create', s, `${s.username}@${s.host}:${s.port}`);
  pollNow(s.id);
  res.status(201).json(s);
});

api.put('/servers/:id', async (req, res) => {
  const existing = getServerWithSecrets(req.params.id);
  if (!existing) throw new HttpError(404, 'Server not found');
  const input = normalizeInput(req.body || {}, existing);
  const s = updateServer(existing.id, input, { resetHostKey: !!req.body?.resetHostKey });
  dropClient(s.id); forget(s.id);
  log(req, 'server.update', s, req.body?.resetHostKey ? 'host key reset' : null);
  pollNow(s.id);
  res.json(s);
});

api.delete('/servers/:id', (req, res) => {
  const s = requireServer(req.params.id);
  dropClient(s.id); forget(s.id);
  deleteServer(s.id);
  log(req, 'server.delete', s);
  res.json({ ok: true });
});

// Test an unsaved config (from the add/edit form). If `id` given, blank secrets fall back to the stored ones.
api.post('/servers/test', async (req, res) => {
  const existing = req.body?.id ? getServerWithSecrets(req.body.id) : null;
  const input = normalizeInput(req.body || {}, existing);
  const cfg = { ...input, hostFingerprint: existing && !req.body.resetHostKey && existing.host === input.host && existing.port === input.port ? existing.hostFingerprint : null };
  const r = await audited(req, 'server.test', existing, `${input.username}@${input.host}:${input.port}`, () => testConnection(cfg));
  res.json(r);
});

api.post('/servers/:id/test', async (req, res) => {
  const cfg = getServerWithSecrets(req.params.id);
  if (!cfg) throw new HttpError(404, 'Server not found');
  const r = await audited(req, 'server.test', cfg, null, () => testConnection(cfg));
  res.json(r);
});

// ---------- metrics ----------
api.get('/servers/:id/metrics', (req, res) => {
  const s = requireServer(req.params.id);
  const range = clampInt(req.query.range, 60, 24 * 3600, 3600);
  const since = req.query.since ? Number(req.query.since) : Date.now() - range * 1000;
  res.json({ ...getStatus(s.id), history: getHistory(s.id, since) });
});

// ---------- services (systemd) ----------
const HAS_SYSTEMD = '[ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1';
const NO_SYSTEMD = 'systemd is not running on this server (e.g. a container or a non-systemd init). Service management is unavailable.';

api.get('/servers/:id/services', async (req, res) => {
  const s = requireServer(req.params.id);
  const r = await run(s.id, `if ${HAS_SYSTEMD}; then echo SYSTEMD; systemctl list-units --type=service --all --no-pager --no-legend --plain; echo @@SP@@; systemctl list-unit-files --type=service --no-pager --no-legend; else echo NOSYSTEMD; fi`, { sudo: false });
  if (!r.stdout.startsWith('SYSTEMD')) return res.json({ available: false, message: NO_SYSTEMD, services: [] });
  const [unitsTxt, filesTxt = ''] = r.stdout.slice(8).split('@@SP@@');
  const enabled = {};
  for (const line of filesTxt.trim().split('\n')) { const [u, state] = line.trim().split(/\s+/); if (u) enabled[u] = state; }
  const services = [];
  for (const line of unitsTxt.trim().split('\n')) {
    const m = line.trim().replace(/^●\s*/, '').match(/^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$/);
    if (m) services.push({ unit: m[1], load: m[2], active: m[3], sub: m[4], description: m[5], enabled: enabled[m[1]] || null });
  }
  res.json({ available: true, services });
});

const SERVICE_ACTIONS = new Set(['start', 'stop', 'restart', 'reload', 'enable', 'disable']);
api.post('/servers/:id/services/:unit/:action', async (req, res) => {
  const s = requireServer(req.params.id);
  const unit = validUnit(req.params.unit);
  const action = req.params.action;
  if (!SERVICE_ACTIONS.has(action)) throw new HttpError(400, 'Invalid action');
  await audited(req, `service.${action}`, s, unit, async () => {
    const chk = await run(s.id, `${HAS_SYSTEMD} && echo Y`, { sudo: false });
    if (!chk.stdout.includes('Y')) throw new HttpError(409, NO_SYSTEMD);
    await runOk(s.id, `systemctl ${action} -- ${q(unit)}`, { sudo: 'auto', timeoutMs: 60000 });
  });
  const st = await run(s.id, `systemctl show -p ActiveState -p SubState -p UnitFileState -- ${q(unit)}`, { sudo: false });
  res.json({ ok: true, state: Object.fromEntries(st.stdout.trim().split('\n').map((l) => l.split('='))) });
});

api.get('/servers/:id/services/:unit/logs', async (req, res) => {
  const s = requireServer(req.params.id);
  const unit = validUnit(req.params.unit);
  const lines = clampInt(req.query.lines, 10, 5000, 200);
  const r = await run(s.id, `if ${HAS_SYSTEMD}; then journalctl --no-pager -n ${lines} -u ${q(unit)} 2>&1; systemctl status --no-pager -n 0 -- ${q(unit)} 2>&1 | head -n 20 >&2; else echo NOSYSTEMD; fi`, { sudo: 'auto' });
  if (r.stdout.trim() === 'NOSYSTEMD') return res.json({ available: false, message: NO_SYSTEMD, text: '' });
  log(req, 'service.logs', s, unit);
  res.json({ available: true, text: r.stdout, status: r.stderr });
});

// ---------- processes ----------
api.get('/servers/:id/processes', async (req, res) => {
  const s = requireServer(req.params.id);
  const sort = req.query.sort === 'mem' ? '-pmem' : '-pcpu';
  const limit = clampInt(req.query.limit, 5, 500, 50);
  const r = await run(s.id, `ps -eo pid=,user:20=,pcpu=,pmem=,rss=,etimes=,stat=,comm=,args= --sort=${sort} 2>&1 | head -n ${limit}`, { sudo: false });
  const lines = r.stdout.split('\n').filter(Boolean);
  if (r.code !== 0 || /unrecognized|invalid option|usage:|bad -o/i.test(r.stdout)) {
    return res.json({ available: false, message: 'This server\'s `ps` does not support GNU/procps options (e.g. BusyBox). Install procps to enable the process list.', processes: [] });
  }
  const processes = lines.map((l) => {
    const f = l.trim().split(/\s+/);
    return { pid: +f[0], user: f[1], cpu: +f[2], mem: +f[3], rss: +f[4] * 1024, elapsed: +f[5], stat: f[6], comm: f[7], args: f.slice(8).join(' ') };
  });
  res.json({ available: true, processes });
});

api.post('/servers/:id/processes/:pid/kill', async (req, res) => {
  const s = requireServer(req.params.id);
  const pid = validPid(req.params.pid);
  const sig = validSignal(req.body?.signal || 'TERM');
  await audited(req, 'process.kill', s, `pid=${pid} sig=${sig}`, () => runOk(s.id, `kill -s ${sig} -- ${pid}`, { sudo: 'auto' }));
  res.json({ ok: true });
});

// ---------- files (SFTP) ----------
function sftpError(e) {
  if (e instanceof HttpError) return e;
  if (e?.code === 2) return new HttpError(404, 'No such file or directory');
  if (e?.code === 3) return new HttpError(403, 'Permission denied');
  return new HttpError(502, `SFTP error: ${String(e?.message || e).slice(0, 200)}`);
}

api.get('/servers/:id/files', async (req, res) => {
  const s = requireServer(req.params.id);
  const dir = validPath(req.query.path || '/');
  const sftp = await getSftp(s.id);
  let list;
  try { list = await sftpCall(sftp, 'readdir', dir); } catch (e) { throw sftpError(e); }
  const entries = await Promise.all(list.slice(0, 5000).map(async (e) => {
    const a = e.attrs;
    let type = a.isDirectory() ? 'dir' : a.isSymbolicLink() ? 'link' : a.isFile() ? 'file' : 'other';
    let target = null;
    if (type === 'link') {
      try { const t = await sftpCall(sftp, 'stat', joinPath(dir, e.filename)); target = t.isDirectory() ? 'dir' : 'file'; } catch { target = 'broken'; }
    }
    return { name: e.filename, type, target, size: a.size, mtime: a.mtime * 1000, mode: (a.mode & 0o7777).toString(8).padStart(4, '0'), uid: a.uid, gid: a.gid };
  }));
  entries.sort((x, y) => {
    const dx = x.type === 'dir' || x.target === 'dir', dy = y.type === 'dir' || y.target === 'dir';
    return dx === dy ? x.name.localeCompare(y.name) : dx ? -1 : 1;
  });
  res.json({ path: dir, entries });
});

api.get('/servers/:id/files/read', async (req, res) => {
  const s = requireServer(req.params.id);
  const p = validPath(req.query.path);
  const sftp = await getSftp(s.id);
  let buf;
  try {
    const st = await sftpCall(sftp, 'stat', p);
    if (st.isDirectory()) throw new HttpError(400, 'Is a directory');
    if (st.size > MAX_EDIT_BYTES) throw new HttpError(413, `File too large to edit (${st.size} bytes; limit ${MAX_EDIT_BYTES}). Use download.`);
    buf = await sftpCall(sftp, 'readFile', p);
  } catch (e) {
    if (isPermErr(e) && getServerWithSecrets(s.id).useSudo) {
      const r = await runOk(s.id, `head -c ${MAX_EDIT_BYTES + 1} -- ${q(p)}`, { sudo: true });
      buf = Buffer.from(r.stdout, 'utf8');
      if (buf.length > MAX_EDIT_BYTES) throw new HttpError(413, 'File too large to edit');
    } else throw sftpError(e);
  }
  if (buf.subarray(0, 8192).includes(0)) throw new HttpError(415, 'Binary file — use download instead');
  log(req, 'file.read', s, p);
  res.json({ path: p, content: buf.toString('utf8'), size: buf.length });
});

async function backupIfExists(serverId, sftp, p) {
  try { await sftpCall(sftp, 'stat', p); } catch (e) { if (e?.code === 2) return null; if (!isPermErr(e)) throw sftpError(e); }
  const bak = `${p}.bak.${timestampSuffix()}`;
  await runOk(serverId, `cp -p -- ${q(p)} ${q(bak)}`, { sudo: 'auto' });
  return bak;
}

async function writeRemote(serverId, sftp, p, data) {
  try {
    await sftpCall(sftp, 'writeFile', p, data);
  } catch (e) {
    if (!(isPermErr(e) && getServerWithSecrets(serverId).useSudo)) throw sftpError(e);
    // Stage in /tmp as the SSH user, then copy content with sudo (keeps target owner/mode).
    const tmp = `/tmp/.serverpanel-${crypto.randomBytes(12).toString('hex')}`;
    await sftpCall(sftp, 'writeFile', tmp, data, { mode: 0o600, flag: 'wx' }).catch((err) => { throw sftpError(err); });
    await runOk(serverId, `cat -- ${q(tmp)} > ${q(p)}; rc=$?; rm -f -- ${q(tmp)}; exit $rc`, { sudo: true });
  }
}

api.post('/servers/:id/files/write', async (req, res) => {
  const s = requireServer(req.params.id);
  const p = validPath(req.body?.path);
  const content = req.body?.content;
  if (typeof content !== 'string') throw new HttpError(400, 'content must be a string');
  if (Buffer.byteLength(content) > MAX_EDIT_BYTES) throw new HttpError(413, 'Content too large');
  const sftp = await getSftp(s.id);
  const result = await audited(req, 'file.write', s, p, async () => {
    const backup = req.body?.backup === false ? null : await backupIfExists(s.id, sftp, p);
    await writeRemote(s.id, sftp, p, Buffer.from(content, 'utf8'));
    return { backup };
  });
  res.json({ ok: true, ...result });
});

api.get('/servers/:id/files/download', async (req, res) => {
  const s = requireServer(req.params.id);
  const p = validPath(req.query.path);
  const sftp = await getSftp(s.id);
  let st;
  try { st = await sftpCall(sftp, 'stat', p); } catch (e) { throw sftpError(e); }
  if (st.isDirectory()) throw new HttpError(400, 'Cannot download a directory');
  log(req, 'file.download', s, p);
  const name = path.posix.basename(p).replace(/[^\w.\-]+/g, '_') || 'download';
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Content-Length', String(st.size));
  res.setHeader('Content-Disposition', `attachment; filename="${name}"`);
  const rs = sftp.createReadStream(p);
  rs.on('error', () => res.destroy());
  rs.pipe(res);
});

api.post('/servers/:id/files/upload', express.raw({ type: 'application/octet-stream', limit: '200mb' }), async (req, res) => {
  const s = requireServer(req.params.id);
  const dir = validPath(req.query.dir);
  const name = validFileName(req.query.name);
  const p = joinPath(dir, name);
  const data = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
  const sftp = await getSftp(s.id);
  const result = await audited(req, 'file.upload', s, `${p} (${data.length} bytes)`, async () => {
    const exists = await sftpCall(sftp, 'stat', p).then(() => true, () => false);
    if (exists && req.query.overwrite !== '1') throw new HttpError(409, 'File exists (set overwrite)');
    const backup = exists ? await backupIfExists(s.id, sftp, p) : null;
    await writeRemote(s.id, sftp, p, data);
    return { backup };
  });
  res.json({ ok: true, path: p, ...result });
});

api.post('/servers/:id/files/delete', async (req, res) => {
  const s = requireServer(req.params.id);
  const p = validPath(req.body?.path);
  if (p === '/') throw new HttpError(400, 'Refusing to delete /');
  const sftp = await getSftp(s.id);
  await audited(req, 'file.delete', s, p, async () => {
    let st;
    try { st = await sftpCall(sftp, 'lstat', p); } catch (e) { throw sftpError(e); }
    const isDir = st.isDirectory();
    try {
      await sftpCall(sftp, isDir ? 'rmdir' : 'unlink', p);
    } catch (e) {
      if (isPermErr(e) && getServerWithSecrets(s.id).useSudo) {
        await runOk(s.id, isDir ? `rmdir -- ${q(p)}` : `rm -f -- ${q(p)}`, { sudo: true });
      } else if (isDir) throw new HttpError(409, 'Directory not empty or not removable (only empty directories can be deleted)');
      else throw sftpError(e);
    }
  });
  res.json({ ok: true });
});

api.post('/servers/:id/files/mkdir', async (req, res) => {
  const s = requireServer(req.params.id);
  const p = validPath(req.body?.path);
  const sftp = await getSftp(s.id);
  await audited(req, 'file.mkdir', s, p, async () => {
    try { await sftpCall(sftp, 'mkdir', p); } catch (e) {
      if (isPermErr(e) && getServerWithSecrets(s.id).useSudo) await runOk(s.id, `mkdir -- ${q(p)}`, { sudo: true });
      else throw sftpError(e);
    }
  });
  res.json({ ok: true });
});

// ---------- docker ----------
const NO_DOCKER = 'Docker CLI not found on this server.';
api.get('/servers/:id/docker', async (req, res) => {
  const s = requireServer(req.params.id);
  const chk = await run(s.id, 'command -v docker >/dev/null 2>&1 && echo Y', { sudo: false });
  if (!chk.stdout.includes('Y')) return res.json({ available: false, message: NO_DOCKER, containers: [] });
  const r = await run(s.id, `docker ps -a --no-trunc --format '{{json .}}'`, { sudo: 'auto' });
  if (r.code !== 0) return res.json({ available: false, message: `docker ps failed: ${(r.stderr || r.stdout).trim().slice(0, 300)}`, containers: [] });
  const containers = r.stdout.split('\n').filter(Boolean).map((l) => {
    try {
      const j = JSON.parse(l);
      return { id: j.ID.slice(0, 12), name: j.Names, image: j.Image, state: j.State, status: j.Status, ports: j.Ports, created: j.CreatedAt };
    } catch { return null; }
  }).filter(Boolean);
  res.json({ available: true, containers });
});

const DOCKER_ACTIONS = new Set(['start', 'stop', 'restart']);
api.post('/servers/:id/docker/:cid/:action', async (req, res) => {
  const s = requireServer(req.params.id);
  const cid = validContainer(req.params.cid);
  const action = req.params.action;
  if (!DOCKER_ACTIONS.has(action)) throw new HttpError(400, 'Invalid action');
  await audited(req, `docker.${action}`, s, cid, () => runOk(s.id, `docker ${action} -- ${q(cid)}`, { sudo: 'auto', timeoutMs: 90000 }));
  res.json({ ok: true });
});

api.get('/servers/:id/docker/:cid/logs', async (req, res) => {
  const s = requireServer(req.params.id);
  const cid = validContainer(req.params.cid);
  const lines = clampInt(req.query.lines, 10, 5000, 200);
  const r = await runOk(s.id, `docker logs --timestamps --tail ${lines} -- ${q(cid)} 2>&1`, { sudo: 'auto' });
  log(req, 'docker.logs', s, cid);
  res.json({ text: r.stdout });
});

// ---------- logs ----------
api.get('/servers/:id/logs/files', async (req, res) => {
  const s = requireServer(req.params.id);
  const r = await run(s.id, `find /var/log -maxdepth 3 -type f ! -name '*.gz' ! -name '*.xz' ! -name '*.zst' ! -name '*.journal' ! -name '*.journal~' 2>/dev/null | sort | head -n 500; echo @@SP@@; ${HAS_SYSTEMD} && command -v journalctl >/dev/null && echo JOURNAL`, { sudo: false });
  const [files, tail = ''] = r.stdout.split('@@SP@@');
  res.json({ files: files.split('\n').filter(Boolean), journal: tail.includes('JOURNAL') });
});

api.get('/servers/:id/logs/tail', async (req, res) => {
  const s = requireServer(req.params.id);
  const lines = clampInt(req.query.lines, 10, 5000, 200);
  let cmd, what;
  if (req.query.journal === '1') {
    const parts = ['journalctl', '--no-pager', '-n', String(lines)];
    if (req.query.unit) parts.push('-u', q(validUnit(req.query.unit)));
    if (req.query.priority) {
      const pr = String(req.query.priority);
      if (!/^[0-7]$|^(emerg|alert|crit|err|warning|notice|info|debug)$/.test(pr)) throw new HttpError(400, 'Invalid priority');
      parts.push('-p', pr);
    }
    cmd = parts.join(' ') + ' 2>&1';
    what = `journal ${req.query.unit || ''}`.trim();
  } else {
    const p = validPath(req.query.file);
    cmd = `tail -n ${lines} -- ${q(p)}`;
    what = p;
  }
  const r = await run(s.id, cmd, { sudo: 'auto' });
  if (r.code !== 0 && !r.stdout) throw new HttpError(502, (r.stderr || `exit ${r.code}`).trim().slice(0, 500));
  if (req.query.quiet !== '1') log(req, 'logs.view', s, what);
  res.json({ text: r.stdout, usedSudo: !!r.usedSudo });
});

// ---------- nginx (see src/nginx.js) ----------
registerNginxRoutes(api, { log, audited });

// ---------- alerts / audit / settings ----------
api.get('/alerts', (req, res) => {
  const limit = clampInt(req.query.limit, 1, 1000, 200);
  const rows = db.prepare(`SELECT a.*, s.name AS server_name FROM alerts a LEFT JOIN servers s ON s.id = a.server_id ORDER BY a.id DESC LIMIT ?`).all(limit);
  res.json(rows);
});

api.get('/audit', (req, res) => {
  res.json(listAudit({ limit: clampInt(req.query.limit, 1, 1000, 200), before: req.query.before, serverId: req.query.server }));
});

api.get('/settings', (_req, res) => {
  res.json({
    telegramEnabled: getSetting('telegram_enabled') === '1',
    telegramChatId: getSetting('telegram_chat_id') || '',
    telegramTokenSet: !!getSetting('telegram_token'),
    securityAlerts: Object.fromEntries(Object.entries(SECURITY_CATEGORIES).map(([k, label]) => [k, { label, enabled: securityAlertEnabled(k) }])),
  });
});

api.put('/settings', (req, res) => {
  const b = req.body || {};
  if (typeof b.telegramChatId === 'string') {
    if (b.telegramChatId && !/^-?\d{1,20}$|^@[A-Za-z0-9_]{4,64}$/.test(b.telegramChatId.trim())) throw new HttpError(400, 'Invalid chat id');
    setSetting('telegram_chat_id', b.telegramChatId.trim());
  }
  if (typeof b.telegramToken === 'string' && b.telegramToken.trim()) {
    if (!/^\d+:[A-Za-z0-9_-]{20,}$/.test(b.telegramToken.trim())) throw new HttpError(400, 'Invalid bot token format');
    setSetting('telegram_token', encrypt(b.telegramToken.trim(), 'settings'));
  }
  if (b.clearTelegramToken) setSetting('telegram_token', null);
  if (b.telegramEnabled !== undefined) setSetting('telegram_enabled', b.telegramEnabled ? '1' : '0');
  const changed = ['telegram'];
  if (b.securityAlerts && typeof b.securityAlerts === 'object') {
    for (const [k, v] of Object.entries(b.securityAlerts)) {
      if (!(k in SECURITY_CATEGORIES)) continue;
      setSetting(`secalert_${k}`, v ? '1' : '0');
      changed.push(`secalert_${k}=${v ? 'on' : 'off'}`);
    }
  }
  log(req, 'settings.update', null, changed.join(', '));
  res.json({ ok: true });
});

api.post('/settings/telegram-test', async (req, res) => {
  const r = await sendTelegram('✅ ServerPanel test notification');
  log(req, 'settings.telegram_test', null, null, r.ok);
  if (!r.ok) throw new HttpError(502, r.error);
  res.json(r);
});

api.use((req, _res, next) => next(new HttpError(404, 'Not found')));
