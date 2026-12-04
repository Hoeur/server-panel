import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import { db } from './db.js';
import { hashPassword, verifyPassword, randomToken, sha256, encrypt, decrypt } from './crypto.js';
import {
  COOKIE_SECURE, SESSION_TTL_H, SESSION_IDLE_MS, LOGIN_MAX_FAILURES, LOGIN_WINDOW_MS, LOGIN_LOCK_MS, LOGIN_LOCK_MAX_MS,
} from './config.js';
import { HttpError } from './util.js';
import { base32Encode, base32Decode, verifyTotp, newSecret, otpauthUrl } from './totp.js';

export const COOKIE = 'sp_session';
/** Emits 'revoked' (tokenHashes[], reason: 'revoked'|'expired') whenever sessions are deleted. */
export const sessionEvents = new EventEmitter();
sessionEvents.setMaxListeners(0);

// ======================= admin account =======================
export function isSetupDone() {
  return !!db.prepare('SELECT 1 FROM admin WHERE id = 1').get();
}

export function getAdminName() {
  return db.prepare('SELECT username FROM admin WHERE id = 1').get()?.username ?? null;
}

export function validateNewPassword(pw) {
  if (typeof pw !== 'string' || pw.length < 10) throw new HttpError(400, 'Password must be at least 10 characters');
  if (pw.length > 256) throw new HttpError(400, 'Password too long');
}

export function createAdmin(username, password) {
  if (isSetupDone()) throw new HttpError(409, 'Setup already completed');
  if (typeof username !== 'string' || !/^[A-Za-z0-9._@-]{1,64}$/.test(username)) throw new HttpError(400, 'Invalid username');
  validateNewPassword(password);
  db.prepare('INSERT INTO admin(id, username, pass_hash, created_at) VALUES(1, ?, ?, ?)').run(username, hashPassword(password), Date.now());
}

// Dummy hash so a login for an unknown/absent account costs the same scrypt time.
const DUMMY_HASH = hashPassword(crypto.randomBytes(16).toString('hex'));

export function checkCredentials(username, password) {
  const row = db.prepare('SELECT username, pass_hash FROM admin WHERE id = 1').get();
  const okPw = verifyPassword(String(password || ''), row?.pass_hash || DUMMY_HASH);
  return row && okPw && row.username === username ? row.username : null;
}

export function verifyAdminPassword(password) {
  const row = db.prepare('SELECT pass_hash FROM admin WHERE id = 1').get();
  return !!row && verifyPassword(String(password || ''), row.pass_hash);
}

/** Change the password and revoke every session except `keepTokenHash`. */
export function changePassword(current, next, keepTokenHash) {
  if (!verifyAdminPassword(current)) throw new HttpError(403, 'Current password is wrong');
  validateNewPassword(next);
  db.prepare('UPDATE admin SET pass_hash = ? WHERE id = 1').run(hashPassword(next));
  return revokeOtherSessions(keepTokenHash);
}

// ======================= sessions =======================
const TOUCH_EVERY_MS = Math.min(15000, Math.max(250, SESSION_IDLE_MS / 4));

export function createSession(username, { ip = null, ua = null } = {}) {
  const token = randomToken();
  const sid = crypto.randomBytes(12).toString('hex');
  const now = Date.now();
  db.prepare('INSERT INTO sessions(token_hash, sid, username, created_at, last_seen, expires_at, ip, user_agent) VALUES(?,?,?,?,?,?,?,?)')
    .run(sha256(token), sid, username, now, now, now + SESSION_TTL_H * 3600e3, ip, ua ? String(ua).slice(0, 300) : null);
  return { token, sid, tokenHash: sha256(token) };
}

function deleteByHashes(hashes, reason = 'revoked') {
  if (!hashes.length) return 0;
  const del = db.prepare('DELETE FROM sessions WHERE token_hash = ?');
  for (const h of hashes) del.run(h);
  sessionEvents.emit('revoked', hashes, reason);
  return hashes.length;
}

export function destroySession(token) {
  if (token) deleteByHashes([sha256(token)]);
}

const isExpired = (row, now) => row.expires_at < now || (row.last_seen ?? row.created_at) + SESSION_IDLE_MS < now;

/**
 * Resolve a session by its token hash. Returns the row or null (and deletes it if expired/idle).
 * `touch` updates last_seen (throttled) so that activity extends the idle timeout.
 */
export function sessionByHash(tokenHash, { touch = true } = {}) {
  if (!tokenHash) return null;
  const row = db.prepare('SELECT * FROM sessions WHERE token_hash = ?').get(tokenHash);
  if (!row) return null;
  const now = Date.now();
  if (isExpired(row, now)) { deleteByHashes([tokenHash], 'expired'); return null; }
  if (touch && now - (row.last_seen ?? 0) >= TOUCH_EVERY_MS) {
    db.prepare('UPDATE sessions SET last_seen = ? WHERE token_hash = ?').run(now, tokenHash);
    row.last_seen = now;
  }
  return row;
}

export function sessionFromToken(token, opts) { return token ? sessionByHash(sha256(token), opts) : null; }
export function sessionUser(token) { return sessionFromToken(token)?.username ?? null; }

export function listSessions(currentHash) {
  const now = Date.now();
  return db.prepare('SELECT * FROM sessions ORDER BY last_seen DESC').all()
    .filter((r) => !isExpired(r, now))
    .map((r) => ({
      id: r.sid, username: r.username, createdAt: r.created_at, lastSeen: r.last_seen, expiresAt: r.expires_at,
      idleExpiresAt: (r.last_seen ?? r.created_at) + SESSION_IDLE_MS, ip: r.ip, userAgent: r.user_agent, current: r.token_hash === currentHash,
    }));
}

export function revokeSession(sid) {
  const hashes = db.prepare('SELECT token_hash FROM sessions WHERE sid = ?').all(String(sid)).map((r) => r.token_hash);
  return deleteByHashes(hashes);
}

export function revokeOtherSessions(keepHash) {
  const hashes = db.prepare('SELECT token_hash FROM sessions WHERE token_hash IS NOT ?').all(keepHash ?? null).map((r) => r.token_hash);
  return deleteByHashes(hashes);
}

export function pruneSessions() {
  const now = Date.now();
  const hashes = db.prepare('SELECT token_hash FROM sessions WHERE expires_at < ? OR COALESCE(last_seen, created_at) < ?')
    .all(now, now - SESSION_IDLE_MS).map((r) => r.token_hash);
  deleteByHashes(hashes, 'expired');
  db.prepare('DELETE FROM login_pending WHERE expires_at < ?').run(now);
  db.prepare('DELETE FROM auth_failures WHERE locked_until < ? AND updated_at < ?').run(now, now - LOGIN_LOCK_MAX_MS);
}

export function parseCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) {
      try { out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); } catch {}
    }
  }
  return out;
}

export function sessionCookie(token, { clear = false } = {}) {
  const attrs = [`${COOKIE}=${clear ? '' : token}`, 'Path=/', 'HttpOnly', 'SameSite=Strict'];
  if (COOKIE_SECURE) attrs.push('Secure');
  attrs.push(clear ? 'Max-Age=0' : `Max-Age=${SESSION_TTL_H * 3600}`);
  return attrs.join('; ');
}

// ======================= persistent lockout (SQLite) =======================
// Each failure increments a counter for the client IP AND the attempted username.
// LOGIN_MAX_FAILURES within LOGIN_WINDOW_MS locks that key for LOGIN_LOCK_MS * 2^(level-1)
// (capped at 24 h). The level decays after a day without locks. State survives restarts.
const userKey = (u) => String(u ?? '').trim().toLowerCase().slice(0, 64);

function lockKeys(ip, username) {
  const keys = [['ip', String(ip || 'unknown')]];
  const u = userKey(username);
  if (u) keys.push(['user', u]);
  return keys;
}

/** { ok: true } or { ok: false, retryAfter: seconds, kind } */
export function lockStatus(ip, username) {
  const now = Date.now();
  let worst = null;
  for (const [kind, key] of lockKeys(ip, username)) {
    const r = db.prepare('SELECT locked_until FROM auth_failures WHERE kind = ? AND key = ?').get(kind, key);
    if (r && r.locked_until > now && (!worst || r.locked_until > worst.until)) worst = { until: r.locked_until, kind };
  }
  return worst ? { ok: false, retryAfter: Math.ceil((worst.until - now) / 1000), kind: worst.kind } : { ok: true };
}

/** Record a failure. Returns the list of keys that became locked by this failure. */
export function recordFailure(ip, username) {
  const now = Date.now();
  const locked = [];
  for (const [kind, key] of lockKeys(ip, username)) {
    let r = db.prepare('SELECT * FROM auth_failures WHERE kind = ? AND key = ?').get(kind, key);
    if (!r) r = { fail_count: 0, window_start: now, locked_until: 0, lock_level: 0 };
    if (r.locked_until > now) continue; // already locked; don't extend
    if (now - r.window_start > LOGIN_WINDOW_MS) { r.fail_count = 0; r.window_start = now; }
    if (r.lock_level > 0 && r.locked_until && now - r.locked_until > LOGIN_LOCK_MAX_MS) r.lock_level = 0; // decay
    r.fail_count++;
    if (r.fail_count >= LOGIN_MAX_FAILURES) {
      r.lock_level++;
      r.locked_until = now + Math.min(LOGIN_LOCK_MAX_MS, LOGIN_LOCK_MS * 2 ** (r.lock_level - 1));
      r.fail_count = 0; r.window_start = now;
      locked.push({ kind, key, minutes: Math.round((r.locked_until - now) / 6e4 * 10) / 10, level: r.lock_level });
    }
    db.prepare(`INSERT INTO auth_failures(kind, key, fail_count, window_start, locked_until, lock_level, updated_at) VALUES(?,?,?,?,?,?,?)
      ON CONFLICT(kind, key) DO UPDATE SET fail_count=excluded.fail_count, window_start=excluded.window_start,
      locked_until=excluded.locked_until, lock_level=excluded.lock_level, updated_at=excluded.updated_at`)
      .run(kind, key, r.fail_count, r.window_start, r.locked_until, r.lock_level, now);
  }
  return locked;
}

export function recordSuccess(ip, username) {
  for (const [kind, key] of lockKeys(ip, username)) db.prepare('DELETE FROM auth_failures WHERE kind = ? AND key = ?').run(kind, key);
}

/** Throws 429 if locked. */
export function assertNotLocked(ip, username, res) {
  const s = lockStatus(ip, username);
  if (!s.ok) {
    res?.setHeader('Retry-After', String(s.retryAfter));
    throw new HttpError(429, `Too many failed attempts. Try again in ${Math.max(1, Math.ceil(s.retryAfter / 60))} min.`);
  }
}

// ======================= 2-step login (pending tokens) =======================
const PENDING_TTL_MS = 5 * 60e3;
const PENDING_MAX_ATTEMPTS = 5;

export function createPending(username, { ip, ua }) {
  const token = randomToken();
  const now = Date.now();
  db.prepare('INSERT INTO login_pending(token_hash, username, ip, user_agent, created_at, expires_at) VALUES(?,?,?,?,?,?)')
    .run(sha256(token), username, ip, ua ? String(ua).slice(0, 300) : null, now, now + PENDING_TTL_MS);
  return { token, expiresIn: PENDING_TTL_MS / 1000 };
}

export function getPending(token) {
  if (typeof token !== 'string' || !token) return null;
  const r = db.prepare('SELECT * FROM login_pending WHERE token_hash = ?').get(sha256(token));
  if (!r) return null;
  if (r.expires_at < Date.now() || r.attempts >= PENDING_MAX_ATTEMPTS) { deletePending(token); return null; }
  return r;
}

export function bumpPending(token) {
  db.prepare('UPDATE login_pending SET attempts = attempts + 1 WHERE token_hash = ?').run(sha256(token));
}
export function deletePending(token) { db.prepare('DELETE FROM login_pending WHERE token_hash = ?').run(sha256(token)); }

// ======================= TOTP 2FA =======================
const TOTP_AAD = 'totp';
const SETUP_TTL_MS = 15 * 60e3;
const RECOVERY_COUNT = 8;
const RC_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // 32 symbols, no 0/O/1/I

const adminRow = () => db.prepare('SELECT * FROM admin WHERE id = 1').get();
export const totpEnabled = () => !!adminRow()?.totp_enabled;

export function totpStatus() {
  const a = adminRow();
  const remaining = db.prepare('SELECT COUNT(*) AS n FROM recovery_codes WHERE used_at IS NULL').get().n;
  return { enabled: !!a?.totp_enabled, recoveryCodesRemaining: a?.totp_enabled ? remaining : 0 };
}

/** Begin enrolment: creates a pending secret (encrypted). Returns base32 secret + otpauth URL. */
export function startTotpSetup() {
  const a = adminRow();
  if (a.totp_enabled) throw new HttpError(409, '2FA is already enabled');
  const secret = base32Encode(newSecret());
  db.prepare('UPDATE admin SET totp_pending_enc = ?, totp_pending_at = ? WHERE id = 1').run(encrypt(secret, TOTP_AAD), Date.now());
  return { secret, otpauthUrl: otpauthUrl(secret, a.username) };
}

const normRecovery = (c) => String(c ?? '').toUpperCase().replace(/[^A-Z0-9]/g, '');

function generateRecoveryCodes() {
  const codes = [];
  for (let i = 0; i < RECOVERY_COUNT; i++) {
    const bytes = crypto.randomBytes(16);
    let s = '';
    for (const b of bytes) s += RC_ALPHABET[b & 31]; // 32 | 256 -> unbiased; 16 chars = 80 bits
    codes.push(s.match(/.{4}/g).join('-'));
  }
  const now = Date.now();
  db.prepare('DELETE FROM recovery_codes').run();
  const ins = db.prepare('INSERT INTO recovery_codes(code_hash, created_at) VALUES(?, ?)');
  for (const c of codes) ins.run(sha256(normRecovery(c)), now);
  return codes;
}

/** Confirm enrolment with a valid code. Returns the one-time recovery codes (plaintext, shown once). */
export function confirmTotpSetup(code) {
  const a = adminRow();
  if (a.totp_enabled) throw new HttpError(409, '2FA is already enabled');
  if (!a.totp_pending_enc || Date.now() - a.totp_pending_at > SETUP_TTL_MS) throw new HttpError(400, 'No 2FA setup in progress (or it expired). Start again.');
  const secretB32 = decrypt(a.totp_pending_enc, TOTP_AAD);
  const step = verifyTotp(base32Decode(secretB32), code);
  if (step == null) throw new HttpError(400, 'Invalid code. Check the time on your device and try again.');
  db.prepare('UPDATE admin SET totp_enabled = 1, totp_secret_enc = ?, totp_last_step = ?, totp_pending_enc = NULL, totp_pending_at = NULL WHERE id = 1')
    .run(a.totp_pending_enc, step);
  return generateRecoveryCodes();
}

/**
 * Verify a TOTP code (±1 step, no reuse) or an unused recovery code.
 * Returns 'totp' | 'recovery' | null.
 */
export function verifySecondFactor(code) {
  const a = adminRow();
  if (!a?.totp_enabled || !a.totp_secret_enc) return null;
  const c = String(code ?? '').trim();
  if (/^\d{6}$/.test(c.replace(/\s+/g, ''))) {
    const key = base32Decode(decrypt(a.totp_secret_enc, TOTP_AAD));
    const step = verifyTotp(key, c, { lastStep: a.totp_last_step });
    if (step == null) return null;
    // Atomic compare-and-set so two concurrent requests can't both use the same step.
    const r = db.prepare('UPDATE admin SET totp_last_step = ? WHERE id = 1 AND (totp_last_step IS NULL OR totp_last_step < ?)').run(step, step);
    return r.changes === 1 ? 'totp' : null;
  }
  const n = normRecovery(c);
  if (n.length !== 16) return null;
  const r = db.prepare('UPDATE recovery_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL').run(Date.now(), sha256(n));
  return r.changes === 1 ? 'recovery' : null;
}

export function disableTotp() {
  db.prepare('UPDATE admin SET totp_enabled = 0, totp_secret_enc = NULL, totp_last_step = NULL, totp_pending_enc = NULL, totp_pending_at = NULL WHERE id = 1').run();
  db.prepare('DELETE FROM recovery_codes').run();
}

export function regenerateRecoveryCodes() {
  if (!totpEnabled()) throw new HttpError(409, '2FA is not enabled');
  return generateRecoveryCodes();
}

// ======================= known IPs (new-IP alerts) =======================
/** Returns true if the IP has not been seen with a successful login before. Records it. */
export function noteLoginIp(ip) {
  const now = Date.now();
  const r = db.prepare('INSERT INTO known_ips(ip, first_seen, last_seen) VALUES(?,?,?) ON CONFLICT(ip) DO UPDATE SET last_seen = excluded.last_seen RETURNING first_seen')
    .get(String(ip || 'unknown'), now, now);
  return r.first_seen === now;
}
