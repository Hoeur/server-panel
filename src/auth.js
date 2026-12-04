import { db } from './db.js';
import { hashPassword, verifyPassword, randomToken, sha256 } from './crypto.js';
import { COOKIE_SECURE, SESSION_TTL_H } from './config.js';
import { HttpError } from './util.js';

export const COOKIE = 'sp_session';

export function isSetupDone() {
  return !!db.prepare('SELECT 1 FROM admin WHERE id = 1').get();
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

export function checkCredentials(username, password) {
  const row = db.prepare('SELECT username, pass_hash FROM admin WHERE id = 1').get();
  if (!row) return null;
  const okPw = verifyPassword(String(password || ''), row.pass_hash);
  return okPw && row.username === username ? row.username : null;
}

export function changePassword(current, next) {
  const row = db.prepare('SELECT username, pass_hash FROM admin WHERE id = 1').get();
  if (!row || !verifyPassword(String(current || ''), row.pass_hash)) throw new HttpError(403, 'Current password is wrong');
  validateNewPassword(next);
  db.prepare('UPDATE admin SET pass_hash = ? WHERE id = 1').run(hashPassword(next));
  db.prepare('DELETE FROM sessions').run(); // log out everywhere
}

export function createSession(username) {
  const token = randomToken();
  const now = Date.now();
  db.prepare('INSERT INTO sessions(token_hash, username, created_at, expires_at) VALUES(?,?,?,?)')
    .run(sha256(token), username, now, now + SESSION_TTL_H * 3600e3);
  return token;
}

export function destroySession(token) {
  if (token) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha256(token));
}

export function sessionUser(token) {
  if (!token) return null;
  const row = db.prepare('SELECT username, expires_at FROM sessions WHERE token_hash = ?').get(sha256(token));
  if (!row) return null;
  if (row.expires_at < Date.now()) { destroySession(token); return null; }
  return row.username;
}

export function pruneSessions() {
  db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(Date.now());
}

export function parseCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

export function sessionCookie(token, { clear = false } = {}) {
  const attrs = [`${COOKIE}=${clear ? '' : token}`, 'Path=/', 'HttpOnly', 'SameSite=Strict'];
  if (COOKIE_SECURE) attrs.push('Secure');
  attrs.push(clear ? 'Max-Age=0' : `Max-Age=${SESSION_TTL_H * 3600}`);
  return attrs.join('; ');
}

// ---- Login rate limiting (per IP, in memory) ----
const attempts = new Map(); // ip -> { count, first, lockedUntil }
const WINDOW = 15 * 60e3, MAX = 5, LOCK = 15 * 60e3;

export function loginAllowed(ip) {
  const a = attempts.get(ip);
  if (!a) return { ok: true };
  if (a.lockedUntil && a.lockedUntil > Date.now()) return { ok: false, retryAfter: Math.ceil((a.lockedUntil - Date.now()) / 1000) };
  return { ok: true };
}
export function loginFailed(ip) {
  const now = Date.now();
  let a = attempts.get(ip);
  if (!a || now - a.first > WINDOW) a = { count: 0, first: now, lockedUntil: 0 };
  a.count++;
  if (a.count >= MAX) a.lockedUntil = now + LOCK;
  attempts.set(ip, a);
}
export function loginSucceeded(ip) { attempts.delete(ip); }
setInterval(() => {
  const now = Date.now();
  for (const [ip, a] of attempts) if (now - a.first > WINDOW && (!a.lockedUntil || a.lockedUntil < now)) attempts.delete(ip);
}, 60e3).unref();
