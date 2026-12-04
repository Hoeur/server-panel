import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(ROOT, 'data'));
fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });

// Master key file. Kept OUTSIDE the data dir by default, so a copy of panel.db
// (backups, snapshots) is useless without the key.
export const DEFAULT_KEY_DIR = path.join(os.homedir(), '.config', 'serverpanel');
export const KEY_FILE = path.resolve(process.env.PANEL_SECRET_FILE || path.join(DEFAULT_KEY_DIR, 'secret.key'));
export const LEGACY_KEY_FILE = path.join(DATA_DIR, 'secret.key');

const num = (name, def, min) => {
  const v = parseFloat(process.env[name] ?? '');
  return Number.isFinite(v) && v >= min ? v : def;
};
const bool = (name) => process.env[name] === '1' || process.env[name] === 'true';

export const HOST = process.env.HOST || '127.0.0.1';
export const PORT = parseInt(process.env.PORT || '8088', 10);
export const POLL_INTERVAL_MS = Math.max(2000, parseInt(process.env.POLL_INTERVAL_MS || '5000', 10));
export const METRICS_RETENTION_H = Math.max(1, parseInt(process.env.METRICS_RETENTION_HOURS || '24', 10));
export const SESSION_TTL_H = Math.max(1, parseInt(process.env.SESSION_TTL_HOURS || '12', 10));
// Idle timeout: a session not used for this long is invalidated (fractions allowed, e.g. for tests).
export const SESSION_IDLE_MS = num('SESSION_IDLE_MINUTES', 30, 0.01) * 60e3;
// Persistent login lockout (per IP and per username).
export const LOGIN_MAX_FAILURES = Math.max(1, Math.floor(num('LOGIN_MAX_FAILURES', 5, 1)));
export const LOGIN_WINDOW_MS = num('LOGIN_WINDOW_MINUTES', 15, 0.01) * 60e3;
export const LOGIN_LOCK_MS = num('LOGIN_LOCK_MINUTES', 15, 0.01) * 60e3;
export const LOGIN_LOCK_MAX_MS = 24 * 3600e3;
// Set COOKIE_SECURE=1 when serving behind HTTPS (reverse proxy).
export const COOKIE_SECURE = bool('COOKIE_SECURE');
export const TRUST_PROXY = bool('TRUST_PROXY');
// Telegram Bot API base URL (override only for testing / self-hosted Bot API servers).
export const TELEGRAM_API_BASE = (process.env.TELEGRAM_API_BASE || 'https://api.telegram.org').replace(/\/+$/, '');
