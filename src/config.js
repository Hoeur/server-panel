import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(ROOT, 'data'));
fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });

export const HOST = process.env.HOST || '127.0.0.1';
export const PORT = parseInt(process.env.PORT || '8088', 10);
export const POLL_INTERVAL_MS = Math.max(2000, parseInt(process.env.POLL_INTERVAL_MS || '5000', 10));
export const METRICS_RETENTION_H = Math.max(1, parseInt(process.env.METRICS_RETENTION_HOURS || '24', 10));
export const SESSION_TTL_H = Math.max(1, parseInt(process.env.SESSION_TTL_HOURS || '12', 10));
// Set COOKIE_SECURE=1 when serving behind HTTPS (reverse proxy).
export const COOKIE_SECURE = process.env.COOKIE_SECURE === '1' || process.env.COOKIE_SECURE === 'true';
export const TRUST_PROXY = process.env.TRUST_PROXY === '1' || process.env.TRUST_PROXY === 'true';
