// Telegram delivery + security alert fan-out (audit log + optional Telegram).
// Sending is always async and best-effort: callers never await it and failures never throw.
import { getSetting } from './db.js';
import { decrypt } from './crypto.js';
import { TELEGRAM_API_BASE } from './config.js';
import { audit } from './audit.js';

export const SECURITY_CATEGORIES = {
  login: 'Successful logins',
  lockout: 'Failed-login lockouts',
  twofa: '2FA enabled / disabled',
  password: 'Password changed',
  new_ip: 'New session from a new IP',
  sudo: 'Actions that used sudo',
};

export function securityAlertEnabled(cat) {
  const v = getSetting(`secalert_${cat}`);
  return v == null ? true : v === '1';
}

export async function sendTelegram(text, { token, chatId } = {}) {
  token ??= (() => { const enc = getSetting('telegram_token'); try { return enc ? decrypt(enc, 'settings') : null; } catch { return null; } })();
  chatId ??= getSetting('telegram_chat_id');
  if (!token || !chatId) return { ok: false, error: 'Telegram not configured' };
  try {
    const r = await fetch(`${TELEGRAM_API_BASE}/bot${token}/sendMessage`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ chat_id: chatId, text: String(text).slice(0, 4000), disable_web_page_preview: true }),
      signal: AbortSignal.timeout(10000),
    });
    const j = await r.json().catch(() => ({}));
    // Never echo anything that could contain the token back to callers/logs.
    return j.ok ? { ok: true } : { ok: false, error: String(j.description || `HTTP ${r.status}`).replaceAll(token, '***').slice(0, 200) };
  } catch (e) {
    return { ok: false, error: String(e.message || e).replaceAll(token, '***').slice(0, 200) };
  }
}

/** Fire-and-forget Telegram message, only if Telegram is enabled. */
export function notifyTelegram(text) {
  if (getSetting('telegram_enabled') !== '1') return;
  setImmediate(() => { sendTelegram(text).catch(() => {}); });
}

const recentSudo = new Map(); // dedupe key -> ts
const SUDO_DEDUPE_MS = 60e3;

const fmtTime = (ts = Date.now()) => new Date(ts).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
const clean = (v, n = 200) => String(v ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, n);

/**
 * Security event: always written to the audit log (unless audit=false because the caller already
 * audited it), and sent to Telegram when Telegram + the category toggle are enabled.
 * `fields` must never contain secrets.
 */
export function securityAlert(cat, { title, user = null, ip = null, ua = null, server = null, detail = null, auditAction = null, ok = true }) {
  try {
    if (auditAction) audit({ user, ip, server, action: auditAction, detail: detail ?? (ua ? `ua: ${clean(ua, 150)}` : null), ok });
    if (cat === 'sudo') {
      const k = `${server?.id}|${title}|${detail}`;
      const now = Date.now();
      if (now - (recentSudo.get(k) || 0) < SUDO_DEDUPE_MS) return;
      recentSudo.set(k, now);
      if (recentSudo.size > 500) for (const [kk, t] of recentSudo) if (now - t > SUDO_DEDUPE_MS) recentSudo.delete(kk);
    }
    if (!securityAlertEnabled(cat)) return;
    const lines = [`🔐 [ServerPanel] ${clean(title, 120)}`];
    if (user) lines.push(`User: ${clean(user, 64)}`);
    if (server) lines.push(`Server: ${clean(server.name, 100)}`);
    if (detail) lines.push(`Detail: ${clean(detail, 300)}`);
    if (ip) lines.push(`IP: ${clean(ip, 64)}`);
    if (ua) lines.push(`Agent: ${clean(ua, 200)}`);
    lines.push(`Time: ${fmtTime()}`);
    notifyTelegram(lines.join('\n'));
  } catch (e) {
    console.error('[notify] security alert failed:', e.message);
  }
}
