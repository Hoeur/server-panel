// RFC 4226 (HOTP) / RFC 6238 (TOTP) using node:crypto only.
import crypto from 'node:crypto';

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buf) {
  let bits = 0, value = 0, out = '';
  for (const byte of buf) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(str) {
  const s = String(str).toUpperCase().replace(/[\s=-]/g, '');
  let bits = 0, value = 0;
  const out = [];
  for (const ch of s) {
    const i = B32.indexOf(ch);
    if (i < 0) throw new Error('Invalid base32');
    value = (value << 5) | i; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}

export const STEP_SECONDS = 30;
export const DIGITS = 6;

export function hotp(key, counter, { digits = DIGITS, algorithm = 'sha1' } = {}) {
  const c = Buffer.alloc(8);
  c.writeBigUInt64BE(BigInt(counter));
  const mac = crypto.createHmac(algorithm, key).update(c).digest();
  const off = mac[mac.length - 1] & 0x0f;
  const bin = ((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3];
  return String(bin % 10 ** digits).padStart(digits, '0');
}

export const currentStep = (nowMs = Date.now()) => Math.floor(nowMs / 1000 / STEP_SECONDS);

export function totp(key, { nowMs = Date.now(), ...o } = {}) {
  return hotp(key, currentStep(nowMs), o);
}

/**
 * Verify a code with ±`window` steps of drift. Steps <= `lastStep` are rejected (replay protection).
 * Returns the matched step number or null.
 */
export function verifyTotp(key, code, { lastStep = null, window = 1, nowMs = Date.now() } = {}) {
  const c = String(code ?? '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(c)) return null;
  const now = currentStep(nowMs);
  let match = null;
  for (let d = -window; d <= window; d++) {
    const step = now + d;
    if (lastStep != null && step <= lastStep) continue;
    const expected = hotp(key, step);
    // constant-time compare; keep looping to avoid timing differences
    if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(c)) && match == null) match = step;
  }
  return match;
}

export function newSecret() { return crypto.randomBytes(20); } // 160-bit, RFC 4226 recommendation

export function otpauthUrl(secretB32, account, issuer = 'ServerPanel') {
  const label = encodeURIComponent(`${issuer}:${account}`);
  const p = new URLSearchParams({ secret: secretB32, issuer, algorithm: 'SHA1', digits: String(DIGITS), period: String(STEP_SECONDS) });
  return `otpauth://totp/${label}?${p}`;
}
