import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DATA_DIR } from './config.js';

let masterKey = null;

/** Load the 32-byte master key from PANEL_SECRET or data/secret.key (auto-generated, 0600). */
export function initMasterKey() {
  const env = process.env.PANEL_SECRET;
  if (env && env.trim()) {
    const v = env.trim();
    masterKey = /^[0-9a-fA-F]{64}$/.test(v)
      ? Buffer.from(v, 'hex')
      : crypto.createHash('sha256').update(v, 'utf8').digest();
    return 'env';
  }
  const file = path.join(DATA_DIR, 'secret.key');
  if (fs.existsSync(file)) {
    const raw = fs.readFileSync(file, 'utf8').trim();
    if (!/^[0-9a-fA-F]{64}$/.test(raw)) throw new Error(`${file} is not a 64-char hex key`);
    masterKey = Buffer.from(raw, 'hex');
    try { fs.chmodSync(file, 0o600); } catch {}
    return 'file';
  }
  masterKey = crypto.randomBytes(32);
  fs.writeFileSync(file, masterKey.toString('hex') + '\n', { mode: 0o600, flag: 'wx' });
  fs.chmodSync(file, 0o600);
  return 'generated';
}

/** AES-256-GCM. Output: base64(iv[12] | tag[16] | ciphertext). */
export function encrypt(plaintext, aad = 'serverpanel') {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', masterKey, iv);
  cipher.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), ct]).toString('base64');
}

export function decrypt(blob, aad = 'serverpanel') {
  const buf = Buffer.from(blob, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', masterKey, buf.subarray(0, 12));
  decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(buf.subarray(12, 28));
  return Buffer.concat([decipher.update(buf.subarray(28)), decipher.final()]).toString('utf8');
}

export function encryptJSON(obj, aad) { return encrypt(JSON.stringify(obj), aad); }
export function decryptJSON(blob, aad) { return blob ? JSON.parse(decrypt(blob, aad)) : {}; }

// ---- password hashing (scrypt) ----
const SCRYPT = { N: 2 ** 15, r: 8, p: 1, maxmem: 128 * 1024 * 1024 };

export function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(pw, salt, 64, SCRYPT);
  return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString('base64')}$${hash.toString('base64')}`;
}

export function verifyPassword(pw, stored) {
  try {
    const [alg, N, r, p, salt, hash] = stored.split('$');
    if (alg !== 'scrypt') return false;
    const expected = Buffer.from(hash, 'base64');
    const got = crypto.scryptSync(pw, Buffer.from(salt, 'base64'), expected.length, {
      N: +N, r: +r, p: +p, maxmem: SCRYPT.maxmem,
    });
    return crypto.timingSafeEqual(expected, got);
  } catch {
    return false;
  }
}

export function randomToken(bytes = 32) { return crypto.randomBytes(bytes).toString('base64url'); }
export function sha256(s) { return crypto.createHash('sha256').update(s).digest('hex'); }
