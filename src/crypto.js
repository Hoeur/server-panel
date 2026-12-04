import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { KEY_FILE, LEGACY_KEY_FILE, DEFAULT_KEY_DIR } from './config.js';

let masterKey = null;
/** { source: 'env'|'file'|'migrated'|'generated', file, legacyToDelete } */
export const keyState = { source: null, file: null, legacyToDelete: null };

function readKeyFile(file) {
  const raw = fs.readFileSync(file, 'utf8').trim();
  if (!/^[0-9a-fA-F]{64}$/.test(raw)) throw new Error(`${file} is not a 64-char hex key`);
  return Buffer.from(raw, 'hex');
}

function ensureKeyDir(file) {
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (dir === DEFAULT_KEY_DIR) fs.chmodSync(dir, 0o700);
}

/** Write a key file atomically-enough: exclusive create, 0600, fsync, read back. */
function writeKeyFile(file, key) {
  ensureKeyDir(file);
  const fd = fs.openSync(file, 'wx', 0o600);
  try { fs.writeSync(fd, key.toString('hex') + '\n'); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.chmodSync(file, 0o600);
  if (!readKeyFile(file).equals(key)) throw new Error(`Read-back of ${file} does not match`);
}

/**
 * Load the 32-byte master key. Priority:
 *  1. PANEL_SECRET env (64 hex chars, or any string -> SHA-256)
 *  2. PANEL_SECRET_FILE, default ~/.config/serverpanel/secret.key (0600, dir 0700)
 *  3. legacy <DATA_DIR>/secret.key -> copied to (2); deleted by finishKeySetup() after verification
 *  4. otherwise a new random key is generated at (2)
 */
export function initMasterKey() {
  const env = process.env.PANEL_SECRET;
  if (env && env.trim()) {
    const v = env.trim();
    masterKey = /^[0-9a-fA-F]{64}$/.test(v)
      ? Buffer.from(v, 'hex')
      : crypto.createHash('sha256').update(v, 'utf8').digest();
    return Object.assign(keyState, { source: 'env', file: null });
  }
  const legacy = LEGACY_KEY_FILE !== KEY_FILE && fs.existsSync(LEGACY_KEY_FILE) ? LEGACY_KEY_FILE : null;
  if (fs.existsSync(KEY_FILE)) {
    masterKey = readKeyFile(KEY_FILE);
    try { fs.chmodSync(KEY_FILE, 0o600); } catch {}
    if (path.dirname(KEY_FILE) === DEFAULT_KEY_DIR) { try { fs.chmodSync(DEFAULT_KEY_DIR, 0o700); } catch {} }
    Object.assign(keyState, { source: 'file', file: KEY_FILE });
    if (legacy) {
      let same = false;
      try { same = readKeyFile(legacy).equals(masterKey); } catch {}
      if (same) keyState.legacyToDelete = legacy; // leftover from an interrupted migration
      else console.warn(`[key] WARNING: ${legacy} exists and differs from ${KEY_FILE}; it is ignored and left in place.`);
    }
    return keyState;
  }
  if (legacy) {
    masterKey = readKeyFile(legacy);
    writeKeyFile(KEY_FILE, masterKey);
    return Object.assign(keyState, { source: 'migrated', file: KEY_FILE, legacyToDelete: legacy });
  }
  masterKey = crypto.randomBytes(32);
  writeKeyFile(KEY_FILE, masterKey);
  return Object.assign(keyState, { source: 'generated', file: KEY_FILE });
}

/** Call after the key has been verified against existing data. Removes the legacy key copy. */
export function finishKeySetup() {
  const f = keyState.legacyToDelete;
  if (!f) return null;
  try {
    const size = fs.statSync(f).size;
    fs.writeFileSync(f, Buffer.alloc(size, 0)); // best-effort overwrite before unlink
  } catch {}
  fs.unlinkSync(f);
  keyState.legacyToDelete = null;
  return f;
}

/** Call when verification failed: undo anything initMasterKey() created so state is unchanged. */
export function abortKeySetup() {
  if ((keyState.source === 'generated' || keyState.source === 'migrated') && keyState.file) {
    try { fs.unlinkSync(keyState.file); } catch {}
  }
  keyState.legacyToDelete = null;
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
