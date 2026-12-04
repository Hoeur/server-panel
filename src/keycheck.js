// Verify that the loaded master key can decrypt every encrypted record in the DB.
// Refusing to start is better than silently running with the wrong key (which would
// make credentials unreadable and could overwrite them with data under a new key).
import { db, getSetting, setSetting } from './db.js';
import { decrypt, encrypt, keyState } from './crypto.js';

const CHECK_PLAINTEXT = 'serverpanel-key-check-v1';

export function collectEncrypted() {
  const out = [];
  for (const r of db.prepare('SELECT id, secrets_enc FROM servers WHERE secrets_enc IS NOT NULL').all()) {
    out.push({ what: `servers#${r.id}`, blob: r.secrets_enc, aad: 'server-secrets' });
  }
  const tg = getSetting('telegram_token');
  if (tg) out.push({ what: 'settings.telegram_token', blob: tg, aad: 'settings' });
  const a = db.prepare('SELECT totp_secret_enc, totp_pending_enc FROM admin WHERE id = 1').get();
  if (a?.totp_secret_enc) out.push({ what: 'admin.totp_secret', blob: a.totp_secret_enc, aad: 'totp' });
  if (a?.totp_pending_enc) out.push({ what: 'admin.totp_pending', blob: a.totp_pending_enc, aad: 'totp' });
  const kc = getSetting('key_check');
  if (kc) out.push({ what: 'settings.key_check', blob: kc, aad: 'keycheck', expect: CHECK_PLAINTEXT });
  return out;
}

/** Returns { total, failed: [what...] } */
export function checkKey() {
  const items = collectEncrypted();
  const failed = [];
  for (const it of items) {
    try {
      const pt = decrypt(it.blob, it.aad);
      if (it.expect && pt !== it.expect) failed.push(it.what);
    } catch { failed.push(it.what); }
  }
  return { total: items.length, failed };
}

/** Throws a clear error if the key does not match the data. Stores a key-check canary on success. */
export function verifyMasterKey() {
  const { total, failed } = checkKey();
  if (failed.length) {
    const where = keyState.source === 'env' ? 'PANEL_SECRET' : keyState.file;
    throw new Error(
      `The master key (${keyState.source}: ${where}) cannot decrypt ${failed.length} of ${total} encrypted record(s) ` +
      `(${failed.slice(0, 5).join(', ')}${failed.length > 5 ? ', …' : ''}). Refusing to start. ` +
      'Restore the correct key file (or PANEL_SECRET) that belongs to this database.');
  }
  if (!getSetting('key_check')) setSetting('key_check', encrypt(CHECK_PLAINTEXT, 'keycheck'));
  return { total };
}
