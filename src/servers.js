import { db } from './db.js';
import { encryptJSON, decryptJSON } from './crypto.js';
import { HttpError } from './util.js';

const AAD = 'server-secrets';
export const DEFAULT_THRESHOLDS = { cpu: 90, mem: 90, disk: 90, offline: true };

function rowToPublic(r) {
  if (!r) return null;
  let secrets = {};
  try { secrets = decryptJSON(r.secrets_enc, AAD); } catch {}
  return {
    id: r.id,
    name: r.name,
    host: r.host,
    port: r.port,
    username: r.username,
    authType: r.auth_type,
    useSudo: !!r.use_sudo,
    tags: JSON.parse(r.tags || '[]'),
    thresholds: { ...DEFAULT_THRESHOLDS, ...JSON.parse(r.thresholds || '{}') },
    hostFingerprint: r.host_fp || null,
    // Only booleans about secrets ever leave the server.
    hasPassword: !!secrets.password,
    hasKey: !!secrets.privateKey,
    hasPassphrase: !!secrets.passphrase,
    hasSudoPassword: !!secrets.sudoPassword,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

export function listServers() {
  return db.prepare('SELECT * FROM servers ORDER BY name COLLATE NOCASE').all().map(rowToPublic);
}

export function getServer(id) {
  return rowToPublic(db.prepare('SELECT * FROM servers WHERE id = ?').get(Number(id)));
}

export function requireServer(id) {
  const s = getServer(id);
  if (!s) throw new HttpError(404, 'Server not found');
  return s;
}

/** Internal only: full record incl. decrypted secrets. Never send to clients. */
export function getServerWithSecrets(id) {
  const r = db.prepare('SELECT * FROM servers WHERE id = ?').get(Number(id));
  if (!r) return null;
  return { ...rowToPublic(r), secrets: decryptJSON(r.secrets_enc, AAD) };
}

const str = (v, max = 255) => (typeof v === 'string' ? v.trim().slice(0, max) : '');

/** Validate an input body. `existing` (with secrets) is used to keep secrets that were left blank on edit. */
export function normalizeInput(body, existing = null) {
  const name = str(body.name, 100);
  const host = str(body.host, 255);
  const username = str(body.username, 64);
  const port = parseInt(body.port ?? 22, 10);
  const authType = body.authType === 'key' ? 'key' : 'password';
  if (!name) throw new HttpError(400, 'Name is required');
  if (!host || !/^[A-Za-z0-9.\-:\[\]_%]+$/.test(host)) throw new HttpError(400, 'Invalid host');
  if (!username || !/^[A-Za-z0-9._@\-]+$/.test(username)) throw new HttpError(400, 'Invalid username');
  if (!(port >= 1 && port <= 65535)) throw new HttpError(400, 'Invalid port');

  const prev = existing?.secrets || {};
  const pick = (field) => (typeof body[field] === 'string' && body[field] !== '' ? body[field] : prev[field]);
  const secrets = {};
  if (authType === 'password') {
    secrets.password = pick('password');
    if (!secrets.password) throw new HttpError(400, 'Password is required');
  } else {
    secrets.privateKey = pick('privateKey');
    if (!secrets.privateKey || !/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(secrets.privateKey)) {
      throw new HttpError(400, 'A PEM/OpenSSH private key is required');
    }
    secrets.privateKey = secrets.privateKey.replace(/\r\n/g, '\n').trim() + '\n';
    const pp = pick('passphrase');
    if (pp) secrets.passphrase = pp;
  }
  const useSudo = !!body.useSudo;
  if (useSudo) {
    const sp = pick('sudoPassword');
    if (sp) secrets.sudoPassword = sp;
  }
  if (body.clearSudoPassword) delete secrets.sudoPassword;
  if (body.clearPassphrase) delete secrets.passphrase;

  let tags = body.tags;
  if (typeof tags === 'string') tags = tags.split(',');
  tags = Array.isArray(tags) ? [...new Set(tags.map((t) => str(String(t), 32)).filter(Boolean))].slice(0, 20) : [];

  const t = body.thresholds || {};
  const pct = (v, d) => { const n = Number(v); return Number.isFinite(n) && n > 0 && n <= 100 ? n : d; };
  const thresholds = {
    cpu: pct(t.cpu, DEFAULT_THRESHOLDS.cpu),
    mem: pct(t.mem, DEFAULT_THRESHOLDS.mem),
    disk: pct(t.disk, DEFAULT_THRESHOLDS.disk),
    offline: t.offline === undefined ? true : !!t.offline,
  };
  return { name, host, port, username, authType, useSudo, tags, thresholds, secrets };
}

export function createServer(input, hostFp = null) {
  const now = Date.now();
  const info = db.prepare(`INSERT INTO servers(name, host, port, username, auth_type, secrets_enc, use_sudo, tags, thresholds, host_fp, created_at, updated_at)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`).run(
    input.name, input.host, input.port, input.username, input.authType, encryptJSON(input.secrets, AAD),
    input.useSudo ? 1 : 0, JSON.stringify(input.tags), JSON.stringify(input.thresholds), hostFp, now, now);
  return getServer(info.lastInsertRowid);
}

export function updateServer(id, input, { resetHostKey = false } = {}) {
  const prev = getServer(id);
  const hostChanged = prev && (prev.host !== input.host || prev.port !== input.port);
  db.prepare(`UPDATE servers SET name=?, host=?, port=?, username=?, auth_type=?, secrets_enc=?, use_sudo=?, tags=?, thresholds=?,
    host_fp = CASE WHEN ? THEN NULL ELSE host_fp END, updated_at=? WHERE id=?`).run(
    input.name, input.host, input.port, input.username, input.authType, encryptJSON(input.secrets, AAD),
    input.useSudo ? 1 : 0, JSON.stringify(input.tags), JSON.stringify(input.thresholds),
    (resetHostKey || hostChanged) ? 1 : 0, Date.now(), Number(id));
  return getServer(id);
}

export function setHostFingerprint(id, fp) {
  db.prepare('UPDATE servers SET host_fp = ? WHERE id = ? AND host_fp IS NULL').run(fp, Number(id));
}

export function deleteServer(id) {
  db.prepare('DELETE FROM servers WHERE id = ?').run(Number(id));
  db.prepare('DELETE FROM metrics WHERE server_id = ?').run(Number(id));
  db.prepare('DELETE FROM alerts WHERE server_id = ?').run(Number(id));
}
