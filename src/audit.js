import { db } from './db.js';

/** Record an action. Never pass secrets in `detail`. */
export function audit({ user = null, ip = null, server = null, action, detail = null, ok = true }) {
  db.prepare('INSERT INTO audit(ts, username, ip, server_id, server_name, action, detail, ok) VALUES(?,?,?,?,?,?,?,?)').run(
    Date.now(), user, ip, server?.id ?? null, server?.name ?? null, action,
    detail == null ? null : String(detail).slice(0, 1000), ok ? 1 : 0);
}

export function listAudit({ limit = 200, before = null, serverId = null } = {}) {
  const where = [];
  const args = [];
  if (before) { where.push('id < ?'); args.push(Number(before)); }
  if (serverId) { where.push('server_id = ?'); args.push(Number(serverId)); }
  const sql = `SELECT * FROM audit ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY id DESC LIMIT ?`;
  return db.prepare(sql).all(...args, limit);
}
