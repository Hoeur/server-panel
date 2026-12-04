// Persistent SSH connection pool (one multiplexed connection per server) with
// TOFU host-key pinning, command execution, optional sudo, and SFTP helpers.
import { markSudo } from './context.js';
import { Client } from 'ssh2';
import crypto from 'node:crypto';
import { getServerWithSecrets, setHostFingerprint } from './servers.js';
import { HttpError, q } from './util.js';

const pool = new Map(); // serverId -> { client, promise, sftp }

export function fingerprint(keyBuf) {
  return 'SHA256:' + crypto.createHash('sha256').update(keyBuf).digest('base64').replace(/=+$/, '');
}

/** Open a fresh connection. `cfg` = server record with secrets. */
export function openConnection(cfg, { timeoutMs = 10000 } = {}) {
  return new Promise((resolve, reject) => {
    const client = new Client();
    let seenFp = null;
    let mismatch = false;
    const opts = {
      host: cfg.host,
      port: cfg.port,
      username: cfg.username,
      readyTimeout: timeoutMs,
      keepaliveInterval: 15000,
      keepaliveCountMax: 3,
      hostVerifier: (key) => {
        seenFp = fingerprint(key);
        if (cfg.hostFingerprint && cfg.hostFingerprint !== seenFp) { mismatch = true; return false; }
        return true;
      },
    };
    if (cfg.authType === 'key') {
      opts.privateKey = cfg.secrets.privateKey;
      if (cfg.secrets.passphrase) opts.passphrase = cfg.secrets.passphrase;
    } else {
      opts.password = cfg.secrets.password;
      opts.tryKeyboard = true;
      client.on('keyboard-interactive', (_n, _i, _l, prompts, finish) => finish(prompts.map(() => cfg.secrets.password)));
    }
    client.once('ready', () => resolve({ client, fingerprint: seenFp }));
    client.once('error', (err) => {
      if (mismatch) {
        reject(new HttpError(502, `HOST KEY MISMATCH: expected ${cfg.hostFingerprint}, got ${seenFp}. Edit the server and reset the pinned host key if this change is expected.`));
      } else {
        reject(new HttpError(502, `SSH connection failed: ${sanitizeErr(err)}`));
      }
    });
    try { client.connect(opts); } catch (err) { reject(new HttpError(400, `SSH config error: ${sanitizeErr(err)}`)); }
  });
}

function sanitizeErr(err) {
  // ssh2 errors never include credentials, but keep messages short.
  return String(err?.message || err).slice(0, 300);
}

/** Get (or create) a pooled connection for a stored server. */
export async function getClient(serverId) {
  const id = Number(serverId);
  const existing = pool.get(id);
  if (existing) return existing.promise;
  const cfg = getServerWithSecrets(id);
  if (!cfg) throw new HttpError(404, 'Server not found');
  const entry = {};
  entry.promise = openConnection(cfg).then(({ client, fingerprint: fp }) => {
    if (!cfg.hostFingerprint && fp) setHostFingerprint(id, fp);
    entry.client = client;
    const drop = () => { if (pool.get(id) === entry) pool.delete(id); };
    client.on('close', drop);
    client.on('end', drop);
    client.on('error', drop);
    return client;
  }, (err) => {
    if (pool.get(id) === entry) pool.delete(id);
    throw err;
  });
  pool.set(id, entry);
  return entry.promise;
}

/** Close and forget a pooled connection (e.g. after server edit/delete). */
export function dropClient(serverId) {
  const entry = pool.get(Number(serverId));
  pool.delete(Number(serverId));
  if (entry) entry.promise.then((c) => c.end(), () => {});
}

export function isConnected(serverId) {
  return !!pool.get(Number(serverId))?.client;
}

/** Run a command on a connected client. */
export function execOn(client, command, { stdin = null, timeoutMs = 30000, maxBytes = 8 * 1024 * 1024 } = {}) {
  return new Promise((resolve, reject) => {
    client.exec(command, (err, stream) => {
      if (err) return reject(new HttpError(502, `exec failed: ${sanitizeErr(err)}`));
      const out = []; const errb = []; let size = 0; let truncated = false;
      const timer = setTimeout(() => { truncated = true; try { stream.signal?.('KILL'); } catch {} stream.close(); }, timeoutMs);
      const collect = (arr) => (d) => {
        size += d.length;
        if (size > maxBytes) { truncated = true; return; }
        arr.push(d);
      };
      stream.on('data', collect(out));
      stream.stderr.on('data', collect(errb));
      stream.on('close', (code, signal) => {
        clearTimeout(timer);
        resolve({
          code: code ?? (signal ? 128 : 0),
          stdout: Buffer.concat(out).toString('utf8'),
          stderr: Buffer.concat(errb).toString('utf8'),
          truncated,
        });
      });
      if (stdin != null) stream.end(stdin); else stream.end();
    });
  });
}

const PERM_RE = /permission denied|operation not permitted|access denied|must be root|interactive authentication required|are you root|requires root|not authorized|connect to the docker daemon/i;

/**
 * Run a command on a server.
 *  sudo: false   -> never use sudo
 *        true    -> always use sudo (if enabled for server and user isn't root)
 *        'auto'  -> try without; on a permission error retry with sudo (if enabled)
 */
export async function run(serverId, command, { sudo = 'auto', ...opts } = {}) {
  const cfg = getServerWithSecrets(serverId);
  if (!cfg) throw new HttpError(404, 'Server not found');
  const client = await getClient(serverId);
  const canSudo = cfg.useSudo && cfg.username !== 'root';
  if (sudo === true && canSudo) {
    markSudo(serverId);
    const r1 = await execOn(client, ...wrapSudo(cfg, command, opts));
    r1.usedSudo = true;
    return r1;
  }
  const res = await execOn(client, command, opts);
  if (sudo === 'auto' && canSudo && res.code !== 0 && PERM_RE.test(res.stderr + res.stdout)) {
    markSudo(serverId);
    const r2 = await execOn(client, ...wrapSudo(cfg, command, opts));
    r2.usedSudo = true;
    return r2;
  }
  return res;
}

function wrapSudo(cfg, command, opts) {
  if (cfg.secrets.sudoPassword) {
    // -S reads the password from stdin; -p '' suppresses the prompt. Password never appears in argv.
    return [`sudo -S -p '' -- sh -c ${q(command)}`, { ...opts, stdin: cfg.secrets.sudoPassword + '\n' + (opts.stdin ?? '') }];
  }
  return [`sudo -n -- sh -c ${q(command)}`, opts];
}

/** Throws a 502 with stderr when exit code != 0. */
export async function runOk(serverId, command, opts) {
  const r = await run(serverId, command, opts);
  if (r.code !== 0) {
    const msg = (r.stderr || r.stdout || `exit code ${r.code}`).trim().split('\n').slice(-5).join('\n');
    throw new HttpError(502, msg.slice(0, 1000));
  }
  return r;
}

export async function getSftp(serverId) {
  const id = Number(serverId);
  const client = await getClient(id);
  const entry = pool.get(id);
  if (entry?.sftp) return entry.sftp;
  const sftp = await new Promise((resolve, reject) => client.sftp((err, s) => (err ? reject(new HttpError(502, `SFTP unavailable: ${sanitizeErr(err)}`)) : resolve(s))));
  if (entry) {
    entry.sftp = sftp;
    sftp.on('close', () => { if (entry.sftp === sftp) entry.sftp = null; });
  }
  return sftp;
}

export function sftpCall(sftp, method, ...args) {
  return new Promise((resolve, reject) => {
    sftp[method](...args, (err, res) => (err ? reject(err) : resolve(res)));
  });
}

export function isPermErr(err) {
  return err && (err.code === 3 || /permission denied/i.test(err.message || ''));
}

/** Interactive shell channel (for the web terminal). */
export async function openShell(serverId, { cols = 80, rows = 24 } = {}) {
  const client = await getClient(serverId);
  return new Promise((resolve, reject) => {
    client.shell({ term: 'xterm-256color', cols, rows }, (err, stream) => (err ? reject(new HttpError(502, sanitizeErr(err))) : resolve(stream)));
  });
}

/** Test connection: fresh, non-pooled connection; returns host info + fingerprint. */
export async function testConnection(cfg) {
  const started = Date.now();
  const { client, fingerprint: fp } = await openConnection(cfg);
  try {
    const r = await execOn(client, 'uname -srm; hostname; (command -v systemctl >/dev/null && [ -d /run/systemd/system ] && echo systemd=yes) || echo systemd=no; (command -v docker >/dev/null && echo docker=yes) || echo docker=no', { timeoutMs: 10000 });
    const [uname, hostname, systemd, docker] = r.stdout.trim().split('\n');
    let sudo = null;
    if (cfg.useSudo && cfg.username !== 'root') {
      const s = await execOn(client, ...wrapSudo(cfg, 'id -u', { timeoutMs: 10000 }));
      sudo = s.code === 0 && s.stdout.trim() === '0' ? 'ok' : `failed: ${(s.stderr || s.stdout).trim().slice(0, 200)}`;
    }
    return { ok: true, latencyMs: Date.now() - started, fingerprint: fp, uname, hostname, systemd: systemd === 'systemd=yes', docker: docker === 'docker=yes', sudo };
  } finally {
    client.end();
  }
}
