// Shell quoting + input validators. Never concatenate raw user input into commands:
// every dynamic value must pass through q() and (where applicable) a validator.

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

/** POSIX single-quote a string for safe use as ONE shell word. */
export function q(value) {
  const s = String(value);
  if (s.includes('\0')) throw new HttpError(400, 'NUL byte not allowed');
  return "'" + s.replace(/'/g, `'\\''`) + "'";
}

const UNIT_RE = /^[A-Za-z0-9@._:\\-]{1,255}$/;
export function validUnit(name) {
  if (typeof name !== 'string' || !UNIT_RE.test(name) || name.startsWith('-')) {
    throw new HttpError(400, 'Invalid unit name');
  }
  return name;
}

export function validPid(pid) {
  const s = String(pid);
  if (!/^\d{1,10}$/.test(s)) throw new HttpError(400, 'Invalid PID');
  const n = Number(s);
  if (n <= 1) throw new HttpError(400, 'Refusing to signal PID <= 1');
  return n;
}

const SIGNALS = new Set(['TERM', 'KILL', 'HUP', 'INT', 'QUIT', 'USR1', 'USR2']);
export function validSignal(sig = 'TERM') {
  const s = String(sig).toUpperCase().replace(/^SIG/, '');
  if (!SIGNALS.has(s)) throw new HttpError(400, 'Invalid signal');
  return s;
}

export function validPath(p) {
  if (typeof p !== 'string' || !p.startsWith('/') || p.length > 4096 || /[\0\n\r]/.test(p)) {
    throw new HttpError(400, 'Path must be absolute and must not contain NUL/newlines');
  }
  // normalise "//" and trailing slash (except root)
  let out = p.replace(/\/+/g, '/');
  if (out.length > 1 && out.endsWith('/')) out = out.slice(0, -1);
  return out;
}

export function validFileName(n) {
  if (typeof n !== 'string' || !n || n.length > 255 || n.includes('/') || n === '.' || n === '..' || /[\0\n\r]/.test(n)) {
    throw new HttpError(400, 'Invalid file name');
  }
  return n;
}

const DOCKER_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;
export function validContainer(id) {
  if (typeof id !== 'string' || !DOCKER_RE.test(id)) throw new HttpError(400, 'Invalid container id');
  return id;
}

export function clampInt(v, min, max, def) {
  const n = parseInt(v, 10);
  if (!Number.isFinite(n)) return def;
  return Math.min(max, Math.max(min, n));
}

export function joinPath(dir, name) {
  return dir === '/' ? '/' + name : dir + '/' + name;
}

export function timestampSuffix(d = new Date()) {
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
}
