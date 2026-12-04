// Nginx management: detection, status, sites (Debian sites-available/sites-enabled or conf.d),
// config edit with backup + `nginx -t` + automatic rollback, site templates, certbot.
// Every remote command goes through run()/runOk() (sudo-aware) and every dynamic value through q().
// Privileged steps (writes, symlinks, nginx -t/reload/restart, certbot) use sudo:true — i.e. sudo when it is
// configured for the server and the user is not root — because tools like `service` or `nginx -t` do not
// always print a recognisable permission error that the 'auto' retry could key on.
import crypto from 'node:crypto';
import { run, runOk, getSftp, sftpCall } from './ssh.js';
import { requireServer } from './servers.js';
import { HttpError, q, validPath, clampInt, timestampSuffix } from './util.js';

const MAX_CONF_BYTES = 512 * 1024;
// Non-login SSH sessions often lack the sbin dirs in PATH (where nginx lives on Debian/RHEL).
const ENV = 'PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; export PATH;';
const HAS_SYSTEMD = '[ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1';
const BAK_RE = /\.bak\.\d{14}$/;
export const NO_NGINX = 'nginx was not found on this server.';

// ---------- validators ----------
const SITE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
export function validSiteName(n) {
  if (typeof n !== 'string' || !SITE_RE.test(n) || n.includes('..') || BAK_RE.test(n) || /\.conf\.disabled$/.test(n)) {
    throw new HttpError(400, 'Invalid site name (letters, digits, ".", "_", "-"; max 100 chars)');
  }
  return n;
}

const LABEL = '[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?';
const DOMAIN_RE = new RegExp(`^(?:\\*\\.)?(?:${LABEL}\\.)*${LABEL}$`);
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
/** One server_name entry: hostname, *.wildcard, IPv4, or "_" (catch-all). */
export function validDomain(d, { allowWildcard = true, allowCatchAll = true } = {}) {
  const s = String(d ?? '').trim().toLowerCase();
  if (allowCatchAll && s === '_') return s;
  if (s.length > 253 || !(DOMAIN_RE.test(s) || IPV4_RE.test(s)) || (!allowWildcard && s.startsWith('*.'))) {
    throw new HttpError(400, `Invalid domain name: ${JSON.stringify(String(d ?? '').slice(0, 80))}`);
  }
  return s;
}
export function validDomainList(v, opts) {
  const parts = (Array.isArray(v) ? v : String(v ?? '').split(/[\s,]+/)).map((x) => String(x).trim()).filter(Boolean);
  if (!parts.length) throw new HttpError(400, 'At least one domain name is required');
  if (parts.length > 20) throw new HttpError(400, 'Too many domain names (max 20)');
  return [...new Set(parts.map((x) => validDomain(x, opts)))];
}
export function validPort(p, what = 'port') {
  const s = String(p ?? '').trim();
  if (!/^\d{1,5}$/.test(s) || +s < 1 || +s > 65535) throw new HttpError(400, `Invalid ${what}`);
  return +s;
}
/** Upstream "host:port" or "[v6]:port"; host = hostname / IPv4 / bracketed IPv6. */
export function validUpstream(v) {
  const s = String(v ?? '').trim();
  let m = s.match(/^\[([0-9A-Fa-f:.]{2,45})\]:(\d{1,5})$/);
  if (m) {
    if (!/^[0-9A-Fa-f:.]+$/.test(m[1]) || !m[1].includes(':')) throw new HttpError(400, 'Invalid upstream IPv6 address');
    return `[${m[1]}]:${validPort(m[2], 'upstream port')}`;
  }
  m = s.match(/^([^:\s]+):(\d{1,5})$/);
  if (!m) throw new HttpError(400, 'Upstream must be host:port (e.g. 127.0.0.1:3000)');
  const host = m[1].toLowerCase();
  if (host !== 'localhost' && !IPV4_RE.test(host) && !new RegExp(`^(?:${LABEL}\\.)*${LABEL}$`).test(host)) throw new HttpError(400, 'Invalid upstream host');
  return `${host}:${validPort(m[2], 'upstream port')}`;
}
export function validBodySize(v) {
  const s = String(v ?? '').trim() || '10m';
  if (!/^\d{1,6}[kKmMgG]?$/.test(s)) throw new HttpError(400, 'Invalid client_max_body_size (e.g. 10m, 512k, 1g, 0)');
  return s.toLowerCase();
}
export function validWebRoot(v) {
  const s = String(v ?? '').trim();
  if (!/^\/[A-Za-z0-9._\/-]{0,254}$/.test(s) || s.split('/').some((seg) => seg === '..' || seg === '.') || s === '/') {
    throw new HttpError(400, 'Invalid root path (absolute; letters, digits, "._-/"; no "..")');
  }
  return s.replace(/\/+/g, '/').replace(/(.)\/$/, '$1');
}
export function validIndex(v) {
  const parts = String(v ?? '').trim().split(/\s+/).filter(Boolean);
  if (!parts.length) return ['index.html', 'index.htm'];
  if (parts.length > 5 || parts.some((x) => !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(x))) throw new HttpError(400, 'Invalid index file list');
  return parts;
}
export function validEmail(v) {
  const s = String(v ?? '').trim();
  if (s.length > 254 || !/^[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/.test(s)) {
    throw new HttpError(400, 'Invalid e-mail address');
  }
  return s;
}

// ---------- config templates ----------
/** Validate wizard input and normalise it. Throws 400 on anything suspicious. */
export function normalizeSiteInput(b = {}) {
  const template = b.template === 'static' ? 'static' : b.template === 'proxy' ? 'proxy' : null;
  if (!template) throw new HttpError(400, 'template must be "proxy" or "static"');
  const serverNames = validDomainList(b.serverName);
  const listen = validPort(b.listen ?? 80, 'listen port');
  const ipv6 = b.ipv6 === undefined ? true : !!b.ipv6;
  const name = validSiteName(String(b.name || '').trim() || (serverNames[0] === '_' ? 'default-site' : serverNames[0].replace(/^\*\./, 'wildcard.')));
  const out = { template, name, serverNames, listen, ipv6 };
  if (template === 'proxy') {
    out.upstream = validUpstream(b.upstream);
    out.upstreamScheme = b.upstreamScheme === 'https' ? 'https' : 'http';
    out.websocket = !!b.websocket;
    out.maxBodySize = validBodySize(b.maxBodySize);
  } else {
    out.root = validWebRoot(b.root);
    out.index = validIndex(b.index);
    out.spa = !!b.spa;
  }
  return out;
}

export function renderSite(s, { logDir = null } = {}) {
  const L = [];
  L.push(`# Managed by ServerPanel (template: ${s.template === 'proxy' ? 'reverse proxy' : 'static site'}) — created ${new Date().toISOString()}`);
  L.push('server {');
  L.push(`    listen ${s.listen};`);
  if (s.ipv6) L.push(`    listen [::]:${s.listen};`);
  L.push(`    server_name ${s.serverNames.join(' ')};`);
  L.push('');
  if (logDir) {
    L.push(`    access_log ${logDir}/${s.name}.access.log;`);
    L.push(`    error_log ${logDir}/${s.name}.error.log;`);
    L.push('');
  }
  if (s.template === 'proxy') {
    L.push(`    client_max_body_size ${s.maxBodySize};`);
    L.push('');
    L.push('    location / {');
    L.push(`        proxy_pass ${s.upstreamScheme}://${s.upstream};`);
    L.push('        proxy_http_version 1.1;');
    L.push('        proxy_set_header Host $host;');
    L.push('        proxy_set_header X-Real-IP $remote_addr;');
    L.push('        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;');
    L.push('        proxy_set_header X-Forwarded-Proto $scheme;');
    if (s.websocket) {
      L.push('        # WebSocket support');
      L.push('        proxy_set_header Upgrade $http_upgrade;');
      L.push('        proxy_set_header Connection "upgrade";');
      L.push('        proxy_read_timeout 3600s;');
      L.push('        proxy_send_timeout 3600s;');
    } else {
      L.push('        proxy_set_header Connection "";');
    }
    L.push('    }');
  } else {
    L.push(`    root ${s.root};`);
    L.push(`    index ${s.index.join(' ')};`);
    L.push('');
    L.push('    location / {');
    L.push(s.spa ? `        try_files $uri $uri/ /${s.index[0]};` : '        try_files $uri $uri/ =404;');
    L.push('    }');
  }
  L.push('}');
  return L.join('\n') + '\n';
}

// ---------- remote helpers ----------
const locks = new Map();
/** Serialise mutating nginx operations per server (so rollbacks never interleave). */
function withLock(serverId, fn) {
  const prev = locks.get(serverId) || Promise.resolve();
  const next = prev.catch(() => {}).then(fn);
  const tail = next.catch(() => {});
  locks.set(serverId, tail);
  tail.then(() => { if (locks.get(serverId) === tail) locks.delete(serverId); });
  return next;
}

const kv = (txt) => Object.fromEntries(txt.split('\n').map((l) => { const i = l.indexOf('='); return i > 0 ? [l.slice(0, i).trim(), l.slice(i + 1).trim()] : null; }).filter(Boolean));

/** Detect nginx + layout. Returns { available:false } when nginx is absent. No sudo. */
export async function nginxInfo(serverId) {
  const script = `${ENV}
NG=$(command -v nginx 2>/dev/null) || { echo NONGINX; exit 0; }
echo "bin=$NG"
echo "version=$("$NG" -v 2>&1 | head -n 1)"
V=$("$NG" -V 2>&1 | tr ' ' '\\n')
echo "confpath=$(printf '%s\\n' "$V" | sed -n 's/^--conf-path=//p' | head -n 1)"
echo "pidpath=$(printf '%s\\n' "$V" | sed -n 's/^--pid-path=//p' | head -n 1)"
if ${HAS_SYSTEMD}; then echo systemd=yes; echo "active=$(systemctl is-active nginx 2>/dev/null | head -n 1)"; echo "$(systemctl show -p LoadState nginx 2>/dev/null | head -n 1)"; else echo systemd=no; fi
if (pgrep -x nginx || pidof nginx) >/dev/null 2>&1; then echo running=yes; else echo running=no; fi
command -v certbot >/dev/null 2>&1 && echo certbot=yes || echo certbot=no
[ -x /etc/init.d/nginx ] && command -v service >/dev/null 2>&1 && echo initd=yes
[ -d /var/log/nginx ] && echo logdir=/var/log/nginx
exit 0`;
  const r = await run(serverId, script, { sudo: false, timeoutMs: 20000 });
  if (r.stdout.startsWith('NONGINX') || !r.stdout.includes('bin=')) return { available: false, message: NO_NGINX };
  const v = kv(r.stdout);
  let confPath = '/etc/nginx/nginx.conf';
  try { if (v.confpath) confPath = validPath(v.confpath); } catch {}
  const confDir = confPath.replace(/\/[^/]+$/, '') || '/etc/nginx';
  const lay = await run(serverId, `[ -d ${q(confDir + '/sites-available')} ] && [ -d ${q(confDir + '/sites-enabled')} ] && echo debian || echo confd`, { sudo: false });
  const layout = lay.stdout.trim() === 'debian' ? 'debian' : 'confd';
  return {
    available: true,
    bin: v.bin,
    version: (v.version || '').replace(/^nginx version:\s*/, ''),
    confPath, confDir, layout,
    sitesAvailable: layout === 'debian' ? `${confDir}/sites-available` : null,
    sitesEnabled: layout === 'debian' ? `${confDir}/sites-enabled` : null,
    confD: `${confDir}/conf.d`,
    systemd: v.systemd === 'yes',
    systemdUnit: v.LoadState === 'loaded',
    active: v.active || null,
    running: v.running === 'yes',
    initd: v.initd === 'yes',
    certbot: v.certbot === 'yes',
    logDir: v.logdir || null,
  };
}

async function requireNginx(serverId) {
  const info = await nginxInfo(serverId);
  if (!info.available) throw new HttpError(409, NO_NGINX);
  return info;
}

/** `nginx -t` (retried with sudo on permission errors). */
export async function nginxTest(serverId) {
  const r = await run(serverId, `${ENV} nginx -t 2>&1`, { sudo: true, timeoutMs: 30000 });
  return { ok: r.code === 0, output: (r.stdout + r.stderr).trim().slice(-4000) };
}

/** Start nginx as a daemon without keeping the SSH channel's stdio open. */
const START_DAEMON = 't=$(mktemp); nginx </dev/null >"$t" 2>&1; rc=$?; cat "$t"; rm -f "$t"; exit $rc';

/** Reload a running nginx (systemd or `nginx -s reload`). If stopped: start it when `start`, else skip. */
async function nginxReload(serverId, info, { start = false } = {}) {
  let cmd, how;
  if (info.systemdUnit && info.active === 'active') { cmd = 'systemctl reload nginx'; how = 'systemctl reload'; }
  else if (info.running) { cmd = 'nginx -s reload'; how = 'nginx -s reload'; }
  else if (!start) return { reloaded: false, how: 'not running — not reloaded' };
  else if (info.systemdUnit) { cmd = 'systemctl start nginx'; how = 'systemctl start'; }
  else { cmd = START_DAEMON; how = 'started (nginx)'; }
  await runOk(serverId, `${ENV} ${cmd}`, { sudo: true, timeoutMs: 60000 });
  return { reloaded: true, how };
}

async function nginxRestart(serverId, info) {
  let cmd, how;
  if (info.systemdUnit) { cmd = 'systemctl restart nginx'; how = 'systemctl restart'; }
  else if (info.initd) { cmd = 't=$(mktemp); service nginx restart </dev/null >"$t" 2>&1; rc=$?; cat "$t"; rm -f "$t"; exit $rc'; how = 'service nginx restart'; }
  else {
    cmd = `if (pgrep -x nginx || pidof nginx) >/dev/null 2>&1; then nginx -s quit || exit $?; i=0; while (pgrep -x nginx || pidof nginx) >/dev/null 2>&1 && [ $i -lt 50 ]; do sleep 0.2; i=$((i+1)); done; fi; ${START_DAEMON}`;
    how = 'nginx -s quit + start';
  }
  await runOk(serverId, `${ENV} ${cmd}`, { sudo: true, timeoutMs: 90000 });
  return { how };
}

/** Write a (root-owned) file: stage in /tmp via SFTP as the SSH user, then `cat > target` (sudo on EACCES). */
async function writeConf(serverId, p, content) {
  const sftp = await getSftp(serverId);
  const tmp = `/tmp/.serverpanel-${crypto.randomBytes(12).toString('hex')}`;
  try { await sftpCall(sftp, 'writeFile', tmp, Buffer.from(content, 'utf8'), { mode: 0o600, flag: 'wx' }); } catch (e) {
    throw new HttpError(502, `SFTP staging failed: ${String(e?.message || e).slice(0, 200)}`);
  }
  try {
    await runOk(serverId, `cat -- ${q(tmp)} > ${q(p)}`, { sudo: true });
  } finally {
    await run(serverId, `rm -f -- ${q(tmp)}`, { sudo: false }).catch(() => {});
  }
}

async function readConf(serverId, p) {
  const r = await run(serverId, `[ -f ${q(p)} ] || { echo NOFILE; exit 0; }; head -c ${MAX_CONF_BYTES + 1} -- ${q(p)}`, { sudo: 'auto' });
  if (r.code !== 0) throw new HttpError(502, (r.stderr || r.stdout || `exit ${r.code}`).trim().split('\n').slice(-3).join('\n').slice(0, 500));
  if (r.stdout === 'NOFILE\n') throw new HttpError(404, 'File not found');
  if (Buffer.byteLength(r.stdout) > MAX_CONF_BYTES) throw new HttpError(413, 'Config file too large to edit here');
  if (r.stdout.includes('\0')) throw new HttpError(415, 'Binary file');
  return r.stdout;
}

/** Backup location: next to the file, except for files living in sites-enabled (which nginx includes with `*`). */
function backupPathFor(info, p) {
  const ts = timestampSuffix();
  const base = p.slice(p.lastIndexOf('/') + 1);
  if (info.sitesEnabled && p.startsWith(info.sitesEnabled + '/')) return `${info.confDir}/serverpanel-backups/${base}.bak.${ts}`;
  return `${p}.bak.${ts}`;
}
async function backupConf(serverId, info, p) {
  const bak = backupPathFor(info, p);
  const dir = bak.slice(0, bak.lastIndexOf('/'));
  await runOk(serverId, `mkdir -p -- ${q(dir)} && cp -p -- ${q(p)} ${q(bak)}`, { sudo: true });
  return bak;
}
async function restoreConf(serverId, bak, p) {
  await runOk(serverId, `cat -- ${q(bak)} > ${q(p)}`, { sudo: true });
}

// ---------- sites ----------
function parseDirectives(lines) {
  const names = new Set(); const listens = new Set(); let ssl = false;
  for (let line of lines) {
    line = line.replace(/#.*$/, '').trim().replace(/;\s*$/, '');
    let m = line.match(/^server_name\s+(.+)$/);
    if (m) { m[1].split(/\s+/).filter(Boolean).forEach((n) => names.add(n)); continue; }
    m = line.match(/^listen\s+(\S+)(.*)$/);
    if (m) {
      const pm = m[1].match(/(?:^|:)(\d{1,5})$/);
      if (pm) listens.add(+pm[1]); else if (m[1].startsWith('unix:')) listens.add('unix');
      if (/\bssl\b/.test(m[2]) || /\bquic\b/.test(m[2])) ssl = true;
    }
  }
  return { serverNames: [...names], listen: [...listens], ssl };
}

export async function listSites(serverId, info) {
  let script;
  const avail = q(info.sitesAvailable || ''), en = q(info.sitesEnabled || ''), cd = q(info.confD);
  const emit = `[ -r "$f" ] || { echo "Permission denied: $f" >&2; err=13; continue; }; grep -hE '^[[:space:]]*(server_name|listen)[[:space:]]' -- "$f" 2>/dev/null`;
  if (info.layout === 'debian') {
    script = `err=0
cd -- ${avail} || exit 2
for f in *; do [ -f "$f" ] || continue; case "$f" in *.bak.[0-9]*) continue;; esac
  printf '@@F@@\\t%s\\tavail\\t%s\\n' "$f" "$(readlink -f -- "$f")"; ${emit}; done
cd -- ${en} || exit 2
for f in *; do { [ -e "$f" ] || [ -L "$f" ]; } || continue
  if [ -L "$f" ]; then printf '@@L@@\\t%s\\t%s\\n' "$f" "$(readlink -f -- "$f")"; else printf '@@F@@\\t%s\\tenabled-only\\t%s\\n' "$f" "$(readlink -f -- "$f")"; ${emit}; fi; done
exit $err`;
  } else {
    script = `err=0
cd -- ${cd} 2>/dev/null || exit 0
for f in *.conf *.conf.disabled; do [ -f "$f" ] || continue
  printf '@@F@@\\t%s\\tconfd\\t%s\\n' "$f" "$(readlink -f -- "$f")"; ${emit}; done
exit $err`;
  }
  const r = await run(serverId, script, { sudo: 'auto', timeoutMs: 30000 });
  if (r.code !== 0 && !r.stdout) throw new HttpError(502, (r.stderr || `exit ${r.code}`).trim().slice(0, 500));
  const files = []; const links = []; let cur = null;
  for (const line of r.stdout.split('\n')) {
    if (line.startsWith('@@F@@\t')) { const [, file, kind, real] = line.split('\t'); cur = { file, kind, real, lines: [] }; files.push(cur); }
    else if (line.startsWith('@@L@@\t')) { const [, link, target] = line.split('\t'); links.push({ link, target }); cur = null; }
    else if (cur && line.trim()) cur.lines.push(line);
  }
  const sites = files.map((f) => {
    let name = f.file, enabled, path, toggle = true;
    if (info.layout === 'debian') {
      path = `${f.kind === 'avail' ? info.sitesAvailable : info.sitesEnabled}/${f.file}`;
      enabled = f.kind === 'enabled-only' ? true : links.some((l) => l.target === f.real);
      if (f.kind === 'enabled-only') toggle = false;
    } else {
      path = `${info.confD}/${f.file}`;
      enabled = f.file.endsWith('.conf');
      name = f.file.replace(/\.conf(\.disabled)?$/, '');
    }
    const managed = SITE_RE.test(name) && !name.includes('..');
    return { name, file: f.file, path, enabled, kind: f.kind, toggle: toggle && managed, managed, ...parseDirectives(f.lines) };
  });
  const brokenLinks = info.layout === 'debian' ? links.filter((l) => !l.target || !files.some((f) => f.real === l.target)).map((l) => l.link) : [];
  return { sites, brokenLinks };
}

/** Resolve a site name to its file + state on the server. */
async function siteState(serverId, info, name) {
  validSiteName(name);
  if (info.layout === 'debian') {
    const a = `${info.sitesAvailable}/${name}`, e = `${info.sitesEnabled}/${name}`;
    const r = await run(serverId, `A=${q(a)}; E=${q(e)}; [ -f "$A" ] && echo AVAIL; [ -L "$E" ] && echo ELINK; [ -f "$E" ] && [ ! -L "$E" ] && echo EFILE
if [ -f "$A" ]; then RA=$(readlink -f -- "$A"); for l in ${q(info.sitesEnabled)}/*; do [ -L "$l" ] && [ "$(readlink -f -- "$l")" = "$RA" ] && printf 'LINK=%s\\n' "$l"; done; fi; exit 0`, { sudo: false });
    const out = r.stdout.split('\n');
    const linksTo = out.filter((l) => l.startsWith('LINK=')).map((l) => validPath(l.slice(5))).filter((l) => l.startsWith(info.sitesEnabled + '/'));
    if (out.includes('AVAIL')) return { name, path: a, exists: true, enabled: linksTo.length > 0, kind: 'avail', links: linksTo, enabledPath: e, nameTaken: out.includes('ELINK') || out.includes('EFILE') };
    if (out.includes('EFILE')) return { name, path: e, exists: true, enabled: true, kind: 'enabled-only', links: [] };
    return { name, path: a, exists: false, enabled: false, kind: 'avail', links: [], enabledPath: e, nameTaken: out.includes('ELINK') };
  }
  const on = `${info.confD}/${name}.conf`, off = `${on}.disabled`;
  const r = await run(serverId, `[ -f ${q(on)} ] && echo ON; [ -f ${q(off)} ] && echo OFF; [ -d ${q(info.confD)} ] && echo DIR; exit 0`, { sudo: false });
  const out = r.stdout.split('\n');
  if (out.includes('ON') && out.includes('OFF')) throw new HttpError(409, `Both ${name}.conf and ${name}.conf.disabled exist — resolve manually`);
  if (out.includes('ON')) return { name, path: on, exists: true, enabled: true, kind: 'confd', onPath: on, offPath: off };
  if (out.includes('OFF')) return { name, path: off, exists: true, enabled: false, kind: 'confd', onPath: on, offPath: off };
  return { name, path: on, exists: false, enabled: false, kind: 'confd', onPath: on, offPath: off, dirExists: out.includes('DIR') };
}

async function enableSite(serverId, info, st) {
  if (info.layout === 'debian') {
    if (st.nameTaken) throw new HttpError(409, `${st.enabledPath} already exists`);
    await runOk(serverId, `ln -s -- ${q(st.path)} ${q(st.enabledPath)}`, { sudo: true });
    return async () => { await runOk(serverId, `[ -L ${q(st.enabledPath)} ] && rm -f -- ${q(st.enabledPath)}; exit 0`, { sudo: true }); };
  }
  await runOk(serverId, `[ ! -e ${q(st.onPath)} ] && mv -- ${q(st.offPath)} ${q(st.onPath)}`, { sudo: true });
  return async () => { await runOk(serverId, `mv -- ${q(st.onPath)} ${q(st.offPath)}`, { sudo: true }); };
}
async function disableSite(serverId, info, st) {
  if (info.layout === 'debian') {
    if (st.kind === 'enabled-only') throw new HttpError(409, 'This site is a regular file in sites-enabled (no sites-available copy) — move it to sites-available first');
    const links = st.links.map((l) => ({ link: l }));
    for (const l of links) await runOk(serverId, `[ -L ${q(l.link)} ] && rm -f -- ${q(l.link)}`, { sudo: true });
    return async () => { for (const l of links) await runOk(serverId, `ln -s -- ${q(st.path)} ${q(l.link)}`, { sudo: true }); };
  }
  await runOk(serverId, `[ ! -e ${q(st.offPath)} ] && mv -- ${q(st.onPath)} ${q(st.offPath)}`, { sudo: true });
  return async () => { await runOk(serverId, `mv -- ${q(st.offPath)} ${q(st.onPath)}`, { sudo: true }); };
}

const testFailed = (out, extra = '') => new HttpError(422, `nginx -t failed — ${extra || 'change rolled back'}.\n${out}`.trim());

/** Run `fn` (which returns an undo function), then nginx -t; undo on failure; reload on success. */
async function applyWithTest(serverId, info, fn, { reload = true } = {}) {
  const undo = await fn();
  const t = await nginxTest(serverId);
  if (!t.ok) {
    let rb = 'change rolled back';
    try { await undo(); } catch (e) { rb = `ROLLBACK FAILED (${e.message}) — fix manually`; }
    throw testFailed(t.output, rb);
  }
  const r = reload ? await nginxReload(serverId, info) : { reloaded: false, how: 'reload skipped' };
  return { test: t, ...r };
}

// ---------- routes ----------
export function registerNginxRoutes(api, { log, audited }) {
  const base = '/servers/:id/nginx';

  api.get(`${base}/detect`, async (req, res) => {
    const s = requireServer(req.params.id);
    const r = await run(s.id, `${ENV} command -v nginx >/dev/null 2>&1 && echo Y`, { sudo: false, timeoutMs: 15000 });
    res.json({ available: r.stdout.includes('Y') });
  });

  api.get(base, async (req, res) => {
    const s = requireServer(req.params.id);
    const info = await nginxInfo(s.id);
    if (!info.available) return res.json(info);
    const test = await nginxTest(s.id);
    const lr = info.logDir ? await run(s.id, `find ${q(info.logDir)} -maxdepth 1 -type f -name '*.log' 2>/dev/null | sort | head -n 200`, { sudo: false }) : { stdout: '' };
    log(req, 'nginx.status', s, `nginx -t ${test.ok ? 'ok' : 'FAILED'}`, true);
    res.json({ ...info, test, logs: lr.stdout.split('\n').filter((l) => l.startsWith('/')) });
  });

  api.post(`${base}/test`, async (req, res) => {
    const s = requireServer(req.params.id);
    await requireNginx(s.id);
    const t = await nginxTest(s.id);
    log(req, 'nginx.test', s, t.ok ? 'ok' : t.output.split('\n').slice(-2).join(' ').slice(0, 300), t.ok);
    res.json(t);
  });

  for (const action of ['reload', 'restart']) {
    api.post(`${base}/${action}`, async (req, res) => {
      const s = requireServer(req.params.id);
      const r = await audited(req, `nginx.${action}`, s, null, () => withLock(s.id, async () => {
        const info = await requireNginx(s.id);
        const t = await nginxTest(s.id);
        if (!t.ok) throw new HttpError(422, `nginx -t failed — refusing to ${action}.\n${t.output}`);
        const out = action === 'reload' ? await nginxReload(s.id, info, { start: false }) : await nginxRestart(s.id, info);
        if (action === 'reload' && !out.reloaded) throw new HttpError(409, 'nginx is not running — use Restart to start it');
        return { test: t, ...out };
      }));
      res.json({ ok: true, ...r });
    });
  }

  api.get(`${base}/sites`, async (req, res) => {
    const s = requireServer(req.params.id);
    const info = await requireNginx(s.id);
    res.json({ layout: info.layout, ...(await listSites(s.id, info)) });
  });

  for (const action of ['enable', 'disable']) {
    api.post(`${base}/sites/:name/${action}`, async (req, res) => {
      const s = requireServer(req.params.id);
      const name = validSiteName(req.params.name);
      const r = await audited(req, `nginx.site_${action}`, s, name, () => withLock(s.id, async () => {
        const info = await requireNginx(s.id);
        const st = await siteState(s.id, info, name);
        if (!st.exists) throw new HttpError(404, 'Site not found');
        if (st.enabled === (action === 'enable')) throw new HttpError(409, `Site is already ${action}d`);
        return applyWithTest(s.id, info, () => (action === 'enable' ? enableSite(s.id, info, st) : disableSite(s.id, info, st)));
      }));
      res.json({ ok: true, ...r });
    });
  }

  /** name = site name, or "@main" for nginx.conf. */
  async function resolveFile(serverId, info, name) {
    if (name === '@main') return { name, path: info.confPath, exists: true, enabled: true, kind: 'main' };
    const st = await siteState(serverId, info, String(name ?? ''));
    if (!st.exists) throw new HttpError(404, 'Site not found');
    return st;
  }

  api.get(`${base}/file`, async (req, res) => {
    const s = requireServer(req.params.id);
    const info = await requireNginx(s.id);
    const st = await resolveFile(s.id, info, req.query.name);
    const content = await readConf(s.id, st.path);
    log(req, 'nginx.file_read', s, st.path);
    res.json({ name: st.name, path: st.path, enabled: st.enabled, kind: st.kind, content });
  });

  api.post(`${base}/file`, async (req, res) => {
    const s = requireServer(req.params.id);
    const content = req.body?.content;
    if (typeof content !== 'string') throw new HttpError(400, 'content must be a string');
    if (Buffer.byteLength(content) > MAX_CONF_BYTES) throw new HttpError(413, 'Content too large');
    if (content.includes('\0')) throw new HttpError(400, 'NUL byte not allowed');
    const reload = req.body?.reload !== false;
    const r = await audited(req, 'nginx.file_write', s, String(req.body?.name ?? '').slice(0, 120), () => withLock(s.id, async () => {
      const info = await requireNginx(s.id);
      const st = await resolveFile(s.id, info, req.body?.name);
      const before = await nginxTest(s.id);
      const backup = await backupConf(s.id, info, st.path);
      await writeConf(s.id, st.path, content);
      const t = await nginxTest(s.id);
      if (!t.ok) {
        let rb = `change rolled back from ${backup}`;
        try { await restoreConf(s.id, backup, st.path); } catch (e) { rb = `ROLLBACK FAILED (${e.message}) — backup is ${backup}`; }
        if (!before.ok) rb += ' (note: the config was already failing before this change)';
        throw testFailed(t.output, rb);
      }
      const rl = reload && st.enabled ? await nginxReload(s.id, info) : { reloaded: false, how: st.enabled ? 'reload skipped' : 'site disabled — not reloaded' };
      return { path: st.path, backup, test: t, ...rl };
    }));
    res.json({ ok: true, ...r });
  });

  api.post(`${base}/preview`, async (req, res) => {
    const s = requireServer(req.params.id);
    const input = normalizeSiteInput(req.body || {});
    const info = await requireNginx(s.id);
    const st = await siteState(s.id, info, input.name);
    res.json({ name: input.name, path: st.path, exists: st.exists || !!st.nameTaken, config: renderSite(input, { logDir: info.logDir }) });
  });

  api.post(`${base}/sites`, async (req, res) => {
    const s = requireServer(req.params.id);
    const input = normalizeSiteInput(req.body || {});
    const detail = `${input.name} (${input.template}: ${input.serverNames.join(' ')}:${input.listen}${input.upstream ? ` → ${input.upstream}` : ''})`;
    const r = await audited(req, 'nginx.site_create', s, detail, () => withLock(s.id, async () => {
      const info = await requireNginx(s.id);
      const st = await siteState(s.id, info, input.name);
      if (st.exists || st.nameTaken) throw new HttpError(409, `A site named "${input.name}" already exists`);
      if (info.layout === 'confd' && !st.dirExists) await runOk(s.id, `mkdir -p -- ${q(info.confD)}`, { sudo: true });
      const config = renderSite(input, { logDir: info.logDir });
      if (input.template === 'static') await runOk(s.id, `mkdir -p -- ${q(input.root)}`, { sudo: true });
      await writeConf(s.id, st.path, config);
      const removeFile = async () => runOk(s.id, `rm -f -- ${q(st.path)}`, { sudo: true });
      const out = await applyWithTest(s.id, info, async () => {
        if (info.layout === 'debian') {
          try { await runOk(s.id, `ln -s -- ${q(st.path)} ${q(st.enabledPath)}`, { sudo: true }); } catch (e) { await removeFile().catch(() => {}); throw e; }
          return async () => { await runOk(s.id, `rm -f -- ${q(st.enabledPath)}`, { sudo: true }); await removeFile(); };
        }
        return removeFile; // conf.d: *.conf is live as soon as it is written
      });
      return { name: input.name, path: st.path, config, ...out };
    }));
    res.status(201).json({ ok: true, ...r });
  });

  api.post(`${base}/sites/:name/delete`, async (req, res) => {
    const s = requireServer(req.params.id);
    const name = validSiteName(req.params.name);
    const r = await audited(req, 'nginx.site_delete', s, name, () => withLock(s.id, async () => {
      const info = await requireNginx(s.id);
      const st = await siteState(s.id, info, name);
      if (!st.exists) throw new HttpError(404, 'Site not found');
      const backup = await backupConf(s.id, info, st.path);
      const out = await applyWithTest(s.id, info, async () => {
        for (const l of st.links || []) await runOk(s.id, `[ -L ${q(l)} ] && rm -f -- ${q(l)}`, { sudo: true });
        await runOk(s.id, `rm -f -- ${q(st.path)}`, { sudo: true });
        return async () => {
          await runOk(s.id, `cp -p -- ${q(backup)} ${q(st.path)}`, { sudo: true });
          for (const l of st.links || []) await runOk(s.id, `ln -s -- ${q(st.path)} ${q(l)}`, { sudo: true });
        };
      }, { reload: st.enabled });
      return { backup, ...out };
    }));
    res.json({ ok: true, ...r });
  });

  api.post(`${base}/certbot`, async (req, res) => {
    const s = requireServer(req.params.id);
    const domains = validDomainList(req.body?.domains, { allowWildcard: false, allowCatchAll: false });
    const email = validEmail(req.body?.email);
    const site = req.body?.site ? validSiteName(String(req.body.site)) : null;
    const result = await withLock(s.id, async () => {
      const info = await requireNginx(s.id);
      if (!info.certbot) throw new HttpError(409, 'certbot is not installed on this server (e.g. apt install certbot python3-certbot-nginx)');
      const t = await nginxTest(s.id);
      if (!t.ok) throw new HttpError(422, `nginx -t failed — fix the config before requesting a certificate.\n${t.output}`);
      const cmd = ['certbot', '--nginx', ...domains.flatMap((d) => ['-d', q(d)]), '--non-interactive', '--agree-tos', '-m', q(email), '--redirect'].join(' ');
      const r = await run(s.id, `${ENV} ${cmd} 2>&1`, { sudo: true, timeoutMs: clampInt(process.env.CERTBOT_TIMEOUT_MS, 30000, 900000, 300000) });
      return { ok: r.code === 0, code: r.code, output: (r.stdout + r.stderr).trim().slice(-20000) || `(exit ${r.code})`, truncated: r.truncated };
    }).catch((e) => { log(req, 'nginx.certbot', s, `${site || ''} ${domains.join(' ')} → ${String(e.message).slice(0, 200)}`.trim(), false); throw e; });
    log(req, 'nginx.certbot', s, `${site || ''} ${domains.join(' ')} (exit ${result.code})`.trim(), result.ok);
    res.json(result);
  });
}
