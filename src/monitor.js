// Agentless metrics poller: reads /proc + df over the pooled SSH connection.
import { db, getSetting } from './db.js';
import { listServers, getServer } from './servers.js';
import { run } from './ssh.js';
import { decrypt } from './crypto.js';
import { POLL_INTERVAL_MS, METRICS_RETENTION_H } from './config.js';

const SEP = '@@SP@@';
const METRICS_CMD = [
  'head -n1 /proc/stat', 'cat /proc/meminfo', 'cat /proc/loadavg', 'df -P -k / 2>/dev/null | tail -n1',
  'cat /proc/uptime', 'cat /proc/net/dev', 'cat /proc/diskstats 2>/dev/null', 'nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo',
  'hostname', 'uname -sr',
].join(`; echo ${SEP}; `);

// serverId -> { status, last, prev, error, failCount, inFlight, info }
const state = new Map();

function st(id) {
  if (!state.has(id)) state.set(id, { status: 'unknown', last: null, prev: null, error: null, failCount: 0, inFlight: false });
  return state.get(id);
}

const WHOLE_DISK = /^(sd[a-z]+|vd[a-z]+|xvd[a-z]+|hd[a-z]+|nvme\d+n\d+|mmcblk\d+|md\d+)$/;

export function parseMetrics(out) {
  const p = out.split(SEP).map((s) => s.trim());
  if (p.length < 10) throw new Error('Unexpected metrics output (is this a Linux host with /proc?)');
  const cpuF = p[0].split(/\s+/).slice(1).map(Number);
  const idle = (cpuF[3] || 0) + (cpuF[4] || 0);
  const total = cpuF.slice(0, 8).reduce((a, b) => a + (b || 0), 0);
  const mi = {};
  for (const line of p[1].split('\n')) { const m = line.match(/^(\w+\(?\w*\)?):\s+(\d+)/); if (m) mi[m[1]] = +m[2]; }
  const memTotal = mi.MemTotal || 0;
  const memAvail = mi.MemAvailable ?? (mi.MemFree + (mi.Buffers || 0) + (mi.Cached || 0));
  const la = p[2].split(/\s+/).map(Number);
  const df = p[3].split(/\s+/);
  const diskTotal = +df[1] * 1024, diskUsed = +df[2] * 1024, diskAvail = +df[3] * 1024;
  const uptime = Math.floor(Number(p[4].split(/\s+/)[0]));
  let rxB = 0, txB = 0;
  for (const line of p[5].split('\n').slice(2)) {
    const [iface, rest] = line.split(':');
    if (!rest || iface.trim() === 'lo') continue;
    const f = rest.trim().split(/\s+/).map(Number);
    rxB += f[0] || 0; txB += f[8] || 0;
  }
  let rdS = 0, wrS = 0, any = false;
  const ds = p[6].split('\n').filter(Boolean).map((l) => l.trim().split(/\s+/));
  for (const f of ds) if (WHOLE_DISK.test(f[2])) { rdS += +f[5]; wrS += +f[9]; any = true; }
  if (!any) for (const f of ds) if (!/^(loop|ram|zram|dm-|sr)/.test(f[2]) && !/\d$/.test(f[2])) { rdS += +f[5]; wrS += +f[9]; }
  return {
    cpuIdle: idle, cpuTotal: total,
    memTotal: memTotal * 1024, memUsed: (memTotal - memAvail) * 1024,
    swapTotal: (mi.SwapTotal || 0) * 1024, swapUsed: ((mi.SwapTotal || 0) - (mi.SwapFree || 0)) * 1024,
    load: la.slice(0, 3), diskTotal, diskUsed, diskAvail,
    uptime, rxB, txB, rdB: rdS * 512, wrB: wrS * 512,
    cores: parseInt(p[7], 10) || 1, hostname: p[8], kernel: p[9],
  };
}

function derive(cur, prev, dt) {
  const r = {
    ts: cur.ts,
    cpu: null,
    mem: cur.memTotal ? +(100 * cur.memUsed / cur.memTotal).toFixed(1) : null,
    disk: cur.diskTotal ? +(100 * cur.diskUsed / (cur.diskUsed + cur.diskAvail)).toFixed(1) : null,
    load1: cur.load[0], load5: cur.load[1], load15: cur.load[2],
    rx: null, tx: null, rd: null, wr: null,
    memTotal: cur.memTotal, memUsed: cur.memUsed, swapTotal: cur.swapTotal, swapUsed: cur.swapUsed,
    diskTotal: cur.diskTotal, diskUsed: cur.diskUsed,
    uptime: cur.uptime, cores: cur.cores, hostname: cur.hostname, kernel: cur.kernel,
  };
  if (prev && dt > 0) {
    const dTot = cur.cpuTotal - prev.cpuTotal, dIdle = cur.cpuIdle - prev.cpuIdle;
    if (dTot > 0) r.cpu = +Math.max(0, Math.min(100, 100 * (1 - dIdle / dTot))).toFixed(1);
    const rate = (a, b) => (a >= b ? +((a - b) / dt).toFixed(0) : null); // bytes/s; null on counter reset
    r.rx = rate(cur.rxB, prev.rxB); r.tx = rate(cur.txB, prev.txB);
    r.rd = rate(cur.rdB, prev.rdB); r.wr = rate(cur.wrB, prev.wrB);
  }
  return r;
}

async function pollOne(server) {
  const s = st(server.id);
  if (s.inFlight) return;
  s.inFlight = true;
  try {
    const res = await run(server.id, METRICS_CMD, { sudo: false, timeoutMs: 15000 });
    const raw = parseMetrics(res.stdout);
    raw.ts = Date.now();
    const m = derive(raw, s.prev, s.prev ? (raw.ts - s.prev.ts) / 1000 : 0);
    s.prev = raw; s.last = m; s.status = 'online'; s.error = null; s.failCount = 0;
    if (m.cpu != null) {
      db.prepare('INSERT INTO metrics(server_id, ts, cpu, mem, disk, load1, rx, tx, rd, wr) VALUES(?,?,?,?,?,?,?,?,?,?)')
        .run(server.id, m.ts, m.cpu, m.mem, m.disk, m.load1, m.rx, m.tx, m.rd, m.wr);
    }
    evaluateAlerts(server, m, true);
  } catch (err) {
    s.failCount++;
    s.error = String(err.message || err).slice(0, 300);
    s.prev = null;
    // one transient failure doesn't flip to offline
    if (s.failCount >= 2 || s.status !== 'online') s.status = 'offline';
    if (s.status === 'offline') evaluateAlerts(server, null, false);
  } finally {
    s.inFlight = false;
  }
}

// ---- alerts ----
function activeAlert(serverId, kind) {
  return db.prepare('SELECT * FROM alerts WHERE server_id = ? AND kind = ? AND resolved_at IS NULL').get(serverId, kind);
}

function evaluateAlerts(server, m, online) {
  const t = server.thresholds;
  const checks = [
    ['offline', t.offline && !online, null, null, 'Server is unreachable over SSH'],
  ];
  if (online && m) {
    if (m.cpu != null) checks.push(['cpu', m.cpu >= t.cpu, m.cpu, t.cpu, `CPU ${m.cpu}% ≥ ${t.cpu}%`]);
    if (m.mem != null) checks.push(['mem', m.mem >= t.mem, m.mem, t.mem, `RAM ${m.mem}% ≥ ${t.mem}%`]);
    if (m.disk != null) checks.push(['disk', m.disk >= t.disk, m.disk, t.disk, `Disk ${m.disk}% ≥ ${t.disk}%`]);
  }
  for (const [kind, breached, value, threshold, message] of checks) {
    const active = activeAlert(server.id, kind);
    if (breached && !active) {
      db.prepare('INSERT INTO alerts(server_id, kind, value, threshold, message, started_at) VALUES(?,?,?,?,?,?)')
        .run(server.id, kind, value, threshold, message, Date.now());
      notify(`🔴 [ServerPanel] ${server.name}: ${message}`);
    } else if (!breached && active) {
      db.prepare('UPDATE alerts SET resolved_at = ? WHERE id = ?').run(Date.now(), active.id);
      notify(`🟢 [ServerPanel] ${server.name}: ${kind} alert resolved`);
    }
  }
}

export async function sendTelegram(text, { token, chatId } = {}) {
  token ??= (() => { const enc = getSetting('telegram_token'); try { return enc ? decrypt(enc, 'settings') : null; } catch { return null; } })();
  chatId ??= getSetting('telegram_chat_id');
  if (!token || !chatId) return { ok: false, error: 'Telegram not configured' };
  try {
    const r = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ chat_id: chatId, text, disable_web_page_preview: true }),
      signal: AbortSignal.timeout(10000),
    });
    const j = await r.json().catch(() => ({}));
    return j.ok ? { ok: true } : { ok: false, error: j.description || `HTTP ${r.status}` };
  } catch (e) {
    return { ok: false, error: String(e.message || e) };
  }
}

function notify(text) {
  if (getSetting('telegram_enabled') !== '1') return;
  sendTelegram(text).catch(() => {});
}

// ---- public API ----
export function getStatus(id) {
  const s = state.get(Number(id));
  const alerts = db.prepare('SELECT kind, message, started_at FROM alerts WHERE server_id = ? AND resolved_at IS NULL').all(Number(id));
  return { status: s?.status || 'unknown', error: s?.error || null, metrics: s?.status === 'online' ? s.last : (s?.last ? { ...s.last, stale: true } : null), alerts };
}

export function forget(id) { state.delete(Number(id)); }

export function pollNow(id) { const s = getServer(id); if (s) return pollOne(s); }

export function getHistory(id, sinceMs) {
  return db.prepare('SELECT ts, cpu, mem, disk, load1, rx, tx, rd, wr FROM metrics WHERE server_id = ? AND ts > ? ORDER BY ts')
    .all(Number(id), sinceMs);
}

export function startMonitor() {
  const tick = () => { for (const s of listServers()) pollOne(s); };
  tick();
  setInterval(tick, POLL_INTERVAL_MS).unref();
  const prune = () => db.prepare('DELETE FROM metrics WHERE ts < ?').run(Date.now() - METRICS_RETENTION_H * 3600e3);
  prune();
  setInterval(prune, 10 * 60e3).unref();
}
