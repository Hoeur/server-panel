import http from 'node:http';
import path from 'node:path';
import express from 'express';
import { WebSocketServer } from 'ws';
import { ROOT, HOST, PORT, TRUST_PROXY, COOKIE_SECURE, SESSION_IDLE_MS } from './config.js';
import { initMasterKey, finishKeySetup, abortKeySetup } from './crypto.js';

// ---- master key: load / migrate, then verify it decrypts existing data before serving anything ----
let keyInfo;
try {
  keyInfo = initMasterKey();
  const { verifyMasterKey } = await import('./keycheck.js');
  const { total } = verifyMasterKey();
  const removed = finishKeySetup();
  if (keyInfo.source === 'migrated') console.log(`[key] Migrated master key to ${keyInfo.file}; verified ${total} encrypted record(s); removed ${removed}`);
  else if (removed) console.log(`[key] Removed leftover legacy key ${removed} (identical to ${keyInfo.file})`);
} catch (e) {
  abortKeySetup();
  console.error(`FATAL: ${e.message}`);
  process.exit(78); // EX_CONFIG
}
const keySource = keyInfo.source === 'env' ? 'PANEL_SECRET' : `${keyInfo.source}: ${keyInfo.file}`;

const { api } = await import('./api.js');
const auth = await import('./auth.js');
const { audit } = await import('./audit.js');
const { getServer } = await import('./servers.js');
const { openShell } = await import('./ssh.js');
const { startMonitor } = await import('./monitor.js');
const { HttpError } = await import('./util.js');

const app = express();
app.disable('x-powered-by');
if (TRUST_PROXY) app.set('trust proxy', 'loopback');

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()');
  if (COOKIE_SECURE) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
  if (req.path.startsWith('/api/')) res.setHeader('Cache-Control', 'no-store');
  next();
});

app.use('/api', api);

const nm = (p) => path.join(ROOT, 'node_modules', p);
app.use('/vendor/xterm', express.static(nm('@xterm/xterm')));
app.use('/vendor/xterm-fit', express.static(nm('@xterm/addon-fit/lib')));
app.use('/vendor/chart', express.static(nm('chart.js/dist')));
app.use(express.static(path.join(ROOT, 'public'), { index: 'index.html' }));

// Error handler — never leak stack traces.
app.use((err, req, res, _next) => {
  const status = err instanceof HttpError ? err.status : err.type === 'entity.too.large' ? 413 : err.status && err.status < 500 ? err.status : 500;
  if (status >= 500 && !(err instanceof HttpError)) console.error(`[error] ${req.method} ${req.path}:`, err.message);
  res.status(status).json({ error: status === 500 ? 'Internal error' : err.message });
});

const server = http.createServer(app);

// ---------- WebSocket terminal ----------
const wss = new WebSocketServer({ noServer: true, maxPayload: 1024 * 1024 });

server.on('upgrade', (req, socket, head) => {
  const reject = (code, msg) => { socket.write(`HTTP/1.1 ${code} ${msg}\r\nConnection: close\r\n\r\n`); socket.destroy(); };
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname !== '/ws/terminal') return reject(404, 'Not Found');
  // Cross-site WebSocket hijacking protection: Origin must match Host.
  const origin = req.headers.origin;
  if (!origin || new URL(origin).host !== req.headers.host) return reject(403, 'Forbidden');
  const sess = auth.sessionFromToken(auth.parseCookies(req.headers.cookie)[auth.COOKIE]);
  if (!sess) return reject(401, 'Unauthorized');
  const srv = getServer(url.searchParams.get('server'));
  if (!srv) return reject(404, 'Not Found');
  wss.handleUpgrade(req, socket, head, (ws) => handleTerminal(ws, req, sess, srv, url));
});

// Close terminals immediately when their session is revoked, and re-check validity periodically
// (absolute TTL + idle timeout). Terminal input counts as activity for the idle timeout.
const terminalsBySession = new Map(); // token_hash -> Set<ws>
const WS_CLOSE_SESSION = 4401;
function closeForSession(ws, why) {
  if (ws.readyState === 1 || ws.readyState === 0) {
    try { ws.send(`\r\n\x1b[33m[ServerPanel] ${why} — terminal closed.\x1b[0m\r\n`); } catch {}
    ws.close(WS_CLOSE_SESSION, why);
  }
}
auth.sessionEvents.on('revoked', (hashes, reason) => {
  const why = reason === 'expired' ? 'Session expired' : 'Session revoked';
  for (const h of hashes) for (const ws of terminalsBySession.get(h) || []) closeForSession(ws, why);
});
setInterval(() => {
  for (const [h, set] of terminalsBySession) {
    if (!auth.sessionByHash(h, { touch: false })) for (const ws of set) closeForSession(ws, 'Session expired');
  }
}, Math.max(500, Math.min(5000, SESSION_IDLE_MS / 4))).unref();

async function handleTerminal(ws, req, sess, srv, url) {
  const user = sess.username;
  const th = sess.token_hash;
  if (!terminalsBySession.has(th)) terminalsBySession.set(th, new Set());
  terminalsBySession.get(th).add(ws);
  ws.on('close', () => { const set = terminalsBySession.get(th); set?.delete(ws); if (set && !set.size) terminalsBySession.delete(th); });
  let lastTouch = 0;
  const cols = Math.min(500, Math.max(10, parseInt(url.searchParams.get('cols'), 10) || 80));
  const rows = Math.min(200, Math.max(5, parseInt(url.searchParams.get('rows'), 10) || 24));
  const ip = req.socket.remoteAddress;
  let stream;
  // Queue messages that arrive while the SSH shell channel is still opening.
  const pending = [];
  const onMessage = (msg, isBinary) => {
    const now = Date.now();
    if (now - lastTouch > 1000) {
      lastTouch = now;
      if (!auth.sessionByHash(th)) return closeForSession(ws, 'Session expired'); // also refreshes last_seen
    }
    if (!stream) return void pending.push([msg, isBinary]);
    if (isBinary) return stream.write(msg);
    let m;
    try { m = JSON.parse(msg.toString()); } catch { return; }
    if (m.t === 'd' && typeof m.d === 'string') stream.write(m.d);
    else if (m.t === 'r') {
      const c = Math.min(500, Math.max(10, m.c | 0)), r = Math.min(200, Math.max(5, m.r | 0));
      stream.setWindow(r, c, 0, 0);
    }
  };
  ws.on('message', onMessage);
  try {
    stream = await openShell(srv.id, { cols, rows });
  } catch (e) {
    audit({ user, ip, server: srv, action: 'terminal.open', detail: e.message, ok: false });
    ws.send(`\r\n\x1b[31m[ServerPanel] ${e.message}\x1b[0m\r\n`);
    return ws.close(1011, 'ssh failed');
  }
  audit({ user, ip, server: srv, action: 'terminal.open' });
  const opened = Date.now();
  stream.on('data', (d) => { if (ws.readyState === 1) ws.send(d); });
  stream.stderr?.on('data', (d) => { if (ws.readyState === 1) ws.send(d); });
  stream.on('close', () => { if (ws.readyState === 1) ws.close(1000, 'shell closed'); });
  for (const [msg, isBinary] of pending.splice(0)) onMessage(msg, isBinary);
  // end() only sends EOF, which a pty shell ignores — close() tears the channel down so the remote
  // shell gets SIGHUP and the pooled connection does not run into sshd's MaxSessions limit.
  const closeShell = () => { try { stream.end(); stream.close(); } catch {} };
  if (ws.readyState !== 1) { closeShell(); return; }
  ws.on('close', () => {
    closeShell();
    audit({ user, ip, server: srv, action: 'terminal.close', detail: `duration ${Math.round((Date.now() - opened) / 1000)}s` });
  });
  // Ping to keep proxies happy / detect dead clients.
  const ping = setInterval(() => { if (ws.readyState === 1) ws.ping(); }, 30000);
  ws.on('close', () => clearInterval(ping));
}

setInterval(() => auth.pruneSessions(), 3600e3).unref();

server.listen(PORT, HOST, () => {
  console.log(`ServerPanel listening on http://${HOST}:${PORT}  (master key: ${keySource})`);
  if (!auth.isSetupDone()) console.log('First run: open the URL above to create the admin account.');
  startMonitor();
});

for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => { console.log(`\n${sig} received, shutting down`); server.close(); process.exit(0); });
