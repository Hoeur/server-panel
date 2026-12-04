# ServerPanel

A small, self-hosted web UI for managing Linux servers **over plain SSH**, so you don't have to open raw SSH sessions by hand.
You don't install an agent on the servers. The panel connects over SSH and reads `/proc`, `df`, `systemctl`, `ps`, `docker` and so on.

![Dashboard](docs/screenshot-dashboard.png)

| Monitoring | Terminal |
|---|---|
| ![Monitoring](docs/screenshot-server-monitoring.png) | ![Terminal](docs/screenshot-server-terminal.png) |
| **Files / config editor** | **Mobile** |
| ![Files](docs/screenshot-server-files.png) | ![Mobile](docs/screenshot-mobile-dashboard.png) |

## Features (MVP)

- **Single admin login.** You set the password on first run in a setup screen. It is hashed with scrypt. Sessions use an HttpOnly cookie with `SameSite=Strict`. Every API and WebSocket route requires a session, and logins are rate-limited.
- **Servers.** Add, edit and delete servers: name, host, port, user, password **or** a pasted private key (with an optional passphrase), and tags. Credentials are encrypted at rest with **AES-256-GCM**. There is a "Test connection" button, and host keys are pinned on first use (TOFU) to block MITM.
- **Dashboard.** One card per server showing online/offline, CPU %, RAM %, disk %, load and uptime. It uses a persistent pooled SSH connection per server with automatic reconnect.
- **Server detail tabs:**
  - **Monitoring:** live CPU, RAM/disk, network and disk-I/O charts, polled every 5 s. History is kept in SQLite (24 h by default) and older rows are pruned.
  - **Terminal:** a full in-browser SSH shell using xterm.js over a WebSocket. Resizing works.
  - **Services:** lists systemd units with start/stop/restart/enable/disable and the unit's `journalctl` output. If systemd is absent you get a clear message instead.
  - **Processes:** top processes by CPU or memory, with kill (SIGTERM/SIGKILL) behind a confirm dialog.
  - **Files:** an SFTP browser. You can navigate, view and edit text files, and every save makes an automatic `<file>.bak.<YYYYMMDDHHMMSS>` backup first. Upload, download, new file/folder, and delete with confirmation are also there.
  - **Docker:** containers list, start/stop/restart and logs. This only appears when the server has a `docker` CLI.
  - **Logs:** tail any file under `/var/log`, or the journal (optionally filtered by unit), with a 3 s follow mode.
- **Per-server sudo (optional).** The sudo password is stored encrypted and sent over **stdin** with `sudo -S`, never in argv. Privileged actions first try without sudo and retry with sudo on a permission error. Root-owned files are read with `sudo head` and written by staging in `/tmp` and running `sudo cat > target`, which keeps the owner and mode.
- **Alerts.** Per-server CPU/RAM/disk % thresholds and an offline alert. They appear as badges on the dashboard and detail pages, and start/resolve events are stored. **Telegram** notifications are optional: set a bot token and chat ID in Settings. The token is stored encrypted.
- **Audit log.** Every action is recorded with who, IP, server, action, detail and ok/failed: logins, server CRUD, tests, terminal open/close, service/process/docker actions, and file read/write/upload/download/delete.

## Quick start

Requirements: **Node.js ≥ 22.13** (developed on Node 24, which includes `node:sqlite`). No native modules are compiled.

```bash
cd server-panel
npm install
npm start
# → ServerPanel listening on http://127.0.0.1:8088
```

First-run setup:

1. Open <http://127.0.0.1:8088>.
2. On the **First-run setup** screen, choose an admin username and a password (at least 10 characters).
3. Click **＋ Add server**, fill in host, port, user and either a password or a pasted private key, and click **⚡ Test connection**. The test shows the hostname, kernel, host-key fingerprint, and whether systemd, docker and sudo are available. Then click **Add server**.
4. The card turns green within about 5 s. Click it to open the monitoring, terminal, services and other tabs.

To reach the panel from another machine, keep it on localhost and use an SSH tunnel (`ssh -L 8088:127.0.0.1:8088 yourhost`), or put it behind an HTTPS reverse proxy (see below).

## Environment variables

| Var | Default | Meaning |
|---|---|---|
| `HOST` | `127.0.0.1` | Bind address. Keep it on loopback unless a TLS proxy is in front. |
| `PORT` | `8088` | HTTP port |
| `PANEL_SECRET` | *(unset)* | Master key for AES-256-GCM. Either 64 hex chars (used as-is) or any string (SHA-256 derived). If unset, a random key is generated into `data/secret.key` (mode 0600). |
| `DATA_DIR` | `./data` | SQLite DB + key file location |
| `POLL_INTERVAL_MS` | `5000` | Metrics poll interval (min. 2000) |
| `METRICS_RETENTION_HOURS` | `24` | How long metric history is kept |
| `SESSION_TTL_HOURS` | `12` | Login session lifetime |
| `COOKIE_SECURE` | `0` | Set to `1` when served over HTTPS (adds `Secure` to the cookie) |
| `TRUST_PROXY` | `0` | Set to `1` behind a reverse proxy on the same host, so login rate limiting sees the real client IP |

> ⚠️ **Back up `data/secret.key` (or your `PANEL_SECRET`).** Without it, the stored server credentials cannot be decrypted.

## Security notes

- **Bind and exposure.** By default the panel binds to `127.0.0.1`. The panel holds root-equivalent access to your servers, so treat it like an SSH bastion. Don't expose it to the internet without TLS plus extra protection (VPN, Tailscale, or a proxy with its own auth).
- **Secrets.** SSH passwords, keys, passphrases, sudo passwords and the Telegram token are encrypted with AES-256-GCM. The API only ever returns `hasPassword`/`hasKey` booleans, and secrets are never logged or written to the audit log. The DB and key file are created with mode `0600` and the data dir with `0700`.
- **Shell injection.** Every dynamic value in a remote command goes through a POSIX single-quote helper (`q()` in `src/util.js`) and a strict validator: unit names, PIDs (>1), signals (allowlist), absolute paths without NUL or newlines, container IDs, and line counts (clamped integers). File content goes over SFTP, never through the shell.
- **CSRF.** Cookies are `SameSite=Strict`. Mutating requests must carry `X-Requested-With: ServerPanel` and be `application/json` (or `application/octet-stream` for uploads), and form posts are rejected with 415. The terminal WebSocket checks that `Origin` matches `Host`, which prevents cross-site WebSocket hijacking.
- **Login.** Passwords are hashed with scrypt (N=2¹⁵). After 5 failed attempts an IP is locked out for 15 minutes. Changing the password revokes all sessions.
- **Host keys.** The first successful connection pins the SHA-256 host-key fingerprint, and later mismatches are refused. You can reset the pin explicitly in *Edit server*; it also resets automatically when the host or port changes.
- **Headers.** The panel sends a strict CSP (no inline scripts), `X-Frame-Options: DENY`, `nosniff` and `no-referrer`, and stack traces are never returned to clients.
- **Audit.** Both successful and failed actions are recorded. The audit log is append-only from the UI.

## Testing

`scripts/smoke-test.mjs` runs an end-to-end test against a running panel and any throwaway SSH host. It covers auth/CSRF, connection testing, metrics, terminal echo and resize, cross-origin WS rejection, SFTP list/read/write/backup/upload/download/delete, sudo read/write of root-owned files, services, processes and kill, docker, logs, alerts and the audit log.

```bash
# e.g. a disposable sshd container listening on 127.0.0.1:2222
ADMIN_PASS=... SSH_HOST=127.0.0.1 SSH_PORT=2222 SSH_USER=tester SSH_PASS=... \
  [SSH_KEY_FILE=~/.ssh/test_key] [SSH_SUDO_PASS=...] node scripts/smoke-test.mjs
```

## Project layout

```
src/index.js      HTTP server, security headers, static files, terminal WebSocket
src/api.js        REST API (auth, servers, metrics, services, processes, files, docker, logs, alerts, audit, settings)
src/ssh.js        SSH connection pool, host-key pinning, exec/sudo, SFTP, shells
src/monitor.js    agentless metrics poller, history, alert evaluation, Telegram
src/servers.js    server records + encrypted credentials
src/auth.js       admin account, sessions, login rate-limit
src/crypto.js     master key, AES-256-GCM, scrypt
src/util.js       shell quoting + validators
public/           vanilla JS SPA (xterm.js, Chart.js served from node_modules)
```

## Roadmap

- Live `tail -f` and `journalctl -f` streaming over WebSocket (it currently polls every 3 s)
- A CodeMirror editor with syntax highlighting and diff-before-save, plus a one-click restore from `.bak` files
- Recursive delete, rename/move, chmod/chown in the file browser, and a sudo-aware directory listing
- Process list fallback for BusyBox systems (parse `/proc` directly)
- Multiple users with roles (read-only operator vs admin), TOTP 2FA
- Server groups/tag filtering on the dashboard, bulk actions and commands across servers
- Package updates (apt/dnf) view, firewall (ufw/nftables) view, cron editor
- Jump host / bastion support and SSH agent forwarding
- Email/webhook notification channels, alert flapping protection, maintenance windows
- Per-mount disk usage, per-interface network graphs, longer-term downsampled history
- Terminal session recording (asciinema) for the audit log
- Packaging: a Dockerfile and a systemd unit for the panel itself

## License

MIT
