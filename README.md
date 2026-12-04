# ServerPanel

A small, self-hosted web UI for managing Linux servers **over plain SSH**, so you don't have to open raw SSH sessions by hand.
You don't install an agent on the servers. The panel connects over SSH and reads `/proc`, `df`, `systemctl`, `ps`, `docker` and so on.

![Dashboard](docs/screenshot-dashboard.png)

| Monitoring | Terminal |
|---|---|
| ![Monitoring](docs/screenshot-server-monitoring.png) | ![Terminal](docs/screenshot-server-terminal.png) |
| **Files / config editor** | **Mobile** |
| ![Files](docs/screenshot-server-files.png) | ![Mobile](docs/screenshot-mobile-dashboard.png) |
| **Nginx** | **Nginx: new site wizard** |
| ![Nginx](docs/screenshot-server-nginx.png) | ![Nginx wizard](docs/screenshot-server-nginx-wizard.png) |

## Features (MVP)

- **Single admin login.** You set the password on first run in a setup screen. It is hashed with scrypt. Sessions use an HttpOnly cookie with `SameSite=Strict`. Every API and WebSocket route requires a session.
- **TOTP two-factor auth (optional).** Turn it on in *Settings*: scan the QR code (or type in the secret), then confirm with a code. The panel generates 8 one-time recovery codes. Once 2FA is on, login takes two steps: password, then a code.
- **Persistent lockout.** Failed password **and** 2FA attempts are counted per IP and per username in SQLite, so a restart doesn't reset them.
- **Session management.** Sessions expire on an idle timeout as well as an absolute lifetime. *Settings → Active sessions* shows each session's IP, browser, sign-in time and last activity. You can revoke a single session or log out all other devices, and open terminals close immediately when their session ends.
- **Security alerts.** Logins, lockouts, 2FA changes, password changes, sessions from a new IP, and every action that used sudo are written to the audit log. If Telegram is enabled they are also sent there, with a toggle per category.
- **Servers.** Add, edit and delete servers: name, host, port, user, password **or** a pasted private key (with an optional passphrase), and tags. Credentials are encrypted at rest with **AES-256-GCM**. There is a "Test connection" button, and host keys are pinned on first use (TOFU) to block MITM.
- **Dashboard.** One card per server showing online/offline, CPU %, RAM %, disk %, load and uptime. It uses a persistent pooled SSH connection per server with automatic reconnect.
- **Server detail tabs:**
  - **Monitoring:** live CPU, RAM/disk, network and disk-I/O charts, polled every 5 s. History is kept in SQLite (24 h by default) and older rows are pruned.
  - **Terminal:** a full in-browser SSH shell using xterm.js over a WebSocket. Resizing works.
  - **Services:** lists systemd units with start/stop/restart/enable/disable and the unit's `journalctl` output. If systemd is absent you get a clear message instead.
  - **Processes:** top processes by CPU or memory, with kill (SIGTERM/SIGKILL) behind a confirm dialog.
  - **Files:** an SFTP browser. You can navigate, view and edit text files, and every save makes an automatic `<file>.bak.<YYYYMMDDHHMMSS>` backup first. Upload, download, new file/folder, and delete with confirmation are also there.
  - **Docker:** containers list, start/stop/restart and logs. This only appears when the server has a `docker` CLI.
  - **Nginx:** this tab only appears when the server has `nginx` (it is found in `/usr/sbin` even when that isn't on the SSH user's PATH).
    - **Status** shows the version, the service state (systemd, or "no systemd" with init.d / plain `nginx` fallbacks) and the live `nginx -t` result. Buttons: *Test config*, *Reload* and *Restart*. Reload and restart always run `nginx -t` first and refuse if it fails.
    - **Sites** detects the layout: Debian `sites-available` + `sites-enabled` symlinks, otherwise `conf.d/*.conf`. Each site shows enabled/disabled, `server_name`s and listen ports. Enabling or disabling a site (symlink, or `.conf` ↔ `.conf.disabled`) runs `nginx -t` and reloads; if the test fails, the change is rolled back.
    - **Edit** a site file or `nginx.conf` in the panel. Saving makes a `.bak.<YYYYMMDDHHMMSS>` backup, writes the file and runs `nginx -t`. If the test fails, the backup is restored automatically and the error output is shown. If it passes, nginx is reloaded (optional).
    - **New site wizard** with *Reverse proxy* (server_name, listen port, upstream `host:port`, http/https, WebSocket toggle, `client_max_body_size`) and *Static site* (server_name, root, index, SPA fallback) templates. Every input is validated strictly on the server (domain names, ports, paths; no `;`, braces, quotes, whitespace or newlines). You preview the generated config before creating it. Creating writes, enables, tests and reloads, and rolls everything back on failure.
    - **Delete** a site behind a confirm dialog. A backup is kept, and the delete is rolled back if `nginx -t` fails afterwards.
    - **Logs** tails `/var/log/nginx/*.log` (including per-site logs written by the templates) through the same endpoint as the Logs tab, with follow mode.
    - **SSL:** if `certbot` is installed, runs `certbot --nginx -d <domains> --non-interactive --agree-tos -m <email> --redirect` for the site's domains and shows its output. If certbot is missing, the tab says so.
    - Mutating actions are serialised per server, run through the usual sudo helpers (sudo password over stdin), shell-quote every argument and are audit-logged (`nginx.*`).
  - **Logs:** tail any file under `/var/log`, or the journal (optionally filtered by unit), with a 3 s follow mode.
- **Per-server sudo (optional).** The sudo password is stored encrypted and sent over **stdin** with `sudo -S`, never in argv. Privileged actions first try without sudo and retry with sudo on a permission error. Root-owned files are read with `sudo head` and written by staging in `/tmp` and running `sudo cat > target`, which keeps the owner and mode.
- **Alerts.** Per-server CPU/RAM/disk % thresholds and an offline alert. They appear as badges on the dashboard and detail pages, and start/resolve events are stored. **Telegram** notifications are optional: set a bot token and chat ID in Settings. The token is stored encrypted.
- **Audit log.** Every action is recorded with who, IP, server, action, detail and ok/failed: logins, server CRUD, tests, terminal open/close, service/process/docker/nginx actions, and file read/write/upload/download/delete.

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
| `PANEL_SECRET` | *(unset)* | Master key for AES-256-GCM. Either 64 hex chars (used as-is) or any string (SHA-256 derived). Takes precedence over the key file. |
| `PANEL_SECRET_FILE` | `~/.config/serverpanel/secret.key` | Key file location. If the file is missing, a random key is generated there (file 0600, directory 0700). |
| `DATA_DIR` | `./data` | SQLite DB location |
| `POLL_INTERVAL_MS` | `5000` | Metrics poll interval (min. 2000) |
| `METRICS_RETENTION_HOURS` | `24` | How long metric history is kept |
| `SESSION_TTL_HOURS` | `12` | Absolute login session lifetime |
| `SESSION_IDLE_MINUTES` | `30` | A session unused for this long is invalidated, and open terminals close with it. Fractions are allowed. |
| `LOGIN_MAX_FAILURES` | `5` | Failed attempts (password or 2FA) per IP / per username within the window before a lock |
| `LOGIN_WINDOW_MINUTES` | `15` | Failure counting window |
| `LOGIN_LOCK_MINUTES` | `15` | First lock duration. Each later lock doubles it, up to 24 h, and the level resets after a successful login. |
| `TELEGRAM_API_BASE` | `https://api.telegram.org` | Bot API base URL. Only for tests or a self-hosted Bot API server. |
| `COOKIE_SECURE` | `0` | Set to `1` when served over HTTPS (adds `Secure` to the cookie) |
| `TRUST_PROXY` | `0` | Set to `1` behind a reverse proxy on the same host, so login rate limiting sees the real client IP |

### Master key and backups

The encryption key is stored **outside** the data directory, at `~/.config/serverpanel/secret.key` (or `PANEL_SECRET_FILE` / `PANEL_SECRET`). That way a copy of `panel.db` (a backup, snapshot or stray rsync) is useless on its own.

> ⚠️ **Back up the key separately from `panel.db`**, for example in your password manager or offline media, not in the same backup set. Without the key, the stored SSH credentials, sudo passwords, Telegram token and TOTP secret cannot be decrypted. Anyone holding both the key and the DB can decrypt them.

- **Migration.** Older versions kept the key in `data/secret.key`. On first start, the panel copies that file to the new location, checks that it decrypts every encrypted record, and only then deletes the old file. If the check fails, nothing is changed.
- **Startup check.** At startup the panel tries to decrypt every encrypted record plus a key-check canary. If the key doesn't match, it **refuses to start** with a clear error and exit code 78, so you never run with a wrong key.

## Security notes

- **Bind and exposure.** By default the panel binds to `127.0.0.1`. The panel holds root-equivalent access to your servers, so treat it like an SSH bastion. Don't expose it to the internet without TLS plus extra protection (VPN, Tailscale, or a proxy with its own auth).
- **Secrets.** SSH passwords, keys, passphrases, sudo passwords and the Telegram token are encrypted with AES-256-GCM. The API only ever returns `hasPassword`/`hasKey` booleans, and secrets are never logged or written to the audit log. The DB and key file are created with mode `0600` and the data dir with `0700`.
- **Shell injection.** Every dynamic value in a remote command goes through a POSIX single-quote helper (`q()` in `src/util.js`) and a strict validator: unit names, PIDs (>1), signals (allowlist), absolute paths without NUL or newlines, container IDs, and line counts (clamped integers). File content goes over SFTP, never through the shell.
- **CSRF.** Cookies are `SameSite=Strict`. Mutating requests must carry `X-Requested-With: ServerPanel` and be `application/json` (or `application/octet-stream` for uploads), and form posts are rejected with 415. The terminal WebSocket checks that `Origin` matches `Host`, which prevents cross-site WebSocket hijacking.
- **Login.** Passwords are hashed with scrypt (N=2¹⁵), and unknown usernames cost the same scrypt time. Failed password and 2FA attempts are tracked **per IP and per username** in SQLite, so a restart doesn't reset them. By default 5 failures in 15 minutes lock the IP or username for 15 minutes, and repeat locks double that, up to 24 h. Changing the password, or enabling or disabling 2FA, revokes every *other* session. Re-authentication (2FA setup/disable, password change) is rate-limited the same way.
- **2FA.** TOTP follows RFC 6238 (SHA-1, 6 digits, 30 s) using `node:crypto` only. Codes are accepted with ±1 step of drift, and a used step is remembered and refused afterwards, so codes can't be replayed. The TOTP secret is AES-GCM encrypted, and recovery codes (80-bit) are stored only as SHA-256 hashes and work once each. After the password step the server issues a pending token that is valid for 5 minutes and 5 attempts, and bound to the client IP. Disabling 2FA or regenerating recovery codes requires the password plus a current code.
- **Sessions.** The panel stores a hashed token plus created / last-seen times, IP and user agent. It checks both the idle timeout and the absolute TTL on every request. Terminal WebSockets close immediately when their session is revoked, and a periodic check closes them when it expires.
- **Alerts.** Security events are sent asynchronously and best-effort: Telegram failures never block or fail the request. Messages never contain secrets. Sudo alerts are de-duplicated per server and action for 60 s, and "follow" polling of logs is not re-alerted.
- **Host keys.** The first successful connection pins the SHA-256 host-key fingerprint, and later mismatches are refused. You can reset the pin explicitly in *Edit server*; it also resets automatically when the host or port changes.
- **Headers.** The panel sends a strict CSP (no inline scripts), `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, a minimal `Permissions-Policy`, `Cross-Origin-Opener/Resource-Policy`, and HSTS when `COOKIE_SECURE=1`. Stack traces are never returned to clients.
- **Audit.** Both successful and failed actions are recorded. The audit log is append-only from the UI.

## Testing

`scripts/smoke-test.mjs` runs an end-to-end test against a running panel and any throwaway SSH host. It covers auth/CSRF, connection testing, metrics, terminal echo and resize, cross-origin WS rejection, SFTP list/read/write/backup/upload/download/delete, sudo read/write of root-owned files, services, processes and kill, docker, logs, alerts and the audit log.

```bash
# e.g. a disposable sshd container listening on 127.0.0.1:2222
ADMIN_PASS=... SSH_HOST=127.0.0.1 SSH_PORT=2222 SSH_USER=tester SSH_PASS=... \
  [SSH_KEY_FILE=~/.ssh/test_key] [SSH_SUDO_PASS=...] node scripts/smoke-test.mjs
```

`scripts/security-test.mjs` starts its own panel instances on a temporary `DATA_DIR`/`HOME`, with a mock Telegram API, so nothing reaches real Telegram. It covers:

- TOTP against the RFC 4226 and RFC 6238 vectors
- 2FA enable, then the 2-step login: wrong code, valid code, reused code, and a recovery code that works only once
- 2FA-step lockout and lockout persistence across a restart
- idle timeout for both the API and terminals
- revoking a session, which closes its API access and its open terminal; "log out all other devices"
- password change and 2FA disable revoking other sessions
- key migration from `data/` to `~/.config`, plus refusal to start with a wrong key
- security headers
- sudo alerts, the per-category toggles, and "no secrets in audit/alerts/logs"

`scripts/nginx-test.mjs` exercises the Nginx tab against a running panel and a **disposable** SSH host that has nginx (it changes that host's nginx config). It covers detection and status, the site list, enable/disable, valid edits, invalid edits with auto-rollback (site file and `nginx.conf`), reverse-proxy creation (and checks through the terminal that the site really proxies), static/SPA site creation, refusing reload/restart while `nginx -t` fails, restart, the log tail, certbot (or the "not installed" path), delete with backup, injection attempts in every wizard field, the certbot e-mail/domains and site names, and the audit entries.

```bash
ADMIN_PASS=... SSH_HOST=127.0.0.1 SSH_PORT=2222 SSH_USER=tester SSH_PASS=... SSH_SUDO_PASS=... [SERVER_ID=1] \
  node scripts/nginx-test.mjs
```

With `LIVE_DATA_DIR=./data` it also dry-runs the key migration on a snapshot **copy** of a live data dir.

```bash
SSH_HOST=127.0.0.1 SSH_PORT=2222 SSH_USER=tester SSH_PASS=... [SSH_SUDO_PASS=...] [LIVE_DATA_DIR=./data] \
  node scripts/security-test.mjs
```

## Project layout

```
src/index.js      HTTP server, security headers, static files, terminal WebSocket
src/api.js        REST API (auth, servers, metrics, services, processes, files, docker, nginx, logs, alerts, audit, settings)
src/ssh.js        SSH connection pool, host-key pinning, exec/sudo, SFTP, shells
src/monitor.js    agentless metrics poller, history, alert evaluation, Telegram
src/nginx.js      nginx tab: detection, sites, edit with nginx -t + rollback, templates, certbot
src/servers.js    server records + encrypted credentials
src/auth.js       admin account, sessions (idle/absolute), persistent lockout, 2-step login, TOTP + recovery codes
src/totp.js       RFC 4226/6238 HOTP/TOTP + base32 (node:crypto)
src/notify.js     Telegram sender + security alert fan-out (audit + Telegram, per-category toggles)
src/keycheck.js   verifies the master key decrypts all encrypted records before startup
src/context.js    per-request AsyncLocalStorage (flags sudo use for audit/alerts)
src/crypto.js     master key (load / migrate / generate), AES-256-GCM, scrypt
src/util.js       shell quoting + validators
public/           vanilla JS SPA (xterm.js, Chart.js served from node_modules)
```

## Roadmap

- Live `tail -f` and `journalctl -f` streaming over WebSocket (it currently polls every 3 s)
- A CodeMirror editor with syntax highlighting and diff-before-save, plus a one-click restore from `.bak` files
- Recursive delete, rename/move, chmod/chown in the file browser, and a sudo-aware directory listing
- Process list fallback for BusyBox systems (parse `/proc` directly)
- Multiple users with roles (read-only operator vs admin), WebAuthn/passkeys
- Server groups/tag filtering on the dashboard, bulk actions and commands across servers
- Package updates (apt/dnf) view, firewall (ufw/nftables) view, cron editor
- Jump host / bastion support and SSH agent forwarding
- Email/webhook notification channels, alert flapping protection, maintenance windows
- Per-mount disk usage, per-interface network graphs, longer-term downsampled history
- Terminal session recording (asciinema) for the audit log
- Packaging: a Dockerfile and a systemd unit for the panel itself

## License

MIT
