# ServerPanel diagrams

Architecture and flow diagrams. They use a dark theme and are sized for phone screens (1080 px wide, rendered at 2x).
They are based on `src/*.js` and `public/app.js`. They also show the security hardening that is being added: TOTP 2FA, lockout persisted in SQLite, session idle timeout with list/revoke, the master key at `~/.config/serverpanel/secret.key`, and Telegram security alerts.

| # | Diagram | What it shows |
|---|---|---|
| 1 | [01-overview.png](01-overview.png) | System architecture: browser → Tailscale / SSH tunnel → Express + WebSocket (modules, SQLite, separate key file) → SSH :22 → servers, plus Telegram alerts. Trust boundaries are drawn dashed. |
| 2 | [02-login-auth.png](02-login-auth.png) | Sign-in flow: lockout check → scrypt password → pending token → TOTP or recovery code → session cookie → audit + Telegram. Ends with the session lifecycle (idle timeout, 12 h max, list/revoke). |
| 3 | [03-request-flow.png](03-request-flow.png) | One API action end to end: CSRF gate → session check → validation + `q()` quoting → SSH pool (host-key pin) → exec / `sudo -S` → audit → response. Also shows the file-edit path with the `.bak.<timestamp>` backup. |
| 4 | [04-monitoring-alerts.png](04-monitoring-alerts.png) | 5 s agentless poller (`/proc` + `df`) → metrics in SQLite (24 h prune) → charts. Thresholds and offline detection → alert events → Telegram and UI badges. |
| 5 | [05-terminal.png](05-terminal.png) | Sequence for xterm.js ↔ `/ws/terminal` ↔ ssh2 PTY: checks before upgrade (Origin, session, server), resize, output, ping, and audit on open/close. |
| 6 | [06-add-server.png](06-add-server.png) | Onboarding a server: form → test connection → save → AES-256-GCM encryption → `data/panel.db` → host-key pin on first connect → polling. |
| 7 | [07-security-layers.png](07-security-layers.png) | Defense in depth, from the outside in: network, sign-in, session, application, SSH, data at rest, audit + alerts. |

## Regenerating

The sources are in `src/`. `diagrams.py` builds standalone `*.html` / `*.svg` files (inline SVG with no external assets), and `render.sh` screenshots them to PNG with headless Chromium.

```bash
docs/diagrams/src/render.sh            # needs python3 + Pillow and a chrome-headless-shell
CHROME=/path/to/chrome docs/diagrams/src/render.sh
```

Text is measured with Pillow using DejaVu Sans, the same font as the SVG, so line wrapping matches the render.
