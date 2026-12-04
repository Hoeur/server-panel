"""Generate ServerPanel architecture/flow diagrams as standalone HTML (inline SVG).

Usage:  python3 -I docs/diagrams/src/diagrams.py <outdir>
Then:   docs/diagrams/src/render.sh   (headless Chromium -> PNG)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import Diagram, LINE, MUTED, FG, BG  # noqa: E402

W = 1080
RED = "#f87171"
AMBER = "#fbbf24"
GREEN = "#4ade80"
TEAL = "#2dd4bf"
VIOLET = "#c084fc"


def vstep(d, a, b, label=None, color=LINE, x=None, dash=None):
    x = a["cx"] if x is None else x
    d.arrow([(x, a["b"]), (x, b["y"] - 2)], color=color, dash=dash,
            label=label, lx=x + 16, ly=(a["b"] + b["y"]) / 2 + 7)


def hstep(d, a, b, label=None, color=RED, dash=None):
    y = (max(a["y"], b["y"]) + min(a["b"], b["b"])) / 2
    d.arrow([(a["r"], y), (b["x"] - 2, y)], color=color, dash=dash,
            label=label, lx=(a["r"] + b["x"]) / 2, ly=y - 14, lanchor="middle", lsize=18)


def row(d, y, specs, xs, w, gap_kind=None):
    """Draw boxes side by side with equal height. specs = [(title, lines, kind), ...]"""
    h = max(d.box_height(w, t, l)[0] for t, l, _ in specs)
    return [d.box(x, y, w, t, l, kind=k, h=h) for x, (t, l, k) in zip(xs, specs)]


def finish(d, bottom):
    d.H = int(bottom + 50)
    return d


# --------------------------------------------------------------------------- 1
def overview():
    d = Diagram(W, 0, "ServerPanel · System architecture",
                "Dashed boxes are trust boundaries. The panel holds root-level SSH access, "
                "so it listens on loopback only and is reached through a private tunnel.")
    d.zone(40, 190, 1000, 175, "① Your device", "#60a5fa")
    br = d.box(200, 225, 680, "Browser · single-page UI", ["public/app.js · xterm.js · Chart.js"], "input")

    zb_y = br["b"] + 130
    d.arrow([(540, 365), (540, zb_y - 2)], label="Tailscale  or  SSH tunnel (ssh -L 8088)\nHTTP + WebSocket · cookie sp_session",
            lx=562, ly=zb_y - 72, lcolor=FG)

    y = zb_y + 42
    ix = d.box(80, y, 920, "index.js · Express HTTP + WebSocket",
               ["security headers & CSP · static UI · /ws/terminal upgrade"], "process")
    y = ix["b"] + 26
    L, R, CW = 80, 560, 440
    grid = [
        [("api.js", ["REST /api/* · CSRF gate · input validation"], "process"),
         ("auth.js", ["scrypt · TOTP 2FA · sessions with idle timeout & revoke · IP + user lockout"], "security")],
        [("ssh.js", ["SSH pool · host-key pin · exec / sudo -S · SFTP · shells"], "process"),
         ("monitor.js", ["5 s metrics poller · thresholds · Telegram alerts"], "process")],
        [("servers.js", ["server records · credentials encrypted"], "process"),
         ("audit.js", ["append-only log: who, IP, server, action, result"], "process")],
        [("db.js", ["node:sqlite · WAL"], "storage"),
         ("crypto.js", ["AES-256-GCM · scrypt · master-key loader"], "security")],
    ]
    last = None
    for specs in grid:
        last = row(d, y, specs, [L, R], CW)
        y = last[0]["b"] + 20
    y += 40
    st = row(d, y, [
        ("data/panel.db", ["SQLite, mode 0600: servers, sessions, lockouts, metrics, alerts, audit"], "storage"),
        ("Master key file", ["~/.config/serverpanel/secret.key", "mode 0600 · kept apart from data/"], "security"),
    ], [L, R], CW)
    vstep(d, last[0], st[0], color=TEAL)
    vstep(d, last[1], st[1], color=VIOLET)
    zb_h = st[0]["b"] + 34 - zb_y
    d.zone(40, zb_y, 1000, zb_h, "② ServerPanel host · Express on 127.0.0.1:8088", "#818cf8")

    zc_y = zb_y + zb_h + 120
    d.arrow([(300, zb_y + zb_h), (300, zc_y - 2)], label="SSH :22\npinned host key", lx=318, ly=zc_y - 70, lcolor=FG)
    d.arrow([(860, zb_y + zb_h), (860, zc_y - 2)], color=AMBER, label="HTTPS\nBot API", lx=842, ly=zc_y - 70,
            lanchor="end", lcolor=FG)

    y = zc_y + 40
    srv = []
    for t, l in [("AWS EC2", ["Ubuntu · Amazon Linux"]), ("DigitalOcean", ["droplets"]), ("Any VPS / homelab", ["any Linux with sshd"])]:
        b = d.box(80, y, 520, t, l, "neutral", tsize=24)
        srv.append(b)
        y = b["b"] + 18
    d.text(80, y + 22, "No agent installed: reads /proc, df,", 20, MUTED)
    d.text(80, y + 48, "systemctl, ps, docker over SSH", 20, MUTED)
    zc_b = y + 72
    d.zone(40, zc_y, 600, zc_b - zc_y, "③ Managed Linux servers", "#94a3b8")
    tg = d.box(705, zc_y + 40, 310, "Telegram bot",
               ["Security: logins, lockouts, 2FA and password changes, new IP, sudo",
                "Servers: CPU, RAM, disk, offline"], "external", h=zc_b - zc_y - 70, ssize=20)
    d.zone(680, zc_y, 360, zc_b - zc_y, "④ Alerts out", AMBER)
    return finish(d, zc_b)


# --------------------------------------------------------------------------- 2
def login_auth():
    d = Diagram(W, 0, "Sign-in · 2FA · sessions · lockout",
                "Password first, then a one-time TOTP or recovery code. Failures and lockouts are stored in "
                "SQLite, so a restart does not reset them.")
    MX, MW, SX, SW = 90, 550, 710, 330
    y = 200
    s1 = d.box(MX, y, MW, "Sign in", ["POST /api/login · username + password"], "input", badge=1)
    s2 = d.box(MX, s1["b"] + 60, MW, "Locked out?", ["lockouts table in SQLite · per IP and per username"], "decision", badge=2)
    r2 = d.box(SX, s2["y"], SW, "429 · try later", ["Retry-After · Telegram alert on lockout"], "risk", h=s2["h"], ssize=20)
    hstep(d, s2, r2, "yes")
    vstep(d, s1, s2)
    s3 = d.box(MX, s2["b"] + 60, MW, "Check password", ["scrypt (N = 2^15) · constant-time compare"], "process", badge=3)
    r3 = d.box(SX, s3["y"], SW, "Failure counted", ["5 fails/15 min → lock, doubles on repeat (max 24 h) · audit"], "risk", h=s3["h"], ssize=20)
    hstep(d, s3, r3, "wrong")
    vstep(d, s2, s3, "no")
    s4 = d.box(MX, s3["b"] + 60, MW, "Pending 2FA token", ["short-lived, single-use · not a session yet"], "process", badge=4)
    vstep(d, s3, s4, "match")
    s5 = d.box(MX, s4["b"] + 60, MW, "Second step: 6-digit TOTP", ["POST /api/login/2fa · or a one-time recovery code · step token: 5 min, 5 tries, same IP"], "input", badge=5)
    r5 = d.box(SX, s5["y"], SW, "Wrong code", ["counts toward the same lockout"], "risk", h=s5["h"], ssize=20)
    hstep(d, s5, r5, "wrong")
    vstep(d, s4, s5)
    s6 = d.box(MX, s5["b"] + 60, MW, "Session created",
               ["random token → cookie sp_session (HttpOnly, SameSite=Strict) · DB stores only its SHA-256"], "storage", badge=6)
    vstep(d, s5, s6, "valid")
    # 2FA disabled bypass
    d.arrow([(MX, s4["cy"]), (58, s4["cy"]), (58, s6["cy"]), (MX - 2, s6["cy"])], color=MUTED, dash="8 7")
    my = (s4["cy"] + s6["cy"]) / 2
    d.front.append(f'<text x="44" y="{my}" font-family="DejaVu Sans" font-size="18" fill="{MUTED}" '
                   f'text-anchor="middle" transform="rotate(-90 44 {my})">if 2FA is off</text>')
    s7 = d.box(MX, s6["b"] + 60, MW, "Audit + Telegram", ["login.ok in audit log · alert on every sign-in and on a new IP"], "external", badge=7)
    vstep(d, s6, s7)

    y = s7["b"] + 70
    d.text(40, y, "Session lifecycle", 28, FG, bold=True)
    y += 26
    lc = row(d, y, [
        ("Each request", ["token re-checked: idle timeout + 12 h max age"], "process"),
        ("Idle too long", ["session ends → back to sign-in"], "neutral"),
        ("Settings → Sessions", ["list devices & IPs, revoke any; password or 2FA change revokes other sessions"], "security"),
    ], [40, 377, 714], 326)
    return finish(d, lc[0]["b"])


# --------------------------------------------------------------------------- 3
def request_flow():
    d = Diagram(W, 0, "One API action, end to end",
                "Example: restart nginx → POST /api/servers/3/services/nginx.service/restart. "
                "Each gate can stop the request (red).")
    MX, MW, SX, SW = 90, 550, 710, 330
    steps = [
        ("Browser fetch()", ["cookie sp_session · X-Requested-With: ServerPanel · JSON body"], "input", None),
        ("index.js", ["security headers + CSP · /api → api.js"], "process", None),
        ("CSRF gate", ["changes need the custom header and a JSON content type"], "security",
         ("403 / 415", ["missing header, or a form post"])),
        ("Session check · auth.js", ["SHA-256(token) lookup · idle timeout · 12 h max age"], "security",
         ("401", ["expired or revoked → sign-in"])),
        ("Validate + quote · util.js", ["validUnit, validPid, validPath … · every value wrapped by q()"], "security",
         ("400", ["bad unit, PID, path or signal"])),
        ("SSH pool · ssh.js", ["reuse the connection · host key must match the pin"], "process",
         ("502 · refused", ["HOST KEY MISMATCH"])),
        ("Run on the server", ["try as the SSH user; on permission error retry with sudo -S (password via stdin, never in argv)"], "process",
         None),
        ("audit.js", ["user · IP · server · action · ok / failed"], "storage", None),
        ("JSON response", ["UI refreshes the tab · errors are short, never stack traces"], "good", None),
    ]
    y = 205
    prev = None
    for i, (t, l, k, rej) in enumerate(steps, 1):
        b = d.box(MX, y, MW, t, l, k, badge=i, ssize=20)
        if prev:
            vstep(d, prev, b)
        if rej:
            r = d.box(SX, b["y"], SW, rej[0], rej[1], "risk", h=b["h"], ssize=20)
            hstep(d, b, r, "fail")
        if t == "Run on the server":
            r = d.box(SX, b["y"], SW, "Telegram", ["alert when a sudo action runs"], "external", h=b["h"], ssize=20)
            hstep(d, b, r, "sudo", color=AMBER)
        prev = b
        y = b["b"] + 48

    y += 30
    d.text(40, y, "File edit path", 28, FG, bold=True)
    d.text(260, y, "POST /api/servers/:id/files/write", 21, MUTED, mono=True)
    y += 28
    fe = row(d, y, [
        ("Validate", ["absolute path, no NUL or newline · size limit"], "security"),
        ("Back up first", ["cp -p file", "file.bak.<timestamp>", "(YYYYMMDDHHMMSS)"], "storage"),
        ("Write", ["SFTP, or stage in /tmp then sudo cat > file (keeps owner + mode) · audit file.write"], "process"),
    ], [40, 385, 730], 310)
    for a, b in zip(fe, fe[1:]):
        hstep(d, a, b, color=LINE)
    return finish(d, fe[0]["b"])


# --------------------------------------------------------------------------- 4
def monitoring():
    d = Diagram(W, 0, "Monitoring & alerts",
                "Agentless: one SSH command per server every 5 s. Metrics go to SQLite and the charts; "
                "threshold breaches become alert events and Telegram messages.")
    MX, MW = 50, 570
    AX, AW = 680, 360
    s = []
    specs = [
        ("Timer · every 5 s", ["POLL_INTERVAL_MS (min 2 s) · one poll in flight per server"], "neutral"),
        ("ssh.js · pooled connection", ["one batched command, no sudo, 15 s timeout"], "process"),
        ("Server reads", ["/proc/stat, meminfo, loadavg, uptime, net/dev, diskstats · df -P /"], "neutral"),
        ("parseMetrics + derive", ["deltas → CPU %, RAM %, disk %, network and disk I/O rates"], "process"),
        ("metrics table · SQLite", ["rows older than 24 h pruned every 10 min"], "storage"),
        ("Charts + cards in the UI", ["GET /api/servers/:id/metrics → Chart.js · dashboard"], "input"),
    ]
    y = 205
    for i, (t, l, k) in enumerate(specs, 1):
        b = d.box(MX, y, MW, t, l, k, badge=i)
        if s:
            vstep(d, s[-1], b)
        s.append(b)
        y = b["b"] + 50

    dec = d.box(AX, s[3]["y"], AW, "Over threshold?", ["CPU / RAM / disk ≥ limit (default 90 %) · offline after 2 failed polls"],
                "decision", ssize=20)
    hstep(d, s[3], dec, color=AMBER)
    # failed poll path
    d.arrow([(s[1]["r"], s[1]["cy"]), (AX + AW / 2, s[1]["cy"]), (AX + AW / 2, dec["y"] - 2)], color=RED, dash="9 7")
    d.text(s[1]["r"] + 20, s[1]["cy"] - 14, "SSH fails 2×", 19, RED)
    d.text(s[1]["r"] + 20, s[1]["cy"] + 30, "→ offline", 19, RED)
    al = d.box(AX, dec["b"] + 60, AW, "alerts table", ["start / resolve events · one open alert per kind"], "storage", ssize=20)
    vstep(d, dec, al, "change", color=AMBER)
    tg = d.box(AX, al["b"] + 60, AW, "Telegram", ["red: breached", "green: resolved"], "external", ssize=20)
    vstep(d, al, tg, color=AMBER)
    bd = d.box(AX, tg["b"] + 40, AW, "UI badges", ["dashboard + detail pages"], "good", ssize=20)
    rx = AX - 28
    d.arrow([(AX, al["cy"]), (rx, al["cy"]), (rx, bd["cy"]), (AX - 2, bd["cy"])], color=GREEN)
    bottom = max(s[-1]["b"], bd["b"])
    return finish(d, bottom)


# --------------------------------------------------------------------------- 5
def terminal():
    d = Diagram(W, 0, "Web terminal · /ws/terminal",
                "xterm.js in the browser talks to an ssh2 PTY shell through one WebSocket. "
                "Checks run before the upgrade is accepted.")
    cols = [145, 405, 665, 925]
    names = [("Browser", "xterm.js", "input"), ("index.js", "WebSocket", "process"),
             ("ssh.js", "ssh2 client", "process"), ("Server", "sshd + PTY", "neutral")]
    top = 200
    heads = [d.box(c - 110, top, 220, n, [s], k, tsize=24, ssize=20) for c, (n, s, k) in zip(cols, names)]
    hb = heads[0]["b"]
    y = hb + 70

    def msg(a, b, y, label, color=LINE, dash=None):
        x1, x2 = cols[a], cols[b]
        dx = -6 if x2 > x1 else 6
        d.arrow([(x1, y), (x2 + dx, y)], color=color, dash=dash)
        lines = label.split("\n")
        for i, l in enumerate(lines):
            d.text((x1 + x2) / 2, y - 12 - (len(lines) - 1 - i) * 25, l, 20, FG, anchor="middle")

    msg(0, 1, y + 25, "WS upgrade\n?server=id&cols&rows")
    y += 55
    chk = d.box(285, y, 750, "Checks before upgrade",
                ["path must be /ws/terminal", "Origin must equal Host → else 403", "valid session (idle + max age) → else 401",
                 "server must exist → else 404"], "security", align="left", ssize=20)
    y = chk["b"] + 60
    msg(1, 0, y, "101 Switching Protocols", color=GREEN, dash="8 6")
    y += 70
    msg(1, 2, y, "openShell(cols, rows)")
    y += 70
    msg(2, 3, y, "PTY shell channel")
    y += 30
    au = d.box(285, y, 490, "audit · terminal.open", [], "storage", tsize=22)
    y = au["b"] + 80
    msg(0, 3, y, "keystrokes  {t:'d', d}")
    y += 80
    msg(0, 3, y, "resize {t:'r'} → setWindow (clamped)")
    y += 80
    msg(3, 0, y, "output bytes (stdout + stderr)", color=TEAL, dash="8 6")
    y += 80
    msg(1, 0, y, "ping every 30 s", color=MUTED, dash="4 6")
    y += 80
    msg(0, 2, y, "close tab → stream.end()")
    y += 30
    au2 = d.box(285, y, 490, "audit · terminal.close", ["with session duration"], "storage", tsize=22, ssize=20)
    end = au2["b"] + 40
    for c in cols:
        d.arrow([(c, hb), (c, end)], color="#475569", dash="6 8", head=False, sw=2)
    return finish(d, end)


# --------------------------------------------------------------------------- 6
def add_server():
    d = Diagram(W, 0, "Adding a server",
                "Test first, then save. Secrets are encrypted before they reach the database, "
                "and the host key is pinned on the first real connection.")
    MX, MW, SX, SW = 90, 550, 710, 330
    specs = [
        ("+ Add server form", ["name · host · port · user · tags", "password OR private key (+ passphrase)", "optional sudo password"], "input", None),
        ("Test connection", ["POST /api/servers/test · input validated"], "process", None),
        ("SSH connect (10 s timeout)", ["shows hostname, kernel, SHA-256 host-key fingerprint, systemd / docker / sudo"], "process",
         ("Failed?", ["fix host, key or firewall and test again"])),
        ("Add server", ["POST /api/servers · audit server.create"], "input", None),
        ("Encrypt credentials", ["AES-256-GCM, random IV + AAD", "key: ~/.config/serverpanel/secret.key"], "security", None),
        ("Saved in data/panel.db", ["ciphertext only · the API returns just hasPassword / hasKey"], "storage", None),
        ("First pooled connection", ["pins the host-key fingerprint (trust on first use)"], "process",
         ("Key changes later?", ["connection refused (MITM guard) · reset the pin in Edit"])),
        ("Polling starts", ["pollNow(), then every 5 s · card turns green"], "good", None),
    ]
    y = 205
    prev = None
    for i, (t, l, k, side) in enumerate(specs, 1):
        b = d.box(MX, y, MW, t, l, k, badge=i)
        if prev:
            vstep(d, prev, b)
        if side:
            r = d.box(SX, b["y"], SW, side[0], side[1], "risk", h=b["h"], ssize=20)
            hstep(d, b, r)
        prev = b
        y = b["b"] + 50
    return finish(d, prev["b"])


# --------------------------------------------------------------------------- 7
def security_layers():
    d = Diagram(W, 0, "Defense in depth",
                "From the outside in. An attacker has to get through every layer before reaching your servers.")
    layers = [
        ("Network", "input", ["listens on 127.0.0.1 only · reach it via Tailscale or an SSH tunnel · TLS proxy if exposed"]),
        ("Sign-in", "security", ["scrypt password · TOTP 2FA + one-time recovery codes · lockout per IP and per username, stored in SQLite"]),
        ("Session", "process", ["random token, only its SHA-256 stored · HttpOnly + SameSite=Strict · idle timeout + 12 h max · list / revoke · password or 2FA change revokes other sessions"]),
        ("Application", "process", ["CSRF header + JSON only · strict CSP, no framing, nosniff · WebSocket Origin check · validators + q() shell quoting · no stack traces"]),
        ("SSH", "neutral", ["host-key pinning (TOFU) · sudo password via stdin · file content over SFTP, not the shell"]),
        ("Data at rest", "storage", ["AES-256-GCM for SSH secrets and the Telegram token · key in ~/.config/serverpanel/secret.key (0600), apart from data/panel.db · .bak before every edit"]),
        ("Audit + alerts", "external", ["append-only audit log · Telegram on sign-in, lockout, 2FA and password changes, new IP, sudo actions, server alerts"]),
    ]
    y = 175
    first = None
    for i, (t, k, l) in enumerate(layers, 1):
        inset = (i - 1) * 8
        b = d.box(40 + inset + 44, y, 1000 - 2 * inset - 44, t, l, k, align="left", ssize=21, tsize=26)
        from lib import KINDS
        d.badge(40 + inset + 18, b["cy"] - 4, i, KINDS[k][1])
        first = first or b
        y = b["b"] + 22
    return finish(d, y - 22)


ALL = [
    ("01-overview", "ServerPanel · System architecture", overview),
    ("02-login-auth", "Sign-in, 2FA, sessions, lockout", login_auth),
    ("03-request-flow", "One API action end to end", request_flow),
    ("04-monitoring-alerts", "Monitoring and alerts", monitoring),
    ("05-terminal", "Web terminal", terminal),
    ("06-add-server", "Adding a server", add_server),
    ("07-security-layers", "Defense in depth", security_layers),
]

if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "."
    os.makedirs(out, exist_ok=True)
    for name, title, fn in ALL:
        dg = fn()
        with open(os.path.join(out, name + ".html"), "w") as f:
            f.write(dg.html(title))
        with open(os.path.join(out, name + ".svg"), "w") as f:
            f.write(dg.svg())
        print(f"{name} {dg.W} {dg.H}")
