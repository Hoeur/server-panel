"""Tiny SVG diagram helper for ServerPanel docs (dark dashboard theme).

Text is measured with PIL using the same font the SVG asks for (DejaVu Sans),
so wrapping is exact and nothing overflows its box.
"""
from html import escape
from PIL import ImageFont

FONT = "DejaVu Sans"
FONT_FILES = {
    False: "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    True: "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
}
MONO_FILE = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
_fonts = {}

BG = "#0b1220"
FG = "#e5e7eb"
MUTED = "#9ca3af"
LINE = "#94a3b8"

# kind -> (fill, stroke, title colour)
KINDS = {
    "neutral": ("#1e293b", "#64748b", "#f1f5f9"),
    "input": ("#172554", "#60a5fa", "#bfdbfe"),
    "process": ("#1e1b4b", "#818cf8", "#c7d2fe"),
    "storage": ("#042f2e", "#2dd4bf", "#99f6e4"),
    "external": ("#3b1d06", "#fbbf24", "#fde68a"),
    "risk": ("#3f0d0d", "#f87171", "#fecaca"),
    "good": ("#052e16", "#4ade80", "#bbf7d0"),
    "decision": ("#2a1a00", "#f59e0b", "#fde68a"),
    "security": ("#2e1065", "#c084fc", "#e9d5ff"),
}


def font(size, bold=False, mono=False):
    key = (size, bold, mono)
    if key not in _fonts:
        _fonts[key] = ImageFont.truetype(MONO_FILE if mono else FONT_FILES[bold], size)
    return _fonts[key]


def tw(s, size, bold=False, mono=False):
    return font(size, bold, mono).getlength(s)


def wrap(s, size, maxw, bold=False):
    out = []
    for para in s.split("\n"):
        words = para.split(" ")
        cur = ""
        for w in words:
            t = (cur + " " + w).strip()
            if tw(t, size, bold) <= maxw or not cur:
                cur = t
            else:
                out.append(cur)
                cur = w
        out.append(cur)
    return out


class Diagram:
    def __init__(self, width, height, title, subtitle=None):
        self.W, self.H = width, height
        self.back = []   # zones, connectors
        self.front = []  # nodes, labels
        self.text(40, 66, title, 40, FG, bold=True)
        if subtitle:
            for i, line in enumerate(wrap(subtitle, 22, width - 80)):
                self.text(40, 104 + i * 30, line, 22, MUTED)

    # ---------- primitives ----------
    def text(self, x, y, s, size=22, color=FG, bold=False, anchor="start", mono=False, layer=None):
        fam = "DejaVu Sans Mono" if mono else FONT
        (layer if layer is not None else self.front).append(
            f'<text x="{x:.1f}" y="{y:.1f}" font-family="{fam}" font-size="{size}" '
            f'font-weight="{"700" if bold else "400"}" fill="{color}" text-anchor="{anchor}">{escape(s)}</text>')

    def rect(self, x, y, w, h, fill, stroke, rx=14, sw=2, dash=None, layer=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        (layer if layer is not None else self.front).append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')

    def zone(self, x, y, w, h, label, color="#64748b"):
        self.rect(x, y, w, h, "none", color, rx=20, sw=2.5, dash="12 8", layer=self.back)
        lw = tw(label, 21, True) + 24
        self.rect(x + 20, y - 16, lw, 32, BG, BG, rx=6, sw=0, layer=self.back)
        self.text(x + 32, y + 8, label, 21, color, bold=True, layer=self.back)

    def box_height(self, w, title, lines=(), tsize=26, ssize=21, pad=22):
        tl = wrap(title, tsize, w - 2 * pad, bold=True) if title else []
        sl = []
        for l in lines:
            sl += wrap(l, ssize, w - 2 * pad)
        h = 2 * pad + len(tl) * tsize * 1.25 + (8 if tl and sl else 0) + len(sl) * ssize * 1.35
        return h, tl, sl

    def box(self, x, y, w, title, lines=(), kind="neutral", h=None, tsize=26, ssize=21,
            align="center", badge=None, pad=22):
        fill, stroke, tcol = KINDS[kind]
        need, tl, sl = self.box_height(w, title, lines, tsize, ssize, pad)
        h = max(h or 0, need)
        self.rect(x, y, w, h, fill, stroke)
        content_h = need - 2 * pad
        cy = y + (h - content_h) / 2
        if align == "center":
            ax, anchor = x + w / 2, "middle"
        else:
            ax, anchor = x + pad, "start"
        yy = cy
        for t in tl:
            yy += tsize * 1.25
            self.text(ax, yy - tsize * 0.28, t, tsize, tcol, bold=True, anchor=anchor)
        if tl and sl:
            yy += 8
        for s in sl:
            yy += ssize * 1.35
            self.text(ax, yy - ssize * 0.3, s, ssize, FG, anchor=anchor)
        if badge is not None:
            self.badge(x - 4, y - 4, badge, stroke)
        return {"x": x, "y": y, "w": w, "h": h, "cx": x + w / 2, "cy": y + h / 2,
                "r": x + w, "b": y + h}

    def badge(self, x, y, n, color):
        self.front.append(f'<circle cx="{x + 4}" cy="{y + 4}" r="20" fill="{color}" stroke="{BG}" stroke-width="3"/>')
        self.text(x + 4, y + 12, str(n), 22, BG, bold=True, anchor="middle")

    def arrow(self, pts, color=LINE, dash=None, label=None, lx=None, ly=None, lcolor=None,
              lanchor="start", head=True, sw=3, lsize=20):
        d = "M " + " L ".join(f"{px:.1f} {py:.1f}" for px, py in pts)
        mid = _marker_id(color)
        extra = f' stroke-dasharray="{dash}"' if dash else ""
        mk = f' marker-end="url(#{mid})"' if head else ""
        self.back.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{sw}"'
                         f' stroke-linejoin="round"{extra}{mk}/>')
        if label:
            lines = label.split("\n")
            for i, l in enumerate(lines):
                wdt = tw(l, lsize)
                bx = lx if lanchor == "start" else lx - wdt / 2 if lanchor == "middle" else lx - wdt
                yy = ly + i * lsize * 1.3
                self.rect(bx - 6, yy - lsize + 1, wdt + 12, lsize * 1.3, BG, BG, rx=4, sw=0)
                self.text(lx, yy, l, lsize, lcolor or MUTED, anchor=lanchor)

    def svg(self):
        defs = "".join(
            f'<marker id="{_marker_id(c)}" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="5" '
            f'markerHeight="5" orient="auto-start-reverse"><path d="M0 0 L10 5 L0 10 z" fill="{c}"/></marker>'
            for c in _used_markers)
        return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.W}" height="{self.H}" '
                f'viewBox="0 0 {self.W} {self.H}"><defs>{defs}</defs>'
                f'<rect width="100%" height="100%" fill="{BG}"/>'
                + "\n".join(self.back) + "\n" + "\n".join(self.front) + "</svg>")

    def html(self, title):
        return f"""<!doctype html>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{escape(title)}</title>
<style>
  html, body {{ margin: 0; padding: 0; background: {BG}; }}
  svg {{ display: block; width: 100%; max-width: {self.W}px; height: auto; margin: 0 auto; }}
</style>
{self.svg()}
"""


_used_markers = []


def _marker_id(color):
    if color not in _used_markers:
        _used_markers.append(color)
    return "m" + color.strip("#")
