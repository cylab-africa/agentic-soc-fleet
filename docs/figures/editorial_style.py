"""Shared drawing helpers for the figures in docs/figures, editorial style.

The style follows the rules of diagram-design by Cathryn Lavery (MIT license,
https://github.com/cathrynlavery/diagram-design): a paper background, ink
and muted greys with one accent color, 1px hairlines and no shadows, a 4px
grid, orthogonal arrows with rounded elbows, short uppercase monospace labels,
a serif title, and a <title> and <desc> in every SVG for screen readers. The
figures are still drawn by these scripts, so they redraw the same way every
time and diff cleanly in git.

No web fonts are loaded: each font list falls back to fonts every system has.

Each figure script builds an SVG with these helpers. Render it to PNG at 3x
with headless Chrome (W x H is the figure's size):
  chrome --headless --window-size=W,H --force-device-scale-factor=3 \\
         --screenshot=Figure.png figure.svg

"""
from xml.sax.saxutils import escape

PAPER, CARD, SHADE = "#F5F5F5", "#FFFFFF", "#EBEBEB"
INK, MUTED, RULE = "#2D3142", "#4F5D75", "#A7AEBB"
ACCENT, LINK = "#BF4520", "#2E5AA8"

SERIF = "'Instrument Serif', Georgia, 'Times New Roman', serif"
SANS = "Geist, 'Helvetica Neue', Helvetica, Arial, sans-serif"
MONO = "'Geist Mono', ui-monospace, 'SF Mono', Menlo, Consolas, monospace"

CSS = f"""
.eyebrow {{ font: 500 11px {MONO}; letter-spacing: .14em; fill: {MUTED}; }}
.title {{ font: 400 34px {SERIF}; fill: {INK}; }}
.lede {{ font: 400 14px {SANS}; fill: {MUTED}; }}
.nt {{ font: 600 15px {SANS}; fill: {INK}; }}
.ns {{ font: 400 12px {SANS}; fill: {MUTED}; }}
.tag {{ font: 500 9.5px {MONO}; letter-spacing: .1em; fill: {MUTED}; }}
.lbl {{ font: 500 10px {MONO}; letter-spacing: .08em; fill: {INK}; }}
.blbl {{ font: 500 10.5px {MONO}; letter-spacing: .14em; fill: {MUTED}; }}
.foot {{ font: 400 12px {SANS}; fill: {MUTED}; }}
.num {{ font: 600 10px {MONO}; fill: {PAPER}; }}
.big {{ font: 400 30px {SERIF}; fill: {INK}; }}
"""

COLORS = {"ink": INK, "muted": MUTED, "accent": ACCENT, "link": LINK}
# Approximate advance per character, as a fraction of the font size
MONO_ADV, SANS_ADV = 0.62, 0.55


def mono_width(s, size=10, spacing=0.08):
    return len(s) * size * (MONO_ADV + spacing)


class Figure:
    def __init__(self, w, h, eyebrow, title, lede, desc):
        """eyebrow: a short uppercase kicker; title: the serif headline; lede:
        one sentence under it; desc: the long description for screen readers
        (the same text as the alt text in the docs)."""
        self.w, self.h, self.out = w, h, []
        o = self.out
        o.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
                 'role="img" aria-labelledby="fig-title fig-desc">')
        o.append(f'<title id="fig-title">{escape(title)}</title>')
        o.append(f'<desc id="fig-desc">{escape(desc)}</desc>')
        o.append(f"<style>{CSS}</style>")
        o.append("<defs>" + "".join(
            f'<marker id="a-{n}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="9" markerHeight="9" '
            f'markerUnits="userSpaceOnUse" orient="auto-start-reverse"><path d="M0,1 L10,5 L0,9 z" fill="{c}"/></marker>'
            for n, c in COLORS.items()) + "</defs>")
        o.append(f'<rect width="{w}" height="{h}" fill="{PAPER}"/>')
        self.text(48, 52, eyebrow.upper(), "eyebrow", anchor="start")
        self.text(48, 92, title, "title", anchor="start")
        if lede:
            self.text(48, 120, lede, "lede", anchor="start")

    # ------------------------------------------------------------------ text
    def text(self, x, y, s, cls, anchor="middle", fill=None, lh=None):
        lh = lh or {"ns": 16, "foot": 17, "nt": 19, "lbl": 14, "tag": 13}.get(cls, 18)
        style = f' style="fill:{fill}"' if fill else ""
        for i, line in enumerate(s.split("\n")):
            self.out.append(f'<text x="{x}" y="{y + i * lh}" class="{cls}" text-anchor="{anchor}"{style}>'
                            f"{escape(line)}</text>")

    def label(self, x, y, s, color="ink", anchor="middle", bg=PAPER):
        """A short uppercase monospace label on a paper chip, centered on
        (x, y) by default, so it can sit on top of a line."""
        s = s.upper()
        w = mono_width(s) + 10
        x0 = x - w / 2 if anchor == "middle" else (x - 5 if anchor == "start" else x - w + 5)
        self.out.append(f'<rect x="{x0:.1f}" y="{y - 9}" width="{w:.1f}" height="16" fill="{bg}"/>')
        self.text(x, y + 3.5, s, "lbl", anchor=anchor, fill=COLORS[color])

    def num(self, x, y, n, color="ink"):
        self.out.append(f'<circle cx="{x}" cy="{y}" r="10" fill="{COLORS[color]}"/>')
        self.text(x, y + 3.5, str(n), "num")

    # ------------------------------------------------------------------ shapes
    def box(self, x, y, w, h, title, sub="", kind="process", accent=False, tag=""):
        """kind: process (white card), external (shaded, square corners),
        decision (pill), store (open-ended, Yourdon style)."""
        stroke = ACCENT if accent else (MUTED if kind == "external" else INK)
        if kind == "store":
            self.out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{CARD}"/>')
            self.out.append(f'<path d="M{x},{y} H{x + w} M{x},{y + h} H{x + w}" stroke="{stroke}" stroke-width="1"/>')
        else:
            fill = SHADE if kind == "external" else CARD
            rx = h / 2 if kind == "decision" else (2 if kind == "external" else 6)
            self.out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" '
                            f'stroke="{stroke}" stroke-width="1"/>')
        lines = sub.count("\n") + 1 if sub else 0
        block = (13 if tag else 0) + 15 + (lines * 16 + 4 if sub else 0)
        top = y + (h - block) / 2
        cx = x + w / 2
        if tag:
            self.text(cx, top + 9, tag.upper(), "tag", fill=ACCENT if accent else None)
            top += 13
        self.text(cx, top + 13, title, "nt")
        if sub:
            self.text(cx, top + 15 + 4 + 13, sub, "ns")

    def boundary(self, x, y, w, h, label):
        self.out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="none" stroke="{RULE}" '
                        'stroke-width="1" stroke-dasharray="4,4"/>')
        self.text(x + 16, y + 24, label.upper(), "blbl", anchor="start")

    def note(self, x, y, w, h, s):
        """A note on a lifeline or beside a box: a paper card with muted text."""
        self.out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="4" fill="{PAPER}" '
                        f'stroke="{RULE}" stroke-width="1"/>')
        lines = s.count("\n") + 1
        self.text(x + w / 2, y + (h - lines * 16) / 2 + 12, s, "ns")

    # ------------------------------------------------------------------ lines
    def arrow(self, pts, color="ink", width=1, dashed=False, both=False, head=True, r=8):
        """An orthogonal path through pts with rounded elbows of radius r."""
        d = f"M{pts[0][0]},{pts[0][1]}"
        for i in range(1, len(pts) - 1):
            (x0, y0), (x1, y1), (x2, y2) = pts[i - 1], pts[i], pts[i + 1]
            rr = min(r, abs(x1 - x0 + y1 - y0) / 2, abs(x2 - x1 + y2 - y1) / 2)
            sx = (x1 > x0) - (x1 < x0); sy = (y1 > y0) - (y1 < y0)
            ex = (x2 > x1) - (x2 < x1); ey = (y2 > y1) - (y2 < y1)
            d += f" L{x1 - sx * rr},{y1 - sy * rr} Q{x1},{y1} {x1 + ex * rr},{y1 + ey * rr}"
        d += f" L{pts[-1][0]},{pts[-1][1]}"
        c = COLORS[color]
        attrs = f' stroke-dasharray="5,4"' if dashed else ""
        if head:
            attrs += f' marker-end="url(#a-{color})"'
        if both:
            attrs += f' marker-start="url(#a-{color})"'
        self.out.append(f'<path d="{d}" fill="none" stroke="{c}" stroke-width="{width}"{attrs}/>')

    def line(self, pts, color="muted", dashed=True):
        self.arrow(pts, color=color, dashed=dashed, head=False)

    # ------------------------------------------------------------------ legend
    def legend(self, x, y, items):
        """A one-row key. items: (kind, text) with kind one of process,
        external, decision, store, boundary, or a line spec such as
        'line:ink', 'line:accent:2', 'dash:muted'."""
        for kind, s in items:
            if kind in ("process", "external", "decision"):
                fill = SHADE if kind == "external" else CARD
                stroke = MUTED if kind == "external" else INK
                rx = 6 if kind == "decision" else (1 if kind == "external" else 3)
                self.out.append(f'<rect x="{x}" y="{y - 6}" width="24" height="12" rx="{rx}" fill="{fill}" '
                                f'stroke="{stroke}" stroke-width="1"/>')
            elif kind == "store":
                self.out.append(f'<path d="M{x},{y - 6} H{x + 24} M{x},{y + 6} H{x + 24}" stroke="{INK}" stroke-width="1"/>')
            elif kind == "boundary":
                self.out.append(f'<rect x="{x}" y="{y - 6}" width="24" height="12" rx="3" fill="none" '
                                f'stroke="{RULE}" stroke-dasharray="4,4"/>')
            elif kind.startswith("accentbox"):
                self.out.append(f'<rect x="{x}" y="{y - 6}" width="24" height="12" rx="3" fill="{CARD}" '
                                f'stroke="{ACCENT}" stroke-width="1"/>')
            else:
                parts = kind.split(":")
                w = float(parts[2]) if len(parts) > 2 else 1
                self.arrow([(x, y), (x + 24, y)], color=parts[1], width=w, dashed=parts[0] == "dash")
            self.text(x + 32, y + 4, s, "ns", anchor="start")
            x += 32 + len(s) * 12 * 0.5 + 24

    def save(self, path):
        self.out.append("</svg>")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(self.out) + "\n")
