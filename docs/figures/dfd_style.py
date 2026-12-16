"""Shared drawing helpers for the data flow diagrams in docs/figures.

The helpers keep the data flow notation (external entities, numbered
processes, data stores with an ID, trust boundaries) and draw it in the
editorial style of editorial_style.py: paper background, ink and grey with one
accent color for the main flow, 1px lines, no shadows, rounded elbows and a
serif title. Every figure keeps its own layout; the header adds HEADER pixels
at the top.

Each figure script builds an SVG with these helpers. Render it to PNG at 3x
with headless Chrome (W x H is the figure's size plus the header):
  chrome --headless --window-size=W,H --force-device-scale-factor=3 \\
         --screenshot=Figure.png figure.svg
"""
import re
from xml.sax.saxutils import escape

from editorial_style import ACCENT, CARD, INK, LINK, MONO, MUTED, PAPER, RULE, SANS, SERIF, SHADE

# Names kept from the earlier style, so the figure scripts need no changes
NAVY, BLUE, GREY, DARK = INK, MUTED, MUTED, INK
P_FILL, E_FILL, D_FILL = CARD, SHADE, CARD

HEADER = 80   # pixels added above each figure for the eyebrow and the title


def split_title(title):
    """'Name (Level 1 Data Flow Diagram of 3.0)' or 'Name: Level 1 Data Flow
    Diagram' -> (eyebrow, title)."""
    m = re.match(r"^(.*?)\s*\((Level \d[^)]*)\)\s*$", title) or re.match(r"^(.*?):\s*(Level \d.*)$", title)
    return (m.group(2), m.group(1)) if m else ("Data flow diagram", title)


def rounded(points, r=8):
    d = f"M{points[0][0]},{points[0][1]}"
    for i in range(1, len(points) - 1):
        (x0, y0), (x1, y1), (x2, y2) = points[i - 1], points[i], points[i + 1]
        rr = min(r, (abs(x1 - x0) + abs(y1 - y0)) / 2, (abs(x2 - x1) + abs(y2 - y1)) / 2)
        sx, sy = (x1 > x0) - (x1 < x0), (y1 > y0) - (y1 < y0)
        ex, ey = (x2 > x1) - (x2 < x1), (y2 > y1) - (y2 < y1)
        if (sx, sy) == (ex, ey) or rr == 0:
            d += f" L{x1},{y1}"
        else:
            d += f" L{x1 - sx * rr},{y1 - sy * rr} Q{x1},{y1} {x1 + ex * rr},{y1 + ey * rr}"
    return d + f" L{points[-1][0]},{points[-1][1]}"


class Figure:
    def __init__(self, w, h, title, desc=""):
        self.w, self.h, self.out, self.markers = w, h, [], {}
        self.top = []   # drawn last: boundary labels sit above the lines
        eyebrow, name = split_title(title)
        o = self.out
        o.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h + HEADER}" width="{w}" '
                 f'height="{h + HEADER}" font-family="{SANS}" role="img" aria-labelledby="fig-title fig-desc">')
        o.append(f'<title id="fig-title">{escape(name)}</title>')
        o.append(f'<desc id="fig-desc">{escape(desc or title)}</desc>')
        o.append("<!--defs-->")
        o.append(f'<rect width="{w}" height="{h + HEADER}" fill="{PAPER}"/>')
        o.append(f'<text x="40" y="44" font-family="{MONO}" font-size="11" font-weight="500" letter-spacing="1.5" '
                 f'fill="{MUTED}">{escape(eyebrow.upper())}</text>')
        o.append(f'<text x="40" y="84" font-family="{SERIF}" font-size="34" fill="{INK}">{escape(name)}</text>')
        o.append(f'<g transform="translate(0,{HEADER})">')

    def _marker(self, color):
        mid = "a" + color.lstrip("#")
        self.markers[mid] = color
        return mid

    def t(self, x, y, s, size=10.5, weight="normal", color=DARK, anchor="middle", italic=False):
        weight = "600" if weight == "bold" else weight
        for i, line in enumerate(s.split("\n")):
            self.out.append(f'<text x="{x}" y="{y + i * (size + 3.5)}" font-size="{size}" font-weight="{weight}" '
                            f'fill="{color}" text-anchor="{anchor}">{escape(line)}</text>')

    def _id(self, x, y, s):
        self.out.append(f'<text x="{x}" y="{y}" font-family="{MONO}" font-size="10.5" font-weight="500" '
                        f'fill="{MUTED}" text-anchor="middle">{escape(s)}</text>')

    def entity(self, x, y, w, h, title, sub=""):
        self.out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="2" fill="{E_FILL}" '
                        f'stroke="{MUTED}" stroke-width="1"/>')
        lines = sub.count("\n") + 1 if sub else 0
        top = y + h / 2 - (lines * 13) / 2 + (0 if sub else 5)
        self.t(x + w / 2, top + (4 if sub else 0), title, 13, "bold")
        if sub:
            self.t(x + w / 2, top + 20, sub, 9.5, color=MUTED)

    def process(self, x, y, w, h, num, title, sub=""):
        """A process box. With num, a numbered header band; without, a plain
        card with the title centered."""
        self.out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{P_FILL}" '
                        f'stroke="{INK}" stroke-width="1"/>')
        band = 22 if num else 0
        if num:
            self.out.append(f'<line x1="{x}" y1="{y + band}" x2="{x + w}" y2="{y + band}" stroke="{RULE}" stroke-width="1"/>')
            self._id(x + w / 2, y + 15, num)
        lines = sub.count("\n") + 1 if sub else 0
        block = 16 + lines * 13
        top = y + band + (h - band - block) / 2 + 13
        self.t(x + w / 2, top, title, 14, "bold")
        if sub:
            self.t(x + w / 2, top + 17, sub, 9.5, color=MUTED)

    def store(self, x, y, w, h, sid, title, sub=""):
        self.out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{D_FILL}" stroke="none"/>')
        self.out.append(f'<path d="M{x + w},{y} H{x} V{y + h} H{x + w}" fill="none" stroke="{INK}" stroke-width="1"/>')
        self.out.append(f'<line x1="{x + 34}" y1="{y}" x2="{x + 34}" y2="{y + h}" stroke="{RULE}" stroke-width="1"/>')
        self._id(x + 17, y + h / 2 + 4, sid)
        cx = x + 34 + (w - 34) / 2
        lines = sub.count("\n") + 1 if sub else 0
        top = y + h / 2 - (lines * 13) / 2 + (0 if sub else 5)
        self.t(cx, top + (2 if sub else 0), title, 12.5, "bold")
        if sub:
            self.t(cx, top + 17, sub, 9.5, color=MUTED)

    def flow(self, points, main=False, both=False, dashed=False, color=None):
        color = color or (ACCENT if main else INK)
        if color == NAVY and main:
            color = ACCENT
        width = 1.6 if main else 1
        mid = self._marker(color)
        extra = ' stroke-dasharray="5,4"' if dashed else ""
        start = f' marker-start="url(#{mid})"' if both else ""
        self.out.append(f'<path d="{rounded(points)}" fill="none" stroke="{color}" stroke-width="{width}"{extra}'
                        f' marker-end="url(#{mid})"{start}/>')

    def line(self, points, dashed=True, color=GREY, width=1):
        extra = ' stroke-dasharray="5,4"' if dashed else ""
        self.out.append(f'<path d="{rounded(points)}" fill="none" stroke="{color}" stroke-width="{width}"{extra}/>')

    def boundary(self, x, y, w, h, label, lx, ly, sub=""):
        self.out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="none" stroke="{RULE}" '
                        'stroke-width="1" stroke-dasharray="4,4"/>')
        text = label.upper()
        self.top.append(f'<rect x="{lx - 6}" y="{ly - 13}" width="{len(text) * 7.8 + 12:.0f}" height="18" fill="{PAPER}"/>')
        self.top.append(f'<text x="{lx}" y="{ly}" font-family="{MONO}" font-size="10.5" font-weight="500" '
                        f'letter-spacing="1.4" fill="{MUTED}">{escape(text)}</text>')
        if sub:
            self.t(lx, ly + 15, sub, 9.5, color=MUTED, anchor="start")

    def note(self, x, y, w, h, lines):
        self.out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="4" fill="none" stroke="{RULE}" '
                        'stroke-width="1"/>')
        for i, s in enumerate(lines):
            self.t(x + w / 2, y + 19 + i * 15, s, 9.5, color=MUTED)

    def legend(self, x, y, w=220, items=("entity", "process", "store", "main", "flow", "model"),
               main_label="Report flow", model_label="Model calls"):
        rows = len(items)
        self.out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{28 + rows * 18}" rx="4" fill="{CARD}" '
                        f'stroke="{RULE}" stroke-width="1"/>')
        self.out.append(f'<text x="{x + 12}" y="{y + 18}" font-family="{MONO}" font-size="10" font-weight="500" '
                        f'letter-spacing="1.4" fill="{MUTED}">LEGEND</text>')
        yy = y + 28
        for it in items:
            if it == "entity":
                self.out.append(f'<rect x="{x + 12}" y="{yy}" width="30" height="12" rx="1" fill="{E_FILL}" stroke="{MUTED}" stroke-width="1"/>')
                label = "External entity"
            elif it == "process":
                self.out.append(f'<rect x="{x + 12}" y="{yy}" width="30" height="12" rx="3" fill="{P_FILL}" stroke="{INK}" stroke-width="1"/>')
                label = "Process"
            elif it == "store":
                self.out.append(f'<path d="M{x + 42},{yy} H{x + 12} V{yy + 12} H{x + 42}" fill="none" stroke="{INK}" stroke-width="1"/>')
                label = "Data store"
            elif it == "main":
                self.flow([(x + 12, yy + 6), (x + 42, yy + 6)], main=True)
                label = main_label
            elif it == "flow":
                self.flow([(x + 12, yy + 6), (x + 42, yy + 6)])
                label = "Data flow"
            elif it == "model":
                self.line([(x + 12, yy + 6), (x + 42, yy + 6)])
                label = model_label
            elif it == "boundary":
                self.out.append(f'<rect x="{x + 12}" y="{yy}" width="30" height="12" rx="3" fill="none" stroke="{RULE}" '
                                'stroke-width="1" stroke-dasharray="4,4"/>')
                label = "Host or network"
            else:
                continue
            self.t(x + 50, yy + 10, label, 9.8, anchor="start")
            yy += 18

    def save(self, path):
        accent, ink = self._marker(ACCENT), self._marker(INK)
        defs = "<defs>" + "".join(
            f'<marker id="{mid}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="9" markerHeight="9" '
            f'markerUnits="userSpaceOnUse" orient="auto-start-reverse"><path d="M0,1 L10,5 L0,9 z" fill="{c}"/></marker>'
            for mid, c in self.markers.items()) + "</defs>"
        text = "\n".join([defs if s == "<!--defs-->" else s for s in self.out + self.top] + ["</g>", "</svg>"])
        # Raw markup in the figure scripts may still name the earlier markers
        text = re.sub(r"url\(#m-main(-s)?\)", f"url(#{accent})", text)
        text = re.sub(r"url\(#m-flow(-s)?\)", f"url(#{ink})", text)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
