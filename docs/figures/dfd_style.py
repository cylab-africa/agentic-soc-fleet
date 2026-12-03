"""Shared drawing helpers for the data flow diagrams in docs/figures, in the
style of make_architecture_dfd.py and make_node_loop_dfd.py (same colors,
shapes, arrows and legend).

Each figure script builds an SVG with these helpers. Render it to PNG at 3x
with headless Chrome, for example (W x H is the figure's size):
  chrome --headless --window-size=W,H --force-device-scale-factor=3 \\
         --screenshot=Figure.png figure.svg
"""
from xml.sax.saxutils import escape

NAVY, BLUE, GREY, DARK = "#1F3864", "#2E75B6", "#595959", "#262626"
P_FILL, E_FILL, D_FILL = "#DEE8F4", "#E4E4E4", "#F2F2F2"


class Figure:
    def __init__(self, w, h, title):
        self.w, self.h, self.out = w, h, []
        o = self.out
        o.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
                 'font-family="Arial, Helvetica, sans-serif">')
        o.append('<defs>'
                 f'<marker id="m-main" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="5" markerHeight="5" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="{NAVY}"/></marker>'
                 f'<marker id="m-main-s" viewBox="0 0 10 10" refX="1" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{NAVY}"/></marker>'
                 f'<marker id="m-flow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,1 L10,5 L0,9 z" fill="{GREY}"/></marker>'
                 f'<marker id="m-flow-s" viewBox="0 0 10 10" refX="1" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,1 L10,5 L0,9 z" fill="{GREY}"/></marker>'
                 '</defs>')
        o.append(f'<rect width="{w}" height="{h}" fill="#FFFFFF"/>')
        self.t(w / 2, 30, title, 19, "bold", NAVY)

    def t(self, x, y, s, size=10.5, weight="normal", color=DARK, anchor="middle", italic=False):
        for i, line in enumerate(s.split("\n")):
            self.out.append(f'<text x="{x}" y="{y + i * (size + 3)}" font-size="{size}" font-weight="{weight}" '
                            f'fill="{color}" text-anchor="{anchor}"{" font-style=\"italic\"" if italic else ""}>'
                            f'{escape(line)}</text>')

    def entity(self, x, y, w, h, title, sub=""):
        self.out.append(f'<rect x="{x + 5}" y="{y + 5}" width="{w}" height="{h}" fill="#BFBFBF"/>')
        self.out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{E_FILL}" stroke="{GREY}" stroke-width="1.6"/>')
        lines = sub.count("\n") + 1 if sub else 0
        top = y + h / 2 - (lines * 12.5) / 2 + (0 if sub else 5)
        self.t(x + w / 2, top + (4 if sub else 0), title, 13, "bold")
        if sub:
            self.t(x + w / 2, top + 20, sub, 9.5, color=GREY)

    def process(self, x, y, w, h, num, title, sub=""):
        """A process box. With num, a numbered header band as in the other
        diagrams; without, the title sits higher in a plain rounded box."""
        self.out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="{P_FILL}" stroke="{NAVY}" stroke-width="2.2"/>')
        band = 22 if num else 0
        if num:
            self.out.append(f'<line x1="{x}" y1="{y + band}" x2="{x + w}" y2="{y + band}" stroke="{NAVY}" stroke-width="1.4"/>')
            self.t(x + w / 2, y + 16, num, 11.5, "bold", NAVY)
        lines = sub.count("\n") + 1 if sub else 0
        body = h - band
        block = 16 + lines * 12.5
        top = y + band + (body - block) / 2 + 13
        self.t(x + w / 2, top, title, 14, "bold")
        if sub:
            self.t(x + w / 2, top + 17, sub, 9.5, color=GREY)

    def store(self, x, y, w, h, sid, title, sub=""):
        self.out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{D_FILL}" stroke="none"/>')
        self.out.append(f'<path d="M{x + w},{y} H{x} V{y + h} H{x + w}" fill="none" stroke="{BLUE}" stroke-width="1.8"/>')
        self.out.append(f'<line x1="{x + 34}" y1="{y}" x2="{x + 34}" y2="{y + h}" stroke="{BLUE}" stroke-width="1.2"/>')
        self.t(x + 17, y + h / 2 + 4, sid, 11, "bold", BLUE)
        cx = x + 34 + (w - 34) / 2
        lines = sub.count("\n") + 1 if sub else 0
        top = y + h / 2 - (lines * 12.5) / 2 + (0 if sub else 5)
        self.t(cx, top + (2 if sub else 0), title, 12.5, "bold")
        if sub:
            self.t(cx, top + 17, sub, 9.5, color=GREY)

    def flow(self, points, main=False, both=False, dashed=False, color=None):
        color = color or (NAVY if main else GREY)
        width = 2.6 if main else 1.3
        marker = "m-main" if main else "m-flow"
        d = "M" + " L".join(f"{x},{y}" for x, y in points)
        extra = ' stroke-dasharray="5,4"' if dashed else ""
        start = f' marker-start="url(#{marker}-s)"' if both else ""
        self.out.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{width}"{extra}'
                        f' marker-end="url(#{marker})"{start}/>')

    def line(self, points, dashed=True, color=GREY, width=1.2):
        d = "M" + " L".join(f"{x},{y}" for x, y in points)
        extra = ' stroke-dasharray="5,4"' if dashed else ""
        self.out.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{width}"{extra}/>')

    def boundary(self, x, y, w, h, label, lx, ly, sub=""):
        self.out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="#FAFBFD" stroke="{NAVY}" '
                        f'stroke-width="1.4" stroke-dasharray="8,5"/>')
        self.t(lx, ly, label, 12, "bold", NAVY, anchor="start")
        if sub:
            self.t(lx, ly + 15, sub, 9.5, color=GREY, anchor="start")

    def note(self, x, y, w, h, lines):
        self.out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="none" stroke="{GREY}" '
                        'stroke-width="1.2" stroke-dasharray="5,4"/>')
        for i, s in enumerate(lines):
            self.t(x + w / 2, y + 19 + i * 15, s, 9.5, color=GREY)

    def legend(self, x, y, w=220, items=("entity", "process", "store", "main", "flow", "model"),
               main_label="Report flow", model_label="Model calls"):
        rows = len(items)
        self.out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{28 + rows * 18}" fill="#FFFFFF" stroke="#BFBFBF" stroke-width="1.2"/>')
        self.t(x + 12, y + 18, "Legend", 11.5, "bold", anchor="start")
        yy = y + 28
        for it in items:
            if it == "entity":
                self.out.append(f'<rect x="{x + 12}" y="{yy}" width="30" height="12" fill="{E_FILL}" stroke="{GREY}" stroke-width="1.2"/>')
                self.t(x + 50, yy + 10, "External entity", 9.8, anchor="start")
            elif it == "process":
                self.out.append(f'<rect x="{x + 12}" y="{yy}" width="30" height="12" rx="5" fill="{P_FILL}" stroke="{NAVY}" stroke-width="1.6"/>')
                self.t(x + 50, yy + 10, "Process", 9.8, anchor="start")
            elif it == "store":
                self.out.append(f'<rect x="{x + 12}" y="{yy}" width="30" height="12" fill="{D_FILL}"/>')
                self.out.append(f'<path d="M{x + 42},{yy} H{x + 12} V{yy + 12} H{x + 42}" fill="none" stroke="{BLUE}" stroke-width="1.4"/>')
                self.t(x + 50, yy + 10, "Data store", 9.8, anchor="start")
            elif it == "main":
                self.flow([(x + 12, yy + 6), (x + 42, yy + 6)], main=True)
                self.t(x + 50, yy + 10, main_label, 9.8, anchor="start")
            elif it == "flow":
                self.flow([(x + 12, yy + 6), (x + 42, yy + 6)])
                self.t(x + 50, yy + 10, "Data flow", 9.8, anchor="start")
            elif it == "model":
                self.line([(x + 12, yy + 6), (x + 42, yy + 6)])
                self.t(x + 50, yy + 10, model_label, 9.8, anchor="start")
            elif it == "boundary":
                self.out.append(f'<rect x="{x + 12}" y="{yy}" width="30" height="12" rx="3" fill="#FAFBFD" stroke="{NAVY}" stroke-width="1.2" stroke-dasharray="4,3"/>')
                self.t(x + 50, yy + 10, "Host or network", 9.8, anchor="start")
            yy += 18

    def save(self, path):
        self.out.append("</svg>")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(self.out))
