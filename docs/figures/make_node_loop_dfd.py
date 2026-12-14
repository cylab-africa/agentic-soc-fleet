"""Level 1 data flow diagram of the security node investigation loop, as SVG.
Style follows the SIEM AI Analyst Pipeline diagram.

Usage: python3 make_node_loop_dfd.py out.svg   (render to PNG with a browser)"""
import sys
from xml.sax.saxutils import escape

W, H = 1300, 900
NAVY, BLUE, GREY, DARK = "#1F3864", "#2E75B6", "#595959", "#262626"
P_FILL, E_FILL, D_FILL = "#DEE8F4", "#E4E4E4", "#F2F2F2"
out = []


def t(x, y, s, size=10.5, weight="normal", color=DARK, anchor="middle", italic=False):
    lines = s.split("\n")
    for i, line in enumerate(lines):
        out.append(f'<text x="{x}" y="{y + i * (size + 3)}" font-size="{size}" font-weight="{weight}" '
                   f'fill="{color}" text-anchor="{anchor}"{" font-style=\"italic\"" if italic else ""}>'
                   f'{escape(line)}</text>')


def entity(x, y, w, h, title, sub=""):
    out.append(f'<rect x="{x + 5}" y="{y + 5}" width="{w}" height="{h}" fill="#BFBFBF"/>')
    out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{E_FILL}" stroke="{GREY}" stroke-width="1.6"/>')
    t(x + w / 2, y + (h / 2 - 2 if sub else h / 2 + 5), title, 13, "bold")
    if sub:
        t(x + w / 2, y + h / 2 + 15, sub, 9.5, color=GREY)


def process(x, y, w, h, num, title, sub=""):
    out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="{P_FILL}" stroke="{NAVY}" stroke-width="2.2"/>')
    out.append(f'<line x1="{x}" y1="{y + 22}" x2="{x + w}" y2="{y + 22}" stroke="{NAVY}" stroke-width="1.4"/>')
    t(x + w / 2, y + 16, num, 11.5, "bold", NAVY)
    if not sub:
        t(x + w / 2, y + 22 + (h - 22) / 2 + 5, title, 14, "bold")
        return
    # The subtitle sits above the bottom edge whatever its number of lines
    first = y + h - 12 - sub.count("\n") * 12.5
    t(x + w / 2, first - 20, title, 14, "bold")
    t(x + w / 2, first, sub, 9.5, color=GREY)


def store(x, y, w, h, sid, title, sub=""):
    out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{D_FILL}" stroke="none"/>')
    out.append(f'<path d="M{x + w},{y} H{x} V{y + h} H{x + w}" fill="none" stroke="{BLUE}" stroke-width="1.8"/>')
    out.append(f'<line x1="{x + 34}" y1="{y}" x2="{x + 34}" y2="{y + h}" stroke="{BLUE}" stroke-width="1.2"/>')
    t(x + 17, y + h / 2 + 4, sid, 11, "bold", BLUE)
    cx = x + 34 + (w - 34) / 2
    t(cx, y + (h / 2 - 3 if sub else h / 2 + 5), title, 12.5, "bold")
    if sub:
        t(cx, y + h / 2 + 12, sub, 9.5, color=GREY)


def flow(points, main=False, both=False, dashed=False, color=None):
    color = color or (NAVY if main else GREY)
    width = 2.6 if main else 1.3
    marker = "m-main" if main else "m-flow"
    d = "M" + " L".join(f"{x},{y}" for x, y in points)
    extra = ' stroke-dasharray="5,4"' if dashed else ""
    start = f' marker-start="url(#{marker}-s)"' if both else ""
    out.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{width}"{extra}'
               f' marker-end="url(#{marker})"{start}/>')


out.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" '
           'font-family="Arial, Helvetica, sans-serif">')
out.append('<defs>'
           f'<marker id="m-main" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="5" markerHeight="5" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="{NAVY}"/></marker>'
           f'<marker id="m-main-s" viewBox="0 0 10 10" refX="1" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{NAVY}"/></marker>'
           f'<marker id="m-flow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,1 L10,5 L0,9 z" fill="{GREY}"/></marker>'
           f'<marker id="m-flow-s" viewBox="0 0 10 10" refX="1" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,1 L10,5 L0,9 z" fill="{GREY}"/></marker>'
           '</defs>')
out.append(f'<rect width="{W}" height="{H}" fill="#FFFFFF"/>')
t(W / 2, 30, "Security Node Investigation Loop: Level 1 Data Flow Diagram", 19, "bold", NAVY)

# ---------------------------------------------------------------- shapes
entity(50, 58, 230, 66, "Orchestrator poll server", "answers polls on TCP 8773 (mutual TLS);\nnever connects to the node")
entity(1015, 58, 235, 66, "Orchestrator report sink", "TCP 8770, mutual TLS and bearer token;\nposts each finding to its Kibana case")
entity(545, 62, 210, 56, "Model endpoint", "per node: Ollama via TLS proxy, local or cloud")
entity(905, 535, 240, 66, "Host operating system", "processes, connections, event logs, journal,\nfiles, registry, persistence")

# Taller than the other processes: its third line must clear the box edge
process(50, 300, 230, 112, "1.0", "Poll client", "polls every 5 minutes, outbound only;\nstarts one investigation per directive;\npasses approvals to the executor")
process(520, 300, 260, 96, "2.0", "Investigation loop", "one process per directive;\ncase file and query log kept in memory")
process(1015, 300, 235, 96, "4.0", "Report client", "submits each finished report;\nidempotent on the task ID")
process(520, 520, 260, 90, "3.0", "Collection tools", "read-only, typed arguments;\n13 Linux, 10 macOS, 13 Windows tools")

store(290, 455, 205, 46, "D2", "Spool", "job files, logs, reports, poll state")
store(345, 175, 200, 46, "D3", "Loop spec", "loop-spec.json: prompts, control tools")
store(50, 720, 330, 64, "D1", "Node settings and secrets", "node certificate and key, fleet CA, model settings,\nreport-ingest token (root or SYSTEM only)")

# ---------------------------------------------------------------- flows
# Orchestrator <-> 1.0
flow([(115, 300), (115, 124)])
t(108, 150, "(1) poll request,\nnode to orchestrator,\nevery 5 minutes:\naddresses, MACs,\nacks of reported\ndirectives, free slots,\nremediation results,\nexecutor state", 9.5, anchor="end")
flow([(215, 124), (215, 300)], main=True)
t(222, 150, "(2) reply: directives\n(task ID, objective,\nuntrusted case\nblock, deadline), and\nsingle-use remediation\napprovals", 9.5, anchor="start")

# 1.0 -> 2.0 and process exit back
flow([(280, 330), (520, 330)], main=True)
t(400, 322, "start one process per directive", 9.5)
flow([(520, 368), (280, 368)])
t(400, 382, "process exit", 9.5)

# 1.0 <-> D2
flow([(230, 412), (230, 478), (290, 478)], both=True)
t(226, 432, "write job file,\npoll state;\nread report, status", 9.5, anchor="end")

# D2 <-> 2.0
flow([(495, 478), (545, 478), (545, 396)], both=True, main=True)
t(500, 440, "read job;\nwrite log,\nreport, status", 9.5, anchor="end")

# D3 -> 2.0
flow([(545, 198), (565, 198), (565, 300)])
t(558, 236, "prompts, control tools", 9.5, anchor="end")

# Model <-> 2.0
flow([(615, 300), (615, 118)])
t(608, 150, "step prompt: directive,\ncase file, queries run,\nlatest results", 9.5, anchor="end")
flow([(700, 118), (700, 300)])
t(707, 150, "tool calls: collection tools,\nupdate_case_file,\nfinish_investigation", 9.5, anchor="start")

# 2.0 <-> 3.0
flow([(610, 396), (610, 520)])
t(617, 440, "typed call,\nchecked\narguments", 9.5, anchor="start")
flow([(700, 520), (700, 396)])
t(707, 428, "CSV result with query\nID (Q1, Q2...), capped;\nQUERY FAILED is\nnever evidence", 9.5, anchor="start")

# Host -> 3.0
flow([(905, 565), (780, 565)])
t(824, 530, "read only,\nfixed arguments,\nno shell", 9.5)

# 1.0 -> 4.0 (finished report or escalation) and back
flow([(250, 300), (250, 262), (1080, 262), (1080, 300)], main=True)
t(905, 255, "finished report, or an escalation when none arrives by the deadline", 9.5)
flow([(1040, 300), (1040, 280), (180, 280), (180, 300)])
t(905, 293, "submitted: acknowledged on the next poll", 9.5)

# 4.0 <-> report sink
flow([(1205, 300), (1205, 124)], main=True)
t(1212, 182, "submit_report:\ntask ID, node ID,\nstatus, findings", 9.5, anchor="start")
flow([(1130, 124), (1130, 300)])
t(1123, 182, "accepted", 9.5, anchor="end")

# D1 -> 1.0, 2.0, 4.0
flow([(115, 720), (115, 412)])
t(108, 560, "node certificate\nand key, fleet CA", 9.5, anchor="end")
flow([(380, 752), (870, 752), (870, 380), (780, 380)])
t(863, 500, "model URL, name, API key", 9.5, anchor="end")
flow([(870, 752), (1272, 752), (1272, 360), (1250, 360)])
t(1265, 700, "report-ingest token", 9.5, anchor="end")


# ---------------------------------------------------------------- remediation note
out.append(f'<rect x="905" y="628" width="345" height="44" fill="none" stroke="{GREY}" stroke-width="1.2" stroke-dasharray="5,4"/>')
t(1077, 645, "Remediation executor: a separate service. The loop has no path to it;", 9.5, color=GREY)
t(1077, 660, "the poll client hands it single-use approvals minted on the orchestrator.", 9.5, color=GREY)

# ---------------------------------------------------------------- bounds box
bx, by = 420, 630
out.append(f'<rect x="{bx}" y="{by}" width="430" height="110" fill="#FFFFFF" stroke="#BFBFBF" stroke-width="1.2"/>')
t(bx + 12, by + 20, "Bounds per directive (defaults)", 11.5, "bold", anchor="start")
rows = ["8 steps, 24 tool calls, up to 4 calls per step",
        "60 seconds per tool call; 200 rows and 12,000 characters per result",
        "25-minute loop deadline; the poll client escalates after 30 minutes",
        "One directive at a time (slots); the report is acknowledged only after it is submitted",
        "Directive and tool results are untrusted data, never instructions"]
for i, r in enumerate(rows):
    t(bx + 12, by + 40 + i * 15, "• " + r, 9.8, anchor="start")

# ---------------------------------------------------------------- legend
lx, ly = 50, 420 + 340
# legend placed at top-right free area instead
lx, ly = 50, 545
out.append(f'<rect x="{lx - 5}" y="{ly - 5}" width="0" height="0"/>')
lg_x, lg_y = 1015, 405 + 0
lg_x, lg_y = 290, 545
lx, ly = 905, 410
out.append(f'<rect x="{lx}" y="{ly}" width="345" height="108" fill="#FFFFFF" stroke="#BFBFBF" stroke-width="1.2"/>')
t(lx + 12, ly + 18, "Legend", 11.5, "bold", anchor="start")
# column 1
out.append(f'<rect x="{lx + 12}" y="{ly + 28}" width="30" height="14" fill="{E_FILL}" stroke="{GREY}" stroke-width="1.2"/>')
t(lx + 50, ly + 39, "External entity", 9.8, anchor="start")
out.append(f'<rect x="{lx + 12}" y="{ly + 50}" width="30" height="14" rx="5" fill="{P_FILL}" stroke="{NAVY}" stroke-width="1.6"/>')
t(lx + 50, ly + 61, "Process", 9.8, anchor="start")
out.append(f'<rect x="{lx + 12}" y="{ly + 72}" width="30" height="14" fill="{D_FILL}"/>')
out.append(f'<path d="M{lx + 42},{ly + 72} H{lx + 12} V{ly + 86} H{lx + 42}" fill="none" stroke="{BLUE}" stroke-width="1.4"/>')
t(lx + 50, ly + 83, "Data store", 9.8, anchor="start")
# column 2
c2 = lx + 165
flow([(c2, ly + 35), (c2 + 34, ly + 35)], main=True)
t(c2 + 42, ly + 39, "Main directive flow", 9.8, anchor="start")
flow([(c2, ly + 57), (c2 + 34, ly + 57)])
t(c2 + 42, ly + 61, "Data flow", 9.8, anchor="start")
out.append(f'<line x1="{c2}" y1="{ly + 79}" x2="{c2 + 34}" y2="{ly + 79}" stroke="{GREY}" stroke-width="1.2" stroke-dasharray="5,4"/>')
t(c2 + 42, ly + 83, "Outside the loop", 9.8, anchor="start")

# ---------------------------------------------------------------- implementation table
# One component, two runtimes: Node.js on Linux and macOS, Windows
# PowerShell 5.1 on Windows (no Node.js there). Both files carry the same name.
tx, ty, tw = 50, 805, 1200
cols = [tx, tx + 230, tx + 650]
out.append(f'<rect x="{tx}" y="{ty}" width="{tw}" height="86" fill="#FFFFFF" stroke="#BFBFBF" stroke-width="1.2"/>')
out.append(f'<rect x="{tx}" y="{ty}" width="{tw}" height="18" fill="{P_FILL}"/>')
hdr = ["Process", "Linux and macOS (Node.js)", "Windows (Windows PowerShell 5.1, no Node.js)"]
for c, h in zip(cols, hdr):
    t(c + 10, ty + 13, h, 10, "bold", NAVY, anchor="start")
rows = [("1.0 Poll client", "node/poll-client.js", "windows/poll-client.ps1"),
        ("2.0 Investigation loop", "node/investigate-node.js", "windows/investigate-node.ps1"),
        ("3.0 Collection tools", "node/tools-linux.js, node/tools-macos.js", "windows/tools-windows.psm1"),
        ("4.0 Report client", "node/report-client.js", "windows/report-client.psm1")]
for i, r in enumerate(rows):
    y = ty + 33 + i * 15
    for c, v in zip(cols, r):
        t(c + 10, y, v, 9.8, "bold" if c == tx else "normal", anchor="start")
for c in cols[1:]:
    out.append(f'<line x1="{c}" y1="{ty}" x2="{c}" y2="{ty + 86}" stroke="#D9D9D9" stroke-width="1"/>')
t(tx + tw, ty - 6, "Same processes, same file names on every node: one copy in Node.js, one in Windows PowerShell; prompts and control tools come from the shared loop-spec.json", 9, color=GREY, anchor="end", italic=True)

out.append("</svg>")
open(sys.argv[1], "w").write("\n".join(out))
