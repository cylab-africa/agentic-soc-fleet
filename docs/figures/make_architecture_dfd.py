"""Level 0 data flow diagram of the Agentic Security Fleet architecture, as SVG.
Same style as make_node_loop_dfd.py.

Usage: python3 make_architecture_dfd.py out.svg
Render to PNG at 3x (3900 x 2700), for example with headless Chrome:
  chrome --headless --window-size=1300,900 --force-device-scale-factor=3 \
         --screenshot=Architecture_Data_Flow.png out.svg"""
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
    t(x + w / 2, y + 22 + (h - 22) / 2 + (0 if sub else 5) - (6 if sub and "\n" in sub else 0), title, 14, "bold")
    if sub:
        t(x + w / 2, y + h - (22 if "\n" in sub else 10), sub, 9.5, color=GREY)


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



W, H = 1300, 900
out.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" '
           'font-family="Arial, Helvetica, sans-serif">')
out.append('<defs>'
           f'<marker id="m-main" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="5" markerHeight="5" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="{NAVY}"/></marker>'
           f'<marker id="m-main-s" viewBox="0 0 10 10" refX="1" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{NAVY}"/></marker>'
           f'<marker id="m-flow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,1 L10,5 L0,9 z" fill="{GREY}"/></marker>'
           f'<marker id="m-flow-s" viewBox="0 0 10 10" refX="1" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,1 L10,5 L0,9 z" fill="{GREY}"/></marker>'
           '</defs>')
out.append(f'<rect width="{W}" height="{H}" fill="#FFFFFF"/>')
t(W / 2, 30, "Agentic Security Fleet: Architecture (Level 0 Data Flow Diagram)", 19, "bold", NAVY)


def boundary(x, y, w, h, label, lx, ly, sub=""):
    out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="#FAFBFD" stroke="{NAVY}" '
               f'stroke-width="1.4" stroke-dasharray="8,5"/>')
    t(lx, ly, label, 12, "bold", NAVY, anchor="start")
    if sub:
        t(lx, ly + 15, sub, 9.5, color=GREY, anchor="start")


boundary(40, 165, 960, 395, "Orchestrator (Ubuntu 24.04 or 22.04)", 54, 185)
boundary(40, 625, 960, 230, "Security node", 54, 800, "Windows, Linux, macOS:\noutbound connections only,\nno inbound port")

# ---------------------------------------------------------------- external entities
entity(430, 58, 330, 66, "Elastic Security", "SIEM alerts, Kibana cases, investigation\nand node report indices (free Basic license)")
entity(1030, 58, 220, 66, "Analyst", "Kibana and the SIEM AI Assistant;\ncloses cases; requests remediation")
entity(1040, 565, 210, 56, "Model endpoint", "Ollama (local, TLS proxy) or a cloud API")

# ---------------------------------------------------------------- orchestrator
process(70, 205, 250, 100, "1.0", "SIEM AI investigator", "correlate alerts by host hourly;\ninvestigate with read-only queries")
process(390, 205, 240, 100, "2.0", "Case dispatcher", "every few minutes: routes each AI\ncase to its node by host.id")
process(700, 205, 270, 100, "3.0", "SIEM AI Assistant", "web UI on TCP 8443, two-factor sign-in;\nacts under each analyst's own SIEM key")
store(70, 345, 250, 50, "D2", "Fleet CA and secrets", "CA key, enrollment secret, tokens")
store(390, 345, 300, 50, "D1", "Fleet state (fleet.db)", "node bindings, directive and remediation queues, ledger")
process(70, 440, 250, 92, "4.0", "Registration server", "TCP 8772: mutual proof of the\nenrollment secret; issues certificates")
process(390, 440, 240, 92, "5.0", "Poll server", "TCP 8773, mutual TLS;\nhands out directives and remediations")
process(700, 440, 270, 92, "6.0", "Report sink", "TCP 8770, mutual TLS and bearer\ntoken; stores and posts reports")

# ---------------------------------------------------------------- node
process(70, 665, 250, 92, "7.0", "Enrollment", "once, at install: reports the\nmachine ID and hostname")
process(390, 665, 240, 92, "8.0", "Poll client and loop", "bounded, read-only investigation;\nno shell; approved remediations to the executor")
process(700, 665, 270, 92, "9.0", "Report client", "submits each finished report;\nidempotent on the task ID")
out.append(f'<rect x="390" y="790" width="580" height="48" fill="none" stroke="{GREY}" stroke-width="1.2" stroke-dasharray="5,4"/>')
t(680, 809, "Remediation executor: a separate local service (live or dry-run as the orchestrator signs it). The loop has no path to it; the poll client", 9.5, color=GREY)
t(680, 824, "hands it approvals minted on the orchestrator for analysts with the remediator role, each single-use (remediation diagram).", 9.5, color=GREY)

# ---------------------------------------------------------------- flows: Elastic and the orchestrator
flow([(430, 80), (290, 80), (290, 205)])
t(284, 150, "new alerts", 9.5, anchor="end")
flow([(310, 205), (310, 106), (430, 106)], main=True)
t(316, 137, "closes benign and false-positive\nalerts; opens AI cases with reports", 9.5, anchor="start")
flow([(520, 124), (520, 205)])
t(527, 138, "open AI cases\nand their alerts", 9.5, anchor="start")
flow([(760, 106), (835, 106), (835, 205)], both=True)
t(828, 176, "queries and case actions\nunder the analyst's key", 9.5, anchor="end")
flow([(1030, 80), (760, 80)], both=True)
t(895, 72, "reads and closes cases in Kibana", 9.5)
flow([(1140, 124), (1140, 255), (970, 255)], both=True)
t(1147, 190, "HTTPS, from the\nanalyst subnet;\nchat, directives,\nremediation, Open case", 9.5, anchor="start")

# dispatcher and assistant into the queue
flow([(500, 305), (500, 345)], main=True)
t(507, 330, "one directive per case, by node ID", 9.5, anchor="start")
flow([(835, 305), (835, 370), (690, 370)])
t(842, 345, "directives; remediation approvals\n(minted by a root service)", 9.5, anchor="start")

# registration, poll server, CA
flow([(195, 440), (195, 395)])
t(202, 422, "CA, secret", 9.5, anchor="start")
flow([(320, 470), (355, 470), (355, 385), (390, 385)])
t(362, 408, "binding:\nmachine ID\npinned", 9.5, anchor="start")
flow([(510, 395), (510, 440)], main=True, both=True)
t(517, 422, "queued directives and remediations; acks, results", 9.5, anchor="start")

# report sink onward to the case
flow([(970, 486), (985, 486), (985, 140), (745, 140), (745, 124)], main=True)
t(978, 420, "node finding posted\nas a case comment", 9.5, anchor="end")

# ---------------------------------------------------------------- flows: node and orchestrator
flow([(150, 665), (150, 532)])
t(143, 585, "(1) enroll once", 9.5, anchor="end")
flow([(240, 532), (240, 665)])
t(247, 580, "certificate, fleet CA,\nreport token, model defaults", 9.5, anchor="start")
flow([(470, 665), (470, 532)])
t(463, 580, "(2) poll every\n5 minutes", 9.5, anchor="end")
flow([(560, 532), (560, 665)], main=True)
t(567, 585, "directives,\nremediations", 9.5, anchor="start")
flow([(890, 665), (890, 532)], main=True)
t(897, 575, "(3) report: mutual TLS\nand bearer token", 9.5, anchor="start")
flow([(780, 532), (780, 665)])
t(773, 585, "accepted", 9.5, anchor="end")
flow([(630, 711), (700, 711)], main=True)
t(665, 703, "report", 9.5)

# models
flow([(1000, 420), (1100, 420), (1100, 565)], both=True, dashed=True)
t(1107, 470, "prompts and tool calls\nfrom 1.0 and 3.0", 9.5, anchor="start")
flow([(1000, 711), (1145, 711), (1145, 621)], both=True, dashed=True)
t(1152, 660, "per-node model,\nfrom 8.0", 9.5, anchor="start")

# ---------------------------------------------------------------- legend
lx, ly = 1030, 750
out.append(f'<rect x="{lx}" y="{ly}" width="220" height="132" fill="#FFFFFF" stroke="#BFBFBF" stroke-width="1.2"/>')
t(lx + 12, ly + 18, "Legend", 11.5, "bold", anchor="start")
out.append(f'<rect x="{lx + 12}" y="{ly + 28}" width="30" height="12" fill="{E_FILL}" stroke="{GREY}" stroke-width="1.2"/>')
t(lx + 50, ly + 38, "External entity", 9.8, anchor="start")
out.append(f'<rect x="{lx + 12}" y="{ly + 46}" width="30" height="12" rx="5" fill="{P_FILL}" stroke="{NAVY}" stroke-width="1.6"/>')
t(lx + 50, ly + 56, "Process", 9.8, anchor="start")
out.append(f'<rect x="{lx + 12}" y="{ly + 64}" width="30" height="12" fill="{D_FILL}"/>')
out.append(f'<path d="M{lx + 42},{ly + 64} H{lx + 12} V{ly + 76} H{lx + 42}" fill="none" stroke="{BLUE}" stroke-width="1.4"/>')
t(lx + 50, ly + 74, "Data store", 9.8, anchor="start")
flow([(lx + 12, ly + 88), (lx + 42, ly + 88)], main=True)
t(lx + 50, ly + 92, "Case and directive flow", 9.8, anchor="start")
flow([(lx + 12, ly + 104), (lx + 42, ly + 104)])
t(lx + 50, ly + 108, "Data flow", 9.8, anchor="start")
out.append(f'<line x1="{lx + 12}" y1="{ly + 120}" x2="{lx + 42}" y2="{ly + 120}" stroke="{GREY}" stroke-width="1.2" stroke-dasharray="5,4"/>')
t(lx + 50, ly + 124, "Model calls", 9.8, anchor="start")

t(40, 870, "Orchestrator ports accept connections from the fleet networks only (agentic-fleet-firewall); the assistant from the analyst subnet only.", 9, color=GREY, anchor="start", italic=True)
t(40, 885, "Not shown: the pentest agent (Kali, OpenClaw), a standalone host whose authorized activity becomes SIEM telemetry. "
          "Detail: the SIEM AI analyst pipeline (1.0), node investigation loop (8.0) and remediation diagrams.", 9, color=GREY, anchor="start", italic=True)

out.append("</svg>")
open(sys.argv[1], "w").write("\n".join(out))
