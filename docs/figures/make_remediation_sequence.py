"""Remediation approval, as a sequence: from the analyst's request to the
result on the AI Fleet tab. Used in docs/07-operations.md ("How a request is
approved").

Usage: python3 make_remediation_sequence.py out.svg
Render: chrome --headless --window-size=1280,1152 --force-device-scale-factor=3 \\
        --screenshot=Remediation_Approval_Sequence.png out.svg"""
import sys

from editorial_style import Figure

DESC = ("Remediation approval sequence. The analyst requests an action with its arguments and a reason in the SIEM AI "
        "Assistant, which checks the remediate privilege with the analyst's own key and writes a request file. The "
        "minting service, running as root with no network, checks the policy and the argument types, signs the "
        "fleet's live or dry-run mode into the request and mints a single-use approval with the node's key. The "
        "enqueue service checks that the node is enrolled under that host name and queues the request in the fleet "
        "state. On its next poll the node's poll client receives the request and the approval and hands them to the "
        "local executor, which checks the policy again, checks that the approval is bound to this exact request and "
        "uses it once, refuses protected objects, records the prior state and runs fixed commands only if live. The "
        "result returns on the next poll, is recorded in the ledger and shows on the AI Fleet tab. Request undo sends "
        "the inverse action along the same path with its own reason and approval.")

H = 1152
f = Figure(1280, H, "Remediation", "How a remediation request is approved",
           "Every step checks again; the approval works once, for this exact action on this node.", DESC)

LANES = [  # x center, title, tag, kind
    (136, "Analyst", "remediator role", "external"),
    (304, "Assistant", "analyst's own key", "process"),
    (472, "Minting service", "root · no network", "process"),
    (640, "Enqueue", "fleet state", "process"),
    (808, "Poll server", "TCP 8773", "process"),
    (976, "Poll client", "outbound only", "process"),
    (1144, "Executor", "root or SYSTEM", "process"),
]
A, B, C, D, E, F, G = (x for x, *_ in LANES)
TOP, END = 168, 1048

f.boundary(220, 136, 668, END - 136 + 20, "Orchestrator")
f.boundary(896, 136, 336, END - 136 + 20, "Security node")
for x, title, tag, kind in LANES:
    f.line([(x, TOP + 64), (x, END)], color="muted")
for x, title, tag, kind in LANES:
    f.box(x - 68, TOP, 136, 64, title, kind=kind, tag=tag, accent=(title == "Minting service"))


def msg(y, x0, x1, s, color="ink", n=None):
    f.arrow([(x0, y), (x1, y)], color=color)
    f.label((x0 + x1) / 2, y - 14, s, color=color)
    if n is not None:
        f.num(x0 + (16 if x1 > x0 else -16), y, n, color)


def act(x, y, h, s, w=160):
    f.note(x - w / 2, y, w, h, s)


msg(272, A, B, "Action + reason", n=1)
act(B, 292, 60, "checks the remediate\nprivilege with the\nanalyst's own key")
msg(388, B, C, "Request file", n=2)
act(C, 408, 92, "checks policy and\nargument types; signs\nthe live or dry-run mode;\nmints a single-use\napproval with node key")
msg(532, C, D, "Approval", "accent", n=3)
act(D, 552, 60, "node enrolled under\nthis host name?\nqueues the request")
msg(652, F, E, "Poll · 5 min", n=4)
msg(692, E, F, "Request + approval", "accent", n=5)
msg(732, F, G, "Hand-off", "accent", n=6)
act(G, 752, 108, "policy again; approval\nbound to this request,\nused once; protected\nobjects refused; prior\nstate recorded; runs\nonly if live", w=168)
msg(892, G, F, "Result", n=7)
msg(932, F, E, "Next poll", n=8)
msg(972, E, B, "Result · ledger", n=9)
msg(1012, B, A, "AI Fleet tab", n=10)

f.legend(48, 1096, [("line:ink", "Message"), ("line:accent", "Carries the approval"),
                    ("process", "Note: checks at this step"), ("boundary", "Host")])
f.text(48, 1128, "A refusal at any step appears in the request's history with the reason. Request undo sends the "
       "inverse action along the same path, with its own reason and its own approval.", "foot", anchor="start")

f.save(sys.argv[1])
