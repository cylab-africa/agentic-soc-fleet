"""Component responsibilities and information flow: what each component is
responsible for, in the defensive and the offensive half, and how coverage is
measured. Used in docs/01-introduction.md.

Usage: python3 make_responsibilities.py out.svg
Render: chrome --headless --window-size=1280,832 --force-device-scale-factor=3 \\
        --screenshot=Component_Responsibilities_Information_Flow.png out.svg"""
import sys

from editorial_style import Figure

DESC = ("Component responsibilities and information flow. Defensive half: the orchestrator reads new alerts from the "
        "alert source (1), sends an objective and ID to the security node (2), receives findings (3), and a human "
        "operator reviews and authorizes (4); the node's local evidence stays on the host. Offensive half: the pentest "
        "node runs scoped activity against an authorized target (5) and logs its actions in the engagement record (6); "
        "that activity becomes telemetry in the alert source (7); what actually fired and what was done are compared "
        "in the coverage measurement (8).")

f = Figure(1280, 832, "Responsibilities", "Component responsibilities and information flow",
           "Boxes are responsibilities, not processes. Arrows are information, not protocols.", DESC)

C1, C2, C3, W = 104, 504, 904, 272

# ---------------------------------------------------------------- defensive half
f.boundary(64, 148, 1152, 292, "Defensive half")
f.box(C1, 196, W, 96, "Alert source", "produces security alerts\n(read-only to you)", kind="external")
f.box(C2, 196, W, 96, "Orchestrator", "decides what to investigate;\nholds no host credentials")
f.box(C3, 196, W, 96, "Security node", "investigates locally\non the monitored host")
f.box(C2, 340, W, 72, "Human operator", "reviews and authorizes", kind="external")
f.box(C3, 340, W, 72, "Local evidence", "stays on this host", kind="store")

f.arrow([(376, 244), (504, 244)])
f.num(440, 244, 1)
f.label(440, 222, "New alerts")
f.arrow([(776, 228), (904, 228)])
f.num(840, 228, 2)
f.label(840, 208, "Objective + ID")
f.arrow([(904, 264), (776, 264)])
f.num(840, 264, 3)
f.label(840, 284, "Findings")
f.arrow([(640, 292), (640, 340)])
f.num(664, 316, 4)
f.arrow([(1040, 292), (1040, 340)], color="muted")
f.label(1116, 316, "Kept · not sent", color="muted")

# ---------------------------------------------------------------- offensive half
f.boundary(64, 496, 1152, 172, "Offensive half")
f.box(C1, 548, W, 96, "Pentest node", "phased engagement;\nno default target", accent=True)
f.box(C2, 548, W, 96, "Authorized target", "named in the written scope\nand nowhere else")
f.box(C3, 548, W, 96, "Engagement record", "what was done, when,\nwith what result", kind="store")

f.arrow([(376, 596), (504, 596)], color="accent")
f.num(440, 596, 5, "accent")
f.label(440, 574, "Scoped activity", color="accent")
f.arrow([(776, 596), (904, 596)], color="accent")
f.num(840, 596, 6, "accent")
f.label(840, 574, "Logged actions", color="accent")

# activity becomes telemetry
f.arrow([(640, 548), (640, 468), (240, 468), (240, 292)], color="muted", dashed=True)
f.num(440, 468, 7, "muted")
f.label(440, 448, "Activity becomes telemetry", color="muted")

# ---------------------------------------------------------------- measurement
f.box(C2, 700, W, 56, "Coverage measurement", "", accent=False)
f.arrow([(104, 244), (40, 244), (40, 728), (504, 728)], color="link")
f.num(440, 728, 8, "link")
f.label(272, 728, "What actually fired", color="link")
f.arrow([(1176, 596), (1240, 596), (1240, 728), (776, 728)], color="link")
f.label(1008, 728, "What we did", color="link")

f.legend(48, 800, [("line:ink", "Defensive flow"), ("line:accent", "Offensive flow"),
                   ("dash:muted", "Telemetry from activity"), ("line:link", "Measurement"),
                   ("external", "Outside party"), ("store", "Record")])

f.save(sys.argv[1])
