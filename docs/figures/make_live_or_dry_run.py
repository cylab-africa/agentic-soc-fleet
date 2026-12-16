"""Whether an approved remediation runs live or dry-run: the orchestrator's
decision when it signs the approval, then the node's. Used in
docs/07-operations.md ("On or off, live or dry-run").

Usage: python3 make_live_or_dry_run.py out.svg
Render: chrome --headless --window-size=1280,1016 --force-device-scale-factor=3 \\
        --screenshot=Remediation_Live_or_Dry_Run.png out.svg"""
import sys

from editorial_style import Figure

DESC = ("Whether an approved remediation runs live or dry-run. On the orchestrator, when the request is approved: if "
        "remediation is turned off, the request is refused and nothing is signed or delivered. If the fleet's "
        "execution setting is dry-run, or the analyst ticked Dry run only on the request, the minting service signs "
        "dry-run into the approval; otherwise it signs live. Nothing between the orchestrator and the node can change "
        "the signed mode. On the node: if the host is pinned to dry-run (--exec-dry-run, or -ExecDryRun on Windows), "
        "or the approval was signed dry-run, the executor checks and describes the action, the commands and the "
        "host's current state, and changes nothing. Only an approval signed live on a host that is not pinned runs "
        "the fixed commands, recording the prior state for undo.")

f = Figure(1280, 1016, "Remediation", "Live or dry-run?",
           "Two places can say dry-run: the orchestrator, when it signs the approval, and the host itself.", DESC)

L, R, W = 256, 752, 288   # left and right column x, box width
LC, RC = L + W // 2, R + W // 2

f.boundary(64, 148, 1152, 480, "Orchestrator · at approval")
f.boundary(64, 652, 1152, 284, "Security node · at execution")

f.arrow([(LC, 168), (LC, 200)])
f.label(LC + 16, 184, "Analyst's request", anchor="start")
f.box(L, 200, W, 64, "Remediation turned on?", "Settings > Remediation", kind="decision")
f.box(R, 200, W, 64, "Refused", "nothing is signed or delivered", kind="external")
f.box(L, 304, W, 64, "Fleet execution live?", "Settings > Remediation > Execution", kind="decision")
f.box(L, 408, W, 64, "“Dry run only” ticked?", "on this request", kind="decision")
f.box(L, 512, W, 80, "Approval signed live", "the mode is inside the signature;\nnothing on the way can change it",
      accent=True)
f.box(R, 512, W, 80, "Approval signed dry-run", "the mode is inside the signature")
f.box(L, 700, W, 64, "Host pinned to dry-run?", "--exec-dry-run · -ExecDryRun", kind="decision")
f.box(L, 812, W, 96, "Runs live", "fixed commands; prior state\nrecorded for undo", accent=True, tag="changes the host")
f.box(R, 812, W, 96, "Dry run", "commands and the host's current\nstate reported; nothing changes",
      tag="changes nothing")

# orchestrator
f.arrow([(L + W, 232), (R, 232)])
f.label((L + W + R) / 2, 232, "No")
f.arrow([(LC, 264), (LC, 304)])
f.label(LC + 24, 284, "Yes", anchor="start")
f.arrow([(L + W, 336), (928, 336), (928, 512)])
f.label(624, 336, "No")
f.arrow([(LC, 368), (LC, 408)])
f.label(LC + 24, 388, "Yes", anchor="start")
f.arrow([(L + W, 440), (864, 440), (864, 512)])
f.label(624, 440, "Yes")
f.arrow([(LC, 472), (LC, 512)], color="accent")
f.label(LC + 24, 492, "No", anchor="start", color="accent")

# node
f.arrow([(LC, 592), (LC, 700)], color="accent")
f.arrow([(L + W, 732), (832, 732), (832, 812)])
f.label(624, 732, "Yes")
f.arrow([(LC, 764), (LC, 812)], color="accent")
f.label(LC + 24, 788, "No", anchor="start", color="accent")
f.arrow([(960, 592), (960, 812)])

f.legend(48, 964, [("decision", "Question"), ("process", "Result"), ("external", "Refusal"),
                   ("line:accent", "The only path that changes the host")])
f.text(48, 996, "An approval without a mode counts as dry-run. A new orchestrator starts in dry-run. A node still on "
       "an older executor keeps its own local setting until its installer is re-run.", "foot", anchor="start")

f.save(sys.argv[1])
