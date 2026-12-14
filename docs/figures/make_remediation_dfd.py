"""Level 1 data flow diagram of remediation: from an analyst's request in the
SIEM AI Assistant to the host, with the evidence each change leaves for its
undo. Used in docs/07-operations.md.

Usage: python3 make_remediation_dfd.py out.svg
Render: chrome --headless --window-size=1300,915 --force-device-scale-factor=3 \\
        --screenshot=Remediation_Data_Flow.png out.svg"""
import sys

from dfd_style import DARK, GREY, Figure

f = Figure(1300, 915, "Remediation: From an Analyst's Request to the Host (Level 1 Data Flow Diagram)")

f.boundary(320, 140, 960, 365, "Orchestrator", 334, 160)
f.boundary(320, 545, 960, 290, "Security node (Linux, macOS, Windows)", 334, 565)

# ---------------------------------------------------------------- external entities
f.entity(30, 175, 230, 92, "Analyst", "remediator role (agentic-fleet-remediator;\nElastic superusers hold it), signed in\nto the SIEM AI Assistant")
f.entity(340, 52, 230, 62, "Elastic Security", "application privilege\nagentic-fleet:remediate")
f.entity(340, 590, 250, 92, "Host operating system", "firewall, hosts file, processes,\nservices, accounts, keys, tasks,\nautoruns, files, audit policy")

# ---------------------------------------------------------------- orchestrator
f.process(340, 175, 210, 130, "1.0", "Request",
          "SIEM AI Assistant, Remediate page:\naction, arguments and a reason;\npreviews the commands, then\nwrites the request file")
f.process(610, 175, 210, 130, "2.0", "Mint approval",
          "agentic-fleet-remediate-mint: root,\nno network; checks policy and\nargument types, adds protected\nendpoints; signs one approval")
f.process(880, 175, 190, 130, "3.0", "Enqueue",
          "agentic-fleet-remediate-enqueue:\nservice account; checks the\nnode is enrolled under that\nname; queues the request")
f.process(1100, 300, 165, 120, "4.0", "Poll server",
          "TCP 8773, mutual TLS:\nhands the request to the\nnode on its next poll;\nrecords the result")

f.store(395, 360, 290, 50, "D1", "Remediation requests", "/var/lib/agentic-fleet/remediation/requests")
f.store(720, 360, 250, 62, "D2", "Node keys and policy", "exec-keys/ (root only), policy.json,\nremediation.env (allowlist)")
f.store(720, 440, 290, 50, "D3", "Fleet state", "fleet.db: remediation queue, results, ledger")

# ---------------------------------------------------------------- node
f.process(1060, 585, 205, 120, "5.0", "Poll client",
          "passes the approval to the\nexecutor; reports the result\nand executor state on the\nnext poll")
f.process(680, 585, 270, 140, "6.0", "Remediation executor",
          "root or SYSTEM; checks policy and\napproval again, uses it once; refuses\nprotected objects; records the prior\nstate first; live only if the\napproval says so")
f.store(640, 760, 230, 50, "D4", "Node policy and key", "policy.json (version 3), key")
f.store(900, 760, 365, 50, "D5", "Evidence and quarantine", "evidence/<request ID>: prior state, file copies and hashes")

f.note(340, 700, 280, 118, [])
f.t(352, 718, "Containment lockout guard", 10.5, "bold", anchor="start")
f.t(352, 734, "A contained host reaches only the orchestrator,\nthe allowlist (default Elasticsearch 9200,\n"
              "Fleet Server 8220), its model endpoint, DNS\nand DHCP. If it never reached the orchestrator\n"
              "in 10 minutes, it releases itself (ledger:\ncontainment-auto-release).", 9, color=GREY, anchor="start")

# ---------------------------------------------------------------- flows: orchestrator
f.flow([(260, 221), (340, 221)], main=True, both=True)
f.t(290, 196, "(1) request;\nresults", 9)
f.flow([(455, 175), (455, 114)], both=True)
f.t(462, 130, "privilege check with the analyst's own key", 9, anchor="start")
f.flow([(430, 305), (430, 360)], main=True)
f.t(436, 336, "(2) request file", 9, anchor="start")
f.flow([(650, 360), (650, 305)], main=True)
f.t(656, 336, "(3) request", 9, anchor="start")
f.flow([(790, 360), (790, 305)])
f.t(796, 336, "key, policy", 9, anchor="start")
f.flow([(820, 240), (880, 240)], main=True)
f.t(850, 222, "(4) signed\napproval", 9)
f.flow([(990, 305), (990, 440)], main=True)
f.t(996, 380, "(5) queue;\nledger", 9, anchor="start")
f.flow([(1010, 465), (1115, 465), (1115, 420)], both=True)
f.t(1020, 485, "queued requests; results", 9, anchor="start")
f.flow([(720, 490), (720, 500), (372, 500), (372, 305)])
f.t(378, 470, "history, results and executor\nstate (AI Fleet tab)", 9, anchor="start")

# ---------------------------------------------------------------- flows: orchestrator and node
f.flow([(1140, 420), (1140, 585)], main=True)
f.t(1134, 521, "(6) next poll:\nthe approval", 9, anchor="end")
f.flow([(1230, 585), (1230, 420)])
f.t(1236, 521, "result,\nexecutor state", 9, anchor="start")

# ---------------------------------------------------------------- flows: node
f.flow([(1060, 625), (950, 625)], main=True)
f.t(1005, 607, "(7) approval,\nlocal socket", 9)
f.flow([(950, 690), (1060, 690)])
f.t(1005, 682, "result", 9)
f.flow([(680, 636), (590, 636)], main=True, both=True)
f.t(635, 586, "(8) commands,\nif live; state\nread before\nand after", 9)
f.flow([(755, 760), (755, 725)])
f.flow([(900, 785), (885, 785), (885, 725)], both=True)
f.t(892, 738, "prior state; undo reads it", 9, anchor="start")

# ---------------------------------------------------------------- catalogue
f.out.append('<rect x="30" y="300" width="270" height="290" fill="#FFFFFF" stroke="#BFBFBF" stroke-width="1.2"/>')
f.t(42, 320, "Actions (node policy version 3)", 11.5, "bold", anchor="start")
rows = [("Network", "contain or release the host; block an IP\naddress, range or domain"),
        ("Processes and files", "stop a process (identity checked);\nquarantine a file"),
        ("Accounts and access", "disable an account, end sessions,\nremove admin rights, require a new\npassword, revoke an SSH key"),
        ("Persistence", "disable a service, task, launch item\nor autorun entry"),
        ("Security controls", "restore a security agent or the\naudit policy")]
y = 340
for name, what in rows:
    f.t(42, y, name, 9.5, "bold", anchor="start")
    f.t(52, y + 12.5, what, 9, color=GREY, anchor="start")
    y += 12.5 + 12 * (what.count("\n") + 1) + 6
f.t(42, y + 2, "Each needs a reason; each change has an\nundo, offered as Request undo.", 9, color=DARK, anchor="start")

f.legend(30, 615, w=270, items=("entity", "process", "store", "main", "flow", "boundary"),
         main_label="Request flow (numbered)")

for i, line in enumerate((
        "Nothing runs on a host without an approval minted for that exact action: the assistant never holds a node key, and the node's AI investigation loop has no path to the executor.",
        "The executor checks its own policy and the approval again, uses each approval once and runs fixed commands, never a shell. It refuses protected accounts, services, addresses",
        "and files whatever the approval, records the prior state before any change, and reports what changed, what was already in place and what failed. Request undo pre-fills the",
        "inverse action with the request ID; it needs its own reason and approval. Live or dry-run is one fleet-wide setting on the orchestrator (Settings tab), signed into each approval; dry-run results list the commands and current state.")):
    f.t(30, 855 + i * 15, line, 9, color=GREY, anchor="start", italic=True)

f.save(sys.argv[1])
