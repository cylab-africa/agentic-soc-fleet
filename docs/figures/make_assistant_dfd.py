"""Level 1 data flow diagram of the SIEM AI Assistant (3.0 in the architecture
diagram). Used in assistant/README.md.

Usage: python3 make_assistant_dfd.py out.svg
Render: chrome --headless --window-size=1300,870 --force-device-scale-factor=3 \\
        --screenshot=SIEM_AI_Assistant_Data_Flow.png out.svg"""
import sys

from dfd_style import Figure

f = Figure(1300, 870, "SIEM AI Assistant (Level 1 Data Flow Diagram of 3.0)")

f.boundary(290, 140, 810, 650, "Orchestrator: SIEM AI Assistant (3.0)", 304, 772)

# ---------------------------------------------------------------- external entities
f.entity(330, 50, 640, 64, "Elastic Security", "Elasticsearch and Kibana: alerts, triage and investigation reports, AI cases")
f.entity(1120, 205, 160, 80, "Model endpoint", "the investigator's\nmodel")
f.entity(40, 215, 210, 80, "Analyst", "browser, from the analyst subnet;\nsigns in with an Elastic password\nand an authenticator app code")

# ---------------------------------------------------------------- processes
f.process(330, 190, 230, 170, "3.1", "Web backend",
          "soc_assistant.py, TCP 8443:\nchecks the two-factor code;\ngrants an API key on the\nanalyst's behalf, held in\nmemory only; every SIEM\ncall uses it")
f.process(660, 190, 260, 110, "3.2", "Chat worker",
          "chat_worker.py, one process per\nquestion; the analyst's key on\nstdin; read-only query tools")
f.process(660, 335, 260, 120, "3.3", "Run service",
          "siem-ai-run, the investigator's\naccount: correlate.py, investigate.py\n(Run analysis, Investigate this report,\nInvestigate now, Open case)")
f.process(660, 480, 260, 110, "3.4", "Settings service",
          "siem-ai-settings, the investigator's\naccount: reads and changes its\n.env and the analyst notes")
f.process(660, 620, 260, 110, "3.5", "Directive and remediation",
          "operator-directive.js queues directives;\nremediate-mint.js (root, no network) mints\nsingle-use remediation approvals; ledger")

# ---------------------------------------------------------------- data stores
f.store(330, 410, 230, 56, "D3", "Report spool", "node reports (read-only)")
f.store(330, 490, 230, 62, "D6", "Investigator memory", "memory files, analyst\ndecisions (read-only)")
f.store(330, 575, 230, 62, "D8", "Two-factor store", "totp.json: app secrets, on/off\n(the assistant's account only)")
f.store(330, 660, 230, 62, "D1", "Fleet state", "fleet.db: bindings, queue,\nremediation, ledger")
f.store(940, 505, 150, 62, "D7", ".env and notes", "the investigator's\nsettings")

# ---------------------------------------------------------------- flows: analyst and Elastic
f.flow([(250, 255), (330, 255)], main=True, both=True)
f.t(270, 278, "HTTPS", 9.5)
f.flow([(395, 190), (395, 114)], main=True, both=True)
f.t(402, 162, "SIEM queries, case\ncomments and closes", 9.5, anchor="start")
f.flow([(560, 240), (660, 240)], main=True)
f.t(610, 220, "question and\nthe analyst's key", 9.5)
f.flow([(735, 190), (735, 114)], main=True, both=True)
f.t(742, 162, "read-only\nqueries", 9.5, anchor="start")
f.flow([(920, 245), (1120, 245)], both=True, dashed=True)
f.t(1020, 237, "chat", 9.5)

# ---------------------------------------------------------------- flows: requests from 3.1
f.flow([(560, 280), (615, 280), (615, 390), (660, 390)])
f.t(638, 370, "run\nrequest", 9.5)
f.flow([(560, 300), (595, 300), (595, 535), (660, 535)])
f.t(628, 514, "settings,\nnotes", 9.5)
f.flow([(560, 320), (575, 320), (575, 675), (660, 675)])
f.t(618, 655, "directive,\nremediation", 9.5)

# run service and settings service
f.flow([(920, 360), (950, 360), (950, 114)], both=True)
f.t(957, 300, "the investigator's\nkey: alerts,\nreports, cases", 9.5, anchor="start")
f.flow([(920, 420), (1200, 420), (1200, 285)], both=True, dashed=True)
f.t(1150, 412, "investigations", 9.5)
f.flow([(920, 535), (940, 535)], both=True)
f.flow([(660, 700), (560, 700)])

# reads of local fleet data (read-only)
for cy in (438, 521, 606, 691):
    f.flow([(330, cy), (312, cy), (312, 335), (330, 335)])

f.legend(40, 335, w=210, items=("entity", "process", "store", "main", "flow", "model"),
         main_label="Analyst's session or key", model_label="Model calls")

for i, line in enumerate((
        "Sign-in takes the Elastic password and, unless an administrator turned two-factor sign-in off (Settings tab), "
        "a code from an authenticator app; analysts without one set it up at sign-in.",
        "Every analyst write is previewed first. Case comments and closes use the analyst's own Elastic key; runs, "
        "settings, analyst notes, directives and remediation requests go through request files or tools.",
        "Remediation needs the remediator role (superusers hold it); see the remediation diagram. The backend's own "
        "credential can only grant API keys and reads no data.")):
    f.t(40, 815 + 15 * i, line, 9, anchor="start", color="#595959", italic=True)

f.save(sys.argv[1])
