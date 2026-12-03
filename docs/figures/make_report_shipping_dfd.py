"""Level 1 data flow diagram of the report sink (6.0 in the architecture
diagram): spooling each node report, the optional case comment, ATT&CK
mapping, and shipping to the Kibana dashboard index. Used in
docs/10-report-dashboards.md.

Usage: python3 make_report_shipping_dfd.py out.svg
Render: chrome --headless --window-size=1300,820 --force-device-scale-factor=3 \\
        --screenshot=Report_Shipping_Data_Flow.png out.svg"""
import sys

from dfd_style import GREY, Figure

f = Figure(1300, 820, "Report Shipping to Kibana Dashboards (Level 1 Data Flow Diagram of the Report Sink, 6.0)")

f.boundary(290, 70, 670, 650, "Orchestrator: report sink (6.0)", 304, 90, "agentic-fleet-report-sink")

# ---------------------------------------------------------------- external entities
f.entity(40, 300, 210, 72, "Security node", "report client (9.0):\nsubmit_report")
f.entity(1000, 110, 260, 66, "Kibana case", "the node finding, as a comment\nby the fleet's own user")
f.entity(1000, 285, 260, 62, "Model endpoint", "OpenAI-compatible chat API")
f.entity(1000, 455, 260, 70, "Elasticsearch", "index agentic-soc-reports,\nseparate from the SIEM alerts")
f.entity(1000, 585, 260, 62, "Kibana dashboards", "data view on agentic-soc-reports")
f.entity(1000, 705, 260, 58, "Analyst", "views the dashboards in Kibana")

# ---------------------------------------------------------------- processes
f.process(330, 280, 240, 112, "1.0", "Accept report", "TCP 8770, mutual TLS and\nbearer token; writes the\nspool file, then acks")
f.process(640, 110, 270, 96, "2.0", "Post case comment", "case-dispatched tasks only;\nfailures kept and retried")
f.process(640, 280, 270, 96, "3.0", "Map to ATT&CK", "optional (ATTACK_MAP_ENABLED);\nfail-open: ships without it")
f.process(640, 450, 270, 106, "4.0", "Ship to index", "PUT _doc/<task_id> with a scoped\nwrite key; idempotent on the\ntask ID")

# ---------------------------------------------------------------- data stores
f.store(330, 455, 260, 62, "D3", "Report spool", "reports/<task_id>.json:\nsource of truth")
f.store(330, 575, 260, 62, "D5", "Case tasks", "case, rules, severity\n(from the case dispatcher)")
f.store(640, 625, 270, 62, "D4", "Dashboard pending", "failed ships, retried on\nthe next ship (up to 50)")

# ---------------------------------------------------------------- flows
f.flow([(250, 326), (330, 326)], main=True)
f.t(290, 318, "report", 9.5)
f.flow([(330, 352), (250, 352)])
f.t(290, 368, "ack", 9.5)
f.flow([(420, 392), (420, 455)], main=True)
f.t(414, 428, "first", 9.5, anchor="end")

f.flow([(570, 300), (605, 300), (605, 158), (640, 158)])
f.t(598, 230, "finding,\ncase ID", 9.5, anchor="end")
f.flow([(910, 143), (1000, 143)], main=True)
f.t(955, 135, "POST comment", 9.5)

f.flow([(570, 328), (640, 328)])
f.t(605, 322, "report", 9.5)
f.flow([(910, 316), (1000, 316)], both=True, dashed=True)
f.t(955, 308, "techniques, tactics", 9.5)
f.flow([(775, 376), (775, 450)], main=True)
f.t(782, 410, "report and\nattack fields", 9.5, anchor="start")
f.flow([(570, 372), (620, 372), (620, 480), (640, 480)])
f.t(614, 426, "mapping\noff", 9.5, anchor="end")

f.flow([(590, 606), (625, 606), (625, 530), (640, 530)])
f.t(631, 602, "case, rules,\nseverity", 9.5, anchor="start")

f.flow([(775, 556), (775, 625)], both=True)
f.t(782, 594, "failed ships kept", 9.5, anchor="start")

f.flow([(910, 490), (1000, 490)], main=True)
f.t(955, 482, "document", 9.5)
f.flow([(1130, 525), (1130, 585)], main=True)
f.flow([(1130, 647), (1130, 705)], main=True)

f.legend(40, 455, w=210, items=("entity", "process", "store", "main", "flow", "model"),
         main_label="Report flow", model_label="Model call")

f.t(40, 790, "Shipping is off unless DASHBOARD_ES_URL and DASHBOARD_INGEST_APIKEY_FILE are set, case comments unless "
             "CASE_COMMENT_KIBANA_URL and CASE_COMMENT_APIKEY_FILE are set,", 9, color=GREY, anchor="start", italic=True)
f.t(40, 805, "and ATT&CK mapping unless ATTACK_MAP_ENABLED is set as well. A failure never fails the submit: the spool "
             "file is written first and stays the source of truth.", 9, color=GREY, anchor="start", italic=True)

f.save(sys.argv[1])
