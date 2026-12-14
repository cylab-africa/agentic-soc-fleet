"""Level 1 data flow diagram of the SIEM AI analyst pipeline (1.0 in the
architecture diagram). Used in docs/01-introduction.md.

Usage: python3 make_analyst_dfd.py out.svg
Render: chrome --headless --window-size=1300,900 --force-device-scale-factor=3 \\
        --screenshot=SIEM_AI_Analyst_Data_Flow.png out.svg"""
import sys

from dfd_style import GREY, Figure

f = Figure(1300, 900, "SIEM AI Analyst Pipeline (Level 1 Data Flow Diagram of 1.0)")

# ---------------------------------------------------------------- external entities
f.entity(30, 60, 230, 64, "Endpoints and sensors", "Elastic Defend, security integrations")
f.entity(520, 52, 220, 58, "Cron scheduler", "1.0 hourly; 2.0 every 5 minutes")
f.entity(1040, 52, 230, 76, "SOC analyst", "Kibana, and the SIEM AI Assistant:\nRun analysis, Open case,\nanalyst notes")
f.entity(565, 335, 150, 64, "Model endpoint", "Ollama or a cloud\nAPI")
f.entity(30, 560, 230, 64, "Reputation services", "AbuseIPDB, VirusTotal\n(optional; 1.0 and 2.0)")

# ---------------------------------------------------------------- processes
f.process(290, 300, 215, 135, "1.0", "Correlate alerts",
          "correlate.py: one verdict\nper host; closes benign\nand false-positive alerts")
f.process(775, 300, 235, 135, "2.0", "Investigate incident",
          "investigate.py: 13 read-only\nquery tools; one at a time from\nthe queue, most urgent first;\nverdict checked against its conclusion")
f.process(1060, 300, 210, 135, "3.0", "Publish case",
          "Kibana Cases API: open or comment;\ntitle and tag follow the verdict;\nheld back when an analyst closed a\ncase for the same rule or indicator")
f.process(440, 690, 260, 90, "4.0", "Read, append, rotate memory", "siem_common.py, file lock")

# ---------------------------------------------------------------- data stores
f.store(30, 320, 205, 80, "D1", "Elastic SIEM indices", "alerts, telemetry, threat intel;\nFleet host context")
f.store(530, 180, 220, 50, "D2", "Checkpoint, queue", ".correlate_state.json,\n.investigate_queue.db")
f.store(445, 490, 250, 50, "D3", "Correlation reports", "siem-host-correlations")
f.store(445, 580, 250, 50, "D4", "Analyst notes", ".standing_notes.json, .note_suggestions.json")
f.store(1040, 560, 230, 50, "D5", "Investigation reports", "siem-host-investigations")
f.store(1060, 180, 210, 50, "D6", "Security cases", "Kibana Cases, tag ai-investigation")
f.store(440, 815, 260, 46, "D7", "Memory", "MEMORY.md, memory/YYYY-MM-DD.md")

# ---------------------------------------------------------------- flows
# telemetry into the SIEM
f.flow([(100, 124), (100, 320)])
f.t(108, 225, "alerts, telemetry,\nindicators", 9.5, anchor="start")
# scheduler
f.flow([(520, 82), (397, 82), (397, 300)])
f.flow([(740, 82), (880, 82), (880, 300)])
f.t(460, 75, "hourly", 9.5)
f.t(810, 75, "every 5 minutes", 9.5)
# checkpoints
f.flow([(450, 300), (450, 205), (530, 205)], both=True)
f.flow([(820, 300), (820, 205), (750, 205)], both=True)
f.t(640, 248, "checkpoint (1.0), queue (2.0)", 9.5)
# 1.0 <-> SIEM
f.flow([(235, 345), (290, 345)])
f.flow([(290, 388), (235, 388)])
f.t(262, 332, "alerts,\nevents", 8.5)
f.t(262, 372, "close", 8.5)
# 2.0 <-> SIEM (query tools, closes)
f.flow([(940, 300), (940, 150), (200, 150), (200, 320)], both=True)
f.t(570, 144, "seed alerts, query tool results (capped CSV); closes benign and false-positive alerts", 9.5)
# model calls
f.flow([(505, 355), (565, 355)])
f.flow([(565, 385), (505, 385)])
f.t(535, 349, "prompt", 8.5)
f.t(535, 400, "verdict", 8.5)
f.flow([(775, 355), (715, 355)])
f.flow([(715, 385), (775, 385)])
f.t(745, 349, "step", 8.5)
f.t(745, 400, "tool calls", 8.5)
# reports
f.flow([(395, 435), (395, 515), (445, 515)], main=True)
f.t(402, 470, "one report\nper host", 9.5, anchor="start")
f.flow([(695, 515), (840, 515), (840, 435)], main=True)
f.t(760, 508, "qualifying reports", 9.5)
f.flow([(990, 435), (990, 585), (1040, 585)], both=True)
f.t(1000, 470, "report, evidence;\ncooldown check", 9.5, anchor="start")
# analyst notes
f.flow([(445, 605), (345, 605), (345, 435)])
f.flow([(695, 605), (910, 605), (910, 435)])
f.t(570, 650, "read by both stages; matched by host, alert name or traffic address", 9.5)
f.t(560, 662.5, "2.0 proposes notes from closed cases for analysts to accept", 9.5)
f.flow([(1270, 110), (1288, 110), (1288, 660), (720, 660), (720, 620), (695, 620)], dashed=True)
f.t(1280, 652, "analyst notes (the Assistant's settings service)", 9.5, anchor="end")
# publish
f.flow([(1010, 345), (1060, 345)], main=True)
f.flow([(1060, 395), (1010, 395)])
f.t(1035, 338, "verdict", 8.5)
f.t(1035, 410, "case ID", 8.5)
f.flow([(1165, 300), (1165, 230)], both=True)
f.t(1173, 262, "find, open, comment;\nread closed cases", 9, anchor="start")
f.flow([(1165, 180), (1165, 128)], both=True)
f.t(1173, 152, "cases to review; closes", 9, anchor="start")
# on demand
f.flow([(1040, 112), (1000, 112), (1000, 300)], dashed=True)
f.t(992, 170, "Run analysis:\n--report,\n--now,\n--open-case", 9, anchor="end")
# memory
f.flow([(320, 435), (320, 735), (440, 735)], both=True, color="#C55A11")
# reputation lookups (optional)
f.flow([(260, 592), (275, 592), (275, 418), (290, 418)], both=True)
f.t(268, 545, "IP and hash\nlookups", 9, anchor="end")
f.flow([(950, 435), (950, 735), (700, 735)], both=True, color="#C55A11")
f.t(328, 725, "read context, write entry", 9, anchor="start", color="#C55A11")
f.t(942, 725, "read context, write entry", 9, anchor="end", color="#C55A11")
f.flow([(570, 780), (570, 815)], both=True, color="#C55A11")

f.legend(1040, 690, w=230, items=("entity", "process", "store", "main", "flow", "model"),
         main_label="Main incident flow", model_label="On demand (analyst)")

f.t(30, 878, "Both stages add the deployment context (the SOC's own components, from fleet-footprint.json and "
             "SOC_COMPONENTS) and the analyst notes to their prompts.",
    9, anchor="start", color=GREY, italic=True)
f.t(30, 890, "Replay mode (investigate.py --replay) reruns a past report with frozen analyst notes and a fixed clock, "
             "writing only to siem-replay-investigations: no alert closes, cases or memory.",
    9, anchor="start", color=GREY, italic=True)

f.save(sys.argv[1])
