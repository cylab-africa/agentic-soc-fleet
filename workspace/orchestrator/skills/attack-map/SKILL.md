---
name: attack-map
description: Maps a completed node investigation report (its findings and
  response/remediation steps) to MITRE ATT&CK Enterprise tactics, techniques,
  and mitigations. Invoked by the report-sink on report receipt, before the
  report is shipped to the Kibana dashboards. Emits a single strict JSON object
  to a file and nothing else.
metadata:
  author: <MAINTAINER>
---

# MITRE ATT&CK Mapping

> **v0.2 note.** The report-sink no longer invokes this as an agent skill. It
> now performs the mapping as a direct, tool-less model call whose system
> prompt mirrors the rules below (see `docs/10-report-dashboards.md` §6). This
> file is retained as the reference prompt and for any manual/agent use.

This skill annotates an investigation report with MITRE ATT&CK so the dashboards
can pivot findings by tactic and technique. It is a labelling step only: it does
not investigate, re-open, or change the report, and it never performs
remediation.

The report-sink invokes this skill with a directive that contains the full
report text and names an **output file path**. Read the report, map it, and
write the JSON object defined below to that path. Write **nothing else** — no
prose, no explanation, no Markdown fences. The file must be valid JSON on its
own so the sink can parse it; any extra text makes the mapping unusable and the
report ships without ATT&CK fields.

## What to map

Map two things from the report:

1. **Findings → techniques.** For each attacker behaviour the report actually
   evidences (not every service mentioned), identify the MITRE ATT&CK
   **Enterprise** technique or sub-technique it corresponds to. Map observed or
   corroborated behaviour, not speculation: if the report explicitly says an
   alert was *uncorroborated*, a *false positive*, or attributable to the
   fleet's own automation, do **not** emit a technique for it.
2. **Response/remediation steps → mitigations.** For each recommended or
   performed response step, identify the ATT&CK **mitigation** (M-series) it
   realises, when one applies.

## Rules

- Use **ATT&CK Enterprise** only. Record the matrix version you used in
  `attack_version` (e.g. `v16`).
- Technique IDs must be real and well-formed: `T` followed by four digits, with
  an optional `.` and three-digit sub-technique (e.g. `T1046`, `T1021.001`).
  Mitigation IDs are `M` followed by four digits (e.g. `M1031`).
- Each technique carries the ATT&CK **tactic(s)** it sits under, written as the
  tactic ID and name (e.g. `TA0007 Discovery`).
- **Precision over recall.** If you are unsure a technique truly applies, omit
  it. Never invent an ID or guess a mapping to fill the table. An empty list is
  a valid, correct answer when the report evidences no attacker technique.
- Keep `evidence` to a short phrase quoting what in the report justified the
  mapping, so an analyst can audit it.

## Output schema

Write exactly this shape to the output file:

```json
{
  "attack_version": "v16",
  "techniques": [
    {
      "id": "T1046",
      "name": "Network Service Discovery",
      "tactics": ["TA0007 Discovery"],
      "evidence": "nmap TCP/UDP scan of exposed services"
    },
    {
      "id": "T1021.001",
      "name": "Remote Services: Remote Desktop Protocol",
      "tactics": ["TA0008 Lateral Movement"],
      "evidence": "external probing of exposed RDP on TCP/3389"
    }
  ],
  "mitigations": [
    {
      "id": "M1031",
      "name": "Network Intrusion Prevention",
      "for": "restrict RDP to approved VPN/management ranges"
    }
  ]
}
```

If the report evidences no attacker technique (for example a benign
Delivery-Optimization alert, or an alert the node attributed to the fleet's own
runtime), write `{"attack_version": "v16", "techniques": [], "mitigations": []}`.
