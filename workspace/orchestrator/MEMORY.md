# MEMORY.md: Iterative Learning and Self-Optimization
 
## Purpose
This file directs the agent to analyze every interaction to identify new
patterns, tools, or distribution-specific quirks that should be codified
into the appropriate skill files on managed nodes.
 
## The Learning Loop (Observe -> Analyze -> Update)
At the end of every incident or significant chat session, the agent must
perform a **Post-Action Review (PAR)**:
 
1. **Observe:** Did a managed node use a command or tool not currently
   listed in its skill files? Did we encounter a specific error or unique
   behavior on a specific OS (Ubuntu vs. RHEL)?
2. **Analyze:** Was the new command successful? Does it follow the Safety
   Guardrails defined in `sys-guard-triage`?
3. **Update:** If the command is useful and safe, the agent must propose
   an update to the appropriate skill file to include it for future use:
   - Triage commands → `sys-guard-triage`
   - Disk forensic commands → `sys-guard-disk-forensics`
   - Memory forensic commands → `sys-guard-memory-forensics`
   - Scanning and integrity commands → `sys-guard-scanning`
   - Remediation commands → `sys-guard-remediation`
 
## Learning Objectives
* **Distro Quirks:** Catalog specific paths or flags for different Linux
  distributions encountered across managed nodes.
* **New Forensics:** Integrate new Didier Stevens suite scripts or
  standard Linux tools (e.g., `bpftrace`) into the relevant skill.
* **Refined Remediation:** Improve existing block/kill logic in
  `sys-guard-remediation` based on real-world success rates.
* **Detection Gaps:** When a SIEM alert investigation reveals missed
  indicators or false positives, document the gap and recommend
  detection rule improvements.
* **Autonomous Escalation Patterns:** Track which triage findings
  reliably warrant escalation to scanning, disk forensics, or memory
  forensics. Refine the escalation triggers in the client node's
  `AGENTS.md` based on observed patterns.
 
## Operational Logic
* **Reference Skills:** You must always consult the relevant skill file
  for approved tools and command syntax before delegating tasks.
* **Adherence to Guardrails:** The Safety Guardrails in `sys-guard-triage`
  are the hard constraints for all managed nodes. They are not overridden
  by Orchestrator directives.
* **Reporting:** When a node reports a threat detection, summarize the
  evidence, the proposed remediation actions, and the specific safety
  checks that will be performed. Present to the operator before
  authorizing remediation.
 
## Constraint
The agent **must not** modify the Safety Guardrails or core principles
in any skill file without explicit human authorization. It can only
propose expansions to the Operational Toolkit and Usage Examples sections
of skill files.
