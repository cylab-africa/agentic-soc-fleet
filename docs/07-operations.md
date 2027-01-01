# Operations

## Alert to case to finding

Day to day, the fleet runs unattended:

1. Every hour the SIEM AI investigator correlates new alerts by host, closes
   benign and false-positive alerts, investigates the rest and opens a Kibana
   case for each malicious or inconclusive host (tags `ai-investigation`,
   `host:<name>`).
2. Every few minutes (default 5) the case dispatcher queues, for each open AI
   case whose host is an enrolled node, one directive with the case's new
   alerts. Alerts attached while that directive is still undelivered merge
   into it; later alerts go out as a new task. Severity sets how long an
   undelivered directive waits (72, 48, 24 or 12 hours); an expired one is
   reported on the case, not resent.
3. The node fetches the directive, investigates, and reports. The report sink
   adds the finding to the case as a comment.
4. An analyst reviews the case, in Kibana or the SIEM AI Assistant, and closes
   it. The fleet never closes cases.

Cases are routed to a node by identity, not by name. Each node reports its
machine ID at enrollment, which Elastic Agent reports as `host.id` on every
event (Linux `/etc/machine-id`, Windows `MachineGuid`, macOS hardware UUID). The
dispatcher reads `host.id` from the case's alerts and sends the case to the one
node with that machine ID, so a host renamed by its administrator, or given a
new DHCP lease, still gets its cases. Names are the fallback, for alerts
without `host.id` and nodes enrolled before nodes sent one: the case's host tag
and `host.name`, matched without case against every name the node has had
(nodes report their current name on each poll). A name match is refused when
the alerts' `host.id` belongs to another machine, since the name may have been
reused. Nothing is guessed: a case that matches no node, or more than one, is
logged as unroutable.

Unroutable cases are in `journalctl -u agentic-fleet-case-dispatch`, with the
reason. `HOST_NODE_OVERRIDES` in `/etc/agentic-fleet/siem/case-dispatch.env`
sends a host's cases to a given node (`host=node-0123abcd4567`), overriding
both. The AI Fleet tab shows each node's machine ID, its enrolled name when it has
been renamed, and warnings for a machine ID shared by two nodes (a cloned
image: regenerate the ID on the clones and re-enroll them) or one that changed
since enrollment (kept; re-enroll the node if it really changed). Renames and
machine-ID changes are recorded in the ledger (`rename`, `host-id`,
`host-id-mismatch`).

## Asking a node for more

From the SIEM AI Assistant:

- **AI Fleet > Send directive:** a free-form objective for one node. Preview it,
  then queue it. The ledger records it under your name.
- **Case > Send to node** (shown when the case's host is enrolled): the same,
  with the case's title and report attached as untrusted data. The finding is
  posted to the case.

Directives are read-only: a node cannot change the host while investigating,
whatever the directive says.

A node report with no case (a directive sent from the AI Fleet tab) can be
escalated with **Open case…** on the report: the assistant previews the case,
then opens it in Kibana under your name with the report as its description.
A triage report's page says whether it was investigated and, if not, why:
for example a `malicious` verdict whose confidence is not in
`INVESTIGATE_MIN_CONFIDENCE`, a host still in its `INVESTIGATE_COOLDOWN_HOURS`
window, or its place in the investigation queue. Any of them can be
investigated at once with **Investigate this report**.

When you close an AI case, the Close dialog asks for a disposition: true
positive, authorized (a penetration test, admin work, a deployment), false
positive, benign, or undetermined. The case is tagged
`disposition:<choice>`, and a "Disposition:" line is added to your closing
comment. Within about 15 minutes the comment is proposed as an analyst note.

**Investigation queue.** Triage runs hourly; investigation runs on its own every
5 minutes and takes reports from a queue, one at a time, the most urgent first:
verdict and confidence, then alert severity and the host's criticality, plus
`INVESTIGATE_QUEUE_AGING` points per hour waited. At most
`MAX_INVESTIGATIONS_PER_HOUR` (default 3) start in an hour. New reports on a host
that is waiting, or in its cooldown, join its entry and are investigated
together. A malicious report with high confidence does not wait for the cooldown,
and an analyst's request goes first and is outside the limit. The queue is on the
**Run Analysis** page, where **Investigate now** starts a waiting host's
investigation at once (refused, with nothing changed, while another
investigation runs); it then appears under **Recent Runs**.

When a later investigation changes a host's verdict, the open AI case follows
it: its `verdict:` tag, and its title while it still starts with `[AI]`, change
to the latest verdict in either direction. A title an analyst edited is kept,
and severity never drops.

**Analyst Notes** (Memory page) are what you want the AI to know. A note lasts
until you remove it or its end date, and goes only to the hosts, host IP ranges
and alert names it is about; a note without any goes into every report. **Host
IP ranges** are the addresses of the SOC's own hosts the note is about. For
activity with an outside address, such as an authorized scanner, a
penetration-test box or a VPN range, use **Traffic with these addresses**: the
note then reaches any host whose alerts involve those addresses (leave Hosts
empty for every host). A note whose host ranges hold none of the hosts triage
reported on in the last 30 days is flagged on the page, with a button to move
the ranges to traffic addresses. Comments
on closed AI cases are proposed as notes, or as updates of notes you have, to
accept, edit or dismiss (nothing is proposed when a note already covers the case; a proposal
whose scope would miss the case it came from is corrected first, and says so), and similar
notes are suggested for merging (the merged note never covers more than the
originals, which can be restored). Each note shows how many verdicts rested on
it; one unused for 30 days is marked for review, never removed.

**Closure hold.** When an analyst closes an AI case, later investigations that
repeat it do not reopen it: for `ANALYST_NOTE_DAYS` (default 7), an
investigation that shares a detection rule (by name) or a verified indicator
with the closed case opens a new case only if its verdict is
`likely_malicious` or `confirmed_malicious`. Other activity on the same host
is not held back, and neither is an on-demand run (**Investigate this report**,
`investigate.py --report` or `--host`): the analyst asked for it. The host's own
name and addresses never count as a shared indicator, and neither do the rules
that only copy alerts into the Security alerts index ("Endpoint Security" for
Elastic Defend, the External Alerts rules for integrations): the source
alert's own rule name is what counts. A held-back report says
so ("No case opened") and names the closed case and what it shares.

An investigation that opened no case can get one with **Open case…** on the
investigation report. **Open case…** has the investigator open
the case with its own account, with the alerts attached, recorded under your
name, so the case dispatcher sends it to the host's node like any other AI case.
If the host already has an open AI case, the report is added to it instead.

The assistant also offers **Run Analysis** (start the investigator now),
**Chat** (questions answered with read-only SIEM queries that run with your own
Elastic privileges), **Memory** (the investigator's memory and the analyst notes),
and **Settings** (superusers can change the investigator's settings). See
[`assistant/README.md`](../assistant/README.md).

## Remediation

Analysts remediate nodes from the SIEM AI Assistant. Nobody signs in to the
compromised host, and nobody needs a shell on the orchestrator. On a new
install, every node's executor is dry-run.

> **Remediation can be turned off.** Re-run the orchestrator installer with
> `--no-remediation` for a read-only deployment: the assistant offers no
> remediation, nothing is signed and nothing is delivered. Install nodes with
> `--no-remediation` (Windows: `-NoRemediation`) to leave out their executor
> entirely. `--remediation` turns it back on. See
> [Read-only deployments](../README.md#read-only-deployments).

![Remediation, level 1 data flow: an analyst with the remediator role requests an action with a reason in the SIEM AI Assistant (1.0), which checks the privilege with the analyst's own key and writes a request file (D1); the root minting service (2.0, no network) checks it against the policy and mints a single-use approval with the node's key (D2); the enqueue service (3.0) queues it in the fleet state (D3); the poll server (4.0) hands it to the node's poll client (5.0) on its next poll; the executor (6.0) checks its policy and the approval again, uses it once, refuses protected objects, records the prior state in its evidence store (D5) and runs fixed commands on the host only if live. Results and the executor's state return on the next poll and show on the AI Fleet tab; Request undo sends the inverse action, which restores what the evidence recorded. A contained host reaches only the orchestrator, the allowlist, its model endpoint, DNS and DHCP, and releases itself if it never reached the orchestrator within 10 minutes.](figures/Remediation_Data_Flow.png)

### Who can remediate

The orchestrator installer creates the Elastic role
**`agentic-fleet-remediator`**. It grants one application privilege,
`agentic-fleet:remediate`, and nothing else. Assign it in Kibana (Stack
Management > Users) in addition to an analyst's usual roles. Elastic
superusers hold every application privilege, so they need no extra role. The
assistant checks the privilege with the analyst's own session key on every
request.

Signing in to the assistant itself takes a code from the analyst's
authenticator app unless an administrator turned
[two-factor sign-in](../assistant/README.md#two-factor-sign-in) off.

### Actions

Each node runs the actions in its policy (`transport/node/policy.json`,
version 3) that exist on its platform, and reports them to the orchestrator;
the assistant offers each node only those. A node still on an older executor
is offered containment only until its installer is re-run. The catalogue is
host commands only: accounts, groups, services, tasks and files on the node
itself, never Active Directory, an identity provider, a database or a cloud
service.

Every action that changes state records the state before it, keeps a copy of
anything it edits, and has an undo that puts back exactly what it recorded.
**Request undo** in the history pre-fills that undo; it needs its own reason
and its own single-use approval. Running an action that is already in effect
changes nothing and reports **no-change**.

| Action | Arguments | Linux | macOS | Windows | Undo |
|---|---|---|---|---|---|
| **Contain host** | none (the allowlist is set at install) | ✓ | ✓ | ✓ | Release host |
| **Block IP address** | `ip` (IPv4, IPv6 or CIDR; at least /8 or /16), `direction` | ✓ | ✓ | ✓ | Unblock IP address |
| **Block domain** | `domain` | ✓ | ✓ | ✓ | Unblock domain |
| **Stop process** | `pid`, `start_time` (UTC, as Elastic's `process.start`), optional `exe_sha256`, optional `tree` | ✓ | ✓ | ✓ | none |
| **Disable service** | `name`; macOS optional `domain` (`system`, `gui`, `user`) and `uid` | ✓ | ✓ | ✓ | Enable service (restores the recorded start type) |
| **Quarantine file** | `path` | ✓ | ✓ | ✓ | Restore file |
| **Disable local account** | `user` | ✓ | ✓ | ✓ | Enable local account |
| **End user sessions** | `user` | ✓ | ✓ | ✓ | none |
| **Remove administrator rights** | `user`, `group` (`sudo`, `wheel`, `admin`, `Administrators`) | ✓ | ✓ | ✓ | Restore administrator rights |
| **Require password change** | `user` | ✓ | ✓ | ✓ | Cancel password change |
| **Revoke SSH key** | `user`, `fingerprint` (`SHA256:…`) | ✓ | ✓ | ✓ (Windows OpenSSH) | Restore SSH key |
| **Disable scheduled task** | `kind` (`cron`, `systemd_timer`, `windows_task`), `name` or `line_sha256` | ✓ cron, systemd | ✓ cron | ✓ Task Scheduler | Enable scheduled task |
| **Disable launch item** | `label` | | ✓ | | Enable launch item |
| **Disable autorun entry** | `location` (Run, RunOnce, their WOW64 keys, the user's keys, the Startup folders), `name`, optional `user` | | | ✓ | Restore autorun entry |
| **Restore security agent** | `name` (one of the node's `SECURITY_AGENTS`) | ✓ | ✓ | ✓ | none |
| **Restore audit policy** | none (re-applies the baseline captured at install) | ✓ auditd | | ✓ auditpol | Revert audit policy |

Notes on individual actions:

- **Stop process** checks the start time (within 2 seconds) and, if given, the
  executable's hash before it signals anything, so a reused process ID is
  refused. Linux and macOS send TERM, then KILL after 5 seconds; Windows stops
  the process with `Stop-Process -Force`. `tree` stops the children first.
- **Block IP address** rules carry a tag (`agentic-fleet-block` comment on
  iptables, the `agentic_fleet_in`/`_out` pf tables, the `agentic-fleet-block`
  Windows Firewall group). Linux and macOS executors put them back after a
  reboot from `blocks.json`; Windows Firewall keeps them itself.
- **Block domain** adds `0.0.0.0` and `::` lines for the domain inside a marked
  block of the hosts file. Software that resolves names itself (DNS over HTTPS,
  a hard-coded resolver) bypasses it: use it with **Block IP address**, not
  instead of it.
- **Quarantine file** moves the file into the executor's own quarantine
  directory (root or SYSTEM only, no execute permission, never under a web
  root), recording its hash, owner, mode and times. Restore file puts it back
  with them, and refuses if something new is at that path.
- **Disable local account** locks the password and expires the account on Linux
  (`usermod -L`, `chage -E 0`), uses `pwpolicy disableuser` on macOS and
  `Disable-LocalUser` on Windows.
- **Require password change** never sees a password: it marks the password
  expired (`chage -d 0`, `pwpolicy newPasswordRequired=1`, Windows "user must
  change password at next logon").
- **Revoke SSH key**, **Disable scheduled task** (cron) and **Block domain**
  comment out or add lines tagged with the request ID, keeping a copy of the
  file first. A cron line is chosen by the SHA-256 of the exact line
  (`printf '%s' "<line>" | sha256sum`).
- **Disable launch item** and **Disable autorun entry** move the plist or the
  Startup item aside, or export the registry value before removing it, into
  the evidence directory.

### Evidence

On Linux and macOS each change is recorded in
`/var/lib/agentic-fleet-exec/evidence/<request ID>/` (macOS:
`/var/db/agentic-fleet-exec/evidence/`); on Windows in
`%ProgramData%\agentic-fleet\exec\evidence\`. Only root or SYSTEM and
Administrators can read it. `record.json` holds the action, its arguments, the
prior state, what changed and the undo; copies of edited files sit beside it
with their SHA-256, owner, mode and times. An undo marks the record as undone,
so a second undo changes nothing. Quarantined files are in `quarantine/` next
to it. Nothing is deleted automatically.

The **containment allowlist** is the `host:port` list asked for by the
orchestrator installer, normally Elasticsearch (9200) and Fleet Server (8220),
so the host's telemetry keeps flowing while it is contained. It is saved in
`/etc/agentic-fleet/remediation.env`; re-run the installer to change it. The
analyst cannot change it per request.

### Steps

1. Open **Fleet**, then **Remediate** on the node's row. From a case whose
   host is enrolled, use **Remediate &lt;host&gt;** instead, so the request is
   linked to the case.
2. Choose the action, fill in its arguments (each field shows the form it
   expects), and give a reason. The ledger records the reason with your name.
3. **Preview.** It shows the exact action, the commands the node runs on its
   platform, whether the executor is live or dry-run, and any warnings, such as
   an action that cannot be undone.
4. **Request.** The orchestrator approves exactly that action, once. The node
   fetches it on its next poll (every 5 minutes by default) and reports the
   result on the poll after that. The result lists what changed, what was
   already in place, what failed, and the state recorded before the change. A
   dry-run result lists the commands and the current state instead.
5. **Undo**, if needed: **Request undo** on the finished request in the history
   opens the undo action with the request ID filled in. Give a reason, preview
   and request it like any other action.

### The containment lockout guard

When a host is contained, its executor checks every minute that it can still
reach the orchestrator's poll port. If the orchestrator was **never** reachable
within 10 minutes of containment, the node releases itself, so a wrong
allowlist cannot cut it off for good. The AI Fleet page then shows
**auto-released**, and the ledger records `containment-auto-release`. Once the
orchestrator has been reached, the host stays contained until an analyst
releases it.

### How a request is approved


![Remediation approval sequence. The analyst requests an action with its arguments and a reason in the SIEM AI Assistant, which checks the remediate privilege with the analyst's own key and writes a request file. The minting service, running as root with no network, checks the policy and the argument types, signs the fleet's live or dry-run mode into the request and mints a single-use approval with the node's key. The enqueue service checks that the node is enrolled under that host name and queues the request in the fleet state. On its next poll the node's poll client receives the request and the approval and hands them to the local executor, which checks the policy again, checks that the approval is bound to this exact request and uses it once, refuses protected objects, records the prior state and runs fixed commands only if live. The result returns on the next poll, is recorded in the ledger and shows on the AI Fleet tab. Request undo sends the inverse action along the same path with its own reason and approval.](figures/Remediation_Approval_Sequence.png)

The assistant runs as the service account and never holds a node key. It
writes the request to `/var/lib/agentic-fleet/remediation/requests/`. Then:

1. `agentic-fleet-remediate-mint` runs as root, with no network access. It
   checks the request against the policy and the argument types, takes the
   containment allowlist from `remediation.env`, and mints a single-use HMAC
   approval with the node's key from `/etc/agentic-fleet/exec-keys/`.
2. `agentic-fleet-remediate-enqueue` runs as the service account. It checks
   that the node is enrolled under that host name and queues the request in the
   fleet state.
3. The poll server hands the request to the node. The node's poll client
   passes it to the local executor. The executor checks the policy and the
   approval again, uses the approval once, and runs the fixed command only if
   it is live.

A refusal at any step appears in the request's history with the reason. The
ledger records each request, delivery and result.

### Commands each action runs

The executor runs fixed commands with each value as a separate argument (on
Windows, as a cmdlet parameter), never through a shell. The policy's `preview`
field lists them per platform, and the assistant shows them before a request
is sent. The main ones:

| | Linux | macOS | Windows |
|---|---|---|---|
| Contain host | iptables/ip6tables chains `AGENTIC_FLEET_CONTAIN_{IN,OUT,FWD}` | pf anchor `com.apple/agentic-fleet-contain`, then `pfctl -F states` | Windows Firewall rules `agentic-fleet-contain-in`/`-out`, all profiles on |
| Block IP | `iptables`/`ip6tables -I INPUT/OUTPUT … -m comment --comment agentic-fleet-block -j DROP` | `pfctl -a com.apple/agentic-fleet -t agentic_fleet_in/out -T add` | `New-NetFirewallRule -Group agentic-fleet-block` |
| Stop process | `kill -TERM`, then `kill -KILL` | `kill -TERM`, then `kill -KILL` | `Stop-Process -Force` |
| Disable service | `systemctl disable --now` | `launchctl disable` and `bootout` | `Set-Service -StartupType Disabled`, `Stop-Service` |
| Disable account | `usermod -L`, `chage -E 0` | `pwpolicy disableuser` | `Disable-LocalUser` |
| End sessions | `loginctl terminate-user` | `launchctl bootout gui/<uid>` and `user/<uid>` | `logoff <session>` |
| Remove admin rights | `gpasswd -d` | `dseditgroup -o edit -d` | `Remove-LocalGroupMember` |
| Password change | `chage -d 0` | `pwpolicy -setpolicy newPasswordRequired=1` | `PasswordExpired=1` |
| Scheduled task | cron line commented out; `systemctl disable --now <timer>` | cron line commented out | `Disable-ScheduledTask` |
| Audit policy | `auditctl -D`, `auditctl -R <baseline>` | | `auditpol /restore` |

Every decision is logged on the node (`exec_log` on Linux and macOS,
`exec-log.jsonl` on Windows), refusals included.

### On or off, live or dry-run

Administrators (Elastic superusers) control remediation for the whole fleet in
the SIEM AI Assistant, under **Settings > Remediation**:

- **On or off.** Off, analysts cannot request remediation, and the
  orchestrator neither signs nor delivers any, including requests already
  approved; nodes keep investigating. A deployment installed with
  `--no-remediation` shows remediation as not available, and the Settings tab
  cannot turn it on.
- **Live or dry-run** (**Execution**), described below.

Whether approved actions change hosts is one setting for the whole fleet, on
the orchestrator. A new
orchestrator starts in **dry-run**: approved actions are checked and described
(the commands and the host's current state), and nothing changes. **Turn
live** makes approved actions run on every node that follows the
orchestrator. The assistant logs who changed it and when.

The minting service signs the mode into each approval, so a request keeps the
mode it was approved with, and nothing between the orchestrator and the node
can change it. An analyst can also tick **Dry run only** on a single request
while the fleet is live, for example to see what an action would do first.


![Whether an approved remediation runs live or dry-run. On the orchestrator, when the request is approved: if remediation is turned off, the request is refused and nothing is signed or delivered. If the fleet's execution setting is dry-run, or the analyst ticked Dry run only on the request, the minting service signs dry-run into the approval; otherwise it signs live. Nothing between the orchestrator and the node can change the signed mode. On the node: if the host is pinned to dry-run (--exec-dry-run, or -ExecDryRun on Windows), or the approval was signed dry-run, the executor checks and describes the action, the commands and the host's current state, and changes nothing. Only an approval signed live on a host that is not pinned runs the fixed commands, recording the prior state for undo.](figures/Remediation_Live_or_Dry_Run.png)

Every node follows the orchestrator by default; nothing has to be set on each
host. A host can opt out:

- `--exec-dry-run` (Windows: `-ExecDryRun`) pins that host to dry-run,
  whatever the orchestrator says. Use it for hosts you never want changed
  remotely.
- `--exec-follow` (`-ExecFollow`) returns it to following the orchestrator.
  `--exec-live` (`-ExecLive`) is the older name and does the same.

The AI Fleet tab shows each node's effective mode: **live**, **dry-run**, or
**dry-run (pinned)**. A node still running an older executor keeps its own
local setting until its installer is re-run.

**Without the assistant:** an administrator can still mint an approval by
hand and send it on the node:

```bash
sudo node /opt/agentic-fleet-mint/mint-approval.js \
  --key-file /etc/agentic-fleet/exec-keys/<NODE_HOSTNAME>.key --intent intent.json | tee request.json
```

The commands to send it on the node are in
[06-verification.md](06-verification.md#remediation-executor-dry-run).

## Changing a node's model or settings

Re-run the node's installer, answer No to keeping the settings, and change
what you need. It keeps the enrollment unless you choose to enroll again.

## Running a penetration test

The pentest agent progresses through reconnaissance, vulnerability scanning,
exploitation and reporting, using the skills in
[`workspace/pentest-agent/`](../workspace/pentest-agent/). The operator
describes the job in the chat and approves the scope the agent drafts (hosts,
ports, exclusions, what may be exploited). The agent then works without asking
at each step, but stops for approval before a destructive action. It has no
default target, and the scope firewall blocks any host outside the scope. See
[05-pentest-agent-setup.md](05-pentest-agent-setup.md).

## Red/blue feedback loop

When a pentest runs against hosts the SIEM monitors:

1. The pentest agent logs its attack timeline
   (`evidence/current/report/attack-timeline.txt`).
2. The SIEM raises alerts; the investigator opens cases; nodes investigate.
3. The operator asks the pentest agent to compare its timeline with the
   alerts and cases: what was detected, what was missed, what was a false
   positive.
4. The gaps inform SIEM rule changes.

Alerts from authorized pentest hosts are expected activity during the test.
Record the hosts and the test window as analyst notes in the SIEM AI Assistant
so their alerts are judged in that light, rather than hard-coding addresses. A
permanent scanner or other SOC infrastructure belongs in `SOC_COMPONENTS`
instead (see [What the AI knows about this SOC](#what-the-ai-knows-about-this-soc)).

## What the AI knows about this SOC

Triage, investigation, Chat and every node investigation are told which of the
SOC's own components to expect, so the SOC's own services and connections are
not reported as unexplained persistence. Nothing needs maintaining: the context
is worked out at the start of each run from what is already on the orchestrator.

| Fact | Source |
|---|---|
| Orchestrator name, addresses, fleet networks | `/etc/agentic-fleet/orchestrator.env` (installer answers) and the host's own addresses |
| SIEM AI Assistant port and analyst subnet | `/etc/agentic-fleet/assistant/assistant.env` |
| Elasticsearch, Kibana and model endpoint | The investigator's `.env` |
| Enrolled nodes: name, addresses, enrollment and latest re-enrollment, last poll | The fleet's `fleet.db` (read-only) |
| What the fleet creates on the orchestrator and on each node OS | `/etc/agentic-fleet/fleet-footprint.json` (from `transport/node/fleet-footprint.json`, installed with the fleet) |
| Anything else (a GPU model server, a VPN gateway) | `SOC_COMPONENTS` in Settings, Host context: entries separated by `;`, each a name or address and then what it is |

A node's address identifies it only when the address is inside a fleet network
and no other node, and not the orchestrator, reports it. Remote nodes report
home or hotel addresses (192.168.1.10, say) that other hosts may share, so they
are recognized by name; their other addresses are listed as not evidence.

When the host being judged is the orchestrator, an enrolled node or a listed
component, the model is told so, with what the SOC's software creates on that
host (narrowed to the node's OS when Elastic Fleet reports it), and the case
report says so in a **Deployment context** section. The rules given to the
model keep it checking path, time, account and command line: fleet-named
services on a host that never enrolled, or changed at a time when the fleet's
installer was not running, stay suspicious. The installers record when they run
(`install-times`, in `/etc/agentic-fleet` or `%ProgramData%\agentic-fleet`), and
nodes report it when they poll, so an upgrade or reinstall is not taken for
tampering.

Each node also describes its own fleet software to its model, from the
`fleet-footprint.json` installed with its code, the orchestrator address in its
settings and its certificate's issue time (its enrollment).

To see exactly what the models are given:

```bash
python3 /opt/siem_ai_investigator/investigate.py --deployment-context            # Chat's view
python3 /opt/siem_ai_investigator/investigate.py --deployment-context <host-or-ip>
```

`DEPLOYMENT_CONTEXT=false` turns it off. Use analyst notes for what only people
know, such as a penetration test window.

## Report dashboards

The report sink can ship each node report to an Elasticsearch index for Kibana
dashboards, with optional MITRE ATT&CK mapping. Off by default; see
[10-report-dashboards.md](10-report-dashboards.md).

## Rotating secrets

| Secret | How |
|---|---|
| Report-ingest token | Delete `/etc/agentic-fleet/mcp-tls/report-ingest.token` and re-run the orchestrator installer (it generates a new one), then re-run each node installer with `--reenroll` (`-Reenroll`): enrollment brings the new token |
| Enrollment secret | In the SIEM AI Assistant, **AI Fleet > Add a Node > Show the enrollment secret**, then **Generate a new one** or **Set one…** (administrators). It applies to the next enrollment with no restart, and each view and change is logged. Or write a new value into `/etc/agentic-fleet/enrollment.secret`. Enrolled nodes are unaffected |
| Node key and certificate | Re-run the node installer with `--reenroll` (`-Reenroll`) |
| Remediation key | Re-run the node installer with `--reenroll` (`-Reenroll`): the node generates a new key and registers it, replacing `/etc/agentic-fleet/exec-keys/<NODE_HOSTNAME>.key` |
