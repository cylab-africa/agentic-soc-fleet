# Runbook: orchestrator with case dispatch and the SOC assistant

Two stages, both with `install-orchestrator.sh`, the only way to install or
upgrade a v0.2 orchestrator:

- **Part A — fresh test orchestrator.** No nodes; the SIEM AI investigator is
  already running. Installs the fleet dispatch components and the SOC
  assistant with `install-orchestrator.sh --mode full`.
- **Part B — upgrade or reinstall.** Re-running `install-orchestrator.sh` from
  a newer bundle upgrades a `v0.2-da3f643` or later install in place. A fleet
  installed before the rename (`openclaw-*` services, `/etc/openclaw`) is not
  upgraded: the script removes it, after you confirm, and installs fresh, and
  its nodes enroll again.

There is no upgrade from v0.1 or from the earlier v0.2 test bundles; v0.1 is
kept as the v0.1 baseline. The orchestrators need no git.

**Names.** Fleet services are `agentic-fleet-*` (report-sink, registration,
poll, case-dispatch, audit; on Linux nodes poll-client and exec). Settings,
certificates and secrets are in `/etc/agentic-fleet`; the queue and ledger in
`/var/lib/agentic-fleet/state`; reports in `/var/lib/agentic-fleet/reports`;
code in `~/agentic-fleet` and `~/agentic-fleet-report-sink`. Nodes install
with their own installers ([04-security-node-setup.md](04-security-node-setup.md));
no OpenClaw runs on the orchestrator or the nodes.

## 0. Build the bundle (build host)

On a machine with the repository, Node.js and npm (it builds the SOC
assistant's web UI):

```bash
deploy/make-bundles.sh worktree dist      # test build from the working copy (labeled -dirty)
# after the commit, build from the ref instead:   deploy/make-bundles.sh origin/v0.2-dev dist
scp dist/v0.2-*/orchestrator-install.tgz dist/v0.2-*/SHA256SUMS <ORCH_USER>@<ORCH_IP>:~/
```

On the orchestrator:

```bash
cd ~ && sha256sum -c --ignore-missing SHA256SUMS   # expect: orchestrator-install.tgz: OK
rm -rf ~/orchestrator-install && tar xzf orchestrator-install.tgz && cd ~/orchestrator-install
cat VERSION
node -v                                            # must be v22.5 or later
```

Run the script as the orchestrator's service account, not with `sudo`. It
calls `sudo` itself and asks for the sudo password. It also asks for an
Elastic superuser credential, which is kept in memory for the run and never
written to disk.

---

## Part A — Fresh test orchestrator (no nodes, investigator running)

### A.1 Install

```bash
./deploy/install-orchestrator.sh --mode full
```

Answer **yes** to "Also install the SIEM AI Assistant web UI". Each item is asked once: the investigator's installer receives the Elastic settings and the superuser credential, and does not run a first correlation. Then:

| Prompt | Test orchestrator |
|---|---|
| Elasticsearch URL / Kibana URL / space | Defaults come from the investigator's `.env`; accept them |
| How should the certificates be checked? | 1) CA certificate file, 2) the server's trusted CAs, 3) not checked. **3** on a test cluster; it is the default when the investigator's `.env` has `ES_VERIFY_TLS=false` |
| Elastic superuser name and password | Asked once, kept in memory for the run, never written |
| "Run its installer again?" (investigator) | **Yes** if it warns that the installed version predates `ANALYST_IGNORE_USERS`; otherwise either is fine |
| Create a new fleet CA | Yes (the default; test host) |
| Report-ingest token | Generate |
| Analyst subnet | The subnet analysts browse from |
| Enable the case dispatch timer | Yes after reading the dry run (see A.2) |

### A.2 What to expect with no nodes

The dry run lists each open AI case as **unroutable**:
`case <id>: host <name> is not an enrolled node … not dispatched`. That is
correct: dispatch fails closed, and nothing is queued. Enabling the timer is
harmless; it logs the same every run until a node enrolls.

### A.3 Checks

```bash
systemctl is-active agentic-fleet-report-sink agentic-fleet-registration agentic-fleet-poll soc-assistant   # all active
systemctl list-timers 'agentic-fleet-*'                  # case-dispatch, audit
journalctl -u agentic-fleet-report-sink -n 5                  # "case comments enabled -> https://<kibana>"
journalctl -u agentic-fleet-case-dispatch -n 20               # cases: N open/in-progress, N unroutable
sudo systemctl start agentic-fleet-audit.service && journalctl -u agentic-fleet-audit -n 6   # ledger: OK, pin OK
sudo grep ANALYST_IGNORE_USERS /opt/siem_ai_investigator/.env    # includes svc-fleet-report-sink
cat ~/agentic-fleet/VERSION
```

In Kibana (Stack Management > Security): role `fleet_case_dispatch` and user
`svc-fleet-report-sink`; role `soc_assistant_grant` and user
`svc-soc-assistant`.

### A.4 SIEM AI Assistant checks

Open `https://<ORCH_IP>:8443/`. The certificate is signed by the fleet CA
created in A.1; import `/etc/agentic-fleet/ca/ca.crt` in the browser, or accept the
warning for the test.

| Test | Expected |
|---|---|
| Wrong password, or a user that does not exist | "Incorrect username or password." (the same message for both) |
| Valid Elastic user without read on `.alerts-security.alerts-*` | "…lacks the SOC analyst privileges…" |
| Analyst account | Signs in and opens **Investigations**; the name shows top right |
| AI Cases | The investigator's open cases; a case shows the AI report, comments and an **Open in Kibana** button |
| Investigations / Triage | Reports from `siem-host-investigations` and, under Triage, `siem-host-correlations` (or Elastic's refusal, if the analyst's role lacks read on them) |
| Memory | Today's `MEMORY.md`, the dated files, analyst notes, recently closed cases. Empty only if you declined the installer's offer of read access to the investigator's directory |
| AI Fleet | No nodes; ledger "Hash chain intact" |
| Run Analysis, analyst with `write` on `.alerts-security.alerts-*` | **Run triage**, confirm: the run page shows `queued`, then `running` with `correlate.py -v` output, then `finished` and `exit code 0`. `journalctl -u siem-ai-run` shows "run … (triage) for <user>: finished" |
| Chat: "Which hosts had the most alerts in the last 24 hours?" | Progress shows the queries (`Q1 host_alerts …`), then an answer citing them; "Queries run" lists each result. `journalctl -u soc-assistant` shows "chat …: answered for <user>, N queries (…)" |
| Chat with an analyst whose role cannot read `logs-*` | The queries report Elastic's refusal and the answer says the data is not accessible |
| Case page → **Ask about this case** | The chat page notes it is asking about that case; the answer refers to it |
| Settings, as an Elastic superuser | All categories with values and defaults; API keys show "set (hidden)"; the two Elastic keys and file paths are read-only. Change `MAX_INVESTIGATIONS_PER_HOUR`, **Review and save**: "Saved …, Backup: …/.env.bak-…". `journalctl -u siem-ai-settings` shows "settings changed by <user>: MAX_INVESTIGATIONS_PER_RUN" |
| Settings, as a non-superuser | The same values, read-only: "Changing settings requires the Elastic cluster privilege all" |
| Settings → **Test the configuration** | Opens Run Analysis; run triage to check the new settings |
| Settings: change `LLM_MODEL` to another model the backend serves, then ask a Chat question | `sudo cat /var/lib/agentic-fleet/assistant-settings/chat-model.env` shows the new model (mode 640); the Chat answer comes from it, with no reinstall. Change it back afterwards |
| Memory → **Add a note** for one host, **Save note**; then **edit** and **remove** it | The note appears with its scope; `journalctl -u siem-ai-settings` shows "analyst notes: note_add … by <user>". Only its author or a superuser sees **edit** and **remove** |
| Close an AI case with a comment, wait about 15 minutes, open Memory | The comment is under **Proposed Notes** with a scope; **Accept** moves it to **Analyst Notes** |
| Run Analysis → **Investigation Queue** | The waiting hosts in order, and the one being investigated |
| AI Fleet → **Send directive** (orchestrator with nodes) | **Preview** shows the exact directive text; **Queue directive** shows its task ID. The AI Fleet **Audit Ledger** shows an `enqueue` entry with `"by":"<user>"`; the node reports under that task ID in Node Reports |
| Case → **Send to node** (shown only when the case host is an enrolled node) | As above, with the case's title and report in an untrusted-data block; the node's finding is posted to the case as a comment by `svc-fleet-report-sink` |
| Case → **Comment**, then **Close case** (choose a disposition) | The preview shows the comment with its "Disposition:" line and the `disposition:` tag, and says whether the attached alerts will be closed too (alert status sync). In Kibana the comment, tag and closure are by your own user |
| Triage report → **Investigate this report**, confirm | The run page shows "Investigate one report (<host>)" and `investigate.py -v --report <id>` output; an investigation report appears under Investigations |
| Node report with no case → **Open case…**, choose a severity, **Open case** | The preview shows the title, severity and tags; afterwards the report shows the case, opened by you. In Kibana the case is by your user, tagged `source:node-report`. **Open case…** no longer appears on that report |
| Run Analysis while the same job is running | The run ends as `skipped` ("a scheduled run held the investigator's lock") |
| Run Analysis, analyst without that privilege | Buttons disabled; "Your Elastic role does not permit starting runs" |
| Sign out | Back to sign-in; `journalctl -u soc-assistant` shows "session key … invalidated", or "not invalidated … expires at" if the role lacks `manage_own_api_key` |

In Kibana (Stack Management > API keys), a key named
`soc-assistant-<user>-…` appears for each session, owned by the analyst, with
an 8-hour expiry.

### A.5 Clean up a failed test (optional)

```bash
sudo systemctl disable --now agentic-fleet-case-dispatch.timer soc-assistant
```

To update only the SIEM AI Assistant from a newer bundle (the investigator
and the fleet are not touched; settings, certificate and Elastic key are kept):

```bash
./deploy/install-orchestrator.sh --update-assistant
```

To remove the SIEM AI Assistant completely (services, firewall rule, files and,
if you confirm, its Elastic user, role and key):

```bash
./deploy/install-orchestrator.sh --remove-assistant
```

---

## Part B — Upgrade or reinstall

Build and unpack the newer bundle as in step 0, then run the same script:

```bash
./deploy/install-orchestrator.sh --mode full
```

**On a `v0.2-da3f643` or later install** it upgrades in place. It detects
what is installed, so it does not ask which option to install (on an
investigator-only host it asks whether to add fleet dispatch). It shows the
installed settings (hostname and IP from the orchestrator certificate, fleet
subnet from the firewall rule, Elastic settings, case reporter and dispatch
interval) and asks once whether to keep them; the answers are recorded in
`/etc/agentic-fleet/orchestrator.env` for the next run. It keeps the
fleet CA, the enrollment secret, the report-ingest token, the queue, the ledger
and the enrolled nodes, and asks before issuing a new orchestrator certificate
(enrolled nodes accept a new one: they check it against the fleet CA). It offers
to run the investigator's installer again and updates the SIEM AI Assistant if
you answer yes to it.

**On a fleet installed before the rename** (`openclaw-report-sink` and the
other `openclaw-*` units, `/etc/openclaw`) it lists what it found and asks to
remove it. `openclaw uninstall` removes OpenClaw, not these units. On yes, it
stops, disables and deletes the `openclaw-*` fleet units and moves
`/etc/openclaw`, `/var/lib/openclaw`, `/opt/openclaw-mint`, `~/openclaw-v02` and
`~/openclaw-report-sink` aside to `<dir>.removed-<time>`; then it installs
fresh, with a new fleet CA, enrollment secret and report-ingest token. Every
node enrolls again with the new enrollment secret. Delete the
`*.removed-<time>` directories once the new install works (the old CA key is in
`/etc/openclaw.removed-<time>/ca`).

Checks: as in A.3, and `node ~/agentic-fleet/registration/queue-status.js`
lists each node once it enrolls and polls.
