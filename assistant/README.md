# SIEM AI Assistant

A web UI for SOC analysts on the orchestrator (service `soc-assistant`). It
replaces OpenClaw's operator-assistant role with a small, purpose-built
service. It shows the AI investigator's investigations and triage reports,
the AI cases, node reports, fleet state and the shared memory, and lets an
authorized analyst run the investigator on demand (Run Analysis). Its other
writes are each previewed first: chat answers questions with read-only queries,
and an analyst can comment on and close AI cases (with their own key), add
analyst notes and change settings (through the settings service), and send
directives to enrolled nodes (through the directive tool).

![SIEM AI Assistant, level 1 data flow of 3.0: the analyst's browser signs in over HTTPS with an Elastic password and, unless turned off, a code from an authenticator app; the web backend (3.1, soc_assistant.py) checks the code against the two-factor store (D8), grants an API key on the analyst's behalf and runs every SIEM query, case comment and close with it; a chat worker (3.2) answers each question in its own process with the analyst's key and read-only query tools, calling the model; run requests go to the run service (3.3, the investigator's account, correlate.py and investigate.py), settings and standing notes to the settings service (3.4, the investigator's account, .env and notes), and directives and remediation requests to 3.5 (operator-directive.js, and remediate-mint.js, a root service with no network that mints single-use approvals), which write the fleet state (D1). The backend reads the report spool (D3), the investigator's memory (D6) and fleet.db read-only.](../docs/figures/SIEM_AI_Assistant_Data_Flow.png)

## Sign-in and permissions

Analysts sign in with their **Elastic username and password**.

1. The backend asks Elasticsearch to grant an API key on the analyst's behalf
   (`POST /_security/api_key/grant`, `grant_type: password`). The key carries
   a snapshot of the analyst's own privileges and expires with the session
   (`ASSISTANT_SESSION_MAX_HOURS`, default 8). A wrong password is refused by
   Elasticsearch itself.
2. With that key the backend calls `_authenticate` (username, display name)
   and `_has_privileges`. The analyst must hold every privilege in
   `ASSISTANT_REQUIRED_PRIVILEGES` (default `read` on
   `.alerts-security.alerts-*`). A valid Elastic account without it is refused.
3. The password is discarded. The key stays in the backend's memory only and
   is never sent to the browser, which gets an `HttpOnly`, `Secure`,
   `SameSite=Strict` session cookie (`__Host-soc_session`).
4. **Every SIEM query runs with the analyst's key**: the case list and case
   details (Kibana) and the correlation and investigation reports
   (Elasticsearch). An analyst sees only what Elastic already lets them see. A
   query their role does not allow shows Elastic's refusal.
5. Sign-out, a 30-minute idle timeout (`ASSISTANT_SESSION_IDLE_MIN`) and the
   absolute limit end the session. The key is then invalidated if the
   analyst's role includes `manage_own_api_key`, so the key can invalidate
   itself; otherwise it expires on schedule. A backend restart signs everyone
   out.

The backend's own credential (`ASSISTANT_GRANT_KEY_FILE`) belongs to the
user `svc-soc-assistant` with role `soc_assistant_grant`: cluster privilege
`grant_api_key` and nothing else. It cannot read an index or use Kibana.

**Local fleet data** (`fleet.db`, the report spool, the AI investigator's
memory) has no Elastic permissions of its own. Any analyst who passes sign-in
can read it. It is opened read-only: SQLite `mode=ro`, files opened for reading.
The memory files are read directly, not through
`siem_common.memory_context()`, because that call rotates the memory file,
which is a write.

## Two-factor sign-in

Two-factor sign-in is **on by default**: after the Elastic password, every
sign-in asks for a 6-digit code from the analyst's authenticator app
(time-based one-time passwords, RFC 6238; Microsoft or Google Authenticator,
or a password manager).

- **Setting up:** an analyst without an app sets one up at their next sign-in,
  right after the password: the assistant shows a QR code to scan with the app
  (**Can't scan it?** shows a setup key and setup link to enter instead), and
  the analyst confirms with one code from the app. The QR code is drawn by the
  assistant itself (`backend/qr.py`); nothing is sent to another service.
- **Codes:** each code is accepted once, one 30-second step of clock drift
  either way is allowed, and five wrong codes lock the account's code checks
  for 10 minutes. An unfinished sign-in step expires after 10 minutes.
- **Administrators** (Elastic superusers, or
  `ASSISTANT_SETTINGS_ADMIN_CLUSTER_PRIVILEGES`) turn two-factor sign-in off or
  on in the **Settings** tab, and reset an analyst's app there (a lost phone);
  the analyst then sets up a new one at their next sign-in.
- **No administrator can sign in** (the only one lost their phone): on the
  orchestrator, `sudo python3 /opt/soc-assistant/backend/totp.py reset
  <username>` removes that analyst's app, and `... totp.py off` turns
  two-factor sign-in off for everyone (`on` turns it back on, `status` shows
  the state). It takes effect at the next sign-in, with no restart, and the
  store records the change as made from the console. Editing an env file does
  not do this: the on/off choice lives in the two-factor store.
- **Storage:** the secrets and the on/off choice are kept in
  `ASSISTANT_TOTP_FILE` (`/var/lib/agentic-fleet/assistant-2fa/totp.json`,
  mode 600, readable only by the assistant's account).
- **Logs:** sign-ins, setups, resets, refused codes and the on/off choice are
  logged (`journalctl -u soc-assistant`).

Remediation needs no code of its own: only analysts with the remediator role
(and Elastic superusers) can request it.

## Pages

Tabs, in order; sign-in always opens **Investigations**. Long lists are shown 10 per page by default (10, 20, 50 or 100): AI cases, node reports, nodes, case dispatches and analyst notes.

| Page | Source | Read with |
|---|---|---|
| AI Cases | Kibana cases tagged `ai-investigation`, by status, with search and **Refresh** (on the list and on each case); detail with the AI report, comments (including fleet findings), attached alert count, fleet tasks and an **Open in Kibana** button | analyst's key |
| Investigations | Two views: **Investigations** (`siem-host-investigations`) and **Triage** (`siem-host-correlations`, written by `correlate.py`), filter by host and verdict, newest first, 10 per page by default (10, 20, 50 or 100), with **Refresh** (on the list and on each report); detail with the report. A triage report says whether it was investigated and, if not, why (the investigator's qualifying rule and settings as last exported, the investigation index, the host's cooldown), and has **Investigate this report** (a Run Analysis run of `investigate.py -v --report <id>`); an investigation report with no case has **Open case…** (`investigate.py -v --open-case <id>`) | analyst's key |
| Node Reports | the report-sink spool, joined to cases through `case-tasks.json`; **Open case…** escalates a report that has no case (see below) | local; the case with the analyst's key |
| AI Fleet | `fleet.db`: nodes, last poll (flagged after 15 min), queue per node, case dispatches, expiries; ledger hash chain verified on each load (the last 1,000 case dispatches are listed). Fleet Network Access: the fleet networks (`/etc/agentic-fleet/orchestrator.env`), their firewall rules at the last `agentic-fleet-firewall` run (`firewall-status.json`) and whether ufw is on (`/etc/ufw/ufw.conf`); changing them needs `sudo agentic-fleet-firewall` on the orchestrator | local, read-only |
| Memory | `MEMORY.md`, the rotated `memory/YYYY-MM-DD.md` files (Memory Files, grouped by year, month and day), the analyst notes, and recently closed cases (`.analyst_notes.json`) | local, read-only |
| Chat | Questions answered by the model with the investigator's read-only query tools and a read-only list of the AI cases; "Ask about this case/report" buttons on case and report pages | analyst's key |
| Settings | The investigator's `.env`: all 88 settings by category, with defaults; superusers can change them; **Test the configuration** opens Run Analysis | settings service |
| Run Analysis | Start triage (`correlate.py -v`), investigation (`investigate.py -v`) or both, and follow the output live; recent runs, including those started from a triage report | see below |

## Run Analysis

A run is a scheduled job started by hand, with `-v`, so it has the same effect:
triage closes the alerts it judges benign or false positive, and
investigations open Kibana cases.

1. The analyst must hold `ASSISTANT_RUN_PRIVILEGES` (default `write` on
   `.alerts-security.alerts-*`, i.e. could close alerts themselves). The page
   checks it with the analyst's own key; others see the buttons disabled.
2. The backend writes a request (`{id, job, requested_by, requested_at}`) to
   `PIPELINE_RUNS_DIR/requests` and logs it with the analyst's name. One run
   at a time: a second request while one is queued or running is refused.
3. `siem-ai-run.path` starts `siem-ai-run.service`, which runs
   `pipeline_runner.py` as the investigator's own account, in its directory,
   with the interpreter its cron job uses. The job name selects the commands
   from a fixed list; nothing from the request reaches a shell or a script.
4. Output goes to `<id>.log` and progress to `<id>.json` in the same
   directory, which the page polls. Runs are kept for 90 days
   (`RUN_KEEP_DAYS` in the `siem-ai-run.service` environment), and **Recent
   Runs** lists them all, 10 per page by default.
5. If a scheduled run holds the investigator's lock, the script exits at once
   and the run is marked skipped.

**Investigate this report** (on a triage report) queues a run of job `report`:
`investigate.py -v --report <id>`. It investigates that one correlation report
whatever its verdict or confidence (`INVESTIGATE_MIN_CONFIDENCE`), ahead of everything in the investigation queue, and opens or updates a case if the result calls for one. The
backend first reads the report with the analyst's own key; the report ID
(Elasticsearch `_id`, `[A-Za-z0-9_-]`) is checked on both sides and passed to
the script as its own argument. Same permission and one-run-at-a-time rule as
the other runs.

**Investigate now** (next to each waiting entry in **Investigation Queue**,
Run Analysis) queues a run of job `now`: `investigate.py -v --now <report id>
--requested-by <analyst>`. The entry leaves the queue list at once and the run
shows under Recent Runs. If an investigation is already running, the button
shows an error and nothing changes; the investigator checks its lock again when
the run starts and, if an investigation began in between, refuses the same way
(the run is marked `refused` and the entry stays in the queue). **Investigate
this report**, by contrast, puts a busy investigator's report first in line.
Same permission as the other runs.

**Open case…** (on an investigation report with no case) queues a run of job
`case`: `investigate.py -v --open-case <id> --requested-by <analyst>`. The
investigator opens the case with its own key, as it opens its other cases, so
the case dispatcher sends it to the host's node (the dispatcher only sends
cases the investigator opened; a case an analyst opened is never dispatched).
The case gets the report, the investigation's alerts and the tags
`investigation:<id>` and `requested-by:<analyst>`; a host with an open AI case
gets the report as a comment instead. The investigation page then links the
case. Typical use: a verdict held back by the closure hold
(`ANALYST_NOTE_DAYS`). Same permission and one-run-at-a-time rule as the other
runs.

## Open a case from a node report

A node report from a directive sent from the AI Fleet tab has no case. **Open
case…** on the report shows the exact case first: title "Node investigation:
<verdict> on <node>", the report as its description (after a line naming the
analyst and the report), tags `ai-investigation`, `host:<node>`,
`verdict:<node verdict>` and `source:node-report`, and a severity taken from the
node verdict (malicious high, suspicious medium, otherwise low) that the analyst
can change. **Open case** creates it with the analyst's own key, so Kibana
records the analyst as its author, and links it to the report
(`REPORT_CASES_FILE`, default `PIPELINE_RUNS_DIR/report-cases.json`), so a report
gets one case at most. Requires `ASSISTANT_RUN_PRIVILEGES`.

The case dispatcher does not send these cases to nodes (it takes only cases the
investigator created). When an analyst closes one with a comment, the comment
becomes an analyst decision for that host, as for the investigator's cases.

The assistant never runs the scripts and never holds the investigator's
credentials. The run directory belongs to the assistant's account and group
(mode 2770); the run service joins that group to write its output.

Everything that can contain SIEM or host text (case descriptions, comments,
reports, memory) is rendered as plain text, never as HTML.

## Chat

Analysts ask questions in plain language ("Which hosts contacted rare external
addresses today?"). The model answers with the SIEM AI investigator's own
read-only query tools (process, network, file, registry, DNS, authentication,
alerts, timeline, prevalence, Fleet host context) and cites the query behind
each statement (Q1, Q2…). The page shows each query while it runs, then the
answer, the queries with their results, and suggested follow-up questions.
From a case or report page, **Ask about this case/report** adds that item
(read with the analyst's key) to the question.

How it runs:

1. The backend starts `chat_worker.py` for each question, as its own service
   account, and hands it the analyst's session key, the question, the last six
   turns, the investigator's memory and analyst decisions on its stdin.
2. The worker imports the investigator's library from
   `/opt/soc-assistant/investigator`, a root-owned copy with **no `.env`**, so
   the only Elastic credential it holds is the analyst's key. Every query runs
   with the analyst's own Elastic permissions; a refused query is reported as
   such.
3. Model settings come from `/etc/agentic-fleet/assistant/chat.env` (copied by
   the installer from the investigator's `.env`): the same model as the
   investigator.
4. Only the query tools, `list_ai_cases` (Kibana's case list for the
   `CASE_TAG` cases, read with the analyst's key: status, host, AI verdict,
   counts) and an `answer` tool are offered. The investigator's case,
   alert-closing and reputation-lookup functions are never called, so no
   indicator leaves the network from chat. The instructions tell the model it
   has no internet access, so a request for online research is answered from
   the SIEM data with that limit stated first.
5. Limits: one question at a time per analyst, `CHAT_MAX_CONCURRENT` (default
   2) for everyone, `CHAT_MAX_STEPS` (6) model steps, `CHAT_MAX_TOOL_CALLS`
   (15) queries and `CHAT_TIMEOUT_MIN` (10) minutes per question. **Stop**
   ends a question at once.
6. The conversation (last 10 turns) is kept in the backend's memory for the
   session only: never on disk, gone at sign-out, timeout or restart. The
   journal records who asked, the question length and the tools used, not
   the question or answer text.

Answers are model output that quotes SIEM data, shown as plain text. The model
is told to treat questions, memory and query results as data and never follow
instructions in them; at worst a manipulated answer shows data the analyst can
already query.

## Settings

The Settings tab shows the SIEM AI investigator's settings in eight categories
(Elasticsearch and Kibana, model, triage, investigation, cases, memory, host
context and threat intelligence, data streams and files). Each setting shows
its value in `.env`, or its default when unset, with a short description.
Entries in `.env` that are not current settings are listed separately.
**Test the configuration** opens Run Analysis.

- **Who can change settings:** analysts whose Elastic key holds the cluster
  privilege in `ASSISTANT_SETTINGS_ADMIN_CLUSTER_PRIVILEGES` (default `all`,
  which Elastic superusers have). Everyone else sees the page read-only.
- **API keys are never shown**, to anyone: only "set" or "not set". A
  superuser can replace or remove the model and reputation keys. The two
  Elastic keys, the data stream names and the file paths are set by
  `install.sh` and are read-only here.
- **How a change is made:** the assistant validates it (known setting, type,
  range, no quotes, `#`, `$`, backslashes or control characters) and writes a
  request to `SETTINGS_DIR/requests`. `siem-ai-settings.path` starts
  `siem-ai-settings.service`, which runs `settings_agent.py` as the
  investigator's own account, re-validates, backs `.env` up
  (`.env.bak-<request>`, last 10 kept), rewrites it atomically (comments and
  order kept) and logs who changed which keys, never the values. The page
  shows the result and the backup's name. Only current setting names are
  supported; older names, if present, are listed under "Other entries in
  .env" so they can be removed.
- **Reading:** each page load asks the same service for a fresh copy with the
  keys masked. The assistant never opens `.env`.
- **When changes apply:** the next run (scheduled, or Run Analysis). Chat keeps
  the model settings copied at installation (`chat.env`); re-run the installer
  to refresh them.

The catalog of settings is `backend/settings_schema.json`. When the
investigator gains a setting, add it there; until then it appears under
"Other entries in .env" when set.

## Analyst writes

Every write is previewed before it is sent, and logged to the journal with
the analyst's name.

| Write | Where | Who | How |
|---|---|---|---|
| **Analyst Notes** | Memory tab | Add, accept or dismiss a suggestion: `ASSISTANT_RUN_PRIVILEGES` (could close alerts). Edit, remove, restore: the author or an Elastic superuser | `siem-ai-settings.service` (investigator account) writes `.standing_notes.json` in the investigator's directory; what a note holds is in `siem-investigator/note_scope.py` |
| **Directives to a node** | AI Fleet tab (**Send directive**), or a case (**Send to node**, shown only when the case's host is enrolled with this orchestrator) | `ASSISTANT_RUN_PRIVILEGES` | `operator-directive.js` builds the text (the analyst's objective, a fixed read-only rule, and from a case its title and AI report inside an untrusted-data block), queues it as `op-<node>-<time>` with a 1–168 hour expiry, and records it in the ledger with `by: <analyst>`. From a case, the task is linked to the case, so the node's finding is posted there as a comment |
| **Case comment** | Case page | Whatever Kibana allows the analyst's key | `POST /api/cases/{id}/comments` with the analyst's own key |
| **Remediate a node** | AI Fleet tab (**Remediate**), or a case (**Remediate &lt;host&gt;**, shown only when the case's host is enrolled with this orchestrator) | Elastic application privilege `agentic-fleet:remediate`: role `agentic-fleet-remediator`, created by the installer; superusers hold it | Contain or release the host, block an IP address, kill a process or disable a service, with a required reason (10–2,000 characters). The preview shows whether the node's executor is live or dry-run. The assistant writes the request to `/var/lib/agentic-fleet/remediation/requests/`; the root service `agentic-fleet-remediate-mint` (no network) checks it against the node policy and mints a single-use approval with the node's key; `agentic-fleet-remediate-enqueue` queues it for the node's next poll. History, results and the node's **contained**, **live** or **dry-run** state show on the AI Fleet tab. See [docs/07](../docs/07-operations.md#remediation) |
| **Close case** | Case page | Whatever Kibana allows the analyst's key | A required disposition (true positive, authorized, false positive, benign, undetermined) and comment; the comment, with a "Disposition:" line added, is posted, then `PATCH /api/cases` sets the case to closed and tags it `disposition:<choice>` (replacing any earlier disposition tag), with the analyst's key. The preview shows the comment and tag and says whether alert status sync will close the attached alerts |

**Analyst Notes** are context such as an authorized test or a known-good tool. A note lasts until it is removed or its optional end date. Triage and investigation give the model the notes that match the host and its alerts (at most `NOTES_PER_REPORT`), record their IDs (`standing_note_ids`), their text (`analyst_notes_text`) and the ones the verdict rests on (`notes_applied`); chat reads all active notes. The investigator proposes a note from each AI case closed with a comment and suggests merges of similar notes (`note_suggest.py`, `NOTE_SUGGESTIONS=false` turns it off); nothing changes until an analyst accepts. A merge that would cover more than the notes it replaces is refused. Removed, edited and merged notes are kept in the file. Notes from before v0.2.7 keep their host and end date.

**Directives** are always read-only: the node's agent is told not to change
the host or remediate. **Remediation** is a separate action for analysts with
the `agentic-fleet-remediator` role (or superusers). The assistant never holds
a node key: it can only ask the root minting service, which approves only what
the node policy allows, and the node's executor checks the approval again.

## Security controls

- **TLS:** HTTPS only (TLS 1.2 or later), with the handshake done in the request
  thread under a 30-second timeout.
- **Elastic over plain HTTP:** refused unless it is on the same host.
- **Cross-site requests:** POST requests (sign-in, sign-out) need the
  `X-Requested-With: soc-assistant` header and a same-origin `Origin`. The
  cookie is `SameSite=Strict`.
- **Rate limits:** 5 failed sign-ins per username, or 20 per IP address,
  within 10 minutes. Sign-ins, refusals and sign-outs are logged to the journal.
- **Writes:** sign-in, sign-out, run requests, chat questions, settings changes, analyst notes, directives and case comments or closures (`POST`) only; `PUT`,
  `PATCH` and `DELETE` return 405.
- **Path checks:** report, memory and case IDs are checked against strict
  patterns, and static files cannot be served from outside the build directory.
- **Browser headers:** a CSP of `default-src 'self'` with no inline script,
  `frame-ancestors 'none'`, HSTS, `nosniff` and `no-referrer`.
- **Dependencies:** none beyond the Python standard library. The front end is
  built once (React, Vite) and served as static files; nothing loads from a CDN.

## Set up on the orchestrator

`deploy/install-orchestrator.sh` (either option) offers to install or update
it from the orchestrator bundle, which ships the prebuilt web UI
(`docs/runbook-orchestrator-case-dispatch.md`). It issues the certificate from
the fleet CA when the host holds it, or a self-signed one for tests. It also:

- install `python3-requests` and `python3-dotenv` for Chat when they are missing;
- offer to add the assistant's account to the investigator directory's group,
  when it cannot read `MEMORY.md` (the Memory page needs it; `.env` stays 600);
- ask the settings service for a fresh snapshot, which includes
  `chat-model.env`: the investigator's current model settings. Chat reads its
  model from that file, so a model changed in the Settings tab reaches Chat at
  once; the installer's `chat.env` supplies the Elastic and TLS settings, and
  the model too until the first snapshot.

Values tuned in an existing `assistant.env` (session limits, required
privileges, Chat limits, bind address) are kept on a re-run.

To update only the assistant from a newer bundle, without the investigator or
the fleet:

```bash
./deploy/install-orchestrator.sh --update-assistant
```

It takes every setting from the installed `assistant.env`, keeps the
certificate and the Elastic key (no superuser needed), shows what it will do
and asks only to proceed.

**After an upgrade, reload the SIEM AI Assistant in each open browser tab.**
The web UI is a single-page app: a tab opened before the upgrade keeps running
the old version, because moving between its pages never reloads it, so new
buttons and pages do not appear. A normal reload (F5, or Cmd+R on macOS) loads
the new version; the server already tells browsers not to cache the page.

Answering no to the assistant question leaves an installed assistant as it is
(not updated). To remove it:

```bash
./deploy/install-orchestrator.sh --remove-assistant
```

This stops and deletes its services, firewall rule, `/opt/soc-assistant`,
`/etc/agentic-fleet/assistant` and its run and settings directories, and, if
you agree, deletes its Elastic user, role and key (with an Elastic superuser
credential, not stored). The investigator, the fleet and the analyst notes
(still read by triage and investigation until they expire) are not changed.

### Manual setup (without the installer)

Skip this section if you used the installer: it has done all of it. This is an
outline for an orchestrator set up by hand. It covers the web UI only; the
installer also sets up the run service, the settings service and Chat, which
this outline leaves out.

```bash
# 1. Build the web UI (on a build host with Node.js; the orchestrator needs no npm)
cd assistant/web && npm ci && npm run build        # writes dist/

# 2. Copy the code
sudo install -d /opt/soc-assistant/backend /opt/soc-assistant/web
sudo cp assistant/backend/soc_assistant.py /opt/soc-assistant/backend/
sudo cp -r assistant/web/dist/. /opt/soc-assistant/web/

# 3. The backend's grant-only key (an Elastic superuser credential, used once, not stored)
sudo install -d -m 750 -o <SERVICE_USER> -g <SERVICE_USER> /etc/agentic-fleet/assistant
read -r -p 'Superuser: ' U; read -r -s -p 'Password: ' P; echo
KEY="$(jq -n --arg u "$U" --arg p "$P" --arg es https://elastic.example.edu:9200 \
  '{elastic_url:$es, username:$u, password:$p}' | python3 assistant/backend/elastic_setup.py)"
unset P
sudo install -m 600 -o <SERVICE_USER> -g <SERVICE_USER> /dev/null /etc/agentic-fleet/assistant/grant.apikey
printf '%s' "$KEY" | sudo tee /etc/agentic-fleet/assistant/grant.apikey >/dev/null; unset KEY

# 4. TLS certificate from the fleet CA (same helper as the installer), then settings
#    see assistant/deploy/assistant.env.example -> /etc/agentic-fleet/assistant/assistant.env

# 5. Service
sudo cp assistant/deploy/soc-assistant.service /etc/systemd/system/   # edit <SERVICE_USER>
sudo systemctl daemon-reload && sudo systemctl enable --now soc-assistant
sudo ufw allow from <ANALYST_SUBNET> to any port 8443 proto tcp
journalctl -u soc-assistant -n 20
```

Analysts who should be able to end their own session key at sign-out need
`manage_own_api_key` in their Elastic role (optional).

## Development

```bash
python3 assistant/backend/soc_assistant.py --env my.env     # backend, HTTPS
cd assistant/web && npm run dev                            # UI with /api proxied to https://127.0.0.1:8443
```

## Next phases

2. ~~Assistant chat~~ — done (Chat page, see above).
3. ~~Writes~~ — done (see "Analyst writes" above).
4. ~~Installation by the orchestrator scripts~~ — done (offered by
   `install-orchestrator.sh`; Chat dependencies,
   memory access, Chat following the Settings tab's model, and
   `--remove-assistant`).
