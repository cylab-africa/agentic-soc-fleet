# Changelog

All notable changes to the Agentic SOC Fleet are recorded here. The format
follows [Keep a Changelog](https://keepachangelog.com/), and the project aims to
follow semantic versioning.

- **v0.1 line** — the orchestrator-*push* architecture (MCP Pattern 2): the
  orchestrator pushes investigate directives to each security node's inbound
  MCP server; alerts route by `host.name` and by IP.
- **v0.2 line** (tagged `v0.2` 2026-11-30, `v0.2.1` and `v0.2.2` 2026-12-01, `v0.2.3`, `v0.2.4` and `v0.2.5` 2026-12-02, `v0.2.6` 2026-12-04, `v0.2.7` 2026-12-07, `v0.2.8` 2026-12-08, `v0.2.9` 2026-12-10, `v0.2.10` 2026-12-11) — switches to a node-*fetch* (poll) architecture
  with Wazuh-style registration. Design record:
  [`docs/design/v0.2-node-fetch.md`](docs/design/v0.2-node-fetch.md).
- **v0.3 line** (tagged `v0.3.0` and `v0.3.1` 2026-12-14, `v0.3.2` 2026-12-15, `v0.3.3` 2026-12-17) — adds governed remediation from
  the SIEM AI Assistant: host containment and a catalogue of host actions
  with recorded undo, single-use approvals, and fleet-wide on/off and
  live/dry-run settings; two-factor sign-in for the assistant.
- **v0.4 line** (tagged `v0.4.0` 2027-01-01) — a pentest agent on the fleet's own
  harness, placeholders for sensitive values in calls to hosted models, and a
  model relay so nodes hold no provider key.

## [Unreleased]

## [v0.4.1] — 2027-01-02

### Fixed
- **Node installer: choosing the `fleet` relay backend crashed the run.** On a
  Linux or macOS node, picking `fleet` when changing the model returned from the
  model prompt before `NEW_API_KEY` was initialized, so the later settings write
  aborted with `NEW_API_KEY: unbound variable` under `set -u`. The relay path now
  initializes it, and the settings write tolerates an unset value.
- **Pentest agent: a run could wait forever for an approval.** When two commands
  ran side by side and both needed approval, the second request replaced the
  first, which could then never be answered, and Stop did not release it.
  Requests are now asked one at a time, in order, and Stop declines all of them.
  A click answers only the request it was shown with.
- **Pentest agent: the scope firewall could lock the operator out.** It answered
  only SSH connections that were already open when the scope loaded, so a new one
  from an address outside the scope timed out, and RDP, VNC and other ports had no
  rule at all. Open sessions now continue, and new ones work from any address. SSH,
  RDP, VNC and Cockpit servers are found on whatever port they use, the drafted
  scope lists these ports under "Reconnect on" before you approve, and you can add
  others in the chat or with `--admin-ports`. The
  operator's address is still not a target: nothing can be opened to it from the
  host. This replaces the exact SSH tuple rule of v0.4.0.
- **Pentest agent: the destructive/DoS approval gate no longer over-flags
  read-only commands.** It previously gave up on precise parsing whenever a
  command used a `$(...)` substitution, `${...}` expansion or a newline and fell
  back to scanning the raw text, which misread harmless evidence commands (for
  example `f=$(ls ... 2>/dev/null|head -1)`) as destructive and paused the run for
  approval. The gate now decomposes a command into its simple commands with the
  shell lexer — descending into substitutions — and classifies each by its real
  program name: a pipeline of only read-only programs writing nowhere but scratch
  is never gated, while a destructive program is still caught even inside a
  substitution or a loop body. Only a genuinely dynamic program name (`$(...)` or
  `$VAR` used as the command itself) now asks. This also closes a pre-existing gap
  where a destructive command after a `do`/`then` keyword (`...; do rm -rf X; done`)
  was missed. A script path kept in a variable on the same line
  (`GVM=/opt/...; python3 "$GVM"`), or under `$PENTEST_SKILLS`, is resolved and
  checked instead of asked about. A redirect to one of bash's virtual `/dev`
  devices is no longer read as a write into a system path: `echo > /dev/tcp/host/port`
  and `/dev/udp/...` are network probes that the scope firewall governs, and the
  standard streams, `/dev/fd`, `/dev/null` and the discard and entropy devices
  damage nothing. Real block and memory devices (`/dev/sda`, `/dev/mem`) stay gated.
- **Pentest agent: a wider audit of false positives in the approval gates.**
  Several gates were classifying *data* as if it were the *command*: a tool
  name inside a path, a search string, an HTTP header or a request body (`grep
  -R hydra wordlist.txt`, `curl -H 'X-Test: john'`, `curl -d 'q=delete from
  users' ...`) no longer triggers the credential-attack, exploitation or
  destructive gate, and a phase label such as `passive-recon` is no longer
  read as a credential attack by substring match on `pass`. `sed`/`awk`
  commands that only read a pattern (`sed -n '/delete from users/p'
  dump.sql`) are no longer flagged as destructive, and a string literal
  containing `requests.delete(` inside a script no longer trips the HTTP
  mutation check. The scope checker no longer refuses a command for an
  address or URL sitting in a header, a request body, a shell comment, or
  quoted option data that is not actually a network destination. Several
  read-only commands that were previously unclassified (`grep -- pattern
  file`, `grep -R`, `nmap -sC`) are now recognized, and a local `echo` that
  merely mentions a placeholder token is no longer refused. The script-path
  resolver was also reworked to classify by the file's real, resolved
  location rather than by which variable spelled the path, replacing the
  narrower `$PENTEST_SKILLS`-string and same-line-assignment special cases
  with one rule: installed skills are trusted only when unwritable by the
  agent, and everything else is scanned or gated. A live engagement on the
  four lab hosts, run after this audit, raised no destructive-action,
  approval, or unclassified-command prompt across a 34-minute run with full
  TCP and top-100 UDP scans and credentialed GVM scanning on all four hosts.
- **Pentest agent: the scope firewall could cut off its own host's network, or
  its own control plane.** The egress ruleset had no allowance for DHCP client
  traffic or IPv6 neighbour discovery, so under the default-drop policy a host
  could lose its lease and fall off the network it was scanning from, looking
  like the targets had gone dark. DHCP and IPv6 ND are now allowed at every
  egress hook before any drop rule, on the same basis as the existing ARP
  exception. Separately, an `out_of_scope` entry of `0.0.0.0/0` or `::/0`
  compiled to a drop rule placed above the DNS and model-endpoint allow rules,
  breaking the run's own DNS resolution and model calls. Such a catch-all
  exclusion is now rejected when the scope is drafted, since everything not in
  `in_scope` is refused already, and DNS, the model endpoint, mirrors and any
  extra-allowed address are now emitted before every out-of-scope drop
  regardless. A live engagement after both fixes ran 34 minutes with no DHCP
  lease loss and no control-plane outage.

### Added
- **`agentic-fleet-firewall analyst-subnet` changes who may reach the SIEM AI
  Assistant, post-install, without the UI.** `analyst-subnet` shows the assistant
  port, the stored analyst subnet and its `ufw` rule, and `analyst-subnet set CIDR`
  makes the rule for that port match the network and writes `ANALYST_SUBNET` in the
  assistant's env file, so an administrator changes it the same way the installer
  does without re-running it. The analyst subnet stays a single network.
- **User names are hidden on every path that hides addresses.** The model relay
  and the pentest agent now replace the user names they recognize in results
  (`USER_1`), as triage and investigations did. Triage and investigations also
  recognize them in paths, command lines and log text, and hide the names of the
  SOC's own machines.
- **Placeholders for chat, note suggestions and ATT&CK mapping**, which sent the
  real values before.
- **Passwords in command lines are redacted** before a hosted model sees them, in
  triage, investigations, chat, note suggestions, relayed nodes and ATT&CK
  mapping. Not in the pentest agent, whose findings depend on them.
- The node installers warn that a node with its own model key sends real values
  and stores the key, and point to the model relay.

## [v0.4.0] — 2027-01-01

**Highlights:** a pentest agent on the fleet's own harness instead of OpenClaw,
with the approved scope enforced by a firewall and commands in a sandbox;
placeholder-based privacy, on by default, for triage, investigations, relayed
nodes and the pentest agent; and a model relay, so nodes hold no provider key.
The harness has been tested for functionality.

### Changed
- **Pentest gate: fewer approval and scope false positives from the live run.**
  A read redirect to `/dev/null` inside a loop's command substitution (a gobuster
  sweep) is no longer read as a system-path write. Words such as `reboot` or
  `factory-reset` inside a non-shell heredoc body (a Python script's strings or
  report prose) are treated as data, not commands, while a shell heredoc that
  actually runs a destructive command is still caught. DNS query names
  (`version.bind`, `example.com`) passed to an in-scope resolver with `dig`,
  `host` or `nslookup` are no longer scope-checked as targets, though an
  out-of-scope `@server` is still refused. A shell heredoc body is now
  scope-checked, closing a gap where a `bash <<EOF` body skipped the per-command
  check.
- **Heredocs are read the way the shell reads them (`src/shell.mjs`).** The
  destructive gate and the scope check share a small shell lexer that follows
  quotes, comments, substitutions and pipelines. A quoted or commented `<<` no
  longer hides the commands after it, and a body is treated as plain data only
  when every command that receives it just reads text; a body for a wrapper, a
  later command in the pipeline, a script the same line runs, or an unknown
  command is checked as shell. In Python, Perl, Ruby, PHP and Node bodies, only
  the values that reach a command-running call count, so a list containing
  `reboot` beside a harmless `os.system` call is not gated.
- **Scripts the agent wrote are checked when they run.** Before a command runs a
  script from a folder the agent can write to, the harness reads the script, and
  the local files it imports or sources, and asks for approval if it finds a
  destructive action. A script path it cannot work out also needs approval.
  Installed tools are not inspected.
- **`awk` and `sed` programs that run commands are checked,** from a heredoc, a
  script file or the command line (`awk 'BEGIN { system("...") }'`, sed's `e`
  command). So is text kept in a variable that the same line then runs, or sent
  to a shell through `tee >(...)`. Ordinary text processing is unaffected.
- **Commands after an evidence wrapper are checked.** A second line or command
  after `run.py -- ...` or `summarize.py ...` was read as part of the first and
  could pass as read-only.
- **A DNS resolver named by hostname** (`dig @dns.example`) is checked against
  the scope.
- **GVM sweep timeout is durable.** A timed-out task is no longer revived to
  `started` by a status refresh while GVM still reports it Running, and the
  `sweep --wait` loop treats a timed-out task as terminal, so one stuck scan
  cannot keep the sweep cycling. The sweep's summary no longer counts it as active.
- **GVM sweep cannot wait forever on a stuck scan.** Each task records a stable
  `started_at`, and `sweep --wait` fails (and, with `stop_on_timeout`, stops)
  any active task older than its `max_scan_minutes` instead of only collecting
  tasks GVM reports Done.
- **Pentest report: the Executive Summary must cover every finding.** The
  `pentest-report` skill now requires the summary's severity counts to match the
  findings table and to account for every finding, so a late GVM-derived finding
  is not dropped from the narrative.
- **Pentest scope checks ignore local code and file data.** Here-doc bodies,
  output-file suffixes such as `.hdr` and `.stdin`, file globs, local search
  patterns, and browser-version strings such as `Chrome/120.0.0.0` are no longer
  mistaken for network targets. Local process and directory commands are also
  classified without a scope lookup. Real URLs and addresses are still checked.
- **Public-only scopes preserve the operator SSH session.** The firewall allows
  the exact return tuple of the active SSH connection (server port to the
  operator's client port), because the netdev egress chain cannot use conntrack.
  The web UI port forward and a live shell survive while arbitrary out-of-scope
  traffic stays blocked.
- **GVM plan status follows the task manifest.** A planned task naming GVM,
  Greenbone or OpenVAS is auto-activated when a GVM task is waiting or running,
  so it no longer sits at `planned` while the scan is already active.
- **Credential paths expand `~` to the operator home under sudo.** The scope
  warning now uses the operator account's home instead of root's, so
  `~/.env_GVM` resolves correctly when the harness runs through sudo.
- **Report metadata uses exact times.** `get_status` now exposes the exact UTC
  start and current time, and the report skill requires that window rather than
  an approximate one.
- **Pentest findings can be revised without duplicates.** `update_finding` changes an
  existing finding by id, including setting its status to rejected, and the harness
  prompt tells the agent to use it rather than recording the same issue again.
  Rejected findings no longer inflate the live finding counts in the web UI or the
  run summary.
- **The pentest approval gate has fewer false positives.** Read-only endpoint names
  such as `reboot-info` no longer match the destructive reboot rule. Recursive
  cleanup of a literal `/tmp` tree is allowed when the command has a private
  sandbox `/tmp`. Non-temp paths, globs and unsandboxed deletes stay gated.
- **Pentest evidence and report paths are clear.** The prompt now states that
  `PENTEST_EVIDENCE_DIR` is the already-created writable evidence folder, so skill
  examples that say `evidence/current` map there and no write-probe files are
  needed. When an agent writes a detailed report under `report/`, the final
  message also lists that path alongside `report.md`.
- **Pentest scopes accept natural-language port sets and literal targets.**
  The port grammar now accepts `U:top100` for Nmap's top 100 UDP ports alongside
  explicit numbers, ranges and `T:*`/`U:*`. Scope entries must be one literal IP,
  CIDR range, URL or host name, so descriptions such as `192.168.50.21 (this
  host)` or `any host reachable only via the internet` are rejected while
  drafting. When three drafts are rejected, the operator sees the validator's
  last error instead of only the generic hint.
- **Pentest agent: scope approval is the autonomy boundary.** After the operator
  approves the scope, in-scope commands run without a per-command prompt in both
  the web UI and headless runs, including exploitation, credential attacks and
  post-exploitation when the scope authorizes them. Only out-of-scope targets
  (refused) and potentially destructive or denial-of-service actions (a new
  always-on gate: flooding, deletion, overwriting, shutdowns, account or password
  changes, dropping database data, mutating HTTP methods) stop for a human, who
  approves in the web UI or at the terminal with `--attended`; unattended they are
  refused and recorded. `--supervised` restores a prompt before every command the
  classifier does not know to be read-only. The accepted-risk and auto-approval
  decisions are written to the engagement log and report.
- **Pentest approvals are explicit decisions.** An approval is answered only by
  Allow/Decline (a new `/api/approval` endpoint and the web buttons) or an exact
  yes/no; any other message is queued for the agent and the request keeps waiting,
  so an unrelated question can no longer silently decline a command.
- **Pentest scope checks fewer false positives.** Read-only local commands (grep,
  cat, jq, ...) that make no network connection are not scope-checked, so reading
  an evidence file that contains an out-of-scope address is allowed; `--exclude`
  / `--excludefile` values and shell-variable targets are not treated as targets;
  and `for_each_host` runs one command across several in-scope hosts (each
  validated) in place of a shell loop. A `run.py`/`summarize.py` wrapper is
  classified by its inner command.
- **Pentest port scopes stay compact.** An all-ports scope (`T:1-65535` or the
  new `T:*`/`U:*`) is emitted as an nftables interval, not 65,535 rules, so the
  ruleset loads in well under a second.
- **Pentest agent starts Greenbone early and does not miss hosts.** When the GVM
  helper is installed and the engagement scans hosts, the harness generates a
  GVM config from the approved scope (its `allowed_targets`), supplies the GMP
  password from the operator's credentials, and runs the precondition `check` at
  engagement start (so a syncing feed, a missing password, or an out-of-scope
  config shows in the first minute, not after an hour). The config and password
  reach the Greenbone helper through the environment, never the model or the
  evidence, so the agent passes neither `--config` nor a password. The agent
  is told, with the exact helper commands, to put a GVM task in its plan and
  launch it detached early; a hostless mobile or source engagement is not told to
  scan with GVM. A scanning or enumeration task (matched by phase or title)
  cannot be marked done while a host found so far has no recorded service scan.
- **Pentest GVM feed waits survive the sandbox.** `--wait-for-feed` now waits in
  the helper process and starts the task when the NVT feed clears. It no longer
  starts a child worker that bwrap kills when the helper exits. The agent runs
  the scan as a background shell job and polls `job_status`. The queue marker is
  removed when the task starts or the wait times out. The docs now cover the
  feed-sync disk requirement, including the SCAP CVE import's disk use and the
  read-only filesystem recovery.
- **Pentest status and recon throughput.** A new `get_status` tool reports
  elapsed time, the plan, the hosts found and which still lack a service scan, and
  the open-port count; in auto mode the non-destructive recon and scan commands
  that dominate a run (not just the fully read-only ones) run 3 at a time by
  default, while exploitation, credential attacks, post-exploitation and
  destructive actions stay sequential.
- **Pentest destructive gate reads commands, not words.** The destructive/DoS
  gate now parses each shell segment and matches command names and real options,
  so a destructive word in a path or a search pattern (`cat /etc/passwd`,
  `grep -R "shutdown" ...`) is no longer blocked, while a mutating HTTP method
  written `curl --request=DELETE` (with the `=`) is caught like `-X DELETE`.
  `awk`, `sed`, `tee`, `find` and `mkdir` are no longer treated as read-only
  local commands, so they are scope-checked (and, in auto mode, logged) rather
  than skipping the check. The gate also looks THROUGH command wrappers
  (`sudo`, `env`, `timeout`, `nice`, `xargs`, ...), interpreter payloads
  (`sh -c`, `python3 -c`), `find -delete` / `-exec`, `ssh` remote commands, and
  remote-exec flags (`nxc -x`), and matches long-form flags (`rm --recursive
  --force`, `-XDELETE`), so a destructive action cannot hide behind a wrapper.
- **Pentest agent carries lessons between engagements (on by default).** The
  agent is shown a bounded, engagement-type-filtered digest of generalized
  tradecraft from earlier runs and records new lessons with a `record_lesson`
  tool; at the end of the run they graduate into the shared store. A lesson is
  generalized tradecraft only: one that names a client host, address, URL,
  credential or finding is refused, so the store is client-free by construction,
  and the digest is capped so it never grows the per-step prompt. The store is
  one capped, aged JSON file whose records are node-and-edge shaped, so a graph
  view is a projection rather than a migration. `--no-save-lessons` keeps a run's
  lessons pending (`lessons-pending.json`) for review instead of graduating them;
  `--no-lessons` (or `LESSONS=off`) turns the feature off. See
  `pentest-harness/DESIGN.md`.
- **Lessons sanitizer hardened (client-free by construction).** Every field of a
  lesson (not only the text) is checked; a lesson is refused if any field holds
  an IP, a URL of any scheme (ldap/smb/ssh/...), an email, an FQDN, a credential
  phrase, a placeholder token, or a host/domain/asset name from the current
  scope, or if the text is instruction-like (so a lesson can never become a
  directive to a later run). Prior lessons are injected as clearly delimited
  untrusted data, and the shared store is hidden from the agent's sandbox so the
  only path to it is the bounded digest.
- **GVM secret and scope handling.** `GVM_PASSWORD`/`GVM_SCAN_CONFIG` are given
  only to a command that invokes the `gvm_scan.py` helper, not to every shell
  command. The generated GVM config now carries the approved scope's
  out-of-scope entries as `denied_targets` (an excluded host inside an allowed
  CIDR is refused), starts from the operator's seeded config so their
  `gmp_username`/profile/exclusions survive, and reads `GVM_USER`. A startup note
  flags that running via `sudo` as root may be refused by the gvmd socket.
- **Redirection overwrites of system paths are destructive.** A read-safe command
  that redirects into `/etc`, `/usr`, `/boot`, ... (`cat x > /etc/passwd`) is now
  classified destructive and not read-only; `/tmp` and `/dev/null` are unaffected.
- **Coverage from discovery evidence.** `get_status` and the close-out note now
  also flag in-scope hosts that appear in the engagement's scan output but were
  never recorded as assets, so a discovered host is not silently dropped.
- **Pentest fixes:** tool output directories (nmap `-oA`, ...) are created before
  the tool runs; asset properties no longer render as `[object Object]`; a
  credentials file that does not exist (including a case-mismatched path) is
  flagged while the scope is drafted, not after approval.
- **The pentest agent does not start without its protections.** A live engagement
  needs the scope firewall and the sandbox. `--unsafe` starts it anyway; the
  engagement log and the report record the accepted risk. `--dry-run` still works
  without them. A `--scope` run now needs `--apply-netfilter`.
- **The pentest agent asks about possible host names.** With masking on, a message
  with an unknown hyphenated name, such as `dev-lab-server`, stays on the host
  until the operator says whether it is a host name.
- **Model relay: the daily token budget holds for calls made at the same time.**
  A call's likely cost is reserved before it is made and corrected after it. A
  reservation survives a crash, and calls stop while usage cannot be recorded.
- **Running the pentest agent without a browser** is documented in doc 05: the
  requests behind the web page, shell helpers for them, and prepared scope files.
- **User names cannot rewrite the triage instructions.** A failed logon with a
  name such as `malicious` or `verdict` turned those words into `USER_n` tokens
  in the prompt itself. Words the prompts depend on are no longer treated as user
  names, or remembered for later runs. A remembered name expires after 30 days
  unless it is seen again, and resetting the investigator's memory clears them.
- **Pentest harness:** a refused command is written to `state.json` at once.
- **Shared memory is trimmed a little at a time.** A triage prompt slightly over
  its cap lost most of the shared memory; now only the oldest part goes.
- **Triage user-name masking is run-wide and remembers earlier users.**
  Triage now reads linked events for every host and registers their user
  names, host-context owners, analyst-note authors, users listed in memory,
  and users seen by earlier runs before the first model call. The known-user
  registry is local to the host and is also used by investigations, so shared
  memory masks identically across hosts and cannot change when a later host
  adds a name. Memory and notes that only contain a previously seen user name
  are now masked on the next run.
- **The triage prompt cap covers shared memory and host context.** Long
  top-level context values such as `host_context` are shortened when the
  prompt is over budget. If shared memory alone is too large, its oldest
  portion is trimmed. A prompt that still exceeds
  `TRIAGE_MAX_PROMPT_TOKENS` is refused with an explicit size error instead of
  being sent.
- **Pentest scoping chat pre-registers bare host names.** Before any operator
  text reaches the model, the harness asks once whether the operator will use
  bare host names and accepts a comma-separated list or none. IP-only
  operators reply none and continue normally. Names are also preloaded from
  `/etc/hosts`, the local host, `--hostnames FILE`, and `PENTEST_HOST_NAMES`.
  Bare names ending in a digit in messages or tool output are registered
  before the next model step.
- **Pentest command classification covers every shell segment and option.** A
  compound line is split into simple commands and each is classified, so
  `nmap 127.0.0.1; curl http://x` no longer passes because its first command is
  read-only; an unclassified segment always needs operator approval, even when
  the phase label or another segment is authorized. Read-only tools are
  accepted only with options from their per-tool allowlist (`nmap --script`,
  `nmap -iL` and `cat --output=x` now need approval) and `masscan` is no longer
  treated as read-only.
- **Pentest scope holds against L2 (AF_PACKET) sends.** The `inet` output hook
  sees raw IP sockets but not the `AF_PACKET` frames used by `masscan` and
  `nmap --send-eth`. The ruleset now also installs a `netdev` egress chain on
  each non-loopback interface with a global address or default route, applying
  the same scope and allowing ARP and IPv6 neighbour discovery. `apply()`
  discovers those interfaces and refuses to load when it finds none; teardown
  removes both tables. Verified in an isolated Linux container (kernel 7.0,
  nftables 1.0.9): the `inet`-only rules delivered an out-of-scope AF_PACKET
  frame, while the `netdev` chain dropped it and still delivered an in-scope
  frame.
- **Pentest shell commands are not authorized by a phase label.** A command
  outside the vetted read-only recon allowlist, including `curl`, interpreters
  and arbitrary scripts, now requires operator approval. Without an attending
  operator it is refused. While the network firewall or filesystem sandbox is
  unavailable, every shell command is refused unless `--unsafe` is passed. This
  closes the gap where a model could label an arbitrary exploit command `recon`
  and avoid the exploitation/credential/post-exploitation gate.
- **One evidence folder per pentest engagement.** A new
  `skills/pentest-output/scripts/engagement.py start --name <short-name>`
  creates `evidence/<YYYY-MM-DD>-<short-name>/` (with `engagement.json`) and
  points `evidence/current` at it; `show` and `end` print and remove the
  link. AGENTS.md has the agent start it at kickoff, every skill's example
  paths write under `evidence/current/`, `run.py` follows the link (and warns
  when no engagement is started), and the Greenbone helper's `evidence_dir`
  default is now `auto`, the current engagement's `scanning/gvm/` (the earlier
  default `evidence/scanning/gvm` means the same). One engagement's files no
  longer mix with another's, and an engagement is archived or deleted as one
  folder. Files from earlier engagements stay where they are.
- **Investigation tool errors say what to pass.** In production, 70% of
  investigations had a failed query, most often a process tree asked for with
  a host name instead of a process ID. `process_tree` now refuses a value that
  cannot be a `process.entity_id` before querying and says how to get one
  (`event_search` grouped by `process.entity_id`; a PID gets the matching
  filter). `event_search` names the field to use instead of one it does not
  offer (`process.user.name` → `user.name`, `process.parent.executable` →
  `process.parent.name`, close spellings), and explains how to match IP
  fields. A query that times out is retried once on the most recent half of
  its window, as a memory-limit failure already was. Chat uses the same tools.
- **Triage prompts are bounded.** Some hosts with a flood of linked events
  made prompts of about 250k tokens (a normal one is about 20k), and the
  model call failed. Above `TRIAGE_MAX_PROMPT_TOKENS` (default 60,000, in
  Settings > Triage) the host's linked events, then its integration and new
  alert groups, are summarized before the call: row count, time span, the
  ten most frequent values of the main fields (counted over every row), and
  a sample of 40 rows with long values cut. The prompt tells the model, and
  the run log names what was summarized.
- **Node results are summarized, not cut.** A node tool result longer than
  `NODE_RESULT_CHARS` (default 12,000) was cut mid-row with "narrow the
  filters", which cost the loop a step. It is now shown as a digest: the row
  count, the five most frequent values of each column counted over every row,
  and as many whole rows as fit. The full result is kept on the node next to
  the job file (`<task id>-Q<n>.csv`, root or SYSTEM only). Linux and macOS
  (`node/result-digest.js`, new) and Windows (`investigate-node.ps1`) give the
  same output.

- **Prompt caching.** Prompts are now sent stable part first, and for Claude
  models (through the `anthropic` backend or a LiteLLM gateway) the stable
  part carries cache marks, so the provider bills it at a fraction of the
  input price after the first call. Investigations: the system prompt and tool
  definitions, the memory (the same for every investigation of a run) and the
  seed (the same for every step); only the step's state is new. Triage: the
  instructions and the run's memory, shared by every host of a run. Node
  loop (Linux, macOS, Windows): the system prompt, tool definitions and the
  directive. The step prompt in `loop-spec.json` now puts the host, directive
  and queue context first. `LLM_PROMPT_CACHE` (`auto`, `on`, `off`; in
  Settings > Model and in node settings) controls it; `auto` leaves other
  providers, which cache on their own, untouched. Triage and investigation
  reports record `cache_read_tokens` and `cache_write_tokens`, and the node's
  run log line gives the same counts.

- **A first evidence round in code.** Before the first model call, an
  investigation now runs the queries almost every one starts with: the
  host's alerts, its logons, its rare external connections and the process
  trees of the first two alerting processes. A node runs `first_round` from
  `loop-spec.json` (host overview, recent logons, current network
  connections). The model starts from their results and is told which query
  IDs they are, instead of spending its first step asking for them. They
  count against the tool-call budget like any query.
  `INVESTIGATION_FIRST_ROUND` (Settings > Investigation) and
  `NODE_FIRST_ROUND` (node settings) turn it off.

- **Model relay: nodes hold no model provider key.** A node on the new
  `LLM_BACKEND=fleet` sends each model step to the poll server's `/model`
  route over the mutual-TLS channel it polls on, identified by its client
  certificate, and the orchestrator calls the provider with a key no node
  holds (`/etc/agentic-fleet/model-relay.env` and
  `secrets/model-relay.key`, from the investigator's model and key). The
  node gets only the result. One key to rotate instead of one per node; a
  removed node loses the model with its certificate; an Ollama on the
  orchestrator serves every node. `install-orchestrator.sh` asks to turn it
  on (`--model-relay`, `--no-model-relay`), enrollment then offers nodes the
  relay, and the Linux, macOS and Windows node installers use it, ask for no
  key and remove an old one. At most two calls at a time per node; each call
  is logged with its node, tokens and cache use. Each node has limits per
  minute and a daily token budget, which a restart does not reset. See doc 03,
  "Model relay".

- **Placeholders for sensitive values** (`LLM_PLACEHOLDERS`, on by default,
  also after an upgrade; Settings > Model). Before every triage and investigation model
  call, internal IP addresses, internal host names and the data's user names
  become tokens (`IP_1`, `HOST_2`, `USER_3`), and the replies and tool-call
  arguments are swapped back before anything runs, so reports and cases keep
  the real values. One mapping per triage run or investigation keeps prompts
  cacheable. The model relay does the same for nodes' internal addresses and
  the fleet's host names. Chat, note suggestions and ATT&CK mapping are not
  covered yet. See doc 09, "What the model provider sees".

- **Passwords stay out of pentest command lines and evidence.** `run.py`
  takes `--redact-file <file>` (and `--redact-env <NAME>`): the password is
  replaced with `[REDACTED]` in the saved log and the digest as the output
  streams, so a tool that echoes it (netexec prints it on every successful
  login) never writes it to disk, and a command whose arguments contain it is
  refused. The `pentest-output` skill shows the pattern (a mode-600 file
  handed to netexec's `-p`, xfreerdp's `/from-stdin`), the AD, network and
  data-exposure examples use it, and AGENTS.md forbids passwords in any
  process's arguments.
- **Greenbone credentialed scans check the login port first.** With `--auth
  smb` (or `ssh`) the helper checks that TCP 445 (or the SSH port) answers
  before storing a credential, refuses the scan with "SMB (TCP 445) is not
  reachable" when it does not, and adds the port to the scan when the port
  list left it out. Before, a Windows host exposing only RDP gave a finished
  scan with the login "not reported". `login_port_check` turns it off.
- **Provided credentials are not a finding.** The `pentest-report` skill
  rates what testing with the operator's credentials revealed (for example
  `NOPASSWD: ALL` sudo) instead of "the provided account is an
  administrator", and recommends rotation only for credentials exposed beyond
  the operator's intent, never when the operator said it is not needed.
- **The agent asks before running commands over RDP** (it disconnects anyone
  logged in) and prefers SMB, WinRM or SSH for proof of access.

### Fixed
- **Pentest `run.py`: `--redact-file` understands settings files.** It redacted
  only whole lines, so with a `NAME=password` file the password alone was kept in
  the evidence. The password on such a line (or `name: password`) is now redacted.
- **Pentest `run.py`: `--timeout` now stops the tool.** It ended only the shell,
  so a scan or attack tool could keep running past its limit (all earlier
  versions). The command now runs in its own process group, which is stopped on
  a timeout, on Ctrl-C and when `run.py` itself is ended. Commands with the same
  label in the same second no longer overwrite each other's evidence.
- **Security: `zod` 4 in the report sink**, for GHSA-mrhx-c7xc-m3w5 (memory
  exhaustion on oversized input). It words the sink's tool description
  differently, so the installer now updates its pin after installing the
  sink; before, the daily audit would have reported a changed tool.
- **The model relay tells nodes only what kind of failure it was.** After a
  timeout or a refused connection, the provider's address reached the node
  and its report, and a provider's error text could too. Those details are
  now only in the orchestrator's log (`journalctl -u agentic-fleet-poll`).
- **Failed connections say why.** When every address of a name failed, a
  Linux or macOS node logged an empty reason. It now gives each one.
- **Reports name the right reason for an unfinished investigation.** All of
  them blamed the step limit. They now tell apart a model that stopped
  calling tools, the query limit and the time limit.
- **Security: the report sink checks who sends a report.** Every node holds
  the same report token, and the sink believed the node name in the report,
  so an enrolled node could report as another one or replace another node's
  finding. It now takes the node from the client certificate, as polling
  does, and refuses a report for a task that was given to another node. A
  name the node never had is replaced with its enrolled name, and logged.
- **Security: a report's task ID can no longer write outside the spool.** It
  became part of a file name unchecked, so an enrolled node could write a
  `.json` file elsewhere on the orchestrator with the service user's rights.
  Task IDs with anything but letters, digits and `. _ : -` are refused.
- **The `pentest-sast` skill loads again.** Its description had a ": " inside
  an unquoted multi-line value, which YAML reads as a new key, so OpenClaw
  skipped the skill ("Skipping invalid skill ... BAD_INDENT") and the agent
  had no SAST track. A new test checks every skill's front matter.

- **Engagement folders are easier to tell apart.** `engagement.py start
  --model` records the model in `engagement.json`; `engagement.py list`
  prints every engagement with its start time, name, model and report. When an earlier run
  left `current` pointing at its folder (it failed or was reset), the agent
  switches with `--switch` and says so, instead of setting
  `PENTEST_EVIDENCE_DIR`, and it ends each engagement after the report.

- **Doc 09, address blocks:** it still said that a blocked address could not be
  unblocked and that blocks end at a reboot; neither is true since v0.3.0.

- **Windows nodes:** a model reply with a stray `{` or `[` in its text no longer
  ends the model call with an error; a collection tool that runs past its time
  limit is stopped and its memory released; and `poll_url` and `report_url` must
  be `https://`, as the model URL already had to be.
  `transport/tests/windows/node-loop.check.ps1` checks all three without Pester.

- **Pentest launcher: operator options override the defaults.** `pentest`
  passed its own `--skills`, `--evidence` and `--key-file` before `"$@"`, so a
  value the operator added was ignored. The operator's arguments now come first
  and win.

### Added
- **Own-stack pentest harness, `pentest-harness/`.** It replaces OpenClaw for the
  pentest agent, so we own the whole stack. It
  reuses the fleet model layer (`transport/node/model.js`) and the pentest
  methodology unchanged (`SKILL.md`, `SOUL.md`, `run.py`), and adds control
  OpenClaw lacks: scope compiled into an `nftables` egress ruleset (output
  policy drop), a per-command scope check, phase gates on exploitation /
  credential attacks / post-exploitation, evidence through `run.py`, and a
  structured plan/assets/findings record rendered to a report. Placeholder
  masking is on by default (`LLM_PLACEHOLDERS=off` to disable), with the
  invariant that the reply and every tool argument are unmasked before the scope
  check and execution, so the command always targets the real host. See
  `pentest-harness/README.md` and `DESIGN.md`. Wazuh support moves to v0.5.
- **Pentest harness parity:** filesystem confinement for shell commands
  (`confine.mjs`): with bubblewrap on Linux, files are read-only except the
  evidence folder, a fresh per-engagement HOME and `/tmp`; known credential
  locations, the model key file and other engagements are hidden (other files
  stay readable). As root, commands keep only the privileges scanners need, so
  they cannot remount files or change the firewall rules. The network namespace is shared so the nftables scope still
  applies. `--confine-writable`, `--confine-blind`, `--confine-show` and
  `--drop-caps` tune it. Commands do not inherit the model settings or key, and
  the time limit (`--tool-timeout`, default 1800 s) and Ctrl-C stop the tool,
  not only its parent. A second run on the same day gets its own folder. An operator progress
  feed with per-phase coverage and severity tallies (`progress.mjs`). A parity
  test confirms all 16 skills load and are advertised through the harness.
- **Pentest harness, operator credential files** (`--confine-show FILE`): the
  agent's commands can use the file, and its passwords are kept from the model,
  the evidence and the activity feed. The harness warns when a path will not
  work in the sandbox (`~`, or a hidden folder). Doc 05 has a new section,
  "Credentials the agent must read".
- **Pentest harness, scope rules:** this host's DNS servers and the addresses of
  in-scope names and URLs are now allowed; a made-up placeholder is refused.
- **Pentest installer** also installs `bubblewrap` and `nftables`.
- **Pentest harness, bounded parallel recon** (`--recon-workers N`): read-only
  recon shell commands run concurrently (shell execution moved from `spawnSync`
  to async `spawn`); exploitation, credential attacks and post-exploitation stay
  sequential and gated, so the phase authorization is never raced. Default 3.
- **Pentest harness, subnet-preserving placeholders** (`--placeholder-subnet`,
  and a `{ subnet }` option on the shared `Placeholders` class, default off so
  the fleet's flat `IP_n` behavior is unchanged): hosts in the same `/24` get a
  shared token prefix (`IP_1_5`, `IP_1_9`), so the model can reason about a
  subnet while the real network prefix stays hidden.
- **Pentest agent: off OpenClaw entirely.** v0.4 runs the agent on the fleet's
  own harness; OpenClaw is no longer installed or required. `install-pentest-agent.sh`
  installs the harness and skills under `/opt/agentic-pentest`, asks for a model
  provider (written to `~/.agentic-pentest/model.env` + `secrets/llm-api.key`),
  creates the operator working directory `~/.agentic-pentest`, and installs a
  `pentest` command (`sudo pentest` opens the web UI). Nothing references
  `~/.openclaw`. The agent's own config and secrets are hidden from its commands.
- **Pentest harness, talk to the agent in the browser.** Start it, open
  `http://127.0.0.1:8080/` and describe the job. The agent drafts the scope, you
  approve it on the page, and the chat stays open: it answers while commands run,
  asks before anything the scope does not authorize, and takes scope changes,
  Stop, follow-up questions and new engagements. No scope file is written by hand
  (`--scope` remains for automation). The firewall rules load on approval when run
  as root on Linux. The page also shows the plan, findings, activity and report,
  and the masking switch. It has no login and listens on `127.0.0.1` only
  (`--web PORT`, default 8080). `pentest-web <dir>` views an earlier engagement.
- **All work in this release is v0.4.** There is no v0.3.4; the "added in v0.3.4"
  annotations in the relay, prompt-cache, placeholder and node-loop code and
  docs now read v0.4, and `test_v034.py` is `test_v04.py`.
- **Doc 05, provider plugins:** what to do when an OpenClaw version does not
  include a model provider (for example DeepSeek): install its plugin.
- **Doc 05, "Evidence layout":** the folder tree, file names, what every
  finding records, that passwords never enter the evidence, and archiving.

## [v0.3.3] — 2026-12-17

Documentation only: no installer, node or orchestrator code changes.

### Changed
- **Figures redrawn in an editorial style.** Every figure in `docs/figures/`
  now uses a paper background, ink and grey with one accent color for the
  main flow, 1px lines without shadows, rounded elbows, a serif title, and a
  `<title>` and `<desc>` in each SVG for screen readers. The style follows the
  rules of [diagram-design](https://github.com/cathrynlavery/diagram-design)
  (MIT) and lives in `docs/figures/editorial_style.py`; the data flow
  diagrams keep their layouts and notation through `dfd_style.py`, which the
  architecture and node loop scripts now share. No web fonts are loaded.
- **Component responsibilities figure** (doc 01) is now generated by
  `make_responsibilities.py`, with an SVG, instead of being a PNG only.

### Added
- **Remediation approval sequence** (doc 07, "How a request is approved"):
  from the analyst's request through the minting service, the queue and the
  node's poll to the executor and back, with what each step checks.
- **Live or dry-run flowchart** (doc 07, "On or off, live or dry-run"): the
  orchestrator's decision when it signs an approval, then the host's pin.
- **Pentest tool output, before and after** (doc 05, "Keeping token use
  down"): `run.py` and `summarize.py` keep full tool output in the evidence
  and send the model a digest.

## [v0.3.2] — 2026-12-15

### Changed
- **Pentest agent token use:** tool output no longer floods the model's
  conversation. A new `pentest-output` skill runs noisy tools through
  `scripts/run.py`, which keeps the full output as an evidence file and
  prints a short digest, and `scripts/summarize.py` summarizes saved nmap,
  nikto, gobuster, ffuf and sqlmap output. AGENTS.md tells the agent to use it
  and never to read whole logs. The tool inventory moved from TOOLS.md into a
  `pentest-tools` skill read on demand, and AGENTS.md no longer repeats each
  skill's description: the instructions sent with every model call shrink from
  about 37.7 KB to 21.6 KB.
  Each phase skill now invokes its noisy tools (nmap, nikto, gobuster, ffuf,
  sqlmap, hydra, nuclei, trufflehog, the PEASS and Kubernetes scanners, and so
  on) through `run.py` in its example commands, so using the helper is the
  default the agent copies, not only a rule in AGENTS.md.
- **Greenbone scans see hosts that drop ping:** targets now use the
  `alive_test` in the helper's config, default "Consider Alive". The GVM
  default pings the host first, so Windows hosts that drop ICMP were marked
  dead and "scanned" in under a minute with no results, which read like a
  clean host. Targets made before this change are not reused.
- **Greenbone scans never guess passwords unless allowed:** the scan profile is
  now Full and fast without the Brute force attacks, Default Accounts and
  Denial of Service families (`exclude_families`). The helper checks the copy
  before every scan and refuses if an excluded family still has NVTs or the
  copy lost too many. `scan --allow-brute-force` keeps the two password
  families for engagements that allow brute force.

### Added
- **Credentialed Greenbone scans:** `gvm_scan.py scan --auth ssh|smb --login
  <account>` reads the password from stdin (`--password-stdin`) or an
  environment variable, never from an argument. The operator keeps credentials
  wherever and however they like and tells the agent in plain language; the
  agent pipes the one password it needs to the helper, so passwords stay out
  of the conversation, the evidence and every command line. The password
  reaches gvm-cli in a private temporary file. The scan's credential, target
  and task are deleted once the report is saved, and `gvm_scan.py cleanup`
  removes any a stopped run left. The output reports whether GVM's login
  worked.
- **Raw Greenbone reports kept:** every report the helper reads is also saved
  as the raw GMP XML next to its JSON and Markdown, and the skill tells the
  agent to use only the helper for GVM and to keep every report it cites in
  `evidence/scanning/gvm/`.

### Fixed
- **Windows remediation executors never started.** The executor's start-up
  check, which refuses to run if anyone but SYSTEM or Administrators can change
  its files, counted read-only access as write access. The installer gives
  `BUILTIN\Users` read-only access to `C:\Program Files\agentic-fleet`, so every
  Windows executor stopped at start-up ("can be changed by an account other
  than SYSTEM or Administrators") and the SIEM AI Assistant showed it as never
  reported. The check now looks only at rights that change something (write,
  append, delete, change permissions, take ownership); the guarantee is
  unchanged. Reinstall or upgrade Windows nodes with the new package.

## [v0.3.1] — 2026-12-14

### Fixed
- **Nodes could not poll after an orchestrator upgrade to v0.3.0.**
  The orchestrator installer copied the shared modules from a fixed list that
  missed `common/remediation-settings.js`, so the poll server and the
  remediation queueing service stopped at start-up: no node could poll,
  report or receive work. The installer now copies every shared module, and a
  new test (`transport/tests/install-sets.test.mjs`) checks that everything
  the installers and bundles install has its imports installed too.
- **Failed fleet services are hard to miss:** the installer waits for the
  report sink, registration and poll services, treats one that keeps
  restarting as failed, prints its last messages, and repeats the warning at
  the end of the install.
- **Nodes offered only containment:** the orchestrator kept only the older
  fields of each node's executor status and dropped what policy version 3
  executors report (policy version, platform, execution mode, actions). Every
  upgraded node therefore looked like an older executor in the SIEM AI
  Assistant. The fields are now kept, each checked. Nodes need no change: the
  next poll after the orchestrator upgrade brings them in.

### Added
- **Add a Node (AI Fleet tab):** download the Linux, macOS and Windows node
  packages from the SIEM AI Assistant, with each package's SHA-256 and the
  install steps for its operating system. The orchestrator's install bundle
  now carries the node packages (`node-packages/`), and the installer puts
  them in `/opt/soc-assistant/downloads`, so nodes get the orchestrator's own
  version. Any signed-in analyst can download them; they hold no secrets.
- **Enrollment secret in the assistant:** administrators (Elastic
  superusers) can show the enrollment secret, generate a new one, or set
  their own (32 to 256 characters). The registration server reads the
  current secret at each enrollment, so a change needs no restart. Nodes
  already enrolled are unaffected. Each view and change is logged.
- **Node versions on the AI Fleet tab:** each node reports the version and
  build of the code it runs on every poll; the Nodes table has a Version
  column, and the Remediate page shows it. Nodes installed before this
  report the version of their last finished install or upgrade instead, so
  no node needs reinstalling for it.

## [v0.3.0] — 2026-12-14

### Added
- **Remediation and host containment from the SIEM AI Assistant**
  (2026-12-03). Analysts remediate enrolled nodes from the web UI, without
  signing in to the host or to the orchestrator: contain or release a host,
  block an IP address, kill a process, disable a service (AI Fleet tab >
  **Remediate**, or **Remediate &lt;host&gt;** on a case). The orchestrator
  installer creates the Elastic application privilege
  `agentic-fleet:remediate` and the role `agentic-fleet-remediator`; analysts
  with that role, and superusers, can request remediation, with a required
  reason. A root service with no network access (`agentic-fleet-remediate-mint`)
  checks each request against the node policy and mints a single-use approval
  with the node's key; `agentic-fleet-remediate-enqueue` queues it, and nodes
  receive it on their next poll and report the result. The AI Fleet tab shows each
  node's executor (live or dry-run, contained) and the request history.
- **Host containment** on Linux (iptables/ip6tables chains), macOS (pf anchor
  `com.apple/agentic-fleet-contain`) and Windows (Windows Firewall rules, all
  profiles on). A contained host reaches only the orchestrator, the
  containment allowlist asked by the orchestrator installer (default:
  Elasticsearch 9200 and Fleet Server 8220), its model endpoint, DNS and DHCP;
  existing connections are cut. It survives a reboot. If the orchestrator was
  never reachable within 10 minutes of containment, the host releases itself
  (ledger event `containment-auto-release`).
- **Remediation catalogue (node policy version 3).** New host actions, each on
  Linux, macOS and Windows unless noted, each with an undo that restores the
  recorded state: block a domain (hosts-file sinkhole) and unblock it, unblock
  an IP address, quarantine and restore a file, disable and enable a local
  account, end a user's sessions, remove and restore administrator rights,
  require and cancel a password change, revoke and restore an SSH key, disable
  and enable a scheduled task (cron lines by hash, systemd timers, Task
  Scheduler), disable and enable a launch item (macOS), disable and restore an
  autorun entry (Windows), enable a service again with its recorded start type,
  restore a security agent from the node's `SECURITY_AGENTS` list, and restore
  the audit policy captured at install (Linux auditd, Windows auditpol) and
  revert it. Database, directory-service, identity-provider and cloud actions
  are out of scope.
- **Evidence and undo:** before any change the executor records the prior state
  and keeps copies of edited files and exported registry values (SHA-256,
  owner, mode, times) in a root- or SYSTEM-only `evidence/<request ID>/`
  directory. Nothing is deleted. Results list what changed, what was already in
  place (`no-change`) and what failed (`partial`). **Request undo** in the
  remediation history pre-fills the inverse action; it needs its own reason and
  approval.
- **Protected objects** enforced by the executor, whatever the approval:
  built-in and configured accounts (`PROTECTED_ACCOUNTS`, by default the
  installing administrator) and the host's last enabled administrator; the
  fleet's and Elastic's services and processes, `PROTECTED_SERVICES` (sshd;
  WinRM and RDP if enabled at install) and `SECURITY_AGENTS`; the
  orchestrator, model endpoint, DNS servers and containment allowlist (applied
  to `block_ip` and `block_domain` too); system and fleet directories. Each
  refusal is reported with its reason.
- **Live or dry-run is set on the orchestrator** (SIEM AI Assistant >
  Settings > Remediation; administrators only; dry-run on a new
  install). The minting service signs the mode into each approval; executors
  follow it by default, so no host needs its own setting. `--exec-dry-run`
  (`-ExecDryRun`) pins a host to dry-run; `--exec-follow` (`-ExecFollow`)
  undoes it, and `--exec-live` (`-ExecLive`) is now an older name for it.
  Analysts can ask for a dry run on one request. The AI Fleet tab shows each
  node's effective mode. Nodes upgraded from an earlier install follow the
  orchestrator.
- **Per-node actions:** each executor reports its policy version, platform and
  actions; the assistant offers each node only those (containment only on an
  older executor). The Remediate page groups actions by category, gives each
  argument a labeled field with its expected form, and previews the commands
  for the node's platform.

- **Read-only mode: `REMEDIATION_ENABLED`** (default `true`). The orchestrator
  installer asks whether to allow remediation (`--no-remediation` /
  `--remediation` set it): off, the SIEM AI Assistant offers no remediation,
  the minting and queueing services refuse and are stopped, and the poll server
  delivers none. Each node installer has the same switch (Windows:
  `-NoRemediation` / `-Remediation`): off, no remediation executor is
  installed (an existing one is removed; a contained host must be released
  first) and the poll client refuses any remediation. With
  `--mode investigator`, the orchestrator runs with no nodes at all. The
  README, setup and security guides describe the three levels.
- **Two-factor sign-in for the SIEM AI Assistant** (TOTP, RFC 6238, any
  authenticator app), on by default. After the Elastic password, every sign-in
  asks for a code; an analyst without an app sets one up at their next
  sign-in. Administrators turn it off or on, and reset a lost app, in the
  Settings tab. Codes are single-use, and five wrong codes lock code checks for
  10 minutes. Secrets live in `/var/lib/agentic-fleet/assistant-2fa` (mode 700).
  Remediation needs no code of its own: the remediator role decides who may
  request it.
- **Login wording:** triage, investigations and nodes call failed logins
  "brute force" or "password guessing" only for many password attempts on real
  accounts. A scanner's or penetration tester's few invalid-user or
  default-account attempts are "SSH login probing" or "invalid-user login
  attempts".
- **Verdict check:** an investigation's verdict field must agree with the
  report's written conclusion (its "Verdict:" part). When they disagree, the
  verdict follows the conclusion and the report says so (`verdict_check` in the
  investigation document), except that a written conclusion never turns a
  verdict into one that closes alerts. Seen with one model: "likely malicious"
  recorded while the conclusion said "inconclusive, leaning benign".

### Changed
- **One branch:** the `v0.2-dev` branch is gone; `main` holds the current
  release and is what the docs clone and `make-bundles.sh` builds by default.
  Releases stay tagged (`v0.2.10` and earlier).
- **One verdict per title:** a model's title that leads with verdict words
  ("Likely Malicious Inconclusive ...") or ends with ", Leaning Benign" keeps
  only the report's verdict.
- **Analyst Notes:** the **Add a note** button sits on its own line, clear of
  the pager.
- **Remediation on or off in the Settings tab** (administrators): off, the
  assistant offers no remediation and the minting, queueing and poll services
  refuse or deliver none. The orchestrator installer's `--no-remediation`
  stays a harder off that the Settings tab cannot undo.
- **Two-factor setup shows a QR code** to scan, drawn by the assistant
  (`assistant/backend/qr.py`, no new package); **Can't scan it?** shows the
  setup key and link instead.
- **AI Fleet tab:** nodes are listed by name, A to Z (the Node header reverses
  the order); the list pages past 10 nodes.
- **Versions on show:** every installer names the version it installs, with
  its build time (line 2 of each bundle's `VERSION`), and its review shows the
  version already installed. The SIEM AI Assistant shows its installed version
  in the top bar.
- **Two-factor recovery from the console:** `totp.py reset <user>`, `off`, `on`
  and `status` on the orchestrator, for when no administrator can sign in.
- **No stale "v0.2" labels:** the node installers no longer call
  themselves "v0.2", and node reports no longer say "node loop v0.2"; docs
  and file headers that labeled the current release as v0.2 were updated
  (bundle paths are `dist/v0.3-<commit>/`).
- **Node policy version 3** (machine-readable: each action has `undo`,
  `describe`, `category`, `mitre`, `platforms` and a per-platform `preview`).
  `contain_host` and `release_host` replace `isolate_host`, which could never
  run. Every action is `allow`; each still needs a single-use approval and a
  live executor. `quarantine_file` replaces `quarantine_file_unix` and
  `quarantine_file_win`. A version 2 node refuses version 3 actions and
  arguments; update nodes to use them.
- **`kill_process`** takes the process's start time (and optionally its
  executable's SHA-256) and refuses a reused process ID; it can stop the whole
  tree, and escalates from TERM to KILL after 5 seconds (Windows:
  `Stop-Process -Force`).
- **`block_ip`** accepts IPv6 and CIDR ranges, tags its rules
  (`agentic-fleet-block`), and its blocks survive a reboot.
- **Windows executor:** actions run as cmdlets with every value as a parameter
  (`transport/windows/actions.psm1`), replacing `netsh`, `taskkill` and
  `sc.exe`.
- **macOS executor start-up check:** it refused to start because
  `/private/var/run` is writable by the `daemon` group. Directories writable
  only by `wheel` or (on macOS) `daemon`, groups of root and system accounts,
  are now accepted; anything other users can write is still refused.
- **Executor status:** a node that follows the orchestrator reports
  `live: false` with its `exec_mode`, so an older assistant no longer shows it
  as live.
- **Linux executor unit:** more capabilities (ptrace, file ownership and
  permission overrides, audit control) and no `ProtectHome` or `PrivateTmp`,
  because the new actions edit `/etc`, home directories and `/tmp`;
  `ProtectSystem=true` keeps `/usr` and `/boot` read-only.
- **Node installers** write `PROTECTED_ACCOUNTS`, `PROTECTED_SERVICES` and
  `SECURITY_AGENTS` defaults (kept on re-runs) and capture the audit-policy
  baseline once.
- **Nodes:** the poll client runs approved remediations through the local
  executor and reports results and the executor's state on each poll. On Linux
  the executor service now starts at boot (`systemctl enable
  agentic-fleet-exec.service`) and restarts always. Update nodes to use
  remediation from the assistant.
- **Trust change:** the minting service trusts the assistant's service account
  to have checked the analyst's privilege (see
  [09-security-considerations.md](docs/09-security-considerations.md)).

### Documentation
- **Figures:** a new remediation data flow figure (request, minting, queue, poll, executor, containment guard) in 07; the architecture, SIEM AI Assistant, node investigation loop and SIEM AI analyst pipeline figures redrawn for v0.3.0 (two-factor sign-in, remediation, Investigate now, replay, verdict check, note proposals and traffic scopes).
- Remediation in [07-operations.md](docs/07-operations.md#remediation)
  rewritten for the assistant, with the action catalogue (platforms, undo,
  commands) and the evidence directory; containment, executor refusals,
  `no-change` and `partial` results, and manual release in 08; the trust
  change, protected objects, evidence and undo, and the limits of
  `block_domain`, the audit baseline and the executor sandbox in 09.
- Pester tests for the Windows executor (`transport/tests/windows`).
- The executor check in 06 uses the SIEM AI Assistant first; the node README
  says the root minting service also mints for analysts with the remediator
  role.

## [v0.2.10] — 2026-12-11

### Added
- **Analyst notes for traffic with an address:** a new note scope, **Traffic
  with these addresses** (`sources`), for activity with an outside address such
  as an authorized scanner, a penetration-test box or a VPN range. The note
  reaches any host whose alerts involve those addresses (source or destination),
  within its hosts and alert names if set. Triage reports record those addresses
  (`peer_ips`), so investigations find the same notes. Note suggestions and
  merges use the new scope too.
- **Kali pentest installer installs every tool:** the tools Kali does not
  package (`jwt_tool`, `graphw00f`, `kr`, `kubeaudit`, `kdigger`,
  `amicontained`, `dependency-check`, `rakkess` via krew, `kube-hunter`, and
  `newman` when npm is absent) are installed from their upstream projects,
  pinned to a version or commit and checked against a published checksum,
  into `/opt/agentic-pentest-tools` with commands in `/usr/local/bin`. The
  installer no longer prints commands to run by hand.

### Changed
- **Notes page:** the scope field is now "IP ranges of the hosts this note is
  about", with a new "Traffic with these addresses" field. A note or proposal
  whose host ranges hold none of the hosts triage reported on in the last 30
  days is flagged, with a button to move the ranges to traffic addresses.
- **Authentication queries:** `auth_events`, and `event_search` over
  authentication data, add a sample of the raw events when rows marked as
  successes name no user and no source address (with `system.auth.ssh.event`
  and the dataset in the grouping), so the model does not read them as logons.

### Fixed
- **Model-suggested notes scoped to the wrong addresses:** a suggestion could
  put the addresses a host talked to (here, an authorized pentest range) in the
  host ranges, so the accepted note reached none of the hosts it was about. A
  proposal or update must now apply to the host of the case it came from:
  host ranges that hold none of that host's known addresses move to traffic
  addresses, and a scope that still misses the case gets the case's host. The
  note offered for an update must contain the case's host (before, any note
  with host ranges counted as related to every case).
- **No hosts for broadcast addresses:** triage no longer treats a subnet's
  broadcast or network address (for example `x.x.x.255`), the limited broadcast,
  multicast, loopback or unspecified addresses as hosts, so it opens no reports
  or cases for them.

## [v0.2.9] — 2026-12-10

### Added
- **Investigate now:** a button next to each waiting entry in Run Analysis >
  Investigation Queue starts that host's investigation at once. The entry leaves
  the queue list and the run shows under Recent Runs. While another
  investigation runs, it shows an error and changes nothing (`investigate.py
  --now`; the run is marked `refused` if an investigation started in between).
- **Replay mode for model comparison:** `investigate.py --replay --report <id>
  --notes-file FILE` reruns a past report without changing anything (no alert
  closures, cases, memory, queue or note writes; results in
  `siem-replay-investigations`), with frozen analyst notes, no live context and a
  clock fixed at the report's time. `replay.py` runs reports x models x notes
  conditions x repeats in a shuffled order and records each run.
- **Pentest agent:** new `pentest-sast` skill (source-code track in parallel
  with the dynamic phases: semgrep, trivy, OWASP dependency-check, syft,
  gitleaks, trufflehog, graudit; one CWE-tagged candidate list correlated with
  runtime findings). `pentest-api` adds ZAP with OpenAPI import, newman for
  Postman collections, mTLS and JSON/XML bodies. `pentest-mobile` adds insecure
  storage and weak cryptography, resilience controls (present or absent in the
  build) and best-effort CVE matching of bundled components. `pentest-report`
  maps findings to every compliance framework the operator names, one column
  each. The installer checks and installs the new tools (semgrep with pipx,
  newman with an existing npm), and the setup guide covers the install pitfalls
  found on a current Kali image.

### Changed
- **AI cases follow the latest verdict:** the case's `verdict:` tag, and its
  title while it is still the AI's (`[AI] ...`), change with each new report in
  either direction (before: only when the verdict became more serious), so a
  case no longer reads "Inconclusive" once the AI calls it benign. Severity
  still only rises, and a title an analyst edited is kept.
- **Run retention by age:** `RUN_KEEP_DAYS` (default 90) replaces `RUN_KEEP`
  (the last 50 runs), and Recent Runs lists every kept run, with pages (before:
  the newest 20).
- The investigator's `fleet_sweep` query tool is now `all_hosts_sweep`, so
  reports stop using "fleet" for all monitored hosts (the old name is still
  accepted).
- `CITATION.cff` describes v0.2 and carries the version, release date and
  repository.

## [v0.2.8] — 2026-12-08

### Added
- **Pages for long lists in the SIEM AI Assistant:** Nodes and Case Dispatches
  (AI Fleet), Node Reports, AI Investigation Cases and Analyst Notes, 10 per
  page by default (10, 20, 50 or 100). All node reports and the last 1,000 case
  dispatches can now be reached (before: 200 and 50).
- **Memory Files by date:** the daily files are grouped by year, month and day,
  which expand and collapse.

### Changed
- **AI Fleet:** the assistant's Fleet tab is now AI Fleet, and the models are
  told to write "AI Fleet" for this fleet and "Elastic Fleet" for Elastic's agent
  manager in triage, investigation and node reports and in cases. Upgrade the
  nodes too for their reports to follow.
- Tab and section headings in the assistant are in title case.

### Fixed
- **Recommended actions split into letters.** When the model sent the list as one
  text, the report listed its first 15 characters as actions. Text sent for any
  list in the investigator's case file or final report is now read as entries.
- **Nodes were sent a case's first AI report** with alerts added later. The
  directive now carries the latest report.

## [v0.2.7] — 2026-12-07

### Added
- **Investigation queue.** Triage and investigation have separate cron entries
  (hourly, and every 5 minutes). Investigations come from a queue that survives
  restarts (`.investigate_queue.db`), one at a time, the most urgent first by
  verdict, confidence, severity and host criticality, with waiting time counted.
  Reports on a host that is waiting or in its cooldown are investigated together
  instead of one being skipped. A malicious report with high confidence skips the
  cooldown; **Investigate this report** goes first, and waits its turn when an
  investigation is in progress. The queue is on the Run analysis page, and a
  report's page gives its place.
- **Analyst notes** replace standing notes and analyst decisions. A note lasts
  until it is removed (or an optional end date) and reaches only the hosts, IP
  ranges and alerts it names. Closed cases propose notes, and similar notes are
  suggested for merging; an analyst accepts each. A closed case that an existing
  note or proposal already covers proposes nothing, and one that adds to a note
  proposes an update of it, shown before and after. Reports record the notes' text
  (`analyst_notes_text`) and the notes a verdict rested on (`notes_applied`).
- **Install times.** The installers record when they run, and nodes report it,
  so the AI does not take the fleet's own upgrade or reinstall for tampering.

### Changed
- **The orchestrator installer asks only for what it cannot know**, including
  the model provider; `--ask-all` asks for everything, as before. An upgrade now
  also upgrades the investigator without asking.
- **Nodes use the orchestrator's model provider and model** unless another is
  chosen in the node installer, which asks for the API key.
- `MAX_INVESTIGATIONS_PER_RUN` is now `MAX_INVESTIGATIONS_PER_HOUR` (the old
  value is kept). A report during a host's cooldown is no longer added to its
  case as a comment; it waits in the queue.

### Fixed
- A damaged notes file is reported and left alone; adding a note used to replace
  it.

## [v0.2.6] — 2026-12-04

### Added
- **The orchestrator installer sets up the node-report dashboards**
  (2026-12-03). It asks "Ship node reports to Kibana dashboards?" (default
  yes) and, with yes, installs the `agentic-soc-reports` index template,
  creates the write-only ingest key, imports the data view, saved search and
  dashboard into Kibana (`transport/case-dispatch/dashboard-setup.js`), and
  writes the report sink's settings in the drop-in `dashboards.conf`. Only the
  Lens chart panels are left to build by hand. The orchestrator bundle now
  carries `deploy/config`.
- **SIEM AI Reports dashboard** (2026-12-04). The node-report dashboard,
  *Agentic SOC — Investigation Reports*, is renamed **SIEM AI Reports** and now
  shows triage reports, escalated investigations and node reports on one page
  (last 24 hours, refreshed every 15 minutes). Its file is
  `deploy/config/kibana-siem-ai-reports.dashboard.ndjson`; the saved object
  keeps its ID, so an earlier import is replaced in place. The saved search
  *Agentic SOC — Reports (raw)* is now **Node Reports**. The investigator's own
  **SIEM AI Investigator** dashboard is unchanged.
- **Evaluation fields in the SIEM AI investigator's reports** (2026-12-03).
  Triage reports record `tokens_used`, `model_calls` and `tokens_estimated`
  (all attempts for the host, from each provider's usage figures) and
  `security_copies_found` (open Security copies a closing verdict found; a log
  line says when there are none, so a benign verdict that closes nothing shows
  why). Investigation reports record `citations` and `citations_removed` by
  the evidence check.

### Changed
- **Triage reads integration alerts once they are 7 minutes old**
  (`INTEGRATION_DELAY_MINUTES`, default 2 before; 2026-12-03). Elastic's
  External Alerts rule copies them every 5 minutes, and only a copy can be
  closed: alerts read younger often had no copy yet, so a benign verdict left
  them open, and the next run started after them. Verdicts on integration
  alerts come up to 5 minutes later. The Settings tab shows the new default.
- **The report sink verifies TLS** to Elasticsearch (`DASHBOARD_CA_CERT`, or
  the system CAs) and to the ATT&CK model endpoint (`ATTACK_MAP_CA_CERT`). It
  used to skip certificate checks for both. `DASHBOARD_INSECURE_TLS=1` and
  `ATTACK_MAP_INSECURE_TLS=1` turn the check off for test clusters. A manual
  setup against a self-signed Elastic needs `DASHBOARD_CA_CERT` after
  upgrading.

### Fixed
- **Benign integration alerts that cannot be closed are reported**
  (2026-12-03). When a benign or false-positive verdict finds no Security copy
  of its integration alerts, triage checks whether the copies are already
  closed (by another host's report or an analyst) or were never made, and each
  run ends with one warning naming the alert types that have no copies, with
  counts and what to check in the External Alerts rule.
- **The SIEM AI Assistant on Python 3.13 and later** (2026-12-03): Python's
  strict certificate checks rejected the CA that Elasticsearch generates at
  install, which has no key-usage extension, so sign-in would fail. The chain
  and host name are still verified.

### Documentation
- **The remaining ASCII diagrams are figures** (2026-12-03), in the style of
  the others, each with an SVG and the script that draws it (shared helpers in
  `docs/figures/dfd_style.py`): report shipping to the Kibana dashboards, a
  level 1 data flow of the report sink (`Report_Shipping_Data_Flow.png`,
  chapter 10); remote nodes through a proxy and a VPN
  (`Remote_Nodes_Network_Path.png`, chapter 03); and the SIEM AI Assistant, a
  level 1 data flow of 3.0 (`SIEM_AI_Assistant_Data_Flow.png`, its README),
  which now shows chat, the settings service and the directive tool. The
  assistant README no longer says it changes nothing apart from starting runs.
- **Outdated graphics replaced** (2026-12-03). The SIEM AI analyst pipeline
  diagram (chapter 01) is redrawn from a new script,
  `docs/figures/make_analyst_dfd.py`, and now shows the standing notes, the
  closure hold, the per-host cooldown and cap per run, reputation lookups and
  runs started from the SIEM AI Assistant. The September screenshot of the
  node-report dashboard in chapter 10, which showed v0.1 reports, is removed;
  the SIEM AI investigator's README shows its own dashboard instead, with host
  names and addresses replaced by examples.
- **Docs no longer send installer users through installer steps**
  (2026-12-03). Chapter 10 starts with what the orchestrator installer already
  did (report sink, pending folder, case comments, the investigator's
  dashboard) and what is left to turn on node-report shipping, and no longer
  asks for a saved search and report table that the dashboard import already
  creates. The assistant README's manual setup has its own heading (it read as
  part of removal); the registration and node READMEs say the installers run
  those commands; the pentest chapter says which Greenbone parts the installer
  covers. A stale note that node remediation keys are copied by hand is
  removed.

## [v0.2.5] — 2026-12-02

### Added
- **Triage reports say why they were not investigated** (2026-12-02). A
  triage report's page in the SIEM AI Assistant shows whether it was
  investigated (with a link) and, if not, why, in the investigator's own terms:
  the triage failed, the verdict does not qualify, its confidence is not in
  `INVESTIGATE_MIN_CONFIDENCE`, inconclusive reports are off, the host is in
  its `INVESTIGATE_COOLDOWN_HOURS` window, it waits for the next hourly run or
  behind `MAX_INVESTIGATIONS_PER_RUN`, it aged past
  `INVESTIGATE_LOOKBACK_HOURS`, or the investigator skipped it (analyst
  closure, known noise) or its investigation failed. It uses the settings as
  last exported by the settings service and reads the investigation index with
  the analyst's key.
- **Disposition when closing an AI case** (2026-12-02). The Close dialog asks
  for a disposition (true positive, authorized, false positive, benign,
  undetermined). The case is tagged `disposition:<choice>`, replacing any
  earlier disposition tag, and a "Disposition:" line is added to the closing
  comment, which the investigator reads as the analyst's decision.
- **`NODE_DEPLOYMENT_CONTEXT` node setting** (2026-12-02). `off` (`false` in
  `node.json`) leaves the description of the node's own fleet software out of
  the prompt, on Linux, macOS and Windows nodes, for example to measure what it
  changes; the report's engine line then says so. Default on.

### Changed
- **Node loops: a different `limit` alone is a repeated query** (2026-12-02).
  A query with the same tool and filters as an earlier one, differing only in
  `limit`, is not run again when the earlier run returned all of its rows (it
  was neither cut off at its limit nor at the result size), since no other
  limit can return anything new. A report had re-run a 0-row logon query with
  only `limit: 20` added.

## [v0.2.4] — 2026-12-02

### Added
- **More cloud model providers** (2026-12-02). `LLM_BACKEND` now also accepts
  `xai` (alias `grok`), `deepseek`, `moonshot` (alias `kimi`), `mistral`,
  `qwen`, `groq`, `openrouter`, `together`, `fireworks`, and `bedrock` (Amazon
  Bedrock, including Amazon Ergo), for the SIEM AI investigator, the SIEM AI
  Assistant, and Linux, macOS and Windows nodes. All of them use the
  provider's OpenAI-compatible Chat Completions endpoint through one shared
  adapter. Each has a built-in base URL except `bedrock`, which is
  region-scoped and needs `LLM_URL`
  (`https://bedrock-runtime.<region>.amazonaws.com/openai/v1`; for Ergo,
  `LLM_MODEL` is `us.amazon.ergo-1.0` or `global.amazon.ergo-1.0`). None has a
  default model: set `LLM_MODEL`. When a model rejects a forced tool call (for
  example DeepSeek and Kimi models in thinking mode), the request is repeated
  with `tool_choice` `auto`; when one rejects JSON mode, correlation asks for
  JSON in the prompt instead. The investigator installer keeps an `LLM_URL`
  set by hand on later runs.
- **Pentest agent: Greenbone (GVM/OpenVAS) Full and fast scans** (2026-12-02).
  `pentest-vuln-scan` bundles `scripts/gvm_scan.py` (standard library only),
  which drives `gvm-cli` over the gvmd socket: one function per GMP step
  (port list, target, task with the built-in Full and fast config and OpenVAS
  scanner, start, poll with backoff, report) behind one `scan` call, reusing
  port lists and targets with the same definition. Responses are parsed with
  ElementTree and every non-2xx status is an error. Before scanning it checks
  the socket (a permission error names the `_gvm` group fix, never escalates),
  the GMP login, feed sync, and the Full and fast config, and refuses while a
  feed is syncing. Scans are limited to `allowed_targets` from its config
  (`~/.config/agentic-pentest/gvm-scan.json`, seeded by the installer; the
  password comes from `$GVM_PASSWORD` and reaches gvm-cli in a private
  temporary config file, never on its command line or in a log), every call
  has a timeout, and a scan over `max_scan_minutes` is reported and stopped.
  Findings go to `evidence/scanning/gvm/` as JSON and Markdown on the
  `pentest-report` severity scale. The installer now copies a skill's
  `scripts/` and checks for `gvm-cli`; tests use canned GMP XML and a
  stand-in for gvm-cli.
- **Kali pentest bundle** (2026-12-02). `deploy/make-bundles.sh` also writes
  `kali-pentest.tgz` (the pentest installer, its shared library and the
  pentest workspace), listed in `SHA256SUMS`, so the pentest agent installs
  from a bundle like every other component instead of needing a checkout.

### Fixed
- **SIEM AI Assistant: fleet network access text** (2026-12-02). The Fleet
  page's note on changing the allowed networks ended in a condensed usage line
  (`sudo agentic-fleet-firewall set|add|remove CIDR ...`) that read as cut off.
  It now lists the three commands (`add`, `remove`, `set`) with example
  addresses from the documentation ranges and what each does, and the
  backend's description of the setting says the same.
- **Pentest installer: missing tools were never installed** (2026-12-02). All
  missing tools went to one `apt-get install`, which apt refuses entirely when
  any name is unknown, and `jwt-tool` and `kiterunner` are not Kali packages,
  so nothing was installed. The installer now installs only the package behind
  each missing tool (`ripgrep` for `rg`, `kubernetes-client` for `kubectl`,
  and so on; no metapackages, which had pulled in 131 packages on a host that
  had every core tool), checks each name against the host's package lists
  first, and retries one package at a time if the combined install fails. It
  checks `httpx-toolkit`, the command Kali gives ProjectDiscovery's httpx (the
  `httpx` command is an unrelated Python client). For the eight tools Kali
  does not package (`jwt_tool`, `graphw00f`, `kr`, `kubeaudit`, `rakkess`,
  `kube-hunter`, `kdigger`, `amicontained`) it prints the upstream install
  command, and `TOOLS.md` gives the full commands, with wrappers for the two
  Python tools. It links any tool under the user's home directory that the
  OpenClaw gateway service's PATH does not include into `/usr/local/bin`, and
  reports which tools it linked and which the gateway already sees.
- **Node reports: macOS version, timeline order, uncited entries**
  (2026-12-02). The engine line on macOS showed the Darwin kernel version
  ("macOS 25.6.0" on macOS 26.7.3); it now shows the product version from
  `sw_vers` with the Darwin version after it. Timeline entries are sorted by
  time (unparseable times last), and a timeline or indicator entry that cites
  no query says `[no query cited]` instead of printing `[]`, on Linux, macOS
  and Windows nodes.

## [v0.2.3] — 2026-12-02

### Added
- **Pentest agent reconciled and generalized; five new skills** (2026-12-02).
  The pentest agent stays general-purpose and is now customized per engagement
  only through the Target Profile in `SOUL.md` (in-scope targets, API and
  external hosts, a restricted segment, out-of-scope ranges, an optional mobile
  app build, an optional compliance framework, and the authorized
  intrusiveness) — never by baking a client or target into the agent. New
  skills: `pentest-api` (OWASP API Security Top 10, including an in-scope mobile
  app's backend), `pentest-data-exposure` (sensitive-data and secret discovery
  with a masking convention), `pentest-segmentation` (trust-zone isolation and a
  flow matrix), and `pentest-kubernetes` (RBAC, workloads, secrets, network
  policy, and GitOps supply chain).
- **Pentest agent: mobile static analysis** (2026-12-02). New `pentest-mobile`
  skill for Android and iOS **static** review, mapped to OWASP MASVS: APK and
  IPA unpacking, manifest and `Info.plist` review, exported components, network
  security config / ATS and pinning, binary hardening flags, and embedded
  secrets. Static only — no device, emulator, repackaging, or instrumentation;
  the app's backend API is tested by `pentest-api`. (Dynamic mobile analysis is
  planned for a later release.) `pentest-report` gains an optional Compliance
  Framework Mapping section driven by the framework named in the Target Profile.
  The installer (`deploy/install-pentest-agent.sh`) and `docs/05-pentest-agent-setup.md`
  add the tools these skills need.

### Documentation
- **Architecture as a diagram** (2026-12-02). The ASCII architecture sketch in
  `docs/01-introduction.md` is replaced by a level 0 data flow diagram in the
  style of the other two (`docs/figures/Architecture_Data_Flow.png`, generated
  by `make_architecture_dfd.py`). The component responsibilities figure, in the
  repository but unused (`architecture.png`, now
  `Component_Responsibilities_Information_Flow.png`), is in a new
  "Responsibilities and information flow" section, linked from the pentest
  agent chapter.

### Changed
- **Node loops do not run the same query twice** (2026-12-02). A call with the
  same tool and arguments (in any key order) as an earlier query in the same
  investigation, failed queries included, is not run again and does not count
  against the call budget. The model is told which query it repeats and shown
  that query's result again, so it can cite the earlier ID or change the
  arguments; the report's Check section counts the repeats. A Windows report
  had spent a call re-running the same connections query (Q2 and Q12).

### Fixed
- **Windows nodes: the registry persistence check always failed** (2026-12-01).
  `persistence_check` with category `all` or `registry` stopped with "The
  property 'Debugger' cannot be found on this object": under strict mode,
  reading the Debugger value of an Image File Execution Options key that has
  none is an error, and most have none. Registry, startup-folder and WMI
  persistence were therefore never checked on Windows. The value is now read
  with `RegistryKey.GetValue`, and the Winlogon Shell and Userinit values the
  same safe way.
- **Node reports: a list sent as a JSON string printed raw** (2026-12-01).
  When the model sent a list field (open questions, findings, timeline,
  indicators, recommended actions) as a JSON-encoded string, the report
  printed the string, brackets and all; on Windows a stringified list of
  findings or timeline entries was dropped. Both node loops now decode it.

## [v0.2.2] — 2026-12-01

### Fixed
- **The closure hold tied unrelated activity through the rule that copies
  alerts** (2026-12-01). A case's attached alerts were recorded under the rule
  that copied them into the Security alerts index: "Endpoint Security" (or
  "Endpoint Security (Elastic Defend)") for every Elastic Defend alert, and an
  External Alerts rule for every integration alert. Any later Defend alert on
  the host therefore "shared a rule" with any closed case that had Defend
  alerts, and an inconclusive report about it was held back; for example, a
  credential-dumping alert held back by a closed backup-tool case.
  Attached alerts are now recorded under the source alert's own rule name, and
  these copy rules never count as a shared rule, including in closure records
  written by v0.2.1. A closed case from v0.2.1 whose alerts were all Defend or
  integration copies now matches only on verified indicators.
  Regression test: `siem-investigator/tests/test_closure_hold.py`
  (`python3 -m unittest discover -s tests` from `siem-investigator/`).

## [v0.2.1] — 2026-12-01

Changes since `v0.2`, found by running v0.2 on real hosts.

### Added
- **A held-back case is visible, and can be opened on request** (2026-12-01).
  A report held back by the closure hold said nothing about it, and nothing
  reached the host's node.
  The report now says "No case opened", naming the closed case; the SIEM AI
  Assistant shows why on the investigation page and offers **Open case…**, a run
  of the new `investigate.py --open-case <id> --requested-by <analyst>`. The
  investigator opens the case with its own key (the case dispatcher only sends
  the investigator's cases), with the alerts attached and tags
  `investigation:<id>` and `requested-by:<analyst>`, so the fleet dispatches
  it; a host with an open AI case gets the report as a comment instead.
- **Closure hold narrowed** (2026-12-01). After an analyst closed any of a
  host's AI cases, for `ANALYST_NOTE_DAYS` an inconclusive verdict opened no
  case for that host, even for unrelated activity and for runs an analyst asked
  for. Now the hold applies only when the investigation shares a detection rule
  or a verified indicator with the closed case (the host's own name and
  addresses excluded), and never to on-demand runs (`--report`, `--host`,
  **Investigate this report**). The closure records
  (`.analyst_notes.json`) gain the closed case's rule names and verified
  indicators; records written before this have neither, so they hold nothing
  back until the next run rebuilds them.

### Fixed
- **Node reports dropped valid citations** (2026-12-01). When the model wrote
  prose in a citation field ("Q3: logons from ..."), the check split it into
  words, did not recognize "Q3:" and removed the citation, listing every word
  as a query that did not run. Both node loops now take only the query IDs
  from the text; an ID that did not run is removed and reported, and a field
  that cites no ID at all is noted.
- **Fleet footprint: install session, Add-Type compiles, root updates**
  (2026-12-01). Investigations of a new Windows node flagged three things the
  fleet causes: the administrator's logons just before enrollment (one node
  even argued they could not be the install because they came before
  enrollment), csc.exe and cvtres.exe compiling a temporary DLL (PowerShell
  Add-Type for the fleet's C# helper), and svchost adding a public root to the
  AuthRoot store (Windows automatic root update on the first HTTPS call to the
  model endpoint). `fleet-footprint.json` (version 2) now describes all three,
  and says the list does not establish whether the installing administrator
  was authorized.
- **Bundles built from a tag are labeled with its commit** (2026-12-01).
  `make-bundles.sh v0.2` named the build after the annotated tag object
  (`v0.2-82adde3`) instead of the commit it points to; it now resolves the tag
  to its commit.
- **Tested platforms and remote-node proxy guide** (2026-12-01). The
  orchestrator installer has run on Ubuntu 22.04 as well as 24.04 and no longer
  warns there; the Linux node installer has run on Ubuntu 24.04, 22.04 and
  20.04. Setup guide section 10 is now a full walk-through for remote nodes
  behind a cloud proxy (any provider): what to enter in each installer, the
  VPN path, nginx `stream` pass-through with a restricted enrollment port, the
  cloud firewall (GCP example), checking the address the orchestrator sees, and
  why an HTTP CONNECT proxy (Squid) does not work.

## [v0.2] — 2026-11-30 (node-fetch)

Built against the frozen `v0.1.1` baseline: enrollment with a shared secret
proved on both sides (mutual TLS afterwards), node-generated keys and fleet-CA
client certificates (3-year default), outbound polling that removes inbound
listeners from monitored endpoints, cases routed by the host's machine ID
(`host.id`) and then by name, a bounded read-only investigation loop in place of
OpenClaw on nodes (Windows nodes in Windows PowerShell 5.1 only), the SIEM case
dispatcher and the SIEM AI Assistant. Run on real hosts on 2026-11-30: the
orchestrator (Ubuntu 24.04), an Ubuntu node and a Windows 10 node (Windows
PowerShell 5.1). The macOS node's tools were tested on a real Mac; its installer
has not yet run as a real install. Not built from the original plan:
DHCP-index correlation and MAC or IP routing.

### Added
- **Cases routed by node identity** (2026-11-30). The case dispatcher now finds
  a case's node by the alerts' `host.id` (the machine ID Elastic Agent reports),
  which nodes report at enrollment (Linux `/etc/machine-id`, Windows
  `MachineGuid`, macOS hardware UUID; new `transport/node/host-id.js`), so a host
  renamed by its administrator or given a new DHCP lease keeps getting its
  cases. Names are the fallback (every name the node has had, without case;
  nodes now report their current name on each poll), refused when the alerts'
  `host.id` belongs to another machine. A machine ID two nodes report (a cloned
  image) routes nothing. The machine ID is pinned at enrollment: a poll that
  reports another one is ledgered (`host-id-mismatch`) and not adopted; nodes
  enrolled earlier adopt theirs on their first poll with a new client.
  Re-enrollment finds the node by machine ID first, so a renamed host keeps its
  node ID. New `bindings` columns (`host_id`, `host_id_reported`,
  `current_hostname`, `names`, added automatically) and ledger events `rename`
  and `host-id`. `HOST_NODE_OVERRIDES` accepts a node ID. The assistant sends
  directives by node ID and its Fleet tab shows machine IDs, earlier names and
  identity warnings; the deployment context knows a node's earlier names.
- **Remote nodes and fleet networks** (2026-11-30). The fleet's firewall scope
  is now a list of networks (`FLEET_SUBNET_CIDR`, comma-separated; a single
  value still works), so nodes can connect from several LANs or, remotely,
  through a TCP pass-through proxy over a VPN (docs/03-orchestrator-setup.md,
  "Remote nodes"). New root command `agentic-fleet-firewall`
  (`show`, `set`, `add`, `remove`, `check`), installed in `/usr/local/sbin` and
  used by the installer, changes the list after install and makes the ufw rules
  on tcp 8770 and 8772-8773 match it. The installer and the command now warn
  when ufw is off (its rules were saved but not enforced, and the old
  "ufw rule not applied" warning never fired); the assistant's port warns the
  same way. New installer answer "Other names" (`ORCHESTRATOR_EXTRA_NAMES`) adds
  names, such as a proxy's DNS name, to the orchestrator certificate; an upgrade
  offers a new certificate when a name is missing. The assistant's Fleet tab
  shows the networks, their rules and whether ufw is on (read-only). Enrollment
  no longer records the connection's source address in node certificates or
  bindings (behind NAT, a proxy or a VPN it is the gateway's). The deployment
  context recognizes a node by address only when the address is inside a fleet
  network and reported by no other host, so remote nodes' home addresses
  (192.168.1.x) cannot label an unrelated host. `setup-ollama-tls.sh local`
  allows every fleet network. On an upgrade that keeps the installed settings,
  the installer still asks for the fleet networks and other names on their own.
- **Deployment context** (2026-11-30). Triage, investigation, Chat and the node
  loops are told which of the SOC's own components to expect, so the fleet's
  own services, scheduled tasks and connections are no longer reported as
  unexplained persistence (both the node and the investigator had flagged a
  fresh node install as suspicious). Worked out at the start of each run from
  the orchestrator's installer answers, the assistant's settings, the
  investigator's `.env`, the fleet's enrollment records (`fleet.db`, read-only)
  and the new `transport/node/fleet-footprint.json` (what the installers create
  per platform; installed as `/etc/agentic-fleet/fleet-footprint.json` and with
  the node code), so it cannot go stale. Nodes describe their own fleet software
  from the same list, their settings and their certificate's issue time; no
  protocol change. The rules keep path, time, account and command line in play,
  so fleet-named items on a host that never enrolled stay suspicious. New
  settings `DEPLOYMENT_CONTEXT` (default on) and `SOC_COMPONENTS` (other SOC
  hosts, such as a model server); `investigate.py --deployment-context [HOST]`
  prints what the models see; case reports gain a **Deployment context**
  section when the host is a SOC component.
- **SIEM AI Assistant: Investigate this report** (2026-11-30). A triage
  report page offers **Investigate this report**: a Run analysis run of the new
  job `report`, `investigate.py -v --report <id>`, recorded under the analyst's
  name. It investigates that report whatever its verdict, confidence or the
  hourly checkpoint. The report ID is read with the analyst's key first and
  checked against `[A-Za-z0-9_-]{1,128}` by both the backend and
  `pipeline_runner.py`, which passes it as its own argument.
- **SIEM AI Assistant: Open case from a node report** (2026-11-30). A node
  report with no case has **Open case…**: a preview of the exact case, then a
  Kibana case created with the analyst's own key (title "Node investigation:
  <verdict> on <node>", the report as description, tags `ai-investigation`,
  `host:`, `verdict:` and `source:node-report`, severity from the node verdict
  or chosen by the analyst). The case is linked to the report
  (`REPORT_CASES_FILE`), so a report gets one case at most. Requires
  `ASSISTANT_RUN_PRIVILEGES`.
- **Linux and macOS node files in one folder, as on Windows** (2026-11-30).
  Every file a Linux or macOS node runs moved from `transport/registration/`,
  `transport/node-loop/`, `transport/node-mcp/` and `transport/node-exec/` to
  `transport/node/`, beside `transport/windows/`, with the same base names
  (`poll-client.js` / `poll-client.ps1` and so on). Nodes install them flat in
  `/opt/agentic-fleet/` (for example `/opt/agentic-fleet/poll-client.js`), as
  Windows does in `%ProgramFiles%\agentic-fleet\`; re-running a node installer
  removes the old subfolders and rewrites the service units and LaunchDaemons.
  `loop-spec.json`, `policy.json` and `mint-approval.js` (orchestrator only)
  are in `transport/node/` too. Orchestrator-side registration and poll
  servers stay in `transport/registration/`.
- **Windows node files renamed to match their Node.js counterparts**
  (2026-11-30), so each process has one name on every node:
  `register-node.ps1` (was `Register-FleetNode.ps1`), `poll-client.ps1`
  (`Start-FleetPoll.ps1`), `investigate-node.ps1`
  (`Invoke-FleetInvestigation.ps1`), `tools-windows.psm1` (`FleetTools.psm1`),
  `model.psm1` (`FleetModel.psm1`), `exec-service.ps1` (`Start-FleetExec.ps1`),
  `exec-client.ps1` (`Send-FleetExecRequest.ps1`) and `exec-core.psm1`
  (`FleetExec.psm1`). Report submission moved from `AgenticFleet.psm1` to
  `report-client.psm1`. Function names inside the modules keep PowerShell's
  Verb-Noun form. Re-running the Windows installer removes the old files and
  points the scheduled tasks at the new ones.
- **Node enrollment needs only the orchestrator's address and the enrollment
  secret, as a Wazuh agent does** (2026-11-30). Nodes no longer need the fleet
  CA file or fingerprint, the report-ingest token or a remediation key copied
  by hand.
  - The secret authenticates both ends and is never sent: `POST /enroll/hello`
    returns the fleet CA and an HMAC proof of the secret bound to both sides'
    nonces, the CA and the server's TLS certificate; the node checks it against
    the certificate it saw (a relay with its own certificate fails), then
    `POST /register` over TLS verified against that CA carries the CSR and the
    node's own proof. Nonces are single-use and expire after five minutes.
  - Enrollment returns the report-ingest token and the model defaults
    (`/etc/agentic-fleet/node-model.env`, written by `setup-ollama-tls.sh`,
    new `--model` option); node installers ask for the model after enrolling,
    with the orchestrator's values filled in.
  - Each node generates its remediation key at enrollment and sends it with
    the CSR. The registration service drops it in
    `/var/lib/agentic-fleet/exec-keys-incoming`; a new root-owned path unit
    (`agentic-fleet-exec-keys.path`, `import-exec-keys.sh`) checks it and moves
    it to `/etc/agentic-fleet/exec-keys/<host>.key`. Re-enrolling replaces it.
  - Installer prompts removed: fleet CA file or fingerprint, report-ingest
    token, remediation key (Linux, macOS and Windows). `register-node.js`
    `--ca`/`--pin` and `register-node.ps1` `-CaFile`/`-Pin` are gone.
  - The registration server refuses an enrollment secret shorter than 32
    characters (the hello reply could otherwise be guessed offline), and host
    names must start with a letter or digit.
  - Rotating the report-ingest token or a remediation key now means
    re-enrolling the node (`--reenroll`, `-Reenroll`).
  - Tested on macOS against a local registration server: Node.js and
    PowerShell 7 clients, wrong secret, relay with its own certificate, forged
    and replayed proofs, a name the certificate does not list, the key
    importer, and a dry run of the macOS installer. Since run on the
    orchestrator, an Ubuntu node and a Windows 10 node (Windows PowerShell 5.1)
    on 2026-11-30.
- **Security node loop data flow diagram** in chapter 4 ("How a node
  works"): `docs/figures/Security_Node_Investigation_Loop_Data_Flow.png`, its
  `.svg`, and the script that draws it (`make_node_loop_dfd.py`). A table
  names each process's Node.js file (Linux, macOS) and PowerShell file
  (Windows).
- **Windows node rewritten in PowerShell; OpenClaw replaced by a bounded
  investigation loop** (in progress, 2026-11-29). Design:
  [`docs/design/v0.2-node-loop.md`](docs/design/v0.2-node-loop.md).
  - Every fleet component on a Windows node now runs on Windows PowerShell 5.1
    (built into Windows, patched by Windows Update): no Node.js, OpenSSL or
    OpenClaw. `transport/windows/` holds enrollment, the poll client, report
    submission, the investigation loop, the model adapters, 13 read-only
    collection tools and the remediation executor. The orchestrator is
    unchanged: the scripts speak the existing registration, poll, report and
    approval protocols.
  - Enrollment creates a non-exportable key in a machine key container and a
    CSR with .NET (no OpenSSL). The fleet CA is checked per request and never
    added to the machine's trusted roots.
  - The loop (`Invoke-FleetInvestigation.ps1`) replaces `openclaw agent`: the
    model picks from typed, read-only tools only (no shell); results get
    query IDs; findings must cite queries that ran and returned data (others
    are removed and flagged); failed queries are never evidence; steps, tool
    calls, per-tool time and total time are bounded. Instructions and control
    tools are in `transport/node-loop/loop-spec.json`, shared with the
    upcoming Linux and macOS loop.
  - The model is a per-node setting (`LLM_BACKEND`, `LLM_URL`, `LLM_MODEL`,
    API key file), with the investigator's https-unless-local rule.
  - The poll client, loop and executor run as SYSTEM from scheduled tasks.
  - New installer `deploy/install-node-windows.ps1` (install, upgrade in
    place, `-Uninstall`); it offers to remove the earlier Node.js and OpenClaw
    based node pieces. `windows-node.zip` now holds only the PowerShell node.
  - Tested on PowerShell 7 against a mock orchestrator (real protocols, mutual
    TLS) and a scripted model; executor approvals verified against
    `mint-approval.js`. Since installed and run on a Windows 10 node (Windows
    PowerShell 5.1) on 2026-11-30.
  - The old Windows installers (`install-security-node-windows.ps1`,
    `install-node-exec-windows.ps1`) are removed.
- **Linux and macOS investigation loop** (`transport/node-loop/`): the Node.js
  counterpart of the Windows loop, sharing `loop-spec.json` and the report
  format, with 13 Linux tools and 10 macOS tools (read-only; fixed-argument
  programs, no shell). `poll-client.js` now starts it instead of
  `openclaw agent`, escalates at once when the loop exits without a report,
  and keeps its spool in `/var/lib/agentic-fleet/spool` instead of `/tmp`.
  `ubuntu-node.tgz` no longer carries the OpenClaw workspace and skills.
- **Report sink: removed the `soc-alert-poll` leftovers** (user request,
  2026-11-29). It no longer reads `inflight.json` (`REPORT_INFLIGHT`), which
  only the deleted OpenClaw `soc-alert-poll` job wrote; `rule_names`,
  `severity` and `case_id` come from the case dispatcher's `case-tasks.json`
  alone. The `poll` report origin (`siem-poll-` task IDs) is gone. Also
  removed the unreferenced v0.1 examples `deploy/config/siem.env.example` and
  `deploy/config/openclaw.mcp-servers.example.json`.
- **Documentation rewritten for v0.2** (user request, 2026-11-29). `README.md`
  and `docs/01` to `docs/10` now describe the v0.2 fleet: the SIEM AI
  investigator and case dispatcher on the orchestrator, one installer per node
  OS (executor included, dry-run), the bounded read-only investigation loop,
  the Ollama TLS proxy, operator-minted remediation, and secret rotation. The
  OpenClaw-era manual setup (gateway, MCP server registration, sys-guard
  skills, `soc-alert-poll`) is gone; OpenClaw remains only for the pentest
  agent (chapter 05). Chapter 03 adds the NodeSource steps for the
  orchestrator's Node.js. Chapter 10 uses a systemd drop-in for the report-sink
  settings (the installer rewrites the unit), `curl -u` instead of a stored
  admin key, and the case dispatcher's `case-tasks.json` for `rule_names` and
  `severity`. The v0.1-to-v0.2 upgrade guide and upgrade runbook are removed
  (v0.2 is install-only). The executor README, the registration README, the
  orchestrator runbook and the node-fetch design record are updated.
- **One installer per node** (user decision, 2026-11-29: simplify installs;
  remediation stays gated). The remediation executor is now always installed
  with the node, dry-run, by `install-node-linux.sh`, `install-node-macos.sh`
  and `install-node-windows.ps1`; each asks for the node's remediation key
  with the other secrets and takes `--exec-live`/`--exec-dry-run`
  (`-ExecLive`/`-ExecDryRun` on Windows; going live asks to confirm; re-runs
  keep the mode). `deploy/install-node-exec.sh` is removed: the Linux executor
  units (`agentic-fleet-exec.socket`, root:sudo 0660, and the confined
  `agentic-fleet-exec.service`) are written by the Linux node installer, with
  the code in `/opt/agentic-fleet/node-exec`. Linux and macOS nodes now need
  Node.js 22.5 or later (`node:sqlite` for the approval log); NodeSource and
  nodejs.org both provide the current LTS.
- **macOS remediation executor** (user request, 2026-11-29). `exec-core.js`
  now maps ops on macOS: `block_ip` through pf (tables in anchor
  `com.apple/agentic-fleet`, which the stock `/etc/pf.conf` already evaluates;
  rules in the new `node-exec/pf-anchor.conf`; `pfctl -E`), `kill_process`
  (`/bin/kill -TERM`), `disable_service` (`launchctl disable` + `bootout` of a
  system LaunchDaemon). Before, a Mac fell through to the Linux commands.
  `exec-service.js` listens on `/var/run/agentic-fleet/exec.sock` on macOS
  (root-only directory it creates; `EXEC_SOCKET_GID`/`EXEC_SOCKET_MODE` set the
  socket to root:admin 0660) and checks `pf-anchor.conf` with the other
  root-only files. `install-node-macos.sh` offers the executor as LaunchDaemon
  `agentic-fleet.exec` (dry-run; `--exec-live`, `--exec-dry-run`; re-runs keep
  the mode and key and pick up a new Node.js), and `--uninstall` removes it.
  `macos-node.tgz` now includes `node-exec/`. The node installers copy
  `node-exec/` to `/opt/agentic-fleet/node-exec`; the Linux installer's
  executor hint now gives the required `--node-user` and `--src`.
- **Removed OpenClaw-era dead code** (user decision, 2026-11-29): the
  orchestrator workspace (`workspace/orchestrator/`: `soc-alert-poll`, replaced
  by the case dispatcher, and the `attack-map` reference prompt, which the
  report-sink now carries itself), the security-node workspaces
  (`workspace/security-node-ubuntu/`, `workspace/security-node-windows/`:
  sys-guard skills, replaced by the node loop), the inbound node MCP server
  (`transport/node-mcp/node-server.js`, port 8771), and the old Linux node
  installers (`deploy/install-security-node.sh`, `deploy/install-node-tools.sh`).
  The registration state no longer writes the `bindings.json` and
  `expired.json` snapshots that only `soc-alert-poll` read.
- **Fresh v0.2 Linux and macOS node installers** (`deploy/install-node-linux.sh`,
  `deploy/install-node-macos.sh`, shared `deploy/lib/node.sh`; install,
  upgrade in place, `--reenroll`, `--uninstall`). The poll client and loop run
  as root (user decision, 2026-11-29), on a root-owned Node.js only (the
  installers refuse nvm or Homebrew Node.js, which a user could replace).
  Linux: the `agentic-fleet-poll-client` systemd service is hardened: only
  CAP_DAC_READ_SEARCH and CAP_SYS_PTRACE (read files and other processes'
  /proc entries), no ptrace or other debugging system calls, read-only file
  system except the spool, no new privileges. On Debian/Ubuntu the installer
  takes Node.js from the NodeSource apt repository (newest LTS major that
  NodeSource publishes, deb822 `nodesource.sources`, key checked against a
  recorded fingerprint, apt pin to prefer it over the distribution's
  end-of-life Node.js 18, optional unattended-upgrades origin;
  `--update-node` moves to a newer LTS major). macOS: LaunchDaemon
  `agentic-fleet.poll-client`; the installer installs Node.js itself, without
  Homebrew: the current LTS macOS tarball from nodejs.org, checked against the
  release's SHASUMS256.txt and a Developer ID signature from the Node.js or
  OpenJS Foundation, in root-owned `/opt/agentic-fleet/runtime`
  (`--update-node` moves to a newer LTS). Both offer
  to remove earlier OpenClaw-era node services. New `macos-node.tgz` bundle;
  `report-client.js` reads `REPORT_URL` from the settings;
  `node-loop/check-model.js` checks the model endpoint.
- **`deploy/setup-ollama-tls.sh`**: puts Ollama behind an nginx TLS proxy with
  a fleet-CA certificate and a subnet allowlist, for Ollama on the
  orchestrator (`local`) or on a separate GPU server (`issue` on the
  orchestrator, then `remote` on the GPU server). Ships in the orchestrator
  bundle.

### Changed
- **OpenClaw names removed from the fleet's own components.** The orchestrator
  no longer runs OpenClaw, so its services, paths and directories now carry
  the fleet's name:
  - services `agentic-fleet-report-sink`, `-registration`, `-poll`,
    `-case-dispatch`, `-audit`; on nodes `agentic-fleet-poll-client`,
    `-node-mcp`, `-exec` (Windows task `OpenClaw Exec` → `Agentic Fleet Exec`);
  - `/etc/agentic-fleet` (settings, CA, certificates, secrets),
    `/var/lib/agentic-fleet` (reports, retry directories) and
    `/var/lib/agentic-fleet/state` (queue and ledger, previously under the
    OpenClaw workspace), `/opt/agentic-fleet-mint`, `/opt/agentic-fleet-exec`,
    `/run/agentic-fleet-exec.sock`, `~/agentic-fleet`,
    `~/agentic-fleet-report-sink`; on Windows `C:\ProgramData\agentic-fleet`
    and `C:\Program Files\agentic-fleet-exec`;
  - the fleet CA's subject (new CAs only) and remediation firewall rules
    (`agentic-fleet-block-*`).
  OpenClaw on the security nodes keeps its own names (`openclaw-gateway`,
  `~/.openclaw/workspace`, `OPENCLAW_BIN`). Hosts installed before the rename
  are not migrated: `install-orchestrator.sh` offers to remove an
  OpenClaw-named fleet (units deleted, directories moved aside to
  `*.removed-<time>`) and installs fresh, and the nodes enroll again. The
  `orchestrator.tgz` bundle of the v0.1 → v0.2 upgrade guide is no longer
  built.

- **Orchestrator installers ask each item once.** The certificate check is a
  three-way choice (CA certificate file, the server's trusted CAs, or not
  checked for test environments; the default follows the investigator's
  `.env`). The Elastic URLs, the certificate choice and the superuser
  credential are handed to the investigator's `install.sh` as the environment
  settings it uses without prompting, and it runs with `--no-test` (no first
  correlation during the install). The choice reaches the SIEM AI Assistant,
  both Elastic setup helpers, the case dispatcher and the report-sink.

### Added
- **SIEM AI investigator: honest failures and lighter scans (upstream sync).**
  A failed query is marked `QUERY FAILED` with a one-line reason, is never
  counted as "no findings" or accepted as evidence, and is listed as failed in
  the report (`failed_queries` field); a summary citing one gets a warning. On
  an Elasticsearch memory limit (HTTP 429 circuit breaker) the query is retried
  once on the most recent half of its window. `persistence_scan` and `timeline`
  cover at most `INVESTIGATION_SCAN_HOURS` (default 24) per call, filter before
  grouping, and skip registry queries on hosts without registry events. An
  investigation that finishes with an empty case file gets one forced
  case-file step; if it is still empty, the report leaves out the contradictory
  timeline and question sections (`case_file_empty`). In the assistant:
  `INVESTIGATION_SCAN_HOURS` added to the Settings catalog (88 settings), and
  Chat shows failed queries as failed (with the reason) instead of "null rows".
- **SIEM AI Assistant Chat: `list_ai_cases` tool.** Chat can list the AI
  investigation cases (status, host, AI verdict, alert and comment counts,
  times, Kibana link) with the analyst's own key, read-only, and cites the
  result like any query. Its instructions now state that it has no internet
  access (no web search, links or reputation lookups) and tell it to say so
  first when asked for online research.
- **`install-orchestrator.sh` detects an existing install.** No option menu
  on a re-run: an installed fleet is upgraded; an investigator-only host is
  asked whether to add fleet dispatch. The installed settings are shown (from
  the orchestrator certificate, the firewall rule, `case-dispatch.env`, the
  dispatch timer or `assistant.env`) with one "Keep these settings?" question;
  declining offers each as the default. Answers are recorded in
  `/etc/agentic-fleet/orchestrator.env`. The fleet CA's organization is asked
  only when a new CA is created, with no suggested value.
- **SIEM AI investigator: known noise and resilience (upstream sync).**
  `INTEGRATION_IGNORE_RULES` is asked by `install.sh` (written single-quoted)
  and now applies to investigation as well as triage: alert tool results leave
  matching names out with a note, the system prompt lists them, and a
  correlation report made only of them is recorded as `known_noise` instead of
  investigated. An Elasticsearch failure for one report no longer ends the run
  (it counts as a failed attempt and is retried); a report's alerts are fetched
  with an ids query instead of ES|QL `_id IN`. New `ES_TIMEOUT` (default 120 s).
  `event_search` accepts `dataset: dns`. The token budget now ends an
  investigation with a final step before it would be exceeded. In the
  assistant: `ES_TIMEOUT` added to the Settings catalog (87 settings), and Chat
  follows `INTEGRATION_IGNORE_RULES` and `ES_TIMEOUT` from the investigator.
- **`install-orchestrator.sh --update-assistant`** updates only the SIEM AI
  Assistant from the bundle. Settings come from the installed `assistant.env`;
  the certificate and Elastic key are kept, so it asks only to proceed. Any
  assistant reinstall now keeps values tuned in `assistant.env`. On a new
  install, Enter now generates the report-ingest token, installs the SIEM AI
  investigator and enables the case dispatch timer (on a re-run the timer
  question still defaults to no).
- **SIEM AI Assistant: paging and Refresh.** The Investigations and Triage
  lists show 10 reports per page by default (10, 20, 50 or 100), with
  Previous/Next and the total; the backend pages with `from`/`size`. AI cases,
  Investigations, and the case, report and node-report detail pages have a
  Refresh button. A case's **Send to node** appears
  only when its host is enrolled with this orchestrator (exact hostname match,
  as `operator-directive.js` requires).
- **SIEM AI Assistant: installer (phase 4)**. The orchestrator installers
  install Chat's Python modules (`python3-requests`, `python3-dotenv`), offer
  the assistant's account read access to the investigator's memory, and warn
  when an installed assistant is left un-updated. Chat now takes its model from
  `chat-model.env`, which the settings service rewrites from the investigator's
  `.env` after every request, so a model changed in the Settings tab reaches
  Chat without a reinstall. New `install-orchestrator.sh --remove-assistant`
  removes the assistant (services, firewall rule, files and, if confirmed, its
  Elastic user, role and key; `elastic_setup.py` gained a `remove` mode).
- **SIEM AI Assistant: analyst writes (phase 3)**, each previewed before it
  is sent and logged with the analyst's name:
  - standing notes for the AI investigator (Memory tab), with a host or all
    hosts and an expiry, written by `siem-ai-settings.service` to
    the investigator's `STANDING_NOTES_FILE` (default `.standing_notes.json`);
    chat, triage and investigation read them;
  - investigation directives to an enrolled node (Fleet tab, or **Send to
    node** from a case), built and queued by the new
    `transport/registration/operator-directive.js`, read-only, recorded in the
    ledger with `by: <analyst>`, and linked to the case when sent from one so
    the finding is posted there (report origin `operator`);
  - comments on and closing of AI cases with the analyst's own Elastic key.
  Case-task tables and the `case-tasks.json` export moved to
  `transport/common/state.js`, shared by the case dispatcher and directives.
- **Installer: SIEM AI Assistant by default.** "Also install the SIEM AI
  Assistant web UI" defaults to yes. On a reinstall or upgrade, its HTTPS port
  and analyst subnet default to the values in the existing `assistant.env`
  (now stored there as `ANALYST_SUBNET`; older installs fall back to the
  firewall rule), and a changed subnet or port replaces the old firewall rule.
- **SIEM AI Assistant: Settings tab.** Shows the SIEM AI investigator's
  `.env` (all 83 settings the code reads, in eight categories, with defaults
  and descriptions; catalog in `assistant/backend/settings_schema.json`).
  Analysts with the Elastic cluster privilege `all` (superusers) can change
  settings; others read them. API keys are never shown; installer-managed keys,
  data streams and file paths are read-only. Changes are validated twice and
  applied by `siem-ai-settings.service` (path-activated, the investigator's
  account) with a backup of `.env` and a journal entry naming the user and
  keys. **Test the configuration** opens Run analysis.
- **SIEM AI Assistant: Chat (phase 2).** Analysts ask questions; the model
  answers with the SIEM AI investigator's read-only query tools, run with the
  analyst's own Elastic key, and cites the query behind each statement, with
  live progress, the queries and their results, and follow-up suggestions.
  "Ask about this case/report" buttons add the item as context. Each question
  runs in its own `chat_worker.py` process that imports a root-owned copy of
  the investigator's library with no `.env`, so it holds no credential but the
  analyst's; no reputation lookups, case or alert changes are possible. One
  question per analyst, two at a time overall, step, query and time limits.
  The conversation lives in memory for the session only. The installer copies
  the library and the investigator's model settings (`chat.env`).
- **SIEM AI Assistant: Run analysis.** The web UI (renamed from SOC assistant)
  can start the investigator on demand: triage (`correlate.py -v`),
  investigation (`investigate.py -v`) or both, with live output and run
  history. The assistant only queues a request; `siem-ai-run.path` starts
  `siem-ai-run.service`, which runs the scripts as the investigator's own
  account (`assistant/backend/pipeline_runner.py`). Starting a run requires
  `ASSISTANT_RUN_PRIVILEGES` (default `write` on `.alerts-security.alerts-*`);
  one run at a time. Also: sign-in opens Investigations, correlation reports
  are shown as "Triage", the Fleet tab follows Node reports, and "Open in
  Kibana" is a button.
- **`install-orchestrator.sh` is the only way to install or upgrade an
  orchestrator.** A re-run from a newer bundle upgrades a `v0.2-da3f643` or
  later install in place, keeping the CA, enrollment secret, report-ingest
  token, queue, ledger and enrolled nodes. The one-time
  `upgrade-orchestrator.sh` and the node rename scripts
  (`migrate-node-names.sh`, `migrate-node-names-windows.ps1`) were dropped
  before release. Runbook: `docs/runbook-orchestrator-case-dispatch.md`.
- **Orchestrator bundle** `orchestrator-install.tgz` from
  `deploy/make-bundles.sh` (renamed from `make-upgrade-bundles.sh`): the
  installer, the transport code, the SIEM AI investigator and the prebuilt SOC
  assistant web UI. A `worktree` ref bundles uncommitted changes for testing.
  The installer's steps are in `deploy/lib/fleet.sh` and
  `deploy/lib/assistant.sh`.
  Fixed: the Windows bundle failed when the output directory was absolute.
- **SOC assistant, phase 1 (read-only)** in `assistant/`. A web UI for
  analysts over HTTPS on the LAN, replacing OpenClaw's operator-assistant
  role: fleet state (nodes, queues, case dispatches, expiries, verified
  ledger), AI cases with comments and fleet findings, AI investigator reports,
  node reports, and the investigator's shared memory and analyst decisions.
  Analysts sign in with their Elastic account. The backend grants each one a
  session API key with their own privileges (its own key holds only
  `grant_api_key`), and every SIEM query runs with that key. Backend: Python
  standard library. Front end: React + Vite, served as static files.
- **Orchestrator installer options.** `deploy/install-orchestrator.sh` asks
  for (or takes `--mode`) one of two installations: `investigator`, the SIEM
  AI investigator alone; or `full`, the investigator plus the v0.2 fleet
  dispatch components (fleet CA and certificate, report-sink, registration
  and poll services, case dispatcher, audit timer, root-owned minting tool).
  Neither needs OpenClaw on the orchestrator. The installer no longer
  registers nodes for the v0.1 push, no longer schedules `soc-alert-poll`,
  and no longer installs `git` or the distribution's `nodejs` (Node.js
  >= 22.5 must be present for `full`). The dispatch timer is enabled only
  after a dry run and a confirmation.
- **SIEM AI investigator vendored** in `siem-investigator/` (correlate.py,
  investigate.py, siem_common.py, install.sh, dashboard), installed by its own
  `install.sh`. Updated 2026-11-26 from upstream: a host with no analyst
  decision is judged on the data alone. The correlation prompt states that no
  analyst has closed a case for the host, and the investigation seed leaves out
  `analyst_decisions`. Both prompts say a missing closure is not evidence
  either way.
  Updated 2026-11-27 from upstream: host context from Elastic Fleet (agent
  tags `criticality:`, `env:`, `role:`, `owner:`, plus OS, policy and status)
  in both stages and a `get_host_context` tool, and optional AbuseIPDB and
  VirusTotal lookups (a `lookup_indicator` tool; triage only with
  `TI_IN_TRIAGE=true`) with a per-run cap and a 24-hour cache. Both are
  stored in each report. The investigator's role gains read access to Fleet
  agents (guide Sections 13.6 and 13.7).
  The same day: enrolled hosts' domains and their public addresses are never
  sent to reputation services, and `install.sh` asks for
  `INTERNAL_IP_RANGES` and `INTERNAL_DOMAIN_SUFFIXES` (suggested from Fleet)
  whenever a reputation key is set.
  Updated 2026-11-28 from upstream: only current setting names are read. `ES_URL`,
  `ELASTIC_CA_CERT` and the provider-specific model names (`OLLAMA_MODEL`,
  `ANTHROPIC_API_KEY`, `LITELLM_URL`, …, `*_TIMEOUT`) are no longer accepted
  (use `ELASTIC_URL`, `ES_CA_CERT`, `LLM_*`), and `install.sh` no longer moves
  an installation from `/opt/correlate` or removes the earlier installer's
  Elastic user and role. Later the same day: triage and investigation read the
  analysts' standing notes (`STANDING_NOTES_FILE`, read only, never written by
  the scripts) and store the IDs of the notes given to the model in each report
  (`standing_note_ids`). The Settings tab lists `STANDING_NOTES_FILE` (set by
  `install.sh`) and the previously missing `ALERT_INDICES` and
  `CONTEXT_INDICES`, 86 settings in all.
- **Case dispatcher** (`transport/case-dispatch/`). A deterministic timer
  service that queues the alerts attached to open AI cases (tag
  `ai-investigation`, reporter `svc-siem-investigator`) for the node named by
  the case's `host:` tag: each attached alert once, merged per case while
  undelivered, fail-closed on unknown hosts, expiries reported on the case.
  `elastic-setup.js` creates the fleet's Kibana role, user and API key.
- **Report-sink case comments.** Findings for case-dispatched tasks are posted
  to the case as comments under the fleet's Kibana user, with retry and no
  duplicate on re-submission; dashboard documents carry `case_id`
  (index-template field added). The installer lists the fleet user in the AI
  investigator's `ANALYST_IGNORE_USERS`.
- **Queue dispatch cutover.** `soc-alert-poll` now queues investigations for
  enrolled nodes (`enqueue-directive.js`) instead of pushing to `:8771`; an
  alert for an offline node waits for it. Nodes not yet enrolled keep the v0.1
  push until they are. Directive text reaches the queue via a file the agent
  writes, never a command line.
- **Queue safeguards.** Per-directive expiry for undelivered directives
  (severity-based in `soc-alert-poll`: 72/48/24/12 h), with expiries ledgered,
  exported to `state/expired.json`, and reported each poll; merging of
  undelivered duplicates (same node, same rules); capacity-limited release so a
  node runs one investigation at a time (`POLL_MAX_CONCURRENT`) instead of its
  whole backlog at once; a trusted queue-age note on directives that waited.
  New `queue-status.js`. Schema migrates in place on first start.
- **Routable-only SIEM poll scoping.** `soc-alert-poll` now scopes the poll
  query to alerts that carry a known fleet identifier — `host.name`, node IP
  (`source.ip`/`destination.ip`), or node MAC (`host.mac`/`source.mac`/
  `destination.mac`) — instead of pulling every alert that merely had a
  `host.name`. Identifier sets are sourced from the v0.2 binding table unioned
  with the v0.1 registry/overrides; MACs are matched in the SIEM's format
  (uppercase hyphen-separated, e.g. `00-00-5E-00-53-79`) with binding values
  normalised to match. Asset resolution gains a `host.name → MAC → IP`
  precedence (a MAC maps to the node's hostname via the binding table), so the
  query filter and the router use the same identifier set. This stops
  unroutable noise from consuming the 200-alert page budget.
- **Registration (enrollment) flow** (`transport/registration/`): server-TLS
  enrollment where a node generates its key/CSR locally, authenticates with an
  operator-set enrollment secret, and receives the fleet CA plus a
  fleet-CA-signed 3-year client certificate; the orchestrator records a
  `node_uid` binding (hostname, MACs, IPs, cert fingerprint). Server verifies
  the secret in constant time and sets SANs itself; the node verifies the
  server by pre-seeded CA or pinned fingerprint. See
  `transport/registration/README.md`.
- **Mutual-TLS polling port** (`transport/registration/poll-server.js`): a
  registered node connects outbound with its issued client certificate (no
  inbound listener on the monitored host), reports current IP/MAC, acks taken
  directives, and receives queued ones. Identity is the client cert mapped to
  `node_uid`; routing IPs are node-reported (NAT-safe). Updates the binding's
  `ips`/`macs`/`last_seen`.
- **Directive queue + enqueue helper** (`enqueue-directive.js`) and the node
  **poll client** (`poll-client.js`): at-least-once delivery with idempotent
  directive ids; the client runs each directive via the local OpenClaw agent
  (reporting through the existing report-sink path) and acks it. Shared
  cross-platform launcher resolution in `transport/common/launcher.js`.

### Security hardening (research-informed)
- **Governed remediation (recs #1–#3):** `transport/node-exec/` adds a
  deterministic ALLOW/ASK/DENY gate over closed-vocabulary structured intents,
  a separate privileged executor sharing one `policy.json` allow-list, and
  digest-bound single-use HMAC approvals (swapped-arg and replay both rejected).
- **Privilege split provisioned (rec #2):** `exec-service.js` runs the executor
  as an OS-started privileged service, with no second account and no stored
  password. On Ubuntu it is a socket-activated, capability-bounded root systemd
  unit with its key via `LoadCredential` (`deploy/install-node-exec.sh`). On
  Windows it is a SYSTEM scheduled task on loopback
  (`deploy/install-node-exec-windows.ps1`). The agent reaches it only through
  `exec-client.js`. The service refuses to start if its code, policy, key or
  Node binary is writable by a non-root user. Approval minting
  (`mint-approval.js`) uses root-only per-node keys behind a root-owned copy on
  the orchestrator, so it needs the operator's sudo password. Installs dry-run;
  remediation dispatch over the poll path is not wired yet. Shared logic moved
  to `exec-core.js`.
- **No stored passwords on Windows:** the Gateway, poll-client, and
  node-MCP scheduled tasks run as the node account with the **S4U** logon type
  (boot trigger, no stored password), the design OpenClaw itself uses for the
  managed Gateway task. The installer no longer prompts for the account
  password. Linux units already need none; the guide checks lingering for a
  user-unit Gateway.
- **Optional sudo hardening:** the upgrade guide recommends
  `Defaults:<NODE_USER> timestamp_timeout=0`, since the operator and the agent
  share the node account.

- **Alert text as inert data (rec #4):** dispatch directives wrap SIEM-derived
  text in a nonce-delimited `ALERT_DATA` block; node `AGENTS.md` treats it as
  data, not instructions.
- **ATT&CK mapping is a tool-less model call (rec #5):** no agent, no tools, no
  fleet credentials (see Fixed).
- **MCP description pinning (rec #6):** `transport/common/mcp-pin.js` +
  `pin-check.js` detect tool-description/schema rug-pulls on the residual MCP
  surface; the poll path already removes the inbound `:8771` investigate server.
- **Concurrency-safe state + ledger (rec #7):** SQLite + hash-chained audit ledger
  (see Added).

### Fixed
- **Windows node installer stopped after enrollment** (2026-11-30) when the
  orchestrator offered no model defaults (no `/etc/agentic-fleet/node-model.env`,
  as with a cloud model): reading the empty offer failed under strict mode
  ("The property 'Name' cannot be found"). It now looks properties up by name.
- **Node installers: the model is its own question** (2026-11-30). Re-running a
  node installer asks whether to keep the host name and orchestrator, and
  separately whether to change the model; a node with no model is always asked
  for one. Before, changing the model meant answering every question again,
  and the review's "asked after enrollment" read as if the model would be
  skipped when not re-enrolling.
- **Investigator: host context left out of the prompts when Fleet context is
  off.** With `FLEET_HOST_CONTEXT=false`, triage still sent
  `"host_context": "unavailable (Fleet could not be read)"` and both stages
  described host context in their instructions, which read as a Fleet
  failure. Both prompts and the triage data now include it only when Fleet
  context is on.
- **Investigator installer: Fleet access is always plain Fleet `read`.** On
  paid licenses it requested the sub-feature privileges `minimal_read`,
  `agents_read` and `agent_policies_read`, whose names are fixed in the script
  and can change between Kibana versions. Every license now gets Fleet
  `read` (read-only for all of Fleet), as Basic already did.
- **Orchestrator installer stopped silently at "Fleet settings"** (exit 2) when
  fleet dispatch was added to an investigator-only host. Reading the old
  dispatch interval ran `sed` on the case-dispatch timer, which does not exist
  yet; GNU sed exits 2 for a missing file, and `pipefail` ended the run. The
  same failure is fixed in the certificate and firewall lookups, the assistant's
  Run analysis setup (no crontab for the investigator's account) and
  `setup-ollama-tls.sh`. The "Add fleet dispatch" prompt now reads "Answering
  no only upgrades what is installed".
- **Investigator: triage stopped every run on a slow retry lookup.** The
  lookup of alerts of hosts whose analysis failed in an earlier run matched
  alert IDs with no time bound, so Elasticsearch read through all alert data
  however few IDs there were (seven on the test cluster). It exceeded
  `ES_TIMEOUT` ("did not answer within 120s (POST /_query)"), the run exited,
  and the checkpoint stayed where it was, so each run failed the same way and
  alerts aged out of the window unanalyzed. The lookup is now limited to the
  analysis window (older alerts are not analyzed anyway), and if it still
  fails, the run logs a warning, analyzes the new alerts, and keeps those
  hosts for the next run.
- **Investigator: `INTEGRATION_IGNORE_RULES` matched the product label in
  the investigation stage.** Correlation reports write integration alert names
  as `Product: name`, and the investigation stage matched the patterns
  against the whole text as well as the name. `SURICATA*` therefore matched
  `Suricata: ET SCAN ...`: triage kept Suricata's ET alerts, but the
  investigation then treated them as known noise, leaving them out of tool
  results and skipping reports made only of Suricata alerts. Patterns now
  match only the alert name, in both stages. A `Product: ` prefix is removed
  only when it is a catalog label or a `CUSTOM_ALERT_SOURCES` label, so
  detection rule names that contain a colon are still matched as a whole. The
  integration catalog moved from `correlate.py` to `siem_common.py` so both
  stages share the labels.
- **SIEM AI Assistant: Memory tab pages the analyst decisions.** "Analyst
  decisions in effect" shows the first 10, with Previous and Next and a per-page
  choice (10, 20, 50, 100) as in the AI cases and Investigations tabs, so a
  long list no longer pushes the memory files down the page.
- **SIEM AI Assistant: a wrong password showed "Sign-in is unavailable".**
  Elasticsearch answers a failed password grant with HTTP 403 ("Failed to
  authenticate api key grant"), which the assistant read as a missing
  `grant_api_key` privilege. A wrong password, or an unknown or disabled user,
  now gets the standard "Incorrect username or password." (the same message
  for each, so it does not reveal which part was wrong), and counts toward the
  sign-in rate limit. "Sign-in is unavailable" is kept for real setup faults: a
  403 naming an unauthorized action, other HTTP errors, and Elasticsearch
  being unreachable.
- **Installer defaults: what the install needs now defaults to yes.** "Proceed
  with installation?", "Create a NEW fleet CA on this host?" and "Upgrade the
  SIEM AI investigator now (recommended)?" on the orchestrator, and "Proceed"
  and "Install the full-scope Kali metapackages" on the pentest agent, take
  Enter as yes. Questions that replace or remove something stay default no.
  The orchestrator saves its fleet answers (`/etc/agentic-fleet/orchestrator.env`)
  when the review is confirmed instead of at the end, so a re-run after an
  interrupted install offers "Keep these settings?" and defaults "Add fleet
  dispatch" to yes.
- **node-exec:** Linux `block_ip` with `direction` outbound/both inserted an `OUTPUT` rule
  matching the *source* address (`-s`), which never matches outbound traffic
  to the blocked host; it now matches the destination (`-d`). Added Windows
  mappings (`netsh advfirewall`, `taskkill`, `sc.exe`).
- **Poll client owns report transmission.** The node poll client now submits
  each directive's report itself and acks only after a confirmed submit, instead
  of relying on the agent to call `report-client`. The agent only writes
  `<task>.txt` (+ optional `<task>.status`); if it finishes but cannot transmit
  (lost tool access, turn limit, crash), the report file is enough and the
  directive is retried on the next poll. A directive with no report by
  `POLL_REPORT_DEADLINE_MS` (default 30 min) is escalated rather than looping.
- **Windows firewall-log readability.** `sys-guard-triage` now distinguishes
  *logging disabled* from *log present but not readable by the node account*
  (default `pfirewall.log` ACL grants only SYSTEM / the firewall service), and
  reports the latter as a fixable permission issue rather than missing data.
  `docs/04` documents granting the node account read (or relocating the log).
- **Report-sink retries failed dashboard ships.** If the SIEM is offline when a
  report is shipped, the fully-enriched document (ATT&CK, rule_names, severity)
  is persisted to `DASHBOARD_PENDING_DIR` and retried on the next
  `shipToDashboard` (idempotent PUT by `task_id`), so reports completed during
  an outage are no longer lost. Backlog is drained up to `DASHBOARD_FLUSH_MAX`
  per ship; permanent `4xx` responses are dropped rather than retried forever.
  Previously a single failed PUT was logged and discarded.

### Not yet implemented
- `soc-alert-poll` integration (enqueue instead of push), alert→`node_uid`
  routing (hostname→MAC→IP), DHCP-index correlation, cert revocation / secret
  rotation.

## [v0.1.1] — 2026-10-07

Frozen baseline of the v0.1 (orchestrator-push) line. Hardens the fleet into
full cross-OS operation and adds reporting enrichment; no architecture change
from v0.1.

### Added
- **Windows security node (native).** PowerShell installer
  (`deploy/install-security-node-windows.ps1`), `security-node-windows`
  workspace and `sys-guard-*` skills, scheduled-task service, firewall rule,
  and tooling prerequisites — the node now runs end to end on Windows 10/11 /
  Server (2016+).
- **MITRE ATT&CK mapping.** An optional orchestrator `attack-map` skill maps
  each report's findings to ATT&CK techniques/tactics and response steps to
  mitigations before the report-sink ships it to Kibana; indexed as the
  `attack.*` fields. Off by default, fail-open, precision-over-recall. See
  `docs/10-report-dashboards.md` §6.
- **Windows historical flow reconstruction.** `sys-guard-triage` parses
  `pfirewall.log` (header-aware) to attribute scan sources and ALLOW/DROP
  disposition for network alerts instead of deferring to the SIEM.

### Fixed
- **Windows node dispatch.** Node server resolves the `openclaw` `.cmd`/`.bat`/
  `.ps1` npm shim to its Node CLI entry (`.js`/`.mjs`/`.cjs`) before spawning
  (Node refuses to `spawn()` a shim since CVE-2024-27980), and self-heals an
  unsubstituted `OPENCLAW_BIN` placeholder from `PATH`.
- **Report delivery on Windows.** `report-client` receives the TLS directory
  explicitly from the node server and falls back to platform-aware defaults, so
  the report-ingest token is found rather than resolved to the Ubuntu path.
- **Per-node TLS material.** `docs`/guide §4.2 issue each node its own
  `node_<CLIENT_HOSTNAME>.{key,csr,crt}` from a shared `node.ext` with per-host
  `[<CLIENT_HOSTNAME>]` sections selected via `-extensions`, preventing SAN
  cross-contamination.
- Windows bootstrap commands (`Microsoft.Sysinternals.Suite`, `python -m pip`,
  `py` launcher) and the dead `docs/01` README link.

### Changed
- Report-sink logs a per-report `attack-map` outcome line for operator
  confirmation.
- Index template gains the `attack.*` keyword fields; `docs/10` documents the
  retrofit for a pre-existing `agentic-soc-reports` index.

## [v0.1] — 2026-09-30

Initial tagged release: the distributed orchestrator-push fleet.

### Added
- Orchestrator, security node, and pentest agent over MCP Pattern 2 with mutual
  TLS (fleet CA + per-request bearer token).
- `soc-alert-poll`: cursor-based Elastic SIEM alert polling, per-asset grouping,
  host-name and IP routing with fail-closed `unroutable` handling.
- Report-sink with optional Kibana report dashboards (scoped write-only ingest
  key, idempotent indexing, rule/severity join from `inflight.json`).
- Deployment guide, per-component `docs/`, and the Ubuntu security-node setup.
