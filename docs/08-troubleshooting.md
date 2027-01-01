# Troubleshooting

## Installing

**Windows: "Run this from an elevated PowerShell (Run as administrator)."**
Open Windows PowerShell with Run as administrator and run the installer again.

**Windows: script blocked or "not digitally signed".** Start it with
`powershell -ExecutionPolicy Bypass -File .\deploy\install-node-windows.ps1`
as shown; the policy change lasts only for that process.

**Linux: "the NodeSource key fingerprint is ..., expected ...".** The key
served by NodeSource does not match the fingerprint the installer knows, and
nothing was added. If NodeSource has rotated its key, confirm the new
fingerprint with NodeSource and re-run with
`FLEET_NODESOURCE_KEY_FPR=<fingerprint>`.

**Linux: "... cannot be used by a root service".** `command -v node` found a
Node.js a regular user can change (nvm, Homebrew). Remove it from the shell's
`PATH`; the installer then uses NodeSource's `/usr/bin/node`.

**macOS: "bin/node is signed by ..., not the Node.js or OpenJS Foundation".**
The downloaded Node.js failed its signature check and was not installed. Check
the network path to nodejs.org (a proxy that rewrites downloads) and re-run.

**Orchestrator: "Node.js ... is too old; v22.5 or later is required".**
Install Node.js from NodeSource ([03-orchestrator-setup.md](03-orchestrator-setup.md), step 1).

**SIEM AI Assistant: which version is running?** The top bar shows it under
the product name, for example `v0.3-4abaaf2-dirty (built 2026-12-14 10:30
UTC)`. Every installer also shows the version it installs, and the one
already installed, before it asks to proceed.

**SIEM AI Assistant: locked out of two-factor sign-in** (the only
administrator lost their phone). On the orchestrator:
`sudo python3 /opt/soc-assistant/backend/totp.py reset <username>`, then sign
in and set up a new app; or `... totp.py off` to turn two-factor sign-in off
for everyone until an administrator turns it back on in the Settings tab.

**SIEM AI Assistant: a new button or page is missing after an upgrade.** First
check the version in the top bar. If it is the new one, the
browser tab was opened before the upgrade and still runs the previous web UI:
it is a single-page app, so moving between its pages never reloads it. Reload
the tab (F5, or Cmd+R on macOS). The server sends `index.html` with
`Cache-Control: no-store` and the scripts under content-hashed names, so a
reload always gets the installed version; no cache clearing is needed.

## Enrolling

**"The server did not prove it knows the enrollment secret."** The secret you
typed is not the one in `/etc/agentic-fleet/enrollment.secret` on the
orchestrator, or something between the node and the orchestrator answered in
its place. Nothing was sent. Copy the secret again; if it is right, check that
the address you entered really is the orchestrator.

**"The orchestrator certificate does not list '<name>'."** Enter a name or
address the orchestrator certificate lists; the error shows them, and so does
the orchestrator installer's "Next" list.

**"Unknown or expired enrollment session."** More than five minutes passed
between the two enrollment steps, or the registration service restarted in
between. Run the installer again.

**Enrollment cannot connect.** The node cannot reach port 8772. On the
orchestrator, `sudo agentic-fleet-firewall show` lists the networks allowed
through the firewall; the node's network, or for a remote node the proxy's
address as the orchestrator sees it, must be one of them
([03-orchestrator-setup.md](03-orchestrator-setup.md), sections 9 and 10).

**A remote node gets a certificate error from the orchestrator.** The
orchestrator certificate does not list the name the node connects to (the
proxy's name), or the proxy terminates TLS instead of passing it through. See
[03-orchestrator-setup.md](03-orchestrator-setup.md), section 10.

**"No remediation key on this node."** A node enrolled before enrollment
generated remediation keys. Re-run its installer with `--reenroll`
(`-Reenroll`).

## Dispatch and polling

**A case is "unroutable".** The dispatcher's log line gives the reason:

- *not an enrolled node*: no node has the alerts' `host.id`, and none has had
  the case's host name. Enroll the host, or send its cases to a node with
  `HOST_NODE_OVERRIDES=host=node-0123abcd4567` in
  `/etc/agentic-fleet/siem/case-dispatch.env`.
- *the name matches node X, but the alerts' host.id ... is not that node's
  machine ID*: another machine now uses that name. Check which host raised the
  alerts. If it really is node X (its machine ID changed, for example after a
  reinstall), re-enroll X.
- *host.id ... is reported by 2 nodes*: cloned machine ID. Regenerate it on the
  clones (`/etc/machine-id` on Linux, Sysprep on Windows) and re-enroll them.
- *the alerts carry N different host.id values*: the case mixes hosts; look at
  the case.

Compare a node's machine ID in the AI Fleet tab with an alert's `host.id` in
Kibana: they should be the same value (case and dashes aside).

**The node never picks up directives.** Check its poll log for TLS or
connection errors, and on the orchestrator that it shows a recent last poll
(`node ~/agentic-fleet/registration/queue-status.js`). A directive the node
did not fetch before it expired is reported on the case, not resent.

**A report never arrives.** Look at the investigation's `.log` in the node's
spool. The poll client reports a failed investigation (a crash, the model
unreachable, the deadline passed) instead of staying silent; if nothing at
all came back, check that port 8770 is reachable and the report-ingest token
matches.

## The model

**"model check failed" or "answered without a tool call".** Investigations
need a model that supports tool calling, reachable from the node. Check the
URL, model name and API key, and run the model check again
(`check-model.js` on Linux and macOS, or re-run the Windows installer).

**"Plain http:// to another host would send prompts unencrypted."** Put the
model behind TLS, for Ollama with `deploy/setup-ollama-tls.sh`
([03-orchestrator-setup.md](03-orchestrator-setup.md), section 6), and use
model CA `fleet`.

**Reports say many queries failed.** On macOS, give the Node.js binary in
`/opt/agentic-fleet/runtime` Full Disk Access. On Windows, check that the
event logs a tool needs are enabled (for example the firewall log).

## The executor

`exec-client.js` and `exec-client.ps1` return the executor's code. The same
codes appear as the result of a request in the assistant's remediation history:

| Code | Meaning | What to do |
|---|---|---|
| 0 | Done, or dry-run | Dry-run while the fleet is dry-run (Settings > Remediation), the request asked for a dry run, or the host is pinned with `--exec-dry-run` (`-ExecDryRun`) |
| 3 | Denied by policy, or refused | The action is not in this node's policy (an older node: update it), or the executor refused it (see below) |
| 4 | Needs a human | Policy `ask`: do it by hand on the host |
| 5 | Bad approval | Minted with another node's key, or the request was edited after minting |
| 6 | Replay | Each approval works once; mint a new one |
| 7 | Execution error | The command failed; see the message and the executor log |
| 8 | Service unreachable | Linux: `systemctl status agentic-fleet-exec.socket`; macOS: `/Library/Logs/agentic-fleet/exec.log`; Windows: the "Agentic Fleet Exec" task. On Linux and macOS, run the client as an administrator (`sudo` or `admin` group) |

**A remediation request is "refused".** The history shows why. Common reasons:

| Message | What to do |
|---|---|
| `no remediation key for <host>` | The node enrolled before remediation keys; re-run its installer with `--reenroll` (`-Reenroll`) |
| `the approval was minted for <host>, but node … is enrolled as …` | The node re-enrolled under another name meanwhile; open its Remediate page again |
| `… is not allowed from the SIEM AI Assistant (policy: ask)` | An administrator set this action to `ask` in policy.json; it needs a person on the host |
| `not written by the minting service` | Something other than `agentic-fleet-remediate-mint` wrote the outbox file; check `journalctl -u agentic-fleet-remediate-mint` |

**A node's result says `REFUSED`.** The node's executor checked the request
against its protected objects and what is on the host. A valid approval does
not override these. Common refusals:

| Refusal | Why | What to do |
|---|---|---|
| `… is a protected account` / `has user ID 0` / `is a built-in account` | root, Administrator, SYSTEM, the fleet's accounts and `PROTECTED_ACCOUNTS` are never changed | Act on the host by hand if you must |
| `… is the host's last enabled administrator` | The change would leave no enabled administrator | Enable or add another administrator first |
| `… is a protected service` / `is part of the AI Fleet` / `is the Elastic Agent or Elastic Defend` | The poll client, the executor, Elastic Agent and Defend, `PROTECTED_SERVICES` (sshd; WinRM and RDP if enabled at install) and `SECURITY_AGENTS` | Change the node's settings (node.env or node.json) and re-run its installer if the protection is wrong |
| `… covers …, which must stay reachable` | `block_ip` or `block_domain` would cut off the orchestrator, the model endpoint, DNS, the containment allowlist or a contained host's allowlist | Block a narrower range |
| `… is in a protected directory` | System binaries and the fleet's and Elastic's own directories | Quarantine is for dropped files, not system files |
| `started at …, not …: the process ID was probably reused` | The process with that PID is not the one in the alert | Check `process.start` in Elastic; the process may have exited |
| `does not have sha256 …` | The running executable is not the one in the alert | As above |
| `no evidence record … on this node` / `which … does not undo` | An undo must name a request that changed this node, and be its inverse | Use **Request undo** on the finished request |
| `… exists now; nothing is overwritten` | Restore file or launch item: something new is at the original path | Move it away first, then undo again |
| `no audit baseline was captured at install` | `restore_audit_policy` has nothing to restore | Re-run the node installer (with auditd installed on Linux) to capture one |
| `not available on …` (`dry-run(no-map)`) | The action does not exist on that platform | See the table in [07-operations.md](07-operations.md#actions) |

**"…has not reported its actions, so only containment is offered".** The
AI Fleet tab's Version column shows what the node runs. If it is older than
v0.3.0, re-run the node installer. If it is current, check that its executor
is running (Linux: `systemctl status agentic-fleet-exec`; macOS:
`/Library/Logs/agentic-fleet/exec.log`; Windows: the "Agentic Fleet Exec"
task) and wait for the next poll.

**A result says `no-change`.** The host was already in the requested state (for
example, the account was already disabled). Nothing ran, and there is no
evidence record to undo.

**A result says `partial`.** Some of the change applied and some did not; the
message lists both. The evidence record covers what changed, so **Request
undo** still works.

**A request stays "being approved".** The path units are not running:
`systemctl status agentic-fleet-remediate-mint.path agentic-fleet-remediate-enqueue.path`.

**A request stays "queued" or "delivered".** The node has not polled since, or
has not reported the result yet: check its last poll on the AI Fleet tab. A node
that polls but never reports results runs an older poll client; update it.

**"executor not reported" on the AI Fleet tab.** The node runs an older poll
client, or its executor is stopped (Linux: `systemctl status agentic-fleet-exec`;
macOS: `/Library/Logs/agentic-fleet/exec.log`; Windows: the "Agentic Fleet
Exec" task).

**A contained host released itself ("auto-released").** It could not reach
the orchestrator's poll port within 10 minutes of containment. Check that the
orchestrator's name in the node settings resolves through the host's DNS
servers and that nothing between them blocks tcp 8773, then contain it again.

**Releasing a host whose executor is gone.** Linux: `sudo iptables -D INPUT -j
AGENTIC_FLEET_CONTAIN_IN; sudo iptables -D OUTPUT -j AGENTIC_FLEET_CONTAIN_OUT;
sudo iptables -D FORWARD -j AGENTIC_FLEET_CONTAIN_FWD` (and the same with
`ip6tables`). macOS: `sudo pfctl -a com.apple/agentic-fleet-contain -F all`.
Windows: `Remove-NetFirewallRule -Name agentic-fleet-contain-in,agentic-fleet-contain-out`
(as administrator), then turn the firewall profiles back to how you had them.
Then delete `containment.json` in the executor's data directory, or it is
re-applied when the executor starts.

**Removing blocks whose executor is gone.** Linux: `sudo iptables -S | grep
agentic-fleet-block` lists them; delete each with `-D` in place of `-A`, and
the same for `ip6tables`. macOS: `sudo pfctl -a com.apple/agentic-fleet -F
all`. Windows: `Remove-NetFirewallRule -Group agentic-fleet-block`. Then delete
`blocks.json` (Linux, macOS) in the executor's data directory.

## Pentest agent

**The model fails with "missing settings".** The `pentest` command reads
`~/.agentic-pentest/model.env`. Re-run `install-pentest-agent.sh` to set the
provider, or edit that file (and `secrets/llm-api.key`).

**"Not started: a live engagement needs the scope firewall and the command
sandbox."** The lines under it say what is missing. The firewall needs root on
Linux: start with `sudo /usr/local/bin/pentest`, and add `--apply-netfilter` when you use
`--scope`. The sandbox needs bubblewrap: `sudo apt install bubblewrap`.

**A Greenbone scan stays at "waiting for feed", or is refused because the feed
is syncing.** The vulnerability feed is out of date or its download stalled, and
the scope firewall blocks the feed servers during an engagement. End the
engagement, run `sudo greenbone-feed-sync`, and check it with `gvm_scan.py
check`. The first sync needs at least 35 GB free. See
[feeds](05-pentest-agent-setup.md#gvm-feeds-must-be-current-before-scans).

**The agent is waiting and nothing runs.** Look for a request on the page: a
destructive command to allow or decline, or a name to confirm. Two progress
checks in a row with nothing new also pause the run; send a message to continue.

**A provider rejects a parameter.** Set a different backend in `model.env`; the
harness speaks each provider's dialect through `LLM_BACKEND`.
