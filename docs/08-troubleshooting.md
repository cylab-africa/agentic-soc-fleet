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

**SIEM AI Assistant: a new button or page is missing after an upgrade.** The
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
| 0 | Done, or dry-run | Dry-run until you re-run the installer with `--exec-live` (`-ExecLive`) |
| 3 | Denied by policy | The action is not allowed on nodes, or not in this node's policy (an older node: update it) |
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
| `… is not allowed from the SIEM AI Assistant (policy: ask)` | The action needs a person on the host |
| `not written by the minting service` | Something other than `agentic-fleet-remediate-mint` wrote the outbox file; check `journalctl -u agentic-fleet-remediate-mint` |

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

## Pentest agent (OpenClaw)

**"store: Extra inputs are not permitted" with Bedrock-backed Claude models.**
OpenClaw sends an OpenAI-specific `store` parameter that AWS Bedrock rejects.
Add `"compat": {"supportsStore": false}` to the model entry in the provider
block.

**Config validation fails when setting provider fields one at a time.**
OpenClaw validates a provider block as a unit; set the whole block with
`openclaw config set --batch-json` as in chapter 05.

**The agent hangs on "streaming".** A shared gateway may be rate-limiting the
key (try another model), the session may be too long (start a fresh one), or
`maxTokens` may be too low for a full report.
