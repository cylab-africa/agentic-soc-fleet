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

## Enrolling

**Enrollment stops before sending the secret.** The orchestrator's certificate
did not match the CA file or fingerprint you gave. Check that you copied the
current `ca.crt` or the fingerprint the orchestrator installer printed (it
changes if a new orchestrator certificate was issued), and that the
orchestrator name you entered is one its certificate lists.

**Enrollment refused.** The enrollment secret is wrong, or the node cannot
reach port 8772 (fleet subnet firewall on the orchestrator:
`sudo ufw status`).

## Dispatch and polling

**A case is "unroutable".** The case's `host:<name>` does not equal any
enrolled node's host name. Re-install the node with the exact `host.name` the
SIEM reports, or map the name with `HOST_NODE_OVERRIDES` in
`/etc/agentic-fleet/siem/case-dispatch.env`.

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

`exec-client.js` and `Send-FleetExecRequest.ps1` return the executor's code:

| Code | Meaning | What to do |
|---|---|---|
| 0 | Done, or dry-run | Dry-run until you re-run the installer with `--exec-live` (`-ExecLive`) |
| 3 | Denied by policy | The action is not allowed on nodes (for example `isolate_host`) |
| 4 | Needs a human | Policy `ask`: do it by hand on the host |
| 5 | Bad approval | Minted with another node's key, or the request was edited after minting |
| 6 | Replay | Each approval works once; mint a new one |
| 7 | Execution error | The command failed; see the message and the executor log |
| 8 | Service unreachable | Linux: `systemctl status agentic-fleet-exec.socket`; macOS: `/Library/Logs/agentic-fleet/exec.log`; Windows: the "Agentic Fleet Exec" task. On Linux and macOS, run the client as an administrator (`sudo` or `admin` group) |

## Pentest agent (OpenClaw)

**"Cannot read properties of undefined (reading trim)" during `openclaw onboard`.**
A known bug in the interactive wizard's channel step. Use the non-interactive
onboarding in [05-pentest-agent-setup.md](05-pentest-agent-setup.md).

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
