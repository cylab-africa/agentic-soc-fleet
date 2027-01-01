# End-to-End Verification

Run these after installing the orchestrator and at least one node. For a
Windows node, the full test checklist is
[testing/windows-node-test.md](testing/windows-node-test.md).

## Orchestrator

```bash
systemctl is-active agentic-fleet-report-sink agentic-fleet-registration agentic-fleet-poll soc-assistant
systemctl list-timers 'agentic-fleet-*'                 # case-dispatch and audit
journalctl -u agentic-fleet-report-sink -n 5            # "case comments enabled -> https://<kibana>"
journalctl -u agentic-fleet-case-dispatch -n 20         # open cases, routed or unroutable
sudo systemctl start agentic-fleet-audit.service && journalctl -u agentic-fleet-audit -n 6   # ledger OK
```

Open the SIEM AI Assistant at `https://<ORCHESTRATOR_IP>:8443/` and sign in
with an analyst's Elastic account. Import `/etc/agentic-fleet/ca/ca.crt` in the
browser, or accept the warning on a test host.

## Node enrolled and polling

On the orchestrator:

```bash
node ~/agentic-fleet/registration/queue-status.js
```

The node is listed under its host name with a recent last poll. It also shows
in the assistant's AI Fleet tab. On the node:

| OS | Check |
|---|---|
| Windows | `Get-ScheduledTask 'Agentic Fleet*' \| Get-ScheduledTaskInfo`; `%ProgramData%\agentic-fleet\logs\poll.log` |
| Linux | `systemctl is-active agentic-fleet-poll-client agentic-fleet-exec.socket`; `journalctl -u agentic-fleet-poll-client -n 20` |
| macOS | `sudo launchctl print system/agentic-fleet.poll-client \| grep state`; `/Library/Logs/agentic-fleet/poll.log` |

## An investigation round trip

1. In the SIEM AI Assistant, open **AI Fleet**, choose the node, and **Send
   directive** (for example "List logons in the last 24 hours and any new
   services"). **Preview** shows the exact directive; **Queue directive** shows
   its task ID.
2. On the node's next poll (default within 5 minutes), the directive appears
   in the node's spool with a `.log` while it runs.
3. Within the deadline (default 25 minutes) the report arrives: in the
   assistant under **Node Reports**, and in `/var/lib/agentic-fleet/reports/`
   on the orchestrator. The report has a verdict, findings, the queries it
   ran, and what it could not determine.

For the case path, use a case the AI investigator opened for this node's host:
the case dispatcher queues its alerts on its next run, and the node's finding
is added to the case as a comment by `svc-fleet-report-sink`.

## Remediation executor (dry run)

With the SIEM AI Assistant, as an analyst with the `agentic-fleet-remediator`
role (or a superuser):

1. Open **Fleet**, then **Remediate** on the node's row. The row shows
   **dry-run** for a new install.
2. Choose **Block IP address**, enter `192.0.2.10`, direction `inbound`, and a
   reason; **Preview**, then request it.
3. After the node's next two polls, the history shows the result: `dry-run`,
   with the exact commands it would run. Requesting the same action again
   creates a new approval; the executor never accepts one approval twice.

Without the assistant, test the executor by hand:

1. On the orchestrator, write an intent and mint its approval:

   ```bash
   cat > intent.json <<'EOF'
   {"op":"block_ip","args":{"ip":"192.0.2.10","direction":"inbound"},"task_id":"verify-exec-1"}
   EOF
   sudo node /opt/agentic-fleet-mint/mint-approval.js \
     --key-file /etc/agentic-fleet/exec-keys/<NODE_HOSTNAME>.key --intent intent.json | tee request.json
   ```

2. Copy `request.json` to the node and send it:

   | OS | Command |
   |---|---|
   | Linux (as a member of `sudo`) | `node /opt/agentic-fleet/exec-client.js --request request.json` |
   | macOS (as an administrator) | `/opt/agentic-fleet/runtime/node-v*/bin/node /opt/agentic-fleet/exec-client.js --request request.json` |
   | Windows (PowerShell) | `& "$env:ProgramFiles\agentic-fleet\exec-client.ps1" -Request .\request.json` |

3. Expected: `dry-run` with the exact commands it would run. Sending the same
   request again is refused as a replay; a request with any byte changed is
   refused as a bad approval.

## Pentest agent

1. Check the sandbox on the Kali host. Every test should pass, with none
   skipped:

   ```bash
   sudo node --test /opt/agentic-pentest/pentest-harness/tests/linux-sandbox.test.mjs
   ```

2. Run `sudo /usr/local/bin/pentest`, open `http://127.0.0.1:8080/` and answer its first
   question, whether you will use bare host names.
3. Ask which phases it will follow. It should describe them and ask for a scope
   before touching any host. The page shows whether the firewall and the sandbox
   are available. See [05-pentest-agent-setup.md](05-pentest-agent-setup.md).
