# Windows node test checklist (v0.2)

First real run of the PowerShell node on Windows PowerShell 5.1. Use a Windows
11 VM that can reach a v0.2 orchestrator (ports 8772, 8773, 8770) and the model
endpoint. Record the result of each step; anything that fails, copy the last
lines of the log named in the step.

## Before you start

On the orchestrator, have ready (from its installer's "Next" output):

- the orchestrator name or address its certificate lists
- the enrollment secret: `sudo cat /etc/agentic-fleet/enrollment.secret`
- optional: model defaults for nodes in `/etc/agentic-fleet/node-model.env`
  (`deploy/setup-ollama-tls.sh local` writes them), so the installer offers
  them

Take a VM snapshot now, so you can rerun from a clean machine.

## 1. Bundle

1. Copy `windows-node.zip` and `SHA256SUMS` from `dist/v0.2-*/` to the VM.
2. In PowerShell, compare the hash with `SHA256SUMS`:
   `Get-FileHash .\windows-node.zip -Algorithm SHA256`
3. `Expand-Archive .\windows-node.zip -DestinationPath C:\fleet-install`

## 2. Install (Windows PowerShell 5.1, elevated)

1. Start **Windows PowerShell** as administrator (not `pwsh`). Check:
   `$PSVersionTable.PSVersion` shows 5.1.
2. `cd C:\fleet-install` and run:
   `powershell -ExecutionPolicy Bypass -File .\deploy\install-node-windows.ps1`
3. Answer the prompts: host name (as the SIEM reports `host.name`),
   orchestrator, enrollment secret; after enrollment, the model backend, URL,
   name and CA (the orchestrator's defaults are filled in).
4. Expected: enrollment succeeds ("fleet CA, node certificate, report-ingest
   token and remediation key installed"), the model check reports a tool call,
   and the "Agentic Fleet Poll" and "Agentic Fleet Exec" tasks are registered;
   the review shows the executor as dry-run.

Checks:

- [ ] `Get-ScheduledTask 'Agentic Fleet*' | Get-ScheduledTaskInfo` shows the
      tasks; `LastTaskResult` 0 or 267009 (running).
- [ ] `(Get-ScheduledTask 'Agentic Fleet Poll').Principal.UserId` is `SYSTEM`.
- [ ] `%ProgramData%\agentic-fleet\logs\poll.log` shows polls with no errors.
- [ ] `icacls $env:ProgramData\agentic-fleet\secrets` lists only
      Administrators and SYSTEM.
- [ ] The node appears in the AI Fleet tab of the SIEM AI Assistant (or in
      `node ~/agentic-fleet/registration/queue-status.js` on the orchestrator).
- [ ] On the orchestrator, `sudo ls /etc/agentic-fleet/exec-keys/` lists
      `<NODE_HOSTNAME>.key` (`journalctl -u agentic-fleet-exec-keys -n 5`
      shows "imported the remediation key").

## 3. Wrong secret is refused

1. Re-run the installer with `-Reenroll` and give a wrong enrollment secret
   (change one character).
2. Expected: "the server did not prove it knows the enrollment secret ...
   Nothing was sent." Re-run with the right secret afterward.

- [ ] Wrong secret refused before anything is sent; the right one works.

## 4. An investigation end to end

1. From the SIEM AI Assistant, send this node a directive (for example
   "List logons in the last 24 hours and any new services"), or let a case
   with an alert from this host dispatch one.
2. Watch `%ProgramData%\agentic-fleet\spool` (job, `.log`, report) and
   `logs\investigate.log`.
3. Expected within the deadline: a report with Verdict, Findings, Queries;
   the poll log shows the submit and the ack; the finding appears on the case
   (or under the task ID on the orchestrator).

- [ ] Report submitted and acked.
- [ ] Each cited query ID exists in the Queries list; no tool errors other than
      ones the report admits.
- [ ] Note the run time and the number of steps and tool calls.

## 5. Failure paths

- [ ] **Model down:** stop the model (or point at a wrong port), send a
      directive. Expected: a `failed` report, not silence. Restore the model.
- [ ] **Reboot:** restart the VM. Expected: both tasks start as SYSTEM
      without anyone logging on; polls resume.
- [ ] **Orchestrator unreachable** for one or two poll intervals, then back.
      Expected: polls resume, nothing duplicated.

## 6. Executor (dry run)

1. The executor was installed in step 2 (dry-run).
2. Write an intent such as `{"op":"block_ip","args":{"ip":"192.0.2.10","direction":"inbound"}, ...}`
   (format in `transport/node/README.md`), mint the approval with
   `/opt/agentic-fleet-mint/mint-approval.js --key-file <key> --intent <file>`,
   and copy the request to the VM.
3. On the VM: `& "$env:ProgramFiles\agentic-fleet\exec-client.ps1" -Request <file>`
4. Expected: allowed, dry run (no firewall rule), logged in `exec-log.jsonl`.
   Sending the same request again is refused as a replay.

- [ ] Dry run logged; replay refused; a tampered request refused.

## 7. Uninstall

1. `powershell -ExecutionPolicy Bypass -File .\deploy\install-node-windows.ps1 -Uninstall`
2. Expected: tasks and code removed; settings kept unless you choose to delete
   them; key container removed if you delete them.

- [ ] Clean uninstall; reinstall from the snapshot works.
