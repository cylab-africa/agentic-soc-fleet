# Windows node (PowerShell)

Every fleet component on a Windows node runs on **Windows PowerShell 5.1**,
which ships with Windows and is patched by Windows Update. There is no Node.js,
OpenSSL or OpenClaw on Windows nodes. Design and decisions:
[docs/design/v0.2-node-loop.md](../../docs/design/v0.2-node-loop.md).

Each file has the same name as its Linux and macOS counterpart in
[`transport/node/`](../node/README.md); only the extension differs. Function
names inside the modules keep PowerShell's Verb-Noun form.

| File | Role | Linux and macOS (`transport/node/`) |
|---|---|---|
| `AgenticFleet.psm1` | Settings, logging, TLS to the orchestrator (fleet CA checked per request), client certificate, JSON, canonical-JSON digest, ACL helpers | spread over the Node.js files and `transport/common/` |
| `register-node.ps1` | Enrollment with the orchestrator's address and the enrollment secret (proved both ways, never sent): machine-container key and CSR up; fleet CA, client certificate, report-ingest token and model defaults back; remediation key generated and registered | `register-node.js` |
| `poll-client.ps1` | Poll loop (scheduled task "Agentic Fleet Poll", SYSTEM) | `poll-client.js` |
| `investigate-node.ps1` | Bounded read-only investigation loop, one process per directive | `investigate-node.js` |
| `model.psm1` | Model backends with tool calling (ollama, openai, anthropic, litellm, gemini) | `model.js` |
| `tools-windows.psm1` | The 13 read-only collection tools | `tools-linux.js`, `tools-macos.js` (with `tools-common.js`) |
| `report-client.psm1` | Submits a finished report to the orchestrator's report sink | `report-client.js` |
| `exec-core.psm1` | Remediation executor core: policy gate, approval check, single-use consumption, command map | `exec-core.js` (with `intent.js`, `gate.js`, `approvals.js`) |
| `exec-service.ps1` | Executor service (scheduled task "Agentic Fleet Exec", SYSTEM, 127.0.0.1:8774, dry-run by default) | `exec-service.js` |
| `exec-client.ps1` | Client for the executor | `exec-client.js` |

`loop-spec.json`, `policy.json` and `fleet-footprint.json` come from
`transport/node/` (shared by both runtimes) and are copied next to the scripts
by `make-bundles.sh`.

## Install

From the unpacked `windows-node.zip`, in an elevated Windows PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\install-node-windows.ps1
```

Re-run it to upgrade or change settings; add `-Uninstall` to remove the node.
The remediation executor is installed with the node and follows the
orchestrator's live or dry-run setting; `-ExecDryRun` pins this host to
dry-run and `-ExecFollow` undoes that (re-runs keep the host's choice).
Requires .NET Framework 4.7.2 or later (Windows 10 1803+, Windows 11, Server
2019+).

## Where things are

| | |
|---|---|
| Code | `%ProgramFiles%\agentic-fleet` |
| Settings | `%ProgramData%\agentic-fleet\node.json` |
| Fleet CA, node certificate | `%ProgramData%\agentic-fleet\tls` |
| Node private key | machine key container `agentic-fleet-node` (non-exportable) |
| Report-ingest token (from enrollment), model API key | `%ProgramData%\agentic-fleet\secrets` |
| Remediation key (generated at enrollment) | `%ProgramData%\agentic-fleet\exec\approval.key` |
| Model defaults offered at enrollment | `%ProgramData%\agentic-fleet\model-defaults.json` |
| Directives and reports | `%ProgramData%\agentic-fleet\spool` |
| Logs | `%ProgramData%\agentic-fleet\logs` (`poll.log`, `investigate.log`, `exec.log`) |

## Compatibility rules for these scripts

- Windows PowerShell 5.1 syntax only: no `??`, ternary `? :`, `&&`/`||`
  pipeline chains, `-AsHashtable` or `ForEach-Object -Parallel`.
- ASCII only: 5.1 reads a script without a byte order mark in the ANSI code
  page. `make-bundles.sh` refuses non-ASCII Windows scripts.
- C# in `Add-Type` must compile with the .NET Framework compiler (C# 5) and
  must not use APIs that are obsolete in current .NET (PowerShell 7 treats
  those as errors), so the tests can run on PowerShell 7.
- Files are written as UTF-8 without a byte order mark.

## Testing on a non-Windows host

The scripts run under PowerShell 7 for tests. Set `AGENTIC_FLEET_DATA` to a
scratch directory, `FLEET_CLIENT_PFX` (and `FLEET_CLIENT_PFX_PASSWORD`) to
where enrollment should save the test key and certificate, and
`FLEET_TOOLS_MODULE` to a module that fakes `Invoke-FleetCollect` (the
collection tools need Windows). Everything else, including TLS, enrollment,
polling, report submission, the loop and the executor, runs as on Windows.
