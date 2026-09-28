# End-to-End Verification

Once all three agents are deployed, verify the full communication path end-to-end.

## Orchestrator Health Check

```
openclaw agent --agent main -m "Confirm you are running and list your available skills."
```

You should see a response that identifies the agent as the orchestrator. Confirm the report-sink service is listening: `systemctl status openclaw-report-sink`, then `curl --cacert /etc/openclaw/mcp-tls/ca.crt -H "Accept: application/json, text/event-stream" https://<ORCHESTRATOR_IP>:8770/mcp` (expect an MCP handshake response, not a 404).

## Security Node Health Check

From the orchestrator host, confirm the node's investigate MCP server is reachable and authenticated. A minimal JSON-RPC tools/list call over the MCP endpoint:

```
curl --cacert /etc/openclaw/mcp-tls/ca.crt --cert /etc/openclaw/mcp-tls/orchestrator.crt --key /etc/openclaw/mcp-tls/orchestrator.key -H "Authorization: Bearer <CLIENT_INVOKE_TOKEN>" -H "Accept: application/json, text/event-stream" -H "Content-Type: application/json" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' https://<CLIENT_IP>:8771/mcp
```

You should get a JSON-RPC result listing the node's tools (`investigate`, `remediate`). A 401 means the bearer token or client certificate is wrong; a connection error means the openclaw-node-mcp service is not listening on 8771.

## Report Round-Trip

Ask the orchestrator (via its TUI or dashboard) to delegate a simple task to the security node, for example:

Send a directive to the security node instructing it to report the current listening services.

The orchestrator should call the node's `investigate` tool with the directive and a generated `task_id`. The node acknowledges immediately, runs triage locally, then calls the orchestrator's `submit_report` tool. The report lands in the spool (`/var/lib/openclaw/reports/`) and the orchestrator aggregates it on its next heartbeat.


## Pentest Agent Health Check

```bash
openclaw agent --agent main -m "Confirm you are running and list the pentest phases you will follow."
```

The response should reference the four-phase methodology: reconnaissance, vulnerability scanning, exploitation, and reporting. See [05-pentest-agent-setup.md](05-pentest-agent-setup.md).
