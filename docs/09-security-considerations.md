# Security Considerations

## Token Management

Rotate the MCP bearer tokens periodically. Regenerate with `openssl rand -hex 32` and update the matching values: `<CLIENT_INVOKE_TOKEN>` in the orchestrator's `mcp.servers.<node>` block and the node's service environment, and `<REPORT_INGEST_TOKEN>` in the report-sink service and each node's report client.

Store API keys in a secrets manager, not inline in skill files or config. OpenClaw supports secretRef patterns for this.

Never commit openclaw.json to version control if it contains tokens or API keys in plaintext.

## Network Posture

Keep gateway.bind set to lan (or loopback in single-host deployments). Do not expose the OpenClaw gateway to the public internet.

Use Tailscale or an SSH tunnel for remote operator access. Do not open the gateway port to the internet.

Prefer mutual TLS on both MCP endpoints (`requestCert: true`, `rejectUnauthorized: true`) so only holders of a CA-issued client certificate can call a tool. On an isolated network this is the primary control; the bearer token is defense in depth.

## Remediation Gating

The security node will not load sys-guard-remediation without explicit orchestrator authorization.

The orchestrator's AGENTS.md requires operator direction before delegating any remediation task.

This two-layer gate is intentional — do not remove it to streamline response workflows.
