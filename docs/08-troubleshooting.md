# Troubleshooting

## 'Cannot read properties of undefined (reading trim)' during openclaw onboard

Known regression in the interactive wizard's channel selection step. Bypass with non-interactive onboarding as shown in the non-interactive onboarding step.

## 'store: Extra inputs are not permitted' error on Bedrock-backed Claude models

OpenClaw sends an OpenAI-specific `store` parameter that AWS Bedrock rejects. Add `compat.supportsStore: false` to the model entry in the LiteLLM provider configuration. This is included in the [03-orchestrator-setup.md](03-orchestrator-setup.md) and 4.6 model blocks.

## MCP tool call fails with 401 or connection refused

A 401 indicates a bearer-token or client-certificate mismatch — confirm the token in the orchestrator's `mcp.servers.<node>` block matches `<CLIENT_INVOKE_TOKEN>` on the node, and that both sides share the same CA. Connection refused means the target MCP service (openclaw-node-mcp on 8771, or openclaw-report-sink on 8770) is not running; check `systemctl status` and the service logs.

## Config validation failures when setting provider fields individually

OpenClaw validates provider blocks atomically. You cannot set `models.providers.litellm.baseUrl` before `models.providers.litellm.models` exists. Use the `--batch-json` mode shown in [03-orchestrator-setup.md](03-orchestrator-setup.md) to create the entire provider block in a single operation.

## MariaDB 'Access denied for user root@localhost'

After setting a root password on MariaDB, the Debian maintenance script logs access-denied warnings at startup. These are informational — Mutillidae or other applications that use your credentials work fine. To silence the warnings, align the debian-sys-maint user's password in MariaDB with the password stored in /etc/mysql/debian.cnf.

## Agent Hangs on 'streaming' in the TUI

Three common causes:

Gateway rate limiting — shared LiteLLM gateways often throttle per API key. Try switching to a different model or provider.

Context bloat — pentest tools produce large outputs that accumulate in context. Start a fresh session if your active session exceeds ~80k tokens.

Output truncation — the agent's maxTokens limit may be too low for multi-skill unified reports. Raise it to 16384 if the provider supports it.
