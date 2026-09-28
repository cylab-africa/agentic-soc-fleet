# Orchestrator Setup

The orchestrator is the coordinating agent. It receives SIEM alerts, delegates investigations to security nodes, and aggregates the reports the nodes send back. In this deployment the orchestrator communicates with nodes over the Model Context Protocol (MCP): authenticated, schema-typed tool calls with mutual TLS.

Architecture note (Pattern 2 — bidirectional MCP). Each host runs BOTH an MCP server and an MCP client. The orchestrator serves a `submit_report` tool (nodes call it to return findings) and acts as a client of each node's `investigate` tool (to dispatch work). Dispatch is asynchronous: the node acknowledges immediately with a `task_id` and runs the investigation in the background, then calls the orchestrator's `submit_report` when the report is ready. Dispatch and reporting are handled entirely by the MCP servers configured in the orchestrator and node setup docs — the orchestrator has no separate dispatch skill, and the node has no separate transmission tool.

## Install OpenClaw

Install OpenClaw on the orchestrator host:

```
curl -fsSL https://openclaw.ai/install.sh | bash
```

OpenClaw's agent runtime is natively an MCP client — it can call tools on remote MCP servers with no additional software. For the orchestrator to also receive reports, it must additionally run a small MCP server (the report sink). That server is a standalone Node.js process described in the report sink (deployed below).

## Configure the Model Provider

Configure the LiteLLM provider as on the orchestrator. The provider block must be set atomically:

```
openclaw config set --batch-json '[{"path":"models.providers.litellm","value":{"baseUrl":"<LITELLM_GATEWAY_URL>","api":"openai-completions","models":[{"id":"gpt-5.6-luna","name":"GPT-5.6 Luna","contextWindow":1050000,"maxTokens":128000,"compat":{"supportsStore":false}}]}}]'
```

Yes, `compat.supportsStore: false` is still required. The setting exists because AWS Bedrock's API surface rejects OpenAI's store parameter, which OpenClaw sends by default in openai-completions mode — this is a property of the Bedrock transport, not of any specific model. GPT-5.6 Luna is now available on Bedrock, so if the CMU LiteLLM gateway still routes litellm/gpt-5.6-luna to Bedrock on the backend, the setting remains necessary and should stay. Leaving it in place is harmless even if the backend changed: it only suppresses a field OpenClaw would otherwise send, which no provider requires. If you are unsure which backend the gateway now uses for this model, ask your gateway administrator or remove the flag on a test agent and watch for the same 400/422 error the flag was originally added to fix.

API keys are not set in this JSON block. Store the key separately: `printf '%s\n' "<LITELLM_API_KEY>" | openclaw models auth paste-api-key --provider litellm --profile-id litellm:default`.

Set the default model:

```
openclaw config set agents.defaults.model.primary "litellm/gpt-5.6-luna"
```

## Generate MCP Credentials and TLS Material

MCP over HTTP uses the same trust controls the fleet needs: a bearer token per peer and mutual TLS. Generate a bearer token that nodes will present when calling the orchestrator's `submit_report` tool:

```
REPORT_INGEST_TOKEN=$(openssl rand -hex 32)
echo $REPORT_INGEST_TOKEN   # save as <REPORT_INGEST_TOKEN>
```

The fleet authenticates peers with mutual TLS, so every host needs a certificate signed by a certificate authority that every other host trusts. Public CAs cannot issue for private addresses, and on an isolated network there is no path to one, so the fleet runs its own small CA.

### Create the Fleet CA

Do this once for the whole fleet, on a provisioning host. This can be the orchestrator, but a separate administrative machine is better: the CA private key signs every identity in the fleet, and it should not sit on a host that accepts network connections.

```
sudo mkdir -p /etc/openclaw/ca && sudo chown $USER:$USER /etc/openclaw/ca && cd /etc/openclaw/ca
umask 077                      # keys readable only by the owner
```

```
# CA private key. This file never leaves this host.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out ca.key
```

```
# Self-signed CA certificate, valid five years.
openssl req -x509 -new -key ca.key -sha256 -days 1825 -out ca.crt -subj "/CN=OpenClaw Fleet CA/O=<ORGANIZATION>"
```

```
# Confirm it is a CA certificate.
openssl x509 -in ca.crt -noout -subject -dates -ext basicConstraints
```

Protect the CA key. Anyone holding `ca.key` can mint a certificate that every host in the fleet will trust, which defeats mutual TLS entirely. Keep it at mode 600, back it up offline, and do not copy it to the orchestrator or to any node. Only `ca.crt` is distributed.

### Issue the Orchestrator Certificate

Each host is both a TLS server and a TLS client in this architecture. The orchestrator serves the report sink on port 8770 and also connects to each node's investigate server, so its certificate needs both the `serverAuth` and `clientAuth` extended key usages. It also needs a Subject Alternative Name matching the address peers will use, because Node.js rejects a certificate whose SAN does not match the URL host.

Write an extensions file naming this host:

```
cd /etc/openclaw/ca
cat > orchestrator.ext <<'EOF'
basicConstraints     = CA:FALSE
keyUsage             = critical, digitalSignature, keyEncipherment
extendedKeyUsage     = serverAuth, clientAuth
subjectAltName       = @alt_names
```

```
[alt_names]
IP.1  = <ORCHESTRATOR_IP>
DNS.1 = <ORCHESTRATOR_HOSTNAME>
EOF
```

Then generate the key, request and certificate:

```
# Private key for this host
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out orchestrator.key
```

```
# Certificate signing request
openssl req -new -key orchestrator.key -out orchestrator.csr -subj "/CN=<ORCHESTRATOR_HOSTNAME>"
```

```
# Sign it with the fleet CA, valid 825 days
openssl x509 -req -in orchestrator.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out orchestrator.crt -days 825 -sha256 -extfile orchestrator.ext
```

Verify before you deploy it. All three checks must pass:

```
# Chains to the fleet CA
openssl verify -CAfile ca.crt orchestrator.crt
```

```
# SAN contains the address peers will dial
openssl x509 -in orchestrator.crt -noout -ext subjectAltName
```

```
# Both extended key usages are present
openssl x509 -in orchestrator.crt -noout -ext extendedKeyUsage
```

### Install the Orchestrator Material

Copy the certificate, its key and the CA certificate into place on the orchestrator. The private key must not be world-readable:

```
sudo mkdir -p /etc/openclaw/mcp-tls
sudo cp orchestrator.crt orchestrator.key ca.crt /etc/openclaw/mcp-tls/
sudo chown -R $USER /etc/openclaw/mcp-tls
sudo chmod 600 /etc/openclaw/mcp-tls/orchestrator.key
sudo chmod 644 /etc/openclaw/mcp-tls/orchestrator.crt /etc/openclaw/mcp-tls/ca.crt
```

Trust the fleet CA in the gateway and report sink. The certificates above chain to the fleet CA, but OpenClaw's gateway (the MCP client that calls each node's investigate tool) and the report-sink server (which verifies each node's client certificate) both use Node's default trust store, which does not contain the fleet CA. Point both at ca.crt with NODE_EXTRA_CA_CERTS, or the gateway rejects the node with SELF_SIGNED_CERT_IN_CHAIN and no investigate tool loads. The gateway runs as a per-user service and the report sink as a system service, so set it on each:

```
# Orchestrator gateway (per-user service)
mkdir -p ~/.config/systemd/user/openclaw-gateway.service.d
printf '[Service]\nEnvironment=NODE_EXTRA_CA_CERTS=/etc/openclaw/mcp-tls/ca.crt\n' \
  > ~/.config/systemd/user/openclaw-gateway.service.d/override.conf
systemctl --user daemon-reload && systemctl --user restart openclaw-gateway.service
```

```
# Report-sink (system service)
sudo mkdir -p /etc/systemd/system/openclaw-report-sink.service.d
printf '[Service]\nEnvironment=NODE_EXTRA_CA_CERTS=/etc/openclaw/mcp-tls/ca.crt\n' \
  | sudo tee /etc/systemd/system/openclaw-report-sink.service.d/override.conf
sudo systemctl daemon-reload && sudo systemctl restart openclaw-report-sink.service
```

Verify with openclaw mcp probe: the node must appear under servers with its investigate tool, and no SELF_SIGNED_CERT_IN_CHAIN diagnostic. If the gateway runs under a different supervisor than systemd --user, set NODE_EXTRA_CA_CERTS in whatever launches it.

Issue a certificate for each security node the same way, substituting the node's address and hostname in its own extensions file. [04-security-node-setup.md](04-security-node-setup.md) covers installing that material on the node.

Airgapped deployments. Generate the CA and every host certificate on the provisioning host before transfer, and carry the per-host bundle in on approved media with the rest of the build kit. Certificates expire, so record the expiry dates in the runbook and reissue during a scheduled maintenance window rather than discovering it from a failed connection.

The report sink is a small MCP server that exposes a single `submit_report` tool. Security nodes call it (as MCP clients) to deliver completed investigation reports. It is built with the same MCP SDK OpenClaw uses internally.

## Deploy the Report-Sink MCP Server

### Create the Report-Sink Project

```
mkdir -p ~/openclaw-report-sink && cd ~/openclaw-report-sink
npm init -y
npm pkg set type=module
npm install @modelcontextprotocol/sdk express zod
```

`npm pkg set type=module` is required. npm init -y writes a CommonJS package.json, but the server code below uses ES module import syntax. Without this line Node exits immediately with SyntaxError: Cannot use import statement outside a module — the usual cause of this service crash-looping within a second of every start, which shows up in systemctl status as Duration: under half a second and a rapidly climbing restart counter.

`zod` must be installed and imported. The MCP SDK's mcp.tool() validates parameter schemas as Zod schemas, not plain JavaScript objects. A schema written as { task_id: { type: 'string' } } is rejected at startup with Error: Tool <name> expected a Zod schema or ToolAnnotations, but received an unrecognized object — this crashes the process before the port ever opens, the same way the missing type: module setting does, and needs the same journalctl check to tell apart.

### Write the Server

The server validates the bearer token and client certificate, records the report against its `task_id`, and appends it to a spool directory the orchestrator agent reads.

Save the following as `~/openclaw-report-sink/server.js`:

> **Source:** [`transport/report-sink/server.js`](../transport/report-sink/server.js). The notes below explain the non-obvious parts; that file is the authoritative copy.

Both the transport and the MCP server must be fresh per request, not just the transport. `StreamableHTTPServerTransport` in stateless mode is single-use — but `McpServer` is equally single-use: calling `mcp.connect()` a second time on the same server instance throws `Error: Already connected to a transport. Call close() before connecting to a new transport, or use a separate Protocol instance per connection.` The first request after a restart succeeds either way, which is why this is easy to miss in a single manual test — the failure only appears on the second call. `createMcpServer()` gives every request its own server and its own transport, and `res.on('close', ...)` closes both when the response ends. This mirrors the identical fix applied to `node-server.js` in `transport/node-mcp/node-server.js`, which was confirmed by repeated testing; this file's version has not independently been stress-tested with consecutive requests — verify with two back-to-back `submit_report` calls before relying on it.

This server reads `/etc/openclaw/mcp-tls/orchestrator.{key,crt}` and `ca.crt` at startup. If the fleet CA setup in [03-orchestrator-setup.md](03-orchestrator-setup.md) has not been completed yet, `fs.readFileSync` throws `ENOENT` and the service crash-loops the same way a missing `type: module` does — `journalctl -u openclaw-report-sink -n 20` tells the two apart immediately.

This service keeps `rejectUnauthorized: true`, unlike the node's investigate server in `transport/node-mcp/node-server.js`. The report-sink's only client is `report-client.js` (`transport/node-mcp/report-client.js`), which is our own code and does present a client certificate correctly — the gateway's mcporter limitation only affects connections initiated by OpenClaw's own gateway, which never calls this endpoint.

### Install as a Service

Run it as a service so it restarts with the host:

```
sudo tee /etc/systemd/system/openclaw-report-sink.service >/dev/null <<EOF
[Unit]
Description=OpenClaw report-sink MCP server
After=network.target
[Service]
User=<SERVICE_USER>
Environment=REPORT_INGEST_TOKEN=<REPORT_INGEST_TOKEN>
Environment=REPORT_SPOOL=/var/lib/openclaw/reports
ExecStart=/usr/bin/node /home/<SERVICE_USER>/openclaw-report-sink/server.js
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now openclaw-report-sink
```

`User=<SERVICE_USER>` is required — do not omit it. With no User= directive, systemd runs this service as root, and fs.mkdirSync(SPOOL, ...) in server.js creates /var/lib/openclaw/reports owned by root the first time it starts. The orchestrator's own agent, which reads that spool, runs as your normal account and cannot read a root-owned directory without its own privilege escalation. Set <SERVICE_USER> to the account that installed OpenClaw and completed the orchestrator setup — the same account the orchestrator agent itself runs as. If this service has already run as root and created the spool with the wrong ownership, fix it once after applying User= above: sudo chown -R <SERVICE_USER>:<SERVICE_USER> /var/lib/openclaw/reports.

Confirm it started cleanly before moving on:

```
systemctl status openclaw-report-sink --no-pager
```

A service that is `active (running)` with no recent restarts is healthy. If it shows `failed` with a `Duration:` under a second and a climbing restart counter, run `journalctl -u openclaw-report-sink -n 30 --no-pager` and check, in order: `~/openclaw-report-sink/server.js` exists and matches the code above exactly, `package.json` in that directory contains `"type": "module"`, the three TLS files from the CA-trust step in [03-orchestrator-setup.md](03-orchestrator-setup.md) are present at `/etc/openclaw/mcp-tls/`, and `ps aux | grep server.js` shows it running as `<SERVICE_USER>`, not `root`.

### Open the Firewall

A default-deny firewall or cloud security group will silently drop connections to the report sink rather than refusing them outright. The symptom is a `curl -v` from a node that hangs at `Trying <IP>:8770` and never returns — no TLS error, no HTTP response, just a timeout. That signature means the packet never reached the service; check the firewall before suspecting the application.

If every node and the orchestrator share one private subnet, scope the rule to that subnet rather than adding a rule per node:

```
sudo ufw allow from <FLEET_SUBNET_CIDR> to any port 8770 proto tcp
sudo ufw status verbose
```

Never use `sudo ufw allow from any to any port 8770 proto tcp`. That opens the report sink to every address that can route to this host, not just the fleet. Mutual TLS still blocks unauthenticated callers, but there is no reason to expose the port to scanning from outside the fleet. If you already applied a broad rule, remove it first: sudo ufw delete allow from any to any port 8770 proto tcp.

Two alternatives if a shared subnet does not fit your network:

•  Per node, if the fleet is small and stable: `sudo ufw allow from <CLIENT_IP> to any port 8770 proto tcp`, one rule per node. This does not scale past a handful of hosts and needs a new rule every time a node is added or its address changes.

•  Cloud security group, if the fleet runs on AWS, GCP, or Azure: reference a security group covering every node as the allowed source instead of individual IPs or a CIDR block. Adding a node to the group is the whole onboarding step, and no `ufw` rule changes are needed.

On a cloud host, also open port 8770 from the fleet's subnet or security group in the provider's network ACL — this is a separate control from `ufw` and both must allow the traffic.

## Register Security Nodes as MCP Servers

The orchestrator agent dispatches work by calling each node's `investigate` tool. Register every node as a remote MCP server in the orchestrator's config. Name each server after the node's SIEM `host.name` value. The alert poll in [03-orchestrator-setup.md](03-orchestrator-setup.md) resolves an alert to a node by looking up a registered server whose name equals the alert's `host.name`, so matching the two removes the need for any separate mapping file. Only `url`, the bearer token, and the client certificate differ per node:

```
openclaw config set --batch-json '[{"path":"mcp.servers.<CLIENT_HOSTNAME>",
  "value":{
    "url":"https://<CLIENT_IP>:8771/mcp",
    "transport":"streamable-http",
    "headers":{"Authorization":"Bearer <CLIENT_INVOKE_TOKEN>"},
    "sslVerify":true,
    "clientCert":"/etc/openclaw/mcp-tls/orchestrator.crt",
    "clientKey":"/etc/openclaw/mcp-tls/orchestrator.key",
    "toolFilter":{"exclude":["remediate"]}
  }}]'
```

The `toolFilter` excludes the node's `remediate` tool at the transport layer, so the orchestrator agent cannot even see it until you deliberately widen the filter. This is the Pattern 2 equivalent of the two-layer remediation gate — the destructive capability is unavailable by default, not merely discouraged by prompt text.

The server name is the join key. `<CLIENT_HOSTNAME>` must match the `host.name` value that appears in this host's SIEM alerts exactly — same case, same domain suffix or lack of one. Confirm it against a real alert rather than assuming it matches the output of `hostname`; agents sometimes report a fully-qualified name where the shell reports a short one. Where the two genuinely cannot be reconciled, record the exception in `HOST_NODE_OVERRIDES` ([03-orchestrator-setup.md](03-orchestrator-setup.md)) rather than renaming the host.

Confirm the registered names, and check them against the host names your SIEM actually reports:

```
openclaw config get mcp.servers | jq -r 'keys[]'
```

```
set -a; . /etc/openclaw/siem/siem.env; set +a
curl -k -sS -H "Authorization: ApiKey ${ELASTIC_API_KEY}" \
  "${ELASTIC_URL}/.internal.alerts-security.alerts-default-*/_search" \
  -H 'Content-Type: application/json' \
  -d '{"size":0,"aggs":{"hosts":{"terms":{"field":"host.name","size":50}}}}' \
  | jq -r '.aggregations.hosts.buckets[].key'
```

Every host name in the second list that you intend to monitor should appear in the first. A name present in the SIEM but absent from the registry is unroutable and its alerts will be reported rather than dispatched.

Because `<CLIENT_INVOKE_TOKEN>` and the node URL come from the security node setup, complete [04-security-node-setup.md](04-security-node-setup.md) for each node and return here to register it. Add one `mcp.servers.<name>` block per node.

## Configure SIEM Alert Ingestion

The orchestrator retrieves alerts from the Elastic Security alerts indices and delegates an investigation to the security node running on each affected host. This section supplies the credentials and the host-to-node map that the poll depends on. Complete [03-orchestrator-setup.md](03-orchestrator-setup.md) first — a host cannot be resolved to a node that is not registered.

### Store the Elastic Credentials

Store the endpoint and API key in a single environment file. A scheduled agent turn is not guaranteed to inherit the gateway's environment, so the skill sources this file directly rather than relying on exported variables — the same reasoning as the report-ingest token in the node service unit below.

```
sudo mkdir -p /etc/openclaw/siem
sudo tee /etc/openclaw/siem/siem.env >/dev/null <<'EOF'
ELASTIC_URL=<ELASTIC_URL>
ELASTIC_API_KEY=<ELASTIC_API_KEY>
# Optional. Only for hosts whose SIEM host.name cannot be used verbatim
# as an MCP server name. Comma-separated host.name=server-name pairs.
HOST_NODE_OVERRIDES=
# Optional. Comma-separated ip=server-name pairs for network alerts whose
# IP is not the one in that node's mcp.servers URL (e.g. NAT'd address).
IP_NODE_OVERRIDES=
# Optional. Comma-separated source IPs of known, authorised scanners. Alerts
# from these are still dispatched but annotated as expected scanning and
# deprioritised, never suppressed. Leave empty if no authoritative list exists.
EXPECTED_SCANNER_IPS=
EOF
sudo chown <SERVICE_USER>:<SERVICE_USER> /etc/openclaw/siem/siem.env
sudo chmod 600 /etc/openclaw/siem/siem.env
```

Use a read-only API key. The orchestrator only ever reads from the alerts indices; it never acknowledges, updates, or closes an alert. Issue the key with read privileges on `.internal.alerts-security.alerts-default-*` and nothing else. This is the same containment principle as the orchestrator holding no credentials on monitored hosts: the component that decides what to investigate should not be able to alter the record it is investigating.

Verify the key works and the index pattern is reachable:

```
set -a; . /etc/openclaw/siem/siem.env; set +a
curl -k -sS -H "Authorization: ApiKey ${ELASTIC_API_KEY}" \
  "${ELASTIC_URL}/.internal.alerts-security.alerts-default-*/_count"
```

A JSON response containing a `count` field confirms both the credential and the index pattern. A 401 or 403 indicates a credential or privilege problem; an empty or missing index is not an error at this stage.

TLS verification (test environment). The -k flag tells curl to skip certificate verification because the Elastic cluster here presents an internal, self-signed certificate that curl would otherwise reject. Every curl command in this documentation uses -k for the same reason, with one exception: calls to the MCP servers (the report sink and the nodes) authenticate against the fleet CA with --cacert, --cert, and --key and must keep verification enabled. In production, where Elastic presents a CA-signed certificate, drop -k and pin the CA with --cacert instead.

### Deploy the Poll Skill

```
mkdir -p ~/.openclaw/workspace/skills/soc-alert-poll
```

Copy `SKILL.md` from `workspace/orchestrator/skills/soc-alert-poll/SKILL.md` into that directory. The skill sources the environment file at load time, retrieves alerts after the stored cursor, groups them by `host.name`, resolves each host to the MCP server registered under that same name, and dispatches one investigation per affected host using the same `investigate` tool call and `inflight.json` tracking as an operator-initiated dispatch.

The skill maintains one file under `~/.openclaw/workspace/state/`:

•  `alert-cursor.json` — the sort key of the last dispatched alert, as the tuple (`@timestamp`, `kibana.alert.uuid`). Retrieval resumes strictly after it, so an alert is dispatched once.

The cursor advances only after every dispatch in the poll has succeeded or been explicitly recorded as failed. If a node is unreachable, the cursor stays where it is and the next run retries the whole window. This trades the possibility of a duplicate investigation for the certainty that an alert is never silently dropped, which is the correct trade for a security control.

## Deploy the Orchestrator Workspace Files

Copy `SOUL.md`, `AGENTS.md`, and `MEMORY.md` into `~/.openclaw/workspace/`, and the `soc-alert-poll` skill from `workspace/orchestrator/skills/soc-alert-poll/SKILL.md` into `~/.openclaw/workspace/skills/soc-alert-poll/` as described in [03-orchestrator-setup.md](03-orchestrator-setup.md). Dispatch itself is a native MCP tool call, so the orchestrator needs no dispatch skill; `soc-alert-poll` exists to retrieve and route alerts, not to perform the dispatch mechanism. The orchestrator's `AGENTS.md` Delegation Protocol should instruct the agent to:

•  Call the node's `investigate` tool with a natural-language `directive` and a generated `task_id` (e.g. `siem-alert-<id>-triage`).

•  Record each dispatched `task_id` in a persistent map (`~/.openclaw/workspace/state/inflight.json`) with status `dispatched`.

•  On each heartbeat, read the report spool (`/var/lib/openclaw/reports/`), match returned reports to in-flight `task_id`s, flip them to `complete`, and aggregate the findings for the operator.

•  Surface any `task_id` still `dispatched` past a threshold as a stuck investigation.

Session tracking. The `task_id` is the correlation key across the asynchronous round trip — it is your own application-level identifier, independent of any MCP connection lifecycle. Do not rely on an open MCP session to track an investigation; connections idle out. Persist the in-flight map to disk so tracking survives a restart.

## Schedule the Alert Poll

The poll runs as an OpenClaw automation rather than a system crontab entry, so it executes as an agent turn with the orchestrator's skills, policy, and model available to it. Jobs persist across gateway restarts.

Create the job:

```
openclaw cron add --name "SIEM alert poll" --cron "<ALERT_POLL_SCHEDULE>" --agent main --session isolated --message "Load the soc-alert-poll skill and run one polling cycle." --announce
```

Choose the session mode deliberately. `--session isolated` gives each poll a clean session, which keeps a scheduled job from accumulating context in, or interfering with, the operator's live conversation. Use `--session main` only if you want each poll to appear in the orchestrator's main conversation history. `--message` delivers the trigger to the agent as its turn prompt. OpenClaw 2026.7.1-2 requires an isolated job to use one of `--message`, --command, or --script; --message is correct here because --command and --script would run a shell command instead. Because the session is isolated and ephemeral, the trigger does not appear in the operator's live conversation.

Setting the interval. `<ALERT_POLL_SCHEDULE>` is a standard five-field cron expression. The default in this documentation is hourly. Other deployments should tune it to their alert volume and to the cost model in [03-orchestrator-setup.md](03-orchestrator-setup.md) — every poll is an agent turn that re-sends the orchestrator's standing context, so a shorter interval increases cost roughly linearly whether or not any alerts are found.

```
0 * * * *          # hourly, on the hour  (default)
*/30 * * * *       # every 30 minutes
*/15 * * * *       # every 15 minutes
0 */4 * * *        # every 4 hours
0 6-18 * * 1-5     # hourly, business hours, weekdays only
```

Top-of-hour jobs are staggered by default. A recurring expression with minute 0 and a wildcard hour is offset by up to five minutes to avoid load spikes when several jobs share a schedule. This is usually what you want for a poll. Add `--exact` if a deployment genuinely requires the poll to fire precisely on the hour, or `--stagger 30s` to set the window yourself.

An interval can also be given directly instead of a cron expression, which some operators find clearer for sub-hourly cadences:

```
openclaw cron add --name "SIEM alert poll" --every 3600000 --agent main --session isolated --message "Load the soc-alert-poll skill and run one polling cycle." --announce
```

Verify, test, and manage the job:

```
openclaw cron list                  # confirm the job registered
openclaw cron status                # scheduler health and next run time
openclaw cron run <JOB_ID>          # force one run now, for testing
openclaw cron runs --id <JOB_ID>    # run history for this job
openclaw cron edit <JOB_ID>         # change the schedule later
```

Test with `cron run` before trusting the schedule. Forcing a run exercises the whole path — credential read, Elastic query, host resolution, dispatch — without waiting for the next interval. Confirm the first run behaves correctly and that `alert-cursor.json` advanced before leaving the job to run unattended.

## Restart the Gateway

```
openclaw gateway restart
```
