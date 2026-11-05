# Security Node Setup

The security node is a Linux host under defensive monitoring. It runs the `sys-guard-*` skills to investigate alerts. In the Pattern 2 architecture the node exposes an `investigate` tool (an MCP server the orchestrator calls) and, when a report is ready, acts as an MCP client calling the orchestrator's `submit_report` tool. The node remains a fully autonomous agent: it runs its own triage-and-escalation reasoning locally — the orchestrator dispatches an objective, not step-by-step commands.

## Node Tooling Prerequisites

The `sys-guard-*` skills shell out to standard Linux tools. Triage and remediation rely almost entirely on packages present in a base Ubuntu 24.04 install (coreutils, util-linux, procps, iproute2, systemd, cron, nftables/iptables). The forensic and scanning skills need additional packages that are **not** in a vanilla install.

Install the investigative tool set — this covers triage, disk-forensics, scanning, and remediation:

```bash
sudo apt update
sudo apt install -y binutils xxd lsof nmap tcpdump auditd debsums \
  clamav clamav-freshclam rkhunter chkrootkit file
sudo freshclam   # update ClamAV signatures once after install
```

| Package | Provides | Used by |
|---|---|---|
| binutils | `strings`, `readelf`, `objdump` | disk-forensics, memory-forensics |
| xxd | `xxd` (its own package on 24.04) | disk-forensics |
| lsof | `lsof` | triage, remediation |
| nmap | `nmap` | triage |
| tcpdump | `tcpdump` | triage |
| auditd | `auditctl`, `ausearch` | triage |
| debsums | `debsums` (package integrity) | scanning, remediation |
| clamav, clamav-freshclam | `clamscan`, `freshclam` | scanning |
| rkhunter | `rkhunter` | scanning |
| chkrootkit | `chkrootkit` | scanning |
| file | `file` | all forensic skills |

Some skill examples reference `rpm` for RPM-based hosts; on Ubuntu the `debsums` check is used instead, so `rpm` is not required.

### Memory Forensics (LiME + Volatility 3)

`sys-guard-memory-forensics` is the one skill that needs a build toolchain: it acquires memory with LiME (a kernel module compiled against the running kernel) and analyzes it with Volatility 3.

Build toolchain and LiME:

```bash
sudo apt install -y build-essential linux-headers-$(uname -r) git
sudo git clone https://github.com/504ensicsLabs/LiME.git /opt/lime
sudo make -C /opt/lime/src        # produces /opt/lime/src/lime-$(uname -r).ko
```

LiME is kernel-specific — rebuild it after every kernel upgrade, or acquisition will fail to load the module.

Volatility 3 (isolated with pipx; requires Python 3.8+):

```bash
sudo apt install -y pipx
pipx install volatility3
pipx ensurepath   # then re-open the shell, or: export PATH="$HOME/.local/bin:$PATH"
```

**Linux symbol tables (ISF).** Unlike Windows, Volatility 3 cannot auto-download Linux symbol tables — kernels are too variable to distinguish. You must generate an ISF for the exact kernel of the memory image using [dwarf2json](https://github.com/volatilityfoundation/dwarf2json) against that kernel's debug symbols (the `linux-image-$(uname -r)-dbgsym` package from Ubuntu's ddebs repository, or a `vmlinux` carrying DWARF), then place the resulting JSON under Volatility's `symbols/linux/` directory. Plan for this per monitored kernel — it is the most involved part of memory-forensics setup.

### Bootstrap Script

[`deploy/install-node-tools.sh`](../deploy/install-node-tools.sh) automates the above:

```bash
deploy/install-node-tools.sh core     # investigative tools only
deploy/install-node-tools.sh memory   # LiME + Volatility 3
deploy/install-node-tools.sh all
```

## Install OpenClaw

```
curl -fsSL https://openclaw.ai/install.sh | bash
```

## Generate MCP Credentials

Generate the bearer token the orchestrator will present when calling this node's `investigate` tool:

```
CLIENT_INVOKE_TOKEN=$(openssl rand -hex 32)
echo $CLIENT_INVOKE_TOKEN   # save as <CLIENT_INVOKE_TOKEN>
```

This node needs its own certificate, signed by the same fleet CA created in the fleet CA step in [03-orchestrator-setup.md](03-orchestrator-setup.md). Like the orchestrator, the node is both a TLS server (the investigate server on port 8771) and a TLS client (calling the orchestrator's `submit_report` tool), so its certificate carries both extended key usages.

On the provisioning host that holds the CA, issue the node certificate:

```
sudo mkdir -p /etc/openclaw/ca && sudo chown $USER:$USER /etc/openclaw/ca && cd /etc/openclaw/ca
cat > node.ext <<'EOF'
[<CLIENT_HOSTNAME>]
basicConstraints     = CA:FALSE
keyUsage             = critical, digitalSignature, keyEncipherment
extendedKeyUsage     = serverAuth, clientAuth
subjectAltName       = @alt_<CLIENT_HOSTNAME>
```

```
[alt_<CLIENT_HOSTNAME>]
IP.1  = <CLIENT_IP>
DNS.1 = <CLIENT_HOSTNAME>
EOF
```

```
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out node_<CLIENT_HOSTNAME>.key
openssl req -new -key node_<CLIENT_HOSTNAME>.key -out node_<CLIENT_HOSTNAME>.csr -subj "/CN=<CLIENT_HOSTNAME>"
openssl x509 -req -in node_<CLIENT_HOSTNAME>.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out node_<CLIENT_HOSTNAME>.crt -days 825 -sha256 -extfile node.ext -extensions <CLIENT_HOSTNAME>
```

```
openssl verify -CAfile ca.crt node_<CLIENT_HOSTNAME>.crt
openssl x509 -in node_<CLIENT_HOSTNAME>.crt -noout -ext subjectAltName
```

Give every node its own key pair. The shared `node.ext` carries a `[<CLIENT_HOSTNAME>]` section (and matching `[alt_<CLIENT_HOSTNAME>]`) per node, selected at signing with `-extensions <CLIENT_HOSTNAME>`; the key, CSR, and certificate are per-node files (`node_<CLIENT_HOSTNAME>.*`). Reusing one certificate across nodes means a single compromised host can impersonate any other, and it removes your ability to revoke one node without reissuing the whole fleet.

Transfer `node_<CLIENT_HOSTNAME>.crt`, `node_<CLIENT_HOSTNAME>.key` and `ca.crt` to the node over a channel you trust, then install them under the canonical names the node services read (`node.crt` / `node.key`):

```
sudo mkdir -p /etc/openclaw/mcp-tls
sudo cp node_<CLIENT_HOSTNAME>.crt /etc/openclaw/mcp-tls/node.crt
sudo cp node_<CLIENT_HOSTNAME>.key /etc/openclaw/mcp-tls/node.key
sudo cp ca.crt /etc/openclaw/mcp-tls/
sudo chown -R $USER /etc/openclaw/mcp-tls
sudo chmod 600 /etc/openclaw/mcp-tls/node.key
sudo chmod 644 /etc/openclaw/mcp-tls/node.crt /etc/openclaw/mcp-tls/ca.crt
```

Trust the fleet CA in the node's gateway. The node's investigate server (`transport/node-mcp/node-server.js`) and report client (`transport/node-mcp/report-client.js`) both read ca.crt explicitly, so their TLS paths already chain to the fleet CA. The node's OpenClaw gateway, however, uses Node's default trust store when it acts as an MCP client, which does not contain the fleet CA. Set NODE_EXTRA_CA_CERTS on the node's per-user gateway service for parity with the orchestrator (the CA-trust step in [03-orchestrator-setup.md](03-orchestrator-setup.md)):

```
mkdir -p ~/.config/systemd/user/openclaw-gateway.service.d
printf '[Service]\nEnvironment=NODE_EXTRA_CA_CERTS=/etc/openclaw/mcp-tls/ca.crt\n' \
  > ~/.config/systemd/user/openclaw-gateway.service.d/override.conf
systemctl --user daemon-reload && systemctl --user restart openclaw-gateway.service
```

The node's investigate server (openclaw-node-mcp) needs no such change: node-server.js passes ca.crt to https directly.

Once both services are running, confirm the handshake works in both directions. From the orchestrator, calling this node:

```
curl --cacert /etc/openclaw/mcp-tls/ca.crt --cert /etc/openclaw/mcp-tls/orchestrator.crt --key /etc/openclaw/mcp-tls/orchestrator.key -H "Authorization: Bearer <CLIENT_INVOKE_TOKEN>" -H "Accept: application/json, text/event-stream" -H "Content-Type: application/json" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' https://<CLIENT_IP>:8771/mcp
```

A TLS error here means the certificate does not chain to `ca.crt`, or the SAN does not match the address in the URL. A 401 means the bearer token is wrong, which is a different problem and confirms TLS itself succeeded.

## Configure the Model Provider

Use the same provider block as the orchestrator:

```
openclaw config set --batch-json '[{"path":"models.providers.litellm","value":{"baseUrl":"<LITELLM_GATEWAY_URL>","api":"openai-completions","models":[{"id":"gpt-5.6-luna","name":"GPT-5.6 Luna","contextWindow":1050000,"maxTokens":128000,"compat":{"supportsStore":false}}]}}]'
```

`compat.supportsStore: false` carries over from [03-orchestrator-setup.md](03-orchestrator-setup.md) for the same reason: it is a Bedrock-transport workaround, not a model-specific one, so it applies to `gpt-5.6-luna` on this host too.

API keys are not set in this JSON block. Store the key separately: `printf '%s\n' "<LITELLM_API_KEY>" | openclaw models auth paste-api-key --provider litellm --profile-id litellm:default`.

```
openclaw config set agents.defaults.model.primary "litellm/gpt-5.6-luna"
```

## Enable the Full Tool Profile

The node needs execute access for forensic collection:

```
openclaw config set tools.profile "full"
openclaw config set tools.exec.security "full"
```

Re-enabling `tools.exec.ask`. Earlier the node had to run with per-command approval disabled because directives arrived as untrusted external content. With MCP, the investigate tool is an authenticated, schema-typed call from a client presenting a valid certificate, so that pressure is gone. Leave tools.exec.ask at its default and verify the approval flow behaves as expected on a test dispatch before relaxing it. Do NOT set allowUnsafeExternalContent — it governs the inbound-hooks path and is not used in the MCP deployment.

## Deploy the Security Skills

```
mkdir -p ~/.openclaw/workspace/skills/sys-guard-triage
mkdir -p ~/.openclaw/workspace/skills/sys-guard-disk-forensics
mkdir -p ~/.openclaw/workspace/skills/sys-guard-memory-forensics
mkdir -p ~/.openclaw/workspace/skills/sys-guard-remediation
mkdir -p ~/.openclaw/workspace/skills/sys-guard-scanning
```

Copy `SOUL.md` and `AGENTS.md` into `~/.openclaw/workspace/`, and each skill's `SKILL.md` into its directory (full contents in the files under `workspace/security-node-ubuntu/`). Two points to note:

•  Report transmission is handled by the `report-client` helper ([04-security-node-setup.md](04-security-node-setup.md)), which calls the orchestrator's `submit_report` MCP tool. The node's skills do not transmit reports themselves.

•  The node's `AGENTS.md` Task Execution Protocol ends by invoking `report-client` with the `task_id`, status, and the compiled report.

The node runs two pieces: an MCP server exposing `investigate` and `remediate` (called by the orchestrator), and a report client that calls the orchestrator's `submit_report` tool when an investigation finishes. Both live in one Node.js project.

## Deploy the Node MCP Server and Report Client

### Create the Node MCP Project

```
mkdir -p ~/openclaw-node-mcp && cd ~/openclaw-node-mcp
npm init -y
npm pkg set type=module
npm install @modelcontextprotocol/sdk express zod
```

`npm pkg set type=module` is required. npm init -y writes a CommonJS package.json. The server and client code below use ES module import syntax throughout. Without this line, Node fails to parse the file at startup with SyntaxError: Cannot use import statement outside a module and exits immediately — this is the single most common cause of the MCP service crash-looping seconds after every start.

`zod` must be installed and imported. The MCP SDK's mcp.tool() validates parameter schemas as Zod schemas, not plain JavaScript objects. A schema written as { directive: { type: 'string' } } is rejected at startup with Error: Tool <name> expected a Zod schema or ToolAnnotations, but received an unrecognized object — this crashes the process before the port ever opens, the same way the missing type: module setting does, and needs the same journalctl check to tell apart.

### Write the Investigate Server

The `investigate` handler forwards the directive into the node's local OpenClaw agent session and returns immediately with a `task_id` — this is what makes dispatch asynchronous (Pattern 2). When the agent finishes, it invokes the report client (`transport/node-mcp/report-client.js`) to send the result back.

Save the following as `~/openclaw-node-mcp/node-server.js`:

> **Source:** [`transport/node-mcp/node-server.js`](../transport/node-mcp/node-server.js). The notes below explain the non-obvious parts; that file is the authoritative copy.

Both the transport and the MCP server must be fresh per request, not just the transport. `StreamableHTTPServerTransport` in stateless mode is single-use, which `transport/report-sink/server.js` already covers — but `McpServer` is equally single-use: calling `mcp.connect()` a second time on the same server instance throws `Error: Already connected to a transport. Call close() before connecting to a new transport, or use a separate Protocol instance per connection.` The first request after a restart succeeds either way, which is why this is easy to miss in a single manual test — the failure only appears on the second call. `createMcpServer()` gives every request its own server and its own transport, and `res.on('close', ...)` closes both when the response ends.

Set `OPENCLAW_BIN` to the absolute path from `which openclaw`, run as the same user this service will run as (the node service unit below) — do not use the bare string `'openclaw'`. `spawn()` resolves a bare command through `$PATH`, and systemd's default `$PATH` for a service is minimal and will not include wherever the install script in the OpenClaw install step put the binary, even though it resolves fine in your own interactive shell. The `p.on('error', ...)` handler is required for the same reason `express.json()` was: an unhandled `'error'` event on a `ChildProcess` is fatal to the entire Node process — a failed spawn without this handler crashes the whole MCP server, not just the one investigation.

`rejectUnauthorized: false` is a deliberate, accepted tradeoff, not an oversight — do not change it back to `true` without reading this note. As deployed and tested, OpenClaw's gateway (via its mcporter MCP client) does not present a client certificate on either its primary streamable-http connection or its SSE fallback, regardless of the clientCert/clientKey values configured in openclaw.json ([03-orchestrator-setup.md](03-orchestrator-setup.md)). With rejectUnauthorized: true, every connection attempt from the actual gateway fails at the TLS handshake with peer did not return a certificate — confirmed by adding the tlsClientError listener above and reading journalctl, not inferred. curl calls with an explicit --cert/--key are unaffected either way. With requestCert: true, rejectUnauthorized: false, the server still asks for a client certificate and still verifies one if presented, but no longer rejects the handshake when one is absent — the bearer-token check in the middleware above is what actually gates access while this is in effect. Revisit this once OpenClaw's gateway supports presenting a client certificate on this transport; until then, the subnet-scoped firewall rule in the node firewall step below is doing real security work, not defense in depth.

This server reads `/etc/openclaw/mcp-tls/node.{key,crt}` and `ca.crt` at startup. If [04-security-node-setup.md](04-security-node-setup.md) has not been completed on this host yet, `fs.readFileSync` throws `ENOENT` and the service crash-loops the same way a missing `type: module` does — `journalctl -u openclaw-node-mcp -n 20` tells the two apart immediately.

### Write the Report Client

The report client is the node's half of the return trip. The investigate server invokes it by shelling out to `node report-client.js` once the local agent's report is ready; it submits the finished report to the orchestrator's `submit_report` MCP tool.

This is a single, fixed JSON-RPC call, so it is built directly on Node's built-in `https` module rather than the MCP SDK's client transport. The SDK's fetch-based transport relies on Node's global `fetch()`, which is powered by an internal, version-locked copy of `undici` — passing a separately installed `undici` package's `Agent` into that `fetch()` to configure a client certificate is a version coupling that breaks unpredictably between Node releases. The plain `https` module accepts `cert`/`key`/`ca` directly and reliably; it is the same mechanism the server side of this fleet already uses successfully.

The report-ingest token is read from a file, not inherited from the environment. `report-client.js` runs at the end of a chain — `node-server.js` spawns an `openclaw` agent, which decides on its own how to execute the shell instruction to run this file — and nothing guarantees an LLM-driven agent's shell execution preserves the full parent environment across that boundary. A token passed only via `Environment=` in the systemd unit can silently fail to reach this process even when the unit itself is configured correctly. Reading from `/etc/openclaw/mcp-tls/report-ingest.token` (the node service unit below) removes that dependency entirely.

Save the following as `~/openclaw-node-mcp/report-client.js`:

> **Source:** [`transport/node-mcp/report-client.js`](../transport/node-mcp/report-client.js). The notes below explain the non-obvious parts; that file is the authoritative copy.

The `Accept: application/json, text/event-stream` header is required, not optional. This same MCP transport rejects requests without it — see [06-verification.md](06-verification.md), where this was first diagnosed against the same server code the report sink runs.

Replace `<ORCHESTRATOR_IP>` with the real address before deploying — this file is not templated by the systemd unit, unlike the token environment variables in the node service unit below.

This file no longer depends on `@modelcontextprotocol/sdk` or any separately installed `undici` package. If you installed either while troubleshooting an earlier version of this file, they can be removed: `npm uninstall undici --prefix ~/openclaw-node-mcp` (the SDK is still required by `node-server.js`, so leave that dependency in place).

### Install as a Service

The report client (`transport/node-mcp/report-client.js`) needs the shared report-ingest token, but it should not receive it as an inherited environment variable. It is invoked indirectly — the investigate server spawns an `openclaw` agent, which decides on its own how to execute the shell instruction to run `report-client.js` — and nothing guarantees an LLM-driven agent's shell execution preserves the full parent environment across that boundary. Write the token to a restricted-permission file instead, which `report-client.js` reads directly:

```
printf '%s' '<REPORT_INGEST_TOKEN>' | sudo tee /etc/openclaw/mcp-tls/report-ingest.token >/dev/null
sudo chmod 600 /etc/openclaw/mcp-tls/report-ingest.token
sudo chown <SERVICE_USER>:<SERVICE_USER> /etc/openclaw/mcp-tls/report-ingest.token
```

Use the same `<REPORT_INGEST_TOKEN>` value generated in the fleet CA setup in [03-orchestrator-setup.md](03-orchestrator-setup.md) and already configured on the orchestrator's report-sink — this file does not generate a new token, it stores the existing shared secret where `report-client.js` can read it reliably.

Run the node MCP server as a systemd service so it restarts with the host and survives crashes:

```
sudo tee /etc/systemd/system/openclaw-node-mcp.service >/dev/null <<EOF
[Unit]
Description=OpenClaw sys-guard node MCP server
After=network.target
[Service]
User=<SERVICE_USER>
Environment=CLIENT_INVOKE_TOKEN=<CLIENT_INVOKE_TOKEN>
Environment=NODE_ID=%H
ExecStart=/usr/bin/node /home/<SERVICE_USER>/openclaw-node-mcp/node-server.js
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now openclaw-node-mcp
```

`Environment=REPORT_INGEST_TOKEN=...` is intentionally gone from this unit. node-server.js itself never reads that variable — its own bearer check uses CLIENT_INVOKE_TOKEN only. The token used to be set here purely so a spawned child process might inherit it, which is exactly the fragile path the file above replaces. If a report submission ever fails with 401 Unauthorized again, compare the token in /etc/openclaw/mcp-tls/report-ingest.token against Environment=REPORT_INGEST_TOKEN in openclaw-report-sink.service on the orchestrator — those two values are what must match, not any environment variable on this host.

`User=<SERVICE_USER>` is required — do not omit it. With no User= directive, systemd runs this service as root. Root has almost certainly never run openclaw onboard, so any agent this service spawns fails immediately with GatewayCredentialsRequiredError. Root's home directory is also /root, not the account that installed OpenClaw, which silently breaks any path built from process.env.USER inside the spawned agent's instructions. Set <SERVICE_USER> to the same account you used for the node setup — do not use $USER here; systemd does not perform shell expansion inside a unit file, so it needs the literal username.

Confirm it started cleanly before moving on:

```
systemctl status openclaw-node-mcp --no-pager
```

A service that is `active (running)` with no recent restarts is healthy. If it shows `failed` or a rising restart counter, run `journalctl -u openclaw-node-mcp -n 30 --no-pager` and check, in order: the file exists at the exact `ExecStart` path, `package.json` in `~/openclaw-node-mcp` contains `"type": "module"`, the three TLS files from [04-security-node-setup.md](04-security-node-setup.md) are present at `/etc/openclaw/mcp-tls/`, and `ps aux | grep node-server.js` shows it running as `<SERVICE_USER>`, not `root`.

A completed investigation with no submitted report is silent by default — check the spawn log, not just this service's own log. `journalctl -u openclaw-node-mcp` only shows what `node-server.js` itself logs; it has no visibility into what the spawned `openclaw` agent printed. `transport/node-mcp/node-server.js`'s `runInvestigation` redirects that output to `/tmp/<task_id>.spawn.log` for exactly this reason — check that file first when a task reports `accepted` but no report ever reaches the orchestrator's spool.

Remediation gate, both layers. Layer 1: the orchestrator excludes `remediate` via `toolFilter` ([03-orchestrator-setup.md](03-orchestrator-setup.md)), so it is not callable without a deliberate config change. Layer 2: the node's `SOUL.md` and `AGENTS.md` still forbid loading `sys-guard-remediation` without an explicit authorized-remediation directive, and operator approval is required before the orchestrator widens the filter. Layer 2 does not depend on the TLS setting below — it is enforced in policy, independent of transport.

### Open the Firewall

Ubuntu 24.04 ships with `ufw` inactive by default, but many baseline images and cloud security groups enable a default-deny policy. If the orchestrator's health check in [06-verification.md](06-verification.md) times out at the TCP level (a `curl -v` that hangs at `Trying <IP>:8771` with no further output, rather than a TLS or HTTP error), the node's firewall is silently dropping the connection before it reaches the service — this looks identical to the service being down, so check both.

If every node and the orchestrator share one private subnet, scope the rule to that subnet rather than adding a per-host rule for every node the fleet ever gains:

```
sudo ufw allow from <FLEET_SUBNET_CIDR> to any port 8771 proto tcp
sudo ufw status verbose
```

Never use `sudo ufw allow from any to any port 8771 proto tcp`. That opens the investigate server to every address that can route to this host, not just the fleet. If this node runs with `rejectUnauthorized: true` (`transport/node-mcp/node-server.js`), mutual TLS blocks unauthenticated callers even without this rule; if it runs with `rejectUnauthorized: false`, the bearer token is the only thing standing between an unauthenticated caller and the tool list, which makes this firewall rule load-bearing rather than defense in depth. If you already applied a broad rule, remove it first: sudo ufw delete allow from any to any port 8771 proto tcp.

Two alternatives if a shared subnet does not fit your network:

•  Per host, if the fleet is small and stable: `sudo ufw allow from <ORCHESTRATOR_IP> to any port 8771 proto tcp`, one rule per orchestrator. This does not scale past a handful of hosts and needs a new rule every time a host's address changes.

•  Cloud security group, if the fleet runs on AWS, GCP, or Azure: reference the orchestrator's security group as the allowed source instead of an IP or CIDR block. Membership in the group controls access, so adding a host to the group is the whole onboarding step and no `ufw` rule changes are needed at all.

If you are on a cloud host instead of (or in addition to) `ufw`, the provider's security group or network ACL is a second, independent firewall layer — a `ufw allow` rule does not open a cloud security group, and vice versa. Both must permit port 8771 from the orchestrator for the connection to succeed.

## Autonomous Escalation

The node autonomously escalates from triage to read-only investigative skills (`sys-guard-scanning`, `sys-guard-disk-forensics`, `sys-guard-memory-forensics`) when findings warrant, and holds `sys-guard-remediation` behind the two-layer gate above. Escalation is local agent reasoning and does not depend on the transport. See `AGENTS.md` in `workspace/security-node-ubuntu/AGENTS.md`.

## Restart the Gateway

```
openclaw gateway restart
```

## Windows Security Node (Native)

A security node can also run natively on Windows 10/11 or Windows Server (2016+). It uses the same skill names and the same MCP transport as the Ubuntu node; its policy and skill files are the `security-node-windows` set (in `workspace/security-node-windows/`), implemented in PowerShell. Install those into `%USERPROFILE%\.openclaw\workspace\`. MCP credentials/TLS, the node MCP server, the report client, the service, and the firewall rule all apply with Windows equivalents (PowerShell, `icacls`, a Windows service via Task Scheduler or NSSM). The automated installer below does the fleet-specific setup; this section also covers the tooling prerequisites the Windows `sys-guard-*` skills expect.

> **Recommended: enable Windows Firewall logging.** The `sys-guard-triage` skill
> reconstructs historical network flows (scan sources, ALLOW/DROP disposition,
> whether a flagged source completed a handshake) from
> `C:\Windows\System32\LogFiles\Firewall\pfirewall.log`. Without per-packet
> logging the node can only report *current* connection state and will note the
> packet history as unavailable. Enable it (elevated PowerShell):
> ```powershell
> Set-NetFirewallProfile -Profile Domain,Private,Public -LogBlocked True
> Set-NetFirewallProfile -Profile Domain,Private,Public -LogAllowed True
> Set-NetFirewallProfile -Profile Domain,Private,Public -LogMaxSize 32767
> ```
> `LogAllowed True` is verbose; `LogMaxSize` (KB) bounds the file, which rolls
> over when full — investigations of windows older than the retained log fall
> back to current-state evidence. Confirm `pfirewall.log` is populating before
> relying on it.
>
> **Grant the node account read access.** Enabling logging is not enough: by
> default `pfirewall.log` grants read only to `SYSTEM` and the firewall service,
> so the node's account (even elevated) gets *Access is denied* and the skill
> cannot parse it. Grant read on the file and its directory (so rotated logs
> inherit it), replacing `sysadmin` with the node's service account:
> ```powershell
> icacls C:\Windows\System32\LogFiles\Firewall\pfirewall.log /grant sysadmin:R
> icacls C:\Windows\System32\LogFiles\Firewall /grant "sysadmin:(OI)(CI)R"
> ```
> Only *add* the read grant — do not change the owner or remove the firewall
> service's access, or logging stops silently. Re-check read access after the
> first `LogMaxSize` rollover; if the recreated file resets its ACL, re-grant
> (scheduled task) or relocate the log with `-LogFileName` to a directory where
> the firewall service (`mpssvc`) keeps write and the node account has read.

### Install Mode: Native PowerShell (not Windows Hub)

The fleet uses the **native PowerShell installer**, which runs the OpenClaw
Gateway directly on Windows as a Scheduled Task — no WSL:

```powershell
iwr -useb https://openclaw.ai/install.ps1 | iex
openclaw --version
openclaw gateway status --json
```

> **Do not use Windows Hub "Set up locally".** The OpenClaw desktop app
> (OpenClaw Companion / Windows Hub) is a native app, but its *Set up locally*
> path provisions an app-owned `OpenClawGateway` **WSL distro** and runs the
> Gateway there. On a native node that creates a **second Gateway** competing
> for port 18789, and the agent workspace would live inside the distro rather
> than at `%USERPROFILE%\.openclaw\workspace`, where the fleet's installer and
> skills expect it. If the Hub is installed for its tray/status view, point it
> at the existing native Gateway instead.

**Applying workspace edits.** `AGENTS.md`, `SOUL.md`, and `USER.md` are loaded
at the start of every session, and the node starts a new agent session per
directive, so edits to workspace `.md` files (including `skills/*/SKILL.md`)
take effect on the next investigation without a restart. For config changes
(`openclaw.json`) or a session that does not pick up an edit, restart the
Gateway — the documented native sequence is stop, then start:

```powershell
schtasks /end /tn "OpenClaw Gateway"
openclaw gateway start
openclaw gateway status --json
```

After an OpenClaw update, refresh the launcher with
`openclaw gateway install --force`; `openclaw doctor --fix` repairs a disabled
task. See the [OpenClaw Windows docs](https://docs.openclaw.ai/platforms/windows).

### Tooling Prerequisites (Windows)

Windows built-ins cover most of triage, scanning, and remediation with no install required: PowerShell 5.1+, `Get-NetTCPConnection`, `Get-WinEvent`, `Get-Service` / `Get-CimInstance`, `Get-NetFirewallRule`, `Get-ScheduledTask`, `Get-FileHash`, `Get-AuthenticodeSignature`, `sfc` / `DISM`, and Microsoft Defender (`Get-MpComputerStatus`, `Start-MpScan`, `Get-MpThreat`). Update Defender signatures once with `Update-MpSignature`. Node.js is provided by the OpenClaw install and is not installed separately.

The forensic and deep-analysis skills additionally require the following, which are not present by default:

- **Sysinternals Suite** (autorunsc, sigcheck, strings, procmon, handle, PsSuspend) — used by scanning, disk-forensics, and remediation. Install: `winget install --id Microsoft.Sysinternals.Suite -e`.
- **WinPMEM**, or DumpIt / Magnet RAM Capture — raw memory acquisition for memory-forensics. Download from the tool's releases page.
- **Volatility 3** — memory-image analysis (`windows.*` plugins; Windows symbol tables auto-download, so no per-kernel ISF is needed as on Linux). Install: `winget install --id Python.Python.3.13 -e`, then `python -m pip install volatility3`.
- **Eric Zimmerman's tools** (PECmd, MFTECmd) — prefetch, MFT, and USN journal timeline for disk-forensics. Install with `Get-ZimmermanTools` or from ericzimmerman.github.io.
- **pe-sieve / Get-InjectedThread** — process injection and hollowing detection for memory-forensics. Download from the hasherezade / community releases.

Bootstrap (run in an elevated PowerShell session):

```powershell
winget install --id Microsoft.Sysinternals.Suite -e
winget install --id Python.Python.3.13 -e
python -m pip install volatility3
Update-MpSignature
```

> **Windows gotchas.**
> - If `python` prints *"Python was not found …"* even after installing Python, the Microsoft Store **app-execution alias** is shadowing the real interpreter. Use the `py` launcher in a **new** shell — `py -m pip install volatility3` — or disable the aliases under *Settings → Apps → Advanced app settings → App execution aliases* (`python.exe`, `python3.exe`).
> - If the Sysinternals install fails with `0x80070020` (*file in use*), close any running Sysinternals tools (procexp, procmon, autoruns, handle) and retry with `--force`, or install the Microsoft Store build: `winget install 9P7KNL5RWT25`.


### Automated Install (PowerShell)

The repository ships a PowerShell installer, [`deploy/install-security-node-windows.ps1`](../deploy/install-security-node-windows.ps1), that performs the fleet-specific setup automatically, mirroring the Ubuntu `install-security-node.sh`. It does **not** install OpenClaw or configure a model provider: install and onboard OpenClaw first (the script aborts via `openclaw -V` otherwise), and ensure Node.js is on PATH. Because the fleet CA lives on the Linux provisioning host, generate this node's certificate bundle there (`node.crt`, `node.key`, `ca.crt`) and copy it to this host before running; the installer imports the bundle rather than issuing it.

Run it from an elevated PowerShell, from a checkout of this repository:

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\install-security-node-windows.ps1
```

The installer prompts for every placeholder (service account, host name, IP, orchestrator IP, fleet subnet, invoke token, and report-ingest token), then:

- imports the TLS bundle into `C:\ProgramData\openclaw\mcp-tls` and restricts its ACLs;
- deploys the shared Node.js MCP investigate server and report client, pointing them at the Windows paths through the `MCP_TLS_DIR` and `TASK_SPOOL_DIR` environment variables;
- registers the server as the `openclaw-node-mcp` scheduled task, which starts at boot and restarts on failure;
- sets the `NODE_EXTRA_CA_CERTS` machine variable so the gateway trusts the fleet CA;
- opens the Windows Firewall for the fleet subnet to tcp/8771;
- deploys the `security-node-windows` workspace files and skills; and
- best-effort installs the base tooling via winget (the specialized forensic tools listed above remain manual prerequisites).

> **Two points need attention afterward.** First, the scheduled task runs as the service account with the S4U logon type: it starts at boot whether or not anyone is logged on, and no password is stored. S4U gives no Windows network credentials or EFS access, which the node server does not need. If the task fails with `0x80070569`, grant the account **Log on as a batch job**. Second, the gateway must be restarted in a session that sees the new `NODE_EXTRA_CA_CERTS` machine variable, so fully stop and start it if it was already running. Finally, register the node on the orchestrator with the server name, the `https://<CLIENT_IP>:8771/mcp` URL, and the invoke token the installer prints, then verify from the orchestrator with `openclaw mcp probe --json`.

> **Troubleshooting — investigations recorded as `failed` while `tools/list` works.** `tools/list` exercises only the transport; the `investigate` tool spawns the local OpenClaw binary. On Windows `openclaw` resolves to a `.cmd`/`.bat` npm shim, and Node refuses to `spawn()` a `.cmd`/`.bat` directly — the call throws `spawn EFTYPE` (or `EINVAL`), returns an MCP error, and the orchestrator records the dispatch as `failed`. The node server handles this by parsing the shim for its Node CLI entry (`cli.js`) and launching that via Node instead; if you still see `spawn EFTYPE`/`EINVAL`, shim resolution failed — set `OPENCLAW_BIN` in the deployed `node-server.js` to the real `.exe` or the CLI `.js`. Confirm the fix with a direct `tools/call` to `investigate` (expect `{"status":"accepted"}`, not `isError`).
