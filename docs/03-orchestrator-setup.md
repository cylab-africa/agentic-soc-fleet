# Orchestrator Setup

`deploy/install-orchestrator.sh` installs and upgrades the orchestrator. It
asks only for what it cannot know, shows the settings for review, and then
installs; everything else takes its default, or on an upgrade the installed
value. `--ask-all` asks for every setting. Re-running it
from a newer bundle upgrades in place and keeps the fleet CA, secrets, queue,
ledger and enrolled nodes.

By default an install creates what it needs (a new fleet CA, the SIEM AI
Assistant, an upgraded investigator) and keeps existing certificates and keys.
The answers are saved in `/etc/agentic-fleet/orchestrator.env`
as soon as you confirm the review, so if a run stops partway, running the
installer again uses the same answers.

A step-by-step test run, with the checks for every SIEM AI Assistant feature,
is in [runbook-orchestrator-case-dispatch.md](runbook-orchestrator-case-dispatch.md).

## 1. Install Node.js

The orchestrator installer does not install Node.js; it needs a system-wide
Node.js 22.5 or later (the queue uses the built-in `node:sqlite`). Ubuntu
24.04's own package is Node.js 18, so use the NodeSource repository. These
steps follow NodeSource's
[manual installation](https://github.com/nodesource/distributions/wiki/Repository-Manual-Installation)
page, with the current LTS major (26):

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates curl gnupg
sudo mkdir -p /etc/apt/keyrings
curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | sudo gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg
NODE_MAJOR=26
printf 'Types: deb\nURIs: https://deb.nodesource.com/node_%s.x/\nSuites: nodistro\nComponents: main\nSigned-By: /etc/apt/keyrings/nodesource.gpg\n' "$NODE_MAJOR" \
  | sudo tee /etc/apt/sources.list.d/nodesource.sources
sudo apt-get update
sudo apt-get install -y nodejs
node -v
```

## 2. Get the bundle

Download `orchestrator-install.tgz` and `SHA256SUMS` from the
[latest release](https://github.com/cylab-africa/agentic-soc-fleet/releases/latest) and copy them to the
orchestrator's service account (or download them there directly):

```bash
scp orchestrator-install.tgz SHA256SUMS <ORCH_USER>@<ORCHESTRATOR_IP>:~/
```

To build the packages yourself instead, on a machine with git, Node.js and
npm: `git clone https://github.com/cylab-africa/agentic-soc-fleet.git`, then
`deploy/make-bundles.sh origin/main dist` in the checkout; they are written to
`dist/v0.4-<commit>/`.

On the orchestrator:

```bash
cd ~ && sha256sum -c --ignore-missing SHA256SUMS   # orchestrator-install.tgz: OK
rm -rf ~/orchestrator-install && tar xzf orchestrator-install.tgz && cd ~/orchestrator-install
cat VERSION
```

## 3. Run the installer

Run it as the account the services will run under, not with `sudo`:

```bash
./deploy/install-orchestrator.sh --mode full
```

| Option | Installs |
|---|---|
| `--mode investigator` | The SIEM AI investigator only (`correlate.py` hourly, `investigate.py` every 5 minutes). It opens Kibana cases; nothing is dispatched to nodes. |
| `--mode full` | The investigator plus fleet dispatch: fleet CA and orchestrator certificate, report sink, registration and poll servers, directive queue, case dispatcher, daily audit, and the approval-minting tool for remediation. |
| `--mode full --no-remediation` | The same, **read-only**: nodes only investigate. The assistant offers no remediation, the minting service refuses to sign and the poll server delivers none (`REMEDIATION_ENABLED=false`). `--remediation` turns it back on. |

> **Read-only options.** Remediation is on by default and can be turned off
> (`--no-remediation`) on the orchestrator and on each node. Organizations that
> want nothing installed on their monitored hosts can run the orchestrator only
> (`--mode investigator`): the SIEM AI investigator and assistant then work from
> the SIEM alone. See [Read-only deployments](../README.md#read-only-deployments).

Either option installs the SIEM AI Assistant web UI (an upgrade does not add it
where it was declined; `--ask-all` offers it). Without `--mode`, a new install
asks which option. On a host where the fleet is already installed, it detects
what is there and keeps its settings.

A new install asks for the values marked **asked**. The rest are asked only with
`--ask-all`:

| Prompt | Notes |
|---|---|
| Elasticsearch URL and Kibana URL (**asked**), Kibana space (the default space) | Defaults come from the investigator's settings if it is installed |
| How to check the Elastic certificates (**asked**, unless a CA file is found) | A CA file, the system's trusted CAs, or not checked (test clusters only) |
| Elastic superuser name (Enter for `elastic`) and password (**asked**, also on an upgrade) | Kept in memory for this run, never written |
| Orchestrator host name and IP address | Go into the orchestrator certificate; nodes connect to one of them |
| Other names | More names or addresses for the certificate, such as a proxy's DNS name that remote nodes connect to (section 10). `-` for none |
| Fleet networks (**asked**; CIDR, comma-separated) | Only these reach tcp 8770, 8772 and 8773 (section 9) |
| Kibana user for the fleet's case comments | Default `svc-fleet-report-sink` |
| Case reporter | The investigator's Kibana user, default `svc-siem-investigator` |
| Case dispatch interval | Minutes, default 5 |
| Allow remediation from the SIEM AI Assistant | Default yes. No makes the deployment read-only (`REMEDIATION_ENABLED=false` in `orchestrator.env` and `remediation.env`): nodes only investigate. Asked on a new install, and on an upgrade from a version without it; otherwise kept. `--no-remediation` and `--remediation` set it without asking |
| Containment allowlist (only with remediation on) | `host:port` endpoints a contained node may still reach besides this orchestrator, its model endpoint, DNS and DHCP. Default: the Elasticsearch host on 9200 and 8220 (Fleet Server), so telemetry keeps flowing; put Fleet Server's own host if it runs elsewhere. Asked on every run; `-` for none. See [07-operations.md](07-operations.md#remediation) |
| Ship node reports to Kibana dashboards | Default yes: creates the `agentic-soc-reports` index template, a write-only ingest key and the **SIEM AI Reports** dashboard (triage, investigation and node reports), and turns on shipping. See [10-report-dashboards.md](10-report-dashboards.md) |
| Organization name (**asked**) | Subject of a new fleet CA |
| Report-ingest token | Generated, or paste one. Nodes receive it at enrollment |
| SIEM AI Assistant: analyst subnet (**asked**) and port | Default port 8443 |
| Model provider, model, its URL and API key (**asked**, also on an upgrade: Enter keeps each) | For the investigator. Nodes are offered the same provider and model, never the key |
| Enable the case dispatch timer | A new install enables it after a dry run that shows what would be queued |

## 4. What it creates

| Item | Location |
|---|---|
| Services | `agentic-fleet-report-sink`, `agentic-fleet-registration`, `agentic-fleet-poll`; `agentic-fleet-exec-keys.path` (root: moves remediation keys received at enrollment into `exec-keys/`); `agentic-fleet-remediate-mint.path` (root, no network: mints approvals for remediation requested in the assistant) and `agentic-fleet-remediate-enqueue.path` (service account: queues them for nodes); timers `agentic-fleet-case-dispatch` and `agentic-fleet-audit`; `soc-assistant` and its helpers if the assistant is installed |
| Settings, certificates, secrets | `/etc/agentic-fleet` (root only): `ca/` (fleet CA), `mcp-tls/` (orchestrator certificate), `enrollment.secret`, `orchestrator.env`, `siem/` (case dispatcher settings and the fleet's Kibana API key), `exec-keys/` (per-node remediation keys, received at enrollment), `remediation.env` (the containment allowlist), `node-model.env` (model defaults for nodes, if set) |
| Queue, ledger, reports | `/var/lib/agentic-fleet/state` (`fleet.db`), `/var/lib/agentic-fleet/reports` |
| Code | `~/agentic-fleet`, `~/agentic-fleet-report-sink`, `/opt/agentic-fleet-mint` (root-owned approval minting), `/usr/local/sbin/agentic-fleet-firewall` (section 9) |
| Firewall | `ufw` allow rules for the fleet networks on tcp 8770 and 8772-8773; `/etc/agentic-fleet/firewall-status.json` (last check, read by the assistant's AI Fleet tab) |
| SIEM AI investigator | `/opt/siem_ai_investigator` (two cron jobs: triage hourly, investigation every 5 minutes) |
| Elastic objects | Role `fleet_case_dispatch` and user `svc-fleet-report-sink` with an API key; for the assistant, role `soc_assistant_grant` and user `svc-soc-assistant`, and the application privilege `agentic-fleet:remediate` with the role `agentic-fleet-remediator` (assign it to analysts who may remediate nodes; superusers need no role); the investigator's own role, user and keys |

The fleet's Kibana user is added to the investigator's
`ANALYST_IGNORE_USERS`, so the fleet's comments are never read as analyst
decisions.

## 5. After the install

The installer ends with a "Next" list. Each node installer needs only two
things from here, as a Wazuh agent needs only its manager's address and
password:

1. **This orchestrator's name or IP address**, one its certificate lists (the
   "Next" list prints them).
2. **The enrollment secret:** `sudo cat /etc/agentic-fleet/enrollment.secret`.
   Pass it over a trusted channel.

Enrollment gives the node the fleet CA, its certificate, the report-ingest
token and the model defaults (section 6), and registers the node's
remediation key in `/etc/agentic-fleet/exec-keys/<NODE_HOSTNAME>.key`. Set the
model defaults before enrolling nodes, so their installers can offer them.

**Install the node** ([04-security-node-setup.md](04-security-node-setup.md)).
It appears in the AI Fleet tab of the SIEM AI Assistant and in:

   ```bash
   node ~/agentic-fleet/registration/queue-status.js
   ```

## 6. Model endpoint for nodes (Ollama)

Nodes refuse a plain `http://` model URL to another host. If nodes use an
Ollama server, put it behind the fleet's TLS proxy. Ollama stays bound to
`127.0.0.1`; nginx in front of it uses a certificate from the fleet CA, which
every enrolled node already trusts, and admits only the fleet networks.

**Ollama on the orchestrator:**

```bash
./deploy/setup-ollama-tls.sh local
```

**Ollama on a separate GPU server** (for example Ubuntu on the LAN). On the
orchestrator, which holds the fleet CA:

```bash
./deploy/setup-ollama-tls.sh issue --name <GPU_HOST_NAME> --ip <GPU_IP>
```

Copy the `ollama-tls-<GPU_HOST_NAME>.tgz` it writes to the GPU server over a
trusted channel, then on the GPU server:

```bash
tar -xzf ollama-tls-<GPU_HOST_NAME>.tgz
./ollama-tls-<GPU_HOST_NAME>/setup-ollama-tls.sh remote --allow <FLEET_NETWORK>
```

Give one `--allow` per fleet network, and one for the orchestrator's address
if the SIEM AI investigator uses the same server. Remote nodes need the model
too (section 10). Test from any host:

```bash
./deploy/setup-ollama-tls.sh check --url https://<HOST>:11443 --ca ca.crt
```

On the orchestrator (`local` and `issue`), the script also writes
`/etc/agentic-fleet/node-model.env`: backend `ollama`, URL
`https://<HOST>:11443`, model CA `fleet`, and the model name (`--model <name>`,
or the investigator's model when it uses Ollama). Enrollment hands these to
each node, and its installer uses them unless you choose another model there.

Without `setup-ollama-tls.sh`, `install-orchestrator.sh` writes the same file on
every run from the investigator's model (never its API key), so nodes use the
orchestrator's provider and model by default. An Ollama that answers only on the
orchestrator is of no use to nodes: their installer then asks for a URL. To offer
another endpoint, write the file by hand without the installers' first comment
line (`LLM_BACKEND`, `LLM_URL`, `LLM_MODEL`, `LLM_CA_CERT`; never an API key).

### Model relay: no provider key on nodes

With the model relay on, nodes hold no model provider key. A node whose
`LLM_BACKEND` is `fleet` sends each model step to the poll server's `/model`
route (TCP 8773) over the mutual-TLS channel it polls on, identified by its
client certificate. The orchestrator calls the investigator's model with the
investigator's key and returns only the result: tool calls, text and token
counts. A node never sees the key or the provider's URL, and a node removed
from the fleet can no longer use the model. One provider key to rotate, on
one host, instead of one on every node; an Ollama that answers only on the
orchestrator serves every node too, without `setup-ollama-tls.sh`.

`install-orchestrator.sh` asks whether to turn it on (Enter means yes) and
keeps the answer on later runs; `--model-relay` and `--no-model-relay` set it
without asking. On, it writes `/etc/agentic-fleet/model-relay.env` (the
investigator's backend, URL, model and limits; no secrets) and
`/etc/agentic-fleet/secrets/model-relay.key` (the key; root and the service
account only), and enrollment then offers nodes `LLM_BACKEND=fleet`. Each node's
installer offers the relay, asks for no key, and removes a key the node had.
The poll server reads both files on every call, so a changed model or key
applies without a restart.

The relay accepts at most two calls at a time from each node, and checks each
request's size and shape before calling the model. Each node also has limits per
minute (`RELAY_CALLS_PER_MIN`, 30; `RELAY_PROMPT_CHARS_PER_MIN`, 4,000,000) and
per UTC day (`RELAY_TOKENS_PER_DAY`, 5,000,000); over them it gets HTTP 429. The
daily count is kept in `fleet.db`, so a restart does not reset it. Each call first
takes what it may cost from the budget (its prompt and a reply of `LLM_MAX_TOKENS`),
then returns what it did not use, so a node is refused slightly before the limit.
While the count cannot be saved, the node's next calls are refused (HTTP 503). To change a
limit, run `sudo systemctl edit agentic-fleet-poll` and add, for example,
`[Service]` and `Environment=RELAY_TOKENS_PER_DAY=10000000`. Each call is logged in the
poll server's journal with the node, tokens and cache use
(`journalctl -u agentic-fleet-poll`). Model traffic from nodes now leaves from
the orchestrator: allow it in any egress firewall, and size the provider's rate
limits for the whole fleet.

**Privacy:** by default (`LLM_PLACEHOLDERS`), the relay replaces internal IP
addresses, the fleet's host names and the user names it recognizes with
placeholders before each call, and puts the real values back in the reply.
Passwords recognized in command lines are replaced with `[REDACTED]`. Triage,
investigations and chat do the same. A node with its own model key gets none of
this. Set `INTERNAL_IP_RANGES` and `INTERNAL_DOMAIN_SUFFIXES`
so that your values are recognized. See
[What the model provider sees](09-security-considerations.md#what-the-model-provider-sees).

## 7. Upgrade, update and remove

- **Upgrade:** unpack a newer bundle and run
  `./deploy/install-orchestrator.sh --mode full` again. It keeps the fleet CA,
  enrollment secret, report-ingest token, queue, ledger and enrolled nodes. Enrolled nodes accept a new orchestrator certificate: they check it against the fleet CA. When the certificate does not
  list a name you gave (for example a proxy name added for remote nodes), the
  installer says so and issues a new one. It keeps the installed settings; to
  change the fleet networks or the other names, run it with `--ask-all`.
- **SIEM AI Assistant only:** `./deploy/install-orchestrator.sh --update-assistant`
  updates it from the bundle; `--remove-assistant` removes it.
- **Open browser tabs** keep running the previous web UI until reloaded (see
  below).
- **A fleet installed before the v0.2 rename** (`openclaw-*` services,
  `/etc/openclaw`) is not upgraded: the installer offers to remove it and
  installs fresh, and every node enrolls again.

**After an upgrade, reload the SIEM AI Assistant in each open browser tab.**
The web UI is a single-page app: a tab opened before the upgrade keeps running
the old version, because moving between its pages never reloads it, so new
buttons and pages do not appear. A normal reload (F5, or Cmd+R on macOS) loads
the new version; the server already tells browsers not to cache the page.

## 8. Check it

```bash
systemctl is-active agentic-fleet-report-sink agentic-fleet-registration agentic-fleet-poll
systemctl list-timers 'agentic-fleet-*'
journalctl -u agentic-fleet-case-dispatch -n 20      # open cases; unroutable until their nodes enroll
sudo systemctl start agentic-fleet-audit.service && journalctl -u agentic-fleet-audit -n 6
```

More checks: [06-verification.md](06-verification.md).

## 9. Fleet networks and the firewall

Only the fleet networks reach the fleet ports: tcp 8770 (report sink) and
8772-8773 (registration and poll). List every network nodes connect **from**,
as this host sees the connections: the LAN subnet(s) of local nodes and, for
remote nodes, the address the proxy or VPN connects from (section 10). Poll
and reports also need a node certificate, and enrollment needs the enrollment
secret; the network limit is a second layer.

The setting needs root, because it changes `ufw` rules, so it is not in the
assistant's Settings tab. The installer installs `agentic-fleet-firewall` and
uses it; an administrator uses the same command later:

```bash
sudo agentic-fleet-firewall show                         # networks, rules, ufw state
sudo agentic-fleet-firewall add 10.8.0.2/32              # allow one more network
sudo agentic-fleet-firewall remove 10.8.0.2/32           # stop allowing one
sudo agentic-fleet-firewall set 192.0.2.0/24,10.8.0.2/32      # allow exactly these
```

A bare address (`10.8.0.2`) means that one host. The fleet owns these ports:
the command makes the `ufw` allow rules on them match the list and removes the
rest, but only reports (does not remove) a rule that opens a port to anyone. It
refuses `/0` and an empty list. Each change is written to
`/etc/agentic-fleet/orchestrator.env` (the installer offers it on a re-run) and
to the journal (`journalctl -t agentic-fleet-firewall`).

The same command also changes who may reach the **SIEM AI Assistant** port,
without re-running the installer:

```bash
sudo agentic-fleet-firewall analyst-subnet                   # show the subnet, port and rule
sudo agentic-fleet-firewall analyst-subnet set 10.20.0.0/24  # allow exactly this network
```

The analyst subnet is a single network (one CIDR). The command makes the `ufw`
rule for the assistant port match it, writes `ANALYST_SUBNET` in the assistant's
env file, and logs the change (same journal tag). It reports that the assistant
is not installed on a host that has no assistant settings.

**ufw must be on.** `ufw` saves rules while it is off, so they look applied but
nothing is enforced. The command, the installer and the assistant's AI Fleet tab
(Fleet Network Access) say so when it is off. None of them turns it on, since
that could cut off SSH. To turn it on:

```bash
sudo ufw allow from <ADMIN_SUBNET> to any port 22 proto tcp
sudo ss -tlnp            # every other service this host offers needs a rule too
sudo ufw enable
```

The AI Fleet tab shows the networks, whether their rules were present at the last
`agentic-fleet-firewall` run, and whether `ufw` is on. It cannot change them.

## 10. Remote nodes (proxy or VPN)

Nodes only connect out, identify themselves by certificate and report their
own addresses, so a node does not have to be on the orchestrator's LAN. When
the orchestrator has only an internal address, remote nodes reach it through a
proxy in the cloud (any provider) that forwards TCP to the orchestrator over a
VPN:

![Remote nodes through a proxy and a VPN: a remote node connects out to the proxy's DNS name (fleet-proxy.example.org, nginx stream on a public IP in any cloud), which relays bytes only, over a VPN to a gateway on your network and on to the orchestrator's internal IP on TCP 8770, 8772 and 8773; a local node connects to the internal IP directly. TLS runs end to end through the proxy, so the node checks the orchestrator's certificate and the orchestrator the node's client certificate. The orchestrator's firewall allows the proxy's tunnel address (/32) and the local node subnets.](figures/Remote_Nodes_Network_Path.png)

The proxy only relays bytes. TLS runs end to end between the node and the
orchestrator, so nodes still authenticate with their client certificates and
the proxy never holds a fleet key.

### What to enter in the installers

| Installer prompt | Enter |
|---|---|
| Orchestrator: Orchestrator IP address | Its internal IP (local nodes and the proxy connect to it) |
| Orchestrator: Other names | The proxy's DNS name, e.g. `fleet-proxy.example.org` |
| Orchestrator: Fleet networks | The address the proxy's connections arrive from, as `/32` (usually its VPN tunnel address; the VPN gateway's address if it translates addresses), plus the LAN subnet of any local nodes. Not the proxy's public IP: remote nodes' own addresses never reach the orchestrator |
| Remote node: Orchestrator host name or IP address | The proxy's DNS name, exactly as entered at "Other names". Not its public IP: cloud IPs change, and the IP is not in the certificate |
| Local node: Orchestrator host name or IP address | The orchestrator's internal IP or name, as before |

An orchestrator already installed gets the proxy's name by re-running
`./deploy/install-orchestrator.sh --ask-all`: it asks for the other names and the fleet
networks even when you keep the other settings, and offers a new certificate
when a name is missing. Local nodes keep working, since the name and address
they use stay in the certificate. The fleet networks can also be changed on
their own: `sudo agentic-fleet-firewall add <PROXY_TUNNEL_IP>/32` (section 9).

### 1. Connect the proxy to the orchestrator's network

The proxy must reach the orchestrator's internal IP on tcp 8770, 8772 and 8773:
a site-to-site VPN from the cloud network (Cloud VPN on GCP, Site-to-Site VPN
on AWS, VPN Gateway on Azure) or WireGuard between the proxy and a gateway on
your side. Test from the proxy:

```bash
nc -vz <ORCHESTRATOR_INTERNAL_IP> 8773
```

A refusal or timeout here is the VPN or the orchestrator's firewall: the
proxy's tunnel address must be in the fleet networks.

### 2. Install nginx with the stream module

On the proxy (Ubuntu or Debian; other distributions package the module
similarly):

```bash
sudo apt-get update
sudo apt-get install -y nginx libnginx-mod-stream
```

`stream` is a top-level nginx block, so it does not go in `sites-enabled`
(those are inside `http`). Add an include for it once, at the end of
`/etc/nginx/nginx.conf`, outside the `http { }` block:

```bash
sudo mkdir -p /etc/nginx/stream.d
echo 'stream { include /etc/nginx/stream.d/*.conf; }' | sudo tee -a /etc/nginx/nginx.conf
```

### 3. Forward the fleet ports

`/etc/nginx/stream.d/agentic-fleet.conf`:

```nginx
# Agentic SOC Fleet: TCP pass-through to the orchestrator. No "ssl" on these
# listeners: TLS must reach the orchestrator untouched, or every node is refused.
upstream fleet_reports { server <ORCHESTRATOR_INTERNAL_IP>:8770; }
upstream fleet_enroll  { server <ORCHESTRATOR_INTERNAL_IP>:8772; }
upstream fleet_poll    { server <ORCHESTRATOR_INTERNAL_IP>:8773; }

server { listen 8770; proxy_pass fleet_reports; proxy_timeout 10m; }   # reports (need a node certificate)
server { listen 8773; proxy_pass fleet_poll;    proxy_timeout 2m;  }   # poll (needs a node certificate)
server {                                                               # enrollment (needs the enrollment secret)
    listen 8772; proxy_pass fleet_enroll; proxy_timeout 2m;
    allow <ADMIN_OR_VPN_RANGE>;   # where you enroll nodes from
    deny  all;
}
```

```bash
sudo nginx -t && sudo systemctl reload nginx
```

HAProxy in `mode tcp` works the same way. Do not use an HTTP or HTTP CONNECT
proxy (Squid, for example): the nodes do not use one. Do not use a TLS proxy
that re-encrypts: it replaces the orchestrator's certificate.

### 4. Open the proxy's cloud firewall

Allow tcp 8770 and 8773 from anywhere (remote nodes can have any address), and
tcp 8772 only from where you enroll nodes, or open 8772 only while enrolling.
On GCP, for example:

```bash
gcloud compute firewall-rules create agentic-fleet-nodes \
  --allow tcp:8770,tcp:8773 --source-ranges 0.0.0.0/0 --target-tags fleet-proxy
gcloud compute firewall-rules create agentic-fleet-enroll \
  --allow tcp:8772 --source-ranges <ADMIN_OR_VPN_RANGE> --target-tags fleet-proxy
```

Anyone who reaches the proxy reaches the enrollment port, which the enrollment
secret protects; poll and reports need a node certificate. Limiting 8772 keeps
the secret from being guessed at from the internet.

### 5. Check the address the orchestrator sees

On the orchestrator, while a remote node polls (every 5 minutes):

```bash
sudo ss -tn state established '( sport = :8773 or sport = :8770 )'
```

The peer address is what the fleet networks must contain. If it differs from
what you entered: `sudo agentic-fleet-firewall set <ADDRESS>/32,<LAN_SUBNET>`.

### 6. Give remote nodes a model

The node loop calls its model endpoint directly. A cloud model needs nothing
more: remote nodes reach it over the internet. For an Ollama server behind the
fleet's TLS proxy (section 6), forward its port (11443) through nginx the same
way, add the proxy's tunnel address with `setup-ollama-tls.sh --allow`, and make
sure that proxy's certificate lists the name remote nodes use (with
`setup-ollama-tls.sh local` it takes the orchestrator certificate's names, so
re-run it after adding the proxy's name; for a GPU server, add
`--name <PROXY_NAME>` to `issue`).

### What changes for remote nodes

- **Routing is unchanged.** Cases reach a node by its machine ID (the SIEM's
  `host.id`), then by name, whatever address the node has.
- **Addresses do not identify them.** A remote node reports home or hotel
  addresses (such as 192.168.1.10), which other nodes or LAN hosts may also
  have. The AI's deployment context uses a node's address to recognize it only
  when the address is inside a fleet network and no other host reports it; a
  remote node is recognized by its name.
- **Logs show the proxy's address.** The orchestrator's logs, and the ledger's
  refused enrollments, show the proxy's tunnel address, not the node's. The
  proxy's logs (`/var/log/nginx/error.log`, or add an `access_log` with a
  `log_format` to the `stream` block) show the remote side.
