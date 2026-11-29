# Orchestrator Setup

`deploy/install-orchestrator.sh` installs and upgrades the orchestrator. It
asks for every setting, shows them for review, and then installs. Re-running it
from a newer bundle upgrades in place and keeps the fleet CA, secrets, queue,
ledger and enrolled nodes.

Questions about something the install needs (proceeding, a new fleet CA,
upgrading an outdated investigator) default to yes: press Enter. Questions that
replace or remove something (a new certificate or key, removing an old install)
default to no. The answers are saved in `/etc/agentic-fleet/orchestrator.env`
as soon as you confirm the review, so if a run stops partway, running the
installer again offers the same answers ("Keep these settings?").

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

On the build machine:

```bash
deploy/make-bundles.sh origin/v0.2-dev dist
scp dist/v0.2-*/orchestrator-install.tgz dist/v0.2-*/SHA256SUMS <ORCH_USER>@<ORCHESTRATOR_IP>:~/
```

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
| `--mode investigator` | The SIEM AI investigator only (`correlate.py`, `investigate.py`, hourly). It opens Kibana cases; nothing is dispatched to nodes. |
| `--mode full` | The investigator plus fleet dispatch: fleet CA and orchestrator certificate, report sink, registration and poll servers, directive queue, case dispatcher, daily audit, and the approval-minting tool for remediation. |

Either option offers the SIEM AI Assistant web UI. Without `--mode`, the
installer asks. On a host where the fleet is already installed, it detects
what is there and asks only whether to keep the installed settings.

The installer asks for:

| Prompt | Notes |
|---|---|
| Elasticsearch URL, Kibana URL, Kibana space | Defaults come from the investigator's settings if it is installed |
| How to check the Elastic certificates | A CA file, the system's trusted CAs, or not checked (test clusters only) |
| Elastic superuser name and password | Kept in memory for this run, never written |
| Orchestrator host name and IP address | Go into the orchestrator certificate; nodes connect to one of them |
| Fleet subnet (CIDR) | `ufw` opens 8770, 8772 and 8773 to it |
| Kibana user for the fleet's case comments | Default `svc-fleet-report-sink` |
| Case reporter | The investigator's Kibana user, default `svc-siem-investigator` |
| Case dispatch interval | Minutes, default 5 |
| Organization name | Subject of a new fleet CA |
| Report-ingest token | Generate, or paste one |
| SIEM AI Assistant: port and analyst subnet | Default port 8443 |
| Enable the case dispatch timer | After a dry run that shows what would be queued |

## 4. What it creates

| Item | Location |
|---|---|
| Services | `agentic-fleet-report-sink`, `agentic-fleet-registration`, `agentic-fleet-poll`; timers `agentic-fleet-case-dispatch` and `agentic-fleet-audit`; `soc-assistant` and its helpers if the assistant is installed |
| Settings, certificates, secrets | `/etc/agentic-fleet` (root only): `ca/` (fleet CA), `mcp-tls/` (orchestrator certificate), `enrollment.secret`, `orchestrator.env`, `siem/` (case dispatcher settings and the fleet's Kibana API key), `exec-keys/` (per-node remediation keys) |
| Queue, ledger, reports | `/var/lib/agentic-fleet/state` (`fleet.db`), `/var/lib/agentic-fleet/reports` |
| Code | `~/agentic-fleet`, `~/agentic-fleet-report-sink`, `/opt/agentic-fleet-mint` (root-owned approval minting) |
| SIEM AI investigator | `/opt/siem_ai_investigator` (hourly cron job) |
| Elastic objects | Role `fleet_case_dispatch` and user `svc-fleet-report-sink` with an API key; for the assistant, role `soc_assistant_grant` and user `svc-soc-assistant`; the investigator's own role, user and keys |

The fleet's Kibana user is added to the investigator's
`ANALYST_IGNORE_USERS`, so the fleet's comments are never read as analyst
decisions.

## 5. After the install

The installer ends with a "Next" list. For each node you add:

1. **Create the node's remediation key** (one per node, named by the node's
   host name exactly as the SIEM reports it):

   ```bash
   sudo sh -c 'umask 077; openssl rand -hex 32 > /etc/agentic-fleet/exec-keys/<NODE_HOSTNAME>.key'
   ```

2. **Gather what the node installer asks for:** the fleet CA
   (`/etc/agentic-fleet/ca/ca.crt`) or the fingerprint the installer printed,
   the enrollment secret (`sudo cat /etc/agentic-fleet/enrollment.secret`), the
   report-ingest token, and the node's remediation key
   (`sudo cat /etc/agentic-fleet/exec-keys/<NODE_HOSTNAME>.key`).

3. **Install the node** ([04-security-node-setup.md](04-security-node-setup.md)).
   It appears in the Fleet tab of the SIEM AI Assistant and in:

   ```bash
   node ~/agentic-fleet/registration/queue-status.js
   ```

## 6. Model endpoint for nodes (Ollama)

Nodes refuse a plain `http://` model URL to another host. If nodes use an
Ollama server, put it behind the fleet's TLS proxy. Ollama stays bound to
`127.0.0.1`; nginx in front of it uses a certificate from the fleet CA, which
every enrolled node already trusts, and admits only the fleet subnet.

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
./ollama-tls-<GPU_HOST_NAME>/setup-ollama-tls.sh remote --allow <FLEET_SUBNET_CIDR>
```

Add `--allow` for the orchestrator's address too if the SIEM AI investigator
uses the same server. Test from any host:

```bash
./deploy/setup-ollama-tls.sh check --url https://<HOST>:11443 --ca ca.crt
```

Nodes then use backend `ollama`, URL `https://<HOST>:11443` and model CA
`fleet`.

## 7. Upgrade, update and remove

- **Upgrade:** unpack a newer bundle and run
  `./deploy/install-orchestrator.sh --mode full` again. It keeps the fleet CA,
  enrollment secret, report-ingest token, queue, ledger and enrolled nodes, and
  asks before issuing a new orchestrator certificate (answer No: nodes that
  enrolled with the fingerprint would need the new one).
- **SIEM AI Assistant only:** `./deploy/install-orchestrator.sh --update-assistant`
  updates it from the bundle; `--remove-assistant` removes it.
- **A fleet installed before the v0.2 rename** (`openclaw-*` services,
  `/etc/openclaw`) is not upgraded: the installer offers to remove it and
  installs fresh, and every node enrolls again.

## 8. Check it

```bash
systemctl is-active agentic-fleet-report-sink agentic-fleet-registration agentic-fleet-poll
systemctl list-timers 'agentic-fleet-*'
journalctl -u agentic-fleet-case-dispatch -n 20      # open cases; unroutable until their nodes enroll
sudo systemctl start agentic-fleet-audit.service && journalctl -u agentic-fleet-audit -n 6
```

More checks: [06-verification.md](06-verification.md).
