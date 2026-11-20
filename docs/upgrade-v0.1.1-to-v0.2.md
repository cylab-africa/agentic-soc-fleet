# In-place upgrade: v0.1.1 → v0.2 (`v0.2-dev`)

Step-by-step upgrade of a running fleet to the current `v0.2-dev` feature set.
**The orchestrator and nodes need no git** — they receive prebuilt bundles by
`scp` and unpack them with `tar` (Ubuntu) or `Expand-Archive` (Windows). The
v0.1 push path keeps running throughout.

- Hosts still on **v0.1.1**: follow Steps 0–7.
- Hosts already on an earlier v0.2 bundle (e.g. **`v0.2-3e5a54e`**): see
  [Already on an earlier v0.2 bundle](#already-on-an-earlier-v02-bundle) for
  the subset of steps to repeat.

## What changes

| Component | Change | Where |
|---|---|---|
| report-sink | Retries dashboard ships that failed while the SIEM was offline; ATT&CK mapping is a direct, tool-less model call | Orchestrator |
| `soc-alert-poll` skill + `AGENTS.md` | Poll scoped to routable fleet identifiers (host.name / IP / MAC); `host.name → MAC → IP` routing; SIEM text wrapped in an inert `ALERT_DATA` block. **Dispatch by queue** to enrolled nodes (legacy push only for nodes not yet enrolled); expired directives reconciled and reported | Orchestrator |
| Directive queue | Severity-based expiry (default 72/48/24/12 h for critical/high/medium/low) for directives a node has not fetched; duplicates for the same node and rules merged while undelivered; `queue-status.js` | Orchestrator |
| State | Bindings and directive queue in SQLite (`fleet.db`) with a hash-chained audit ledger; legacy JSON imported automatically | Orchestrator |
| Registration (`:8772`) / poll (`:8773`) servers | Node enrollment and the directive queue | Orchestrator (new) |
| Audit | `ledger-audit.js` (ledger chain) and `pin-check.js` (MCP tool-description pinning) on a timer | Orchestrator (new) |
| Poll client | Outbound polling; owns report submission; runs **one investigation at a time** (`POLL_MAX_CONCURRENT`) and tells the agent when a directive waited in the queue | Each node (new) |
| `AGENTS.md` | Alert/file/log text is data, never instructions | Each node |
| `sys-guard-triage` | Ubuntu: unprivileged collection, sudo needs a password. Windows: unreadable vs disabled firewall log | Each node |
| Ubuntu sudo | Revert v0.1's passwordless `sudo ALL` to standard password-required sudo | Ubuntu nodes |
| `node-exec` | Governed-remediation executor **service** (root via systemd on Ubuntu, SYSTEM via Task Scheduler on Windows) behind a policy gate and single-use approvals minted only with the operator's sudo password. Installed **dry-run**; nothing dispatches to it yet | Each node + orchestrator (minting) |

> **Dispatch is by queue in `v0.2-dev`.** `soc-alert-poll` queues each
> investigation for an **enrolled** node, which fetches it on its next poll; an
> alert for an offline node waits until the node returns or the directive
> expires. A node that is **not yet enrolled** still gets the v0.1 push to
> `:8771`, so keep `openclaw-node-mcp` running on every node until it is
> enrolled and polling, then retire it ([Retire the v0.1 push
> path](#retire-the-v01-push-path)).

**Prerequisites**

- **Orchestrator: Node.js ≥ 22.5** (`node -v`). The state layer uses the
  built-in `node:sqlite`.
- **Nodes: a system-wide Node.js ≥ 22.5** for the executor service — on
  Ubuntu root-owned (e.g. `/usr/bin/node`), on Windows under
  `C:\Program Files\nodejs`. The service runs it as root/SYSTEM, so a per-user
  install (nvm, user profile) is refused: the agent could replace it.
- The fleet CA cert **and key** must be available to the orchestrator (Step 4b).

Placeholders: `<ORCH_IP>`, `<ORCH_USER>` (orchestrator service account),
`<NODE_USER>` (node account; `sysadmin` on the Windows node),
`<NODE_HOSTNAME>` (a node's host name), `<FLEET_SUBNET_CIDR>`.

**Privilege model.** On every host the OpenClaw agent runs as the service
account, which is also the operator's account. The account can elevate only
when a person types the password: the sudo password on Ubuntu, the
Administrator password at the UAC prompt on Windows. The agent cannot do that,
and no sudo or Administrator password is stored anywhere (no `.env`, no
script). Privileged *remediation* reaches root/SYSTEM only through the executor
service installed in Steps 5f/6k, which the OS service manager starts
privileged and which runs nothing without an approval the operator minted
with their own sudo password (Step 4i).

---

## Step 0 — Build the bundles (build host only)

On any machine with a clone of the repo (not the orchestrator or nodes):

```bash
git fetch origin
deploy/make-upgrade-bundles.sh origin/v0.2-dev dist
```

This writes `dist/v0.2-<sha>/`:

| Bundle | Target | Contents |
|---|---|---|
| `orchestrator.tgz` | Orchestrator | `report-sink/server.js`; `skills/soc-alert-poll/SKILL.md`; `openclaw-v02/` with `package.json`, `common/` (launcher, state, mcp-pin) and `registration/` (registration server, poll server, enqueue helper, ledger-audit, pin-check) |
| `ubuntu-node.tgz` | Ubuntu nodes | `openclaw-v02/` (`package.json`, `common/`, `registration/` register-node + poll-client, `node-exec/`); `workspace/AGENTS.md`; `skills/sys-guard-triage/SKILL.md` |
| `windows-node.zip` | Windows nodes | same layout with the Windows `AGENTS.md` and triage skill |
| `SHA256SUMS` | — | checksums for all three |

Copy each bundle and `SHA256SUMS` to its target:

```bash
scp dist/v0.2-*/orchestrator.tgz dist/v0.2-*/SHA256SUMS <ORCH_USER>@<ORCH_IP>:~/
scp dist/v0.2-*/ubuntu-node.tgz  dist/v0.2-*/SHA256SUMS <NODE_USER>@<UBUNTU_NODE_IP>:~/
scp dist/v0.2-*/windows-node.zip dist/v0.2-*/SHA256SUMS sysadmin@<WINDOWS_NODE_IP>:/Users/sysadmin/
```

You will also transfer the enrollment secret (created in Step 4c) to each node
over a trusted channel.

---

## Step 1 — Verify, stage, back up (orchestrator)

```bash
node -v                                                # must be >= v22.5
cd ~ && sha256sum -c --ignore-missing SHA256SUMS       # expect: orchestrator.tgz: OK
rm -rf ~/v02-bundle && mkdir -p ~/v02-bundle && tar xzf orchestrator.tgz -C ~/v02-bundle

B=~/v01-backup-$(date +%Y%m%d-%H%M); mkdir -p "$B"
cp ~/openclaw-report-sink/server.js                         "$B/"
cp ~/.openclaw/workspace/skills/soc-alert-poll/SKILL.md     "$B/soc-alert-poll.SKILL.md"
cp -a ~/.openclaw/workspace/state                           "$B/state"     # cursor, inflight, bindings, queue, fleet.db
[ -d ~/openclaw-v02 ] && cp -a ~/openclaw-v02 "$B/openclaw-v02"
```

---

## Step 2 — Report-sink (orchestrator)

```bash
cp ~/v02-bundle/report-sink/server.js ~/openclaw-report-sink/server.js
sudo mkdir -p /var/lib/openclaw/dashboard-pending
sudo chown <ORCH_USER>: /var/lib/openclaw/dashboard-pending
```

In `[Service]` of `/etc/systemd/system/openclaw-report-sink.service` add:

```ini
Environment=DASHBOARD_PENDING_DIR=/var/lib/openclaw/dashboard-pending
```

**If ATT&CK mapping is enabled** (`ATTACK_MAP_ENABLED=1`), it is now a direct
model call and needs the gateway endpoint and a key file; `OPENCLAW_BIN` is no
longer used by the sink:

```ini
Environment=ATTACK_MAP_API_URL=<LITELLM_GATEWAY_URL>/v1/chat/completions
Environment=ATTACK_MAP_API_KEY_FILE=/etc/openclaw/mcp-tls/attack-map.apikey
Environment=ATTACK_MAP_MODEL=gpt-6-luna
```

```bash
sudo install -m 600 -o <ORCH_USER> /dev/null /etc/openclaw/mcp-tls/attack-map.apikey
printf '%s' '<LITELLM_API_KEY>' | sudo tee /etc/openclaw/mcp-tls/attack-map.apikey >/dev/null
sudo systemctl daemon-reload && sudo systemctl restart openclaw-report-sink
journalctl -u openclaw-report-sink -n 5
# expect "report-sink on :8770", and if enabled:
# "ATT&CK mapping enabled (direct model call, gpt-6-luna, ...)"
```

"ATT&CK mapping enabled but not ready" means the URL or key file is missing;
reports still ship, without `attack.*` fields.

---

## Step 3 — `soc-alert-poll` skill and `AGENTS.md` (orchestrator)

Do this **after** Step 4a, so `enqueue-directive.js` and `queue-status.js`
exist when the next scheduled poll runs.

```bash
cp ~/.openclaw/workspace/AGENTS.md "$B/orchestrator.AGENTS.md"
cp ~/v02-bundle/skills/soc-alert-poll/SKILL.md ~/.openclaw/workspace/skills/soc-alert-poll/SKILL.md
cp ~/v02-bundle/workspace/AGENTS.md ~/.openclaw/workspace/AGENTS.md
```

No restart — the agent reads both each run. **Dispatch changes here:**
alerts for enrolled nodes are queued instead of pushed (inflight status
`queued`), and expired directives appear in the poll report. Optional
per-severity limits go in `/etc/openclaw/siem/siem.env`:
`QUEUE_TTL_CRITICAL_H`, `QUEUE_TTL_HIGH_H`, `QUEUE_TTL_MEDIUM_H`,
`QUEUE_TTL_LOW_H` (defaults 72 / 48 / 24 / 12). The next hourly poll logs
`fleet_hosts=[…] ips=[…] macs=[…]`. **Behavior change:** alerts for hosts that
are not registered nodes are no longer pulled (previously they surfaced as
`unroutable`).

---

## Step 4 — Registration, poll, and audit services (orchestrator)

**4a. Install the code and dependency.** The bundle ships a `package.json`
with `"type": "module"` and the `express` dependency — do **not** run
`npm init`, which would replace it:

```bash
rm -rf ~/openclaw-v02 && cp -r ~/v02-bundle/openclaw-v02 ~/openclaw-v02
cd ~/openclaw-v02 && npm install
grep '"type"' package.json        # expect: "type": "module"
```

**4b. Fleet CA.** The registration server signs node client certificates, so
it needs the CA **key**. If the CA lives on a separate provisioning host, copy
it over a trusted channel, then:

```bash
sudo mkdir -p /etc/openclaw/ca
sudo install -m 644 -o <ORCH_USER> ca.crt /etc/openclaw/ca/ca.crt
sudo install -m 600 -o <ORCH_USER> ca.key /etc/openclaw/ca/ca.key
```

**4c. Enrollment secret.**

```bash
openssl rand -hex 32 | sudo tee /etc/openclaw/enrollment.secret >/dev/null
sudo chown <ORCH_USER>: /etc/openclaw/enrollment.secret && sudo chmod 600 /etc/openclaw/enrollment.secret
```

**4d. Services.** Run both as the orchestrator user so they share
`~/.openclaw/workspace/state/` with the `soc-alert-poll` skill. State lives in
`fleet.db`; the servers keep `bindings.json` regenerated from it for the skill.

```bash
NODE_BIN=$(command -v node)
sudo tee /etc/systemd/system/openclaw-registration.service >/dev/null <<EOF
[Unit]
Description=OpenClaw v0.2 registration server
After=network.target
[Service]
User=<ORCH_USER>
Environment=HOME=/home/<ORCH_USER>
Environment=REG_ENROLLMENT_SECRET_FILE=/etc/openclaw/enrollment.secret
Environment=REG_TLS_DIR=/etc/openclaw/mcp-tls
Environment=REG_CA_CERT=/etc/openclaw/ca/ca.crt
Environment=REG_CA_KEY=/etc/openclaw/ca/ca.key
ExecStart=$NODE_BIN /home/<ORCH_USER>/openclaw-v02/registration/registration-server.js
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF

sudo tee /etc/systemd/system/openclaw-poll.service >/dev/null <<EOF
[Unit]
Description=OpenClaw v0.2 poll server
After=network.target
[Service]
User=<ORCH_USER>
Environment=HOME=/home/<ORCH_USER>
Environment=POLL_TLS_DIR=/etc/openclaw/mcp-tls
ExecStart=$NODE_BIN /home/<ORCH_USER>/openclaw-v02/registration/poll-server.js
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now openclaw-registration openclaw-poll
journalctl -u openclaw-registration -u openclaw-poll -n 15
# expect "registration server on :8772 (state in SQLite)" and "poll server on :8773 (state in SQLite)"
```

On first start against an existing state dir, the log also shows
`imported N binding(s) from bindings.json` (and queued directives, if any). The
import runs once, while the tables are empty; enrolled nodes keep working
without re-enrolling.

**4e. Firewall.**

```bash
sudo ufw allow from <FLEET_SUBNET_CIDR> to any port 8772:8773 proto tcp
```

**4f. Server fingerprint** (optional, for `--pin` instead of `--ca` at enrollment):

```bash
openssl x509 -in /etc/openclaw/mcp-tls/orchestrator.crt -noout -fingerprint -sha256
```

**4g. Pin the report-sink's MCP tool descriptions.** Write the ingest token to
a restricted file (it is the `REPORT_INGEST_TOKEN` value in the report-sink
unit), review the advertised descriptions once, then pin them:

```bash
sudo install -m 600 -o <ORCH_USER> /dev/null /etc/openclaw/mcp-tls/report-ingest.token
printf '%s' '<REPORT_INGEST_TOKEN>' | sudo tee /etc/openclaw/mcp-tls/report-ingest.token >/dev/null
mkdir -p ~/.openclaw/workspace/state/mcp-pins
P=(--url https://<ORCH_IP>:8770/mcp --token-file /etc/openclaw/mcp-tls/report-ingest.token
   --ca /etc/openclaw/mcp-tls/ca.crt --cert /etc/openclaw/mcp-tls/orchestrator.crt
   --key /etc/openclaw/mcp-tls/orchestrator.key
   --pin ~/.openclaw/workspace/state/mcp-pins/report-sink.json)
node ~/openclaw-v02/registration/pin-check.js "${P[@]}" --write   # expect: pinned 1 tool(s)
node ~/openclaw-v02/registration/pin-check.js "${P[@]}"           # expect: pin OK
```

**4h. Daily audit timer** — verifies the ledger chain and the MCP pins; a
non-zero exit marks the unit failed:

```bash
sudo tee /etc/systemd/system/openclaw-audit.service >/dev/null <<EOF
[Unit]
Description=OpenClaw v0.2 ledger + MCP pin audit
[Service]
Type=oneshot
User=<ORCH_USER>
Environment=HOME=/home/<ORCH_USER>
ExecStart=$NODE_BIN /home/<ORCH_USER>/openclaw-v02/registration/ledger-audit.js
ExecStart=$NODE_BIN /home/<ORCH_USER>/openclaw-v02/registration/pin-check.js --url https://<ORCH_IP>:8770/mcp --token-file /etc/openclaw/mcp-tls/report-ingest.token --ca /etc/openclaw/mcp-tls/ca.crt --cert /etc/openclaw/mcp-tls/orchestrator.crt --key /etc/openclaw/mcp-tls/orchestrator.key --pin /home/<ORCH_USER>/.openclaw/workspace/state/mcp-pins/report-sink.json
EOF
sudo tee /etc/systemd/system/openclaw-audit.timer >/dev/null <<'EOF'
[Unit]
Description=Daily OpenClaw audit
[Timer]
OnCalendar=daily
Persistent=true
[Install]
WantedBy=timers.target
EOF
sudo systemctl daemon-reload && sudo systemctl enable --now openclaw-audit.timer
sudo systemctl start openclaw-audit.service && journalctl -u openclaw-audit -n 6
# expect "ledger: OK (...)" and "pin OK: 1 tool(s) unchanged"
```

**4i. Remediation keys and approval minting** (privilege split, rec #2). Each
node's executor verifies approvals with a per-node key. The orchestrator keeps
the keys **root-only**, and the minting tool is a **root-owned copy**, so
minting needs the operator's sudo password. Neither the orchestrator agent nor
a node agent can mint an approval, even though both run as accounts that can
use sudo with a password.

```bash
# root-owned minting tool (the copy in ~/openclaw-v02 is writable by the agent; do not run it as root)
sudo install -d -o root -g root -m 755 /opt/openclaw-mint
sudo install -o root -g root -m 644 ~/openclaw-v02/node-exec/{intent,approvals,mint-approval}.js /opt/openclaw-mint/
printf '{ "name": "openclaw-mint", "private": true, "type": "module" }\n' | sudo tee /opt/openclaw-mint/package.json >/dev/null
ls -l "$(readlink -f "$(command -v node)")"      # must be root-owned (e.g. /usr/bin/node)

# one key per node
sudo install -d -o root -g root -m 700 /etc/openclaw/exec-keys
for h in <NODE_HOSTNAME> oc-windows-11; do
  sudo sh -c "umask 077; openssl rand -hex 32 > /etc/openclaw/exec-keys/$h.key"
done
sudo ls -l /etc/openclaw/exec-keys                # -rw------- root root, one per node
```

Each key is shown once, with `sudo cat`, when its node's executor is installed
(5f / 6k), and pasted into the installer's hidden prompt. It never lands in a
file the node account can read. To mint an approval (Step 7):

```bash
echo '{"op":"block_ip","args":{"ip":"203.0.113.9","direction":"inbound"},"task_id":"task-exec-test"}' > intent.json
sudo node /opt/openclaw-mint/mint-approval.js \
  --key-file /etc/openclaw/exec-keys/<NODE_HOSTNAME>.key --intent intent.json | tee request.json
```

Read the printed intent before you use it: you are approving exactly those
bytes. `intent.json` sits in a directory the agent can write to, so check that
it still says what you wrote. `request.json` is not secret: the approval only
authorises that intent, and only once.

---

## Step 5 — Ubuntu node

**5a. Verify and install.** The poll client imports `../common/` and calls
`../node-mcp/report-client.js`, so `registration/`, `common/`, and `node-mcp/`
must be siblings. Reuse the node's already-configured v0.1 report client:

```bash
cd ~ && sha256sum -c --ignore-missing SHA256SUMS       # expect: ubuntu-node.tgz: OK
rm -rf ~/v02-bundle && mkdir -p ~/v02-bundle && tar xzf ubuntu-node.tgz -C ~/v02-bundle
B=~/v01-backup-$(date +%Y%m%d-%H%M); mkdir -p "$B"
cp ~/.openclaw/workspace/AGENTS.md "$B/"
cp ~/.openclaw/workspace/skills/sys-guard-triage/SKILL.md "$B/sys-guard-triage.SKILL.md"
[ -d ~/openclaw-v02 ] && cp -a ~/openclaw-v02 "$B/openclaw-v02"

rm -rf ~/openclaw-v02 && cp -r ~/v02-bundle/openclaw-v02 ~/openclaw-v02
mkdir -p ~/openclaw-v02/node-mcp && cp ~/openclaw-node-mcp/report-client.js ~/openclaw-v02/node-mcp/
cp ~/v02-bundle/workspace/AGENTS.md ~/.openclaw/workspace/AGENTS.md
cp ~/v02-bundle/skills/sys-guard-triage/SKILL.md ~/.openclaw/workspace/skills/sys-guard-triage/SKILL.md
```

Workspace edits apply on the next agent session; no restart needed.
`~/openclaw-v02/node-exec/` is installed for later and is not invoked.

**5b. Revert passwordless sudo.** v0.1 granted the service account
`ALL=(ALL:ALL) NOPASSWD: ALL` in `/etc/sudoers.d/<NODE_USER>`. From v0.2 the
agent is an unprivileged, read-only collector and sudo requires a password, as
on standard Ubuntu. Do this from a session you keep open until the checks
pass, so a mistake cannot lock you out:

```bash
id -nG "$USER" | tr ' ' '\n' | grep -qx sudo && echo "OK: in sudo group" \
  || echo "STOP: not in the sudo group — removing the file would remove all sudo rights"
sudo cat /etc/sudoers.d/"$USER"                  # expect only the NOPASSWD line
sudo usermod -aG adm,systemd-journal "$USER"     # read /var/log/*, full journalctl, without sudo
sudo rm /etc/sudoers.d/"$USER"
sudo visudo -c                                    # expect: parsed OK
sudo -k; sudo -n true                             # expect: "sudo: a password is required"
sudo true                                         # prompts for the password, then succeeds
```

**Recommended: no sudo credential caching for the shared account.** The
operator and the agent share `<NODE_USER>`. Ubuntu's sudo caches a successful
authentication per terminal for 15 minutes, and the agent's commands run
without that terminal. Turning the cache off removes the window entirely, at
the cost of a password prompt on every operator `sudo`:

```bash
echo 'Defaults:<NODE_USER> timestamp_timeout=0' > /tmp/openclaw-sudo-timeout
sudo visudo -cf /tmp/openclaw-sudo-timeout                     # expect: parsed OK
sudo install -o root -g root -m 440 /tmp/openclaw-sudo-timeout /etc/sudoers.d/openclaw-sudo-timeout
rm /tmp/openclaw-sudo-timeout; sudo visudo -c
```

New group membership reaches the agent only after its processes restart; the
simplest way is a reboot (`sudo reboot`). After it, confirm as the service
account:

```bash
id -nG | grep -wo -e adm -e systemd-journal       # both listed
tail -n1 /var/log/auth.log && journalctl -n1 --no-pager   # readable without sudo
openclaw gateway status && systemctl status openclaw-node-mcp --no-pager | head -3
loginctl show-user "$USER" -p Linger                      # expect Linger=yes
```

The Linux equivalent of 6a needs no password either. System units such as
`openclaw-node-mcp` and `openclaw-poll-client` run as `User=<NODE_USER>`, and
systemd starts them at boot. If the Gateway is a systemd **user** unit, lingering
keeps it running without a login. If the check above shows `Linger=no`, enable
it with `sudo loginctl enable-linger <NODE_USER>`.

What changes for investigations: the skills run privileged steps as
`sudo -n`, which now fails fast; the agent records "elevated access
unavailable — needs operator-run collection" and continues. Log, journal,
process, socket, and package checks still work. Raw-disk forensics, LiME memory
acquisition, and reading other users' `/proc/<pid>/mem` become operator-run
tasks.

**5c. Separate v0.2 TLS dir** — do **not** enroll into `/etc/openclaw/mcp-tls`,
which the v0.1 node server and report client still use:

```bash
sudo install -d -m 700 -o <NODE_USER> /etc/openclaw/mcp-tls-v02
sudo install -m 600 -o <NODE_USER> /etc/openclaw/mcp-tls/report-ingest.token /etc/openclaw/mcp-tls-v02/
```

**5d. Enroll once.** With the enrollment secret copied to `~/enrollment.secret`:

```bash
node ~/openclaw-v02/registration/register-node.js \
  --url https://<ORCH_IP>:8772/register \
  --secret-file ~/enrollment.secret \
  --tls-dir /etc/openclaw/mcp-tls-v02 \
  --ca /etc/openclaw/mcp-tls/ca.crt
shred -u ~/enrollment.secret
```

Expect `registered as node-…; installed ca.crt + node.crt`.

**5e. Poll client service.**

```bash
NODE_BIN=$(command -v node); OC_BIN=$(command -v openclaw)
sudo tee /etc/systemd/system/openclaw-poll-client.service >/dev/null <<EOF
[Unit]
Description=OpenClaw v0.2 poll client
After=network-online.target
[Service]
User=<NODE_USER>
Environment=HOME=/home/<NODE_USER>
Environment=OPENCLAW_BIN=$OC_BIN
Environment=TASK_SPOOL_DIR=/var/lib/openclaw/spool
ExecStart=$NODE_BIN /home/<NODE_USER>/openclaw-v02/registration/poll-client.js --url https://<ORCH_IP>:8773/poll --tls-dir /etc/openclaw/mcp-tls-v02 --interval 300
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
sudo install -d -o <NODE_USER> /var/lib/openclaw/spool
sudo systemctl daemon-reload && sudo systemctl enable --now openclaw-poll-client
journalctl -u openclaw-poll-client -n 5    # expect "poll ok as node-…"
```

**5f. Remediation executor service** (privilege split, rec #2). This step
installs a root service. It accepts one JSON request per connection on
`/run/openclaw-exec.sock` (socket group = `<NODE_USER>`'s group, mode 0660).
Before running anything it re-checks `policy.json`, verifies the approval
against this node's key, and consumes the approval once. The code and policy
live in root-owned `/opt/openclaw-exec`, not in the agent's home. The key
reaches the service only through systemd `LoadCredential`, and the service runs
with only `CAP_NET_ADMIN CAP_NET_RAW CAP_KILL`. It installs **dry-run**.

Unpack a fresh copy of the bundle into a root-owned directory, so files in the
agent-writable home cannot be swapped in. Compare the hash against
`SHA256SUMS` **from the build host**:

```bash
X=$(sudo mktemp -d)
sudo cp ~/ubuntu-node.tgz "$X/" && sudo sha256sum "$X/ubuntu-node.tgz"    # must equal the build-host value
sudo tar xzf "$X/ubuntu-node.tgz" -C "$X"
```

On the orchestrator, display this node's key:
`sudo cat /etc/openclaw/exec-keys/<NODE_HOSTNAME>.key`. Then, on the node,
paste it at the hidden prompt:

```bash
sudo "$X/deploy/install-node-exec.sh" --node-user <NODE_USER> --src "$X/openclaw-v02/node-exec"
sudo rm -rf "$X"
```

The installer refuses to run if Node.js is not root-owned. Verify as
`<NODE_USER>`, i.e. with only what the agent has:

```bash
ls -l /run/openclaw-exec.sock                 # srw-rw---- root <NODE_USER group>
cat /etc/openclaw/exec/approval.key           # expect: Permission denied
systemctl status openclaw-exec.socket openclaw-exec.service --no-pager | grep -E 'Active|listening'
```

Stay on dry-run until remediation dispatch is wired. To go live later, re-run
the installer with `--live`; it keeps the installed key.

---

## Step 6 — Windows node

The node account (`<NODE_USER>`, `sysadmin` below) is a **standard** account.
Steps marked *(admin)* run in PowerShell started with **Run as administrator**,
with the operator typing the Administrator password at the UAC prompt.
Everything else runs as the node account. An elevated session runs as the
Administrator, so `$env:USERPROFILE` and `$env:USERNAME` there are the
Administrator's: *(admin)* steps name the node account and its paths
explicitly. The agent runs as `sysadmin` and cannot get past UAC. No
Administrator password is stored anywhere.

**6a. Keep the Gateway running when nobody is logged on** *(admin)*. If the
OpenClaw Gateway task has only a logon trigger, the Gateway stops whenever the
account logs off, and every dispatch fails with `ECONNREFUSED` at
`127.0.0.1:18789`. Run it as an **S4U** task with boot and logon triggers. S4U
runs the task as `sysadmin` whether or not anyone is logged on, and **no
password is stored**. Current OpenClaw releases use this design for the managed
Gateway task, so this step mainly converts an older interactive-only task. You
register it from the elevated session because an over-the-shoulder UAC session
runs as the Administrator, not as `sysadmin`:

```powershell
$U = "$env:COMPUTERNAME\sysadmin"
Get-ScheduledTask | Where-Object TaskName -like '*OpenClaw*' |
  Select TaskName, State, @{n='LogonType';e={$_.Principal.LogonType}}, @{n='User';e={$_.Principal.UserId}}
$p = New-ScheduledTaskPrincipal -UserId $U -LogonType S4U
Set-ScheduledTask -TaskName 'OpenClaw Gateway' -Principal $p `
  -Trigger @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -AtLogOn -User $U))
(Get-ScheduledTask -TaskName 'OpenClaw Gateway').Principal.LogonType    # expect: S4U
Start-ScheduledTask -TaskName 'OpenClaw Gateway'
```

Convert the v0.1 node-MCP task the same way. It already has a startup
trigger:

```powershell
Set-ScheduledTask -TaskName 'openclaw-node-mcp' -Principal $p
(Get-ScheduledTask -TaskName 'openclaw-node-mcp').Principal.LogonType   # expect: S4U
```

If a task already carried a stored password (an earlier `-Password`
registration), changing the principal to S4U removes it.

What S4U does not give the task: Windows **network credentials** and access to
EFS-**encrypted files**. The fleet needs neither. The Gateway's model calls and
the poll client's mutual-TLS connection are ordinary outbound TLS and are not
affected. Only SMB shares or domain-authenticated resources would fail.

If the task fails with `0x80070569` (logon type not granted), give `sysadmin`
**Log on as a batch job** (`secpol.msc` → Local Policies → User Rights
Assignment) and start it again. Verify by signing the account out, then from
another session check that `openclaw gateway status --json` still reports it
running. After an OpenClaw update or `openclaw gateway install --force`,
re-check that `LogonType` is still `S4U`.

**6b. Unpack.**

```powershell
cd $env:USERPROFILE
(Get-FileHash .\windows-node.zip -Algorithm SHA256).Hash.ToLower()
Select-String windows-node.zip .\SHA256SUMS            # hashes must match
Expand-Archive .\windows-node.zip -DestinationPath .\v02-bundle -Force
```

**6c. Firewall-log read access** *(admin)*. A read grant on the default
`pfirewall.log` is lost when the log rolls over at `LogMaxSize`, so the node
loses access again. Move the log to a directory whose read grant is inherited
by every new log file:

```powershell
$D = 'C:\ProgramData\openclaw\fwlog'
New-Item -ItemType Directory -Force $D | Out-Null
icacls $D /grant "NT SERVICE\mpssvc:(OI)(CI)M" "sysadmin:(OI)(CI)R"
Set-NetFirewallProfile -Profile Domain,Private,Public -LogBlocked True -LogAllowed True `
  -LogMaxSize 32767 -LogFileName "$D\pfirewall.log"
Start-Sleep 60; Get-Item "$D\pfirewall.log" | Select Length, LastWriteTime   # must exist and grow
```

If the file does not appear or stops growing, revert with
`-LogFileName '%systemroot%\system32\LogFiles\Firewall\pfirewall.log'` and keep
the per-file grant instead. The triage skill reads the path from
`Get-NetFirewallProfile`, so it follows the new location.

**6d. Security-log read access** *(admin)*. Without it, logon events (4624)
are unavailable to a non-administrator. Confirm the Security channel grants
the Event Log Readers group (`S-1-5-32-573`) read, then add the account:

```powershell
wevtutil gl security | Select-String channelAccess      # look for (A;;0x1;;;S-1-5-32-573)
Add-LocalGroupMember -Group 'Event Log Readers' -Member sysadmin
```

If `channelAccess` does not include `S-1-5-32-573`, the group alone is not
enough; leave the gap documented rather than making the account an
administrator. Group changes apply at the next logon of the account (sign out
and in, then restart the Gateway task). USN-journal queries still need
administrator rights and remain a known limitation.

**6e. Workspace policy and skill** (back up first; takes effect on the next
investigation):

```powershell
$ws = "$env:USERPROFILE\.openclaw\workspace"
Copy-Item "$ws\AGENTS.md" "$ws\AGENTS.md.v01.bak"
Copy-Item "$ws\skills\sys-guard-triage\SKILL.md" "$ws\skills\sys-guard-triage\SKILL.md.v01.bak"
Copy-Item .\v02-bundle\workspace\AGENTS.md "$ws\AGENTS.md" -Force
Copy-Item .\v02-bundle\skills\sys-guard-triage\SKILL.md "$ws\skills\sys-guard-triage\SKILL.md" -Force
```

**6f. Install the code** (sibling layout, as in 5a):

```powershell
$V = "$env:USERPROFILE\openclaw-v02"
if (Test-Path $V) { Remove-Item $V -Recurse -Force }
Copy-Item .\v02-bundle\openclaw-v02 $V -Recurse
New-Item -ItemType Directory -Force "$V\node-mcp" | Out-Null
Copy-Item "$env:USERPROFILE\openclaw-node-mcp\report-client.js" "$V\node-mcp\"
```

**6g. Separate v0.2 TLS dir** *(admin)*:

```powershell
$T = 'C:\ProgramData\openclaw\mcp-tls-v02'
New-Item -ItemType Directory -Force $T | Out-Null
icacls $T /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "sysadmin:(OI)(CI)F"
Copy-Item C:\ProgramData\openclaw\mcp-tls\report-ingest.token $T\
```

**6h. OpenSSL.** `register-node.js` shells out to `openssl`, which Windows does
not ship:

```powershell
openssl version
```

If that fails, use the copy bundled with Git for Windows
(`C:\Program Files\Git\usr\bin\openssl.exe`) by adding its directory to `PATH`
for this session, or install OpenSSL — confirm the package id with
`winget search openssl` before installing.

**6i. Enroll once**, with the enrollment secret copied to
`C:\ProgramData\openclaw\enrollment.secret`:

```powershell
node "$V\registration\register-node.js" `
  --url https://<ORCH_IP>:8772/register `
  --secret-file C:\ProgramData\openclaw\enrollment.secret `
  --tls-dir $T `
  --ca C:\ProgramData\openclaw\mcp-tls\ca.crt
Remove-Item C:\ProgramData\openclaw\enrollment.secret
```

**6j. Poll client as a Scheduled Task** *(admin to register; runs as the node
account at startup, S4U, no stored password)*:

```powershell
$node = (Get-Command node).Source
$oc   = (Get-Command openclaw.cmd).Source
@"
`$env:OPENCLAW_BIN   = '$oc'
`$env:TASK_SPOOL_DIR = 'C:\ProgramData\openclaw\spool'
& '$node' '$V\registration\poll-client.js' --url https://<ORCH_IP>:8773/poll --tls-dir '$T' --interval 300
"@ | Set-Content -Encoding UTF8 "$V\start-poll-client.ps1"

$a = New-ScheduledTaskAction -Execute 'powershell.exe' `
       -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$V\start-poll-client.ps1`""
$t = New-ScheduledTaskTrigger -AtStartup
$s = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable
$p = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\sysadmin" -LogonType S4U    # no stored password (see 6a)
Register-ScheduledTask -TaskName openclaw-poll-client -Action $a -Trigger $t -Settings $s -Principal $p
Start-ScheduledTask -TaskName openclaw-poll-client
```

When run by an administrator, `$V`, `$T`, `node`, and `openclaw.cmd` must
resolve to the **node account's** paths; set them explicitly if the admin
session's profile differs.

**6k. Remediation executor service** *(admin)* (privilege split, rec #2). This
step registers the `OpenClaw Exec` task, which runs as the built-in **SYSTEM**
principal at startup, so no password is needed or stored. It listens on
`127.0.0.1:8774` only. The code and policy go under
`C:\Program Files\openclaw-exec`, where only administrators can write. The key
and approvals DB go in `C:\ProgramData\openclaw\exec`, readable only by SYSTEM
and Administrators. Any local process can reach the loopback port; the boundary
is the approval, which needs this node's key. The task installs **dry-run**.

Stage a fresh copy in the Administrator's own temp directory, which the node
account cannot write, and compare the hash with the build host's `SHA256SUMS`:

```powershell
$X = Join-Path $env:TEMP "openclaw-exec-$(Get-Random)"; New-Item -ItemType Directory $X | Out-Null
Copy-Item C:\Users\sysadmin\windows-node.zip $X\
(Get-FileHash "$X\windows-node.zip" -Algorithm SHA256).Hash.ToLower()    # must equal the build-host value
Expand-Archive "$X\windows-node.zip" -DestinationPath "$X\b"
```

Display this node's key on the orchestrator
(`sudo cat /etc/openclaw/exec-keys/oc-windows-11.key`), then paste it at the
hidden prompt:

```powershell
powershell -ExecutionPolicy Bypass -File "$X\b\deploy\install-node-exec-windows.ps1" -NodeUser sysadmin -Source "$X\b\openclaw-v02\node-exec" `
  -NodeExe 'C:\Program Files\nodejs\node.exe'
Remove-Item $X -Recurse -Force
```

Expect `task 'OpenClaw Exec' state Running` and `listening on 127.0.0.1:8774`.
Then, as `sysadmin` (non-elevated), confirm the key is out of reach:
`Get-Content C:\ProgramData\openclaw\exec\approval.key` must fail with
*Access is denied*.

---

## Step 7 — Verify end to end

```bash
# orchestrator
jq 'map_values({hostname, macs, ips, last_seen})' ~/.openclaw/workspace/state/bindings.json
node ~/openclaw-v02/registration/ledger-audit.js          # ledger: OK; one node per enrolled host
node ~/openclaw-v02/registration/enqueue-directive.js \
  --hostname oc-windows-11 --directive "Connectivity test: report host uptime and listening ports."
journalctl -u openclaw-poll -f      # expect "poll <uid> (...) ack=0 slots=1 -> 1 new, 0 in flight, 0 waiting", then ack=1
node ~/openclaw-v02/registration/queue-status.js          # queue, last poll per node, recent expiries
```

Within one poll interval: the node log shows `dispatched directive`, then
`submitted report for …`; the report reaches the spool and the dashboard. On the
next `soc-alert-poll` run, `macs=[…]` lists the enrolled nodes' MACs.

**Executor (dry-run).** Mint `request.json` for the node (Step 4i) and copy it
to the node account's home. As the node account:

```bash
node ~/openclaw-v02/node-exec/exec-client.js --request ~/request.json
# expect: dry-run: DRY-RUN block_ip (executor not live): [["iptables","-I","INPUT","-s","203.0.113.9","-j","DROP"]]
node ~/openclaw-v02/node-exec/exec-client.js --request ~/request.json
# expect: refused: replay ... (exit 6)
```

On Windows, run the same with `node $env:USERPROFILE\openclaw-v02\node-exec\exec-client.js --request request.json`.
Editing any field of `request.json` must give `bad approval` (exit 5). Every
decision is logged in `remediation.db` (`exec_log`) on the node.

---

## Already on an earlier v0.2 bundle

For hosts upgraded from an earlier bundle such as `v0.2-3e5a54e`, nodes that
are already enrolled stay enrolled (their bindings are imported into
`fleet.db` on first start).

**Orchestrator:** Step 1 (including the state backup), Step 2 (re-copy
`server.js`; update the ATT&CK env if mapping is enabled), Step 3, Step 4a
(replace `~/openclaw-v02` and `npm install`), then:

```bash
sudo systemctl restart openclaw-registration openclaw-poll
journalctl -u openclaw-registration -u openclaw-poll -n 15   # look for "imported N binding(s)"
```

then Steps 4g–4i. Steps 4b–4f are unchanged.

**Ubuntu node (enrolled):** Step 5a and Step 5b, then restart the poll client
(`sudo systemctl restart openclaw-poll-client`), then Step 5f. Skip 5c–5e; the
enrollment and poll service are unchanged.

---

## Retire the v0.1 push path

Once a node is enrolled and polling, `soc-alert-poll` no longer pushes to it,
so its inbound `:8771` investigate server is unused. Retire it after you have
seen at least one **SIEM-driven** investigation for that node arrive through
the queue: an inflight entry with `transport: "poll"` whose report reached
the spool.

```bash
# Ubuntu node
sudo systemctl disable --now openclaw-node-mcp
sudo ufw delete allow from <FLEET_SUBNET_CIDR> to any port 8771 proto tcp   # same spec as the v0.1 rule
```

```powershell
# Windows node (admin)
Disable-ScheduledTask -TaskName 'openclaw-node-mcp'; Stop-ScheduledTask -TaskName 'openclaw-node-mcp'
Disable-NetFirewallRule -DisplayName 'OpenClaw node MCP 8771'
```

Keep `~/openclaw-node-mcp/report-client.js` (and its Windows equivalent): the
poll client submits reports through the copy in `openclaw-v02/node-mcp/`, and
the report path to the orchestrator's `:8770` is unchanged. The node's
`mcp.servers` entry on the orchestrator can stay: an enrolled node always wins
over it.

---

## Rollback

```bash
# orchestrator — restore files and the pre-upgrade state dir
B=$(ls -d ~/v01-backup-* | tail -1)
sudo systemctl stop openclaw-registration openclaw-poll
cp "$B/server.js" ~/openclaw-report-sink/server.js
cp "$B/soc-alert-poll.SKILL.md" ~/.openclaw/workspace/skills/soc-alert-poll/SKILL.md
[ -f "$B/orchestrator.AGENTS.md" ] && cp "$B/orchestrator.AGENTS.md" ~/.openclaw/workspace/AGENTS.md
rm -rf ~/.openclaw/workspace/state && cp -a "$B/state" ~/.openclaw/workspace/state
[ -d "$B/openclaw-v02" ] && rm -rf ~/openclaw-v02 && cp -a "$B/openclaw-v02" ~/openclaw-v02
sudo systemctl disable --now openclaw-audit.timer
sudo systemctl restart openclaw-report-sink
# re-enable openclaw-registration / openclaw-poll only if the restored bundle used them

# Ubuntu node
sudo systemctl disable --now openclaw-exec.socket openclaw-exec.service
sudo systemctl disable --now openclaw-poll-client
B=$(ls -d ~/v01-backup-* | tail -1)
cp "$B/AGENTS.md" ~/.openclaw/workspace/AGENTS.md
cp "$B/sys-guard-triage.SKILL.md" ~/.openclaw/workspace/skills/sys-guard-triage/SKILL.md
```

The sudo change is not rolled back automatically. Restoring the v0.1
passwordless rule would also re-grant the agent unattended root, so leave
password-required sudo in place unless a skill you rely on cannot run without
it. Then add a narrowly scoped `NOPASSWD` entry for that one command, rather than
`ALL`.

```powershell
# Windows node (elevated for the first line)
Unregister-ScheduledTask -TaskName 'OpenClaw Exec' -Confirm:$false
Unregister-ScheduledTask -TaskName openclaw-poll-client -Confirm:$false
$ws = "$env:USERPROFILE\.openclaw\workspace"
Copy-Item "$ws\AGENTS.md.v01.bak" "$ws\AGENTS.md" -Force
Copy-Item "$ws\skills\sys-guard-triage\SKILL.md.v01.bak" "$ws\skills\sys-guard-triage\SKILL.md" -Force
```

The v0.1 TLS material, node servers, and push path are never modified, so
nothing else needs restoring. The `mcp-tls-v02` dirs, `~/openclaw-v02`, and
`~/v02-bundle` can be removed at leisure.
