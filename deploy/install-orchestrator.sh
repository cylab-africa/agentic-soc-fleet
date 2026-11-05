#!/usr/bin/env bash
#
# install-orchestrator.sh — provision the Agentic SOC Fleet orchestrator on
# Ubuntu 24.04. Follows docs/03-orchestrator-setup.md. Interactive: prompts for
# every placeholder from docs/01-introduction.md. Does fleet setup only — it
# does NOT install OpenClaw or configure a model provider; OpenClaw must be
# installed and onboarded first (the script aborts via `openclaw -V` otherwise).
#
# Run from a checkout of this repository:
#   ./deploy/install-orchestrator.sh          # run as the service user (NOT sudo); it calls sudo itself
#
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/.." && pwd)"
# shellcheck source=deploy/lib/common.sh
. "$HERE/lib/common.sh"


log "Agentic SOC Fleet — orchestrator installer"
require_ubuntu24
require_sudo
require_openclaw   # OpenClaw must already be installed and onboarded (model configured)

# ---------------------------------------------------------------- placeholders
prompt SERVICE_USER          "Service account that runs OpenClaw" "${SUDO_USER:-$USER}"
prompt ORCHESTRATOR_HOSTNAME "Orchestrator hostname (cert SAN / SIEM host.name)" "$(hostname -s)"
prompt ORCHESTRATOR_IP       "Orchestrator IP address" "$(hostname -I 2>/dev/null | awk '{print $1}')"
prompt ORGANIZATION          "Organization (embedded in the fleet CA subject)" "CMU-Africa"
prompt FLEET_SUBNET_CIDR     "Fleet subnet CIDR (firewall scope)" "10.0.0.0/24"
prompt ELASTIC_URL           "Elastic base URL (alerts indices)" "https://elastic.example.edu:9200"
prompt_secret ELASTIC_API_KEY "Elastic API key (read-only, alerts indices)"
prompt ALERT_POLL_SCHEDULE   "Alert-poll cron schedule" "0 * * * *"
prompt ALERT_LOOKBACK        "First-run lookback window (before a cursor exists)" "24h"
prompt_or_generate REPORT_INGEST_TOKEN "Report-ingest bearer token (shared with every node)"

echo
log "Review"
cat <<EOF
  Service user      : $SERVICE_USER
  Hostname / IP     : $ORCHESTRATOR_HOSTNAME / $ORCHESTRATOR_IP
  Organization      : $ORGANIZATION
  Fleet subnet      : $FLEET_SUBNET_CIDR
  Elastic URL       : $ELASTIC_URL
  Poll schedule     : $ALERT_POLL_SCHEDULE   (first-run lookback: $ALERT_LOOKBACK)
  Report-ingest tok : (set; keep this to configure each node)
EOF
confirm "Proceed with installation?" || die "aborted"

# ------------------------------------------------- apt prerequisites
log "Installing apt prerequisites"
sudo apt-get update -y
sudo apt-get install -y curl git jq openssl ufw ca-certificates nodejs npm

# ------------------------------------------------- fleet CA + orchestrator cert
if [ ! -f /etc/openclaw/ca/ca.crt ]; then
  warn "No fleet CA found at /etc/openclaw/ca/ca.crt."
  if confirm "Create a NEW fleet CA on this host? (choose No if the CA lives on a separate provisioning host)"; then
    sudo mkdir -p /etc/openclaw/ca && sudo chown "$USER:$USER" /etc/openclaw/ca
    ( cd /etc/openclaw/ca && umask 077
      openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out ca.key
      openssl req -x509 -new -key ca.key -sha256 -days 1825 -out ca.crt \
        -subj "/CN=OpenClaw Fleet CA/O=$ORGANIZATION" )
    warn "Protect /etc/openclaw/ca/ca.key (mode 600, back up offline). Only ca.crt is distributed."
  else
    die "Place the fleet CA (ca.crt + ca.key) in /etc/openclaw/ca on this host, or run the CA/cert step on the provisioning host and re-run with the material staged."
  fi
fi
log "Issuing orchestrator certificate (serverAuth + clientAuth, SAN=$ORCHESTRATOR_IP/$ORCHESTRATOR_HOSTNAME)"
issue_cert orchestrator "$ORCHESTRATOR_IP" "$ORCHESTRATOR_HOSTNAME"
install_tls_material orchestrator

# ------------------------------------------------- report-sink MCP server
log "Deploying the report-sink MCP server (transport/report-sink/server.js)"
RS_DIR="$HOME/openclaw-report-sink"; mkdir -p "$RS_DIR"
cp "$REPO_ROOT/transport/report-sink/server.js" "$RS_DIR/server.js"
( cd "$RS_DIR"
  [ -f package.json ] || npm init -y >/dev/null
  npm pkg set type=module >/dev/null
  npm install @modelcontextprotocol/sdk express zod >/dev/null )
log "Installing openclaw-report-sink.service"
sudo tee /etc/systemd/system/openclaw-report-sink.service >/dev/null <<EOF
[Unit]
Description=OpenClaw report-sink MCP server
After=network.target
[Service]
User=$SERVICE_USER
Environment=REPORT_INGEST_TOKEN=$REPORT_INGEST_TOKEN
Environment=REPORT_SPOOL=/var/lib/openclaw/reports
Environment=NODE_EXTRA_CA_CERTS=/etc/openclaw/mcp-tls/ca.crt
# Optional Kibana report dashboards (off unless both are set) — see docs/10-report-dashboards.md
#Environment=DASHBOARD_ES_URL=<ELASTIC_URL>
#Environment=DASHBOARD_INGEST_APIKEY_FILE=/etc/openclaw/mcp-tls/dashboard-ingest.apikey
#Environment=DASHBOARD_INDEX=agentic-soc-reports
# Optional MITRE ATT&CK mapping of each report before shipping (needs dashboard
# shipping above; a direct, tool-less model call per report) — see docs/10:
#Environment=ATTACK_MAP_ENABLED=1
#Environment=ATTACK_MAP_API_URL=<LITELLM_GATEWAY_URL>/v1/chat/completions
#Environment=ATTACK_MAP_API_KEY_FILE=/etc/openclaw/mcp-tls/attack-map.apikey
#Environment=ATTACK_MAP_MODEL=gpt-6-luna
#Environment=ATTACK_MAP_TIMEOUT_MS=60000
# Override only if the orchestrator workspace is not under this service user's HOME:
#Environment=REPORT_INFLIGHT=$HOME/.openclaw/workspace/state/inflight.json
ExecStart=$NODE_BIN $RS_DIR/server.js
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
sudo mkdir -p /var/lib/openclaw/reports
sudo chown -R "$SERVICE_USER:$SERVICE_USER" /var/lib/openclaw/reports
sudo systemctl daemon-reload
sudo systemctl enable --now openclaw-report-sink
sleep 1; systemctl is-active --quiet openclaw-report-sink && info "report-sink active" || warn "report-sink not active — check: journalctl -u openclaw-report-sink -n 30"

# ------------------------------------------------- gateway trusts the fleet CA
log "Wiring NODE_EXTRA_CA_CERTS into the user gateway (MCP client trust)"
trust_ca_user_gateway

# ------------------------------------------------- SIEM credentials
log "Writing /etc/openclaw/siem/siem.env"
sudo mkdir -p /etc/openclaw/siem
sudo tee /etc/openclaw/siem/siem.env >/dev/null <<EOF
ELASTIC_URL=$ELASTIC_URL
ELASTIC_API_KEY=$ELASTIC_API_KEY
HOST_NODE_OVERRIDES=
IP_NODE_OVERRIDES=
EXPECTED_SCANNER_IPS=
EOF
sudo chown "$SERVICE_USER:$SERVICE_USER" /etc/openclaw/siem/siem.env
sudo chmod 600 /etc/openclaw/siem/siem.env

# ------------------------------------------------- workspace files + poll skill
log "Deploying orchestrator workspace files"
WS="$HOME/.openclaw/workspace"; mkdir -p "$WS/skills/soc-alert-poll" "$WS/state"
cp "$REPO_ROOT/workspace/orchestrator/SOUL.md"   "$WS/SOUL.md"
cp "$REPO_ROOT/workspace/orchestrator/AGENTS.md" "$WS/AGENTS.md"
cp "$REPO_ROOT/workspace/orchestrator/MEMORY.md" "$WS/MEMORY.md"
sed "s/now-<ALERT_LOOKBACK>/now-$ALERT_LOOKBACK/g" \
  "$REPO_ROOT/workspace/orchestrator/skills/soc-alert-poll/SKILL.md" \
  > "$WS/skills/soc-alert-poll/SKILL.md"
info "resolved <ALERT_LOOKBACK> -> now-$ALERT_LOOKBACK in the deployed poll skill."

# ------------------------------------------------- register node(s)
while confirm "Register a security node now? (needs its hostname, IP, and invoke token)"; do
  NODE_HOST=""; NODE_IP=""; NODE_TOKEN=""
  prompt NODE_HOST "  Node SIEM host.name (== its MCP server name)" ""
  prompt NODE_IP   "  Node IP address" ""
  prompt_secret NODE_TOKEN "  That node's CLIENT_INVOKE_TOKEN"
  openclaw config set --batch-json "[{\"path\":\"mcp.servers.$NODE_HOST\",\"value\":{\"url\":\"https://$NODE_IP:8771/mcp\",\"transport\":\"streamable-http\",\"headers\":{\"Authorization\":\"Bearer $NODE_TOKEN\"},\"sslVerify\":true,\"clientCert\":\"/etc/openclaw/mcp-tls/orchestrator.crt\",\"clientKey\":\"/etc/openclaw/mcp-tls/orchestrator.key\",\"toolFilter\":{\"exclude\":[\"remediate\"]}}}]"
  info "registered node '$NODE_HOST'."
done

# ------------------------------------------------- firewall
log "Firewall: allow $FLEET_SUBNET_CIDR -> tcp/8770 (report sink)"
sudo ufw allow from "$FLEET_SUBNET_CIDR" to any port 8770 proto tcp || warn "ufw rule not applied (is ufw enabled?)"

# ------------------------------------------------- schedule the poll
log "Scheduling the SIEM alert poll ($ALERT_POLL_SCHEDULE)"
openclaw cron add --name "SIEM alert poll" --cron "$ALERT_POLL_SCHEDULE" \
  --agent main --session isolated \
  --message "Load the soc-alert-poll skill and run one polling cycle." || \
  warn "cron add failed; add it manually per docs/03-orchestrator-setup.md."

# ------------------------------------------------- restart gateway
log "Restarting the OpenClaw gateway"
restart_user_gateway

echo
log "Orchestrator install complete."
cat <<EOF
Next:
  - Keep the report-ingest token to configure each node.
  - Verify node trust once nodes are up:  openclaw mcp probe --json
  - Test the poll:                        openclaw cron run <JOB_ID>   (see: openclaw cron list)
  - Confirm the cursor advances:          cat ~/.openclaw/workspace/state/alert-cursor.json | jq
EOF
