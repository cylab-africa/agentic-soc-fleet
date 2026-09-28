#!/usr/bin/env bash
#
# install-security-node.sh — provision an Agentic SOC Fleet security node on
# Ubuntu 24.04. Follows docs/04-security-node-setup.md. Interactive: prompts for
# every placeholder and lets you choose the LLM provider and model.
#
# apt prerequisites (including the sys-guard-* tooling) install in the
# foreground first; OpenClaw and Volatility 3 / LiME then install in separate
# background processes in parallel.
#
# Run from a checkout of this repository:
#   sudo -v && deploy/install-security-node.sh
#
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/.." && pwd)"
# shellcheck source=deploy/lib/common.sh
. "$HERE/lib/common.sh"

LOGDIR="${TMPDIR:-/tmp}/agentic-soc-install.$$"; mkdir -p "$LOGDIR"

log "Agentic SOC Fleet — security node installer"
require_ubuntu24
require_sudo

# ---------------------------------------------------------------- placeholders
prompt SERVICE_USER     "Service account that runs OpenClaw" "${SUDO_USER:-$USER}"
prompt CLIENT_HOSTNAME  "This node's SIEM host.name (== its MCP server name)" "$(hostname -s)"
prompt CLIENT_IP        "This node's IP address" "$(hostname -I 2>/dev/null | awk '{print $1}')"
prompt ORCHESTRATOR_IP  "Orchestrator IP address (where reports are sent)" ""
prompt FLEET_SUBNET_CIDR "Fleet subnet CIDR (firewall scope)" "10.0.0.0/24"
prompt_or_generate CLIENT_INVOKE_TOKEN "This node's invoke token (register it on the orchestrator)"
prompt_secret REPORT_INGEST_TOKEN "Report-ingest token (the shared secret from the orchestrator)"

INSTALL_MEMORY=no
if confirm "Install the memory-forensics toolchain (LiME + Volatility 3)?"; then INSTALL_MEMORY=yes; fi

select_provider

echo
log "Review"
cat <<EOF
  Service user      : $SERVICE_USER
  Node host / IP    : $CLIENT_HOSTNAME / $CLIENT_IP
  Orchestrator IP   : $ORCHESTRATOR_IP
  Fleet subnet      : $FLEET_SUBNET_CIDR
  Memory forensics  : $INSTALL_MEMORY  (LiME + Volatility 3)
  LLM provider      : $PROVIDER_ID  ($API_TYPE)  model=$MODEL_ID
  Invoke token      : (set; register this on the orchestrator as CLIENT_INVOKE_TOKEN)
EOF
confirm "Proceed with installation?" || die "aborted"

# ------------------------------------------------- foreground: apt prerequisites
# Done first, as a single transaction, so nothing else contends for the dpkg lock.
log "Installing apt prerequisites (sys-guard tooling + build deps)"
PKGS=(curl git jq openssl ufw ca-certificates nodejs npm
      binutils xxd lsof nmap tcpdump auditd debsums
      clamav clamav-freshclam rkhunter chkrootkit file)
[ "$INSTALL_MEMORY" = yes ] && PKGS+=(build-essential "linux-headers-$(uname -r)" python3-venv pipx)
sudo apt-get update -y
sudo apt-get install -y "${PKGS[@]}"
log "Updating ClamAV signatures (freshclam)"
sudo freshclam || warn "freshclam failed (often transient); re-run 'sudo freshclam' later."

# ------------------------------------------------- background: OpenClaw + memory
bg_run "OpenClaw install" "$LOGDIR/openclaw.log" -- bash -c 'curl -fsSL https://openclaw.ai/install.sh | bash'
OC_PID=$BG_PID

MEM_PID=""
if [ "$INSTALL_MEMORY" = yes ]; then
  install_memory_stack() {
    if [ ! -d /opt/lime ]; then sudo git clone https://github.com/504ensicsLabs/LiME.git /opt/lime; fi
    sudo make -C /opt/lime/src                          # lime-$(uname -r).ko
    pipx install volatility3 || pipx upgrade volatility3
    pipx ensurepath || true
    echo "NOTE: generate a per-kernel ISF with dwarf2json for Linux memory analysis (see docs/04)."
  }
  bg_run "LiME + Volatility 3" "$LOGDIR/memory.log" -- bash -c "$(declare -f install_memory_stack); install_memory_stack"
  MEM_PID=$BG_PID
fi

# ------------------------------------------------- foreground: TLS material
# Either issue the node cert here (if this host holds the fleet CA) or install a
# pre-generated bundle produced on the provisioning host.
if [ -f /etc/openclaw/ca/ca.crt ] && [ -f /etc/openclaw/ca/ca.key ]; then
  log "Fleet CA present locally — issuing this node's certificate"
  issue_cert node "$CLIENT_IP" "$CLIENT_HOSTNAME"
  install_tls_material node
else
  warn "No fleet CA on this host. Provide this node's pre-generated material (issued on the provisioning host)."
  prompt NODE_CRT "  Path to node.crt" ""
  prompt NODE_KEY "  Path to node.key" ""
  prompt CA_CRT   "  Path to ca.crt"   ""
  [ -f "$NODE_CRT" ] && [ -f "$NODE_KEY" ] && [ -f "$CA_CRT" ] || die "cert bundle not found"
  sudo mkdir -p /etc/openclaw/mcp-tls
  sudo cp "$NODE_CRT" /etc/openclaw/mcp-tls/node.crt
  sudo cp "$NODE_KEY" /etc/openclaw/mcp-tls/node.key
  sudo cp "$CA_CRT"   /etc/openclaw/mcp-tls/ca.crt
  sudo chown -R "$USER" /etc/openclaw/mcp-tls
  sudo chmod 600 /etc/openclaw/mcp-tls/node.key
  sudo chmod 644 /etc/openclaw/mcp-tls/node.crt /etc/openclaw/mcp-tls/ca.crt
fi

# report-ingest token to a permission-restricted file (read by report-client.js)
log "Storing report-ingest token"
printf '%s' "$REPORT_INGEST_TOKEN" | sudo tee /etc/openclaw/mcp-tls/report-ingest.token >/dev/null
sudo chmod 600 /etc/openclaw/mcp-tls/report-ingest.token
sudo chown "$SERVICE_USER:$SERVICE_USER" /etc/openclaw/mcp-tls/report-ingest.token

# ------------------------------------------------- wait for background jobs
wait_bg "$OC_PID" "OpenClaw install" "$LOGDIR/openclaw.log"
[ -n "$MEM_PID" ] && wait_bg "$MEM_PID" "LiME + Volatility 3" "$LOGDIR/memory.log"
command -v openclaw >/dev/null 2>&1 || export PATH="$HOME/.npm-global/bin:$PATH"
command -v openclaw >/dev/null 2>&1 || die "openclaw not found after install; inspect $LOGDIR/openclaw.log"
OPENCLAW_BIN="$(command -v openclaw)"; NODE_BIN="$(command -v node)"
info "openclaw: $OPENCLAW_BIN | node: $NODE_BIN"

# ------------------------------------------------- model provider + tool profile
configure_model
log "Enabling the full tool profile (forensic collection needs exec access)"
openclaw config set tools.profile "full"
openclaw config set tools.exec.security "full"

# ------------------------------------------------- node MCP project (server + client)
log "Deploying the node MCP server and report client (from transport/node-mcp/)"
ND_DIR="$HOME/openclaw-node-mcp"; mkdir -p "$ND_DIR"
# resolve placeholders as the files are copied
sed "s#<OPENCLAW_BINARY_PATH>#$OPENCLAW_BIN#g" \
  "$REPO_ROOT/transport/node-mcp/node-server.js" > "$ND_DIR/node-server.js"
sed "s#<ORCHESTRATOR_IP>#$ORCHESTRATOR_IP#g" \
  "$REPO_ROOT/transport/node-mcp/report-client.js" > "$ND_DIR/report-client.js"
( cd "$ND_DIR"
  [ -f package.json ] || npm init -y >/dev/null
  npm pkg set type=module >/dev/null
  npm install @modelcontextprotocol/sdk express zod >/dev/null )

log "Installing openclaw-node-mcp.service"
sudo tee /etc/systemd/system/openclaw-node-mcp.service >/dev/null <<EOF
[Unit]
Description=OpenClaw sys-guard node MCP server
After=network.target
[Service]
User=$SERVICE_USER
Environment=CLIENT_INVOKE_TOKEN=$CLIENT_INVOKE_TOKEN
Environment=NODE_ID=$CLIENT_HOSTNAME
ExecStart=$NODE_BIN $ND_DIR/node-server.js
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now openclaw-node-mcp
sleep 1; systemctl is-active --quiet openclaw-node-mcp && info "node MCP server active on :8771" || warn "node MCP not active — check: journalctl -u openclaw-node-mcp -n 30"

# ------------------------------------------------- gateway trusts the fleet CA
log "Wiring NODE_EXTRA_CA_CERTS into the user gateway (parity with orchestrator)"
trust_ca_user_gateway

# ------------------------------------------------- workspace files
log "Deploying security-node workspace files and skills"
WS="$HOME/.openclaw/workspace"; mkdir -p "$WS"
cp "$REPO_ROOT/workspace/security-node/SOUL.md"   "$WS/SOUL.md"
cp "$REPO_ROOT/workspace/security-node/AGENTS.md" "$WS/AGENTS.md"
for d in "$REPO_ROOT"/workspace/security-node/skills/*/; do
  s="$(basename "$d")"; mkdir -p "$WS/skills/$s"; cp "$d/SKILL.md" "$WS/skills/$s/SKILL.md"
done
info "installed skills: $(ls "$REPO_ROOT"/workspace/security-node/skills | tr '\n' ' ')"

# ------------------------------------------------- firewall
log "Firewall: allow $FLEET_SUBNET_CIDR -> tcp/8771 (investigate server)"
sudo ufw allow from "$FLEET_SUBNET_CIDR" to any port 8771 proto tcp || warn "ufw rule not applied (is ufw enabled?)"

# ------------------------------------------------- restart gateway
log "Restarting the OpenClaw gateway"
openclaw gateway restart || warn "gateway restart failed; restart manually."

echo
log "Security node install complete."
cat <<EOF
Register this node on the orchestrator (or re-run its installer's node step) with:
  host.name / server name : $CLIENT_HOSTNAME
  URL                     : https://$CLIENT_IP:8771/mcp
  CLIENT_INVOKE_TOKEN     : $CLIENT_INVOKE_TOKEN

Verify from the orchestrator:  openclaw mcp probe --json   (expect $CLIENT_HOSTNAME + investigate tool)
Memory forensics installed: $INSTALL_MEMORY  ${INSTALL_MEMORY:+(generate a per-kernel ISF before analysis — docs/04)}
Logs from this run: $LOGDIR
EOF
