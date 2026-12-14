# shellcheck shell=bash
# assistant.sh — install or update the SIEM AI Assistant web UI (the
# soc-assistant service). Sourced after common.sh and fleet.sh by install-orchestrator.sh.
#
# Uses: REPO_ROOT, ELASTIC_URL, KIBANA_URL, KIBANA_SPACE, ELASTIC_CA_CERT,
# INVESTIGATOR_DIR, and (optional) ORCHESTRATOR_HOSTNAME / ORCHESTRATOR_IP.
# The web UI must be prebuilt (assistant/web/dist): the bundle from
# make-bundles.sh ships it; the orchestrator needs no npm for it.

ASSISTANT_DIR=/opt/soc-assistant
ASSISTANT_ETC=/etc/agentic-fleet/assistant
RUNS_DIR=/var/lib/agentic-fleet/assistant-runs
SETTINGS_DIR=/var/lib/agentic-fleet/assistant-settings
# Two-factor sign-in: analysts' authenticator secrets, readable only by the
# assistant's account
TOTP_DIR=/var/lib/agentic-fleet/assistant-2fa

# Sign a server certificate with the fleet CA in a temporary directory, so the
# CA directory (root-owned on upgraded hosts) is never written to.
assistant_issue_cert() {
  local host="$1" ip="$2" w
  w="$(mktemp -d)"
  cat > "$w/ext" <<EOF
basicConstraints = CA:FALSE
keyUsage         = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName   = DNS:$host,IP:$ip
EOF
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$w/key" 2>/dev/null
  openssl req -new -key "$w/key" -out "$w/csr" -subj "/CN=$host"
  sudo openssl x509 -req -in "$w/csr" -CA /etc/agentic-fleet/ca/ca.crt -CAkey /etc/agentic-fleet/ca/ca.key \
    -CAserial "$w/serial" -CAcreateserial -out "$w/crt" -days 825 -sha256 -extfile "$w/ext" 2>/dev/null
  sudo install -m 644 -o "$USER" -g "$USER" "$w/crt" "$ASSISTANT_ETC/assistant.crt"
  sudo install -m 600 -o "$USER" -g "$USER" "$w/key" "$ASSISTANT_ETC/assistant.key"
  sudo rm -rf "$w"
}

# Run analysis: the assistant drops a request file; siem-ai-run.path starts
# siem-ai-run.service, which runs the investigator's scripts as the
# investigator's own account (the owner of INVESTIGATOR_DIR) with the
# interpreter its cron job uses. The assistant never runs them itself.
assistant_run_service() {
  local grp run_user run_py
  grp="$(id -gn)"
  sudo install -d -m 2770 -o "$USER" -g "$grp" "$RUNS_DIR" "$RUNS_DIR/requests"
  if ! investigator_installed; then
    info "Run analysis: not set up (no SIEM AI investigator in $INVESTIGATOR_DIR); the page says so."
    sudo rm -f /etc/systemd/system/siem-ai-run.path /etc/systemd/system/siem-ai-run.service
    return 0
  fi
  run_user="$(stat -c %U "$INVESTIGATOR_DIR")"
  run_py="$(sudo crontab -u "$run_user" -l 2>/dev/null | grep -F "$INVESTIGATOR_DIR/correlate.py" | head -n1 | awk '{print $6}' || true)"
  [ -x "${run_py:-}" ] || run_py=/usr/bin/python3
  sudo tee /etc/systemd/system/siem-ai-run.service >/dev/null <<EOF
[Unit]
Description=SIEM AI investigator run requested in the SIEM AI Assistant
[Service]
Type=oneshot
User=$run_user
# The run directory belongs to the assistant's group; output stays group-readable
SupplementaryGroups=$grp
UMask=0007
WorkingDirectory=$INVESTIGATOR_DIR
Environment=PIPELINE_RUNS_DIR=$RUNS_DIR
Environment=INVESTIGATOR_DIR=$INVESTIGATOR_DIR
Environment=RUN_PYTHON=$run_py
ExecStart=/usr/bin/python3 $ASSISTANT_DIR/backend/pipeline_runner.py
TimeoutStartSec=infinity
NoNewPrivileges=yes
EOF
  sudo tee /etc/systemd/system/siem-ai-run.path >/dev/null <<EOF
[Unit]
Description=Start SIEM AI investigator runs requested in the SIEM AI Assistant
[Path]
DirectoryNotEmpty=$RUNS_DIR/requests
Unit=siem-ai-run.service
[Install]
WantedBy=paths.target
EOF
  info "Run analysis: runs execute as $run_user with $run_py (siem-ai-run.service)"
}

# Settings tab: the assistant drops a request file; siem-ai-settings.path
# starts siem-ai-settings.service, which reads or changes the investigator's
# .env as the investigator's own account (the owner of INVESTIGATOR_DIR). The
# assistant never opens the file; API keys never leave that service.
assistant_settings_service() {
  local grp run_user
  grp="$(id -gn)"
  sudo install -d -m 2770 -o "$USER" -g "$grp" "$SETTINGS_DIR" "$SETTINGS_DIR/requests"
  if ! investigator_installed; then
    info "Settings: not set up (no SIEM AI investigator in $INVESTIGATOR_DIR); the page says so."
    sudo rm -f /etc/systemd/system/siem-ai-settings.path /etc/systemd/system/siem-ai-settings.service
    return 0
  fi
  run_user="$(stat -c %U "$INVESTIGATOR_DIR")"
  sudo tee /etc/systemd/system/siem-ai-settings.service >/dev/null <<EOF
[Unit]
Description=Read or change the SIEM AI investigator's settings for the SIEM AI Assistant
[Service]
Type=oneshot
User=$run_user
SupplementaryGroups=$grp
UMask=0007
Environment=SETTINGS_DIR=$SETTINGS_DIR
Environment=ENV_FILE=$INVESTIGATOR_DIR/.env
Environment=SETTINGS_SCHEMA=$ASSISTANT_DIR/backend/settings_schema.json
ExecStart=/usr/bin/python3 $ASSISTANT_DIR/backend/settings_agent.py
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$INVESTIGATOR_DIR $SETTINGS_DIR
PrivateTmp=yes
EOF
  sudo tee /etc/systemd/system/siem-ai-settings.path >/dev/null <<EOF
[Unit]
Description=Handle SIEM AI investigator settings requests from the SIEM AI Assistant
[Path]
DirectoryNotEmpty=$SETTINGS_DIR/requests
Unit=siem-ai-settings.service
[Install]
WantedBy=paths.target
EOF
  info "Settings: changes are applied as $run_user to $INVESTIGATOR_DIR/.env (siem-ai-settings.service)"
}

# Chat: a root-owned copy of the investigator's library (no .env, so no
# credential but the analyst's), and chat.env with the investigator's model
# settings and the assistant's Elastic settings. The analyst's session key is
# handed to each chat worker on its stdin, never written.
assistant_chat() {
  local lib="$ASSISTANT_DIR/investigator" envf="$ASSISTANT_ETC/chat.env" k v llm_ca
  if ! investigator_installed; then
    info "Chat: not set up (no SIEM AI investigator in $INVESTIGATOR_DIR for the model settings)."
    sudo rm -f "$envf"; return 0
  fi
  # Checked as Chat runs it (python3 -I): isolated mode ignores modules that
  # pip installed for one account (~/.local), which the investigator may use
  if ! /usr/bin/python3 -I -c 'import requests, dotenv' 2>/dev/null; then
    info "Chat: installing the Python modules the investigator's library needs (python3-requests, python3-dotenv)"
    sudo apt-get install -y python3-requests python3-dotenv >/dev/null || true
    /usr/bin/python3 -I -c 'import requests, dotenv' 2>/dev/null \
      || warn "Chat: python3-requests or python3-dotenv could not be installed system-wide, so Chat
    cannot load the investigator's library. python3-dotenv is in Ubuntu's universe repository:
      sudo add-apt-repository universe && sudo apt-get install -y python3-requests python3-dotenv"
  fi
  sudo install -d -o root -g root -m 755 "$lib"
  local m
  for m in siem_common note_scope note_suggest work_queue investigate; do
    sudo install -o root -g root -m 644 "$REPO_ROOT/siem-investigator/$m.py" "$lib/"
  done
  sudo install -m 600 -o "$USER" -g "$USER" /dev/null "$envf"
  {
    echo "# SIEM AI Assistant chat settings, read by chat_worker.py through the investigator's"
    echo "# library. Model settings are copied from $INVESTIGATOR_DIR/.env by the installer."
    echo "ELASTIC_URL=$ELASTIC_URL"
    echo "KIBANA_URL=$KIBANA_URL"
    [ -n "$KIBANA_SPACE" ] && echo "KIBANA_SPACE=$KIBANA_SPACE"
    if [ "${ELASTIC_TLS_INSECURE:-0}" = 1 ]; then
      echo "ES_VERIFY_TLS=false"; echo "KIBANA_VERIFY_TLS=false"
    elif [ -n "$ELASTIC_CA_CERT" ]; then
      echo "ES_CA_CERT=$ELASTIC_CA_CERT"
    fi
    for k in LLM_BACKEND LLM_URL LLM_MODEL LLM_API_KEY LLM_MAX_TOKENS LLM_TIMEOUT LLM_VERIFY_TLS \
             OLLAMA_NUM_CTX FLEET_HOST_CONTEXT INVESTIGATION_LOOKBACK_DAYS TOOL_MAX_ROWS \
             INTEGRATION_IGNORE_RULES ES_TIMEOUT; do
      v="$(investigator_env "$k")"
      [ -n "$v" ] && echo "$k=$v"
    done
    llm_ca="$(investigator_env LLM_CA_CERT)"
    if [ -n "$llm_ca" ] && sudo test -r "$llm_ca"; then
      sudo install -m 644 "$llm_ca" "$ASSISTANT_ETC/llm-ca.crt"
      echo "LLM_CA_CERT=$ASSISTANT_ETC/llm-ca.crt"
    fi
  } | sudo tee "$envf" >/dev/null
  # The settings service's copy of the model settings outranks chat.env; drop
  # it, so a model changed by this run is used until the service writes a new
  # copy (assistant_settings_refresh, at the end of the install)
  sudo rm -f "$SETTINGS_DIR/chat-model.env"
  info "Chat: model $(investigator_env LLM_MODEL) via $(investigator_env LLM_BACKEND), as configured for the investigator"
}

# Ask the settings service for a fresh snapshot (settings, notes, Chat's model
# settings), as the Settings page does when it opens.
assistant_settings_refresh() {
  [ -f /etc/systemd/system/siem-ai-settings.path ] || return 0
  local id; id="$(date -u +%Y%m%dT%H%M%SZ)-$(openssl rand -hex 4)"
  printf '{"id": "%s", "kind": "export"}\n' "$id" > "$SETTINGS_DIR/requests/.$id.tmp" \
    && mv "$SETTINGS_DIR/requests/.$id.tmp" "$SETTINGS_DIR/requests/$id.json" \
    || warn "Settings: could not request a settings snapshot; the Settings page requests one when opened."
}

# assistant_env_get KEY -> value in the existing assistant.env (empty if none)
assistant_env_get() {
  sudo test -f "$ASSISTANT_ETC/assistant.env" || return 0
  sudo sed -n "s/^$1=//p" "$ASSISTANT_ETC/assistant.env" | tail -n1
}

# Sets ASSISTANT_PORT and ANALYST_SUBNET: the installed values (installs before
# ANALYST_SUBNET was stored in assistant.env: the firewall rule for the port), else
# the default port, and a question for the subnet. Called with the other questions
# at the start of a run; assistant_install calls it again, which asks nothing new.
assistant_ask() {
  [ "${ASSISTANT_ASKED:-0}" = 1 ] && return 0
  ASSISTANT_ASKED=1
  ASSISTANT_OLD_PORT="$(assistant_env_get ASSISTANT_PORT)"
  ASSISTANT_OLD_SUBNET="$(assistant_env_get ANALYST_SUBNET)"
  if [ -z "$ASSISTANT_OLD_SUBNET" ] && [ -n "$ASSISTANT_OLD_PORT" ] && command -v ufw >/dev/null 2>&1; then
    ASSISTANT_OLD_SUBNET="$(sudo ufw status 2>/dev/null | awk -v p="$ASSISTANT_OLD_PORT/tcp" '$1 == p && $2 == "ALLOW" {print $3; exit}')"
    if [ "$ASSISTANT_OLD_SUBNET" = "Anywhere" ]; then ASSISTANT_OLD_SUBNET=""; fi
  fi
  ASSISTANT_PORT="${ASSISTANT_PORT:-}"; ANALYST_SUBNET="${ANALYST_SUBNET:-}"
  prompt_default ASSISTANT_PORT "SIEM AI Assistant HTTPS port" "${ASSISTANT_OLD_PORT:-8443}"
  local def_subnet="${FLEET_SUBNET_CIDR:-10.0.0.0/24}"; def_subnet="${def_subnet%%,*}"   # the first fleet network
  if [ -n "$ASSISTANT_OLD_SUBNET" ]; then
    prompt_default ANALYST_SUBNET "Analyst subnet allowed to reach it (CIDR)" "$ASSISTANT_OLD_SUBNET"
  else
    prompt ANALYST_SUBNET "Analyst subnet allowed to reach the SIEM AI Assistant (CIDR)" "$def_subnet"
  fi
}

assistant_install() {
  local src="$REPO_ROOT/assistant" dist="$REPO_ROOT/assistant/web/dist"
  [ -f "$dist/index.html" ] || { warn "The SIEM AI Assistant web UI is not built ($dist). Use the bundle from
    deploy/make-bundles.sh, or run 'npm ci && npm run build' in assistant/web. Skipping the assistant."; return 0; }
  command -v python3 >/dev/null 2>&1 || { warn "python3 not found; skipping the SIEM AI Assistant."; return 0; }
  python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' \
    || { warn "Python 3.9 or later is required; skipping the SIEM AI Assistant."; return 0; }

  log "SIEM AI Assistant web UI"
  local host ip port subnet
  host="${ORCHESTRATOR_HOSTNAME:-$(hostname -s)}"
  ip="${ORCHESTRATOR_IP:-$(hostname -I 2>/dev/null | awk '{print $1}')}"
  assistant_ask
  local old_port="$ASSISTANT_OLD_PORT" old_subnet="$ASSISTANT_OLD_SUBNET"
  port="$ASSISTANT_PORT"
  subnet="$ANALYST_SUBNET"

  # Code: root-owned, so the service account cannot change what it runs
  sudo install -d -o root -g root -m 755 "$ASSISTANT_DIR" "$ASSISTANT_DIR/backend" "$ASSISTANT_DIR/web"
  sudo install -o root -g root -m 644 "$src/backend/soc_assistant.py" "$src/backend/pipeline_runner.py" \
    "$src/backend/chat_worker.py" "$src/backend/settings_agent.py" "$src/backend/settings_schema.json" \
    "$src/backend/totp.py" "$src/backend/qr.py" \
    "$REPO_ROOT/siem-investigator/note_scope.py" "$ASSISTANT_DIR/backend/"
  if [ -f "$REPO_ROOT/VERSION" ]; then sudo install -o root -g root -m 644 "$REPO_ROOT/VERSION" "$ASSISTANT_DIR/VERSION"
  else sudo rm -f "$ASSISTANT_DIR/VERSION"; fi
  # Node installer packages from this bundle, downloadable from the AI Fleet
  # tab (root-owned; the assistant only reads them)
  if [ -d "$REPO_ROOT/node-packages" ]; then
    sudo rm -rf "$ASSISTANT_DIR/downloads.new" && sudo cp -r "$REPO_ROOT/node-packages" "$ASSISTANT_DIR/downloads.new"
    sudo chown -R root:root "$ASSISTANT_DIR/downloads.new" && sudo chmod -R a+rX,go-w "$ASSISTANT_DIR/downloads.new"
    sudo rm -rf "$ASSISTANT_DIR/downloads" && sudo mv "$ASSISTANT_DIR/downloads.new" "$ASSISTANT_DIR/downloads"
    info "Node packages for download from the AI Fleet tab: $(ls "$ASSISTANT_DIR/downloads" | grep -E '\.(tgz|zip)$' | tr '\n' ' ')"
  else
    info "No node packages in this bundle (a repository copy): the AI Fleet tab offers none for download"
  fi
  sudo rm -rf "$ASSISTANT_DIR/web.new" && sudo cp -r "$dist" "$ASSISTANT_DIR/web.new"
  sudo chown -R root:root "$ASSISTANT_DIR/web.new" && sudo chmod -R a+rX,go-w "$ASSISTANT_DIR/web.new"
  sudo rm -rf "$ASSISTANT_DIR/web" && sudo mv "$ASSISTANT_DIR/web.new" "$ASSISTANT_DIR/web"
  sudo install -d -m 750 -o "$USER" -g "$USER" "$ASSISTANT_ETC"

  # TLS certificate: from the fleet CA when this host holds it, else self-signed (test)
  if sudo test -s "$ASSISTANT_ETC/assistant.crt" && \
     { [ "${ASSISTANT_KEEP_CREDENTIALS:-0}" = 1 ] || ! confirm_default n "A SIEM AI Assistant certificate exists. Issue a new one? (No keeps it)"; }; then
    info "keeping $ASSISTANT_ETC/assistant.crt"
  elif sudo test -r /etc/agentic-fleet/ca/ca.key; then
    assistant_issue_cert "$host" "$ip"
    info "certificate issued by the fleet CA (analysts import /etc/agentic-fleet/ca/ca.crt once)"
  else
    sudo openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=$host" \
      -addext "subjectAltName=DNS:$host,IP:$ip" -addext "extendedKeyUsage=serverAuth" \
      -keyout "$ASSISTANT_ETC/assistant.key" -out "$ASSISTANT_ETC/assistant.crt" 2>/dev/null
    sudo chown "$USER:$USER" "$ASSISTANT_ETC/assistant.key" "$ASSISTANT_ETC/assistant.crt"
    sudo chmod 600 "$ASSISTANT_ETC/assistant.key"
    warn "No fleet CA on this host: the SIEM AI Assistant uses a SELF-SIGNED certificate (test environments only)."
  fi

  # The backend's own key: grant_api_key only
  if sudo test -s "$ASSISTANT_ETC/grant.apikey" && \
     { [ "${ASSISTANT_KEEP_CREDENTIALS:-0}" = 1 ] || ! confirm_default n "The SIEM AI Assistant's grant key exists. Create a new one? (No keeps it)"; }; then
    info "keeping $ASSISTANT_ETC/grant.apikey"
  else
    log "Creating Elastic role soc_assistant_grant (grant_api_key only), user svc-soc-assistant and its key"
    fleet_superuser
    local json key
    json="$(jq -n --arg es "$ELASTIC_URL" --arg ca "$ELASTIC_CA_CERT" --arg u "$ES_SU" --arg p "$ES_SU_PW" \
      --arg ins "${ELASTIC_TLS_INSECURE:-0}" \
      '{elastic_url:$es, ca:(if $ca == "" then null else $ca end), insecure:($ins == "1"), username:$u, password:$p}')"
    key="$(printf '%s' "$json" | python3 "$src/backend/elastic_setup.py")" \
      || { unset json; warn "SIEM AI Assistant Elastic setup failed (see above); the assistant is not started."; return 0; }
    unset json
    sudo install -m 600 -o "$USER" -g "$USER" /dev/null "$ASSISTANT_ETC/grant.apikey"
    printf '%s' "$key" | sudo tee "$ASSISTANT_ETC/grant.apikey" >/dev/null
    unset key
  fi

  # Values an operator may have tuned in an existing assistant.env are kept
  kv() { local v; v="$(assistant_env_get "$1")"; printf '%s' "${v:-$2}"; }
  local bind req idle maxh runp admp cconc csteps ccalls ctime
  bind="$(kv ASSISTANT_BIND 0.0.0.0)"
  req="$(kv ASSISTANT_REQUIRED_PRIVILEGES '.alerts-security.alerts-*:read')"
  idle="$(kv ASSISTANT_SESSION_IDLE_MIN 30)"; maxh="$(kv ASSISTANT_SESSION_MAX_HOURS 8)"
  runp="$(kv ASSISTANT_RUN_PRIVILEGES '.alerts-security.alerts-*:write')"
  admp="$(kv ASSISTANT_SETTINGS_ADMIN_CLUSTER_PRIVILEGES all)"
  cconc="$(kv CHAT_MAX_CONCURRENT 2)"; csteps="$(kv CHAT_MAX_STEPS 6)"
  ccalls="$(kv CHAT_MAX_TOOL_CALLS 15)"; ctime="$(kv CHAT_TIMEOUT_MIN 10)"
  sudo install -m 600 -o "$USER" -g "$USER" /dev/null "$ASSISTANT_ETC/assistant.env.new"
  sudo tee "$ASSISTANT_ETC/assistant.env.new" >/dev/null <<EOF
# SIEM AI Assistant settings (assistant/backend/soc_assistant.py). Restart after a change:
#   sudo systemctl restart soc-assistant
ASSISTANT_BIND=$bind
ASSISTANT_PORT=$port
# Subnet allowed through the firewall to the port (used by the installer)
ANALYST_SUBNET=$subnet
ASSISTANT_TLS_CERT=$ASSISTANT_ETC/assistant.crt
ASSISTANT_TLS_KEY=$ASSISTANT_ETC/assistant.key
ASSISTANT_STATIC_DIR=$ASSISTANT_DIR/web
ELASTIC_URL=$ELASTIC_URL
KIBANA_URL=$KIBANA_URL
KIBANA_SPACE=$KIBANA_SPACE
ELASTIC_CA_CERT=$ELASTIC_CA_CERT
# 1 = do not verify Elastic/Kibana certificates (test environments only)
ELASTIC_TLS_INSECURE=${ELASTIC_TLS_INSECURE:-0}
ASSISTANT_GRANT_KEY_FILE=$ASSISTANT_ETC/grant.apikey
ASSISTANT_REQUIRED_PRIVILEGES=$req
ASSISTANT_SESSION_IDLE_MIN=$idle
ASSISTANT_SESSION_MAX_HOURS=$maxh
INVESTIGATOR_DIR=$INVESTIGATOR_DIR
# Run analysis: where run requests and their output go, and the index
# privileges an analyst needs to start a run (a run closes alerts)
PIPELINE_RUNS_DIR=$RUNS_DIR
ASSISTANT_RUN_PRIVILEGES=$runp
# Settings tab: the settings service applies changes to the investigator's
# .env; analysts with these Elastic cluster privileges may change settings
SETTINGS_DIR=$SETTINGS_DIR
ASSISTANT_SETTINGS_ADMIN_CLUSTER_PRIVILEGES=$admp
# Directives to fleet nodes (orchestrators with the fleet; ignored otherwise)
FLEET_NODE_BIN=${NODE_BIN:-$(command -v node || echo /usr/bin/node)}
OPERATOR_DIRECTIVE_TOOL=$HOME/agentic-fleet/registration/operator-directive.js
# Chat: the investigator's read-only tools, run with each analyst's own key
CHAT_PYTHON=/usr/bin/python3
CHAT_LIB_DIR=$ASSISTANT_DIR/investigator
CHAT_ENV_FILE=$ASSISTANT_ETC/chat.env
CHAT_MAX_CONCURRENT=$cconc
CHAT_MAX_STEPS=$csteps
CHAT_MAX_TOOL_CALLS=$ccalls
CHAT_TIMEOUT_MIN=$ctime
STATE_DB=/var/lib/agentic-fleet/state/fleet.db
CASE_TASKS=/var/lib/agentic-fleet/state/case-tasks.json
REPORT_SPOOL=/var/lib/agentic-fleet/reports
# Remediate (orchestrators with the fleet): requests for the root minting
# service; analysts need agentic-fleet:remediate (role agentic-fleet-remediator)
REMEDIATION_DIR=/var/lib/agentic-fleet/remediation
# Two-factor sign-in (authenticator app codes): on by default; administrators
# turn it off or on in the Settings tab, which keeps the choice in this file
ASSISTANT_TOTP_FILE=$TOTP_DIR/totp.json
EOF
  sudo mv "$ASSISTANT_ETC/assistant.env.new" "$ASSISTANT_ETC/assistant.env"

  # The assistant reads the investigator's memory as this account, through the
  # directory's group (the directory is 750; .env stays 600, so the group gives
  # no access to the investigator's keys)
  if investigator_installed && sudo test -f "$INVESTIGATOR_DIR/MEMORY.md" \
     && ! sudo -u "$USER" test -r "$INVESTIGATOR_DIR/MEMORY.md" 2>/dev/null; then
    local mgrp; mgrp="$(stat -c %G "$INVESTIGATOR_DIR")"
    if confirm_default y "The assistant's account ($USER) cannot read the investigator's memory, so the Memory page would be empty. Add $USER to the group $mgrp for read access?"; then
      sudo usermod -aG "$mgrp" "$USER" && info "$USER added to $mgrp (takes effect when soc-assistant starts below)"
    else
      warn "The Memory page stays empty until $USER can read $INVESTIGATOR_DIR/MEMORY.md (sudo usermod -aG $mgrp $USER, then restart soc-assistant)."
    fi
  fi

  # ProtectSystem=strict makes the file system read-only; the state directory
  # stays writable only because SQLite needs its -shm file to read a WAL database.
  [ -d /var/lib/agentic-fleet/state ] || sudo install -d -m 750 -o "$USER" -g "$USER" /var/lib/agentic-fleet/state
  sudo install -d -m 700 -o "$USER" -g "$USER" "$TOTP_DIR"
  sudo test ! -e "$TOTP_DIR/totp.json" || sudo chmod 600 "$TOTP_DIR/totp.json"
  assistant_run_service
  assistant_settings_service
  assistant_chat
  sudo tee /etc/systemd/system/soc-assistant.service >/dev/null <<EOF
[Unit]
Description=SIEM AI Assistant web UI
After=network-online.target
Wants=network-online.target
[Service]
User=$USER
Environment=HOME=$HOME
EnvironmentFile=$ASSISTANT_ETC/assistant.env
ExecStart=$(command -v python3) $ASSISTANT_DIR/backend/soc_assistant.py
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
# The enrollment secret: administrators can show and replace it (AI Fleet tab)
ReadWritePaths=/var/lib/agentic-fleet/state $RUNS_DIR $SETTINGS_DIR $TOTP_DIR -/var/lib/agentic-fleet/remediation -/etc/agentic-fleet/enrollment.secret
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
[Install]
WantedBy=multi-user.target
EOF
  sudo systemctl daemon-reload
  local pu
  for pu in siem-ai-run siem-ai-settings; do
    if [ -f "/etc/systemd/system/$pu.path" ]; then
      sudo systemctl enable --now "$pu.path" >/dev/null || warn "$pu.path did not start: journalctl -u $pu.path"
    fi
  done
  sudo systemctl enable soc-assistant >/dev/null
  sudo systemctl restart soc-assistant
  assistant_settings_refresh
  sudo ufw allow from "$subnet" to any port "$port" proto tcp >/dev/null || warn "ufw rule not applied (is ufw installed?)"
  # ufw saves rules while it is off, so the line above succeeds without enforcing anything
  sudo ufw status 2>/dev/null | head -n1 | grep -q 'Status: active' \
    || warn "ufw is not active: the rule limiting tcp $port to $subnet is saved but NOT enforced (sudo ufw enable, after allowing SSH)."
  # A changed port or subnet: remove the rule for the previous values
  if [ -n "$old_subnet" ] && [ -n "$old_port" ] && { [ "$old_subnet" != "$subnet" ] || [ "$old_port" != "$port" ]; }; then
    if sudo ufw delete allow from "$old_subnet" to any port "$old_port" proto tcp >/dev/null 2>&1; then
      info "removed the firewall rule for the previous subnet/port ($old_subnet, $old_port)"
    fi
  fi
  sleep 2
  if systemctl is-active --quiet soc-assistant; then
    info "SIEM AI Assistant running: https://$ip:$port/  (sign in with an Elastic account)"
  else
    warn "soc-assistant is not active — check: journalctl -u soc-assistant -n 30"
  fi
}

# Remove the SIEM AI Assistant: its services, firewall rule, files and, if the
# operator agrees, its Elastic user, role and key. The investigator, the fleet
# and the analyst notes in the investigator's directory (which triage and
# investigation still read) are left as they are.
assistant_remove() {
  local port subnet es ca ins u
  log "Removing the SIEM AI Assistant"
  port="$(assistant_env_get ASSISTANT_PORT)"; subnet="$(assistant_env_get ANALYST_SUBNET)"
  es="$(assistant_env_get ELASTIC_URL)"; ca="$(assistant_env_get ELASTIC_CA_CERT)"
  ins="$(assistant_env_get ELASTIC_TLS_INSECURE)"
  for u in soc-assistant.service siem-ai-run.path siem-ai-settings.path; do
    sudo systemctl disable --now "$u" >/dev/null 2>&1 || true
  done
  sudo rm -f /etc/systemd/system/soc-assistant.service \
    /etc/systemd/system/siem-ai-run.path /etc/systemd/system/siem-ai-run.service \
    /etc/systemd/system/siem-ai-settings.path /etc/systemd/system/siem-ai-settings.service
  sudo systemctl daemon-reload
  info "services stopped and removed"
  if [ -n "$port" ] && [ -n "$subnet" ] && command -v ufw >/dev/null 2>&1; then
    if sudo ufw delete allow from "$subnet" to any port "$port" proto tcp >/dev/null 2>&1; then
      info "firewall rule removed ($subnet -> tcp/$port)"
    fi
  fi
  if [ -n "$es" ] && confirm_yes "Delete the assistant's Elastic user svc-soc-assistant, its role soc_assistant_grant and its key (needs an Elastic superuser)?"; then
    fleet_superuser
    local json
    json="$(jq -n --arg es "$es" --arg ca "$ca" --arg u "$ES_SU" --arg p "$ES_SU_PW" --arg ins "${ins:-0}" \
      '{elastic_url:$es, ca:(if $ca == "" then null else $ca end), insecure:($ins == "1"), username:$u, password:$p, remove:true}')"
    printf '%s' "$json" | python3 "$REPO_ROOT/assistant/backend/elastic_setup.py" \
      || warn "The Elastic user and role were not removed (see above). Delete them in Kibana: Stack Management > Users and Roles."
    unset json
  else
    info "Elastic user svc-soc-assistant and role soc_assistant_grant kept"
  fi
  sudo rm -rf "$ASSISTANT_DIR" "$ASSISTANT_ETC" "$RUNS_DIR" "$SETTINGS_DIR"
  info "removed $ASSISTANT_DIR, $ASSISTANT_ETC, $RUNS_DIR and $SETTINGS_DIR"
  if investigator_installed; then
    local nf; nf="$(investigator_env STANDING_NOTES_FILE)"
    info "The investigator keeps the analyst notes (${nf:-$INVESTIGATOR_DIR/.standing_notes.json}); triage and investigation still read them."
  fi
}
