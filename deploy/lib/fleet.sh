# shellcheck shell=bash
# fleet.sh — orchestrator steps used by install-orchestrator.sh (fresh
# install, or a re-run that upgrades a v0.2-da3f643 or later install).
# Sourced after common.sh; not meant to be executed directly.
#
# Callers set: REPO_ROOT. Functions set and use the globals documented at
# each function. Every step is idempotent, so a re-run converges.

FLEET_KEY_FILE=/etc/agentic-fleet/siem/fleet-kibana.apikey
INVESTIGATOR_DIR="${INVESTIGATOR_DIR:-/opt/siem_ai_investigator}"

# Sets NODE_BIN; dies unless a Node.js >= 22.5 is on PATH (node:sqlite).
fleet_require_node() {
  command -v node >/dev/null 2>&1 || die "Node.js not found. Install a system-wide Node.js >= 22.5 first (the queue uses the built-in node:sqlite)."
  NODE_BIN="$(command -v node)"
  node -e 'const [a,b]=process.versions.node.split(".").map(Number); process.exit(a>22||(a===22&&b>=5)?0:1)' \
    || die "Node.js $(node -v) is too old; v22.5 or later is required (node:sqlite)."
  command -v npm >/dev/null 2>&1 || die "npm not found (it ships with Node.js)."
}

# Sets SERVICE_USER, STATE_DIR, V02_DIR, RS_DIR, T (transport source dir).
fleet_paths() {
  SERVICE_USER="$USER"
  STATE_DIR="/var/lib/agentic-fleet/state"
  V02_DIR="$HOME/agentic-fleet"
  RS_DIR="$HOME/agentic-fleet-report-sink"
  T="$REPO_ROOT/transport"
}

# ------------------------------------------------------------ earlier fleet names
# A fleet installed before the rename ran as openclaw-* units with its files
# under /etc/openclaw and friends. There is no upgrade from it: it is removed
# and the fleet installed fresh, and its nodes enroll again with the new CA.
# `openclaw uninstall` removes OpenClaw, not these units.
OLD_FLEET_UNITS=(openclaw-report-sink.service openclaw-registration.service openclaw-poll.service
                 openclaw-case-dispatch.timer openclaw-case-dispatch.service
                 openclaw-audit.timer openclaw-audit.service)

old_fleet_dirs() {
  printf '%s\n' /etc/openclaw /var/lib/openclaw /opt/openclaw-mint "$HOME/openclaw-v02" "$HOME/openclaw-report-sink"
}

old_fleet_found() {
  local u d
  for u in "${OLD_FLEET_UNITS[@]}"; do [ -e "/etc/systemd/system/$u" ] && return 0; done
  while IFS= read -r d; do [ -e "$d" ] && return 0; done < <(old_fleet_dirs)
  return 1
}

# Stops, disables and deletes the old units (and their drop-ins); moves the old
# directories aside to <dir>.removed-<time>, so the old CA and secrets stay
# recoverable until the operator deletes them.
fleet_remove_old_install() {
  old_fleet_found || return 0
  local u d stamp moved=()
  warn "This host has a fleet installed under its earlier OpenClaw names. It is not upgraded: it is
    removed, and this run installs the fleet fresh. Nodes enrolled with it must enroll again."
  for u in "${OLD_FLEET_UNITS[@]}"; do
    [ -e "/etc/systemd/system/$u" ] && printf '    unit  %-32s %s, %s\n' "$u" \
      "$(systemctl is-enabled "$u" 2>/dev/null || true)" "$(systemctl is-active "$u" 2>/dev/null || true)"
  done
  while IFS= read -r d; do [ -e "$d" ] && printf '    dir   %s\n' "$d"; done < <(old_fleet_dirs)
  confirm "Remove the earlier installation (units deleted, directories moved aside to *.removed-<time>)?" \
    || die "The earlier installation must be removed first (its services hold the fleet's ports). Aborted."
  for u in "${OLD_FLEET_UNITS[@]}"; do
    [ -e "/etc/systemd/system/$u" ] || continue
    sudo systemctl disable --now "$u" >/dev/null 2>&1 || true
    sudo rm -f "/etc/systemd/system/$u"
    sudo rm -rf "/etc/systemd/system/$u.d"
  done
  sudo systemctl daemon-reload
  sudo systemctl reset-failed >/dev/null 2>&1 || true
  stamp="$(date +%Y%m%d-%H%M%S)"
  while IFS= read -r d; do
    [ -e "$d" ] || continue
    sudo mv "$d" "$d.removed-$stamp"; moved+=("$d.removed-$stamp")
  done < <(old_fleet_dirs)
  info "earlier installation removed. Moved aside (delete when no longer needed; the old CA key is in"
  info "/etc/openclaw.removed-$stamp/ca):"
  for d in "${moved[@]}"; do info "  $d"; done
}

# ------------------------------------------------------------ SIEM AI investigator
# investigator_env KEY -> value from the investigator's .env (empty if absent)
investigator_env() {
  sudo test -f "$INVESTIGATOR_DIR/.env" || return 0
  sudo sed -n "s/^$1=//p" "$INVESTIGATOR_DIR/.env" | tail -n1 | sed 's/^["'\'']//; s/["'\'']$//'
}
investigator_installed() { sudo test -f "$INVESTIGATOR_DIR/.env" && sudo test -f "$INVESTIGATOR_DIR/investigate.py"; }
# True when the installed investigator honors ANALYST_IGNORE_USERS
investigator_current() { sudo grep -q 'ANALYST_IGNORE_USERS' "$INVESTIGATOR_DIR/siem_common.py" 2>/dev/null; }

# Runs the investigator's own installer. Everything this script has already
# asked (Elastic URLs, certificate check, superuser) is handed over as the
# environment settings install.sh uses without prompting, so nothing is asked
# twice; the password stays in memory (this subshell's environment only).
# --no-test: no first correlation run during the install.
investigator_install() {
  log "SIEM AI investigator (siem-investigator/install.sh)"
  info "Keep one installation per Elasticsearch cluster: a second installation"
  info "invalidates the first one's keys."
  fleet_superuser
  local kca
  kca="$(investigator_env KIBANA_CA_CERT)"
  ( cd "$REPO_ROOT/siem-investigator"
    export ELASTIC_SUPERUSER="$ES_SU" ELASTIC_SUPERUSER_PASSWORD="$ES_SU_PW"
    if [ -n "${ELASTIC_URL:-}" ]; then
      export ELASTIC_URL KIBANA_URL KIBANA_SPACE
      if [ "${ELASTIC_TLS_INSECURE:-0}" = 1 ]; then
        export ES_VERIFY_TLS=false
      else
        export ES_VERIFY_TLS=true ES_CA_CERT="${ELASTIC_CA_CERT:-none}" KIBANA_CA_CERT="${kca:-none}"
      fi
    fi
    # The review was confirmed above: install.sh asks for the model and goes on
    [ "${ASK_ALL:-0}" = 1 ] && set -- --ask-all || set -- --no-review
    exec ./install.sh --no-test "$@" ) \
    || die "the SIEM AI investigator installer failed; fix the error above and re-run."
}

# Offer to install, upgrade or keep the investigator. $1 = "required" makes a
# missing installation fatal when declined.
investigator_offer() {
  if investigator_installed; then
    if ! investigator_current; then
      warn "The SIEM AI investigator in $INVESTIGATOR_DIR predates ANALYST_IGNORE_USERS. Upgrade it,
    or the fleet's case comments will be read as analyst decisions."
      if confirm_default y "Upgrade the SIEM AI investigator now (recommended)?"; then investigator_install
      else warn "Keeping the old investigator. Upgrade it before enabling case dispatch."; fi
    elif confirm_default y "The SIEM AI investigator is installed in $INVESTIGATOR_DIR. Run its installer again (upgrade or change settings)?"; then
      investigator_install
    else
      info "keeping the existing SIEM AI investigator installation."
    fi
  else
    if [ "${1:-}" = required ] && ! confirm_default y "No SIEM AI investigator in $INVESTIGATOR_DIR. Install it now (case dispatch needs it)?"; then
      die "Case dispatch needs the SIEM AI investigator. Install it, or set INVESTIGATOR_DIR to its directory, and re-run."
    fi
    investigator_install
  fi
}

# ------------------------------------------------------------ existing installation
# The installer's answers, recorded at the end of a full install, so a re-run
# offers them. No secrets.
FLEET_SETTINGS=/etc/agentic-fleet/orchestrator.env

fleet_installed() { [ -f /etc/systemd/system/agentic-fleet-report-sink.service ]; }

# file_kv FILE KEY -> the value in a KEY=value file (empty if absent)
file_kv() {
  sudo test -f "$1" || return 0
  sudo sed -n "s/^$2=//p" "$1" | tail -n1 | sed "s/^[\"']//; s/[\"']\$//"
}

# Sets DET_* from the existing installation: the recorded answers first, then
# what the installed files show (certificate, firewall rule, dispatcher
# settings and timer, assistant settings). Unknown values stay empty.
fleet_detect() {
  local cd=/etc/agentic-fleet/siem/case-dispatch.env ae=/etc/agentic-fleet/assistant/assistant.env
  local crt=/etc/agentic-fleet/mcp-tls/orchestrator.crt san
  DET_HOSTNAME="$(file_kv "$FLEET_SETTINGS" ORCHESTRATOR_HOSTNAME)"
  DET_IP="$(file_kv "$FLEET_SETTINGS" ORCHESTRATOR_IP)"
  if { [ -z "$DET_HOSTNAME" ] || [ -z "$DET_IP" ]; } && sudo test -f "$crt"; then
    san="$(sudo openssl x509 -in "$crt" -noout -ext subjectAltName 2>/dev/null || true)"
    [ -n "$DET_HOSTNAME" ] || DET_HOSTNAME="$(printf '%s' "$san" | grep -oE 'DNS:[^, ]+' | head -n1 | cut -d: -f2 || true)"
    [ -n "$DET_IP" ] || DET_IP="$(printf '%s' "$san" | grep -oE 'IP Address:[0-9.]+' | head -n1 | cut -d: -f2 || true)"
  fi
  DET_EXTRA="$(file_kv "$FLEET_SETTINGS" ORCHESTRATOR_EXTRA_NAMES)"
  DET_SUBNET="$(file_kv "$FLEET_SETTINGS" FLEET_SUBNET_CIDR)"
  if [ -z "$DET_SUBNET" ] && command -v ufw >/dev/null 2>&1; then
    DET_SUBNET="$(sudo ufw status 2>/dev/null | awk '$1 == "8770/tcp" && $2 == "ALLOW" {print $3; exit}' || true)"
    [ "$DET_SUBNET" = Anywhere ] && DET_SUBNET=""
  fi
  DET_KIBANA_USER="$(file_kv "$FLEET_SETTINGS" FLEET_KIBANA_USER)"
  DET_REPORTER="$(file_kv "$FLEET_SETTINGS" CASE_REPORTER)"
  [ -n "$DET_REPORTER" ] || DET_REPORTER="$(file_kv "$cd" CASE_REPORTER)"
  DET_EVERY="$(file_kv "$FLEET_SETTINGS" DISPATCH_EVERY_MIN)"
  [ -n "$DET_EVERY" ] || DET_EVERY="$(sed -n 's/^OnUnitActiveSec=\([0-9]*\)min$/\1/p' \
    /etc/systemd/system/agentic-fleet-case-dispatch.timer 2>/dev/null | head -n1 || true)"
  # Elastic settings: the fleet's dispatcher, else the assistant's
  local src=""
  if sudo test -f "$cd"; then src=$cd; elif sudo test -f "$ae"; then src=$ae; fi
  DET_ELASTIC_URL=""; DET_KIBANA_URL=""; DET_KIBANA_SPACE=""; DET_CA=""; DET_INSECURE=""
  if [ -n "$src" ]; then
    DET_ELASTIC_URL="$(file_kv "$src" ELASTIC_URL)"
    DET_KIBANA_URL="$(file_kv "$src" KIBANA_URL)"
    DET_KIBANA_SPACE="$(file_kv "$src" KIBANA_SPACE)"
    if [ "$src" = "$cd" ]; then
      DET_CA="$(file_kv "$src" TLS_CA_CERT)"; DET_INSECURE="$(file_kv "$src" TLS_INSECURE)"
    else
      DET_CA="$(file_kv "$src" ELASTIC_CA_CERT)"; DET_INSECURE="$(file_kv "$src" ELASTIC_TLS_INSECURE)"
    fi
  fi
  return 0
}

# Uses the detected Elastic settings as the answers. False when they are incomplete.
fleet_use_detected_elastic() {
  [ -n "${DET_ELASTIC_URL:-}" ] && [ -n "${DET_KIBANA_URL:-}" ] || return 1
  ELASTIC_URL="$DET_ELASTIC_URL"; KIBANA_URL="$DET_KIBANA_URL"; KIBANA_SPACE="$DET_KIBANA_SPACE"
  ELASTIC_CA_CERT="$DET_CA"; ELASTIC_TLS_INSECURE="${DET_INSECURE:-0}"
  [ "$ELASTIC_TLS_INSECURE" = 1 ] && ELASTIC_CA_CERT=""
  return 0
}

# Clears the Elastic answers, so fleet_prompt_elastic asks for each one again
# (prompt() does not ask for a value that is already set).
fleet_forget_elastic() { unset ELASTIC_URL KIBANA_URL KIBANA_SPACE; ELASTIC_CA_CERT=""; ELASTIC_TLS_INSECURE=0; }

# Validates and normalizes a comma-separated list of networks (CIDR) with the
# bundle's agentic-fleet-firewall; dies with its message when one is invalid.
fleet_check_subnets() {
  local out
  out="$(bash "$REPO_ROOT/deploy/agentic-fleet-firewall" check "$1" 2>&1)" || die "fleet networks: ${out#\[x\] }"
  printf '%s' "${out#valid: }"
}

# Installs agentic-fleet-firewall (root-owned) and makes the ufw rules on the
# fleet ports match FLEET_SUBNET_CIDR. It warns, and does not enable ufw, when
# ufw is off.
fleet_firewall() {
  log "Firewall: fleet ports tcp 8770, 8772-8773 from $FLEET_SUBNET_CIDR"
  sudo install -o root -g root -m 755 "$REPO_ROOT/deploy/agentic-fleet-firewall" /usr/local/sbin/agentic-fleet-firewall
  sudo /usr/local/sbin/agentic-fleet-firewall set "$FLEET_SUBNET_CIDR" | sed 's/^/    /' \
    || warn "the fleet firewall rules were not applied; run: sudo agentic-fleet-firewall set $FLEET_SUBNET_CIDR"
}

# True when ufw is installed and active (rules are enforced).
ufw_enforcing() { command -v ufw >/dev/null 2>&1 && sudo ufw status 2>/dev/null | head -n1 | grep -q 'Status: active'; }

# Records the answers of a full install for the next run. Written once the
# review is confirmed, so an interrupted run's answers are offered again.
fleet_save_settings() {
  sudo install -d -m 755 -o root -g root /etc/agentic-fleet
  sudo install -m 644 -o root -g root /dev/null "$FLEET_SETTINGS.new"
  sudo tee "$FLEET_SETTINGS.new" >/dev/null <<EOF
# Answers of the last install-orchestrator.sh run (offered again on a re-run).
# The services do not read this file. No secrets.
ORCHESTRATOR_HOSTNAME=$ORCHESTRATOR_HOSTNAME
ORCHESTRATOR_IP=$ORCHESTRATOR_IP
ORCHESTRATOR_EXTRA_NAMES=${ORCHESTRATOR_EXTRA_NAMES:-}
FLEET_SUBNET_CIDR=$FLEET_SUBNET_CIDR
FLEET_KIBANA_USER=$FLEET_KIBANA_USER
CASE_REPORTER=$CASE_REPORTER
DISPATCH_EVERY_MIN=$DISPATCH_EVERY_MIN
SHIP_DASHBOARDS=$SHIP_DASHBOARDS
CONTAIN_ALLOW=$CONTAIN_ALLOW
REMEDIATION_ENABLED=${REMEDIATION_ENABLED:-true}
EOF
  sudo mv "$FLEET_SETTINGS.new" "$FLEET_SETTINGS"
}

# Node-report dashboards: ship each node report to the agentic-soc-reports
# index and import the Kibana dashboard (docs/10-report-dashboards.md). The
# previous answer, else yes; asked only with --ask-all.
fleet_prompt_dashboards() {
  local def
  def="$(file_kv "$FLEET_SETTINGS" SHIP_DASHBOARDS)"
  [ -n "$def" ] || def=1
  if [ "${ASK_ALL:-0}" != 1 ]; then SHIP_DASHBOARDS="$def"; return 0; fi
  echo
  info "Node reports can also go to an Elasticsearch index (agentic-soc-reports), shown with the"
  info "triage and investigation reports in the Kibana dashboard SIEM AI Reports. The installer"
  info "creates the index template, a write-only key for that index and the dashboard."
  info "Change later: re-run this installer."
  if [ "$def" = 1 ]; then
    confirm_yes "Ship node reports to Kibana dashboards?" && SHIP_DASHBOARDS=1 || SHIP_DASHBOARDS=0
  else
    confirm "Ship node reports to Kibana dashboards?" && SHIP_DASHBOARDS=1 || SHIP_DASHBOARDS=0
  fi
  return 0
}

# Remediation from the SIEM AI Assistant: on (default) or off. Off is the
# read-only mode: the assistant offers no remediation, the minting service
# refuses to sign approvals and the poll server hands nodes none, so nodes only
# investigate. --no-remediation / --remediation set it; otherwise a new install
# asks (default yes) and a re-run keeps the earlier answer (--ask-all asks).
fleet_prompt_remediation() {
  local def
  def="$(file_kv "$FLEET_SETTINGS" REMEDIATION_ENABLED)"
  if [ -n "${REMEDIATION_FLAG:-}" ]; then
    REMEDIATION_ENABLED="$REMEDIATION_FLAG"
  elif [ -n "$def" ] && [ "${ASK_ALL:-0}" != 1 ]; then
    REMEDIATION_ENABLED="$def"
  else
    echo
    info "Remediation lets analysts with the remediator role contain or release hosts, block IP"
    info "addresses, kill processes and disable services on AI Fleet nodes, from the SIEM AI"
    info "Assistant. Without it the deployment is read-only: nodes only investigate and report."
    if [ "$def" = false ]; then
      confirm "Allow remediation from the SIEM AI Assistant?" && REMEDIATION_ENABLED=true || REMEDIATION_ENABLED=false
    else
      confirm_yes "Allow remediation from the SIEM AI Assistant?" && REMEDIATION_ENABLED=true || REMEDIATION_ENABLED=false
    fi
  fi
  case "$REMEDIATION_ENABLED" in false|0|no|off) REMEDIATION_ENABLED=false ;; *) REMEDIATION_ENABLED=true ;; esac
  # Keep the allowlist the settings already hold when containment is not offered
  [ "$REMEDIATION_ENABLED" = true ] || CONTAIN_ALLOW="$(file_kv "$FLEET_SETTINGS" CONTAIN_ALLOW)"
  return 0
}

# Host containment allowlist: what a contained node may still reach besides
# the orchestrator (always allowed) and its own model endpoint. Default: the
# Elasticsearch host on 9200 and Fleet Server on 8220, so its telemetry keeps
# flowing. Asked on every run (Enter keeps it), like the fleet networks.
fleet_prompt_contain_allow() {
  local def h e n=0
  def="$(file_kv "$FLEET_SETTINGS" CONTAIN_ALLOW)"
  if [ -z "$def" ]; then
    h="$(printf '%s' "${ELASTIC_URL:-}" | sed -E 's#^[a-z]+://##; s#/.*$##; s#:[0-9]+$##')"
    [ -n "$h" ] && def="$h:9200,$h:8220"
  fi
  echo
  info "Host containment (SIEM AI Assistant > Remediate): a contained node can reach only this"
  info "orchestrator, its model endpoint, DNS, DHCP and these host:port endpoints, normally"
  info "Elasticsearch (9200) and Fleet Server (8220) so its telemetry keeps flowing."
  info "Comma-separated host:port; '-' for none. Change later: re-run this installer."
  read -r -p "Containment allowlist [${def:--}]: " _ans
  case "$_ans" in
    "") CONTAIN_ALLOW="$def" ;;
    -) CONTAIN_ALLOW="" ;;
    *) CONTAIN_ALLOW="$_ans" ;;
  esac
  CONTAIN_ALLOW="$(printf '%s' "$CONTAIN_ALLOW" | tr -d ' ')"
  [ "$CONTAIN_ALLOW" = - ] && CONTAIN_ALLOW=""
  if [ -n "$CONTAIN_ALLOW" ]; then
    for e in ${CONTAIN_ALLOW//,/ }; do
      n=$((n + 1))
      [[ "$e" =~ ^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9][A-Za-z0-9.-]*):([0-9]{1,5})$ ]] \
        && [ "${BASH_REMATCH[2]}" -ge 1 ] && [ "${BASH_REMATCH[2]}" -le 65535 ] \
        || die "containment allowlist: '$e' is not host:port (an IPv6 address goes in brackets)"
    done
    [ "$n" -le 32 ] || die "containment allowlist: at most 32 endpoints"
  fi
  return 0
}

# Sets up (or turns off) node-report shipping. Needs the Elastic superuser for
# a new key, or when this bundle's dashboard or index template differs from the
# one last imported (recorded in DASH_STAMP); otherwise, with the key kept, it
# refreshes them only if the superuser credential is already at hand.
DASH_KEY_FILE=/etc/agentic-fleet/mcp-tls/dashboard-ingest.apikey
DASH_STAMP=/etc/agentic-fleet/dashboards.sha256
DASH_DROPIN=/etc/systemd/system/agentic-fleet-report-sink.service.d/dashboards.conf
fleet_dashboards() {
  if [ "${SHIP_DASHBOARDS:-0}" != 1 ]; then
    if [ -f "$DASH_DROPIN" ]; then
      sudo rm -f "$DASH_DROPIN"
      info "Node-report shipping turned off (the index, key file and dashboard are kept)"
    fi
    return 0
  fi
  local new_key=true json key stamp changed=0
  stamp="$(cat "$REPO_ROOT/deploy/config/kibana-siem-ai-reports.dashboard.ndjson" \
               "$REPO_ROOT/deploy/config/agentic-soc-reports.index-template.json" | sha256sum | cut -d' ' -f1)"
  [ "$(sudo cat "$DASH_STAMP" 2>/dev/null)" = "$stamp" ] || changed=1
  if sudo test -s "$DASH_KEY_FILE" && \
     ! confirm_default n "A dashboard ingest key exists ($DASH_KEY_FILE). Create a new one? (No keeps it)"; then
    new_key=false
    if [ "$changed" = 1 ]; then
      info "This bundle's SIEM AI Reports dashboard or index template is new; updating them in Kibana."
    elif [ -z "${ES_SU_PW:-}" ]; then
      info "keeping $DASH_KEY_FILE; the dashboard and index template are already current"
    fi
  fi
  if [ "$new_key" = true ] || [ "$changed" = 1 ] || [ -n "${ES_SU_PW:-}" ]; then
    log "Setting up the node-report dashboards (index template, ingest key, Kibana dashboard)"
    fleet_superuser
    json="$(jq -n --arg es "$ELASTIC_URL" --arg kb "$KIBANA_URL" --arg sp "$KIBANA_SPACE" \
      --arg ca "$ELASTIC_CA_CERT" --arg u "$ES_SU" --arg p "$ES_SU_PW" --arg cfg "$REPO_ROOT/deploy/config" \
      --arg ins "${ELASTIC_TLS_INSECURE:-0}" --argjson nk "$new_key" \
      '{elastic_url:$es, kibana_url:$kb, insecure:($ins == "1"), new_key:$nk, config_dir:$cfg,
        space:(if $sp == "" then null else $sp end), ca:(if $ca == "" then null else $ca end),
        username:$u, password:$p}')"
    if ! key="$(printf '%s' "$json" | "$NODE_BIN" "$V02_DIR/case-dispatch/dashboard-setup.js")"; then
      unset json key
      if [ "$new_key" = true ]; then
        warn "Dashboard setup failed (see the message above); node reports are not shipped. Re-run the
    installer to try again, or follow docs/10-report-dashboards.md."
        return 0
      fi
      warn "The dashboard or index template could not be updated (see the message above). Node reports
    still ship with the kept key; re-run the installer to try the update again."
    else
      unset json
      if [ "$new_key" = true ]; then
        sudo install -m 600 -o "$SERVICE_USER" -g "$SERVICE_USER" /dev/null "$DASH_KEY_FILE"
        printf '%s' "$key" | sudo tee "$DASH_KEY_FILE" >/dev/null
        info "dashboard ingest key written to $DASH_KEY_FILE (mode 600)"
      fi
      unset key
      printf '%s\n' "$stamp" | sudo tee "$DASH_STAMP" >/dev/null
    fi
  fi
  sudo mkdir -p "$(dirname "$DASH_DROPIN")"
  sudo tee "$DASH_DROPIN" >/dev/null <<EOF
# Node-report dashboards (written by install-orchestrator.sh on every run;
# turn off by answering no). docs/10-report-dashboards.md
[Service]
Environment=DASHBOARD_ES_URL=$ELASTIC_URL
Environment=DASHBOARD_INGEST_APIKEY_FILE=$DASH_KEY_FILE
Environment=DASHBOARD_INDEX=agentic-soc-reports
${ELASTIC_CA_CERT:+Environment=DASHBOARD_CA_CERT=$ELASTIC_CA_CERT}
$([ "${ELASTIC_TLS_INSECURE:-0}" = 1 ] && echo "Environment=DASHBOARD_INSECURE_TLS=1")
EOF
  info "node reports ship to $ELASTIC_URL/agentic-soc-reports; dashboard: SIEM AI Reports"
}

# Default Elastic settings from the investigator's .env, when present.
fleet_elastic_defaults() {
  DEF_ELASTIC_URL="$(investigator_env ELASTIC_URL)"
  DEF_KIBANA_URL="$(investigator_env KIBANA_URL)"
  DEF_KIBANA_SPACE="$(investigator_env KIBANA_SPACE)"
  DEF_CA="$(investigator_env ES_CA_CERT)"
  if [ -n "${DET_ELASTIC_URL:-}" ]; then      # the existing fleet or assistant settings
    DEF_ELASTIC_URL="$DET_ELASTIC_URL"; DEF_KIBANA_URL="$DET_KIBANA_URL"
    DEF_KIBANA_SPACE="$DET_KIBANA_SPACE"; DEF_CA="$DET_CA"
    if [ "${DET_INSECURE:-0}" = 1 ]; then DEF_TLS=3; elif [ -n "$DET_CA" ]; then DEF_TLS=1; else DEF_TLS=2; fi
    return 0
  fi
  # Default certificate check: 1 = CA file, 2 = system trust, 3 = not checked
  if [ -n "$DEF_CA" ]; then DEF_TLS=1
  elif { investigator_env ES_VERIFY_TLS; investigator_env KIBANA_VERIFY_TLS; } | grep -qiE '^(false|0|no|off)$'; then DEF_TLS=3
  elif investigator_installed; then DEF_TLS=2
  elif sudo test -r /etc/elasticsearch/certs/http_ca.crt 2>/dev/null; then DEF_TLS=1; DEF_CA=/etc/elasticsearch/certs/http_ca.crt
  else DEF_TLS=1; fi
  return 0
}

# One-line description of the Elastic TLS choice, for the review screens
fleet_tls_desc() {
  if [ "${ELASTIC_TLS_INSECURE:-0}" = 1 ]; then echo "not checked (test environments only)"
  elif [ -n "${ELASTIC_CA_CERT:-}" ]; then echo "checked with $ELASTIC_CA_CERT"
  else echo "checked with the system's trusted CAs"; fi
}

# Elastic settings prompts, asked once and passed on to the investigator's
# installer. Sets ELASTIC_URL, KIBANA_URL, KIBANA_SPACE, ELASTIC_CA_CERT and
# ELASTIC_TLS_INSECURE (1: certificates not checked).
fleet_prompt_elastic() {
  fleet_elastic_defaults
  prompt ELASTIC_URL "Elasticsearch URL" "${DEF_ELASTIC_URL:-https://elastic.example.edu:9200}"
  prompt KIBANA_URL  "Kibana URL" "${DEF_KIBANA_URL:-https://kibana.example.edu:5601}"
  prompt_default KIBANA_SPACE "Kibana space ID for the AI cases (press Enter for the default space)" "$DEF_KIBANA_SPACE"
  # A CA file that is already known (an earlier install, or Elasticsearch on
  # this server) is used without asking
  if [ "${ASK_ALL:-0}" != 1 ] && [ "$DEF_TLS" = 1 ] && [ -n "${DEF_CA:-}" ] && sudo test -r "$DEF_CA"; then
    ELASTIC_CA_CERT="$DEF_CA"; ELASTIC_TLS_INSECURE=0
    info "Elastic certificates are checked with $DEF_CA"
    return 0
  fi
  echo
  echo "  How should the Elasticsearch and Kibana certificates be checked?"
  echo "    1) With a CA certificate file, such as http_ca.crt from a self-managed Elasticsearch"
  echo "    2) With the CAs this server already trusts (public or company CA)"
  echo "    3) Not checked (test environments only)"
  local c=""
  while :; do
    read -r -p "  Choose 1, 2 or 3 [$DEF_TLS]: " c; c="${c:-$DEF_TLS}"
    case "$c" in 1|2|3) break ;; *) warn "Type 1, 2 or 3." ;; esac
  done
  ELASTIC_CA_CERT=""; ELASTIC_TLS_INSECURE=0
  case "$c" in
    1) while :; do
         read -r -p "  Path to the CA certificate file${DEF_CA:+ [$DEF_CA]}: " ELASTIC_CA_CERT
         ELASTIC_CA_CERT="${ELASTIC_CA_CERT:-$DEF_CA}"
         [ -n "$ELASTIC_CA_CERT" ] && sudo test -r "$ELASTIC_CA_CERT" && break
         warn "Cannot read '${ELASTIC_CA_CERT}'. Copy the file to this server and give its path."
       done ;;
    3) ELASTIC_TLS_INSECURE=1
       warn "Certificates will not be checked. Use this in test environments only." ;;
  esac
  return 0
}

# The fleet services run as $USER, which may not read the investigator's
# certs/ directory. Copy the CA to a world-readable path they can use.
fleet_stage_ca() {
  [ -n "$ELASTIC_CA_CERT" ] || return 0
  sudo test -r "$ELASTIC_CA_CERT" || die "cannot read $ELASTIC_CA_CERT"
  if [ ! -r "$ELASTIC_CA_CERT" ] || [[ "$ELASTIC_CA_CERT" == "$INVESTIGATOR_DIR"/* ]]; then
    sudo install -d -m 755 /etc/agentic-fleet/siem-ca
    sudo install -m 644 "$ELASTIC_CA_CERT" /etc/agentic-fleet/siem-ca/elastic-ca.crt
    ELASTIC_CA_CERT=/etc/agentic-fleet/siem-ca/elastic-ca.crt
    info "Elastic CA copied to $ELASTIC_CA_CERT (readable by the fleet services)"
  fi
}

# ------------------------------------------------------------ Elastic superuser
# Asks once per run; kept in memory only and cleared by fleet_forget_superuser.
fleet_superuser() {
  [ -n "${ES_SU_PW:-}" ] && return 0
  info "Needs an Elastic superuser credential, used only while this script runs and never written."
  ES_SU="${ES_SU:-}"; prompt ES_SU "Elastic superuser name" "elastic"
  prompt_secret ES_SU_PW "Password for $ES_SU"
}
fleet_forget_superuser() { unset ES_SU_PW; }

# ------------------------------------------------------------ code
# /var/lib/agentic-fleet holds the queue/ledger (state/), the report spool and
# the retry directories. Owned by the service account; state/ is not world-readable.
fleet_data_dirs() {
  sudo install -d -m 755 -o "$SERVICE_USER" -g "$SERVICE_USER" /var/lib/agentic-fleet
  sudo install -d -m 750 -o "$SERVICE_USER" -g "$SERVICE_USER" "$STATE_DIR"
}

fleet_install_code() {
  log "Installing the orchestrator code in $V02_DIR"
  fleet_data_dirs
  mkdir -p "$V02_DIR/common" "$V02_DIR/registration" "$V02_DIR/case-dispatch" "$V02_DIR/node-exec" "$V02_DIR/node"
  # Every shared module: the services import them (a missing one stops a service
  # at start-up; transport/tests/install-sets.test.mjs checks the lists below)
  cp "$T/common/"*.js "$V02_DIR/common/"
  cp "$T/registration/"{registration-server,poll-server,model-relay,enqueue-directive,operator-directive,queue-status,ledger-audit,pin-check,remediate-enqueue}.js "$V02_DIR/registration/"
  # The model relay calls the provider with the node loop's own adapters
  cp "$T/node/model.js" "$V02_DIR/node/"
  cp "$T/case-dispatch/"{case-dispatch,elastic-setup,dashboard-setup}.js "$V02_DIR/case-dispatch/"
  cp "$T/node/"{intent,approvals,mint-approval}.js "$V02_DIR/node-exec/"
  cat > "$V02_DIR/package.json" <<'JSON'
{ "name": "agentic-fleet-orchestrator", "private": true, "type": "module",
  "dependencies": { "express": "^4.19.0" } }
JSON
  ( cd "$V02_DIR" && npm install --omit=dev >/dev/null )
  [ -f "$REPO_ROOT/VERSION" ] && cp "$REPO_ROOT/VERSION" "$V02_DIR/VERSION"
  # What the fleet creates on the orchestrator and on each node: the AI
  # investigator and the SIEM AI Assistant read it for the deployment context
  sudo install -d -m 755 -o root -g root /etc/agentic-fleet
  sudo install -m 644 -o root -g root "$T/node/fleet-footprint.json" /etc/agentic-fleet/fleet-footprint.json
  return 0
}

fleet_install_report_sink_code() {
  log "Deploying the report-sink (transport/report-sink/server.js)"
  mkdir -p "$RS_DIR"
  cp "$T/report-sink/server.js" "$RS_DIR/server.js"
  cp "$T/common/placeholders.js" "$RS_DIR/placeholders.js"
  ( cd "$RS_DIR"
    [ -f package.json ] || npm init -y >/dev/null
    npm pkg set type=module >/dev/null
    npm install '@modelcontextprotocol/sdk@^1.32.3' express 'zod@^4.6.7' >/dev/null )
  sudo mkdir -p /var/lib/agentic-fleet/reports /var/lib/agentic-fleet/dashboard-pending /var/lib/agentic-fleet/case-comment-pending
  sudo chown -R "$SERVICE_USER:$SERVICE_USER" /var/lib/agentic-fleet
}

# ------------------------------------------------------------ fleet Kibana user + key
# Uses ELASTIC_URL, KIBANA_URL, KIBANA_SPACE, ELASTIC_CA_CERT, FLEET_KIBANA_USER.
fleet_elastic_key() {
  sudo install -d -m 750 -o "$SERVICE_USER" -g "$SERVICE_USER" /etc/agentic-fleet/siem
  if sudo test -s "$FLEET_KEY_FILE" && \
     ! confirm_default n "A fleet API key exists ($FLEET_KEY_FILE). Create a new one? (No keeps it)"; then
    info "keeping $FLEET_KEY_FILE"; return 0
  fi
  log "Creating Kibana role fleet_case_dispatch, user $FLEET_KIBANA_USER and its API key"
  fleet_superuser
  local json key
  json="$(jq -n --arg es "$ELASTIC_URL" --arg kb "$KIBANA_URL" --arg sp "$KIBANA_SPACE" \
    --arg ca "$ELASTIC_CA_CERT" --arg u "$ES_SU" --arg p "$ES_SU_PW" --arg usr "$FLEET_KIBANA_USER" \
    --arg ins "${ELASTIC_TLS_INSECURE:-0}" \
    '{elastic_url:$es, kibana_url:$kb, insecure:($ins == "1"),
      space:(if $sp == "" then null else $sp end), ca:(if $ca == "" then null else $ca end),
      username:$u, password:$p, user:$usr}')"
  key="$(printf '%s' "$json" | "$NODE_BIN" "$V02_DIR/case-dispatch/elastic-setup.js")" \
    || { unset json; die "Elastic setup failed (see the message above)."; }
  unset json
  sudo install -m 600 -o "$SERVICE_USER" -g "$SERVICE_USER" /dev/null "$FLEET_KEY_FILE"
  printf '%s' "$key" | sudo tee "$FLEET_KEY_FILE" >/dev/null
  unset key
  info "API key written to $FLEET_KEY_FILE (mode 600)"
}

# List the fleet user in the investigator's ANALYST_IGNORE_USERS, so the
# fleet's case comments never count as analyst decisions (guide Section 13.5).
fleet_analyst_ignore() {
  local env="$INVESTIGATOR_DIR/.env" cur
  if ! sudo test -f "$env"; then
    warn "No $env found. Add ANALYST_IGNORE_USERS=$FLEET_KIBANA_USER to the SIEM AI investigator's .env,
    or the fleet's case comments will be read as analyst decisions."
    return 0
  fi
  if sudo grep -q '^ANALYST_IGNORE_USERS=' "$env"; then
    cur="$(sudo sed -n 's/^ANALYST_IGNORE_USERS=//p' "$env" | tail -n1)"
    if ! printf '%s' "$cur" | tr ',' '\n' | sed 's/^ *//;s/ *$//' | grep -qxF "$FLEET_KIBANA_USER"; then
      sudo sed -i "s|^ANALYST_IGNORE_USERS=.*|ANALYST_IGNORE_USERS=${cur:+$cur,}$FLEET_KIBANA_USER|" "$env"
    fi
  else
    printf 'ANALYST_IGNORE_USERS=%s\n' "$FLEET_KIBANA_USER" | sudo tee -a "$env" >/dev/null
  fi
  info "SIEM AI investigator: ANALYST_IGNORE_USERS includes $FLEET_KIBANA_USER ($env)"
}

# ------------------------------------------------------------ systemd units
# Base report-sink unit (fresh install only). Case-comment settings are in a
# drop-in, so an upgrade adds them without touching an operator-edited unit.
fleet_write_report_sink_unit() {
  sudo tee /etc/systemd/system/agentic-fleet-report-sink.service >/dev/null <<EOF
[Unit]
Description=Agentic Fleet report-sink MCP server
After=network.target
[Service]
User=$SERVICE_USER
Environment=HOME=$HOME
Environment=REPORT_INGEST_TOKEN=$REPORT_INGEST_TOKEN
Environment=REPORT_SPOOL=/var/lib/agentic-fleet/reports
Environment=NODE_EXTRA_CA_CERTS=/etc/agentic-fleet/mcp-tls/ca.crt
# Kibana report dashboards: set by the installer in the drop-in dashboards.conf
# when you answer yes to shipping node reports (docs/10-report-dashboards.md).
# Optional MITRE ATT&CK mapping before shipping (needs dashboard shipping) — see docs/10:
#Environment=ATTACK_MAP_ENABLED=1
#Environment=ATTACK_MAP_API_URL=<LITELLM_GATEWAY_URL>/v1/chat/completions
#Environment=ATTACK_MAP_API_KEY_FILE=/etc/agentic-fleet/mcp-tls/attack-map.apikey
#Environment=ATTACK_MAP_MODEL=gpt-6-luna
ExecStart=$NODE_BIN $RS_DIR/server.js
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
}

fleet_write_report_sink_dropin() {
  sudo mkdir -p /etc/systemd/system/agentic-fleet-report-sink.service.d
  sudo tee /etc/systemd/system/agentic-fleet-report-sink.service.d/case-dispatch.conf >/dev/null <<EOF
# Case dispatch: node findings for case-dispatched tasks are posted to the
# Kibana case as comments by the fleet user (owner of the API key below).
[Service]
Environment=HOME=$HOME
Environment=DASHBOARD_PENDING_DIR=/var/lib/agentic-fleet/dashboard-pending
Environment=CASE_COMMENT_KIBANA_URL=$KIBANA_URL
Environment=CASE_COMMENT_APIKEY_FILE=$FLEET_KEY_FILE
Environment=CASE_COMMENT_PENDING_DIR=/var/lib/agentic-fleet/case-comment-pending
Environment=KIBANA_SPACE=$KIBANA_SPACE
${ELASTIC_CA_CERT:+Environment=CASE_COMMENT_CA_CERT=$ELASTIC_CA_CERT}
$([ "${ELASTIC_TLS_INSECURE:-0}" = 1 ] && echo "Environment=CASE_COMMENT_INSECURE_TLS=1")
EOF
}

fleet_write_reg_poll_units() {
  log "Writing the registration (:8772) and poll (:8773) services"
  sudo tee /etc/systemd/system/agentic-fleet-registration.service >/dev/null <<EOF
[Unit]
Description=Agentic Fleet registration server
After=network.target
[Service]
User=$SERVICE_USER
Environment=HOME=$HOME
Environment=REG_ENROLLMENT_SECRET_FILE=/etc/agentic-fleet/enrollment.secret
Environment=REG_TLS_DIR=/etc/agentic-fleet/mcp-tls
Environment=REG_CA_CERT=/etc/agentic-fleet/ca/ca.crt
Environment=REG_CA_KEY=/etc/agentic-fleet/ca/ca.key
Environment=REG_REPORT_TOKEN_FILE=/etc/agentic-fleet/mcp-tls/report-ingest.token
Environment=REG_EXEC_KEY_INCOMING=/var/lib/agentic-fleet/exec-keys-incoming
Environment=REG_NODE_MODEL_FILE=/etc/agentic-fleet/node-model.env
ExecStart=$NODE_BIN $V02_DIR/registration/registration-server.js
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
  sudo tee /etc/systemd/system/agentic-fleet-poll.service >/dev/null <<EOF
[Unit]
Description=Agentic Fleet poll server
After=network.target
[Service]
User=$SERVICE_USER
Environment=HOME=$HOME
Environment=POLL_TLS_DIR=/etc/agentic-fleet/mcp-tls
# false: read-only, no remediation goes to the nodes (installer --no-remediation)
Environment=REMEDIATION_ENABLED=${REMEDIATION_ENABLED:-true}
ExecStart=$NODE_BIN $V02_DIR/registration/poll-server.js
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
}

# The model that enrollment offers nodes: the investigator's provider and model,
# never its API key. An Ollama that only answers on this host is of no use to a
# node, so then the endpoint opened by setup-ollama-tls.sh is kept, or the URL is
# left for the node's installer to ask. A file written by hand is left alone.
NODE_MODEL_FILE=/etc/agentic-fleet/node-model.env
fleet_node_model() {
  local backend url model ca out_ca="" old
  backend="$(investigator_env LLM_BACKEND | tr '[:upper:]' '[:lower:]')"; model="$(investigator_env LLM_MODEL)"
  url="$(investigator_env LLM_URL)"; ca="$(investigator_env LLM_CA_CERT)"
  [ -n "$backend" ] && [ -n "$model" ] || return 0
  if [ -z "$url" ]; then
    # The providers' own endpoints, as in siem_common.py
    case "$backend" in
      ollama) url=http://localhost:11434 ;;
      anthropic) url=https://api.anthropic.com ;;
      openai) url=https://api.openai.com/v1 ;;
      gemini) url=https://generativelanguage.googleapis.com/v1beta ;;
      xai|grok) url=https://api.x.ai/v1 ;;
      deepseek) url=https://api.deepseek.com/v1 ;;
      moonshot|kimi) url=https://api.moonshot.ai/v1 ;;
      mistral) url=https://api.mistral.ai/v1 ;;
      qwen) url=https://dashscope-intl.aliyuncs.com/compatible-mode/v1 ;;
      groq) url=https://api.groq.com/openai/v1 ;;
      openrouter) url=https://openrouter.ai/api/v1 ;;
      together) url=https://api.together.xyz/v1 ;;
      fireworks) url=https://api.fireworks.ai/inference/v1 ;;
    esac
  fi
  old=""; sudo test -f "$NODE_MODEL_FILE" && old="$(sudo head -n1 "$NODE_MODEL_FILE")"
  case "$old" in
    ""|*install-orchestrator.sh*) ;;
    *setup-ollama-tls.sh*)
      if [ "$backend" = ollama ]; then info "Model offered to nodes: the endpoint from setup-ollama-tls.sh ($NODE_MODEL_FILE)"; return 0; fi ;;
    *) info "Model offered to nodes: $NODE_MODEL_FILE, kept (not written by this installer)"; return 0 ;;
  esac
  case "$url" in
    https://localhost*|https://127.*|https://\[::1\]*|http://*) url="" ;;
  esac
  if [ -n "$url" ] && [ -n "$ca" ]; then
    if sudo cmp -s "$ca" /etc/agentic-fleet/ca/ca.crt; then out_ca=fleet; else out_ca=private; fi
  fi
  sudo test -f "$NODE_MODEL_FILE" && sudo cp -p "$NODE_MODEL_FILE" "$NODE_MODEL_FILE.bak"
  printf '%s\n' "# Model offered to nodes at enrollment: the orchestrator's (written by install-orchestrator.sh on every run)." \
    "# No secrets: each node's installer asks for its own API key." \
    "LLM_BACKEND=$backend" "LLM_URL=$url" "LLM_MODEL=$model" "LLM_CA_CERT=$out_ca" \
    | sudo tee "$NODE_MODEL_FILE.new" >/dev/null
  sudo chmod 644 "$NODE_MODEL_FILE.new"; sudo mv "$NODE_MODEL_FILE.new" "$NODE_MODEL_FILE"
  info "Model offered to nodes: $backend $model${url:+ at $url} ($NODE_MODEL_FILE)"
  if [ -z "$url" ]; then
    info "The orchestrator's model server answers only on this host; to let nodes use it, run deploy/setup-ollama-tls.sh local"
  fi
}

# The model relay (v0.4): nodes send their model calls to the poll server's
# /model route over their mutual-TLS channel, and this orchestrator calls the
# provider with the investigator's model and key, so no node holds a provider
# key. On: writes model-relay.env and secrets/model-relay.key (readable by the
# service account only) and offers nodes LLM_BACKEND=fleet at enrollment.
# MODEL_RELAY_FLAG: true or false from --model-relay / --no-model-relay, empty
# to ask (yes by default; kept as it is on a re-run).
RELAY_FILE=/etc/agentic-fleet/model-relay.env
RELAY_KEY_FILE=/etc/agentic-fleet/secrets/model-relay.key
fleet_model_relay() {
  local backend model url ca key on="${MODEL_RELAY_FLAG:-}"
  backend="$(investigator_env LLM_BACKEND | tr '[:upper:]' '[:lower:]')"; model="$(investigator_env LLM_MODEL)"
  url="$(investigator_env LLM_URL)"; ca="$(investigator_env LLM_CA_CERT)"; key="$(investigator_env LLM_API_KEY)"
  if [ -z "$on" ]; then
    if sudo test -f "$RELAY_FILE"; then on=true
    elif [ -z "$backend" ]; then on=false
    else
      echo
      info "Model relay: nodes can send their model calls through this orchestrator, which calls"
      info "${backend} ${model} with the investigator's key, so no node holds a model provider key."
      if confirm_yes "Relay the model for nodes?"; then on=true; else on=false; fi
    fi
  fi
  if [ "$on" != true ]; then
    if sudo test -f "$RELAY_FILE"; then
      sudo rm -f "$RELAY_FILE" "$RELAY_KEY_FILE"
      info "Model relay: off (removed $RELAY_FILE); nodes on LLM_BACKEND=fleet need their own model now"
    else
      info "Model relay: off (each node uses its own model and key)"
    fi
    return 0
  fi
  [ -n "$backend" ] && [ -n "$model" ] || { warn "Model relay: the investigator has no model set (LLM_BACKEND, LLM_MODEL); relay not set up"; return 0; }
  [ "$backend" = ollama ] || [ -n "$key" ] || { warn "Model relay: the investigator's .env has no LLM_API_KEY; relay not set up"; return 0; }
  sudo install -d -m 750 -o root -g "$SERVICE_USER" /etc/agentic-fleet/secrets
  printf '%s\n' "# Model relay for nodes (written by install-orchestrator.sh on every run): the" \
    "# poll server calls this model for nodes on LLM_BACKEND=fleet. No secrets here." \
    "LLM_BACKEND=$backend" "LLM_URL=$url" "LLM_MODEL=$model" "LLM_CA_CERT=$ca" \
    "LLM_TIMEOUT=$(investigator_env LLM_TIMEOUT)" "LLM_MAX_TOKENS=$(investigator_env LLM_MAX_TOKENS)" \
    "LLM_PROMPT_CACHE=$(investigator_env LLM_PROMPT_CACHE)" \
    "LLM_PLACEHOLDERS=$(investigator_env LLM_PLACEHOLDERS)" \
    "INTERNAL_IP_RANGES=$(investigator_env INTERNAL_IP_RANGES)" \
    "INTERNAL_DOMAIN_SUFFIXES=$(investigator_env INTERNAL_DOMAIN_SUFFIXES)" \
    | sudo tee "$RELAY_FILE.new" >/dev/null
  sudo chown root:"$SERVICE_USER" "$RELAY_FILE.new"; sudo chmod 640 "$RELAY_FILE.new"; sudo mv "$RELAY_FILE.new" "$RELAY_FILE"
  if [ -n "$key" ]; then
    printf '%s\n' "$key" | sudo tee "$RELAY_KEY_FILE.new" >/dev/null
    sudo chown root:"$SERVICE_USER" "$RELAY_KEY_FILE.new"; sudo chmod 640 "$RELAY_KEY_FILE.new"
    sudo mv "$RELAY_KEY_FILE.new" "$RELAY_KEY_FILE"
  else
    sudo rm -f "$RELAY_KEY_FILE"
  fi
  # Enrollment now offers nodes the relay instead of the provider itself
  sudo test -f "$NODE_MODEL_FILE" && sudo cp -p "$NODE_MODEL_FILE" "$NODE_MODEL_FILE.bak"
  printf '%s\n' "# Model offered to nodes at enrollment: the orchestrator's model relay (written by install-orchestrator.sh on every run)." \
    "# No secrets: nodes on LLM_BACKEND=fleet hold no model provider key." \
    "LLM_BACKEND=fleet" "LLM_URL=" "LLM_MODEL=$model" "LLM_CA_CERT=" \
    | sudo tee "$NODE_MODEL_FILE.new" >/dev/null
  sudo chmod 644 "$NODE_MODEL_FILE.new"; sudo mv "$NODE_MODEL_FILE.new" "$NODE_MODEL_FILE"
  info "Model relay: on ($backend $model for nodes on LLM_BACKEND=fleet; key in $RELAY_KEY_FILE)"
}

# Uses CASE_REPORTER, DISPATCH_EVERY_MIN. An existing settings file is kept,
# so operator edits (HOST_NODE_OVERRIDES, TTLs) survive an upgrade.
fleet_write_case_dispatch() {
  local envf=/etc/agentic-fleet/siem/case-dispatch.env
  log "Installing the case dispatcher (every $DISPATCH_EVERY_MIN min)"
  if sudo test -s "$envf"; then
    info "keeping $envf (operator settings)"
  else
    sudo install -m 600 -o "$SERVICE_USER" -g "$SERVICE_USER" /dev/null "$envf"
    sudo tee "$envf" >/dev/null <<EOF
# Case dispatcher settings (transport/case-dispatch/case-dispatch.js). Each run
# reads this file; no restart is needed after a change.
KIBANA_URL=$KIBANA_URL
ELASTIC_URL=$ELASTIC_URL
KIBANA_SPACE=$KIBANA_SPACE
FLEET_API_KEY_FILE=$FLEET_KEY_FILE
TLS_CA_CERT=$ELASTIC_CA_CERT
# 1 = do not verify Elastic/Kibana certificates (test environments only)
TLS_INSECURE=${ELASTIC_TLS_INSECURE:-0}
CASE_REPORTER=$CASE_REPORTER
CASE_TAG=ai-investigation
CASE_MAX_IDLE_DAYS=7
# host.name=node-hostname pairs, for hosts whose SIEM name differs from the
# node's enrolled hostname. Empty is the normal state.
HOST_NODE_OVERRIDES=
# Hours an undelivered directive waits for its node, by severity
QUEUE_TTL_CRITICAL_H=72
QUEUE_TTL_HIGH_H=48
QUEUE_TTL_MEDIUM_H=24
QUEUE_TTL_LOW_H=12
EOF
  fi
  sudo tee /etc/systemd/system/agentic-fleet-case-dispatch.service >/dev/null <<EOF
[Unit]
Description=Agentic Fleet case dispatcher (AI cases -> node queue)
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
User=$SERVICE_USER
Environment=HOME=$HOME
EnvironmentFile=$envf
ExecStart=$NODE_BIN $V02_DIR/case-dispatch/case-dispatch.js
EOF
  sudo tee /etc/systemd/system/agentic-fleet-case-dispatch.timer >/dev/null <<EOF
[Unit]
Description=Run the Agentic Fleet case dispatcher every $DISPATCH_EVERY_MIN minutes
[Timer]
OnBootSec=2min
OnUnitActiveSec=${DISPATCH_EVERY_MIN}min
[Install]
WantedBy=timers.target
EOF
}

# Uses ORCHESTRATOR_IP. Sets PIN_FILE, PIN_ARGS.
fleet_write_audit() {
  PIN_FILE="$STATE_DIR/mcp-pins/report-sink.json"
  PIN_ARGS="--url https://$ORCHESTRATOR_IP:8770/mcp --token-file /etc/agentic-fleet/mcp-tls/report-ingest.token --ca /etc/agentic-fleet/mcp-tls/ca.crt --cert /etc/agentic-fleet/mcp-tls/orchestrator.crt --key /etc/agentic-fleet/mcp-tls/orchestrator.key --pin $PIN_FILE"
  sudo tee /etc/systemd/system/agentic-fleet-audit.service >/dev/null <<EOF
[Unit]
Description=Agentic Fleet ledger + MCP pin audit
[Service]
Type=oneshot
User=$SERVICE_USER
Environment=HOME=$HOME
ExecStart=$NODE_BIN $V02_DIR/registration/ledger-audit.js
ExecStart=$NODE_BIN $V02_DIR/registration/pin-check.js $PIN_ARGS
EOF
  sudo tee /etc/systemd/system/agentic-fleet-audit.timer >/dev/null <<'EOF'
[Unit]
Description=Daily Agentic Fleet audit
[Timer]
OnCalendar=daily
Persistent=true
[Install]
WantedBy=timers.target
EOF
}

# Pin the report-sink's MCP tool descriptions (needs the report-sink running).
# A description that changes between installer runs fails the daily audit. A
# run that has just installed the sink's code and packages updates the pin.
fleet_pin_once() {
  mkdir -p "$(dirname "$PIN_FILE")"
  # shellcheck disable=SC2086
  if [ -s "$PIN_FILE" ] && "$NODE_BIN" "$V02_DIR/registration/pin-check.js" $PIN_ARGS >/dev/null 2>&1; then
    info "report-sink tools already pinned ($PIN_FILE)"; return 0
  fi
  # shellcheck disable=SC2086
  "$NODE_BIN" "$V02_DIR/registration/pin-check.js" $PIN_ARGS --write \
    && info "pinned the report-sink tool descriptions ($PIN_FILE)" \
    || warn "could not pin the report-sink tools; run later: $NODE_BIN $V02_DIR/registration/pin-check.js $PIN_ARGS --write"
}

fleet_install_mint() {
  log "Installing the root-owned approval-minting tool (/opt/agentic-fleet-mint)"
  sudo install -d -o root -g root -m 755 /opt/agentic-fleet-mint /opt/agentic-fleet-mint/node /opt/agentic-fleet-mint/registration
  sudo install -o root -g root -m 644 "$T/node/"{intent,approvals,mint-approval}.js /opt/agentic-fleet-mint/
  # The remediation minting service keeps the repository layout (it imports ../node/)
  sudo install -o root -g root -m 644 "$T/node/"{intent,approvals}.js "$T/node/policy.json" /opt/agentic-fleet-mint/node/
  sudo install -o root -g root -m 644 "$T/registration/remediate-mint.js" /opt/agentic-fleet-mint/registration/
  printf '{ "name": "agentic-fleet-mint", "private": true, "type": "module" }\n' | sudo tee /opt/agentic-fleet-mint/package.json >/dev/null
  sudo install -d -o root -g root -m 700 /etc/agentic-fleet/exec-keys
  [ "$(stat -c %U "$(readlink -f "$NODE_BIN")")" = root ] \
    || warn "$NODE_BIN is not root-owned; minting runs it as root, so use a system-wide Node.js (e.g. /usr/bin/node)."

  # Nodes generate their remediation key at enrollment and send it to the
  # registration server, which drops it here; a root-owned path unit moves it
  # into /etc/agentic-fleet/exec-keys (the service account cannot write there).
  log "Installing the remediation key importer (agentic-fleet-exec-keys.path)"
  sudo install -o root -g root -m 755 "$T/registration/import-exec-keys.sh" /opt/agentic-fleet-mint/import-exec-keys.sh
  sudo install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 700 /var/lib/agentic-fleet/exec-keys-incoming
  sudo tee /etc/systemd/system/agentic-fleet-exec-keys.service >/dev/null <<'EOF'
[Unit]
Description=Agentic Fleet: import node remediation keys received at enrollment
[Service]
Type=oneshot
User=root
ExecStart=/opt/agentic-fleet-mint/import-exec-keys.sh
EOF
  sudo tee /etc/systemd/system/agentic-fleet-exec-keys.path >/dev/null <<'EOF'
[Unit]
Description=Agentic Fleet: watch for node remediation keys received at enrollment
[Path]
PathChanged=/var/lib/agentic-fleet/exec-keys-incoming
[Install]
WantedBy=multi-user.target
EOF
  sudo systemctl daemon-reload
  sudo systemctl enable --now agentic-fleet-exec-keys.path >/dev/null
  sudo systemctl start agentic-fleet-exec-keys.service || warn "the key importer failed; see: journalctl -u agentic-fleet-exec-keys -n 20"
  fleet_install_remediation
}

# Remediation from the SIEM AI Assistant. The assistant (service account)
# checks that the analyst holds agentic-fleet:remediate and writes a request;
# agentic-fleet-remediate-mint (root, no network) mints the single-use
# approval with the node's key; agentic-fleet-remediate-enqueue (service
# account) queues it in the fleet state for the node's next poll.
#   requests/  assistant -> mint      outbox/  mint -> enqueue
#   results/   mint and enqueue -> assistant (refusals, queued)
fleet_install_remediation() {
  local rd=/var/lib/agentic-fleet/remediation d
  if [ "${REMEDIATION_ENABLED:-true}" = true ]; then
    log "Installing remediation from the SIEM AI Assistant (agentic-fleet-remediate-*.path)"
  else
    log "Remediation is OFF (read-only): the minting and queueing services are stopped"
  fi
  sudo install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 750 "$rd"
  for d in requests outbox results sent; do sudo install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 750 "$rd/$d"; done
  sudo install -m 644 -o root -g root /dev/null /etc/agentic-fleet/remediation.env.new
  sudo tee /etc/agentic-fleet/remediation.env.new >/dev/null <<EOF
# Read by agentic-fleet-remediate-mint, -enqueue and the SIEM AI Assistant.
# false: read-only mode, no remediation (re-run the installer with
# --remediation or --no-remediation to change it).
REMEDIATION_ENABLED=${REMEDIATION_ENABLED:-true}
# What a contained node may still reach besides the orchestrator and its model
# endpoint (host:port, comma-separated).
CONTAIN_ALLOW=${CONTAIN_ALLOW:-}
EOF
  sudo mv /etc/agentic-fleet/remediation.env.new /etc/agentic-fleet/remediation.env
  # The fleet's execution mode: live or dry-run for every node that follows
  # the orchestrator. Administrators change it in the SIEM AI Assistant's
  # Settings tab; the minting service signs it into each approval. A new
  # install starts in dry-run; re-runs keep the setting.
  if ! sudo test -s "$rd/settings.json"; then
    printf '{"enabled": true, "live": false, "changed_by": "installer", "changed_at": "%s"}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
      | sudo install -o "$SERVICE_USER" -g "$SERVICE_USER" -m 640 /dev/stdin "$rd/settings.json"
  fi
  info "Remediation execution: $(sudo grep -q '"live": *true' "$rd/settings.json" && echo LIVE || echo dry-run) for nodes that follow the orchestrator (change it in the SIEM AI Assistant's Settings tab)"
  sudo tee /etc/systemd/system/agentic-fleet-remediate-mint.service >/dev/null <<EOF
[Unit]
Description=Agentic Fleet: mint remediation approvals requested in the SIEM AI Assistant
[Service]
Type=oneshot
User=root
EnvironmentFile=/etc/agentic-fleet/remediation.env
Environment=REMEDIATION_DIR=$rd
ExecStart=$NODE_BIN /opt/agentic-fleet-mint/registration/remediate-mint.js
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=$rd
PrivateNetwork=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
EOF
  sudo tee /etc/systemd/system/agentic-fleet-remediate-mint.path >/dev/null <<EOF
[Unit]
Description=Agentic Fleet: watch for remediation requests from the SIEM AI Assistant
[Path]
DirectoryNotEmpty=$rd/requests
[Install]
WantedBy=multi-user.target
EOF
  sudo tee /etc/systemd/system/agentic-fleet-remediate-enqueue.service >/dev/null <<EOF
[Unit]
Description=Agentic Fleet: queue minted remediations for their nodes
[Service]
Type=oneshot
User=$SERVICE_USER
Environment=REMEDIATION_DIR=$rd
ExecStart=$NODE_BIN $V02_DIR/registration/remediate-enqueue.js
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$rd $STATE_DIR
PrivateTmp=yes
EOF
  sudo tee /etc/systemd/system/agentic-fleet-remediate-enqueue.path >/dev/null <<EOF
[Unit]
Description=Agentic Fleet: watch for minted remediations
[Path]
DirectoryNotEmpty=$rd/outbox
[Install]
WantedBy=multi-user.target
EOF
  sudo systemctl daemon-reload
  if [ "${REMEDIATION_ENABLED:-true}" = true ]; then
    sudo systemctl enable --now agentic-fleet-remediate-mint.path agentic-fleet-remediate-enqueue.path >/dev/null \
      || warn "the remediation path units did not start; see: journalctl -u agentic-fleet-remediate-mint.path"
  else
    sudo systemctl disable --now agentic-fleet-remediate-mint.path agentic-fleet-remediate-enqueue.path >/dev/null 2>&1 || true
    # Requests written before the switch are never minted
    sudo find "$rd/requests" "$rd/outbox" -maxdepth 1 -type f -name '*.json' -delete 2>/dev/null || true
  fi
}

fleet_restart_services() {
  sudo systemctl daemon-reload
  sudo systemctl enable agentic-fleet-report-sink agentic-fleet-registration agentic-fleet-poll >/dev/null
  sudo systemctl restart agentic-fleet-report-sink agentic-fleet-registration agentic-fleet-poll
  # A service that fails at start-up restarts in a loop and can look active for
  # a moment: wait, then require it active with no restarts since this start
  sleep 5
  local u n
  for u in agentic-fleet-report-sink agentic-fleet-registration agentic-fleet-poll; do
    n="$(systemctl show -p NRestarts --value "$u" 2>/dev/null || echo 0)"
    if systemctl is-active --quiet "$u" && [ "${n:-0}" = 0 ]; then
      info "$u active"
    else
      warn "$u is NOT running (restarted ${n:-?} times). Nodes cannot enroll, poll or report until it is fixed. Its last messages:"
      sudo journalctl -u "$u" -n 8 --no-pager -o cat 2>/dev/null | sed 's/^/      /' || true
      FLEET_SERVICES_FAILED="${FLEET_SERVICES_FAILED:-} $u"
    fi
  done
}

# Dry run (shadow mode), then enable the timer (asked only with --ask-all).
# FLEET_FRESH=1 (a new install) enables it; a re-run leaves a timer that is off as it is.
fleet_dispatch_dry_run_and_enable() {
  log "Case dispatcher dry run (shadow mode: nothing is queued)"
  local rc def=n
  [ "${FLEET_FRESH:-0}" = 1 ] && def=y
  set +e
  ( set -a; . /etc/agentic-fleet/siem/case-dispatch.env; set +a
    exec "$NODE_BIN" "$V02_DIR/case-dispatch/case-dispatch.js" --dry-run )
  rc=$?
  set -e
  if [ "$rc" -ne 0 ]; then
    warn "The dry run failed (see above). The dispatch timer is NOT enabled. Fix the settings in
    /etc/agentic-fleet/siem/case-dispatch.env, then:  sudo systemctl enable --now agentic-fleet-case-dispatch.timer"
  elif systemctl is-enabled --quiet agentic-fleet-case-dispatch.timer 2>/dev/null; then
    sudo systemctl restart agentic-fleet-case-dispatch.timer
    info "agentic-fleet-case-dispatch.timer already enabled (restarted)"
  elif confirm_default "$def" "Enable the case dispatch timer now (queues the alerts listed above for their nodes)?"; then
    sudo systemctl enable --now agentic-fleet-case-dispatch.timer
    info "agentic-fleet-case-dispatch.timer enabled"
  else
    info "Dispatch timer not enabled. Enable it later:  sudo systemctl enable --now agentic-fleet-case-dispatch.timer"
  fi
}
