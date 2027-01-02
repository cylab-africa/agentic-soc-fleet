#!/usr/bin/env bash
#
# install-orchestrator.sh — provision the Agentic SOC Fleet orchestrator on
# Ubuntu 24.04 or 22.04. Two installation options:
#
#   investigator  The SIEM AI investigator only: correlate.py + investigate.py,
#                 installed by siem-investigator/install.sh. They correlate and
#                 investigate SIEM alerts and open Kibana Security cases. No
#                 fleet components; nothing is dispatched to security nodes.
#
#   full          The SIEM AI investigator plus the fleet dispatch components:
#                 fleet CA and orchestrator certificate, report-sink (:8770),
#                 registration (:8772) and poll (:8773) servers with the SQLite
#                 directive queue, the case dispatcher (queues the alerts of
#                 open AI cases for the node the case names), the daily audit
#                 timer and the root-owned approval-minting tool.
#
# Either option can also install the SIEM AI Assistant web UI.
#
# Neither option needs OpenClaw on the orchestrator.
#
# This script also upgrades: re-run it from a newer bundle on a v0.2-da3f643 or
# later install. It detects what is installed (no option menu) and keeps its
# settings, the fleet CA, orchestrator certificate, enrollment secret,
# report-ingest token, queue, ledger and enrolled nodes.
#
# It asks only for what it cannot know: the Elastic addresses, the fleet and
# analyst networks, an organization name for a new CA, the Elastic superuser's
# name and password, and the model provider. Everything else takes its default (or, on an
# upgrade, the installed value); --ask-all asks every question.
#
# A fleet installed before the rename (openclaw-* units, /etc/openclaw) is not
# upgraded: the script offers to remove it, then installs fresh, and its nodes
# enroll again.
#
# Run from the unpacked orchestrator bundle (deploy/make-bundles.sh)
# or a copy of the repository, as the account the services will run under
# (NOT with sudo; it calls sudo itself):
#   ./deploy/install-orchestrator.sh                     # asks which option
#   ./deploy/install-orchestrator.sh --mode investigator
#   ./deploy/install-orchestrator.sh --mode full
#   ./deploy/install-orchestrator.sh --ask-all           # ask every setting
#   ./deploy/install-orchestrator.sh --no-remediation    # read-only: nodes only investigate
#   ./deploy/install-orchestrator.sh --remediation       # turn remediation back on
#   ./deploy/install-orchestrator.sh --model-relay       # nodes use the model through this host
#   ./deploy/install-orchestrator.sh --no-model-relay    # each node uses its own model and key
#   ./deploy/install-orchestrator.sh --update-assistant  # update the web UI only
#   ./deploy/install-orchestrator.sh --remove-assistant  # remove the web UI only
#
# --update-assistant updates only the SIEM AI Assistant (code, web UI, units,
# Chat settings) from this bundle. It takes every setting from the installed
# assistant.env and keeps its certificate and Elastic key, so it asks only to
# proceed; the investigator and the fleet are not touched.
#
# No password is stored. The Elastic superuser password (to create the fleet's
# and the assistant's Elastic users and keys) is kept in memory for this run
# only; the SIEM investigator's installer asks for its own and keeps it the
# same way.
#
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/.." && pwd)"
# shellcheck source=deploy/lib/common.sh
. "$HERE/lib/common.sh"
# shellcheck source=deploy/lib/fleet.sh
. "$HERE/lib/fleet.sh"
# shellcheck source=deploy/lib/assistant.sh
. "$HERE/lib/assistant.sh"
trap 'fleet_forget_superuser' EXIT

MODE=""; REMOVE_ASSISTANT=0; UPDATE_ASSISTANT=0; ASK_ALL="${ASK_ALL:-0}"
REMEDIATION_FLAG=""
MODEL_RELAY_FLAG=""
while [ $# -gt 0 ]; do
  case "$1" in
    --mode) MODE="${2:?--mode needs investigator or full}"; shift 2 ;;
    --mode=*) MODE="${1#*=}"; shift ;;
    --remove-assistant) REMOVE_ASSISTANT=1; shift ;;
    --update-assistant) UPDATE_ASSISTANT=1; shift ;;
    --ask-all) ASK_ALL=1; shift ;;
    --no-remediation) REMEDIATION_FLAG=false; shift ;;
    --remediation) REMEDIATION_FLAG=true; shift ;;
    --model-relay) MODEL_RELAY_FLAG=true; shift ;;
    --no-model-relay) MODEL_RELAY_FLAG=false; shift ;;
    -h|--help) sed -n '2,58p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

log "Agentic SOC Fleet — orchestrator installer, version $(fleet_version_text "$REPO_ROOT/VERSION" 'from a repository copy (no VERSION file)')"
require_ubuntu24
require_sudo
if [ "$REMOVE_ASSISTANT" = 1 ]; then
  [ -z "$MODE" ] && [ "$UPDATE_ASSISTANT" = 0 ] || die "--remove-assistant cannot be combined with --mode or --update-assistant"
  [ -f /etc/systemd/system/soc-assistant.service ] || sudo test -d "$ASSISTANT_ETC" \
    || die "The SIEM AI Assistant is not installed on this host."
  confirm "Remove the SIEM AI Assistant web UI (its services, settings and run logs)? The investigator and the fleet are not changed." \
    || die "aborted"
  command -v jq >/dev/null 2>&1 || sudo apt-get install -y jq >/dev/null
  assistant_remove
  log "SIEM AI Assistant removed."
  exit 0
fi

if [ "$UPDATE_ASSISTANT" = 1 ]; then
  [ -z "$MODE" ] || die "--update-assistant cannot be combined with --mode"
  sudo test -f "$ASSISTANT_ETC/assistant.env" \
    || die "The SIEM AI Assistant is not installed on this host. Install it with --mode investigator or --mode full."
  sudo test -s "$ASSISTANT_ETC/grant.apikey" && sudo test -s "$ASSISTANT_ETC/assistant.crt" \
    || die "The SIEM AI Assistant's certificate or Elastic key is missing. Re-run with --mode to set it up again."
  # Every setting from the installed assistant.env: prompt() asks nothing that is set
  ELASTIC_URL="$(assistant_env_get ELASTIC_URL)"; KIBANA_URL="$(assistant_env_get KIBANA_URL)"
  KIBANA_SPACE="$(assistant_env_get KIBANA_SPACE)"; ELASTIC_CA_CERT="$(assistant_env_get ELASTIC_CA_CERT)"
  ELASTIC_TLS_INSECURE="$(assistant_env_get ELASTIC_TLS_INSECURE)"
  ASSISTANT_PORT="$(assistant_env_get ASSISTANT_PORT)"; ANALYST_SUBNET="$(assistant_env_get ANALYST_SUBNET)"
  NODE_BIN="$(assistant_env_get FLEET_NODE_BIN)"; [ -x "${NODE_BIN:-}" ] || NODE_BIN=""
  [ -n "$ELASTIC_URL" ] && [ -n "$ASSISTANT_PORT" ] \
    || die "$ASSISTANT_ETC/assistant.env lacks ELASTIC_URL or ASSISTANT_PORT. Re-run with --mode to set it up again."
  ASSISTANT_KEEP_CREDENTIALS=1
  investigator_installed || warn "No SIEM AI investigator in $INVESTIGATOR_DIR: Chat, Memory, Settings and Run Analysis need it."
  cat <<EOF

  Update the SIEM AI Assistant from this bundle:
    Installing        : $(fleet_version_text "$REPO_ROOT/VERSION" 'a repository copy')
    Installed now     : $(fleet_version_text "$ASSISTANT_DIR/VERSION")
    Address           : https://$(hostname -I 2>/dev/null | awk '{print $1}'):$ASSISTANT_PORT/ (analysts: ${ANALYST_SUBNET:-asked below})
    Elasticsearch     : $ELASTIC_URL
    Kibana            : ${KIBANA_URL:-none}${KIBANA_SPACE:+ (space $KIBANA_SPACE)}
    Elastic TLS       : $(fleet_tls_desc)
    Kept              : certificate, Elastic key, tuned values in assistant.env
    Not changed       : the SIEM AI investigator, the fleet services
EOF
  confirm_yes "Proceed?" || die "aborted"
  record_run upgrade
  assistant_install
  record_run upgrade finished
  log "SIEM AI Assistant updated."
  exit 0
fi

# A new fleet install (no fleet services yet): some questions default to yes
FLEET_FRESH=0; [ -f /etc/systemd/system/agentic-fleet-report-sink.service ] || FLEET_FRESH=1

[ -x "$REPO_ROOT/siem-investigator/install.sh" ] || die "missing siem-investigator/install.sh — run from the complete bundle or repository."

# A fleet from before the rename: removed (after confirmation), never upgraded
fleet_remove_old_install

# What is installed decides the question
HAS_ASSISTANT=0; [ -f /etc/systemd/system/soc-assistant.service ] && HAS_ASSISTANT=1
if [ -z "$MODE" ] && fleet_installed; then
  echo
  info "Found: AI investigator + fleet dispatch$([ "$HAS_ASSISTANT" = 1 ] && echo ", SIEM AI Assistant"). This run upgrades it"
  info "in place (CA, secrets, queue, ledger and enrolled nodes are kept)."
  info "To update only the web UI instead: ./deploy/install-orchestrator.sh --update-assistant"
  MODE=full
elif [ -z "$MODE" ] && investigator_installed; then
  echo
  info "Found: AI investigator only (no fleet dispatch)$([ "$HAS_ASSISTANT" = 1 ] && echo ", SIEM AI Assistant")."
  _q="Add fleet dispatch (queue the alerts of open AI cases to security nodes)? Answering no only upgrades what is installed"
  if sudo test -f "$FLEET_SETTINGS"; then
    info "An earlier fleet install did not finish; its answers are offered again."
    confirm_default y "$_q" && MODE=full
  else
    confirm_default n "$_q" && MODE=full
  fi
  [ "$MODE" = full ] || info "To add fleet dispatch, run with --mode full."
  [ "$MODE" = full ] || MODE=investigator
fi
if [ -z "$MODE" ]; then
  cat <<'EOF'

  Which components should this orchestrator run?
    1) AI investigator only — correlate and investigate SIEM alerts, open Kibana
       cases. Nothing is dispatched to security nodes.
    2) AI investigator + fleet dispatch — also queue the alerts of open AI cases
       to the security node each case names, and post node findings to the case.
EOF
  read -r -p "Choose 1 or 2 [1]: " _choice
  case "${_choice:-1}" in 1) MODE=investigator ;; 2) MODE=full ;; *) die "choose 1 or 2" ;; esac
fi
case "$MODE" in investigator|full) ;; *) die "--mode must be investigator or full" ;; esac
info "installation option: $MODE"

WANT_ASSISTANT=0
if [ "$HAS_ASSISTANT" = 1 ]; then
  confirm_default y "Update the SIEM AI Assistant web UI too?" && WANT_ASSISTANT=1
else
  # An upgrade does not add a web UI that was declined or removed earlier
  _def=y; if fleet_installed || investigator_installed; then _def=n; fi
  confirm_default "$_def" "Also install the SIEM AI Assistant web UI (analysts sign in with their Elastic accounts)?" && WANT_ASSISTANT=1
fi
if [ "$WANT_ASSISTANT" = 0 ] && [ "$HAS_ASSISTANT" = 0 ]; then
  info "The SIEM AI Assistant web UI is not installed by this run (--ask-all offers it)."
fi
if [ "$WANT_ASSISTANT" = 0 ] && [ "$HAS_ASSISTANT" = 1 ]; then
  warn "The SIEM AI Assistant is installed and will not be updated by this run, so its Chat may lag
    behind the investigator. To remove it: ./deploy/install-orchestrator.sh --remove-assistant"
fi

# ================================================================ settings
if [ "$MODE" = full ]; then
  fleet_require_node
  fleet_paths
  echo
  log "Fleet settings"
  fleet_detect
  KEEP=0
  if { fleet_installed || sudo test -f "$FLEET_SETTINGS"; } && [ -n "$DET_HOSTNAME" ] && [ -n "$DET_IP" ] && [ -n "$DET_SUBNET" ] \
     && [ -n "$DET_EVERY" ] && [ -n "$DET_ELASTIC_URL" ] && [ -n "$DET_KIBANA_URL" ]; then
    fleet_use_detected_elastic
    cat <<EOF
  Fleet settings found on this host:
    Hostname / IP     : $DET_HOSTNAME / $DET_IP
    Other names       : ${DET_EXTRA:-none}
    Fleet networks    : $DET_SUBNET
    Elasticsearch     : $ELASTIC_URL
    Kibana            : $KIBANA_URL${KIBANA_SPACE:+ (space $KIBANA_SPACE)}
    Elastic TLS       : $(fleet_tls_desc)
    Fleet Kibana user : ${DET_KIBANA_USER:-svc-fleet-report-sink}
    Case reporter     : ${DET_REPORTER:-svc-siem-investigator}
    Dispatch interval : every $DET_EVERY min
EOF
    if confirm_default y "Keep these settings?"; then
      KEEP=1
      ORCHESTRATOR_HOSTNAME="$DET_HOSTNAME"; ORCHESTRATOR_IP="$DET_IP"; FLEET_SUBNET_CIDR="$DET_SUBNET"
      ORCHESTRATOR_EXTRA_NAMES="$DET_EXTRA"
      # With --ask-all, asked on their own even when the rest is kept: who may
      # reach the fleet ports, and the names nodes connect by, change as nodes are
      # added (another LAN, remote nodes behind a proxy). Enter keeps each one.
      if [ "$ASK_ALL" = 1 ]; then
      echo
      info "Networks nodes connect from (comma-separated CIDRs): the LAN subnet(s) of local nodes"
      info "and, for remote nodes, the proxy's or VPN's address as this host sees it."
      read -r -p "Fleet networks [$FLEET_SUBNET_CIDR]: " _ans
      [ -n "$_ans" ] && FLEET_SUBNET_CIDR="$_ans"
      info "Other names or addresses nodes use to reach this orchestrator, such as a proxy's DNS"
      info "name (comma-separated; '-' for none)."
      read -r -p "Other names [${ORCHESTRATOR_EXTRA_NAMES:--}]: " _ans
      case "$_ans" in
        "") ;;
        -) ORCHESTRATOR_EXTRA_NAMES="" ;;
        *) ORCHESTRATOR_EXTRA_NAMES="$_ans" ;;
      esac
      else
        info "Kept. To change them: --ask-all (networks: also sudo agentic-fleet-firewall set ...)"
      fi
      FLEET_KIBANA_USER="${DET_KIBANA_USER:-svc-fleet-report-sink}"
      CASE_REPORTER="${DET_REPORTER:-svc-siem-investigator}"; DISPATCH_EVERY_MIN="$DET_EVERY"
    fi
  fi
  if [ "$KEEP" = 0 ]; then
    fleet_forget_elastic
    # Detected values are the defaults; Enter keeps each one
    prompt_default ORCHESTRATOR_HOSTNAME "Orchestrator hostname (certificate SAN)" "${DET_HOSTNAME:-$(hostname -s)}"
    prompt_default ORCHESTRATOR_IP       "Orchestrator IP address (certificate SAN, node URLs)" "${DET_IP:-$(hostname -I 2>/dev/null | awk '{print $1}')}"
    if [ "$ASK_ALL" = 1 ]; then
      info "Other names or addresses nodes may use to reach this orchestrator, such as the DNS"
      info "name of a proxy that remote nodes connect through (comma-separated; '-' for none)."
    fi
    prompt_default ORCHESTRATOR_EXTRA_NAMES "Other names" "${DET_EXTRA:--}"
    [ "$ORCHESTRATOR_EXTRA_NAMES" = - ] && ORCHESTRATOR_EXTRA_NAMES=""
    info "Networks nodes connect from, as this host sees them (comma-separated CIDRs): the LAN"
    info "subnet(s) of local nodes and, for remote nodes, the proxy's or VPN's address here."
    info "Only these reach tcp 8770, 8772-8773. Change later: sudo agentic-fleet-firewall set ..."
    prompt FLEET_SUBNET_CIDR     "Fleet networks" "${DET_SUBNET:-10.0.0.0/24}"
    fleet_prompt_elastic
    prompt_default FLEET_KIBANA_USER     "Kibana user for the fleet's case reads and comments" "${DET_KIBANA_USER:-svc-fleet-report-sink}"
    prompt_default CASE_REPORTER         "Kibana user of the SIEM AI investigator (case reporter)" "${DET_REPORTER:-svc-siem-investigator}"
    prompt_default DISPATCH_EVERY_MIN    "Case dispatch interval, minutes" "${DET_EVERY:-5}"
  fi
  fleet_prompt_dashboards
  fleet_prompt_remediation
  [ "$REMEDIATION_ENABLED" = true ] && fleet_prompt_contain_allow
  [[ "$DISPATCH_EVERY_MIN" =~ ^[1-9][0-9]*$ ]] || die "the dispatch interval must be a whole number of minutes"
  FLEET_SUBNET_CIDR="$(fleet_check_subnets "$FLEET_SUBNET_CIDR")"
  ORCHESTRATOR_EXTRA_NAMES="$(printf '%s' "${ORCHESTRATOR_EXTRA_NAMES:-}" | tr ' ' ',' | tr -s ',' | sed 's/^,//; s/,$//')"
  [[ "$ORCHESTRATOR_EXTRA_NAMES" =~ ^[A-Za-z0-9.:,-]*$ ]] || die "other names: letters, digits, dots, hyphens and colons only, comma-separated"
  if [ -s /etc/agentic-fleet/mcp-tls/report-ingest.token ]; then
    REPORT_INGEST_TOKEN="$(cat /etc/agentic-fleet/mcp-tls/report-ingest.token)"
    info "report-ingest token: existing token kept (nodes already use it)"
  elif [ "$ASK_ALL" != 1 ]; then
    REPORT_INGEST_TOKEN="${REPORT_INGEST_TOKEN:-$(gen_token)}"
  else
    prompt_or_generate REPORT_INGEST_TOKEN "Report-ingest bearer token (shared with every node)" y
  fi
elif [ "$WANT_ASSISTANT" = 1 ]; then
  echo
  log "Settings for the SIEM AI Assistant"
  fleet_detect
  if [ "$HAS_ASSISTANT" = 1 ] && fleet_use_detected_elastic; then
    cat <<EOF
  Elastic settings of the installed assistant:
    Elasticsearch     : $ELASTIC_URL
    Kibana            : $KIBANA_URL${KIBANA_SPACE:+ (space $KIBANA_SPACE)}
    Elastic TLS       : $(fleet_tls_desc)
EOF
    confirm_default y "Keep these settings?" || { fleet_forget_elastic; fleet_prompt_elastic; }
  else
    fleet_prompt_elastic
  fi
fi

[ "$WANT_ASSISTANT" = 1 ] && assistant_ask
if [ "$MODE" = full ] && [ ! -f /etc/agentic-fleet/ca/ca.crt ]; then
  ORGANIZATION="${ORGANIZATION:-}"
  while [ -z "$ORGANIZATION" ]; do
    prompt ORGANIZATION "Organization name for the new fleet CA certificate (its subject O=)"
  done
fi

# ================================================================ review
echo
log "Review"
cat <<EOF
  Installing        : $(fleet_version_text "$REPO_ROOT/VERSION" 'a repository copy')
  Installed now     : $(fleet_version_text "$V02_DIR/VERSION" "$(fleet_version_text "$ASSISTANT_DIR/VERSION")")
EOF
if [ "$MODE" = full ]; then
  cat <<EOF
  Option            : AI investigator + fleet dispatch
  Service account   : $SERVICE_USER (services run as this account)
  Hostname / IP     : $ORCHESTRATOR_HOSTNAME / $ORCHESTRATOR_IP
  Other names       : ${ORCHESTRATOR_EXTRA_NAMES:-none}
  Fleet CA          : $([ -f /etc/agentic-fleet/ca/ca.crt ] && echo "existing (/etc/agentic-fleet/ca)" || echo "new, for $ORGANIZATION")
  Fleet networks    : $FLEET_SUBNET_CIDR (tcp 8770, 8772-8773)
  Elasticsearch     : $ELASTIC_URL
  Kibana            : $KIBANA_URL${KIBANA_SPACE:+ (space $KIBANA_SPACE)}
  Elastic TLS       : $(fleet_tls_desc)
  Fleet Kibana user : $FLEET_KIBANA_USER (role fleet_case_dispatch)
  Cases dispatched  : open/in-progress, tag ai-investigation, reporter $CASE_REPORTER
  Dispatch interval : every $DISPATCH_EVERY_MIN min (a new install enables it after a dry run)
  Report dashboards : $([ "$SHIP_DASHBOARDS" = 1 ] && echo "yes (index agentic-soc-reports, Kibana dashboard)" || echo no)
  Remediation       : $([ "$REMEDIATION_ENABLED" = true ] && echo "on (analysts with the remediator role, from the SIEM AI Assistant)" || echo "OFF: read-only, nodes only investigate (--remediation turns it on)")
  Containment allow : $([ "$REMEDIATION_ENABLED" = true ] && echo "${CONTAIN_ALLOW:-none} (plus this orchestrator, the node's model, DNS, DHCP)" || echo "not used (remediation off)")
  Remediator role   : $([ "$REMEDIATION_ENABLED" = true ] && echo "agentic-fleet-remediator (Elastic role; superusers need no role)" || echo "not used (remediation off)")
  Node.js           : $(node -v) ($NODE_BIN)
EOF
else
  echo "  Option            : AI investigator only (no fleet dispatch)"
  if [ "$WANT_ASSISTANT" = 1 ]; then
    echo "  Elasticsearch     : $ELASTIC_URL"
    echo "  Kibana            : $KIBANA_URL${KIBANA_SPACE:+ (space $KIBANA_SPACE)}"
    echo "  Elastic TLS       : $(fleet_tls_desc)"
  fi
fi
cat <<EOF
  AI Assistant      : $([ "$WANT_ASSISTANT" = 1 ] && echo "yes (https port $ASSISTANT_PORT, analysts from $ANALYST_SUBNET)" || echo no)
  AI investigator   : installed or upgraded by siem-investigator/install.sh. It receives
                      the answers above and the superuser credential, and asks for the
                      model provider
EOF
confirm_yes "Proceed with installation?" || die "aborted"
RUN_ACTION=install; if fleet_installed || investigator_installed; then RUN_ACTION=upgrade; fi
record_run "$RUN_ACTION"
# Saved now, so a re-run after an interruption offers the same answers
[ "$MODE" = full ] && fleet_save_settings

# ================================================================ AI investigator
if [ "$MODE" = full ]; then investigator_offer required; else investigator_offer; fi

if [ "$MODE" = investigator ]; then
  if [ "$WANT_ASSISTANT" = 1 ]; then
    sudo apt-get install -y jq openssl ufw >/dev/null
    fleet_stage_ca
    assistant_install
  fi
  record_run "$RUN_ACTION" finished
  echo
  log "Orchestrator install complete (AI investigator only)."
  cat <<EOF
Next:
  - Check the scheduled jobs and their logs: /var/log/correlate.log, /var/log/investigate.log
  - Review the AI cases in Kibana (Security > Cases, tag ai-investigation)$([ "$WANT_ASSISTANT" = 1 ] && echo " or in the SIEM AI Assistant")
  - To dispatch the AI cases' alerts to security nodes later, re-run with --mode full.
EOF
  exit 0
fi

# ================================================================ full: fleet dispatch
log "Installing apt prerequisites"
sudo apt-get update -y
sudo apt-get install -y curl jq openssl ufw ca-certificates
fleet_stage_ca

# ------------------------------------------------- fleet CA + orchestrator cert
if [ ! -f /etc/agentic-fleet/ca/ca.crt ]; then
  warn "No fleet CA found at /etc/agentic-fleet/ca/ca.crt."
  if confirm_default y "Create a NEW fleet CA on this host? (choose No if the CA lives on a separate provisioning host)"; then
    sudo mkdir -p /etc/agentic-fleet/ca && sudo chown "$USER:$USER" /etc/agentic-fleet/ca
    ( cd /etc/agentic-fleet/ca && umask 077
      openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out ca.key
      openssl req -x509 -new -key ca.key -sha256 -days 1825 -out ca.crt \
        -subj "/CN=Agentic Fleet CA/O=$ORGANIZATION" )
    warn "Protect /etc/agentic-fleet/ca/ca.key (mode 600, back up offline). Only ca.crt is distributed."
  else
    die "Place the fleet CA (ca.crt + ca.key) in /etc/agentic-fleet/ca on this host, then re-run. The registration server needs the key to sign node certificates."
  fi
fi
[ -f /etc/agentic-fleet/ca/ca.key ] || die "/etc/agentic-fleet/ca/ca.key is missing; the registration server needs it to sign node certificates."
ORCH_CRT=/etc/agentic-fleet/mcp-tls/orchestrator.crt
NEW_CERT=1
if [ -f "$ORCH_CRT" ]; then
  # shellcheck disable=SC2046
  MISSING="$(names_missing "$ORCH_CRT" "$ORCHESTRATOR_IP" "$ORCHESTRATOR_HOSTNAME" $(printf '%s' "$ORCHESTRATOR_EXTRA_NAMES" | tr ',' ' ') | paste -sd ' ' -)"
  if [ -n "$MISSING" ]; then
    warn "The orchestrator certificate does not list: $MISSING. Nodes that connect by
    one of those names refuse the connection until it is reissued."
    confirm_default y "Issue a new orchestrator certificate (enrolled nodes accept it: they check it against the fleet CA)?" || NEW_CERT=0
  else
    confirm_default n "An orchestrator certificate exists. Issue a new one? (No keeps it; enrolled nodes accept a new one: they check it against the fleet CA)" || NEW_CERT=0
  fi
fi
if [ "$NEW_CERT" = 0 ]; then
  info "keeping $ORCH_CRT"
else
  log "Issuing orchestrator certificate (serverAuth + clientAuth, SAN=$ORCHESTRATOR_IP/$ORCHESTRATOR_HOSTNAME${ORCHESTRATOR_EXTRA_NAMES:+/$ORCHESTRATOR_EXTRA_NAMES})"
  issue_cert orchestrator "$ORCHESTRATOR_IP" "$ORCHESTRATOR_HOSTNAME" "$ORCHESTRATOR_EXTRA_NAMES"
  install_tls_material orchestrator
fi

# ------------------------------------------------- report-ingest token + enrollment secret
sudo install -m 600 -o "$SERVICE_USER" -g "$SERVICE_USER" /dev/null /etc/agentic-fleet/mcp-tls/report-ingest.token.new
printf '%s' "$REPORT_INGEST_TOKEN" | sudo tee /etc/agentic-fleet/mcp-tls/report-ingest.token.new >/dev/null
sudo mv /etc/agentic-fleet/mcp-tls/report-ingest.token.new /etc/agentic-fleet/mcp-tls/report-ingest.token
if ! sudo test -s /etc/agentic-fleet/enrollment.secret; then
  log "Creating the node enrollment secret (/etc/agentic-fleet/enrollment.secret)"
  sudo install -m 600 -o "$SERVICE_USER" -g "$SERVICE_USER" /dev/null /etc/agentic-fleet/enrollment.secret
  openssl rand -hex 32 | sudo tee /etc/agentic-fleet/enrollment.secret >/dev/null
else
  info "enrollment secret: existing secret kept"
fi

# ------------------------------------------------- code, Elastic objects, units
fleet_install_code
fleet_node_model
fleet_model_relay
fleet_elastic_key
fleet_analyst_ignore
fleet_install_report_sink_code
fleet_write_report_sink_unit
fleet_write_report_sink_dropin
fleet_dashboards
fleet_write_reg_poll_units
fleet_write_case_dispatch
fleet_write_audit
fleet_restart_services
fleet_pin_once
sudo systemctl enable --now agentic-fleet-audit.timer >/dev/null
fleet_install_mint

fleet_firewall

fleet_dispatch_dry_run_and_enable
[ "$WANT_ASSISTANT" = 1 ] && assistant_install
fleet_forget_superuser

if command -v openclaw >/dev/null 2>&1 || [ -x "$HOME/.npm-global/bin/openclaw" ]; then
  warn "OpenClaw is installed on this host. It is not needed for dispatch. If it still schedules
    the soc-alert-poll job, disable it (openclaw cron disable <job-id>), or alerts are dispatched twice."
fi

record_run "$RUN_ACTION" finished
echo
if [ -n "${FLEET_SERVICES_FAILED:-}" ]; then
  warn "Installed, but these fleet services are NOT running:${FLEET_SERVICES_FAILED}. Nodes cannot enroll, poll or
    report until they are. See their messages above, or: journalctl -u <service> -n 30"
fi
log "Orchestrator install complete (AI investigator + fleet dispatch)."
SANS="$(openssl x509 -in /etc/agentic-fleet/mcp-tls/orchestrator.crt -noout -ext subjectAltName 2>/dev/null \
        | tr ',' '\n' | sed -n 's/^ *\(DNS\|IP Address\):\(.*\)$/\2/p' | paste -sd ' ' - || true)"
cat <<EOF
Next:
  - Each node installer needs only two things: this orchestrator's name or address
    (one of: ${SANS:-see /etc/agentic-fleet/mcp-tls/orchestrator.crt}) and the enrollment
    secret (SIEM AI Assistant > AI Fleet > Add a Node, as an administrator, or
    sudo cat /etc/agentic-fleet/enrollment.secret; pass it over a trusted channel).
    The node packages can be downloaded there too.
    Enrollment gives the node the fleet CA, its certificate, the report-ingest token and
    the model defaults, and registers the node's remediation key here.
  - Model offered to nodes: this orchestrator's (/etc/agentic-fleet/node-model.env). Each
    node's installer can choose another, and asks for its own API key.
  - Enrolled nodes appear in:  node $V02_DIR/registration/queue-status.js
  - Watch dispatch:  journalctl -u agentic-fleet-case-dispatch -n 30
  - Node findings appear on each case as comments by $FLEET_KIBANA_USER.
  - Networks allowed to reach the fleet ports: sudo agentic-fleet-firewall show
    (change with: sudo agentic-fleet-firewall set|add|remove CIDR ...)
  - Analyst subnet for the SIEM AI Assistant: sudo agentic-fleet-firewall analyst-subnet
    (change with: sudo agentic-fleet-firewall analyst-subnet set CIDR)
  - Remote nodes behind a proxy or VPN: docs/03-orchestrator-setup.md, "Remote nodes".
EOF
if ! ufw_enforcing; then
  echo
  warn "ufw is not active on this host, so the firewall rules above are saved but NOT enforced:
    any host that can route here reaches tcp 8770 and 8772-8773$([ "$WANT_ASSISTANT" = 1 ] && echo " and the assistant's port").
    Allow SSH first, check what else this host serves (sudo ss -tlnp), then: sudo ufw enable"
fi
