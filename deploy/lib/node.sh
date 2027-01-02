# shellcheck shell=bash
# node.sh - shared steps of the Linux and macOS node installers
# (install-node-linux.sh, install-node-macos.sh). Sourced, not executed.
# Bash 3.2 compatible: macOS ships bash 3.2.
#
# The caller sets: CODE_DIR, CONF_DIR, TLS_DIR, SECRETS_DIR, SPOOL_DIR,
# NODE_BIN, and the functions it needs before calling node_* steps.
# Tests only: FLEET_ROOT prefixes every system path, FLEET_DRY_RUN=1 skips
# package managers and service managers, FLEET_SUDO= runs without sudo.

c_reset=$'\033[0m'; c_bold=$'\033[1m'; c_grn=$'\033[32m'; c_ylw=$'\033[33m'; c_red=$'\033[31m'
log()  { printf '%s==>%s %s\n' "$c_grn$c_bold" "$c_reset" "$*"; }
info() { printf '    %s\n' "$*"; }
warn() { printf '%s[!]%s %s\n' "$c_ylw" "$c_reset" "$*" >&2; }
die()  { printf '%s[x]%s %s\n' "$c_red" "$c_reset" "$*" >&2; exit 1; }

FLEET_ROOT="${FLEET_ROOT:-}"
DRY="${FLEET_DRY_RUN:-0}"
if [ "$(id -u)" -eq 0 ]; then SUDO=""; else SUDO="sudo"; fi
SUDO="${FLEET_SUDO-$SUDO}"
as_root() { if [ -n "$SUDO" ]; then sudo "$@"; else "$@"; fi; }

ask() {        # ask VAR "Question" [default]
  local __v __d="${3:-}"
  if [ -n "$__d" ]; then read -r -p "$2 [$__d]: " __v || true; else read -r -p "$2: " __v || true; fi
  [ -n "$__v" ] || __v="$__d"
  printf -v "$1" '%s' "$__v"
}
ask_required() { while :; do ask "$@"; eval "[ -n \"\${$1}\" ]" && return 0; warn "A value is required."; done; }
ask_secret() { # ask_secret VAR "Question"
  local __v; read -r -s -p "$2: " __v || true; echo; printf -v "$1" '%s' "$__v"
}
confirm_yes() { local a; read -r -p "$1 [Y/n]: " a || true; case "$a" in [nN]*) return 1 ;; *) return 0 ;; esac; }
confirm_no()  { local a; read -r -p "$1 [y/N]: " a || true; case "$a" in [yY]*) return 0 ;; *) return 1 ;; esac; }
lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

# KEY=VALUE from a root-only settings file.
kv() { as_root sed -n "s/^$2=//p" "$1" 2>/dev/null | tail -1; }

# The investigator's rule: https:// unless the model runs on this machine.
url_ok() {
  case "$1" in
    https://?*) return 0 ;;
    http://localhost|http://localhost[:/]*|http://127.*|http://\[::1\]*) return 0 ;;
    *) return 1 ;;
  esac
}

# Node.js 22.5 or later (the executor's approval log uses node:sqlite), owned by root and not writable by anyone else (the
# service runs it as root, so a user-writable runtime would let that user
# change what root executes).
node_owner_ok() {
  local cur o m
  cur="$(cd "$(dirname "$1")" && pwd -P)/$(basename "$1")"
  [ -L "$cur" ] && cur="$(cd "$(dirname "$cur")" && cd "$(dirname "$(readlink "$cur")")" && pwd -P)/$(basename "$(readlink "$cur")")"
  while :; do
    [ -e "$cur" ] || { NODE_OWNER_PROBLEM="$cur does not exist"; return 1; }
    if stat -c '%u' / >/dev/null 2>&1; then o="$(stat -c '%u' "$cur")"; m="$(stat -c '%a' "$cur")"
    else o="$(stat -f '%u' "$cur")"; m="$(stat -f '%p' "$cur")"; m="${m: -4}"; fi
    [ "$o" = 0 ] || { NODE_OWNER_PROBLEM="$cur is owned by uid $o, not root"; return 1; }
    if [ $(( 8#$m & 8#022 )) -ne 0 ] && ! { [ -d "$cur" ] && [ $(( 8#$m & 8#1000 )) -ne 0 ]; }; then
      NODE_OWNER_PROBLEM="$cur can be changed by users other than root (mode $m)"; return 1
    fi
    [ "$cur" = / ] && return 0
    cur="$(dirname "$cur")"
  done
}
node_version_ok() {
  local v maj min; v="$("$1" -v 2>/dev/null | sed 's/^v//')"
  maj="${v%%.*}"; min="${v#*.}"; min="${min%%.*}"
  [[ "$maj" =~ ^[0-9]+$ && "$min" =~ ^[0-9]+$ ]] && { [ "$maj" -gt 22 ] || { [ "$maj" -eq 22 ] && [ "$min" -ge 5 ]; }; }
}

# Records this run in $CONF_DIR/install-times, so the fleet's own install or upgrade
# is not taken for tampering: the node's investigations and, through its polls, the
# orchestrator's read it. node_record_run install|upgrade|uninstall [finished]
# (the end is - until the run finishes; the last 20 runs are kept).
INSTALL_STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
node_record_run() {
  local f="$CONF_DIR/install-times" end=- ver tmp
  [ "${2:-}" = finished ] && end="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  ver="$(head -n1 "${BUNDLE:-.}/VERSION" 2>/dev/null | tr -cd 'A-Za-z0-9._+-' || true)"
  tmp="$(mktemp)"
  { as_root cat "$f" 2>/dev/null | grep -v "^$INSTALL_STARTED " | tail -n 19 || true
    echo "$INSTALL_STARTED $end $1${ver:+ $ver}"; } > "$tmp"
  as_root mkdir -p "$CONF_DIR"
  as_root install -m 644 "$tmp" "$f" || warn "could not record this run in $f"
  rm -f "$tmp"
}

# ------------------------------------------------------------------ settings

ENV_FILE=""; HAVE_SETTINGS=0; KEEP=0
node_load_settings() {
  ENV_FILE="$CONF_DIR/node.env"
  NODE_ID=""; ORCH=""; LLM_BACKEND=ollama; LLM_URL=""; LLM_MODEL=""; LLM_CA_CERT=""; POLL_INTERVAL=300
  if as_root test -f "$ENV_FILE"; then
    HAVE_SETTINGS=1
    NODE_ID="$(kv "$ENV_FILE" NODE_ID)"
    ORCH="$(kv "$ENV_FILE" POLL_URL | sed -n 's#^https://\([^/]*\):8773/.*#\1#p')"
    LLM_BACKEND="$(kv "$ENV_FILE" LLM_BACKEND)"; LLM_URL="$(kv "$ENV_FILE" LLM_URL)"
    LLM_MODEL="$(kv "$ENV_FILE" LLM_MODEL)"; LLM_CA_CERT="$(kv "$ENV_FILE" LLM_CA_CERT)"
    POLL_INTERVAL="$(kv "$ENV_FILE" POLL_INTERVAL)"; POLL_INTERVAL="${POLL_INTERVAL:-300}"
  fi
}

node_ask_settings() {
  local enrolled=no
  as_root test -s "$TLS_DIR/node.crt" && enrolled=yes
  if [ "$HAVE_SETTINGS" = 1 ]; then
    info "existing node settings in $ENV_FILE:"
    info "  Node host name : $NODE_ID"
    info "  Orchestrator   : $ORCH"
    info "  Enrolled       : $enrolled"
    confirm_yes "Keep this host name and orchestrator? (No asks for them again; the model is asked separately)" && KEEP=1
  fi
  if [ "$KEEP" = 0 ]; then
    ask_required NODE_ID "This node's host name, exactly as the SIEM reports it (host.name)" "${NODE_ID:-$(hostname -s)}"
    [[ "$NODE_ID" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$ ]] || die "invalid host name: $NODE_ID"
    info "Use the orchestrator name or IP address that its certificate lists (its installer printed them)."
    ask_required ORCH "Orchestrator host name or IP address" "$ORCH"
  fi
  # The model is its own question, whatever was kept above: always asked when
  # none is set, otherwise only if the operator wants to change it. Its
  # questions come after enrollment, which brings the orchestrator's defaults.
  ASK_MODEL=0
  if [ -z "$LLM_URL" ] && [ "$LLM_BACKEND" != fleet ]; then
    info "Model: not set yet (asked after you proceed)"
    ASK_MODEL=1
  else
    info "Model: $(model_text)"
    confirm_no "Change the model (backend, URL, name, API key)?" && ASK_MODEL=1
  fi

  DO_ENROLL=0; ENROLL_SECRET=""
  if [ "$enrolled" = no ] || [ "${REENROLL:-0}" = 1 ] || { [ "$KEEP" = 0 ] && confirm_no "Enroll this node again (new key, certificate and remediation key)?"; }; then
    DO_ENROLL=1
    echo
    info "Enrollment needs only the enrollment secret. It proves the orchestrator is genuine before"
    info "anything is sent, and brings the fleet CA, this node's certificate, the report-ingest"
    info "token and the model defaults."
    ask_secret ENROLL_SECRET "Enrollment secret from the orchestrator (sudo cat /etc/agentic-fleet/enrollment.secret)"
    [ -n "$ENROLL_SECRET" ] || die "the enrollment secret is required"
  fi
}

# Model settings, after enrollment. A node uses the orchestrator's model provider
# and model (what enrollment brought) unless the operator picks another. The API
# key never comes from the orchestrator: it is asked here, unless the node keeps
# the model it has.
# The model in one line: the relay, or the backend, model and URL
model_text() {
  if [ "$LLM_BACKEND" = fleet ]; then echo "the orchestrator's relay (${LLM_MODEL:-its model}; no API key on this node)"
  else echo "$LLM_BACKEND $LLM_MODEL at $LLM_URL"; fi
}

node_ask_model() {
  local d_backend="" d_url="" d_model="" d_ca="" k v
  OLD_BACKEND="$LLM_BACKEND"
  local use_offer=0
  if [ "$ASK_MODEL" = 1 ] && as_root test -s "$CONF_DIR/model-defaults.json"; then
    while IFS='=' read -r k v; do
      case "$k" in LLM_BACKEND) d_backend="$v" ;; LLM_URL) d_url="$v" ;; LLM_MODEL) d_model="$v" ;; LLM_CA_CERT) d_ca="$v" ;; esac
    done < <(as_root "$NODE_BIN" -e '
      const d = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")) || {};
      for (const k of ["LLM_BACKEND", "LLM_URL", "LLM_MODEL", "LLM_CA_CERT"])
        if (typeof d[k] === "string" && /^[^\n=]*$/.test(d[k]) && d[k]) console.log(k + "=" + d[k]);' "$CONF_DIR/model-defaults.json" 2>/dev/null || true)
    [ -n "$d_url" ] && d_backend="${d_backend:-ollama}"
  fi
  if [ "$(lower "$d_backend")" = fleet ]; then
    echo
    info "The orchestrator relays its model (${d_model:-its model}): this node sends its model calls"
    info "through the orchestrator and holds no model provider key."
    confirm_no "Use a different model provider or model on this node?" || use_offer=2
  elif [ -n "$d_backend" ]; then
    echo
    info "The orchestrator's model: $d_backend ${d_model:-(no model name)}${d_url:+ at $d_url}"
    confirm_no "Use a different model provider or model on this node?" || use_offer=1
  fi
  if [ "$use_offer" = 2 ]; then
    # The relay: the URL is the poll server's /model, derived from POLL_URL
    LLM_BACKEND=fleet; LLM_URL=""; LLM_MODEL="${d_model:-orchestrator}"; LLM_CA_CERT=""
  elif [ "$use_offer" = 1 ]; then
    LLM_BACKEND="$(lower "$d_backend")"; LLM_URL="$d_url"
    if [ -z "$LLM_URL" ] && [ "$LLM_BACKEND" = ollama ]; then
      info "The orchestrator's Ollama answers only on the orchestrator (deploy/setup-ollama-tls.sh there"
      info "opens it to nodes). Enter the URL this node reaches Ollama at."
    fi
    while ! url_ok "$LLM_URL"; do
      [ -z "$LLM_URL" ] || warn "Plain http:// to another host would send prompts unencrypted. Use https:// (see deploy/setup-ollama-tls.sh)."
      ask_required LLM_URL "Model URL" ""
    done
    LLM_MODEL="$d_model"
    [ -n "$LLM_MODEL" ] || ask_required LLM_MODEL "Model name" ""
    case "$d_ca" in
      fleet) LLM_CA_CERT="$TLS_DIR/ca.crt" ;;
      private)
        ask LLM_CA_IN "CA certificate file of the model server (blank for a public CA)" ""
        LLM_CA_CERT=""
        if [ -n "$LLM_CA_IN" ]; then
          [ -f "$LLM_CA_IN" ] || die "file not found: $LLM_CA_IN"
          LLM_CA_SRC="$LLM_CA_IN"; LLM_CA_CERT="$TLS_DIR/llm-ca.crt"
        fi ;;
      *) LLM_CA_CERT="" ;;
    esac
  elif [ "$ASK_MODEL" = 1 ]; then
    echo
    info "Model for investigations on this node. Prompts carry command lines, user names and"
    info "addresses, so the URL must be https:// unless the model runs on this machine."
    while :; do
      ask LLM_BACKEND "Model backend (fleet = the orchestrator's relay, ollama, litellm, anthropic, openai, gemini, xai/grok, deepseek, moonshot/kimi, mistral, qwen, groq, openrouter, together, fireworks, bedrock)" "${d_backend:-${LLM_BACKEND:-ollama}}"
      LLM_BACKEND="$(lower "$LLM_BACKEND")"
      case "$LLM_BACKEND" in
        fleet) LLM_URL=""; LLM_MODEL="${d_model:-orchestrator}"; LLM_CA_CERT=""; NEW_API_KEY=""; return 0 ;;   # the relay needs no key; init it before the early return (set -u)
        ollama|litellm|anthropic|openai|gemini|xai|grok|deepseek|moonshot|kimi|mistral|qwen|groq|openrouter|together|fireworks|bedrock) break ;;
        *) warn "Unknown backend." ;;
      esac
    done
    local def_url="" def_model=""
    # Cloud providers using their OpenAI-compatible endpoint prefill a default
    # base URL; bedrock is region-scoped, so it has none and must be entered.
    case "$LLM_BACKEND" in
      ollama) def_url=http://localhost:11434; def_model=gemma4:31b ;;
      openai) def_url=https://api.openai.com/v1 ;;
      anthropic) def_url=https://api.anthropic.com ;;
      gemini) def_url=https://generativelanguage.googleapis.com/v1beta ;;
      xai|grok) def_url=https://api.x.ai/v1 ;;
      deepseek) def_url=https://api.deepseek.com/v1 ;;
      moonshot|kimi) def_url=https://api.moonshot.ai/v1 ;;
      mistral) def_url=https://api.mistral.ai/v1 ;;
      qwen) def_url=https://dashscope-intl.aliyuncs.com/compatible-mode/v1 ;;
      groq) def_url=https://api.groq.com/openai/v1 ;;
      openrouter) def_url=https://openrouter.ai/api/v1 ;;
      together) def_url=https://api.together.xyz/v1 ;;
      fireworks) def_url=https://api.fireworks.ai/inference/v1 ;;
    esac
    if [ -n "$d_url" ] && [ "$LLM_BACKEND" = "${d_backend:-ollama}" ]; then
      def_url="$d_url"; [ -n "$d_model" ] && def_model="$d_model"
    elif [ -n "$LLM_URL" ] && [ "$DO_ENROLL" = 0 ]; then
      def_url="$LLM_URL"; [ -n "$LLM_MODEL" ] && def_model="$LLM_MODEL"
    fi
    while :; do
      ask_required LLM_URL "Model URL" "$def_url"
      url_ok "$LLM_URL" && break
      warn "Plain http:// to another host would send prompts unencrypted. Use https:// (see deploy/setup-ollama-tls.sh)."
    done
    ask_required LLM_MODEL "Model name" "$def_model"
    info 'Model endpoint certificate: "fleet" if it is behind deploy/setup-ollama-tls.sh (fleet CA),'
    info 'a CA file path for another private CA, or blank for a public endpoint (system trusted roots).'
    local ca_def="$LLM_CA_CERT"; [ "$LLM_CA_CERT" = "$TLS_DIR/ca.crt" ] && ca_def=fleet
    [ -n "$d_url" ] && [ "$LLM_URL" = "$d_url" ] && [ "$d_ca" != private ] && ca_def="${d_ca:-$ca_def}"
    ask LLM_CA_IN "Model CA (fleet, a file path, or blank)" "$ca_def"
    case "$LLM_CA_IN" in
      "") LLM_CA_CERT="" ;;
      fleet) LLM_CA_CERT="$TLS_DIR/ca.crt" ;;
      *) [ -f "$LLM_CA_IN" ] || die "file not found: $LLM_CA_IN"; LLM_CA_SRC="$LLM_CA_IN"; LLM_CA_CERT="$TLS_DIR/llm-ca.crt" ;;
    esac
  fi

  NEW_API_KEY=""
  # Every backend except ollama and the orchestrator's relay needs an API key.
  case "$LLM_BACKEND" in
    ollama|fleet) ;;
    *)
      warn "With its own model key, this node sends real addresses, host names, user names and command"
      warn "lines to $LLM_BACKEND, and the key is stored on this host. The orchestrator's model relay hides"
      warn "them and needs no key here: turn it on with install-orchestrator.sh --model-relay."
      # A key for another provider is not offered: it would only be refused
      local keep=0
      as_root test -s "$SECRETS_DIR/llm-api.key" && [ "$LLM_BACKEND" = "$OLD_BACKEND" ] && keep=1
      # Keeping the model keeps its key
      while [ "$ASK_MODEL" = 1 ] || [ "$keep" = 0 ]; do
        ask_secret NEW_API_KEY "$LLM_BACKEND API key$([ "$keep" = 1 ] && echo ' (blank keeps the current one)')"
        { [ -n "$NEW_API_KEY" ] || [ "$keep" = 1 ]; } && break
        warn "The $LLM_BACKEND backend needs an API key."
      done ;;
  esac
}

node_review() {
  echo
  log "Review"
  info "Installing     : $(fleet_version_text "${BUNDLE:-.}/VERSION" 'a repository copy')"
  info "Installed now  : $(fleet_version_text "$CODE_DIR/VERSION")"
  info "Node host name : $NODE_ID"
  info "Orchestrator   : https://$ORCH:8773/poll (poll), https://$ORCH:8770/mcp (reports)"
  if [ "$ASK_MODEL" = 1 ]; then info "Model          : $([ "$DO_ENROLL" = 1 ] && echo "the orchestrator's, unless you choose another after enrollment" || echo "asked after you proceed")"
  else info "Model          : $(model_text)"; fi
  info "Enroll         : $([ "$DO_ENROLL" = 1 ] && echo 'yes (CA, certificate, token and model defaults from the orchestrator)' || echo 'no (already enrolled)')"
  info "Node.js        : $NODE_BIN ($("$NODE_BIN" -v))"
  info "Code           : $CODE_DIR (root-owned)"
  info "Settings       : $CONF_DIR (root only)"
  info "Runs as        : root, $1"
  if [ "${REMEDIATION:-true}" = false ]; then info "Remediation    : OFF, investigation-only (no executor; --remediation turns it on)"
  else info "Remediation    : on; executor $(node_exec_mode_text)"; fi
  confirm_yes "Proceed?" || die "aborted"
}

# ------------------------------------------------------------------ files

# Copy the node code from the bundle, root-owned, read-only for others.
node_install_code() {
  local src="$1"
  log "Installing the node code in $CODE_DIR"
  RUN_ACTION=install; [ "$HAVE_SETTINGS" = 1 ] && RUN_ACTION=upgrade
  node_record_run "$RUN_ACTION"
  as_root mkdir -p "$CODE_DIR"
  # Flat, as on Windows: the subfolders of earlier installs and the previous
  # files go (the macOS runtime/ folder stays).
  local d
  for d in registration node-mcp node-loop node-exec; do as_root rm -rf "$CODE_DIR/$d"; done
  as_root find "$CODE_DIR" -maxdepth 1 -type f -delete
  as_root cp "$src/"*.js "$src/"*.json "$CODE_DIR/"
  [ -f "$src/pf-anchor.conf" ] && as_root cp "$src/pf-anchor.conf" "$CODE_DIR/"
  [ -f "$src/../VERSION" ] && as_root cp "$src/../VERSION" "$CODE_DIR/VERSION"
  if [ -z "$FLEET_ROOT" ]; then
    as_root chown -R 0:0 "$CODE_DIR"
    as_root chmod -R u=rwX,go=rX "$CODE_DIR"
  fi
}

# Remediation on this node (REMEDIATION_ENABLED in node.env). true (default)
# installs the remediation executor; false makes the node investigation-only:
# no executor, and the poll client refuses any remediation it is sent.
# --no-remediation / --remediation change it; a re-run keeps the earlier choice.
REMEDIATION="${REMEDIATION:-}"
node_remediation_choice() {
  local old
  old="$(as_root sed -n 's/^REMEDIATION_ENABLED=//p' "$CONF_DIR/node.env" 2>/dev/null | tail -n1 || true)"
  case "${REMEDIATION:-${old:-true}}" in
    false|0|no|off) REMEDIATION=false ;;
    *) REMEDIATION=true ;;
  esac
  if [ "$REMEDIATION" = false ]; then
    EXEC_MODE=dry-run
    info "Remediation: OFF. This node is investigation-only: no remediation executor is installed."
  fi
}

# The executor's mode (EXEC_MODE in its unit or plist):
#   orchestrator  (default) each approved request runs live or dry-run as the
#                 orchestrator signed it; administrators switch the whole fleet
#                 in the SIEM AI Assistant's Settings tab
#   dry-run       pinned on this host: nothing ever changes here, whatever the
#                 orchestrator says (--exec-dry-run)
# --exec-follow (or the older --exec-live) returns a pinned host to following
# the orchestrator. A re-run keeps the host's mode; an executor installed by an
# older installer (no EXEC_MODE) follows the orchestrator from now on.
node_exec_mode_choice() {
  local old="$1"
  case "$old" in orchestrator|dry-run) ;; *) old=orchestrator ;; esac
  EXEC_MODE="${EXEC_MODE:-$old}"
  if [ "$EXEC_MODE" = dry-run ] && [ "$old" != dry-run ]; then
    info "Executor: pinned to dry-run on this host (--exec-follow undoes it)"
  elif [ "$EXEC_MODE" = orchestrator ] && [ "$old" = dry-run ]; then
    info "Executor: follows the orchestrator again (live or dry-run as set in the SIEM AI Assistant)"
  fi
}

node_exec_mode_text() {
  if [ "${EXEC_MODE:-orchestrator}" = orchestrator ]; then
    echo "follows the orchestrator (live or dry-run, set in the SIEM AI Assistant's Settings tab)"
  else
    echo "dry-run, pinned on this host (--exec-follow to follow the orchestrator)"
  fi
}

# Removing the executor from a contained host would leave its firewall rules
# with nothing to release them: release the host first.
node_refuse_if_contained() {
  local f="$1"
  if as_root test -f "$f" && as_root grep -q '"contained": *true' "$f" 2>/dev/null; then
    die "this host is contained. Release it from the SIEM AI Assistant (Remediate > Release host) before turning remediation off."
  fi
}

# Protected objects the remediation executor always refuses to touch, on top
# of its built-in list (root, the fleet's and Elastic's own services, system
# directories...). Comma-separated; a re-run keeps values already in node.env.
#   PROTECTED_ACCOUNTS  the administrator who ran this installer, so a
#                       remediation cannot lock out the person who set it up
#   PROTECTED_SERVICES  sshd (remote administration)
#   SECURITY_AGENTS     what restore_security_agent may re-enable
node_protected_settings() {
  local k v def_accounts def_services def_agents
  def_accounts="${SUDO_USER:-}"
  [ "$def_accounts" = root ] && def_accounts=""
  if [ "$(uname -s)" = Darwin ]; then
    def_services="com.openssh.sshd,sshd"; def_agents="co.elastic.elastic-agent,co.elastic.endpoint"
  else
    def_services="sshd,ssh"; def_agents="elastic-agent,auditd"
  fi
  echo "# Never touched by remediation, whatever the approval (comma-separated; see docs/09)"
  for k in PROTECTED_ACCOUNTS PROTECTED_SERVICES SECURITY_AGENTS; do
    v="$(as_root sed -n "s/^$k=//p" "$ENV_FILE" 2>/dev/null | tail -n1 || true)"
    if [ -z "$v" ] && ! as_root grep -q "^$k=" "$ENV_FILE" 2>/dev/null; then
      case "$k" in
        PROTECTED_ACCOUNTS) v="$def_accounts" ;;
        PROTECTED_SERVICES) v="$def_services" ;;
        SECURITY_AGENTS) v="$def_agents" ;;
      esac
    fi
    echo "$k=$v"
  done
}

# The audit rules in force at install, which restore_audit_policy re-applies
# after an attacker clears or weakens them. Kept if already captured (a re-run
# must not adopt rules an attacker left behind); delete the file to re-capture.
node_capture_audit_baseline() {
  local dir="$1" tmp
  command -v auditctl >/dev/null 2>&1 || { info "Audit baseline: auditctl not installed (restore_audit_policy will refuse)"; return 0; }
  as_root test -s "$dir/baseline/audit.rules" && { info "Audit baseline: kept ($dir/baseline/audit.rules)"; return 0; }
  [ "$DRY" = 1 ] && return 0
  tmp="$(mktemp)"
  as_root auditctl -l 2>/dev/null | grep -v '^No rules' > "$tmp" || true
  as_root install -d -m 700 "$dir/baseline"
  as_root install -m 600 "$tmp" "$dir/baseline/audit.rules"; rm -f "$tmp"
  info "Audit baseline: $(wc -l < "$dir/baseline/audit.rules" 2>/dev/null || echo 0) rules saved for restore_audit_policy"
}

# The executor's key, root-only. Enrollment generates it here and registers
# it with the orchestrator, which mints approvals with it.
node_write_exec_key() {
  as_root install -d -m 700 "$CONF_DIR/exec"
  as_root test -s "$CONF_DIR/exec/approval.key" \
    || die "no remediation key in $CONF_DIR/exec: re-run with --reenroll to create and register one"
  as_root chmod 600 "$CONF_DIR/exec/approval.key"
  [ -n "$FLEET_ROOT" ] || as_root chown -R 0:0 "$CONF_DIR/exec"
}

# Write node.env and the secrets, root-only.
node_write_settings() {
  log "Writing settings and secrets in $CONF_DIR"
  as_root mkdir -p "$CONF_DIR" "$TLS_DIR" "$SECRETS_DIR" "$SPOOL_DIR"
  as_root chmod 700 "$TLS_DIR" "$SECRETS_DIR" "$SPOOL_DIR"
  as_root chmod 755 "$CONF_DIR"
  [ -n "${LLM_CA_SRC:-}" ] && as_root install -m 644 "$LLM_CA_SRC" "$LLM_CA_CERT"
  local tmp; tmp="$(mktemp)"
  {
    echo "# Agentic Security Fleet node settings (written by the node installer; re-run it to change them)."
    echo "NODE_ID=$NODE_ID"
    echo "NODE_HOSTNAME=$NODE_ID"
    echo "REGISTRATION_URL=https://$ORCH:8772"
    echo "POLL_URL=https://$ORCH:8773/poll"
    echo "REPORT_URL=https://$ORCH:8770/mcp"
    echo "POLL_INTERVAL=$POLL_INTERVAL"
    echo "TASK_SPOOL_DIR=$SPOOL_DIR"
    echo "MCP_TLS_DIR=$TLS_DIR"
    echo "FLEET_SECRETS_DIR=$SECRETS_DIR"
    echo "LLM_BACKEND=$LLM_BACKEND"
    echo "LLM_URL=$LLM_URL"
    echo "LLM_MODEL=$LLM_MODEL"
    echo "LLM_CA_CERT=$LLM_CA_CERT"
    echo "# false: investigation-only (no remediation executor; remediations are refused)"
    echo "REMEDIATION_ENABLED=${REMEDIATION:-true}"
    node_protected_settings
    # Loop limits and other settings already in the file are kept.
    if [ "$HAVE_SETTINGS" = 1 ]; then
      as_root grep -E '^(LLM_TIMEOUT|LLM_MAX_TOKENS|OLLAMA_NUM_CTX|NODE_[A-Z_]+|POLL_MAX_CONCURRENT|POLL_REPORT_DEADLINE_MS|POLL_STALE_NOTICE_MS)=' "$ENV_FILE" \
        | grep -Ev '^(NODE_ID|NODE_HOSTNAME)=' || true
    fi
  } > "$tmp"
  as_root install -m 600 "$tmp" "$ENV_FILE"; rm -f "$tmp"
  if [ -n "${NEW_API_KEY:-}" ]; then printf '%s' "$NEW_API_KEY" | as_root tee "$SECRETS_DIR/llm-api.key" >/dev/null; as_root chmod 600 "$SECRETS_DIR/llm-api.key"; fi
  # On the orchestrator's relay this node needs no provider key: remove an old one
  if [ "$LLM_BACKEND" = fleet ] && as_root test -e "$SECRETS_DIR/llm-api.key"; then
    as_root rm -f "$SECRETS_DIR/llm-api.key"; info "Removed the model API key from this node (it uses the orchestrator's relay)"
  fi
  NEW_API_KEY=""
}

node_enroll() {
  [ "$DO_ENROLL" = 1 ] || return 0
  log "Enrolling with the orchestrator"
  as_root mkdir -p "$CONF_DIR" "$TLS_DIR" "$SECRETS_DIR"
  as_root chmod 700 "$TLS_DIR" "$SECRETS_DIR"
  local sf="$SECRETS_DIR/enroll.tmp"
  printf '%s' "$ENROLL_SECRET" | as_root tee "$sf" >/dev/null; as_root chmod 600 "$sf"
  ENROLL_SECRET=""
  [ "${REENROLL:-0}" = 1 ] && as_root rm -f "$TLS_DIR/node.key"
  if ! as_root "$NODE_BIN" "$CODE_DIR/register-node.js" --url "https://$ORCH:8772" \
       --secret-file "$sf" --tls-dir "$TLS_DIR" --hostname "$NODE_ID" \
       --exec-key-file "$CONF_DIR/exec/approval.key" --defaults-file "$CONF_DIR/model-defaults.json"; then
    as_root rm -f "$sf"; die "enrollment failed (see the message above)"
  fi
  as_root rm -f "$sf"
  as_root chmod 600 "$TLS_DIR/node.key"
}

node_check_model() {
  log "Checking the model endpoint"
  if as_root env FLEET_NODE_ENV="$ENV_FILE" FLEET_SECRETS_DIR="$SECRETS_DIR" "$NODE_BIN" "$CODE_DIR/check-model.js"; then :
  else warn "Investigations will fail until the model answers; fix the settings and re-run (or: sudo node $CODE_DIR/check-model.js)."; fi
}

# "v0.3-4abaaf2 (built 2026-12-14 09:41 UTC)" from a bundle's or an install's
# VERSION file (line 1: the version, line 2: "built ..."), or the fallback.
fleet_version_text() {
  local f="$1" none="${2:-none}" v b
  v="$(head -n1 "$f" 2>/dev/null | tr -cd 'A-Za-z0-9._+-' || true)"
  b="$(sed -n '2s/^built //p' "$f" 2>/dev/null | tr -cd 'A-Za-z0-9 :.-' || true)"
  if [ -n "$v" ]; then echo "$v${b:+ (built $b)}"; else echo "$none"; fi
}
