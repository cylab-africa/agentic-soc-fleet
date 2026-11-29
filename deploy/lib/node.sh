# shellcheck shell=bash
# node.sh - shared steps of the v0.2 Linux and macOS node installers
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
    info "  Model          : $LLM_BACKEND $LLM_MODEL at $LLM_URL"
    info "  Enrolled       : $enrolled"
    confirm_yes "Keep these settings? (No asks for each one again)" && KEEP=1
  fi
  if [ "$KEEP" = 0 ]; then
    ask_required NODE_ID "This node's host name, exactly as the SIEM reports it (host.name)" "${NODE_ID:-$(hostname -s)}"
    [[ "$NODE_ID" =~ ^[A-Za-z0-9._-]{1,253}$ ]] || die "invalid host name: $NODE_ID"
    info "Use the orchestrator name or IP address that its certificate lists (its installer printed it)."
    ask_required ORCH "Orchestrator host name or IP address" "$ORCH"
    echo
    info "Model for investigations on this node. Prompts carry command lines, user names and"
    info "addresses, so the URL must be https:// unless the model runs on this machine."
    while :; do
      ask LLM_BACKEND "Model backend (ollama, openai, anthropic, litellm, gemini)" "${LLM_BACKEND:-ollama}"
      LLM_BACKEND="$(lower "$LLM_BACKEND")"
      case "$LLM_BACKEND" in ollama|openai|anthropic|litellm|gemini) break ;; *) warn "Unknown backend." ;; esac
    done
    local def_url="" def_model=""
    case "$LLM_BACKEND" in
      ollama) def_url=http://localhost:11434; def_model=gemma4:31b ;;
      openai) def_url=https://api.openai.com/v1 ;;
      anthropic) def_url=https://api.anthropic.com ;;
      gemini) def_url=https://generativelanguage.googleapis.com/v1beta ;;
    esac
    while :; do
      ask_required LLM_URL "Model URL" "${LLM_URL:-$def_url}"
      url_ok "$LLM_URL" && break
      warn "Plain http:// to another host would send prompts unencrypted. Use https:// (see deploy/setup-ollama-tls.sh)."
    done
    ask_required LLM_MODEL "Model name" "${LLM_MODEL:-$def_model}"
    info 'Model endpoint certificate: "fleet" if it is behind deploy/setup-ollama-tls.sh (fleet CA),'
    info 'a CA file path for another private CA, or blank for a public endpoint (system trusted roots).'
    local ca_def="$LLM_CA_CERT"; [ "$LLM_CA_CERT" = "$TLS_DIR/ca.crt" ] && ca_def=fleet
    ask LLM_CA_IN "Model CA (fleet, a file path, or blank)" "$ca_def"
    case "$LLM_CA_IN" in
      "") LLM_CA_CERT="" ;;
      fleet) LLM_CA_CERT="$TLS_DIR/ca.crt" ;;
      *) [ -f "$LLM_CA_IN" ] || die "file not found: $LLM_CA_IN"; LLM_CA_SRC="$LLM_CA_IN"; LLM_CA_CERT="$TLS_DIR/llm-ca.crt" ;;
    esac
  fi

  NEW_API_KEY=""
  case "$LLM_BACKEND" in openai|anthropic|litellm|gemini)
    if ! as_root test -s "$SECRETS_DIR/llm-api.key" || [ "$KEEP" = 0 ]; then
      while :; do
        ask_secret NEW_API_KEY "Model API key$(as_root test -s "$SECRETS_DIR/llm-api.key" && echo ' (blank keeps the current one)')"
        [ -n "$NEW_API_KEY" ] || as_root test -s "$SECRETS_DIR/llm-api.key" && break
        warn "The $LLM_BACKEND backend needs an API key."
      done
    fi ;;
  esac

  NEW_TOKEN=""
  if ! as_root test -s "$TLS_DIR/report-ingest.token" || [ "$KEEP" = 0 ]; then
    while :; do
      ask_secret NEW_TOKEN "Report-ingest token from the orchestrator$(as_root test -s "$TLS_DIR/report-ingest.token" && echo ' (blank keeps the current one)')"
      [ -n "$NEW_TOKEN" ] || as_root test -s "$TLS_DIR/report-ingest.token" && break
      warn "The token is required to submit reports."
    done
  fi

  # Remediation executor: always installed, dry-run unless made live. Every
  # action also needs an approval minted on the orchestrator with this key.
  NEW_EXEC_KEY=""
  if ! as_root test -s "$CONF_DIR/exec/approval.key" || [ "$KEEP" = 0 ]; then
    while :; do
      ask_secret NEW_EXEC_KEY "Remediation key for $NODE_ID (on the orchestrator: sudo cat /etc/agentic-fleet/exec-keys/$NODE_ID.key)$(as_root test -s "$CONF_DIR/exec/approval.key" && echo ' (blank keeps the current one)')"
      if [ -z "$NEW_EXEC_KEY" ]; then as_root test -s "$CONF_DIR/exec/approval.key" && break
      elif [[ "$NEW_EXEC_KEY" =~ ^[0-9a-fA-F]{64,}$ ]]; then break; fi
      warn "The remediation key is at least 64 hex characters. Create it on the orchestrator first (its installer printed the command)."
      NEW_EXEC_KEY=""
    done
  fi

  DO_ENROLL=0; ENROLL_CA=""; ENROLL_PIN=""; ENROLL_SECRET=""
  if [ "$enrolled" = no ] || [ "${REENROLL:-0}" = 1 ] || { [ "$KEEP" = 0 ] && confirm_no "Enroll this node again (new key and certificate)?"; }; then
    DO_ENROLL=1
    echo
    info "Enrollment. The registration server is verified before the secret is sent: give the fleet"
    info "CA file (ca.crt from the orchestrator) or the server fingerprint its installer printed."
    local v; ask_required v "Fleet CA file path, or the fingerprint (sha256:AA:BB:...)"
    if [[ "$v" =~ ^(sha256:)?([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$ || "$v" =~ ^(sha256:)?[0-9A-Fa-f]{64}$ ]]; then
      ENROLL_PIN="sha256:${v#sha256:}"
    elif [ -f "$v" ]; then ENROLL_CA="$(cd "$(dirname "$v")" && pwd -P)/$(basename "$v")"
    else die "not a file and not a SHA-256 fingerprint: $v"; fi
    ask_secret ENROLL_SECRET "Enrollment secret from the orchestrator (sudo cat /etc/agentic-fleet/enrollment.secret)"
    [ -n "$ENROLL_SECRET" ] || die "the enrollment secret is required"
  fi
}

node_review() {
  echo
  log "Review"
  info "Node host name : $NODE_ID"
  info "Orchestrator   : https://$ORCH:8773/poll (poll), https://$ORCH:8770/mcp (reports)"
  info "Model          : $LLM_BACKEND $LLM_MODEL at $LLM_URL"
  info "Enroll         : $([ "$DO_ENROLL" = 1 ] && echo yes || echo 'no (already enrolled)')"
  info "Node.js        : $NODE_BIN ($("$NODE_BIN" -v))"
  info "Code           : $CODE_DIR (root-owned)"
  info "Settings       : $CONF_DIR (root only)"
  info "Runs as        : root, $1"
  info "Executor       : $([ "${EXEC_MODE:-0}" = 1 ] && echo 'LIVE (approved actions run)' || echo 'dry-run (approved actions are logged, not run)')"
  confirm_yes "Proceed?" || die "aborted"
}

# ------------------------------------------------------------------ files

# Copy the node code from the bundle, root-owned, read-only for others.
node_install_code() {
  local src="$1"
  log "Installing the node code in $CODE_DIR"
  as_root mkdir -p "$CODE_DIR"
  for d in registration node-mcp node-loop node-exec; do
    [ -d "$src/$d" ] || continue
    as_root rm -rf "$CODE_DIR/$d"
    as_root cp -R "$src/$d" "$CODE_DIR/$d"
  done
  as_root cp "$src/package.json" "$CODE_DIR/package.json"
  [ -f "$src/../VERSION" ] && as_root cp "$src/../VERSION" "$CODE_DIR/VERSION"
  if [ -z "$FLEET_ROOT" ]; then
    as_root chown -R 0:0 "$CODE_DIR"
    as_root chmod -R u=rwX,go=rX "$CODE_DIR"
  fi
}

# The executor's key, root-only (asked in node_ask_settings).
node_write_exec_key() {
  as_root install -d -m 700 "$CONF_DIR/exec"
  if [ -n "$NEW_EXEC_KEY" ]; then
    printf '%s\n' "$NEW_EXEC_KEY" | tr 'A-F' 'a-f' | as_root tee "$CONF_DIR/exec/approval.key" >/dev/null
  fi
  NEW_EXEC_KEY=""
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
    echo "REGISTRATION_URL=https://$ORCH:8772/register"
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
    # Loop limits and other settings already in the file are kept.
    if [ "$HAVE_SETTINGS" = 1 ]; then
      as_root grep -E '^(LLM_TIMEOUT|LLM_MAX_TOKENS|OLLAMA_NUM_CTX|NODE_[A-Z_]+|POLL_MAX_CONCURRENT|POLL_REPORT_DEADLINE_MS|POLL_STALE_NOTICE_MS)=' "$ENV_FILE" \
        | grep -Ev '^(NODE_ID|NODE_HOSTNAME)=' || true
    fi
  } > "$tmp"
  as_root install -m 600 "$tmp" "$ENV_FILE"; rm -f "$tmp"
  if [ -n "$NEW_TOKEN" ]; then printf '%s' "$NEW_TOKEN" | as_root tee "$TLS_DIR/report-ingest.token" >/dev/null; as_root chmod 600 "$TLS_DIR/report-ingest.token"; fi
  if [ -n "$NEW_API_KEY" ]; then printf '%s' "$NEW_API_KEY" | as_root tee "$SECRETS_DIR/llm-api.key" >/dev/null; as_root chmod 600 "$SECRETS_DIR/llm-api.key"; fi
  NEW_TOKEN=""; NEW_API_KEY=""
}

node_enroll() {
  [ "$DO_ENROLL" = 1 ] || return 0
  log "Enrolling with the orchestrator"
  local sf="$SECRETS_DIR/enroll.tmp" args
  printf '%s' "$ENROLL_SECRET" | as_root tee "$sf" >/dev/null; as_root chmod 600 "$sf"
  ENROLL_SECRET=""
  [ "${REENROLL:-0}" = 1 ] && as_root rm -f "$TLS_DIR/node.key"
  args=(--url "https://$ORCH:8772/register" --secret-file "$sf" --tls-dir "$TLS_DIR" --hostname "$NODE_ID")
  if [ -n "$ENROLL_CA" ]; then args+=(--ca "$ENROLL_CA"); else args+=(--pin "$ENROLL_PIN"); fi
  if ! as_root "$NODE_BIN" "$CODE_DIR/registration/register-node.js" "${args[@]}"; then
    as_root rm -f "$sf"; die "enrollment failed (see the message above)"
  fi
  as_root rm -f "$sf"
  as_root chmod 600 "$TLS_DIR/node.key"
}

node_check_model() {
  log "Checking the model endpoint"
  if as_root env FLEET_NODE_ENV="$ENV_FILE" FLEET_SECRETS_DIR="$SECRETS_DIR" "$NODE_BIN" "$CODE_DIR/node-loop/check-model.js"; then :
  else warn "Investigations will fail until the model answers; fix the settings and re-run (or: sudo node $CODE_DIR/node-loop/check-model.js)."; fi
}
