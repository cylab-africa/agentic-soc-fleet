# shellcheck shell=bash
# common.sh — shared helpers for the Agentic SOC Fleet installers.
# Sourced by install-orchestrator.sh and install-security-node.sh.
# Not meant to be executed directly.

set -euo pipefail

# ---------- output ----------
c_reset=$'\033[0m'; c_bold=$'\033[1m'; c_grn=$'\033[32m'; c_ylw=$'\033[33m'; c_red=$'\033[31m'
log()  { printf '%s==>%s %s\n' "$c_grn$c_bold" "$c_reset" "$*"; }
info() { printf '    %s\n' "$*"; }
warn() { printf '%s[!]%s %s\n' "$c_ylw" "$c_reset" "$*" >&2; }
die()  { printf '%s[x]%s %s\n' "$c_red" "$c_reset" "$*" >&2; exit 1; }

# ---------- environment checks ----------
require_ubuntu24() {
  [ -r /etc/os-release ] || die "cannot read /etc/os-release"
  . /etc/os-release
  [ "${ID:-}" = "ubuntu" ] || warn "This installer targets Ubuntu; detected ID=${ID:-unknown}."
  case "${VERSION_ID:-}" in
    24.*) : ;;
    *) warn "Targeted at Ubuntu 24.04; detected VERSION_ID=${VERSION_ID:-unknown}. Continuing." ;;
  esac
}
require_sudo() {
  if [ "$(id -u)" -eq 0 ]; then
    warn "Running as root. Run as the service account with sudo instead, or pass SERVICE_USER explicitly."
  fi
  sudo -v || die "This installer needs sudo."
}

# ---------- prompting ----------
# prompt VAR "Question" ["default"]  -> sets global $VAR (keeps existing non-empty value)
prompt() {
  local __var="$1" __q="$2" __def="${3:-}" __cur __ans
  __cur="$(eval "printf '%s' \"\${$__var:-}\"")"
  [ -n "$__cur" ] && { info "$__q = $__cur (preset)"; return; }
  if [ -n "$__def" ]; then read -r -p "$__q [$__def]: " __ans; __ans="${__ans:-$__def}"
  else read -r -p "$__q: " __ans; fi
  printf -v "$__var" '%s' "$__ans"
}
# prompt_secret VAR "Question"  -> hidden input
prompt_secret() {
  local __var="$1" __q="$2" __ans
  local __cur; __cur="$(eval "printf '%s' \"\${$__var:-}\"")"
  [ -n "$__cur" ] && { info "$__q = (preset, hidden)"; return; }
  read -r -s -p "$__q: " __ans; echo
  printf -v "$__var" '%s' "$__ans"
}
confirm() { local a; read -r -p "$1 [y/N]: " a; [[ "$a" =~ ^[Yy]$ ]]; }
gen_token() { openssl rand -hex 32; }
# prompt_or_generate VAR "Question"  -> offer to auto-generate a 32-byte hex token
prompt_or_generate() {
  local __var="$1" __q="$2"
  local __cur; __cur="$(eval "printf '%s' \"\${$__var:-}\"")"
  [ -n "$__cur" ] && { info "$__q = (preset, hidden)"; return; }
  if confirm "$__q — generate a new random token?"; then
    printf -v "$__var" '%s' "$(gen_token)"; info "generated."
  else
    prompt_secret "$__var" "$__q (paste existing value)"
  fi
}

# ---------- LLM provider / model selection ----------
# Sets: PROVIDER_ID API_TYPE BASE_URL MODEL_ID MODEL_NAME CTX_WINDOW MAX_TOKENS
#       PROVIDER_KEY (empty for keyless) COMPAT_STORE ("true"/"false")
select_provider() {
  echo
  log "Select the LLM provider for this agent"
  cat <<'MENU'
  1) LiteLLM gateway (fronts Anthropic/OpenAI/Google/Bedrock/etc.)
  2) Anthropic (Claude)
  3) OpenAI
  4) Google (Gemini)
  5) Ollama (local, keyless)
  6) Other / custom OpenAI-compatible endpoint
MENU
  local choice; read -r -p "  Choice [1]: " choice; choice="${choice:-1}"
  API_TYPE="openai-completions"   # universal default; override below or when prompted
  PROVIDER_KEY=""; COMPAT_STORE="false"
  case "$choice" in
    1) PROVIDER_ID="litellm";  prompt BASE_URL "LiteLLM gateway base URL" "https://litellm.example.edu/v1"
       if confirm "Does this gateway route to AWS Bedrock (needs compat.supportsStore=false)?"; then COMPAT_STORE="true"; fi ;;
    2) PROVIDER_ID="anthropic"; BASE_URL="https://api.anthropic.com/v1"; API_TYPE="anthropic-messages" ;;
    3) PROVIDER_ID="openai";    BASE_URL="https://api.openai.com/v1" ;;
    4) PROVIDER_ID="google";    BASE_URL="https://generativelanguage.googleapis.com/v1beta/openai"; ;;
    5) PROVIDER_ID="ollama";    BASE_URL="http://localhost:11434/v1" ;;
    6) prompt PROVIDER_ID "Provider id (slug, e.g. myprovider)" "custom"
       prompt BASE_URL "OpenAI-compatible base URL" ;;
    *) die "invalid choice" ;;
  esac
  # Allow overriding the OpenClaw provider api type (schema differs per provider;
  # verify against the OpenClaw provider docs if a native type is needed).
  prompt API_TYPE "OpenClaw provider api type" "$API_TYPE"

  echo
  info "Example model ids: gpt-5.6-luna, opus-5.5, gemini-3.5-flash, gemma4:e4b"
  prompt MODEL_ID "Model id" ""
  [ -n "${MODEL_ID:-}" ] || die "model id is required"
  prompt MODEL_NAME "Model display name" "$MODEL_ID"
  prompt CTX_WINDOW "Context window (tokens)" "200000"
  prompt MAX_TOKENS "Max output tokens" "16384"

  if [ "$PROVIDER_ID" = "ollama" ]; then
    info "Ollama is keyless. The model must be pulled locally (e.g. 'ollama pull $MODEL_ID')."
  else
    prompt_secret PROVIDER_KEY "API key for $PROVIDER_ID"
  fi
}

# Write the provider block + default model + API key into OpenClaw config.
# Requires: openclaw on PATH. Uses the documented --batch-json / paste-api-key flow.
configure_model() {
  local compat=""
  [ "$COMPAT_STORE" = "true" ] && compat=',"compat":{"supportsStore":false}'
  log "Configuring model provider '$PROVIDER_ID' (model $MODEL_ID)"
  openclaw config set --batch-json "[{\"path\":\"models.providers.$PROVIDER_ID\",\"value\":{\"baseUrl\":\"$BASE_URL\",\"api\":\"$API_TYPE\",\"models\":[{\"id\":\"$MODEL_ID\",\"name\":\"$MODEL_NAME\",\"contextWindow\":$CTX_WINDOW,\"maxTokens\":$MAX_TOKENS$compat}]}}]"
  openclaw config set agents.defaults.model.primary "$PROVIDER_ID/$MODEL_ID"
  if [ -n "$PROVIDER_KEY" ]; then
    printf '%s\n' "$PROVIDER_KEY" | openclaw models auth paste-api-key --provider "$PROVIDER_ID" --profile-id "$PROVIDER_ID:default"
    info "API key stored for $PROVIDER_ID:default."
  fi
  if [ "$PROVIDER_ID" = "ollama" ] && command -v ollama >/dev/null 2>&1; then
    if confirm "Pull model '$MODEL_ID' with ollama now?"; then ollama pull "$MODEL_ID" || warn "ollama pull failed; pull it manually before first use."; fi
  fi
}

# ---------- background jobs ----------
# bg_run NAME LOGFILE -- cmd args...   (runs in background, echoes PID into $BG_PID)
bg_run() {
  local name="$1" logf="$2"; shift 2
  [ "$1" = "--" ] && shift
  log "Starting '$name' in the background (log: $logf)"
  ( "$@" ) >"$logf" 2>&1 &
  BG_PID=$!
}
# wait_bg PID NAME LOGFILE
wait_bg() {
  local pid="$1" name="$2" logf="$3"
  log "Waiting for '$name' (pid $pid) to finish"
  if wait "$pid"; then info "'$name' completed."; else die "'$name' failed — see $logf"; fi
}

# ---------- fleet CA / certificates ----------
# issue_cert NAME IP HOSTNAME  (run on the host that holds the CA in /etc/openclaw/ca)
# Produces NAME.crt / NAME.key signed by the fleet CA with serverAuth+clientAuth + SAN.
issue_cert() {
  local name="$1" ip="$2" host="$3" cadir="/etc/openclaw/ca"
  [ -f "$cadir/ca.crt" ] && [ -f "$cadir/ca.key" ] || die "fleet CA not found in $cadir (create it first)"
  ( cd "$cadir"
    cat > "$name.ext" <<EOF
basicConstraints     = CA:FALSE
keyUsage             = critical, digitalSignature, keyEncipherment
extendedKeyUsage     = serverAuth, clientAuth
subjectAltName       = @alt_names

[alt_names]
IP.1  = $ip
DNS.1 = $host
EOF
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$name.key"
    openssl req -new -key "$name.key" -out "$name.csr" -subj "/CN=$host"
    openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
      -out "$name.crt" -days 825 -sha256 -extfile "$name.ext"
    openssl verify -CAfile ca.crt "$name.crt" )
}
install_tls_material() {  # install_tls_material NAME  (copies NAME.{crt,key} + ca.crt to /etc/openclaw/mcp-tls)
  local name="$1" cadir="/etc/openclaw/ca" dst="/etc/openclaw/mcp-tls"
  sudo mkdir -p "$dst"
  sudo cp "$cadir/$name.crt" "$cadir/$name.key" "$cadir/ca.crt" "$dst/"
  sudo chown -R "$USER" "$dst"
  sudo chmod 600 "$dst/$name.key"
  sudo chmod 644 "$dst/$name.crt" "$dst/ca.crt"
}
# Point a per-user gateway / a system service at the fleet CA (fixes SELF_SIGNED_CERT_IN_CHAIN).
trust_ca_user_gateway() {
  mkdir -p ~/.config/systemd/user/openclaw-gateway.service.d
  printf '[Service]\nEnvironment=NODE_EXTRA_CA_CERTS=/etc/openclaw/mcp-tls/ca.crt\n' \
    > ~/.config/systemd/user/openclaw-gateway.service.d/override.conf
  systemctl --user daemon-reload || true
  systemctl --user restart openclaw-gateway.service 2>/dev/null || warn "could not restart user gateway; restart it after onboarding."
}
trust_ca_system_service() {  # trust_ca_system_service UNIT
  local unit="$1"
  sudo mkdir -p "/etc/systemd/system/$unit.d"
  printf '[Service]\nEnvironment=NODE_EXTRA_CA_CERTS=/etc/openclaw/mcp-tls/ca.crt\n' \
    | sudo tee "/etc/systemd/system/$unit.d/override.conf" >/dev/null
  sudo systemctl daemon-reload
}
