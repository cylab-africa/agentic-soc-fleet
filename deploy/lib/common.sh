# shellcheck shell=bash
# common.sh — shared helpers for the Agentic SOC Fleet installers.
# Sourced by install-orchestrator.sh and install-pentest-agent.sh.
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
  # Tested on 24.04 and 22.04 (2026-12-01)
  case "${VERSION_ID:-}" in
    24.*|22.*) : ;;
    *) warn "Tested on Ubuntu 24.04 and 22.04; detected VERSION_ID=${VERSION_ID:-unknown}. Continuing." ;;
  esac
}
require_sudo() {
  if [ "$(id -u)" -eq 0 ]; then
    die "Do NOT run this installer with sudo / as root. Run it as the
    service account; it calls sudo itself for the privileged steps (apt, systemd,
    /etc, firewall). Running the whole script as root makes \$HOME-derived paths
    resolve to /root (and, on a node, cannot restart the per-user OpenClaw gateway). Re-run:
      ./deploy/$(basename "${BASH_SOURCE[1]:-install-*.sh}")"
  fi
  sudo -v || die "This installer needs sudo for privileged steps (apt, systemd, /etc, firewall)."
}

# Restart the per-user OpenClaw gateway through its own supervisor. Running
# 'openclaw gateway restart' from a different context fails the lock-identity
# check, so prefer the user systemd unit.
restart_user_gateway() {
  if systemctl --user restart openclaw-gateway.service 2>/dev/null; then
    info "gateway restarted (systemctl --user)."
  elif openclaw gateway restart 2>/dev/null; then
    info "gateway restarted."
  else
    warn "Could not restart the gateway automatically. Restart it from its own
    supervisor or original terminal:  systemctl --user restart openclaw-gateway.service
    (diagnose with:  openclaw gateway status --deep)."
  fi
}

# Records an installer run in /etc/agentic-fleet/install-times, so the AI does not
# take the SOC's own install or upgrade for tampering (siem_common.py reads it).
# record_run install|upgrade [finished]
RUN_STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
record_run() {
  local f=/etc/agentic-fleet/install-times end=- tmp
  [ "${2:-}" = finished ] && end="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  tmp="$(mktemp)"
  { sudo cat "$f" 2>/dev/null | grep -v "^$RUN_STARTED " | tail -n 19 || true
    echo "$RUN_STARTED $end $1"; } > "$tmp"
  [ -d /etc/agentic-fleet ] || sudo install -d -m 755 -o root -g root /etc/agentic-fleet
  sudo install -m 644 -o root -g root "$tmp" "$f" || warn "could not record this run in $f"
  rm -f "$tmp"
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
# ASK_ALL=1 (install-orchestrator.sh --ask-all) asks every question. Otherwise the
# questions that have a usable default take it without asking:
# prompt_default VAR "Question" "default", and
# confirm_default y|n "Question" -> true when the answer (or the default) is yes
prompt_default() {
  if [ "${ASK_ALL:-0}" = 1 ]; then prompt "$@"; return; fi
  local __cur; __cur="$(eval "printf '%s' \"\${$1:-}\"")"
  [ -n "$__cur" ] || printf -v "$1" '%s' "${3:-}"
}
confirm_default() {
  if [ "${ASK_ALL:-0}" != 1 ]; then [ "$1" = y ]; return; fi
  if [ "$1" = y ]; then confirm_yes "$2"; else confirm "$2"; fi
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
# confirm_yes "Question" -> true unless the answer is n or no (Enter means yes)
confirm_yes() { local a; read -r -p "$1 [Y/n]: " a; [[ ! "$a" =~ ^[Nn] ]]; }
gen_token() { openssl rand -hex 32; }
# prompt_or_generate VAR "Question" [y]  -> offer to auto-generate a 32-byte hex token
# (y: Enter generates one; otherwise Enter means paste an existing value)
prompt_or_generate() {
  local __var="$1" __q="$2" __def="${3:-n}"
  local __cur; __cur="$(eval "printf '%s' \"\${$__var:-}\"")"
  [ -n "$__cur" ] && { info "$__q = (preset, hidden)"; return; }
  local __ask=confirm; [ "$__def" = y ] && __ask=confirm_yes
  if "$__ask" "$__q — generate a new random token?"; then
    printf -v "$__var" '%s' "$(gen_token)"; info "generated."
  else
    prompt_secret "$__var" "$__q (paste existing value)"
  fi
}

# ---------- OpenClaw prerequisite ----------
# OpenClaw must already be installed AND onboarded (its model provider is
# configured during OpenClaw's own onboarding). These installers do fleet
# setup only — they do not install OpenClaw or configure a model.
# Sets: OPENCLAW_BIN, NODE_BIN.
require_openclaw() {
  command -v openclaw >/dev/null 2>&1 || export PATH="$HOME/.npm-global/bin:$PATH"
  if ! openclaw -V >/dev/null 2>&1; then
    die "OpenClaw is not installed (or not on PATH). Install and onboard it first, then re-run:
      Linux / Kali :  curl -fsSL https://openclaw.ai/install.sh | bash
      Windows      :  powershell -c \"irm https://openclaw.ai/install.ps1 | iex\"
    Onboarding configures the model provider; this installer assumes that is done."
  fi
  OPENCLAW_BIN="$(command -v openclaw)"
  NODE_BIN="$(command -v node || true)"
  [ -n "$NODE_BIN" ] || warn "node not found on PATH; the report-sink / node-mcp service ExecStart needs it — set NODE_BIN or add node to PATH."
  info "OpenClaw detected: $(openclaw -V 2>/dev/null) ($OPENCLAW_BIN)"
}

# ---------- fleet CA / certificates ----------
# issue_cert NAME IP HOSTNAME [EXTRA]  (run on the host that holds the CA in /etc/agentic-fleet/ca)
# Produces NAME.crt / NAME.key signed by the fleet CA with serverAuth+clientAuth + SAN.
# EXTRA: more names or addresses, comma-separated (for example a proxy's DNS name
# that remote nodes connect to).
issue_cert() {
  local name="$1" ip="$2" host="$3" extra="${4:-}" cadir="/etc/agentic-fleet/ca" alt e ni=1 nd=1
  [ -f "$cadir/ca.crt" ] && [ -f "$cadir/ca.key" ] || die "fleet CA not found in $cadir (create it first)"
  alt="IP.1  = $ip"$'\n'"DNS.1 = $host"
  for e in $(printf '%s' "$extra" | tr ',' ' '); do
    [ "$e" = "$ip" ] || [ "$e" = "$host" ] && continue
    if is_ip "$e"; then ni=$((ni + 1)); alt+=$'\n'"IP.$ni  = $e"
    else nd=$((nd + 1)); alt+=$'\n'"DNS.$nd = $e"; fi
  done
  ( cd "$cadir"
    cat > "$name.ext" <<EOF
basicConstraints     = CA:FALSE
keyUsage             = critical, digitalSignature, keyEncipherment
extendedKeyUsage     = serverAuth, clientAuth
subjectAltName       = @alt_names

[alt_names]
$alt
EOF
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$name.key"
    openssl req -new -key "$name.key" -out "$name.csr" -subj "/CN=$host"
    openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
      -out "$name.crt" -days 825 -sha256 -extfile "$name.ext"
    openssl verify -CAfile ca.crt "$name.crt" )
}
is_ip() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || [[ "$1" == *:* ]]; }
# cert_sans CRT -> each DNS name and IP address in the certificate, one per line
cert_sans() {
  sudo openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null \
    | tr ',' '\n' | sed -nE 's/^ *(DNS|IP Address):(.*)$/\2/p'
}
# names_missing CRT NAME... -> the names the certificate does not list
names_missing() {
  local crt="$1" have n; shift
  have="$(cert_sans "$crt")"
  for n in "$@"; do [ -z "$n" ] || grep -qxF "$n" <<<"$have" || echo "$n"; done
}
install_tls_material() {  # install_tls_material NAME  (copies NAME.{crt,key} + ca.crt to /etc/agentic-fleet/mcp-tls)
  local name="$1" cadir="/etc/agentic-fleet/ca" dst="/etc/agentic-fleet/mcp-tls"
  sudo mkdir -p "$dst"
  sudo cp "$cadir/$name.crt" "$cadir/$name.key" "$cadir/ca.crt" "$dst/"
  sudo chown -R "$USER" "$dst"
  sudo chmod 600 "$dst/$name.key"
  sudo chmod 644 "$dst/$name.crt" "$dst/ca.crt"
}
# Point a per-user gateway / a system service at the fleet CA (fixes SELF_SIGNED_CERT_IN_CHAIN).
trust_ca_user_gateway() {
  mkdir -p ~/.config/systemd/user/openclaw-gateway.service.d
  printf '[Service]\nEnvironment=NODE_EXTRA_CA_CERTS=/etc/agentic-fleet/mcp-tls/ca.crt\n' \
    > ~/.config/systemd/user/openclaw-gateway.service.d/override.conf
  systemctl --user daemon-reload || true
  systemctl --user restart openclaw-gateway.service 2>/dev/null || warn "could not restart user gateway; restart it after onboarding."
}
trust_ca_system_service() {  # trust_ca_system_service UNIT
  local unit="$1"
  sudo mkdir -p "/etc/systemd/system/$unit.d"
  printf '[Service]\nEnvironment=NODE_EXTRA_CA_CERTS=/etc/agentic-fleet/mcp-tls/ca.crt\n' \
    | sudo tee "/etc/systemd/system/$unit.d/override.conf" >/dev/null
  sudo systemctl daemon-reload
}

# "v0.3-4abaaf2 (built 2026-12-14 09:41 UTC)" from a bundle's or an install's
# VERSION file (line 1: the version, line 2: "built ..."), or the fallback.
fleet_version_text() {
  local f="$1" none="${2:-none}" v b
  v="$(head -n1 "$f" 2>/dev/null | tr -cd 'A-Za-z0-9._+-' || true)"
  b="$(sed -n '2s/^built //p' "$f" 2>/dev/null | tr -cd 'A-Za-z0-9 :.-' || true)"
  if [ -n "$v" ]; then echo "$v${b:+ (built $b)}"; else echo "$none"; fi
}
