#!/usr/bin/env bash
# setup-ollama-tls.sh - put Ollama behind a TLS reverse proxy (nginx) so fleet
# nodes can use it over the LAN.
#
# Nodes send prompts that carry command lines, user names and addresses, so
# they refuse a model URL that is plain http:// to another host. Ollama itself
# serves plain HTTP with no authentication, so it stays bound to 127.0.0.1 and
# nginx in front of it terminates TLS with a certificate from the fleet CA,
# which every enrolled node already holds, and admits only the fleet subnet.
#
# Two layouts:
#
#   A. Ollama on the orchestrator (one step, on the orchestrator):
#        deploy/setup-ollama-tls.sh local
#
#   B. Ollama on a separate GPU server, e.g. Ubuntu on the LAN (two steps):
#        on the orchestrator (holds the fleet CA):
#          deploy/setup-ollama-tls.sh issue --name gpu01.example.lan --ip 10.0.0.50
#        copy the bundle it writes to the GPU server over a trusted channel, then there:
#          tar -xzf ollama-tls-gpu01.example.lan.tgz
#          ./ollama-tls-gpu01.example.lan/setup-ollama-tls.sh remote --allow 10.0.0.0/24
#
# On the orchestrator (local and issue), the script also writes the model
# defaults that enrollment gives every node (/etc/agentic-fleet/node-model.env):
# LLM_BACKEND=ollama, LLM_URL=https://<name>:<port>, LLM_CA_CERT=fleet and the
# model name. Node installers offer them; an operator can still change them.
#
# Options:
#   --port N        proxy port (default 11443)
#   --allow CIDR    subnet allowed to connect (repeatable). local: defaults to
#                   the fleet subnet saved by install-orchestrator.sh. remote:
#                   required; include the orchestrator if the SIEM AI
#                   investigator uses this server too.
#   --name DNS      certificate DNS name (repeatable). local: defaults to the
#                   names in the orchestrator certificate.
#   --ip IP         certificate IP address (repeatable). local: defaults to
#                   the addresses in the orchestrator certificate.
#   --out FILE      issue: bundle path (default ./ollama-tls-<name>.tgz)
#   --bundle DIR    remote: the unpacked bundle directory (default: this
#                   script's directory)
#   --ollama URL    upstream Ollama (default http://127.0.0.1:11434)
#   --days N        certificate validity (default 1095)
#   --model NAME    local, issue: the model nodes use (default: the SIEM AI
#                   investigator's LLM_MODEL when it uses Ollama)
#
#   check --url https://host:11443 --ca ca.crt   test the proxy from any host
set -euo pipefail

CMD="${1:-}"; [ $# -gt 0 ] && shift
PORT=11443; DAYS=1095; OUT=""; BUNDLE=""; UPSTREAM="http://127.0.0.1:11434"; URL=""; CHECK_CA=""
ALLOW=(); NAMES=(); IPS=(); MODEL=""
NODE_MODEL="${FLEET_NODE_MODEL:-/etc/agentic-fleet/node-model.env}"
INVESTIGATOR_ENV="${INVESTIGATOR_DIR:-/opt/siem_ai_investigator}/.env"
CA_DIR="${FLEET_CA_DIR:-/etc/agentic-fleet/ca}"
ORCH_CRT="${FLEET_ORCH_CRT:-/etc/agentic-fleet/mcp-tls/orchestrator.crt}"
SETTINGS="${FLEET_SETTINGS:-/etc/agentic-fleet/orchestrator.env}"
DEST=/etc/nginx/agentic-fleet-ollama
CONF=/etc/nginx/conf.d/agentic-fleet-ollama.conf

log()  { printf '==> %s\n' "$*"; }
info() { printf '    %s\n' "$*"; }
warn() { printf '[!] %s\n' "$*" >&2; }
die()  { printf '[x] %s\n' "$*" >&2; exit 1; }
usage() { sed -n '2,42p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --port)   PORT="${2:?}"; shift 2 ;;
    --allow)  ALLOW+=("${2:?}"); shift 2 ;;
    --name)   NAMES+=("${2:?}"); shift 2 ;;
    --ip)     IPS+=("${2:?}"); shift 2 ;;
    --out)    OUT="${2:?}"; shift 2 ;;
    --bundle) BUNDLE="${2:?}"; shift 2 ;;
    --ollama) UPSTREAM="${2:?}"; shift 2 ;;
    --days)   DAYS="${2:?}"; shift 2 ;;
    --url)    URL="${2:?}"; shift 2 ;;
    --ca)     CHECK_CA="${2:?}"; shift 2 ;;
    --model)  MODEL="${2:?}"; shift 2 ;;
    -h|--help) usage 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done
case "$CMD" in local|issue|remote|check) ;; ""|-h|--help|help) usage 0 ;; *) die "unknown command '$CMD': use local, issue, remote or check" ;; esac
[[ "$PORT" =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "--port must be 1-65535"
[ "$PORT" = 11434 ] && die "--port 11434 is Ollama's own port; pick another (default 11443)"
SUDO=""; [ "$(id -u)" -eq 0 ] || SUDO="sudo"
SUDO="${FLEET_SUDO-$SUDO}"     # tests only: FLEET_SUDO= runs without sudo

valid_cidr() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$ || "$1" =~ ^[0-9A-Fa-f:]+(/[0-9]{1,3})?$ ]]; }
valid_ip()   { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || "$1" =~ ^[0-9A-Fa-f:]+$ ]]; }
valid_name() { [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]]; }
for c in "${ALLOW[@]+"${ALLOW[@]}"}"; do valid_cidr "$c" || die "not a CIDR: $c"; done
for i in "${IPS[@]+"${IPS[@]}"}"; do valid_ip "$i" || die "not an IP address: $i"; done
for n in "${NAMES[@]+"${NAMES[@]}"}"; do valid_name "$n" || die "not a DNS name: $n"; done

# ------------------------------------------------------------------ helpers

# Names and addresses from an existing certificate's subjectAltName.
san_of() {
  local crt="$1" kind="$2"
  $SUDO openssl x509 -in "$crt" -noout -ext subjectAltName 2>/dev/null \
    | tr ',' '\n' | sed -n "s/^ *$kind:\(.*\)$/\1/p"
}

# Sign a new key + certificate for the proxy with the fleet CA.
# issue_cert <out-dir> ; uses NAMES, IPS, DAYS.
issue_cert() {
  local out="$1" tmp
  [ ${#NAMES[@]} -gt 0 ] || [ ${#IPS[@]} -gt 0 ] || die "give the proxy's --name and/or --ip (what nodes put in LLM_URL)"
  $SUDO test -r "$CA_DIR/ca.key" -a -r "$CA_DIR/ca.crt" || die "fleet CA not found in $CA_DIR (run this on the orchestrator)"
  local alt="" i=1 j=1 cn
  tmp="$(mktemp -d)"
  cn="${NAMES[0]:-${IPS[0]}}"
  for n in "${NAMES[@]+"${NAMES[@]}"}"; do alt+="DNS.$i = $n"$'\n'; i=$((i + 1)); done
  for a in "${IPS[@]+"${IPS[@]}"}"; do alt+="IP.$j = $a"$'\n'; j=$((j + 1)); done
  printf 'basicConstraints = CA:FALSE\nkeyUsage = critical, digitalSignature, keyEncipherment\nextendedKeyUsage = serverAuth\nsubjectAltName = @alt\n\n[alt]\n%s' "$alt" > "$tmp/ext"
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$tmp/proxy.key" 2>/dev/null
  openssl req -new -key "$tmp/proxy.key" -subj "/CN=$cn" -out "$tmp/proxy.csr" 2>/dev/null
  $SUDO openssl x509 -req -in "$tmp/proxy.csr" -CA "$CA_DIR/ca.crt" -CAkey "$CA_DIR/ca.key" \
    -CAcreateserial -CAserial "$tmp/ca.srl" -days "$DAYS" -sha256 -extfile "$tmp/ext" -out "$tmp/proxy.crt" 2>/dev/null \
    || die "signing with the fleet CA failed"
  $SUDO cat "$CA_DIR/ca.crt" > "$tmp/ca.crt"
  mkdir -p "$out"
  install -m 600 "$tmp/proxy.key" "$out/proxy.key"
  install -m 644 "$tmp/proxy.crt" "$out/proxy.crt"
  install -m 644 "$tmp/ca.crt" "$out/ca.crt"
  rm -rf "$tmp"
}

# Check a key/certificate/CA set before installing it.
verify_set() {
  local d="$1"
  for f in proxy.key proxy.crt ca.crt; do [ -s "$d/$f" ] || die "$d/$f is missing"; done
  [ "$(openssl x509 -in "$d/proxy.crt" -noout -pubkey | openssl sha256)" = \
    "$(openssl pkey -in "$d/proxy.key" -pubout | openssl sha256)" ] || die "proxy.crt does not match proxy.key"
  openssl verify -CAfile "$d/ca.crt" "$d/proxy.crt" >/dev/null 2>&1 || die "proxy.crt is not issued by ca.crt"
}

# Install nginx and the proxy site, open the firewall, start it.
install_proxy() {
  local src="$1" fresh=0 allow_lines="" c
  [ ${#ALLOW[@]} -gt 0 ] || die "give at least one --allow CIDR (who may use this model)"
  if ! command -v nginx >/dev/null 2>&1; then
    log "Installing nginx"
    $SUDO apt-get update -qq && $SUDO apt-get install -y -qq nginx >/dev/null || die "apt-get install nginx failed"
    fresh=1
  fi
  log "Installing the certificate in $DEST"
  $SUDO install -d -m 750 -o root -g root "$DEST"
  $SUDO install -m 600 -o root -g root "$src/proxy.key" "$DEST/proxy.key"
  $SUDO install -m 644 -o root -g root "$src/proxy.crt" "$DEST/proxy.crt"
  $SUDO install -m 644 -o root -g root "$src/ca.crt" "$DEST/fleet-ca.crt"
  for c in "${ALLOW[@]}"; do allow_lines+="    allow $c;"$'\n'; done
  log "Writing $CONF (port $PORT -> $UPSTREAM)"
  $SUDO tee "$CONF" >/dev/null <<EOF
# Agentic Security Fleet: TLS front for Ollama (deploy/setup-ollama-tls.sh).
# Ollama has no authentication; it stays on 127.0.0.1 and only the subnets
# below may reach this proxy.
server {
    listen $PORT ssl;
    server_name _;

    ssl_certificate     $DEST/proxy.crt;
    ssl_certificate_key $DEST/proxy.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_session_cache   shared:fleet_ollama:1m;

${allow_lines}    allow 127.0.0.1;
    deny all;

    # Investigation prompts can be large, and CPU or busy GPU models slow.
    client_max_body_size 64m;
    proxy_read_timeout   1800s;
    proxy_send_timeout   1800s;

    location / {
        proxy_pass http://${UPSTREAM#http://};
        proxy_http_version 1.1;
        # Ollama bound to loopback accepts only local Host headers.
        proxy_set_header Host localhost;
        proxy_set_header Connection "";
        proxy_buffering off;
    }
}
EOF
  if [ "$fresh" = 1 ] && [ -L /etc/nginx/sites-enabled/default ]; then
    $SUDO rm -f /etc/nginx/sites-enabled/default
    info "disabled nginx's default welcome site (port 80), installed with nginx just now"
  fi
  $SUDO nginx -t >/dev/null 2>&1 || { $SUDO nginx -t; die "nginx rejected the configuration (above)"; }
  $SUDO systemctl enable --now nginx >/dev/null 2>&1 || true
  $SUDO systemctl reload nginx || die "nginx reload failed"
  if command -v ufw >/dev/null 2>&1 && $SUDO ufw status 2>/dev/null | grep -q '^Status: active'; then
    for c in "${ALLOW[@]}"; do $SUDO ufw allow from "$c" to any port "$PORT" proto tcp >/dev/null && info "ufw: $c -> tcp/$PORT"; done
  else
    warn "ufw is not active: make sure the host firewall admits ${ALLOW[*]} to tcp/$PORT only."
  fi
}

# Ollama must not listen on the network itself, or the proxy is bypassed.
check_ollama_bind() {
  local port="${UPSTREAM##*:}" open
  port="${port%%/*}"
  if ! command -v ss >/dev/null 2>&1; then return; fi
  open="$(ss -Hltn "sport = :$port" 2>/dev/null | awk '{print $4}')"
  if [ -z "$open" ]; then
    warn "nothing is listening on port $port: is Ollama running? (systemctl status ollama)"
  elif echo "$open" | grep -qvE '^(127\.0\.0\.1|\[::1\]):'; then
    warn "Ollama listens on $(echo "$open" | tr '\n' ' ')- reachable without TLS. Bind it to loopback:"
    info "sudo systemctl edit ollama.service     # add:  [Service]  Environment=\"OLLAMA_HOST=127.0.0.1:$port\""
    info "sudo systemctl restart ollama"
  else
    info "Ollama listens on loopback only ($(echo "$open" | tr '\n' ' '))"
  fi
}

test_proxy() {
  local url="$1" ca="$2"
  if curl -fsS --max-time 20 --cacert "$ca" "$url/api/tags" >/dev/null; then
    info "OK: $url/api/tags answered over TLS, verified by the fleet CA"
  else
    warn "$url/api/tags did not answer (is Ollama running, and is the name in the certificate?)"
  fi
}

# The model defaults enrollment gives nodes. No secrets: readable by the
# registration service.
write_node_model() {
  local url="$1" m="$MODEL"
  if [ -z "$m" ] && $SUDO test -f "$INVESTIGATOR_ENV" \
     && [ "$($SUDO sed -n 's/^LLM_BACKEND=//p' "$INVESTIGATOR_ENV" | tail -1 | tr -d "\"'")" = ollama ]; then
    m="$($SUDO sed -n 's/^LLM_MODEL=//p' "$INVESTIGATOR_ENV" | tail -1 | tr -d "\"'" || true)"
  fi
  [[ -z "$m" || "$m" =~ ^[A-Za-z0-9._:/-]{1,200}$ ]] || die "not a model name: $m"
  printf '%s\n' "# Model defaults that enrollment gives security nodes (deploy/setup-ollama-tls.sh)." \
    "# Node installers offer them. No secrets here; edit for another endpoint." \
    "LLM_BACKEND=ollama" "LLM_URL=$url" "LLM_MODEL=$m" "LLM_CA_CERT=fleet" \
    | $SUDO tee "$NODE_MODEL.new" >/dev/null
  $SUDO chmod 644 "$NODE_MODEL.new"; $SUDO mv "$NODE_MODEL.new" "$NODE_MODEL"
  info "node model defaults: $url${m:+, model $m} -> $NODE_MODEL (offered to nodes at enrollment)"
  [ -n "$m" ] || warn "no model name known: nodes will be asked for one. Re-run with --model <name> to set it."
}

summary() {
  local host="$1"
  cat <<EOF

Nodes enrolled from now on are offered these settings (node-model.env on the
orchestrator). Nodes enrolled earlier: re-run their installer and answer No to
keeping the settings, or set them by hand:
    LLM_BACKEND = ollama
    LLM_URL     = https://$host:$PORT
    LLM_MODEL   = the model pulled on that server (ollama list), e.g. gemma4:31b
    LLM_CA_CERT = the fleet CA
                  Windows nodes: answer "fleet" to the installer's model CA question
                  (%ProgramData%\\agentic-fleet\\tls\\ca.crt)
                  Linux and macOS nodes: the node's ca.crt in its TLS directory
  The SIEM AI investigator, if it uses this server: LLM_URL=https://$host:$PORT and
  LLM_CA_CERT=/etc/agentic-fleet/ca/ca.crt in its .env (on the orchestrator).
EOF
}

# ------------------------------------------------------------------ commands

case "$CMD" in
  local)
    [ -f "$ORCH_CRT" ] || die "no orchestrator certificate at $ORCH_CRT: run this on the orchestrator after install-orchestrator.sh"
    if [ ${#NAMES[@]} -eq 0 ] && [ ${#IPS[@]} -eq 0 ]; then
      mapfile -t NAMES < <(san_of "$ORCH_CRT" DNS)
      mapfile -t IPS < <(san_of "$ORCH_CRT" 'IP Address')
    fi
    if [ ${#ALLOW[@]} -eq 0 ]; then
      s="$($SUDO sed -n 's/^FLEET_SUBNET_CIDR=//p' "$SETTINGS" 2>/dev/null | tail -1 | tr -d '"' || true)"
      [ -n "$s" ] && IFS=', ' read -r -a ALLOW <<<"$s"   # every fleet network (comma-separated)
    fi
    [ ${#ALLOW[@]} -gt 0 ] || die "no fleet subnet saved in $SETTINGS: pass --allow <fleet subnet CIDR>"
    log "Proxy certificate for: ${NAMES[*]+${NAMES[*]}} ${IPS[*]+${IPS[*]}}"
    work="$(mktemp -d)"; trap 'rm -rf "${work:-}"' EXIT
    issue_cert "$work/set"
    verify_set "$work/set"
    install_proxy "$work/set"
    check_ollama_bind
    host="${NAMES[0]:-${IPS[0]}}"
    test_proxy "https://$host:$PORT" "$CA_DIR/ca.crt"
    write_node_model "https://$host:$PORT"
    summary "$host"
    ;;
  issue)
    [ ${#NAMES[@]} -gt 0 ] || [ ${#IPS[@]} -gt 0 ] || die "give the GPU server's --name and/or --ip (what nodes will put in LLM_URL)"
    label="${NAMES[0]:-${IPS[0]}}"
    OUT="${OUT:-./ollama-tls-$label.tgz}"
    work="$(mktemp -d)"; trap 'rm -rf "${work:-}"' EXIT
    d="$work/ollama-tls-$label"
    issue_cert "$d"
    verify_set "$d"
    install -m 755 "$0" "$d/setup-ollama-tls.sh"
    (umask 077; tar -czf "$OUT" -C "$work" "ollama-tls-$label")
    chmod 600 "$OUT"
    log "Wrote $OUT (private key inside: mode 600)"
    write_node_model "https://$label:$PORT"
    cat <<EOF
    Copy it to the GPU server over a trusted channel and delete it here afterwards, e.g.:
      scp $OUT <admin>@$label:
    On the GPU server:
      tar -xzf $(basename "$OUT")
      ./ollama-tls-$label/setup-ollama-tls.sh remote --allow <fleet subnet CIDR> [--allow <orchestrator IP>/32]
EOF
    ;;
  remote)
    BUNDLE="${BUNDLE:-$(cd "$(dirname "$0")" && pwd)}"
    [ -d "$BUNDLE" ] || die "bundle directory not found: $BUNDLE"
    verify_set "$BUNDLE"
    install_proxy "$BUNDLE"
    check_ollama_bind
    host="$(openssl x509 -in "$BUNDLE/proxy.crt" -noout -ext subjectAltName 2>/dev/null | tr ',' '\n' | sed -n 's/^ *\(DNS\|IP Address\):\(.*\)$/\2/p' | head -1 || true)"
    test_proxy "https://${host:-localhost}:$PORT" "$BUNDLE/ca.crt"
    info "The private key is now in $DEST; delete the bundle: rm -rf $BUNDLE $BUNDLE.tgz"
    summary "${host:-<this server>}"
    ;;
  check)
    [ -n "$URL" ] && [ -n "$CHECK_CA" ] || die "check needs --url https://host:port and --ca <fleet ca.crt>"
    test_proxy "${URL%/}" "$CHECK_CA"
    ;;
esac
