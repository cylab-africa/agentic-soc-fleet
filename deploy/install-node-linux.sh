#!/usr/bin/env bash
# install-node-linux.sh - install, upgrade or remove the Agentic Security Fleet
# node on Linux (tested on Ubuntu 24.04, 22.04 and 20.04; any systemd
# distribution with Node.js 22.5 or later).
#
# No OpenClaw: each directive runs through the bounded, read-only
# investigation loop (transport/node/). The script:
#   - on Debian/Ubuntu, installs Node.js (current LTS) from the NodeSource apt
#     repository, so apt upgrades (and, if you choose, unattended-upgrades)
#     keep it patched; the repository key is checked against a known
#     fingerprint. Other distributions need a root-owned Node.js 22.5 or later.
#     A per-user Node.js (nvm, Homebrew) is refused: the service runs as root;
#   - copies the node code to /opt/agentic-fleet (root-owned);
#   - keeps settings, certificates and secrets in /etc/agentic-fleet (root only)
#     and directives and reports in /var/lib/agentic-fleet/spool;
#   - enrolls the node with only the orchestrator's address and the enrollment
#     secret (key and CSR made here; the secret proves each side to the other
#     and is never sent). Enrollment brings the fleet CA, the node certificate,
#     the report-ingest token and the model defaults, and registers the
#     remediation key generated here;
#   - installs the agentic-fleet-poll-client systemd service: root, with the
#     file system read-only except the spool, only the capabilities that
#     read-only collection needs (read any file, read other processes' /proc
#     entries), no ptrace or other debugging system calls, no new privileges;
#   - installs the remediation executor (agentic-fleet-exec.socket and
#     .service, root; live or dry-run as the orchestrator says, unless
#     --exec-dry-run pins this host to dry-run): it runs only actions
#     approved with this node's key from the orchestrator, through a socket
#     that only administrators (the sudo group) can use. With
#     --no-remediation it installs no executor: the node is investigation-only.
#
# Re-running it upgrades the code in place and keeps the settings, enrollment
# and secrets unless you choose to change them.
#
# Usage (from the unpacked ubuntu-node.tgz, as a user with sudo, or as root):
#   ./deploy/install-node-linux.sh [--reenroll] [--update-node] [--exec-follow | --exec-dry-run]
#                                  [--no-remediation | --remediation]
#   ./deploy/install-node-linux.sh --uninstall
# --update-node moves the NodeSource repository to the newest LTS major
# (without it, a re-run keeps the major already configured and installs its
# latest release). The executor follows the orchestrator's live or dry-run
# setting (SIEM AI Assistant > Settings); --exec-dry-run pins this host to
# dry-run and --exec-follow undoes that (re-runs keep the host's choice;
# --exec-live is an older name for --exec-follow). --no-remediation makes the
# node investigation-only (no executor; the poll client refuses remediations);
# --remediation turns it back on. Re-runs keep the earlier choice; default on.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUNDLE="$(cd "$HERE/.." && pwd)"
# shellcheck source=deploy/lib/node.sh
. "$HERE/lib/node.sh"

REENROLL=0; UNINSTALL=0; UPDATE_NODE=0; EXEC_MODE=
for a in "$@"; do
  case "$a" in
    --reenroll) REENROLL=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --update-node) UPDATE_NODE=1 ;;
    --exec-follow|--exec-live) EXEC_MODE=orchestrator ;;
    --exec-dry-run) EXEC_MODE=dry-run ;;
    --no-remediation) REMEDIATION=false ;;
    --remediation) REMEDIATION=true ;;
    -h|--help) sed -n '2,46p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option: $a" ;;
  esac
done

CODE_DIR="$FLEET_ROOT/opt/agentic-fleet"
CONF_DIR="$FLEET_ROOT/etc/agentic-fleet"
TLS_DIR="$CONF_DIR/mcp-tls"
SECRETS_DIR="$CONF_DIR/secrets"
SPOOL_DIR="$FLEET_ROOT/var/lib/agentic-fleet/spool"
UNIT=agentic-fleet-poll-client.service
UNIT_FILE="$FLEET_ROOT/etc/systemd/system/$UNIT"
EXEC_UNIT=agentic-fleet-exec
EXEC_SVC_FILE="$FLEET_ROOT/etc/systemd/system/$EXEC_UNIT.service"
EXEC_SOCK_FILE="$FLEET_ROOT/etc/systemd/system/$EXEC_UNIT.socket"
SRC="$BUNDLE/agentic-fleet"

[ "$(uname -s)" = Linux ] || [ -n "$FLEET_ROOT" ] || die "this installer is for Linux; use install-node-macos.sh on macOS"
[ -n "$SUDO" ] && { sudo -v || die "this installer needs sudo (or run it as root)"; }

if [ "$UNINSTALL" = 1 ]; then
  if [ "$DRY" != 1 ]; then as_root systemctl disable --now "$UNIT" "$EXEC_UNIT.socket" "$EXEC_UNIT.service" 2>/dev/null || true; fi
  as_root rm -f "$UNIT_FILE" "$EXEC_SVC_FILE" "$EXEC_SOCK_FILE"
  [ "$DRY" = 1 ] || as_root systemctl daemon-reload
  as_root rm -rf "$CODE_DIR"
  info "removed $UNIT, the executor ($EXEC_UNIT) and $CODE_DIR"
  info "iptables rules added by the executor stay until reboot"
  info "Node.js and the NodeSource repository are left in place (other software may use them). To remove them:"
  info "  sudo apt-get remove nodejs; sudo rm -f /etc/apt/sources.list.d/nodesource.sources /etc/apt/keyrings/nodesource.gpg \\"
  info "    /etc/apt/preferences.d/agentic-fleet-nodesource /etc/apt/apt.conf.d/52agentic-fleet-nodesource"
  if confirm_no "Also delete $CONF_DIR (settings, certificates, key, secrets) and $SPOOL_DIR (reports)? The node would have to enroll again."; then
    as_root rm -rf "$CONF_DIR" "$(dirname "$SPOOL_DIR")" "$FLEET_ROOT/var/lib/agentic-fleet-exec"; info "removed $CONF_DIR, $(dirname "$SPOOL_DIR") and the executor's approval log"
  else info "kept $CONF_DIR"; node_record_run uninstall finished; fi
  exit 0
fi

[ -f "$SRC/investigate-node.js" ] || die "the bundle is incomplete ($SRC/investigate-node.js missing): unpack ubuntu-node.tgz and run from it"
log "Agentic Security Fleet - Linux node installer, version $(fleet_version_text "$BUNDLE/VERSION" 'from a repository copy (no VERSION file)')"

# ------------------------------------------------------------------ Node.js
# Debian/Ubuntu: NodeSource apt repository, set up as in NodeSource's manual
# installation instructions (deb822 .sources file, keyring in /etc/apt/keyrings),
# https://github.com/nodesource/distributions/wiki/Repository-Manual-Installation
NS_URL="${FLEET_NODESOURCE_URL:-https://deb.nodesource.com}"
NS_HOST="$(printf '%s' "$NS_URL" | sed 's|^[a-z]*://||; s|[:/].*||')"
# Fingerprint of the key NodeSource serves at $NS_URL/gpgkey/nodesource-repo.gpg.key
# (rsa2048 "NSolid <nsolid-gpg@nodesource.com>", created 2016-05-23). NodeSource
# does not publish it in its docs; it was recorded from the served key on
# 2026-11-29. If NodeSource rotates the key, check the new one and set
# FLEET_NODESOURCE_KEY_FPR.
NS_FPR="${FLEET_NODESOURCE_KEY_FPR:-6F71F525282841EEDAF851B42F59B5F99B1BE0B4}"
NS_KEYRING="$FLEET_ROOT/etc/apt/keyrings/nodesource.gpg"
NS_SOURCES="$FLEET_ROOT/etc/apt/sources.list.d/nodesource.sources"
NS_PIN="$FLEET_ROOT/etc/apt/preferences.d/agentic-fleet-nodesource"
NS_UU="$FLEET_ROOT/etc/apt/apt.conf.d/52agentic-fleet-nodesource"
NODE_DIST="${FLEET_NODE_DIST:-https://nodejs.org/dist}"
CURL=(curl -fsSL --proto '=https' --tlsv1.2 --max-time 120)
case "$NS_URL $NODE_DIST" in *http://*) [ -n "$FLEET_ROOT" ] || die "FLEET_NODESOURCE_URL and FLEET_NODE_DIST must be https://"; CURL=(curl -fsSL --max-time 120) ;; esac

ns_major() { [ -f "$NS_SOURCES" ] || return 0; sed -n 's|^URIs: .*/node_\([0-9][0-9]*\)\.x/*$|\1|p' "$NS_SOURCES" | head -1; }
# Newest LTS major (nodejs.org index.tab: column 10 is the LTS name or "-")
# that NodeSource publishes.
pick_lts_major() {
  local majors m
  majors="$("${CURL[@]}" "$NODE_DIST/index.tab" | awk -F'\t' 'NR > 1 && $10 != "-" { v = $1; sub(/^v/, "", v); sub(/\..*/, "", v); if (!(v in seen)) { seen[v] = 1; print v } }')" || return 1
  for m in $majors; do
    "${CURL[@]}" -o /dev/null "$NS_URL/node_$m.x/dists/nodistro/Release" 2>/dev/null && { echo "$m"; return 0; }
  done
  return 1
}

install_nodesource() {
  local major cur tmp fpr removals
  cur="$(ns_major)"
  if [ -n "$cur" ] && [ "$UPDATE_NODE" != 1 ]; then major="$cur"
  else major="${FLEET_NODE_MAJOR:-$(pick_lts_major || true)}"; fi
  [[ "$major" =~ ^[0-9]+$ ]] || die "could not find the current Node.js LTS release in the NodeSource repository ($NS_URL); set FLEET_NODE_MAJOR (for example 24)"
  [ -n "$cur" ] && [ "$cur" != "$major" ] && info "moving the NodeSource repository from node_$cur.x to node_$major.x"
  log "Node.js $major (LTS) from the NodeSource apt repository"
  if [ "$DRY" != 1 ]; then
    as_root apt-get update -qq
    as_root apt-get install -y -qq ca-certificates curl gnupg openssl >/dev/null || die "apt-get install ca-certificates curl gnupg openssl failed"
  fi
  tmp="$(mktemp -d)"
  "${CURL[@]}" "$NS_URL/gpgkey/nodesource-repo.gpg.key" -o "$tmp/key.asc" || { rm -rf "$tmp"; die "could not download the NodeSource key"; }
  fpr="$(gpg --batch --show-keys --with-colons "$tmp/key.asc" 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')"
  if [ "$fpr" != "$NS_FPR" ]; then
    rm -rf "$tmp"
    die "the NodeSource key fingerprint is ${fpr:-unreadable}, expected $NS_FPR. Not adding the repository.
    If NodeSource has rotated its key, confirm the new fingerprint with NodeSource and re-run with FLEET_NODESOURCE_KEY_FPR=<fingerprint>."
  fi
  info "NodeSource key fingerprint $fpr (matches)"
  gpg --batch --dearmor -o "$tmp/nodesource.gpg" "$tmp/key.asc"
  cat > "$tmp/nodesource.sources" <<EOF
Types: deb
URIs: $NS_URL/node_$major.x/
Suites: nodistro
Components: main
Signed-By: /etc/apt/keyrings/nodesource.gpg
EOF
  # Prefer NodeSource's nodejs over the distribution's (apt_preferences(5)).
  cat > "$tmp/pin" <<EOF
# Agentic Security Fleet: take nodejs from NodeSource, not the distribution.
Package: nodejs
Pin: origin "$NS_HOST"
Pin-Priority: 600
EOF
  as_root install -d -m 755 "$(dirname "$NS_KEYRING")" "$(dirname "$NS_SOURCES")" "$(dirname "$NS_PIN")"
  as_root install -m 644 "$tmp/nodesource.gpg" "$NS_KEYRING"
  as_root install -m 644 "$tmp/nodesource.sources" "$NS_SOURCES"
  as_root install -m 644 "$tmp/pin" "$NS_PIN"
  # NodeSource's older setup scripts wrote nodesource.list; two entries for one
  # repository make apt warn, so drop the old one.
  as_root rm -f "$FLEET_ROOT/etc/apt/sources.list.d/nodesource.list"
  rm -rf "$tmp"
  [ "$DRY" = 1 ] && return 0

  as_root apt-get update -qq || die "apt-get update failed after adding the NodeSource repository"
  # Switching from the distribution's Node.js can remove packages that conflict
  # with NodeSource's (for example npm or libnode-dev); show them first.
  removals="$(apt-get -s install nodejs 2>/dev/null | awk '/^Remv /{print $2}' | tr '\n' ' ')"
  if [ -n "$removals" ]; then
    warn "Installing NodeSource's nodejs removes: $removals"
    confirm_yes "Continue?" || die "stopped; Node.js not changed"
  fi
  as_root apt-get install -y -qq nodejs >/dev/null || die "apt-get install nodejs (NodeSource) failed"
  # unattended-upgrades only installs updates from the distribution unless told otherwise.
  if dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed' && [ ! -f "$NS_UU" ]; then
    if confirm_yes "Let unattended-upgrades install Node.js updates from NodeSource automatically?"; then
      printf '%s\n' '// Agentic Security Fleet: also install updates from the NodeSource repository.' \
        'Unattended-Upgrade::Origins-Pattern {' "        \"site=$NS_HOST\";" '};' | as_root tee "$NS_UU" >/dev/null
      info "wrote $NS_UU"
    else info "Node.js updates then come only with 'sudo apt-get upgrade'"; fi
  fi
}

if command -v apt-get >/dev/null 2>&1 || [ -n "${FLEET_FORCE_APT:-}" ]; then
  install_nodesource
  NODE_BIN="$(command -v node || true)"
  [ "$DRY" = 1 ] || [ "$NODE_BIN" = /usr/bin/node ] || warn "'command -v node' finds $NODE_BIN, not NodeSource's /usr/bin/node; the service uses $NODE_BIN"
else
  NODE_BIN="$(command -v node || true)"
  command -v openssl >/dev/null 2>&1 || die "openssl is required for enrollment"
fi
[ -n "$NODE_BIN" ] && node_version_ok "$NODE_BIN" || die "Node.js 22.5 or later is required (Debian/Ubuntu: this installer adds it; other distributions: install a root-owned Node.js LTS)"
NODE_BIN="$(cd "$(dirname "$NODE_BIN")" && pwd -P)/$(basename "$NODE_BIN")"
if [ -z "$FLEET_ROOT" ] && ! node_owner_ok "$NODE_BIN"; then
  die "$NODE_BIN cannot be used by a root service: $NODE_OWNER_PROBLEM.
    A user who can change it could change what root runs. Use NodeSource's package
    (/usr/bin/node) and make sure 'command -v node' finds it (remove nvm or other
    per-user Node.js from this shell's PATH)."
fi
info "Node.js: $NODE_BIN ($("$NODE_BIN" -v))"

# ------------------------------------------------------------------ older installs
OLD=()
if [ "$DRY" != 1 ] && command -v systemctl >/dev/null 2>&1; then
  for u in openclaw-poll-client openclaw-node-mcp agentic-fleet-node-mcp; do
    systemctl list-unit-files "$u.service" --no-legend 2>/dev/null | grep -q . && OLD+=("$u.service")
  done
fi
if [ ${#OLD[@]} -gt 0 ]; then
  warn "Found services from an earlier (OpenClaw based) node install: ${OLD[*]}"
  if confirm_yes "Stop, disable and remove them? (current nodes need no inbound port and no OpenClaw)"; then
    for u in "${OLD[@]}"; do
      as_root systemctl disable --now "$u" 2>/dev/null || true
      as_root rm -f "/etc/systemd/system/$u"; as_root rm -rf "/etc/systemd/system/$u.d"
    done
    as_root systemctl daemon-reload
    command -v ufw >/dev/null 2>&1 && as_root ufw status 2>/dev/null | grep -q '8771/tcp' && as_root ufw delete allow 8771/tcp >/dev/null 2>&1 || true
    info "removed ${OLD[*]}. OpenClaw itself, if still installed, can be removed with: openclaw uninstall"
  fi
fi

# ------------------------------------------------------------------ executor mode
# Follows the orchestrator unless this host is pinned to dry-run (see
# node_exec_mode_choice); re-runs keep the host's choice.
node_exec_mode_choice "$(sed -n 's/^Environment=EXEC_MODE=//p' "$EXEC_SVC_FILE" 2>/dev/null | tail -n1)"
node_remediation_choice

# ------------------------------------------------------------------ settings
node_load_settings
node_ask_settings
node_review "systemd service $UNIT (hardened)"

if [ "$DRY" != 1 ] && systemctl is-active --quiet "$UNIT" 2>/dev/null; then as_root systemctl stop "$UNIT"; fi
node_install_code "$SRC"
node_enroll
node_ask_model
node_write_settings
node_write_exec_key
node_check_model

# ------------------------------------------------------------------ service
log "Writing $UNIT"
tmp="$(mktemp)"
cat > "$tmp" <<EOF
# Agentic Security Fleet node: polls the orchestrator and runs read-only
# investigations (deploy/install-node-linux.sh; re-run it to change settings).
[Unit]
Description=Agentic Security Fleet node (poll client and read-only investigations)
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=root
EnvironmentFile=$ENV_FILE
Environment=FLEET_NODE_ENV=$ENV_FILE
ExecStart=$NODE_BIN $CODE_DIR/poll-client.js --url \${POLL_URL} --tls-dir $TLS_DIR --spool $SPOOL_DIR --interval \${POLL_INTERVAL}
Restart=always
RestartSec=30
UMask=0077

# Read-only collection as root, contained:
# - read any file and directory (CAP_DAC_READ_SEARCH) and other processes'
#   /proc entries such as exe, fd and maps (CAP_SYS_PTRACE), nothing else;
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
AmbientCapabilities=
NoNewPrivileges=yes
# - but no ptrace, process_vm_readv or other debugging system calls;
SystemCallFilter=@system-service
SystemCallFilter=~@debug @mount @swap @reboot @raw-io @module @clock @cpu-emulation @obsolete
SystemCallArchitectures=native
SystemCallErrorNumber=EPERM
# - the file system is read-only except the spool; home directories are
#   readable (persistence and SSH keys live there);
ProtectSystem=strict
ReadWritePaths=$SPOOL_DIR
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
# (MemoryDenyWriteExecute is not set: Node.js's JIT compiler needs it off.)

[Install]
WantedBy=multi-user.target
EOF
as_root mkdir -p "$(dirname "$UNIT_FILE")"
as_root install -m 644 "$tmp" "$UNIT_FILE"; rm -f "$tmp"
if [ "$DRY" != 1 ]; then
  as_root systemctl daemon-reload
  as_root systemctl enable --now "$UNIT" >/dev/null 2>&1 || as_root systemctl restart "$UNIT"
  as_root systemctl restart "$UNIT"
  sleep 5
  if systemctl is-active --quiet "$UNIT"; then info "$UNIT is running"; else warn "$UNIT is not running: journalctl -u $UNIT -n 30"; fi
  as_root journalctl -u "$UNIT" -n 3 --no-pager 2>/dev/null | sed 's/^/    /' || true
  score="$(systemd-analyze security "$UNIT" --no-pager 2>/dev/null | tail -1 || true)"
  [ -n "$score" ] && info "systemd-analyze security: $score"
fi

# ------------------------------------------------------------------ remediation executor
# Same governed executor as macOS and Windows (transport/node): the policy
# gate, an HMAC approval bound to the exact intent and minted on the
# orchestrator with this node's key, single use, then a fixed argv. Dry-run
# unless live. Requests come through a socket only root and the sudo group
# (administrators) can use.
if [ "$REMEDIATION" = false ]; then
  # Investigation-only: remove an executor an earlier run installed
  log "Remediation is off: removing the remediation executor, if installed"
  node_refuse_if_contained "$FLEET_ROOT/run/agentic-fleet-exec/status.json"
  if [ "$DRY" != 1 ]; then
    as_root systemctl disable --now "$EXEC_UNIT.socket" "$EXEC_UNIT.service" >/dev/null 2>&1 || true
  fi
  as_root rm -f "$EXEC_SVC_FILE" "$EXEC_SOCK_FILE"
  [ "$DRY" = 1 ] || as_root systemctl daemon-reload
else
log "Remediation executor ($(node_exec_mode_text))"
[ -f "$CODE_DIR/exec-service.js" ] || die "the bundle has no exec-service.js: unpack the current ubuntu-node.tgz"
EXEC_GROUP=root
for g in sudo wheel; do getent group "$g" >/dev/null 2>&1 && { EXEC_GROUP="$g"; break; }; done
# The earlier separate executor installer kept its code in /opt/agentic-fleet-exec.
[ -d "$FLEET_ROOT/opt/agentic-fleet-exec" ] && as_root rm -rf "$FLEET_ROOT/opt/agentic-fleet-exec"
tmp="$(mktemp)"
cat > "$tmp" <<EOF
# Agentic Security Fleet remediation executor socket (deploy/install-node-linux.sh).
[Unit]
Description=Agentic Security Fleet remediation executor socket

[Socket]
ListenStream=/run/agentic-fleet-exec.sock
SocketUser=root
SocketGroup=$EXEC_GROUP
SocketMode=0660
Accept=no

[Install]
WantedBy=sockets.target
EOF
as_root install -m 644 "$tmp" "$EXEC_SOCK_FILE"
cat > "$tmp" <<EOF
# Agentic Security Fleet remediation executor (deploy/install-node-linux.sh;
# re-run it with --exec-dry-run or --exec-follow to change the mode).
[Unit]
Description=Agentic Security Fleet remediation executor (governed, root)
Requires=$EXEC_UNIT.socket
After=$EXEC_UNIT.socket

[Service]
Type=simple
ExecStart=$NODE_BIN $CODE_DIR/exec-service.js
Environment=EXEC_MODE=$EXEC_MODE
Environment=EXEC_POLICY=$CODE_DIR/policy.json
Environment=EXEC_DB=/var/lib/agentic-fleet-exec/remediation.db
# Host containment reads the orchestrator and model endpoints from the node
# settings, keeps its state next to the database and writes a status (live or
# dry-run, contained or not; no secrets) the poll client reports.
Environment=FLEET_NODE_ENV=$ENV_FILE
Environment=EXEC_STATUS_FILE=/run/agentic-fleet-exec/status.json
LoadCredential=approval-key:$CONF_DIR/exec/approval.key
StateDirectory=agentic-fleet-exec
StateDirectoryMode=0700
RuntimeDirectory=agentic-fleet-exec
RuntimeDirectoryMode=0755
Restart=always
RestartSec=5
UMask=0077
# Root, but only the capabilities the catalogue needs: iptables (NET_ADMIN,
# NET_RAW); kill_process (KILL; SYS_PTRACE to read another user's
# /proc/<pid>/exe); usermod, chage, gpasswd, the hosts file, authorized_keys,
# cron files and quarantine moves keep owners and modes (CHOWN, FOWNER,
# DAC_OVERRIDE, DAC_READ_SEARCH); restore_audit_policy (AUDIT_CONTROL).
# systemctl and loginctl talk to PID 1 and logind over D-Bus.
# The actions edit /etc, home directories and cron spools and move files out
# of /tmp, so /etc and /home stay writable and /tmp is the host's own
# (ProtectSystem=true keeps /usr and /boot read-only). What the executor may
# touch is decided by its protected-object rules, not by the sandbox.
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_KILL CAP_SYS_PTRACE CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_AUDIT_CONTROL
NoNewPrivileges=yes
ProtectSystem=true
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6

[Install]
WantedBy=multi-user.target
EOF
as_root install -m 644 "$tmp" "$EXEC_SVC_FILE"; rm -f "$tmp"
node_capture_audit_baseline "$FLEET_ROOT/var/lib/agentic-fleet-exec"
if [ "$DRY" != 1 ]; then
  as_root systemctl daemon-reload
  as_root systemctl enable --now "$EXEC_UNIT.socket" >/dev/null 2>&1 || warn "could not enable $EXEC_UNIT.socket"
  # Started at boot too, not only on a request: it re-applies host containment
  # after a reboot and runs the containment lockout check every minute.
  as_root systemctl enable "$EXEC_UNIT.service" >/dev/null 2>&1 || warn "could not enable $EXEC_UNIT.service"
  as_root systemctl restart "$EXEC_UNIT.socket" "$EXEC_UNIT.service" 2>/dev/null || true
  sleep 2
  if systemctl is-active --quiet "$EXEC_UNIT.socket"; then info "$EXEC_UNIT.socket is listening (group $EXEC_GROUP)"
  else warn "$EXEC_UNIT.socket is not active: journalctl -u $EXEC_UNIT -n 30"; fi
fi
fi

node_record_run "$RUN_ACTION" finished
echo
log "Linux node install complete."
info "Logs     : journalctl -u $UNIT  (each investigation also leaves a .log in $SPOOL_DIR)"
info "Reports  : $SPOOL_DIR"
info "Settings : $ENV_FILE (re-run this installer to change them)"
info "Model    : sudo node $CODE_DIR/check-model.js"
info "On the orchestrator, the node appears under $NODE_ID in the AI Fleet tab of the SIEM AI Assistant."
if [ "$REMEDIATION" = false ]; then
  info "Remediation: OFF, investigation-only (re-run with --remediation to install the executor)"
else
  info "Executor : $(node_exec_mode_text); journalctl -u $EXEC_UNIT; send an approved request (as a member of $EXEC_GROUP):"
  info "           node $CODE_DIR/exec-client.js --request <file>"
fi
