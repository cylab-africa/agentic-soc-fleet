#!/usr/bin/env bash
# install-node-macos.sh - install, upgrade or remove the Agentic Security Fleet
# v0.2 node on macOS.
#
# No OpenClaw: each directive runs through the bounded, read-only
# investigation loop (transport/node/, macOS tools). The script:
#   - installs Node.js itself: the current LTS release's official macOS
#     tarball from nodejs.org, checked against its SHASUMS256.txt and its
#     Apple code signature, into /opt/agentic-fleet/runtime (root-owned). No
#     Homebrew, and any Node.js already on the Mac is left alone and unused;
#   - copies the node code to /opt/agentic-fleet (root-owned);
#   - keeps settings, certificates and secrets in /etc/agentic-fleet (root
#     only) and directives and reports in /var/db/agentic-fleet/spool;
#   - enrolls the node with only the orchestrator's address and the enrollment
#     secret (key and CSR made here; the secret proves each side to the other
#     and is never sent). Enrollment brings the fleet CA, the node certificate,
#     the report-ingest token and the model defaults, and registers the
#     remediation key generated here;
#   - installs the LaunchDaemon agentic-fleet.poll-client (root, starts at
#     boot, restarts if it stops), logging to /Library/Logs/agentic-fleet;
#   - installs the remediation executor (LaunchDaemon agentic-fleet.exec,
#     dry-run unless --exec-live): it runs only actions
#     approved with this node's key from the orchestrator, through a socket
#     that only administrators can use. Blocking an address uses pf (anchor
#     com.apple/agentic-fleet), stopping a service uses launchctl.
#
# macOS privacy controls (TCC) still apply to root. For full visibility of
# protected folders, give the Node.js binary Full Disk Access in System
# Settings > Privacy & Security; the tools work without it but see less.
#
# Usage (from the unpacked macos-node.tgz, as an administrator):
#   ./deploy/install-node-macos.sh [--reenroll] [--update-node] [--exec-live | --exec-dry-run]
#   ./deploy/install-node-macos.sh --uninstall
# --exec-live / --exec-dry-run switch the executor (re-runs keep its current
# mode; a new install is dry-run).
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
    --exec-live) EXEC_MODE=1 ;;
    --exec-dry-run) EXEC_MODE=0 ;;
    -h|--help) sed -n '2,39p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option: $a" ;;
  esac
done

LABEL=agentic-fleet.poll-client
CODE_DIR="$FLEET_ROOT/opt/agentic-fleet"
CONF_DIR="$FLEET_ROOT/etc/agentic-fleet"
TLS_DIR="$CONF_DIR/mcp-tls"
SECRETS_DIR="$CONF_DIR/secrets"
SPOOL_DIR="$FLEET_ROOT/var/db/agentic-fleet/spool"
LOG_DIR="$FLEET_ROOT/Library/Logs/agentic-fleet"
PLIST="$FLEET_ROOT/Library/LaunchDaemons/$LABEL.plist"
EXEC_LABEL=agentic-fleet.exec
EXEC_PLIST="$FLEET_ROOT/Library/LaunchDaemons/$EXEC_LABEL.plist"
EXEC_KEY_DIR="$CONF_DIR/exec"
EXEC_DB_DIR="$FLEET_ROOT/var/db/agentic-fleet-exec"
EXEC_SOCK="$FLEET_ROOT/var/run/agentic-fleet/exec.sock"
EXEC_STATUS="$FLEET_ROOT/var/run/agentic-fleet/exec-status.json"
SRC="$BUNDLE/agentic-fleet"

[ "$(uname -s)" = Darwin ] || die "this installer is for macOS; use install-node-linux.sh on Linux"
[ -n "$SUDO" ] && { sudo -v || die "this installer needs an administrator account (sudo)"; }

if [ "$UNINSTALL" = 1 ]; then
  for l in "$LABEL" "$EXEC_LABEL"; do [ "$DRY" = 1 ] || as_root launchctl bootout "system/$l" 2>/dev/null || true; done
  as_root rm -f "$PLIST" "$EXEC_PLIST" "$EXEC_SOCK"
  as_root rm -rf "$CODE_DIR"
  info "removed the LaunchDaemons $LABEL and $EXEC_LABEL (if installed) and $CODE_DIR"
  info "pf: addresses blocked by the executor stay blocked until reboot (sudo pfctl -a com.apple/agentic-fleet -F all clears them)"
  if confirm_no "Also delete $CONF_DIR (settings, certificates, key, secrets), $SPOOL_DIR and $LOG_DIR? The node would have to enroll again."; then
    as_root rm -rf "$CONF_DIR" "$(dirname "$SPOOL_DIR")" "$LOG_DIR" "$EXEC_DB_DIR"; info "removed them (and the executor's approval log)"
  else info "kept $CONF_DIR"; node_record_run uninstall finished; fi
  exit 0
fi

[ -f "$SRC/tools-macos.js" ] || die "the bundle is incomplete ($SRC/tools-macos.js missing): unpack macos-node.tgz and run from it"
log "Agentic Security Fleet v0.2 - macOS node installer"

# ------------------------------------------------------------------ Node.js
# The installer installs Node.js itself, from nodejs.org (no Homebrew, nvm or
# package manager): the current LTS release's official macOS tarball goes into
# $RUNTIME_DIR, owned by root, so no regular user can change what the root
# service runs. Before use it is checked against the release's SHASUMS256.txt
# and its Apple code signature (a valid Developer ID signature from the
# Node.js or OpenJS Foundation). Re-run with --update-node for a newer LTS.
RUNTIME_DIR="$CODE_DIR/runtime"
NODE_DIST="${FLEET_NODE_DIST:-https://nodejs.org/dist}"     # tests only: override
fetch() { curl -fsSL --proto '=https' --tlsv1.2 --max-time 600 "$1" -o "$2"; }
case "$NODE_DIST" in https://*) ;; *) [ -n "$FLEET_ROOT" ] || die "FLEET_NODE_DIST must be https://"; fetch() { curl -fsSL --max-time 600 "$1" -o "$2"; } ;; esac

current_node() { ls -d "$RUNTIME_DIR"/node-v*-darwin-* 2>/dev/null | tail -1 || true; }   # one runtime is kept

install_node() {
  local arch work ver tgz sum got auth
  case "$(uname -m)" in arm64) arch=arm64 ;; x86_64) arch=x64 ;; *) die "unsupported Mac architecture $(uname -m)" ;; esac
  work="$(mktemp -d)"
  log "Finding the current Node.js LTS release on ${NODE_DIST%/dist}"
  fetch "$NODE_DIST/index.tab" "$work/index.tab" || { rm -rf "$work"; die "could not download $NODE_DIST/index.tab"; }
  # index.tab columns: version date files npm v8 uv zlib openssl modules lts security; newest first.
  ver="$(awk -F'\t' -v f="osx-$arch-tar" 'NR > 1 && $10 != "-" && index($3, f) { print $1; exit }' "$work/index.tab")"
  [[ "$ver" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { rm -rf "$work"; die "no LTS release with a macOS $arch tarball found in index.tab"; }
  if [ -d "$RUNTIME_DIR/node-$ver-darwin-$arch" ]; then info "Node.js $ver is already installed"; rm -rf "$work"; NODE_BIN="$RUNTIME_DIR/node-$ver-darwin-$arch/bin/node"; return 0; fi
  tgz="node-$ver-darwin-$arch.tar.gz"
  log "Downloading Node.js $ver ($tgz)"
  fetch "$NODE_DIST/$ver/SHASUMS256.txt" "$work/SHASUMS256.txt" || { rm -rf "$work"; die "could not download SHASUMS256.txt for $ver"; }
  fetch "$NODE_DIST/$ver/$tgz" "$work/$tgz" || { rm -rf "$work"; die "could not download $tgz"; }
  sum="$(awk -v f="$tgz" '$2 == f { print $1 }' "$work/SHASUMS256.txt")"
  got="$(shasum -a 256 "$work/$tgz" | awk '{print $1}')"
  [ -n "$sum" ] && [ "$sum" = "$got" ] || { rm -rf "$work"; die "checksum mismatch for $tgz (expected ${sum:-none}, got $got): not installing it"; }
  info "SHA-256 matches the release's SHASUMS256.txt"
  tar -xzf "$work/$tgz" -C "$work" || { rm -rf "$work"; die "could not unpack $tgz"; }
  [ -x "$work/node-$ver-darwin-$arch/bin/node" ] || { rm -rf "$work"; die "$tgz has no bin/node"; }
  if [ "${FLEET_SKIP_CODESIGN:-0}" != 1 ]; then
    codesign --verify --strict "$work/node-$ver-darwin-$arch/bin/node" 2>/dev/null || { rm -rf "$work"; die "bin/node in $tgz has no valid code signature: not installing it"; }
    auth="$(codesign -dv --verbose=4 "$work/node-$ver-darwin-$arch/bin/node" 2>&1 | sed -n 's/^Authority=//p' | head -1)"
    team="$(codesign -dv --verbose=4 "$work/node-$ver-darwin-$arch/bin/node" 2>&1 | sed -n 's/^TeamIdentifier=//p')"
    case "$auth" in
      "Developer ID Application: "*Node.js*|"Developer ID Application: "*OpenJS*) info "signed by $auth (team $team)" ;;
      *) rm -rf "$work"; die "bin/node is signed by '${auth:-nobody}', not the Node.js or OpenJS Foundation: not installing it" ;;
    esac
  fi
  as_root mkdir -p "$RUNTIME_DIR"
  as_root rm -rf "$RUNTIME_DIR/node-$ver-darwin-$arch"
  as_root mv "$work/node-$ver-darwin-$arch" "$RUNTIME_DIR/"
  for old in "$RUNTIME_DIR"/node-v*-darwin-*; do [ "$old" = "$RUNTIME_DIR/node-$ver-darwin-$arch" ] || as_root rm -rf "$old"; done
  if [ -z "$FLEET_ROOT" ]; then as_root chown -R root:wheel "$RUNTIME_DIR"; fi
  as_root chmod -R go-w "$RUNTIME_DIR"
  rm -rf "$work"
  NODE_BIN="$RUNTIME_DIR/node-$ver-darwin-$arch/bin/node"
  info "Node.js $ver installed in $RUNTIME_DIR (root-owned)"
}

NODE_BIN=""
cur="$(current_node)"
if [ -n "$cur" ] && [ "$UPDATE_NODE" = 0 ]; then
  NODE_BIN="$cur/bin/node"
  info "using the fleet's Node.js $("$NODE_BIN" -v) in $RUNTIME_DIR (re-run with --update-node for a newer LTS)"
else
  install_node
fi
node_version_ok "$NODE_BIN" || die "$NODE_BIN does not run or is older than Node.js 22.5 (re-run with --update-node)"
if [ -z "$FLEET_ROOT" ] && ! node_owner_ok "$NODE_BIN"; then die "$NODE_BIN: $NODE_OWNER_PROBLEM"; fi
command -v openssl >/dev/null 2>&1 || die "openssl is required for enrollment (it is part of macOS)"

# ------------------------------------------------------------------ executor mode
# Re-runs keep the executor's mode unless --exec-live / --exec-dry-run says
# otherwise; a new install is dry-run. Going live is confirmed here.
OLD_EXEC_MODE=0
[ -f "$EXEC_PLIST" ] && [ "$(as_root plutil -extract EnvironmentVariables.EXEC_LIVE raw -o - "$EXEC_PLIST" 2>/dev/null)" = 1 ] && OLD_EXEC_MODE=1
EXEC_MODE="${EXEC_MODE:-$OLD_EXEC_MODE}"
if [ "$EXEC_MODE" = 1 ] && [ "$OLD_EXEC_MODE" != 1 ]; then
  warn "LIVE: actions approved on the orchestrator will run (pf blocks, kill, launchctl disable and bootout)."
  confirm_no "Make the remediation executor live?" || EXEC_MODE=0
fi

# ------------------------------------------------------------------ settings
node_load_settings
node_ask_settings
node_review "LaunchDaemon $LABEL"

[ "$DRY" = 1 ] || as_root launchctl bootout "system/$LABEL" 2>/dev/null || true
[ -z "$FLEET_ROOT" ] && [ ! -d /opt ] && as_root install -d -m 755 -o root -g wheel /opt
node_install_code "$SRC"
[ -z "$FLEET_ROOT" ] && as_root chown -R root:wheel "$CODE_DIR"
node_enroll
node_ask_model
node_write_settings
node_write_exec_key
node_check_model

# ------------------------------------------------------------------ LaunchDaemon
log "Writing the LaunchDaemon $PLIST"
as_root mkdir -p "$LOG_DIR" "$(dirname "$PLIST")"; as_root chmod 750 "$LOG_DIR"
POLL_URL_V="https://$ORCH:8773/poll"
xml() { printf '%s' "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g'; }
tmp="$(mktemp)"
cat > "$tmp" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$(xml "$NODE_BIN")</string>
    <string>$(xml "$CODE_DIR/poll-client.js")</string>
    <string>--url</string><string>$(xml "$POLL_URL_V")</string>
    <string>--tls-dir</string><string>$(xml "$TLS_DIR")</string>
    <string>--spool</string><string>$(xml "$SPOOL_DIR")</string>
    <string>--interval</string><string>$(xml "$POLL_INTERVAL")</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>FLEET_NODE_ENV</key><string>$(xml "$ENV_FILE")</string>
    <key>FLEET_SECRETS_DIR</key><string>$(xml "$SECRETS_DIR")</string>
    <key>NODE_ID</key><string>$(xml "$NODE_ID")</string>
    <key>REPORT_URL</key><string>$(xml "https://$ORCH:8770/mcp")</string>
    <key>MCP_TLS_DIR</key><string>$(xml "$TLS_DIR")</string>
    <key>EXEC_SOCKET</key><string>$(xml "$EXEC_SOCK")</string>
    <key>EXEC_STATUS_FILE</key><string>$(xml "$EXEC_STATUS")</string>
    <key>PATH</key><string>/usr/bin:/bin:/usr/sbin:/sbin</string>
  </dict>
  <key>UserName</key><string>root</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>30</integer>
  <key>Umask</key><integer>63</integer>
  <key>WorkingDirectory</key><string>$(xml "$CODE_DIR")</string>
  <key>StandardOutPath</key><string>$(xml "$LOG_DIR/poll.log")</string>
  <key>StandardErrorPath</key><string>$(xml "$LOG_DIR/poll.log")</string>
</dict>
</plist>
EOF
plutil -lint "$tmp" >/dev/null || { rm -f "$tmp"; die "the generated LaunchDaemon property list is invalid"; }
as_root install -m 644 "$tmp" "$PLIST"; rm -f "$tmp"
[ -z "$FLEET_ROOT" ] && as_root chown root:wheel "$PLIST"
if [ "$DRY" != 1 ]; then
  as_root launchctl bootstrap system "$PLIST" || die "launchctl bootstrap failed (see: sudo launchctl print system/$LABEL)"
  sleep 5
  if as_root launchctl print "system/$LABEL" 2>/dev/null | grep -q 'state = running'; then info "$LABEL is running"
  else warn "$LABEL is not running: see $LOG_DIR/poll.log and sudo launchctl print system/$LABEL"; fi
  as_root tail -n 3 "$LOG_DIR/poll.log" 2>/dev/null | sed 's/^/    /' || true
fi

# ------------------------------------------------------------------ remediation executor
# Same governed executor as Linux and Windows (transport/node): the policy
# gate, an HMAC approval bound to the exact intent and minted on the
# orchestrator with this node's key, single use, then a fixed argv. Dry-run
# unless live.
log "Remediation executor ($([ "$EXEC_MODE" = 1 ] && echo LIVE || echo dry-run))"
[ -f "$CODE_DIR/exec-service.js" ] && [ -f "$CODE_DIR/pf-anchor.conf" ] || die "the bundle has no exec-service.js or pf-anchor.conf: unpack the current macos-node.tgz"
grep -q '^anchor "com.apple/\*"' "$FLEET_ROOT/etc/pf.conf" 2>/dev/null || [ -n "$FLEET_ROOT" ] \
  || warn "/etc/pf.conf has no 'anchor \"com.apple/*\"' line: block_ip rules would load but not apply"
as_root install -d -m 700 "$EXEC_DB_DIR"
ADMIN_GID="$(dscl . -read /Groups/admin PrimaryGroupID 2>/dev/null | awk '{print $2}')"
[[ "$ADMIN_GID" =~ ^[0-9]+$ ]] || die "could not find the admin group"
[ "$DRY" = 1 ] || as_root launchctl bootout "system/$EXEC_LABEL" 2>/dev/null || true
tmp="$(mktemp)"
cat > "$tmp" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
<key>Label</key><string>$EXEC_LABEL</string>
<key>ProgramArguments</key>
<array>
  <string>$(xml "$NODE_BIN")</string>
  <string>$(xml "$CODE_DIR/exec-service.js")</string>
</array>
<key>EnvironmentVariables</key>
<dict>
  <key>EXEC_LIVE</key><string>$EXEC_MODE</string>
  <key>EXEC_POLICY</key><string>$(xml "$CODE_DIR/policy.json")</string>
  <key>EXEC_KEY_FILE</key><string>$(xml "$EXEC_KEY_DIR/approval.key")</string>
  <key>EXEC_DB</key><string>$(xml "$EXEC_DB_DIR/remediation.db")</string>
  <key>EXEC_LISTEN</key><string>$(xml "$EXEC_SOCK")</string>
  <key>EXEC_SOCKET_GID</key><string>$ADMIN_GID</string>
  <key>EXEC_SOCKET_MODE</key><string>660</string>
  <key>EXEC_STATUS_FILE</key><string>$(xml "$EXEC_STATUS")</string>
  <key>FLEET_NODE_ENV</key><string>$(xml "$ENV_FILE")</string>
  <key>PATH</key><string>/usr/bin:/bin:/usr/sbin:/sbin</string>
</dict>
<key>UserName</key><string>root</string>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>ThrottleInterval</key><integer>30</integer>
<key>Umask</key><integer>63</integer>
<key>WorkingDirectory</key><string>$(xml "$CODE_DIR")</string>
<key>StandardOutPath</key><string>$(xml "$LOG_DIR/exec.log")</string>
<key>StandardErrorPath</key><string>$(xml "$LOG_DIR/exec.log")</string>
</dict>
</plist>
EOF
plutil -lint "$tmp" >/dev/null || { rm -f "$tmp"; die "the generated executor property list is invalid"; }
as_root install -m 644 "$tmp" "$EXEC_PLIST"; rm -f "$tmp"
[ -z "$FLEET_ROOT" ] && as_root chown root:wheel "$EXEC_PLIST"
if [ "$DRY" != 1 ]; then
  as_root launchctl bootstrap system "$EXEC_PLIST" || die "launchctl bootstrap $EXEC_LABEL failed (see: sudo launchctl print system/$EXEC_LABEL)"
  sleep 3
  if as_root launchctl print "system/$EXEC_LABEL" 2>/dev/null | grep -q 'state = running'; then info "$EXEC_LABEL is running"
  else warn "$EXEC_LABEL is not running: see $LOG_DIR/exec.log"; fi
  as_root tail -n 2 "$LOG_DIR/exec.log" 2>/dev/null | sed 's/^/    /' || true
fi

node_record_run "$RUN_ACTION" finished
echo
log "macOS node install complete."
info "Logs     : $LOG_DIR/poll.log  (each investigation also leaves a .log in $SPOOL_DIR)"
info "Reports  : $SPOOL_DIR"
info "Settings : $ENV_FILE (re-run this installer to change them)"
info "Model    : sudo $NODE_BIN $CODE_DIR/check-model.js"
info "Optional : give $NODE_BIN Full Disk Access (System Settings > Privacy & Security) for protected folders."
info "On the orchestrator, the node appears under $NODE_ID in the AI Fleet tab of the SIEM AI Assistant."
info "Executor : $([ "$EXEC_MODE" = 1 ] && echo LIVE || echo dry-run), log $LOG_DIR/exec.log; send an approved request (as an administrator):"
info "           $NODE_BIN $CODE_DIR/exec-client.js --request <file>"
