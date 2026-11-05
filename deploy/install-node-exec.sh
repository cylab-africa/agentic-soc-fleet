#!/usr/bin/env bash
# Install the privileged remediation executor on an Ubuntu node (v0.2, rec #2).
#
# Run by the operator, elevated with their own sudo password:
#   sudo ./install-node-exec.sh --node-user <NODE_USER> [--src DIR] [--node-bin PATH] [--live]
#
# The remediation key is read from a hidden prompt (paste the value shown on the
# orchestrator), so it is never written anywhere <NODE_USER> — and therefore the
# agent — can read. No password is stored.
#
# Result:
#   /opt/openclaw-exec/            code + policy.json, root:root, read-only to others
#   /etc/openclaw/exec/approval.key  root 0600, handed to the service via LoadCredential
#   openclaw-exec.socket           /run/openclaw-exec.sock, root:<NODE_USER group> 0660
#   openclaw-exec.service          root, sandboxed, dry-run unless --live
set -euo pipefail

NODE_USER=""; SRC=""; NODE_BIN=""; LIVE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --node-user) NODE_USER="$2"; shift 2;;
    --src)       SRC="$2"; shift 2;;
    --node-bin)  NODE_BIN="$2"; shift 2;;
    --live)      LIVE=1; shift;;
    *) echo "unknown option: $1" >&2; exit 2;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }
[ -n "$NODE_USER" ] && id "$NODE_USER" >/dev/null 2>&1 || { echo "--node-user <existing account> is required" >&2; exit 2; }
SRC="${SRC:-$(eval echo ~"$NODE_USER")/openclaw-v02/node-exec}"
for f in intent.js gate.js approvals.js exec-core.js exec-service.js policy.json; do
  [ -f "$SRC/$f" ] || { echo "missing $SRC/$f" >&2; exit 1; }
done

# The service runs Node as root, so the Node binary must not be changeable by
# <NODE_USER> (e.g. a per-user nvm install would let the agent replace it).
NODE_BIN="${NODE_BIN:-$(command -v node || true)}"
[ -n "$NODE_BIN" ] || { echo "no node on root's PATH; pass --node-bin /usr/bin/node" >&2; exit 1; }
NODE_BIN=$(readlink -f "$NODE_BIN")
p="$NODE_BIN"
while :; do
  own=$(stat -c %u "$p"); perm=$(stat -c %a "$p")
  if [ "$own" != 0 ] || [ $(( 8#$perm & 8#022 )) -ne 0 ]; then
    echo "refusing: $p is not root-owned or is group/other-writable. Install a system Node.js >= 22.5 (root-owned) and pass --node-bin." >&2
    exit 1
  fi
  [ "$p" = / ] && break; p=$(dirname "$p")
done
"$NODE_BIN" -e 'const [a,b]=process.versions.node.split(".").map(Number); process.exit(a>22||(a===22&&b>=5)?0:1)' \
  || { echo "Node.js >= 22.5 required (node:sqlite)" >&2; exit 1; }

# Code and policy: root-owned copy, outside the agent's home.
install -d -o root -g root -m 755 /opt/openclaw-exec
for f in intent.js gate.js approvals.js exec-core.js exec-service.js policy.json; do
  install -o root -g root -m 644 "$SRC/$f" /opt/openclaw-exec/"$f"
done
printf '{ "name": "openclaw-exec", "private": true, "type": "module" }\n' > /opt/openclaw-exec/package.json
chmod 644 /opt/openclaw-exec/package.json

# Key: hidden prompt, unless one is already installed.
install -d -o root -g root -m 700 /etc/openclaw/exec
if [ ! -s /etc/openclaw/exec/approval.key ]; then
  read -rs -p "Remediation key for this node (paste, hidden): " KEY </dev/tty; echo
  [[ "$KEY" =~ ^[0-9a-fA-F]{64,}$ ]] || { echo "key must be >= 64 hex characters" >&2; exit 1; }
  ( umask 077; printf '%s\n' "$KEY" > /etc/openclaw/exec/approval.key )
  unset KEY
else
  echo "keeping existing /etc/openclaw/exec/approval.key"
fi
chown root:root /etc/openclaw/exec/approval.key; chmod 600 /etc/openclaw/exec/approval.key

GROUP=$(id -gn "$NODE_USER")
cat > /etc/systemd/system/openclaw-exec.socket <<EOF
[Unit]
Description=OpenClaw remediation executor socket

[Socket]
ListenStream=/run/openclaw-exec.sock
SocketUser=root
SocketGroup=$GROUP
SocketMode=0660
Accept=no

[Install]
WantedBy=sockets.target
EOF

cat > /etc/systemd/system/openclaw-exec.service <<EOF
[Unit]
Description=OpenClaw remediation executor (governed, root)
Requires=openclaw-exec.socket
After=openclaw-exec.socket

[Service]
Type=simple
ExecStart=$NODE_BIN /opt/openclaw-exec/exec-service.js
Environment=EXEC_LIVE=$LIVE
Environment=EXEC_POLICY=/opt/openclaw-exec/policy.json
Environment=EXEC_DB=/var/lib/openclaw-exec/remediation.db
LoadCredential=approval-key:/etc/openclaw/exec/approval.key
StateDirectory=openclaw-exec
StateDirectoryMode=0700
Restart=on-failure
# Root, but only the capabilities the mapped ops need
# (iptables: NET_ADMIN/NET_RAW; kill: KILL; systemctl talks to PID 1 over D-Bus).
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_KILL
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=read-only
PrivateTmp=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now openclaw-exec.socket
systemctl restart openclaw-exec.service 2>/dev/null || true
echo "installed: /opt/openclaw-exec (EXEC_LIVE=$LIVE), socket /run/openclaw-exec.sock (group $GROUP)"
systemctl --no-pager --lines=3 status openclaw-exec.service || true
