#!/bin/sh
# import-exec-keys.sh - move node remediation keys from the registration
# server's drop folder into /etc/agentic-fleet/exec-keys (root only), where
# mint-approval.js reads them. Run as root by agentic-fleet-exec-keys.path
# whenever the registration server receives a key at enrollment.
#
# The registration server runs as the service account and cannot read or
# write /etc/agentic-fleet/exec-keys; this script is the only way in. Each key
# is checked (host-name file name, 64 hex characters, a plain file) before it
# replaces the node's previous key.
set -eu
IN="${EXEC_KEY_INCOMING:-/var/lib/agentic-fleet/exec-keys-incoming}"
OUT="${EXEC_KEY_DIR:-/etc/agentic-fleet/exec-keys}"
umask 077
install -d -m 700 -o root -g root "$OUT"
[ -d "$IN" ] || exit 0
# Partial writes the server never renamed (it crashed mid-write)
find "$IN" -maxdepth 1 -type f -name '.*.tmp' -mmin +10 -delete
for f in "$IN"/*.key; do
  [ -e "$f" ] || continue
  name="$(basename "$f" .key)"
  if [ -L "$f" ] || [ ! -f "$f" ] || ! printf '%s\n' "$name" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$'; then
    echo "rejected $f: not a plain file named <host name>.key" >&2; rm -f "$f"; continue
  fi
  key="$(head -c 200 "$f" | tr -d '\r\n')"
  if ! printf '%s\n' "$key" | grep -Eq '^[0-9a-f]{64}$'; then
    echo "rejected the remediation key for $name: not 64 lower-case hex characters" >&2; rm -f "$f"; continue
  fi
  tmp="$(mktemp "$OUT/.import.XXXXXX")"
  printf '%s\n' "$key" > "$tmp"
  chown root:root "$tmp"; chmod 600 "$tmp"
  mv -f "$tmp" "$OUT/$name.key"
  rm -f "$f"
  echo "imported the remediation key for $name"
done
