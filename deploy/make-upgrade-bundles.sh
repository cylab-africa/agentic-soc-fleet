#!/usr/bin/env bash
# Build per-host v0.2 upgrade bundles from a git ref, so the orchestrator and
# nodes (which have no git) only need scp + tar/Expand-Archive.
#
# Usage: deploy/make-upgrade-bundles.sh [ref] [outdir]
#   ref     default: origin/v0.2-dev
#   outdir  default: ./dist
# Produces <outdir>/v0.2-<sha>/{orchestrator.tgz,ubuntu-node.tgz,windows-node.zip,SHA256SUMS}
set -euo pipefail

REF="${1:-origin/v0.2-dev}"
OUT="${2:-dist}"
SHA=$(git rev-parse --short "$REF")
DEST="$OUT/v0.2-$SHA"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

git archive "$REF" transport workspace deploy/install-node-exec.sh deploy/install-node-exec-windows.ps1 | tar -x -C "$WORK"
T="$WORK/transport"; W="$WORK/workspace"; DP="$WORK/deploy"
mkdir -p "$DEST"

# --- orchestrator ---
O="$WORK/orchestrator"
mkdir -p "$O/report-sink" "$O/skills/soc-alert-poll" "$O/workspace" "$O/openclaw-v02/common" "$O/openclaw-v02/registration"
cp "$T/report-sink/server.js"                         "$O/report-sink/"
cp "$W/orchestrator/skills/soc-alert-poll/SKILL.md"   "$O/skills/soc-alert-poll/"
cp "$W/orchestrator/AGENTS.md"                       "$O/workspace/"
cp "$T/common/"{launcher,state,mcp-pin}.js            "$O/openclaw-v02/common/"
cp "$T/registration/"{registration-server,poll-server,enqueue-directive,queue-status,ledger-audit,pin-check}.js "$O/openclaw-v02/registration/"
# Approval minting only (the orchestrator holds the per-node remediation keys).
mkdir -p "$O/openclaw-v02/node-exec"; cp "$T/node-exec/"{intent,approvals,mint-approval}.js "$O/openclaw-v02/node-exec/"
# ES-module package manifest: the v0.2 scripts use `import`, so Node must see
# "type":"module" (a bare `npm init` omits it and the services fail to start).
cat > "$O/openclaw-v02/package.json" <<'JSON'
{ "name": "openclaw-v02-orchestrator", "private": true, "type": "module",
  "dependencies": { "express": "^4.19.0" } }
JSON
tar czf "$DEST/orchestrator.tgz" -C "$O" .

# --- Ubuntu node ---
U="$WORK/ubuntu"
mkdir -p "$U/openclaw-v02/common" "$U/openclaw-v02/registration" "$U/workspace" "$U/skills/sys-guard-triage"
cp "$T/common/launcher.js"                              "$U/openclaw-v02/common/"
cp "$T/registration/"{register-node,poll-client}.js     "$U/openclaw-v02/registration/"
mkdir -p "$U/openclaw-v02/node-exec" "$U/deploy"; cp "$T/node-exec/"{intent,gate,approvals,executor,exec-core,exec-service,exec-client}.js "$T/node-exec/policy.json" "$U/openclaw-v02/node-exec/"
cp "$DP/install-node-exec.sh" "$U/deploy/"; chmod 755 "$U/deploy/install-node-exec.sh"
cp "$W/security-node-ubuntu/AGENTS.md"                  "$U/workspace/"
cp "$W/security-node-ubuntu/skills/sys-guard-triage/SKILL.md" "$U/skills/sys-guard-triage/"
printf '{ "name": "openclaw-v02-node", "private": true, "type": "module" }\n' > "$U/openclaw-v02/package.json"
tar czf "$DEST/ubuntu-node.tgz" -C "$U" .

# --- Windows node ---
N="$WORK/windows"
mkdir -p "$N/openclaw-v02/common" "$N/openclaw-v02/registration" "$N/skills/sys-guard-triage" "$N/workspace"
cp "$T/common/launcher.js"                              "$N/openclaw-v02/common/"
cp "$T/registration/"{register-node,poll-client}.js     "$N/openclaw-v02/registration/"
cp "$W/security-node-windows/skills/sys-guard-triage/SKILL.md" "$N/skills/sys-guard-triage/"
cp "$W/security-node-windows/AGENTS.md"                 "$N/workspace/"
mkdir -p "$N/openclaw-v02/node-exec" "$N/deploy"; cp "$T/node-exec/"{intent,gate,approvals,executor,exec-core,exec-service,exec-client}.js "$T/node-exec/policy.json" "$N/openclaw-v02/node-exec/"
cp "$DP/install-node-exec-windows.ps1" "$N/deploy/"
printf '{ "name": "openclaw-v02-node", "private": true, "type": "module" }\n' > "$N/openclaw-v02/package.json"
( cd "$N" && zip -qr "$OLDPWD/$DEST/windows-node.zip" . )

( cd "$DEST" && shasum -a 256 orchestrator.tgz ubuntu-node.tgz windows-node.zip > SHA256SUMS )
echo "bundles for $REF ($SHA) in $DEST"
cat "$DEST/SHA256SUMS"
