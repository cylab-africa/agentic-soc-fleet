#!/usr/bin/env bash
# Build per-host install bundles from a git ref, so the orchestrator and
# nodes (which have no git) only need scp + tar/Expand-Archive.
#
# Usage: deploy/make-bundles.sh [ref] [outdir]
#   ref     default: origin/main (the current release). "worktree" bundles the working copy,
#           uncommitted changes included, labelled <HEAD>-dirty (for testing
#           before a commit; never deploy a dirty bundle to production)
#   outdir  default: ./dist
# Produces <outdir>/<FLEET_LINE, default v0.4>-<sha>/{orchestrator-install.tgz,ubuntu-node.tgz,macos-node.tgz,windows-node.zip,
#   kali-pentest.tgz,SHA256SUMS}
# There is no upgrade from v0.1 or from a fleet installed before the rename:
# install-orchestrator.sh installs fresh, and a re-run upgrades v0.2-da3f643
# or later.
set -euo pipefail

REF="${1:-origin/main}"
OUT="${2:-dist}"
LINE="${FLEET_LINE:-v0.4}"   # release line in bundle names and VERSION files
PATHS=(transport workspace siem-investigator assistant deploy pentest-harness)
WORK=$(mktemp -d)
# Portable archives: no extended attributes, ACLs or macOS metadata (GNU tar on
# the hosts warns "Ignoring unknown extended header keyword
# LIBARCHIVE.xattr.com.apple.provenance" otherwise), and every file owned by
# root, so extracting with sudo never assigns the build host's uid.
if tar --version 2>/dev/null | grep -q bsdtar; then
  TGZ_OPTS=(--no-xattrs --no-acls --no-mac-metadata --uid 0 --gid 0 --uname root --gname root)
else
  TGZ_OPTS=(--no-xattrs --no-acls --no-selinux --owner=0 --group=0 --numeric-owner)
fi
export COPYFILE_DISABLE=1     # macOS: no ._* AppleDouble files
mktgz() { local out="$1"; shift; tar "${TGZ_OPTS[@]}" -czf "$out" "$@"; }
trap 'rm -rf "$WORK"' EXIT
if [ "$REF" = worktree ]; then
  SHA="$(git rev-parse --short HEAD)-dirty"
  # tracked and untracked files, minus .gitignore'd ones (node_modules, dist)
  git ls-files -z --cached --others --exclude-standard -- "${PATHS[@]}" \
    | while IFS= read -r -d '' f; do [ -e "$f" ] && printf '%s\0' "$f"; done \
    | tar --null -T - -cf - | tar -x -C "$WORK"
else
  SHA=$(git rev-parse --short "$REF^{commit}")   # an annotated tag: its commit, not the tag object
  HAVE=(); for p in "${PATHS[@]}"; do if git cat-file -e "$REF:$p" 2>/dev/null; then HAVE+=("$p"); fi; done   # older refs have no pentest-harness
  git archive "$REF" "${HAVE[@]}" | tar -x -C "$WORK"
fi
DEST="$OUT/$LINE-$SHA"
# Line 2 of every VERSION file: when this bundle was built, so the installers
# can show which build of a version they install
BUILT="$(date -u '+%Y-%m-%d %H:%M UTC')"
# A rebuild replaces the earlier bundles of the same name (the latest test
# build of a commit is always in <line>-<commit>-dirty)
rm -rf "$DEST"
T="$WORK/transport"; W="$WORK/workspace"; DP="$WORK/deploy"
mkdir -p "$DEST"
DEST="$(cd "$DEST" && pwd)"   # absolute: later steps cd elsewhere

# --- orchestrator bundle (deploy/install-orchestrator.sh installs and upgrades) ---
# The SOC assistant web UI is built here, so the orchestrator needs no npm for it.
command -v npm >/dev/null 2>&1 || { echo "npm is required on the build host (SOC assistant web UI)" >&2; exit 1; }
( cd "$WORK/assistant/web" && npm ci --no-audit --no-fund >/dev/null && npm run build >/dev/null )
I="$WORK/orchestrator-install"
mkdir -p "$I/deploy" "$I/assistant/web"
cp "$DP/install-orchestrator.sh" "$DP/setup-ollama-tls.sh" "$DP/agentic-fleet-firewall" "$I/deploy/"
cp -r "$DP/lib" "$I/deploy/lib"
cp -r "$DP/config" "$I/deploy/config"     # dashboard template, ingest role, Kibana objects
cp -r "$T" "$I/transport"
cp -r "$WORK/siem-investigator" "$I/siem-investigator"
cp -r "$WORK/assistant/backend" "$WORK/assistant/deploy" "$WORK/assistant/README.md" "$I/assistant/"
cp -r "$WORK/assistant/web/dist" "$I/assistant/web/dist"
printf '%s\nbuilt %s\n' "$LINE-$SHA" "$BUILT" > "$I/VERSION"
find "$I" -name node_modules -prune -exec rm -rf {} + 2>/dev/null || true
chmod 755 "$I/deploy/"*.sh "$I/deploy/agentic-fleet-firewall" "$I/siem-investigator/install.sh"
# (packed after the node bundles, which it carries for download from the assistant)

# --- Ubuntu (Linux) node ---
# Every Node.js file a Linux or macOS node runs, from transport/node/, flat
# (as the Windows files are). mint-approval.js runs on the orchestrator only.
# tools-macos.js is included so the same tree serves macOS nodes.
U="$WORK/ubuntu"
mkdir -p "$U/agentic-fleet" "$U/deploy"
cp "$T/node/"{host-id,install-times,register-node,poll-client,report-client,investigate-node,result-digest,check-model,model,tools-common,tools-linux,tools-macos,intent,gate,approvals,executor,exec-core,exec-service,exec-client,contain,actions}.js \
   "$T/node/loop-spec.json" "$T/node/policy.json" "$T/node/fleet-footprint.json" "$U/agentic-fleet/"
mkdir -p "$U/deploy/lib"
cp "$DP/install-node-linux.sh" "$U/deploy/"; cp "$DP/lib/node.sh" "$U/deploy/lib/"
chmod 755 "$U/deploy/"*.sh
printf '{ "name": "agentic-fleet-node", "private": true, "type": "module" }\n' > "$U/agentic-fleet/package.json"
printf '%s\nbuilt %s\n' "$LINE-$SHA" "$BUILT" > "$U/VERSION"
mktgz "$DEST/ubuntu-node.tgz" -C "$U" .

# --- macOS node --- (same code; macOS installer instead of the Linux ones)
M="$WORK/macos"
mkdir -p "$M/deploy/lib"
cp -R "$U/agentic-fleet" "$U/VERSION" "$M/"
cp "$T/node/pf-anchor.conf" "$M/agentic-fleet/"   # pf rules for block_ip on macOS
cp "$DP/install-node-macos.sh" "$M/deploy/"; cp "$DP/lib/node.sh" "$M/deploy/lib/"; chmod 755 "$M/deploy/"*.sh
mktgz "$DEST/macos-node.tgz" -C "$M" .

# --- Windows node ---
# Windows PowerShell 5.1 only (built into Windows): no Node.js, OpenSSL or
# OpenClaw on Windows nodes. See docs/design/v0.2-node-loop.md.
N="$WORK/windows"
mkdir -p "$N/agentic-fleet" "$N/deploy"
cp "$T/windows/"*.ps1 "$T/windows/"*.psm1 "$N/agentic-fleet/"
cp "$T/node/loop-spec.json" "$T/node/policy.json" "$T/node/fleet-footprint.json" "$N/agentic-fleet/"
cp "$DP/install-node-windows.ps1" "$N/deploy/"
printf '%s\nbuilt %s\n' "$LINE-$SHA" "$BUILT" > "$N/VERSION"
# Windows PowerShell 5.1 reads a script without a byte order mark in the ANSI
# code page, so non-ASCII text would be garbled: keep the scripts ASCII.
if LC_ALL=C grep -l '[^ -~	]' "$N"/agentic-fleet/*.ps1 "$N"/agentic-fleet/*.psm1 "$N"/deploy/*.ps1 2>/dev/null; then
  echo "non-ASCII characters in the Windows scripts above; Windows PowerShell 5.1 would misread them" >&2; exit 1
fi
# zip adds to an existing archive, so start a new one (no stale files from an earlier build)
rm -f "$DEST/windows-node.zip"
( cd "$N" && zip -qrX "$DEST/windows-node.zip" . )

# The orchestrator bundle carries the node packages, so administrators can
# download them from the SIEM AI Assistant's AI Fleet tab
mkdir -p "$I/node-packages"
cp "$DEST/ubuntu-node.tgz" "$DEST/macos-node.tgz" "$DEST/windows-node.zip" "$I/node-packages/"
( cd "$I/node-packages" && shasum -a 256 ubuntu-node.tgz macos-node.tgz windows-node.zip > SHA256SUMS )
cp "$I/VERSION" "$I/node-packages/VERSION"
mktgz "$DEST/orchestrator-install.tgz" -C "$WORK" orchestrator-install

# --- Kali pentest agent --- (standalone: no fleet enrollment or certificates)
# The installer, its shared library, and the pentest workspace (policy files,
# skills, and the helper scripts a skill bundles, with their tests).
K="$WORK/kali-pentest"
mkdir -p "$K/deploy/lib" "$K/workspace"
cp "$DP/install-pentest-agent.sh" "$K/deploy/"; cp "$DP/lib/common.sh" "$K/deploy/lib/"
cp -R "$W/pentest-agent" "$K/workspace/pentest-agent"
# The own-stack harness and the two model-layer files it uses, in the same
# relative places as in the repository. Not installed yet: run it from here.
if [ -d "$WORK/pentest-harness" ]; then
  cp -R "$WORK/pentest-harness" "$K/pentest-harness"
  mkdir -p "$K/transport/node" "$K/transport/registration" "$K/transport/common"
  cp "$T/node/model.js" "$K/transport/node/"; cp "$T/registration/model-relay.js" "$K/transport/registration/"
  cp "$T/common/placeholders.js" "$K/transport/common/"
  printf '{ "private": true, "type": "module" }\n' > "$K/transport/package.json"
fi
find "$K" \( -name __pycache__ -o -name .DS_Store \) -prune -exec rm -rf {} + 2>/dev/null || true
chmod 755 "$K/deploy/install-pentest-agent.sh" "$K/workspace/pentest-agent/skills/pentest-vuln-scan/scripts/gvm_scan.py"
printf '%s\nbuilt %s\n' "$LINE-$SHA" "$BUILT" > "$K/VERSION"
mktgz "$DEST/kali-pentest.tgz" -C "$WORK" kali-pentest

( cd "$DEST" && shasum -a 256 orchestrator-install.tgz ubuntu-node.tgz macos-node.tgz windows-node.zip \
    kali-pentest.tgz > SHA256SUMS )
echo "bundles for $REF ($SHA) in $DEST"
cat "$DEST/SHA256SUMS"
