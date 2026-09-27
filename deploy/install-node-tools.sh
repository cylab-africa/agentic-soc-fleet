#!/usr/bin/env bash
#
# install-node-tools.sh — install the Linux tooling the sys-guard-* skills use.
#
# A base Ubuntu 24.04 install already provides the tools triage and remediation
# rely on (coreutils, util-linux, procps, iproute2, systemd, cron, nftables).
# The forensic and scanning skills need additional packages; memory-forensics
# additionally needs a build toolchain (LiME) and Volatility 3.
#
# Usage:
#   deploy/install-node-tools.sh core     # investigative tools (triage, disk, scanning, remediation)
#   deploy/install-node-tools.sh memory    # LiME + Volatility 3 (memory-forensics)
#   deploy/install-node-tools.sh all       # both
#
set -euo pipefail

# Covers sys-guard-triage, sys-guard-disk-forensics, sys-guard-scanning,
# and sys-guard-remediation.
CORE_PKGS=(binutils xxd lsof nmap tcpdump auditd debsums
           clamav clamav-freshclam rkhunter chkrootkit file)

# Build toolchain for memory-forensics. linux-headers must match the RUNNING
# kernel, so this is re-run after every kernel upgrade.
MEM_PKGS=(build-essential "linux-headers-$(uname -r)" git python3-venv pipx)

log() { printf '\n== %s ==\n' "$*"; }

install_core() {
  log "Installing investigative tooling"
  sudo apt-get update
  sudo apt-get install -y "${CORE_PKGS[@]}"
  log "Updating ClamAV signatures (freshclam)"
  sudo freshclam || echo "freshclam failed (often a transient mirror issue); re-run 'sudo freshclam' later."
}

install_memory() {
  log "Installing memory-forensics build toolchain"
  sudo apt-get update
  sudo apt-get install -y "${MEM_PKGS[@]}"

  log "Building LiME for kernel $(uname -r)"
  if [ ! -d /opt/lime ]; then
    sudo git clone https://github.com/504ensicsLabs/LiME.git /opt/lime
  fi
  sudo make -C /opt/lime/src            # produces /opt/lime/src/lime-$(uname -r).ko

  log "Installing Volatility 3 (pipx)"
  pipx install volatility3 || pipx upgrade volatility3
  pipx ensurepath

  cat <<'NOTE'

Volatility 3 is installed, but Linux memory analysis also needs a symbol table
(ISF) for the EXACT kernel of each image you analyze. Volatility cannot
auto-download Linux symbols. Generate one per kernel with dwarf2json:

  https://github.com/volatilityfoundation/dwarf2json

against that kernel's debug symbols (the linux-image-$(uname -r)-dbgsym package
from Ubuntu's ddebs repository, or a vmlinux carrying DWARF), then place the
resulting JSON under Volatility's symbols/linux/ directory. See
docs/04-security-node-setup.md for details.

Re-run this script's 'memory' mode after any kernel upgrade to rebuild LiME.
NOTE
}

case "${1:-core}" in
  core)   install_core ;;
  memory) install_memory ;;
  all)    install_core; install_memory ;;
  *) echo "usage: $0 [core|memory|all]" >&2; exit 2 ;;
esac

log "Done: ${1:-core}"
