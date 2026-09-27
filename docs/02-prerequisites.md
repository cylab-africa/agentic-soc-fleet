# Prerequisites

## System Requirements

Orchestrator and Security Node: Ubuntu 24.04 LTS (Debian-family distributions work equivalently).

Pentest Agent: Kali Linux 2024.x or later.

All hosts: Node.js 22.16+ (Node 24 recommended), 4 GB RAM minimum, reachable over the lab network.

Network: All hosts must reach each other over the OpenClaw gateway port (default TCP/18789) and the MCP ports used in this documentation — TCP/8770 on the orchestrator (report sink) and TCP/8771 on each node (investigate server).

## Required Access

Administrative access (sudo) on each host to install OpenClaw and configure services.

An API key for the LiteLLM gateway that serves the fleet (e.g., a university-provided instance).

## Sudo Configuration

OpenClaw expects passwordless sudo for automated administrative tasks. On the Security Node, configure the user running OpenClaw:

```
echo "$USER ALL=(ALL:ALL) NOPASSWD: ALL" | sudo tee /etc/sudoers.d/$USER
```

If you prefer to scope sudo narrowly, grant only the commands used by the skills. Review the skill files in the files under `workspace/orchestrator/` before restricting sudo.


The security node's `sys-guard-*` skills also require forensic and scanning tools that are not in a base install (and a build toolchain for memory forensics). See **Node Tooling Prerequisites** in [04-security-node-setup.md](04-security-node-setup.md), or run [`deploy/install-node-tools.sh`](../deploy/install-node-tools.sh).
