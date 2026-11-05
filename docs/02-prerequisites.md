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

From v0.2, the account that runs OpenClaw uses **standard Ubuntu sudo: a
password is required** — do not grant `NOPASSWD`. The investigating agent is a
read-only collector; an agent that can become root without a password could also
rewrite its own policy, read the remediation key, or remediate unattended, which
defeats the separation between investigation and governed remediation
(`transport/node-exec/`). Operators still use `sudo` interactively to install
and configure services.

The agent runs every privileged command as `sudo -n`, which fails immediately
with `sudo: a password is required` instead of waiting for input. The skills
record that as an "elevated access unavailable" limitation and continue with
unprivileged collection. To keep routine triage evidence available without
root, give the service account read access to system logs:

```bash
sudo usermod -aG adm,systemd-journal "$USER"   # /var/log/auth.log, syslog; full journalctl
```

Collection that genuinely needs root — raw block devices (disk forensics),
LiME memory acquisition, other users' `/proc/<pid>/mem` — is no longer
autonomous; request it as an operator-run task.

> **Upgrading from v0.1:** v0.1 configured `"$USER ALL=(ALL:ALL) NOPASSWD: ALL"`
> in `/etc/sudoers.d/$USER`. Remove it as described in
> [`upgrade-v0.1.1-to-v0.2.md`](upgrade-v0.1.1-to-v0.2.md) (Ubuntu node step).


The security node's `sys-guard-*` skills also require forensic and scanning tools that are not in a base install (and a build toolchain for memory forensics). See **Node Tooling Prerequisites** in [04-security-node-setup.md](04-security-node-setup.md), or run [`deploy/install-node-tools.sh`](../deploy/install-node-tools.sh).
