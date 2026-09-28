---
name: sys-guard-remediation
description: Controlled remediation skill for Linux hosts. Covers firewall-based
  containment, process termination, service isolation, and persistence removal.
  Load ONLY when remediation has been explicitly authorized by the Orchestrator.
metadata:
  author: Edwin Kairu (ekairu@cmu.edu)
---
 
# Linux Controlled Remediation
 
This skill provides the remediation capability for an OpenClaw security node.
 
> This skill must only be loaded when remediation has been explicitly
> authorized by the Orchestrator. All actions taken under this skill are
> invasive and modify system state. Every action must be logged per
> Guardrail 6 in `sys-guard-triage`.
 
Always load `sys-guard-triage` first.
 
---
 
## Blocking an IP
 
### iptables (Immediate)
```bash
iptables -I INPUT 1 -s <IP> -j DROP
```
 
### nftables
```bash
nft add rule inet filter input ip saddr <IP> drop
```
 
### firewalld
```bash
firewall-cmd --add-rich-rule='rule family="ipv4" source address="<IP>" drop'
```
 
## Persisting Firewall Rules
 
iptables (Debian/Ubuntu):
```bash
iptables-save > /etc/iptables/rules.v4
netfilter-persistent save
```
 
firewalld:
```bash
firewall-cmd --runtime-to-permanent
```
 
nftables:
```bash
nft list ruleset > /etc/nftables.conf
```
 
## Process Containment Strategy
 
Preferred escalation — do not skip steps:
 
1. Observe (`ps`, `lsof`, `pmap`)
2. `kill -TERM <PID>`
3. If required for forensic inspection: `kill -STOP <PID>`
4. `kill -KILL <PID>` only as last resort
 
Avoid `killall` or broad `pkill` patterns.
 
## Service Isolation
```bash
systemctl stop <service>
systemctl disable <service>
systemctl mask <service>
```
 
Verify after each step:
```bash
systemctl status <service>
```
 
---
 
# Persistence & Backdoor Checks
 
Run these checks after any containment action to confirm the threat cannot
re-spawn.
 
### Cron Jobs
```bash
crontab -l
for user in $(cut -f1 -d: /etc/passwd); do
  echo "=== $user ==="; sudo -n crontab -l -u $user 2>/dev/null
done
ls -lah /etc/cron*
```
 
### Systemd Persistence
```bash
systemctl list-unit-files --type=service --state=enabled
systemctl list-timers --all
ls -lah /etc/systemd/system/
```
 
### Init Scripts
```bash
ls -lah /etc/init.d/
cat /etc/rc.local
```
 
### SSH Backdoors
```bash
cat ~/.ssh/authorized_keys
cat /home/*/.ssh/authorized_keys 2>/dev/null
cat /root/.ssh/authorized_keys
```
 
After removal of malicious artifacts, run integrity verification:
 
Debian/Ubuntu:
```bash
debsums -s
```
 
RHEL:
```bash
rpm -Va
```
