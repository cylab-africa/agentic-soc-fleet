---
name: sys-guard-memory-forensics
description: Memory forensics skill for Linux hosts. Covers live process memory
  inspection, full RAM acquisition via LiME, and dump analysis via Volatility 3.
  Load when fileless malware, process injection, deleted-binary execution, or
  memory-resident threats are suspected.
metadata:
  author: Edwin Kairu (ekairu@cmu.edu)
---
 
# Linux Memory Forensics
 
This skill extends `sys-guard-triage` with memory forensic capability. Load it
when triage findings suggest fileless malware, anonymous executable memory
regions, processes whose binaries have been deleted from disk, or when full RAM
acquisition is warranted.
 
Always load `sys-guard-triage` first. The Safety Guardrails and
report-client helper defined there apply to all activity in this skill.
 
---
 
# Memory Forensics
 
## Live Process Memory Inspection
```bash
# List all running processes with memory usage
ps auxww --sort=-%mem | head -20
 
# Process memory map
sudo -n pmap -x <PID>
 
# Detailed memory regions from /proc
sudo -n cat /proc/<PID>/maps
sudo -n cat /proc/<PID>/smaps
 
# Environment variables (may expose credentials)
sudo -n strings /proc/<PID>/environ
 
# Command line used to launch the process
sudo -n cat /proc/<PID>/cmdline | tr '\0' ' '
 
# Open file descriptors
sudo -n ls -lah /proc/<PID>/fd
 
# Check if process executable has been deleted from disk
sudo -n ls -lah /proc/<PID>/exe
```
 
## System-Wide Memory Overview
```bash
# Memory usage summary
free -h
 
# Detailed memory statistics
cat /proc/meminfo
 
# Anonymous executable memory regions (shellcode indicator)
sudo -n grep -r "rwxp" /proc/*/maps 2>/dev/null
```
 
## Strings-Based Memory Triage
```bash
# Extract strings from a live process's memory
sudo -n strings /proc/<PID>/mem 2>/dev/null | \
  grep -Ei "(password|token|bearer|secret|http|\.onion)" | head -50
 
# Scan all process memory for network IOCs
for pid in $(ls /proc | grep -E '^[0-9]+$'); do
  sudo -n strings /proc/$pid/mem 2>/dev/null | \
    grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | \
    grep -v "^127\.\|^0\.\|^255\."
done 2>/dev/null | sort -u
```
 
## Full Memory Acquisition (LiME)
 
> Loading a kernel module is an invasive action. Perform memory acquisition
> only when justified. Log the action per Guardrail 6 in `sys-guard-triage`.
 
Install / build:
```bash
apt install build-essential linux-headers-$(uname -r)
git clone https://github.com/504ensicsLabs/LiME.git /opt/lime
cd /opt/lime/src && make
```
 
Acquire to local file:
```bash
sudo -n insmod /opt/lime/src/lime-$(uname -r).ko \
  "path=/tmp/memory.lime format=lime"
```
 
Hash immediately after acquisition:
```bash
sha256sum /tmp/memory.lime
```
 
Unload module after acquisition:
```bash
sudo -n rmmod lime
```
 
## Memory Analysis (Volatility 3)
```bash
# Identify OS and kernel version from dump
vol3 -f /tmp/memory.lime banners.Banners
 
# List running processes
vol3 -f /tmp/memory.lime linux.pslist.PsList
 
# Process tree
vol3 -f /tmp/memory.lime linux.pstree.PsTree
 
# Detect hidden or unlinked processes (rootkit indicator)
vol3 -f /tmp/memory.lime linux.psaux.PsAux
 
# Network connections at time of acquisition
vol3 -f /tmp/memory.lime linux.netstat.Netstat
 
# Check for hidden kernel modules
vol3 -f /tmp/memory.lime linux.check_modules.CheckModules
 
# Check for modified system call table (rootkit indicator)
vol3 -f /tmp/memory.lime linux.check_syscall.CheckSyscall
 
# Scan for bash history in memory
vol3 -f /tmp/memory.lime linux.bash.Bash
```
