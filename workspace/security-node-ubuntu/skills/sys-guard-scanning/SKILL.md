---
name: sys-guard-scanning
description: Deep scanning skill for Linux hosts. Covers rootkit detection,
  malware scanning, file integrity verification, and forensic document/binary
  analysis via the Didier Stevens Suite.
metadata:
  author: Edwin Kairu (ekairu@cmu.edu)
---
 
# Linux Deep Scanning
 
This skill extends `sys-guard-triage` with deep scanning capability. Load it
when rootkit detection, antivirus scanning, file integrity auditing, or
analysis of suspicious documents and binaries is required.
 
Always load `sys-guard-triage` first.
 
> Several tools in this skill are I/O-intensive and may alter file access
> timestamps. During an active compromise, prefer targeted scans over
> system-wide ones.
 
---
 
# Rootkit & Malware Scanning
 
## Rootkit Scanners
```bash
rkhunter --check
chkrootkit
```
 
May produce false positives. Validate all findings manually before acting.
 
## Antivirus Scan (Targeted)
```bash
# Scope to high-risk directories
clamscan -r /home
clamscan -r /tmp /var/tmp /dev/shm
clamscan -r /usr/local/bin /opt
```
 
## Lynis System Audit
```bash
lynis audit system
```
 
Key output sections: Warnings, Suggestions, Hardening index.
 
---
 
# File Integrity & Package Verification
 
## AIDE
```bash
# Initialize (first run only)
aideinit
mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz
 
# Run integrity check against baseline
aide --check
```
 
## Debian Package Verification
```bash
debsums -s
```
 
## RHEL Package Verification
```bash
rpm -Va
```
 
Output flags to investigate: S (size), M (permissions), 5 (checksum),
T (mtime), U/G (owner/group).
 
---
 
# Forensic Analysis (Didier Stevens Suite)
 
Never execute suspicious files — use these tools for static inspection only.
 
## Installation
```bash
sudo -n mkdir -p /opt/forensics
sudo -n wget -q -P /opt/forensics \
  https://raw.githubusercontent.com/DidierStevens/DidierStevensSuite/master/base64dump.py \
  https://raw.githubusercontent.com/DidierStevens/DidierStevensSuite/master/re-search.py \
  https://raw.githubusercontent.com/DidierStevens/DidierStevensSuite/master/zipdump.py \
  https://raw.githubusercontent.com/DidierStevens/DidierStevensSuite/master/1768.py \
  https://raw.githubusercontent.com/DidierStevens/DidierStevensSuite/master/pdf-parser.py \
  https://raw.githubusercontent.com/DidierStevens/DidierStevensSuite/master/oledump.py
sudo -n chmod +x /opt/forensics/*.py
```
 
## Common Tasks
```bash
# Decode Base64 payloads
python3 /opt/forensics/base64dump.py <file>
 
# Search for IPv4 addresses in logs
python3 /opt/forensics/re-search.py -n ipv4 <logfile>
 
# Inspect ZIP without extraction
python3 /opt/forensics/zipdump.py <suspicious.zip>
 
# Extract Cobalt Strike Beacon configuration
python3 /opt/forensics/1768.py <payload.bin>
 
# Inspect Office and PDF documents
python3 /opt/forensics/pdf-parser.py <file.pdf>
python3 /opt/forensics/oledump.py <file.doc>
```
