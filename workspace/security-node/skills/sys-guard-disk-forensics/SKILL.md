---
name: sys-guard-disk-forensics
description: Disk forensics skill for Linux hosts. Covers partition enumeration,
  filesystem timeline analysis, file carving, forensic imaging, binary inspection,
  and anomaly detection. Load when disk artifacts, deleted files, or suspicious
  binaries are implicated in an investigation.
metadata:
  author: Edwin Kairu (ekairu@cmu.edu)
---
 
# Linux Disk Forensics
 
This skill extends `sys-guard-triage` with disk-level forensic capability.
Load it when triage findings implicate disk artifacts, deleted binaries,
suspicious executables, or when forensic imaging is warranted.
 
Always load `sys-guard-triage` first. The Safety Guardrails and
report-client helper defined there apply to all activity in this skill.
 
---
 
# Disk Forensics
 
## Partition & Volume Enumeration
```bash
# List all block devices and partitions
lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,UUID
 
# Detailed partition table
sudo -n fdisk -l
 
# Identify filesystem types and UUIDs
sudo -n blkid
 
# Currently mounted filesystems
mount | column -t
cat /proc/mounts
```
 
## Disk Usage & Anomaly Detection
```bash
# Disk usage by directory (top-level)
du -hx --max-depth=2 / 2>/dev/null | sort -rh | head -30
 
# Find large files (>100MB) across the filesystem
find / -xdev -type f -size +100M -exec ls -lah {} \; 2>/dev/null
 
# Files modified in the last 24 hours (excluding /proc, /sys, /dev)
find / -xdev -type f -newermt "$(date -d '24 hours ago' '+%Y-%m-%d %H:%M:%S')" \
  ! -path "/proc/*" ! -path "/sys/*" ! -path "/dev/*" \
  -exec ls -lah {} \; 2>/dev/null
 
# SUID/SGID binaries (privilege escalation risk)
find / -xdev -type f \( -perm -4000 -o -perm -2000 \) \
  -exec ls -lah {} \; 2>/dev/null
 
# World-writable files outside /tmp (potential drop zones)
find / -xdev -type f -perm -0002 \
  ! -path "/tmp/*" ! -path "/proc/*" ! -path "/sys/*" \
  -exec ls -lah {} \; 2>/dev/null
 
# Hidden files and directories in common drop locations
find /tmp /var/tmp /dev/shm /run -name ".*" -exec ls -lah {} \; 2>/dev/null
```
 
## File Identification & Inspection
```bash
# Identify file type regardless of extension
file /path/to/suspicious/file
 
# Extract printable strings (minimum length 8 to reduce noise)
strings -n 8 /path/to/file
 
# Hex dump inspection
xxd /path/to/file | head -50
 
# Hash for integrity verification and IOC matching
sha256sum /path/to/file
```
 
## Forensic Imaging (Preserve Before Analysis)
 
> Always image to a separate destination volume or network share. Never
> write an image to the source device.
```bash
# Verify destination has sufficient space first
df -h /destination
 
# Image a partition (bit-for-bit copy)
sudo -n dd if=/dev/sda1 of=/destination/sda1.img \
  bs=4M status=progress conv=noerror,sync
 
# Image with built-in hashing (preferred if dc3dd available)
sudo -n dc3dd if=/dev/sda1 of=/destination/sda1.img hash=sha256 \
  log=/destination/sda1.log
 
# Verify image integrity after acquisition
sha256sum /destination/sda1.img
```
 
## Filesystem Timeline Analysis (The Sleuth Kit)
```bash
# List filesystem metadata and layout
sudo -n fsstat /dev/sda1
 
# List all files including deleted
sudo -n fls -r -m / /dev/sda1 > /tmp/filesystem_timeline.txt
 
# Generate a full MAC timeline
sudo -n fls -r -m / /dev/sda1 | \
  mactime -b - -d "{{ALERT_DATE}}" > /tmp/mac_timeline.csv
 
# Recover a deleted file by inode number
sudo -n icat /dev/sda1 <inode_number> > /tmp/recovered_file
 
# Display inode details
sudo -n istat /dev/sda1 <inode_number>
```
 
## File Carving (Recover Deleted/Hidden Files)
```bash
# Carve common file types from a partition or image
sudo -n foremost -t all -i /dev/sda1 -o /tmp/foremost_output/
 
# Scalpel (faster, more configurable)
sudo -n scalpel /dev/sda1 -o /tmp/scalpel_output/
```
 
## Binary Analysis
```bash
# Check binary architecture, linking, and metadata
file /path/to/binary
readelf -h /path/to/binary
 
# List dynamic library dependencies
ldd /path/to/binary
 
# Check for stripped symbols
nm /path/to/binary 2>/dev/null || echo "Binary is stripped"
 
# Inspect ELF sections
readelf -S /path/to/binary
 
# Identify embedded files or compression
binwalk /path/to/binary
```
 
---
 
# Forensic Hygiene
 
1. Never execute suspicious binaries.
2. Preserve evidence before deletion:
```bash
sha256sum <file>
mkdir -p /root/quarantine
mv <file> /root/quarantine/<file>.vir
```
3. Log every action (timestamp, command, outcome).
