---
name: sys-guard-scanning
description: Deep scanning skill for Windows hosts. Covers Microsoft Defender
  malware scanning, autostart/persistence auditing, Authenticode signature
  verification, system-file integrity, and forensic document/binary analysis
  via the Didier Stevens Suite.
metadata:
  author: Edwin Kairu (ekairu@cmu.edu)
---

# Windows Deep Scanning

Read-only detection and integrity analysis. Load autonomously when triage
produces unsigned binaries, unknown services/drivers, unexpected autostart
entries, or integrity concerns. This skill does not remediate.

---

# Malware & Rootkit Scanning

## Microsoft Defender — Targeted Scan (preferred)
```powershell
Get-MpComputerStatus | Select-Object AMRunningMode, RealTimeProtectionEnabled, AntivirusSignatureVersion
# Scope to a high-risk path rather than a full scan during an active incident:
Start-MpScan -ScanType CustomScan -ScanPath "{{PATH}}"
# CLI equivalent (also usable when the module is unavailable):
& "$env:ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe" -Scan -ScanType 3 -File "{{PATH}}"
```

## Review Defender Detections
```powershell
Get-MpThreat | Select-Object ThreatName, SeverityID, Resources
Get-MpThreatDetection | Select-Object ActionSuccess, ThreatID, Resources, InitialDetectionTime
```

## Autostart / Persistence Audit (Sysinternals Autoruns)
```powershell
# autorunsc.exe from Sysinternals; -a * all categories, -s verify signatures,
# -h hashes, -c CSV, -nobanner, -accepteula. Unsigned + autostart = investigate.
autorunsc.exe -accepteula -nobanner -a * -s -h -c |
  ConvertFrom-Csv | Where-Object { $_.Signer -notmatch 'Microsoft' -and $_.'Image Path' }
```

## Kernel/Driver Sanity
```powershell
Get-CimInstance Win32_SystemDriver | Where-Object State -eq 'Running' |
  Select-Object Name, PathName |
  ForEach-Object { [pscustomobject]@{ Name=$_.Name; Path=$_.PathName;
    Signature=(Get-AuthenticodeSignature ($_.PathName -replace '^\\\?\?\\','')).Status } }
```

---

# Signature & Integrity Verification

## Authenticode Signature of a Suspect Binary
```powershell
Get-AuthenticodeSignature "{{FILE}}" | Select-Object Status, SignerCertificate, Path
# Bulk (Sysinternals sigcheck): -u unsigned only, -e executables, -vt VirusTotal (optional)
sigcheck.exe -accepteula -nobanner -u -e "{{DIRECTORY}}"
```

## Windows System File Checker
```powershell
sfc /verifyonly        # read-only integrity check (does not repair)
```

## DISM Component Store Health (read-only)
```powershell
DISM /Online /Cleanup-Image /ScanHealth
```

## File Hash Baseline / IOC Matching
```powershell
Get-ChildItem "{{DIRECTORY}}" -Recurse -File -ErrorAction SilentlyContinue |
  Get-FileHash -Algorithm SHA256 |
  Select-Object Hash, Path | Export-Csv "$env:TEMP\hash-baseline.csv" -NoTypeInformation
```

---

# Forensic Analysis (Didier Stevens Suite)

The Didier Stevens Suite is Python and runs on Windows unchanged. Static
inspection only — never execute a suspicious file.

## Installation
```powershell
New-Item -ItemType Directory -Path 'C:\Tools\forensics' -Force | Out-Null
foreach ($t in 'base64dump.py','re-search.py','zipdump.py','1768.py','pdf-parser.py','oledump.py') {
  Invoke-WebRequest -UseBasicParsing `
    -Uri "https://raw.githubusercontent.com/DidierStevens/DidierStevensSuite/master/$t" `
    -OutFile "C:\Tools\forensics\$t"
}
```

## Common Tasks
```powershell
python C:\Tools\forensics\base64dump.py "{{FILE}}"          # decode base64 payloads
python C:\Tools\forensics\re-search.py -n ipv4 "{{FILE}}"    # IOC search (IPv4)
python C:\Tools\forensics\zipdump.py "{{FILE}}"              # inspect ZIP without extracting
python C:\Tools\forensics\1768.py "{{FILE}}"                 # extract Cobalt Strike beacon config
python C:\Tools\forensics\pdf-parser.py "{{FILE}}"           # inspect PDF structure
python C:\Tools\forensics\oledump.py "{{FILE}}"              # inspect Office/OLE macros
```

---

# Usage Rules

1. Read-only. This skill never quarantines, deletes, or kills — recommend
   remediation in the report and await authorization.
2. Prefer a **CustomScan** scoped to the implicated path over a full scan
   during an active incident (Guardrail 7, minimal impact).
3. Treat "unsigned + autostart", "invalid signature in a system path", and
   "Defender detection with ActionSuccess=false" as concrete escalation
   evidence.
4. Never execute a suspicious sample to analyze it; use static tools only.
