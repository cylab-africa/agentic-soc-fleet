---
name: sys-guard-disk-forensics
description: Disk forensics skill for Windows hosts. Covers volume enumeration,
  filesystem timeline analysis, alternate-data-stream and hidden-file
  detection, NTFS artifact review (MFT/USN/prefetch), forensic imaging via VSS,
  binary inspection, and anomaly detection. Load when disk artifacts, hidden
  executables, or suspicious binaries are implicated.
metadata:
  author: Edwin Kairu (ekairu@cmu.edu)
---

# Windows Disk Forensics

Read-only unless an imaging step is explicitly justified. Preserve before you
analyze; hash before and after.

---

## Volume & Disk Enumeration
```powershell
Get-Disk | Select-Object Number, FriendlyName, SerialNumber, Size, PartitionStyle, HealthStatus
Get-Partition | Select-Object DiskNumber, PartitionNumber, DriveLetter, Size, Type
Get-Volume | Select-Object DriveLetter, FileSystem, FileSystemLabel, SizeRemaining, Size
Get-PSDrive -PSProvider FileSystem
```

## Disk Usage & Anomaly Detection
```powershell
# Largest files under a path
Get-ChildItem "{{PATH}}" -Recurse -File -ErrorAction SilentlyContinue |
  Sort-Object Length -Descending | Select-Object -First 25 FullName, Length, LastWriteTime

# Files created/modified in a suspicious window
Get-ChildItem "{{PATH}}" -Recurse -File -ErrorAction SilentlyContinue |
  Where-Object { $_.LastWriteTime -gt (Get-Date).AddHours(-24) } |
  Select-Object FullName, CreationTimeUtc, LastWriteTimeUtc

# Executables in common drop locations
Get-ChildItem "$env:TEMP","$env:APPDATA","$env:ProgramData","$env:PUBLIC" -Recurse -Include *.exe,*.dll,*.ps1,*.bat,*.scr -ErrorAction SilentlyContinue |
  Select-Object FullName, LastWriteTimeUtc,
    @{n='Sig';e={(Get-AuthenticodeSignature $_.FullName).Status}}
```

## Alternate Data Streams & Hidden Files
```powershell
# ADS are a classic Windows hiding place; anything but :$DATA of size 0 is notable
Get-ChildItem "{{PATH}}" -Recurse -File -ErrorAction SilentlyContinue |
  ForEach-Object { Get-Item $_.FullName -Stream * -ErrorAction SilentlyContinue } |
  Where-Object { $_.Stream -ne ':$DATA' } | Select-Object FileName, Stream, Length

# Hidden / system-attributed files
Get-ChildItem "{{PATH}}" -Recurse -Force -ErrorAction SilentlyContinue |
  Where-Object { $_.Attributes -match 'Hidden|System' } | Select-Object FullName, Attributes
```

## File Identification & Inspection
```powershell
Get-FileHash "{{FILE}}" -Algorithm SHA256
Get-Item "{{FILE}}" | Select-Object -ExpandProperty VersionInfo
Format-Hex "{{FILE}}" -Count 64                 # header/magic bytes
sigcheck.exe -accepteula -nobanner -a "{{FILE}}"  # PE metadata + signature (Sysinternals)
strings.exe -accepteula -nobanner -n 8 "{{FILE}}" # printable strings (Sysinternals)
```

## NTFS Timeline Artifacts
```powershell
# Prefetch — evidence of execution (PECmd from Eric Zimmerman's tools, if present)
Get-ChildItem 'C:\Windows\Prefetch\*.pf' | Select-Object Name, LastWriteTimeUtc
PECmd.exe -d 'C:\Windows\Prefetch' --csv "$env:TEMP"       # if PECmd installed

# $MFT / USN journal (MFTECmd / MFTECmd + fls from The Sleuth Kit, if present)
MFTECmd.exe -f 'C:\$Extend\$UsnJrnl:$J' --csv "$env:TEMP"   # USN journal
fsutil usn readjournal C: csv | Select-Object -First 100    # native USN (verbose)
```

## Forensic Imaging (Preserve Before Analysis)
```powershell
# Volume Shadow Copy snapshot for a consistent read of a live volume
$sc = (Get-CimInstance -ClassName Win32_ShadowCopy | Sort-Object InstallDate -Descending | Select-Object -First 1)
Get-CimInstance Win32_ShadowCopy | Select-Object ID, InstallDate, VolumeName
# Full disk image (FTK Imager CLI or dc3dd for Windows, when authorized and space-verified):
#   ftkimager \\.\PHYSICALDRIVE0 "D:\evidence\disk0" --e01 --compress 6 --verify
```

## Binary Analysis
```powershell
sigcheck.exe -accepteula -nobanner -a -h "{{FILE}}"   # architecture, version, hashes, signer
Format-Hex "{{FILE}}" -Count 2 | Out-String            # 'MZ' => PE executable
strings.exe -accepteula -nobanner -n 10 "{{FILE}}" | Select-String -Pattern 'http|\.onion|cmd\.exe|powershell|Invoke-'
```

---

# Forensic Hygiene

1. Never execute a suspect binary to inspect it — static tools only.
2. Hash (`Get-FileHash -Algorithm SHA256`) before and after any copy/move, and
   record both hashes with UTC timestamps.
3. Prefer reading from a **Volume Shadow Copy** over the live file when a
   consistent snapshot matters.
4. Imaging is I/O-heavy and space-heavy — verify free space and authorization
   before acquiring; record the image hash immediately after acquisition.
