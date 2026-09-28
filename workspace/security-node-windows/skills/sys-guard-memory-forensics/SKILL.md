---
name: sys-guard-memory-forensics
description: Memory forensics skill for Windows hosts. Covers live process
  memory inspection, injection/hollowing detection, full RAM acquisition via
  WinPMEM/DumpIt, and dump analysis via Volatility 3. Load when fileless
  malware, process injection, deleted-image execution, or memory-resident
  threats are suspected.
metadata:
  author: Edwin Kairu (ekairu@cmu.edu)
---

# Windows Memory Forensics

Live inspection is read-only. Full acquisition writes a large image and loads a
driver — perform it only when justified and log the action per Guardrail 6 in
`sys-guard-triage`.

---

## Live Process Memory Inspection
```powershell
# Processes with parent, command line, and on-disk image path
Get-CimInstance Win32_Process |
  Select-Object ProcessId, ParentProcessId, Name, CommandLine, ExecutablePath

# Loaded modules for a suspect PID (unusual DLLs / unsigned modules)
Get-Process -Id {{PID}} | Select-Object -ExpandProperty Modules |
  Select-Object ModuleName, FileName, FileVersion

# Command line and environment (may expose credentials or C2)
(Get-CimInstance Win32_Process -Filter "ProcessId={{PID}}").CommandLine

# Image deleted on disk while the process still runs (deleted-image execution)
$p = Get-Process -Id {{PID}}
if ($p.Path -and -not (Test-Path $p.Path)) { "IMAGE MISSING ON DISK: $($p.Path)" }
```

## Injection / Hollowing Indicators
```powershell
# Unbacked executable (RWX) private memory and injected threads are the core
# fileless indicators. pe-sieve / Moneta / Get-InjectedThread surface them.
pe-sieve64.exe /pid {{PID}} /shellc /threads    # Hasherezade pe-sieve (if present)
# Get-InjectedThread.ps1 (PowerShell, from the community) flags threads whose
# start address is not backed by a module on disk:
.\Get-InjectedThread.ps1 | Where-Object { $_.ProcessId -eq {{PID}} }
```

## Full Memory Acquisition (WinPMEM / DumpIt)
```powershell
# WinPMEM (open source) — write a raw image, then hash immediately.
winpmem.exe "$env:TEMP\memory.raw"
Get-FileHash "$env:TEMP\memory.raw" -Algorithm SHA256

# DumpIt (Comae/Magnet) is an alternative that produces a .raw or Microsoft
# crash dump:  DumpIt.exe /OUTPUT "$env:TEMP\memory.raw" /QUIET
```

## Memory Analysis (Volatility 3)
Windows symbol tables are auto-downloaded by Volatility 3 (unlike Linux), so no
per-kernel ISF is required.
```powershell
vol -f "$env:TEMP\memory.raw" windows.info          # OS build / kernel base
vol -f "$env:TEMP\memory.raw" windows.pslist        # running processes
vol -f "$env:TEMP\memory.raw" windows.pstree        # process tree
vol -f "$env:TEMP\memory.raw" windows.psscan        # scan for hidden/unlinked procs
vol -f "$env:TEMP\memory.raw" windows.malfind       # injected / RWX regions
vol -f "$env:TEMP\memory.raw" windows.cmdline       # process command lines
vol -f "$env:TEMP\memory.raw" windows.netscan       # network connections in the image
vol -f "$env:TEMP\memory.raw" windows.dlllist --pid {{PID}}
vol -f "$env:TEMP\memory.raw" windows.svcscan       # services
vol -f "$env:TEMP\memory.raw" windows.modules       # kernel modules/drivers
```

---

# Usage Rules

1. Prefer live read-only inspection first; acquire full memory only when
   fileless activity is indicated and acquisition is justified.
2. Hash the image immediately after acquisition and record the hash with a UTC
   timestamp before any analysis.
3. `windows.malfind` hits, `windows.psscan` processes absent from
   `windows.pslist`, and an image missing on disk for a running process are
   concrete threat evidence — include them verbatim in the report.
4. Do not run injected/suspect code. Analysis is on the captured image, not by
   execution.
