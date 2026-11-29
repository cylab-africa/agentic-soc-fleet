#Requires -Version 5.1
<#
.SYNOPSIS
  Hand an orchestrator-minted remediation request to the local executor
  service (port of transport/node-exec/exec-client.js). Holds no key.

.EXAMPLE
  .\Send-FleetExecRequest.ps1 -Request .\request.json
  # request.json = {"intent":{...},"approval":"<hex>"} from mint-approval.js

.NOTES
  Exit code is the service's: 0 ok/dry-run, 2 usage, 3 DENY, 4 ASK,
  5 bad approval, 6 replay, 7 execution error, 8 service unreachable.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Request, [int]$Port = 8774)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

try {
  $raw = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $Request))
  # PowerShell 7 would turn date-like strings into DateTime; keep them as text.
  $req = if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { ConvertFrom-Json -InputObject $raw -DateKind String } else { ConvertFrom-Json -InputObject $raw }
  $line = (ConvertTo-Json -InputObject $req -Depth 32 -Compress) + "`n"
} catch { [Console]::Error.WriteLine("request unreadable: $($_.Exception.Message)"); exit 2 }

try {
  $client = New-Object System.Net.Sockets.TcpClient
  $client.ReceiveTimeout = 60000; $client.SendTimeout = 60000
  $client.Connect([System.Net.IPAddress]::Loopback, $Port)
} catch { [Console]::Error.WriteLine("executor service unreachable on 127.0.0.1:${Port}: $($_.Exception.Message)"); exit 8 }
try {
  $s = $client.GetStream()
  $b = [System.Text.Encoding]::UTF8.GetBytes($line)
  $s.Write($b, 0, $b.Length)
  $rd = New-Object System.IO.StreamReader ($s, [System.Text.Encoding]::UTF8)
  $resp = $rd.ReadLine()
} finally { $client.Close() }
try { $r = ConvertFrom-Json -InputObject $resp } catch { [Console]::Error.WriteLine("bad response: $resp"); exit 8 }
$msg = "$($r.outcome): $($r.message)"
if ($r.code -eq 0) { Write-Output $msg } else { [Console]::Error.WriteLine($msg) }
if ($r.code -is [int] -or $r.code -is [long]) { exit [int]$r.code } else { exit 8 }
