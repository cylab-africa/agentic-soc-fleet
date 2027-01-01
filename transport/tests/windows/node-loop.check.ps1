# Checks of the Windows node code that need no Windows host and no Pester.
# On Windows:  powershell -NoProfile -File transport\tests\windows\node-loop.check.ps1
# On a Mac or Linux host with Docker, from the repository root:
#   docker run --rm --network none -v "$PWD/transport:/w:ro" mcr.microsoft.com/dotnet/sdk:8.0 pwsh -NoProfile -File /w/tests/windows/node-loop.check.ps1
# ASCII only.
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$win = Join-Path (Join-Path (Join-Path $PSScriptRoot '..') '..') 'windows'
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('fleet-check-' + [guid]::NewGuid().ToString('n'))
New-Item -ItemType Directory -Path (Join-Path $tmp 'secrets') -Force | Out-Null
$env:AGENTIC_FLEET_DATA = $tmp
$script:failed = 0
function Check([string]$what, [scriptblock]$test) {
  try { $r = & $test; if ($r -eq $true) { "ok    $what"; return }; "FAIL  $what (got: $r)" } catch { "FAIL  $what ($($_.Exception.Message))" }
  $script:failed++
}
function Get-Thrown([scriptblock]$b) { try { & $b | Out-Null; return '' } catch { return $_.Exception.Message } }
Import-Module (Join-Path $win 'AgenticFleet.psm1') -Force
Import-Module (Join-Path $win 'model.psm1') -Force
Import-Module (Join-Path $win 'report-client.psm1') -Force

# Tool calls written in the reply text
foreach ($t in @('hello { not json', 'hello [ not json', '} ] {', 'if (x) { y }  and then {', '')) {
  Check "no call, no error in: $t" { $c = Get-CallsFromText $t @('ping'); @($c).Count -eq 0 }.GetNewClosure()
}
$bt = [string][char]96
Check 'a call after a stray brace in prose' { $c = @(Get-CallsFromText 'use { here: {"name":"ping","arguments":{"n":1}}' @('ping')); $c.Count -eq 1 -and $c[0].args.n -eq 1 }
Check 'a call in a code fence' { $c = @(Get-CallsFromText ("Sure:`n$bt$bt${bt}json`n{`"name`":`"ping`",`"arguments`":{}}`n$bt$bt$bt") @('ping')); $c.Count -eq 1 -and $c[0].name -eq 'ping' }

# HTTPS for everything that leaves this host
foreach ($u in @('http://10.0.0.2:8773/poll', 'http://localhost.example.org/x', 'ftp://10.0.0.2/x', '')) {
  Check "request refused: '$u'" { (Get-Thrown { Invoke-FleetHttp -Url $u -Body '{}' -TimeoutSec 2 }) -match 'plain HTTP|must be a full|empty string' }.GetNewClosure()
}
[System.IO.File]::WriteAllText((Join-Path $tmp 'f.txt'), 'finding')
Check 'report over HTTP refused, naming report_url' {
  (Get-Thrown { Submit-FleetReport -TaskId t -Status complete -File (Join-Path $tmp 'f.txt') -Config ([pscustomobject]@{ report_url = 'http://10.0.0.2:8770/mcp'; hostname = 'h' }) }) -match 'report_url uses plain HTTP'
}
[System.IO.File]::WriteAllText((Join-Path $tmp 'node.json'), '{"hostname":"h","poll_url":"http://10.0.0.2:8773/poll","report_url":"https://10.0.0.2:8770/mcp"}')
Check 'poll over HTTP refused, naming poll_url' {
  $exe = (Get-Process -Id $PID).Path
  $ErrorActionPreference = 'Continue'
  $out = & $exe -NoProfile -File (Join-Path $win 'poll-client.ps1') -Once 2>&1 | Out-String
  if (($out -replace '\s+', ' ') -match 'poll_url uses plain HTTP') { $true } else { $out }
}

# A slow collection tool: the real Invoke-Collection, taken from the loop script
[System.IO.File]::WriteAllText((Join-Path $tmp 'Slow.psm1'), 'function Invoke-FleetCollect { param($Name, $ToolArgs) if ($Name -eq "slow") { Start-Sleep 60 } elseif ($Name -eq "bad") { throw "no such log" } else { [pscustomobject]@{ a = 1 } } }')
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $win 'investigate-node.ps1'), [ref]$null, [ref]$null)
Invoke-Expression ($ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-Collection' }, $true).Extent.Text)
$toolsModule = Join-Path $tmp 'Slow.psm1'; $toolTimeoutMs = 1000; $toolStopMs = 10000; $logName = 'check'; $taskId = 't'
Check 'a normal tool returns its rows' { @(Invoke-Collection 'fast' @{})[0].a -eq 1 }
Check 'a failing tool reports its own error' { (Get-Thrown { Invoke-Collection 'bad' @{} }) -eq 'no such log' }
Check 'slow tools time out, stopped and with no runspace left behind' {
  $before = @(Get-Runspace).Count; $sw = [System.Diagnostics.Stopwatch]::StartNew()
  $msgs = 1..3 | ForEach-Object { Get-Thrown { Invoke-Collection 'slow' @{} } }
  $left = @(Get-Runspace).Count - $before
  if (@($msgs | Where-Object { $_ -eq 'timed out after 1 seconds' }).Count -eq 3 -and $left -eq 0 -and $sw.Elapsed.TotalSeconds -lt 15) { $true } else { "$($msgs -join '; '); $left left; $($sw.Elapsed.TotalSeconds) s" }
}
Remove-Item -Recurse -Force $tmp
if ($script:failed) { "$($script:failed) failed"; exit 1 }
'all passed'
