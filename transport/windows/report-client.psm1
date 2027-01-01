# report-client.psm1 - submit a finished report to the orchestrator's report
# sink (Windows; the Linux and macOS version is node/report-client.js).
#
# Compatible with Windows PowerShell 5.1 and PowerShell 7 (the tests run on 7).

Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'AgenticFleet.psm1')

function Submit-FleetReport {
  # submit_report over JSON-RPC to the orchestrator's report sink (mutual
  # TLS + report-ingest bearer token). Idempotent on task_id. Returns $true on
  # a 2xx reply.
  param([Parameter(Mandatory)][string]$TaskId, [Parameter(Mandatory)][string]$Status,
        [Parameter(Mandatory)][string]$File, $Config)
  if (-not $Config) { $Config = Read-FleetConfig }
  $paths = Get-FleetPaths
  Assert-FleetUrl -Name 'report_url' -Url $Config.report_url -What 'findings and the report token'
  $token = Get-FleetSecret 'report-ingest.token'
  if (-not $token) { throw "no report-ingest token in $($paths.Secrets)" }
  $findings = [System.IO.File]::ReadAllText($File, [System.Text.Encoding]::UTF8)
  $payload = ConvertTo-FleetJson ([ordered]@{
    jsonrpc = '2.0'; id = 1; method = 'tools/call'
    params = [ordered]@{ name = 'submit_report'
      arguments = [ordered]@{ task_id = $TaskId; node_id = $Config.hostname; status = $Status; findings = $findings } }
  })
  $r = Invoke-FleetHttp -Url $Config.report_url -Body $payload -TimeoutSec 60 `
         -Headers @{ 'Authorization' = "Bearer $token"; 'Accept' = 'application/json, text/event-stream' } `
         -ClientCertificate (Get-FleetClientCertificate) -CaFile (Join-Path $paths.Tls 'ca.crt')
  if ($r.Status -ge 200 -and $r.Status -lt 300) { return $true }
  Write-FleetLog poll "submit_report failed for ${TaskId}: HTTP $($r.Status) $($r.Body)" error
  return $false
}

Export-ModuleMember -Function Submit-FleetReport
