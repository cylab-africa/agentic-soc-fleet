# contain.psm1 - host containment for the Windows node (contain_host /
# release_host), the PowerShell counterpart of transport/node/contain.js.
#
# Containment blocks all network traffic except the orchestrator (poll and
# report), the endpoints the orchestrator put in the approved intent
# (Elasticsearch and Fleet Server, so SIEM telemetry keeps flowing), this
# node's model endpoint, its DNS servers and DHCP servers. Names are resolved
# once, when containment starts.
#
# Windows Firewall block rules override allow rules, so containment is two
# block rules (inbound and outbound) whose remote addresses are every address
# except the allowed ones (and loopback, broadcast, IPv6 link-local and
# multicast, which keep addressing working). The firewall is switched on for
# every profile while contained, and each profile's previous state is restored
# on release. The rules persist across a reboot; the executor re-applies them
# at start-up anyway, and releases them itself if the orchestrator is never
# reachable within 10 minutes of containment starting.

Set-StrictMode -Version 2.0

$script:RuleIn = 'agentic-fleet-contain-in'
$script:RuleOut = 'agentic-fleet-contain-out'
$script:AutoReleaseMinutes = 10
if ($env:EXEC_CONTAIN_AUTO_RELEASE_MIN) { $script:AutoReleaseMinutes = [int]$env:EXEC_CONTAIN_AUTO_RELEASE_MIN }

# ------------------------------------------------------------------ endpoints

function ConvertFrom-FleetEndpoints([string]$s) {
  # "host:port,host:port" -> @(@{host; port}); [IPv6]:port allowed.
  $out = @()
  foreach ($item in @($s -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
    if ($item -match '^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$' -or $item -match '^([A-Za-z0-9.-]+):(\d{1,5})$') {
      $out += ,@{ host = $Matches[1]; port = [int]$Matches[2] }
    } else { throw "bad endpoint $item" }
  }
  return ,$out
}

function Get-FleetUrlEndpoint([string]$url, [int]$defPort) {
  if (-not $url) { return $null }
  try { $u = [Uri]$url } catch { return $null }
  $port = if ($u.IsDefaultPort -or $u.Port -le 0) { $defPort } else { $u.Port }
  return @{ host = $u.Host.Trim('[', ']'); port = $port }
}

function Test-FleetLoopback([string]$h) { return ($h -eq 'localhost' -or $h -eq '::1' -or $h -match '^127\.') }

function Get-FleetNodeEndpoints($cfg) {
  # What this node itself must keep reaching, from its own settings.
  $out = @()
  $poll = Get-FleetUrlEndpoint ([string]$cfg.poll_url) 8773
  $report = Get-FleetUrlEndpoint ([string]$cfg.report_url) 8770
  if ($poll) { $poll.why = 'orchestrator poll'; $out += ,$poll }
  if ($report) { $report.why = 'orchestrator report'; $out += ,$report }
  $backend = ([string]$cfg.LLM_BACKEND).ToLowerInvariant()
  $llm = [string]$cfg.LLM_URL
  if (-not $llm -and ($backend -eq 'ollama' -or -not $backend)) { $llm = 'http://localhost:11434' }
  $model = Get-FleetUrlEndpoint $llm 443
  if ($model -and -not (Test-FleetLoopback $model.host)) { $model.why = 'model endpoint'; $out += ,$model }
  return ,$out
}

function Get-FleetDnsServers {
  $out = @()
  try {
    foreach ($a in @(Get-DnsClientServerAddress -ErrorAction Stop)) { foreach ($s in @($a.ServerAddresses)) { if ($s) { $out += [string]$s } } }
  } catch { }
  return ,@($out | Where-Object { -not (Test-FleetLoopback $_) -and -not ($_ -like 'fec0:*') } | Select-Object -Unique)
}

function Get-FleetDhcpServers {
  $out = @()
  try {
    foreach ($n in @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' -ErrorAction Stop)) {
      if ($n.DHCPEnabled -and $n.DHCPServer) { $out += [string]$n.DHCPServer }
    }
  } catch { }
  return ,@($out | Where-Object { $_ -and $_ -ne '255.255.255.255' } | Select-Object -Unique)
}

function Get-FleetContainPlan([string]$Allow, $Cfg, [string[]]$Resolvers = $null, [string[]]$Dhcp = $null, [scriptblock]$Lookup = $null) {
  # @{ endpoints = @(@{ip; port; why}); resolvers; dhcp; unresolved; confirm = @{ip; port} }
  if (-not $Lookup) { $Lookup = { param($h) @([System.Net.Dns]::GetHostAddresses($h) | ForEach-Object { $_.IPAddressToString }) } }
  $wanted = @(Get-FleetNodeEndpoints $Cfg)
  foreach ($e in @(ConvertFrom-FleetEndpoints $Allow)) { $e.why = 'approved allowlist'; $wanted += ,$e }
  $endpoints = @(); $seen = @{}; $unresolved = @()
  foreach ($e in $wanted) {
    $addrs = @()
    $ip = $null
    if ([System.Net.IPAddress]::TryParse($e.host, [ref]$ip)) { $addrs = @($ip.IPAddressToString) }
    else { try { $addrs = @(& $Lookup $e.host) } catch { $addrs = @() } }
    if (-not $addrs.Count) { $unresolved += "$($e.host):$($e.port)"; continue }
    foreach ($a in $addrs) {
      $k = "$a|$($e.port)"
      if ($seen.ContainsKey($k) -or (Test-FleetLoopback $a)) { continue }
      $seen[$k] = $true
      $endpoints += ,@{ ip = [string]$a; port = $e.port; why = $e.why }
    }
  }
  $poll = @($endpoints | Where-Object { $_.why -eq 'orchestrator poll' })
  if (-not $poll.Count) { throw 'the orchestrator address (poll_url in node.json) could not be resolved; containment would cut this node off' }
  if ($null -eq $Resolvers) { $Resolvers = @(Get-FleetDnsServers) }
  if ($null -eq $Dhcp) { $Dhcp = @(Get-FleetDhcpServers) }
  return @{ endpoints = $endpoints; resolvers = @($Resolvers); dhcp = @($Dhcp); unresolved = $unresolved
            confirm = @{ ip = $poll[0].ip; port = $poll[0].port } }
}

# ------------------------------------------------------------------ address arithmetic

function ConvertTo-FleetBigInt([System.Net.IPAddress]$a) {
  $b = $a.GetAddressBytes()                 # big-endian
  [array]::Reverse($b)
  return New-Object System.Numerics.BigInteger (,[byte[]]($b + [byte]0))   # unsigned
}

function ConvertFrom-FleetBigInt([System.Numerics.BigInteger]$v, [int]$family) {
  $len = if ($family -eq 6) { 16 } else { 4 }
  $raw = $v.ToByteArray()                   # little-endian, maybe with a sign byte
  $b = New-Object byte[] $len
  for ($i = 0; $i -lt $len -and $i -lt $raw.Length; $i++) { $b[$i] = $raw[$i] }
  [array]::Reverse($b)
  return (New-Object System.Net.IPAddress (,$b)).IPAddressToString
}

function Get-FleetBlockRanges([string[]]$Allowed, [int]$Family) {
  # Every address of the family except the allowed ones and the always-open
  # ranges, as "first-last" strings for New-NetFirewallRule -RemoteAddress.
  $max = if ($Family -eq 6) { [System.Numerics.BigInteger]::Pow(2, 128) - 1 } else { [System.Numerics.BigInteger]::Pow(2, 32) - 1 }
  $keep = New-Object System.Collections.Generic.List[object]
  $add = { param($lo, $hi) $keep.Add(@([System.Numerics.BigInteger]$lo, [System.Numerics.BigInteger]$hi)) }
  if ($Family -eq 6) {
    & $add (ConvertTo-FleetBigInt ([System.Net.IPAddress]::Parse('::1'))) (ConvertTo-FleetBigInt ([System.Net.IPAddress]::Parse('::1')))
    & $add (ConvertTo-FleetBigInt ([System.Net.IPAddress]::Parse('fe80::'))) (ConvertTo-FleetBigInt ([System.Net.IPAddress]::Parse('febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff')))
    & $add (ConvertTo-FleetBigInt ([System.Net.IPAddress]::Parse('ff00::'))) $max
  } else {
    & $add (ConvertTo-FleetBigInt ([System.Net.IPAddress]::Parse('127.0.0.0'))) (ConvertTo-FleetBigInt ([System.Net.IPAddress]::Parse('127.255.255.255')))
    & $add $max $max                          # 255.255.255.255 (DHCP broadcast)
  }
  foreach ($s in $Allowed) {
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($s, [ref]$ip)) { continue }
    $isV6 = $ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6
    if (($Family -eq 6) -ne $isV6) { continue }
    $v = ConvertTo-FleetBigInt $ip
    & $add $v $v
  }
  $sorted = @($keep | Sort-Object { $_[0] })
  $ranges = @(); $next = [System.Numerics.BigInteger]::Zero
  foreach ($k in $sorted) {
    if ($k[0] -gt $next) { $ranges += "$(ConvertFrom-FleetBigInt $next $Family)-$(ConvertFrom-FleetBigInt ($k[0] - 1) $Family)" }
    if ($k[1] + 1 -gt $next) { $next = $k[1] + 1 }
  }
  if ($next -le $max) { $ranges += "$(ConvertFrom-FleetBigInt $next $Family)-$(ConvertFrom-FleetBigInt $max $Family)" }
  return ,$ranges
}

function Get-FleetContainRanges($Plan) {
  $allowed = @($Plan.endpoints | ForEach-Object { $_.ip }) + @($Plan.resolvers) + @($Plan.dhcp)
  return ,(@(Get-FleetBlockRanges $allowed 4) + @(Get-FleetBlockRanges $allowed 6))
}

# ------------------------------------------------------------------ apply / release

function Invoke-FleetContainApply($Plan, [string]$StateDir) {
  $ranges = Get-FleetContainRanges $Plan
  $profiles = @{}
  foreach ($p in @(Get-NetFirewallProfile -ErrorAction Stop)) { $profiles[[string]$p.Name] = [bool]($p.Enabled -eq 'True' -or $p.Enabled -eq $true) }
  Remove-NetFirewallRule -Name $script:RuleIn, $script:RuleOut -ErrorAction SilentlyContinue
  New-NetFirewallRule -Name $script:RuleOut -DisplayName 'Agentic Fleet containment (outbound)' -Direction Outbound -Action Block `
    -RemoteAddress $ranges -Profile Any -Enabled True -ErrorAction Stop | Out-Null
  New-NetFirewallRule -Name $script:RuleIn -DisplayName 'Agentic Fleet containment (inbound)' -Direction Inbound -Action Block `
    -RemoteAddress $ranges -Profile Any -Enabled True -ErrorAction Stop | Out-Null
  Set-NetFirewallProfile -All -Enabled True -ErrorAction Stop
  return $profiles
}

function Invoke-FleetContainRelease($State) {
  Remove-NetFirewallRule -Name $script:RuleIn, $script:RuleOut -ErrorAction SilentlyContinue
  # Put each firewall profile back as it was before containment
  if ($State -and $State.PSObject.Properties['profiles'] -and $State.profiles) {
    foreach ($p in $State.profiles.PSObject.Properties) {
      if (-not [bool]$p.Value) { Set-NetFirewallProfile -Name $p.Name -Enabled False -ErrorAction SilentlyContinue }
    }
  }
}

# ------------------------------------------------------------------ state

function Read-FleetContainState([string]$StateDir) {
  $f = Join-Path $StateDir 'containment.json'
  if (-not (Test-Path -LiteralPath $f)) { return [pscustomobject]@{ contained = $false } }
  try { return (ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($f))) } catch { return [pscustomobject]@{ contained = $false } }
}

function Write-FleetContainState([string]$StateDir, $State) {
  $f = Join-Path $StateDir 'containment.json'
  [System.IO.File]::WriteAllText("$f.tmp", ($State | ConvertTo-Json -Depth 8))
  Move-Item -LiteralPath "$f.tmp" -Destination $f -Force
}

# Added to every status: the policy version, platform and actions this node
# runs (set once by the executor service at start-up)
# (Process-wide, so every loaded copy of this module writes the same fields.)
function Set-FleetStatusExtra([System.Collections.IDictionary]$Extra) { $global:AgenticFleetStatusExtra = $Extra }

function Write-FleetExecStatus([string]$StatusFile, [bool]$Live, $State) {
  if (-not $StatusFile) { return }
  $g = { param($n) if ($State -and $State.PSObject.Properties[$n]) { $State.$n } else { $null } }
  $s = [ordered]@{ live = $Live; contained = [bool](& $g 'contained'); contained_since = (& $g 'since')
                   confirmed = [bool](& $g 'confirmed'); auto_released_at = (& $g 'auto_released_at')
                   released_at = (& $g 'released_at'); updated_at = [DateTime]::UtcNow.ToString('o') }
  $extra = Get-Variable -Name AgenticFleetStatusExtra -Scope Global -ValueOnly -ErrorAction SilentlyContinue
  if ($extra) { foreach ($k in $extra.Keys) { $s[$k] = $extra[$k] } }
  # An executor that follows the orchestrator is not live by itself: each
  # approval says. Older assistants read only "live"; newer ones use exec_mode.
  if ($extra -and $extra.Contains('exec_mode')) { $s.live = $false }
  [System.IO.File]::WriteAllText("$StatusFile.tmp", ($s | ConvertTo-Json -Compress))
  Move-Item -LiteralPath "$StatusFile.tmp" -Destination $StatusFile -Force
}

function Test-FleetReachable($Target, [int]$TimeoutMs = 5000) {
  $c = New-Object System.Net.Sockets.TcpClient
  try {
    $ar = $c.BeginConnect([string]$Target.ip, [int]$Target.port, $null, $null)
    if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs)) { return $false }
    $c.EndConnect($ar); return $true
  } catch { return $false } finally { $c.Close() }
}

function Invoke-FleetContainCheck([string]$StateDir, [string]$StatusFile, [bool]$Live, [scriptblock]$Probe = $null, [DateTime]$Now = [DateTime]::UtcNow) {
  # Confirm the orchestrator is reachable, or release after the limit.
  if (-not $Probe) { $Probe = { param($t) Test-FleetReachable $t } }
  $st = Read-FleetContainState $StateDir
  if (-not $st.contained -or ($st.PSObject.Properties['confirmed'] -and $st.confirmed) -or -not $st.PSObject.Properties['plan']) { return $st }
  if (& $Probe $st.plan.confirm) {
    $st | Add-Member -NotePropertyName confirmed -NotePropertyValue $true -Force
    $st | Add-Member -NotePropertyName confirmed_at -NotePropertyValue $Now.ToString('o') -Force
    Write-FleetContainState $StateDir $st; Write-FleetExecStatus $StatusFile $Live $st
    return $st
  }
  $since = [DateTime]::Parse([string]$st.since, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)
  if (($Now - $since).TotalMinutes -ge $script:AutoReleaseMinutes) {
    Invoke-FleetContainRelease $st
    $out = [pscustomobject]@{ contained = $false; auto_released_at = $Now.ToString('o'); task_id = $st.task_id
                              reason = "the orchestrator was not reachable within $($script:AutoReleaseMinutes) minutes of containment" }
    Write-FleetContainState $StateDir $out; Write-FleetExecStatus $StatusFile $Live $out
    return $out
  }
  return $st
}

Export-ModuleMember -Function ConvertFrom-FleetEndpoints, Get-FleetContainPlan, Get-FleetBlockRanges, Get-FleetContainRanges,
  Invoke-FleetContainApply, Invoke-FleetContainRelease, Read-FleetContainState, Write-FleetContainState, Write-FleetExecStatus,
  Test-FleetReachable, Invoke-FleetContainCheck, Get-FleetNodeEndpoints, Get-FleetDnsServers, Set-FleetStatusExtra
