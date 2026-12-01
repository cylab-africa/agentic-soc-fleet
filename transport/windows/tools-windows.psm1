# tools-windows.psm1 - the Windows node's read-only collection tools.
#
# The investigation loop offers the model only these tools. Each one has typed,
# validated arguments, reads the host with built-in Windows sources (CIM, event
# logs, the registry, the file system, Defender and firewall cmdlets) and never
# changes anything. There is no shell tool and no way to run a command line.
# Results are capped in rows and characters by the loop.

Set-StrictMode -Version 2.0

# ------------------------------------------------------------------ declarations

$script:EventLogs = [ordered]@{
  Security          = 'Security'
  System            = 'System'
  Application       = 'Application'
  Sysmon            = 'Microsoft-Windows-Sysmon/Operational'
  PowerShell        = 'Microsoft-Windows-PowerShell/Operational'
  WindowsPowerShell = 'Windows PowerShell'
  Defender          = 'Microsoft-Windows-Windows Defender/Operational'
  TaskScheduler     = 'Microsoft-Windows-TaskScheduler/Operational'
  RdpSessions       = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
  RdpConnections    = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'
  WinRM             = 'Microsoft-Windows-WinRM/Operational'
  Firewall          = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'
  Bits              = 'Microsoft-Windows-Bits-Client/Operational'
  WmiActivity       = 'Microsoft-Windows-WMI-Activity/Operational'
  CodeIntegrity     = 'Microsoft-Windows-CodeIntegrity/Operational'
}

$S_TIME  = @{ type = 'string'; description = 'UTC time, ISO 8601 (e.g. 2026-11-28T14:05:00Z)' }
$S_LIMIT = @{ type = 'integer'; description = 'Maximum rows (default 50, at most 200)' }

$script:Tools = [ordered]@{
  host_overview = @{
    description = 'Host basics: OS and build, uptime and boot time, domain, addresses, logged-on users, Defender and Sysmon presence, firewall logging, time zone.'
    parameters = @{ type = 'object'; properties = @{} }
  }
  list_processes = @{
    description = 'Running processes from Win32_Process with PID, parent PID, name, executable path, command line and start time (UTC). Filter by name (wildcards allowed), PID or parent PID.'
    parameters = @{ type = 'object'; properties = [ordered]@{
      name = @{ type = 'string'; description = 'Process name or wildcard, e.g. powershell* or *.tmp' }
      pid = @{ type = 'integer' }; parent_pid = @{ type = 'integer' }
      command_line_contains = @{ type = 'string'; description = 'Case-insensitive substring of the command line' }
      limit = $S_LIMIT } }
  }
  process_detail = @{
    description = 'One running process: command line, owner, parent chain, children, executable SHA-256 and signature, its TCP connections and loaded modules outside the Windows directory.'
    parameters = @{ type = 'object'; properties = @{ pid = @{ type = 'integer' } }; required = @('pid') }
  }
  network_connections = @{
    description = 'Current TCP connections (and optionally UDP endpoints) with the owning process. Filter by state, remote address, ports or PID.'
    parameters = @{ type = 'object'; properties = [ordered]@{
      state = @{ type = 'string'; enum = @('any', 'Listen', 'Established', 'TimeWait', 'CloseWait', 'SynSent', 'SynReceived') }
      remote_address = @{ type = 'string' }; local_port = @{ type = 'integer' }; remote_port = @{ type = 'integer' }
      pid = @{ type = 'integer' }; include_udp = @{ type = 'boolean' }; limit = $S_LIMIT } }
  }
  dns_cache = @{
    description = 'The DNS client cache (recently resolved names and their records). Filter by a name substring.'
    parameters = @{ type = 'object'; properties = [ordered]@{ name_contains = @{ type = 'string' }; limit = $S_LIMIT } }
  }
  query_events = @{
    description = 'Events from one Windows event log in a time window, filtered by event IDs, provider or a text substring. Returns time (UTC), ID, provider and the event data as name=value pairs. Logs: ' + (($script:EventLogs.Keys) -join ', ') + '.'
    parameters = @{ type = 'object'; properties = [ordered]@{
      log = @{ type = 'string'; enum = @($script:EventLogs.Keys) }
      event_ids = @{ type = 'array'; items = @{ type = 'integer' }; description = 'Up to 20 event IDs' }
      start = $S_TIME; end = $S_TIME
      provider = @{ type = 'string' }
      contains = @{ type = 'string'; description = 'Case-insensitive substring of the event data or message' }
      limit = $S_LIMIT }; required = @('log') }
  }
  logon_activity = @{
    description = 'Security-log logons (4624), failed logons (4625), explicit-credential logons (4648) and lockouts (4740) in a window, grouped by event, user, logon type, source address and workstation, with count, first_seen and last_seen.'
    parameters = @{ type = 'object'; properties = [ordered]@{
      start = $S_TIME; end = $S_TIME
      user = @{ type = 'string'; description = 'Target user name (exact, case-insensitive)' }
      source_ip = @{ type = 'string' }; limit = $S_LIMIT } }
  }
  persistence_check = @{
    description = 'Auto-start locations: Run/RunOnce keys (machine and every loaded user hive), Winlogon and Image File Execution Options debuggers, auto-start services, scheduled tasks, startup folders and WMI event subscriptions. Microsoft-signed services and \Microsoft\ tasks are left out unless include_microsoft is true.'
    parameters = @{ type = 'object'; properties = [ordered]@{
      category = @{ type = 'string'; enum = @('all', 'registry', 'services', 'scheduled_tasks', 'startup_folders', 'wmi') }
      include_microsoft = @{ type = 'boolean' }; limit = $S_LIMIT } }
  }
  file_info = @{
    description = 'One file by absolute path: size, created/modified/accessed times (UTC), SHA-256, Authenticode status and signer, version info and its Zone.Identifier (download origin).'
    parameters = @{ type = 'object'; properties = @{ path = @{ type = 'string'; description = 'Absolute path, e.g. C:\Users\Public\x.exe' } }; required = @('path') }
  }
  recent_files = @{
    description = 'Files under a directory created or modified in a time window (recursive, newest first). Use to find dropped files.'
    parameters = @{ type = 'object'; properties = [ordered]@{
      directory = @{ type = 'string'; description = 'Absolute directory path' }
      start = $S_TIME; end = $S_TIME
      pattern = @{ type = 'string'; description = 'File name wildcard, e.g. *.exe (default *)' }
      limit = $S_LIMIT }; required = @('directory') }
  }
  firewall_log = @{
    description = 'Windows Firewall log (pfirewall.log) entries in a window, filtered by remote address, port or action. Says when logging is off. Times converted to UTC.'
    parameters = @{ type = 'object'; properties = [ordered]@{
      remote_address = @{ type = 'string' }; port = @{ type = 'integer' }
      action = @{ type = 'string'; enum = @('any', 'ALLOW', 'DROP') }
      start = $S_TIME; end = $S_TIME; limit = $S_LIMIT } }
  }
  defender_status = @{
    description = 'Microsoft Defender state (real-time protection, signature age, last scans) and recent threat detections.'
    parameters = @{ type = 'object'; properties = @{} }
  }
  local_accounts = @{
    description = 'Local user accounts (enabled, last logon, password last set, created) and the members of the local Administrators and Remote Desktop Users groups.'
    parameters = @{ type = 'object'; properties = @{} }
  }
}

function Get-FleetToolDeclarations {
  foreach ($n in $script:Tools.Keys) {
    [ordered]@{ name = $n; description = $script:Tools[$n].description; parameters = $script:Tools[$n].parameters }
  }
}

function Get-FleetToolNames { @($script:Tools.Keys) }

# ------------------------------------------------------------------ argument checks

function ConvertTo-UtcTime([string]$s, [string]$name) {
  $d = [DateTime]::MinValue
  $styles = [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal
  if (-not [DateTime]::TryParse($s, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$d)) {
    throw "$name is not an ISO 8601 time: '$s'"
  }
  return [DateTime]::SpecifyKind($d, 'Utc')
}

function Test-FleetToolArgs {
  # Checks a call's arguments against the tool's declaration and returns a
  # normalized hashtable. Unknown tools, unknown arguments and wrong types
  # throw: the call does not run.
  param([Parameter(Mandatory)][string]$Name, $ToolArgs, [int]$MaxRows = 200)
  if (-not $script:Tools.Contains($Name)) { throw "unknown tool $Name" }
  $decl = $script:Tools[$Name].parameters
  $props = $decl.properties
  $in = @{}
  if ($ToolArgs -is [System.Collections.IDictionary]) { foreach ($k in $ToolArgs.Keys) { $in[[string]$k] = $ToolArgs[$k] } }
  if ($in.ContainsKey('_invalid')) { throw 'arguments were not valid JSON' }
  $out = @{}
  foreach ($k in $in.Keys) {
    if (-not $props.Contains($k)) { throw "unexpected argument '$k'" }
    $v = $in[$k]
    if ($null -eq $v -or ($v -is [string] -and $v -eq '')) { continue }
    $spec = $props[$k]
    switch ($spec.type) {
      'string' {
        $v = [string]$v
        if ($v.Length -gt 1024) { throw "argument '$k' is too long" }
        if ($v.IndexOf([char]0) -ge 0) { throw "argument '$k' contains a NUL character" }
        if ($spec.ContainsKey('enum')) {
          $match = @($spec.enum | Where-Object { $_ -ieq $v })
          if (-not $match) { throw "argument '$k' must be one of: $($spec.enum -join ', ')" }
          $v = $match[0]
        }
      }
      'integer' {
        $n = 0L
        if (-not [long]::TryParse([string]$v, [ref]$n) -or $n -lt 0) { throw "argument '$k' must be a non-negative integer" }
        $v = $n
      }
      'boolean' {
        if ($v -is [bool]) { } elseif ([string]$v -match '^(true|1|yes)$') { $v = $true } elseif ([string]$v -match '^(false|0|no)$') { $v = $false }
        else { throw "argument '$k' must be true or false" }
      }
      'array' {
        $items = @($v)
        if ($items.Count -gt 20) { throw "argument '$k' takes at most 20 values" }
        $ints = foreach ($i in $items) { $n = 0L; if (-not [long]::TryParse([string]$i, [ref]$n) -or $n -lt 0) { throw "argument '$k' must hold integers" }; $n }
        $v = @($ints)
      }
    }
    $out[$k] = $v
  }
  if ($decl.ContainsKey('required')) {
    foreach ($r in $decl.required) { if (-not $out.ContainsKey($r)) { throw "missing argument '$r'" } }
  }
  # Time windows: default the last 24 hours, start before end.
  if ($props.Contains('start')) {
    $end = if ($out.ContainsKey('end')) { ConvertTo-UtcTime $out['end'] 'end' } else { [DateTime]::UtcNow }
    $start = if ($out.ContainsKey('start')) { ConvertTo-UtcTime $out['start'] 'start' } else { $end.AddHours(-24) }
    if ($start -ge $end) { throw 'start must be before end' }
    $out['start'] = $start; $out['end'] = $end
  }
  $limit = 50
  if ($out.ContainsKey('limit')) { $limit = [int]$out['limit'] }
  $out['limit'] = [math]::Max(1, [math]::Min($limit, $MaxRows))
  foreach ($p in @('path', 'directory')) {
    if ($out.ContainsKey($p)) {
      $v = [string]$out[$p]
      if ($v -notmatch '^[A-Za-z]:\\' -or $v -match '(^|\\)\.\.(\\|$)') { throw "argument '$p' must be an absolute path such as C:\Windows\Temp, without '..'" }
    }
  }
  if ($out.ContainsKey('remote_address') -or $out.ContainsKey('source_ip')) {
    foreach ($p in @('remote_address', 'source_ip')) {
      if ($out.ContainsKey($p)) {
        $ip = $null
        if (-not [System.Net.IPAddress]::TryParse([string]$out[$p], [ref]$ip)) { throw "argument '$p' must be an IP address" }
      }
    }
  }
  return $out
}

# ------------------------------------------------------------------ helpers

function Get-Utc($d) {
  if ($null -eq $d) { return '' }
  try { return ([DateTime]$d).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { return [string]$d }
}

function Get-EventFields($e) {
  # EventData (or UserData) of one event as an ordered name -> value map.
  $h = [ordered]@{}
  try {
    $x = [xml]$e.ToXml()
    $ed = $x.Event.EventData
    if ($ed) {
      $i = 0
      foreach ($d in @($ed.Data)) {
        if ($null -eq $d) { continue }
        $n = if ($d -is [System.Xml.XmlElement] -and $d.HasAttribute('Name')) { $d.GetAttribute('Name') } else { "Data$i" }
        $v = if ($d -is [System.Xml.XmlElement]) { $d.InnerText } else { [string]$d }
        $h[$n] = $v; $i++
      }
    } elseif ($x.Event.PSObject.Properties['UserData'] -and $x.Event.UserData) {
      foreach ($c in $x.Event.UserData.FirstChild.ChildNodes) { $h[$c.LocalName] = $c.InnerText }
    }
  } catch { }
  return $h
}

$script:SigCache = @{}
function Get-SignerInfo([string]$path) {
  if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { return @{ status = 'NoFile'; signer = '' } }
  if ($script:SigCache.ContainsKey($path)) { return $script:SigCache[$path] }
  $r = @{ status = 'Unknown'; signer = '' }
  try {
    $s = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
    $r.status = [string]$s.Status
    if ($s.SignerCertificate) { $r.signer = ($s.SignerCertificate.Subject -replace '^CN=("?)([^,"]+)\1.*$', '$2') }
  } catch { }
  $script:SigCache[$path] = $r
  return $r
}

function Get-ImagePath([string]$cmd) {
  # Executable path from a service or task command line.
  if (-not $cmd) { return '' }
  $c = [Environment]::ExpandEnvironmentVariables($cmd.Trim())
  if ($c.StartsWith('"')) { return $c.Substring(1, [math]::Max(0, $c.IndexOf('"', 1) - 1)) }
  if ($c -match '^\\\?\?\\(.+)$') { $c = $Matches[1] }
  if ($c -match '^(?i)\\SystemRoot\\(.*)$') { $c = Join-Path $env:SystemRoot $Matches[1] }
  if ($c -match '^(?i)system32\\') { $c = Join-Path $env:SystemRoot $c }
  $m = [regex]::Match($c, '^(.+?\.(exe|dll|sys|com|bat|cmd|ps1|vbs|js))(\s|$)', 'IgnoreCase')
  if ($m.Success) { return $m.Groups[1].Value }
  return ($c -split '\s+')[0]
}

function Test-MicrosoftSigned([string]$path) {
  $s = Get-SignerInfo $path
  return ($s.status -eq 'Valid' -and $s.signer -match '^Microsoft (Windows|Corporation)')
}

# ------------------------------------------------------------------ tools

function Tool-host_overview($A) {
  $os = Get-CimInstance Win32_OperatingSystem
  $cs = Get-CimInstance Win32_ComputerSystem
  $ips = @(Get-NetIPAddress -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notmatch '^(127\.|::1|fe80)' } | ForEach-Object { $_.IPAddress })
  $users = @(Get-CimInstance Win32_LoggedOnUser -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Antecedent.Domain)\$($_.Antecedent.Name)" } | Sort-Object -Unique)
  $sysmon = @(Get-Service -Name 'Sysmon*' -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name)=$($_.Status)" }) -join ' '
  $def = ''
  try { $m = Get-MpComputerStatus -ErrorAction Stop; $def = "realtime=$($m.RealTimeProtectionEnabled) signatures=$(Get-Utc $m.AntivirusSignatureLastUpdated)" } catch { $def = 'unavailable' }
  $fw = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name):enabled=$($_.Enabled),logAllowed=$($_.LogAllowed),logBlocked=$($_.LogBlocked)" }) -join ' '
  $rows = [ordered]@{
    host = $env:COMPUTERNAME; os = "$($os.Caption) $($os.Version) build $($os.BuildNumber)"
    domain = $cs.Domain; part_of_domain = $cs.PartOfDomain
    boot_time_utc = Get-Utc $os.LastBootUpTime; uptime_hours = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
    time_zone = [TimeZoneInfo]::Local.Id; addresses = ($ips -join ' ')
    logged_on = (($users | Select-Object -First 20) -join ' '); sysmon = $(if ($sysmon) { $sysmon } else { 'not installed' })
    defender = $def; firewall = $fw
  }
  foreach ($k in $rows.Keys) { [pscustomobject]@{ field = $k; value = [string]$rows[$k] } }
}

function Tool-list_processes($A) {
  $procs = Get-CimInstance Win32_Process
  if ($A.ContainsKey('pid')) { $procs = $procs | Where-Object { $_.ProcessId -eq $A.pid } }
  if ($A.ContainsKey('parent_pid')) { $procs = $procs | Where-Object { $_.ParentProcessId -eq $A.parent_pid } }
  if ($A.ContainsKey('name')) { $procs = $procs | Where-Object { $_.Name -like $A.name } }
  if ($A.ContainsKey('command_line_contains')) { $needle = $A.command_line_contains; $procs = $procs | Where-Object { $_.CommandLine -and $_.CommandLine.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -ge 0 } }
  $procs | Sort-Object CreationDate -Descending | ForEach-Object {
    [pscustomobject][ordered]@{ pid = $_.ProcessId; parent_pid = $_.ParentProcessId; name = $_.Name
      started_utc = Get-Utc $_.CreationDate; path = $_.ExecutablePath; command_line = $_.CommandLine }
  }
}

function Tool-process_detail($A) {
  $p = Get-CimInstance Win32_Process -Filter "ProcessId = $([int]$A.pid)"
  if (-not $p) { [pscustomobject]@{ field = 'error'; value = "no running process with PID $($A.pid)" }; return }
  $out = [ordered]@{ pid = $p.ProcessId; name = $p.Name; path = $p.ExecutablePath; command_line = $p.CommandLine; started_utc = Get-Utc $p.CreationDate }
  try { $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop; if ($o.User) { $out.owner = "$($o.Domain)\$($o.User)" } } catch { }
  $chain = @(); $cur = $p; $seen = @{}
  for ($i = 0; $i -lt 8 -and $cur; $i++) {
    $pp = Get-CimInstance Win32_Process -Filter "ProcessId = $([int]$cur.ParentProcessId)" -ErrorAction SilentlyContinue
    if (-not $pp -or $seen.ContainsKey($pp.ProcessId) -or $pp.CreationDate -gt $cur.CreationDate) {
      if ($cur.ParentProcessId) { $chain += "$($cur.ParentProcessId)(exited)" }; break
    }
    $seen[$pp.ProcessId] = 1; $chain += "$($pp.ProcessId):$($pp.Name)"; $cur = $pp
  }
  $out.parent_chain = $chain -join ' <- '
  $out.children = (@(Get-CimInstance Win32_Process -Filter "ParentProcessId = $([int]$p.ProcessId)" | ForEach-Object { "$($_.ProcessId):$($_.Name)" }) -join ' ')
  if ($p.ExecutablePath -and (Test-Path -LiteralPath $p.ExecutablePath)) {
    try { $out.sha256 = (Get-FileHash -LiteralPath $p.ExecutablePath -Algorithm SHA256).Hash } catch { }
    $s = Get-SignerInfo $p.ExecutablePath; $out.signature = $s.status; $out.signer = $s.signer
  }
  $out.tcp = (@(Get-NetTCPConnection -OwningProcess $p.ProcessId -ErrorAction SilentlyContinue | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort)->$($_.RemoteAddress):$($_.RemotePort) $($_.State)" }) -join '; ')
  try {
    $win = $env:SystemRoot
    $mods = @((Get-Process -Id $p.ProcessId -ErrorAction Stop).Modules | Where-Object { $_.FileName -and -not $_.FileName.StartsWith($win, [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { $_.FileName } | Select-Object -First 40)
    $out.modules_outside_windows = $mods -join '; '
  } catch { $out.modules_outside_windows = "unavailable: $($_.Exception.Message)" }
  foreach ($k in $out.Keys) { [pscustomobject]@{ field = $k; value = [string]$out[$k] } }
}

function Tool-network_connections($A) {
  $names = @{}
  Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $names[[int]$_.Id] = $_.ProcessName }
  $tcp = Get-NetTCPConnection -ErrorAction SilentlyContinue
  if ($A.ContainsKey('state') -and $A.state -ne 'any') { $tcp = $tcp | Where-Object { [string]$_.State -eq $A.state } }
  if ($A.ContainsKey('remote_address')) { $tcp = $tcp | Where-Object { $_.RemoteAddress -eq $A.remote_address } }
  if ($A.ContainsKey('local_port')) { $tcp = $tcp | Where-Object { $_.LocalPort -eq $A.local_port } }
  if ($A.ContainsKey('remote_port')) { $tcp = $tcp | Where-Object { $_.RemotePort -eq $A.remote_port } }
  if ($A.ContainsKey('pid')) { $tcp = $tcp | Where-Object { $_.OwningProcess -eq $A.pid } }
  foreach ($c in $tcp) {
    [pscustomobject][ordered]@{ proto = 'tcp'; local = "$($c.LocalAddress):$($c.LocalPort)"; remote = "$($c.RemoteAddress):$($c.RemotePort)"
      state = [string]$c.State; pid = $c.OwningProcess; process = $names[[int]$c.OwningProcess]; since_utc = Get-Utc $c.CreationTime }
  }
  if ($A.ContainsKey('include_udp') -and $A.include_udp -and -not $A.ContainsKey('remote_address') -and -not $A.ContainsKey('remote_port')) {
    $udp = Get-NetUDPEndpoint -ErrorAction SilentlyContinue
    if ($A.ContainsKey('local_port')) { $udp = $udp | Where-Object { $_.LocalPort -eq $A.local_port } }
    if ($A.ContainsKey('pid')) { $udp = $udp | Where-Object { $_.OwningProcess -eq $A.pid } }
    foreach ($u in $udp) {
      [pscustomobject][ordered]@{ proto = 'udp'; local = "$($u.LocalAddress):$($u.LocalPort)"; remote = ''; state = ''
        pid = $u.OwningProcess; process = $names[[int]$u.OwningProcess]; since_utc = Get-Utc $u.CreationTime }
    }
  }
}

function Tool-dns_cache($A) {
  $types = @{ 1 = 'A'; 5 = 'CNAME'; 12 = 'PTR'; 15 = 'MX'; 16 = 'TXT'; 28 = 'AAAA'; 33 = 'SRV' }
  $c = Get-DnsClientCache -ErrorAction Stop
  if ($A.ContainsKey('name_contains')) { $n = $A.name_contains; $c = $c | Where-Object { $_.Entry.IndexOf($n, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or $_.Name.IndexOf($n, [StringComparison]::OrdinalIgnoreCase) -ge 0 } }
  foreach ($e in $c) {
    $t = if ($types.ContainsKey([int]$e.Type)) { $types[[int]$e.Type] } else { [string]$e.Type }
    [pscustomobject][ordered]@{ entry = $e.Entry; record = $e.Name; type = $t; data = $e.Data; ttl = $e.TimeToLive; status = [string]$e.Status }
  }
}

function Tool-query_events($A) {
  $logName = $script:EventLogs[$A.log]
  $f = @{ LogName = $logName; StartTime = $A.start.ToLocalTime(); EndTime = $A.end.ToLocalTime() }
  if ($A.ContainsKey('event_ids')) { $f.Id = [int[]]$A.event_ids }
  if ($A.ContainsKey('provider')) { $f.ProviderName = $A.provider }
  $scan = if ($A.ContainsKey('contains')) { 5000 } else { [int]$A.limit }
  try { $events = Get-WinEvent -FilterHashtable $f -MaxEvents $scan -ErrorAction Stop }
  catch {
    if ($_.Exception.Message -match 'No events were found') { return }
    if ($_.Exception.Message -match 'There is not an event log|could not be found') { throw "the $($A.log) log ($logName) does not exist on this host" }
    throw
  }
  $n = 0
  foreach ($e in $events) {
    $fields = Get-EventFields $e
    $data = (@($fields.Keys | ForEach-Object { "$_=$($fields[$_])" }) -join '; ')
    if (-not $data) { try { $data = ([string]$e.Message -replace '\s+', ' ') } catch { } }
    if ($A.ContainsKey('contains') -and $data.IndexOf($A.contains, [StringComparison]::OrdinalIgnoreCase) -lt 0) {
      $msg = ''; try { $msg = [string]$e.Message } catch { }
      if ($msg.IndexOf($A.contains, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
    }
    [pscustomobject][ordered]@{ time_utc = Get-Utc $e.TimeCreated; id = $e.Id; provider = $e.ProviderName; record = $e.RecordId; data = $data }
    if (++$n -ge $A.limit) { break }
  }
}

function Tool-logon_activity($A) {
  $f = @{ LogName = 'Security'; Id = @(4624, 4625, 4648, 4740); StartTime = $A.start.ToLocalTime(); EndTime = $A.end.ToLocalTime() }
  try { $events = Get-WinEvent -FilterHashtable $f -MaxEvents 20000 -ErrorAction Stop }
  catch { if ($_.Exception.Message -match 'No events were found') { return }; throw }
  $groups = @{}
  foreach ($e in $events) {
    $d = Get-EventFields $e
    $g = { param($k) if ($d.Contains($k)) { [string]$d[$k] } else { '' } }
    $user = & $g 'TargetUserName'; $ip = & $g 'IpAddress'
    if ($e.Id -eq 4648) { $ip = & $g 'IpAddress'; $user = "$(& $g 'SubjectUserName') as $(& $g 'TargetUserName')" }
    if ($A.ContainsKey('user') -and ($user -notmatch "(^| as )$([regex]::Escape($A.user))$")) { continue }
    if ($A.ContainsKey('source_ip') -and $ip -ne $A.source_ip) { continue }
    $status = if ($e.Id -eq 4625) { "$(& $g 'Status')/$(& $g 'SubStatus')" } else { '' }
    $key = '{0}|{1}|{2}|{3}|{4}|{5}|{6}' -f $e.Id, $user, (& $g 'TargetDomainName'), (& $g 'LogonType'), $ip, (& $g 'WorkstationName'), $status
    if (-not $groups.ContainsKey($key)) {
      $groups[$key] = [pscustomobject][ordered]@{ event = $e.Id; user = $user; domain = (& $g 'TargetDomainName'); logon_type = (& $g 'LogonType')
        source_ip = $ip; workstation = (& $g 'WorkstationName'); auth = (& $g 'AuthenticationPackageName'); failure_status = $status
        count = 0; first_seen = $e.TimeCreated; last_seen = $e.TimeCreated }
    }
    $r = $groups[$key]; $r.count++
    if ($e.TimeCreated -lt $r.first_seen) { $r.first_seen = $e.TimeCreated }
    if ($e.TimeCreated -gt $r.last_seen) { $r.last_seen = $e.TimeCreated }
  }
  $groups.Values | Sort-Object count -Descending | ForEach-Object { $_.first_seen = Get-Utc $_.first_seen; $_.last_seen = Get-Utc $_.last_seen; $_ }
}

function Tool-persistence_check($A) {
  $cat = if ($A.ContainsKey('category')) { $A.category } else { 'all' }
  $ms = $A.ContainsKey('include_microsoft') -and $A.include_microsoft
  if ($cat -eq 'all' -or $cat -eq 'registry') {
    $keys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
              'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')
    foreach ($h in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
      $keys += "Registry::HKEY_USERS\$($h.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run"
      $keys += "Registry::HKEY_USERS\$($h.PSChildName)\Software\Microsoft\Windows\CurrentVersion\RunOnce"
    }
    foreach ($k in $keys) {
      $item = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
      if (-not $item) { continue }
      foreach ($p in $item.PSObject.Properties) {
        if ($p.Name -like 'PS*') { continue }
        $img = Get-ImagePath ([string]$p.Value)
        if (-not $ms -and (Test-MicrosoftSigned $img)) { continue }
        $s = Get-SignerInfo $img
        [pscustomobject][ordered]@{ category = 'registry'; location = $k -replace '^Registry::', ''; name = $p.Name; command = [string]$p.Value; signature = $s.status; signer = $s.signer; modified_utc = '' }
      }
    }
    $wl = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if ($wl) {
      foreach ($n in @('Shell', 'Userinit')) {
        # Strict mode: reading a value the key does not have would throw
        $prop = $wl.PSObject.Properties[$n]
        $v = if ($prop) { [string]$prop.Value } else { '' }
        $normal = if ($n -eq 'Shell') { '^explorer\.exe$' } else { '^C:\\Windows\\system32\\userinit\.exe,?$' }
        if ($ms -or $v -notmatch $normal) { [pscustomobject][ordered]@{ category = 'registry'; location = 'HKLM\...\Winlogon'; name = $n; command = $v; signature = ''; signer = ''; modified_utc = '' } }
      }
    }
    # Most IFEO keys have no Debugger value; RegistryKey.GetValue returns
    # $null for those, where reading .Debugger failed the whole check under
    # strict mode ("The property 'Debugger' cannot be found on this object")
    Get-ChildItem 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue | ForEach-Object {
      $dbg = $_.GetValue('Debugger')
      if ($dbg) { [pscustomobject][ordered]@{ category = 'registry'; location = 'HKLM\...\Image File Execution Options'; name = $_.PSChildName; command = [string]$dbg; signature = ''; signer = ''; modified_utc = '' } }
    }
  }
  if ($cat -eq 'all' -or $cat -eq 'services') {
    foreach ($s in @(Get-CimInstance Win32_Service | Where-Object { $_.StartMode -eq 'Auto' -or $_.StartMode -eq 'Boot' -or $_.StartMode -eq 'System' })) {
      $img = Get-ImagePath $s.PathName
      if (-not $ms -and (Test-MicrosoftSigned $img)) { continue }
      $sig = Get-SignerInfo $img
      [pscustomobject][ordered]@{ category = 'service'; location = "$($s.Name) ($($s.StartMode), $($s.State), $($s.StartName))"; name = $s.DisplayName; command = $s.PathName; signature = $sig.status; signer = $sig.signer; modified_utc = '' }
    }
  }
  if ($cat -eq 'all' -or $cat -eq 'scheduled_tasks') {
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
      if ($t.State -eq 'Disabled') { continue }
      if (-not $ms -and $t.TaskPath -like '\Microsoft\*') { continue }
      $acts = @($t.Actions | ForEach-Object { if ($_.PSObject.Properties['Execute'] -and $_.Execute) { "$($_.Execute) $($_.Arguments)".Trim() } else { [string]$_.CimClass.CimClassName } }) -join '; '
      $img = Get-ImagePath (@($t.Actions | Where-Object { $_.PSObject.Properties['Execute'] -and $_.Execute } | Select-Object -First 1 | ForEach-Object { $_.Execute }) -join '')
      $sig = Get-SignerInfo $img
      $created = ''
      if ($t.PSObject.Properties['Date'] -and $t.Date) { $created = [string]$t.Date }
      [pscustomobject][ordered]@{ category = 'scheduled_task'; location = "$($t.TaskPath)$($t.TaskName) (author: $($t.Author); runs as: $($t.Principal.UserId))"; name = $t.TaskName; command = $acts; signature = $sig.status; signer = $sig.signer; modified_utc = $created }
    }
  }
  if ($cat -eq 'all' -or $cat -eq 'startup_folders') {
    $dirs = @(Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup')
    $dirs += @(Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' })
    foreach ($d in $dirs) {
      Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object {
        $sig = Get-SignerInfo $_.FullName
        [pscustomobject][ordered]@{ category = 'startup_folder'; location = $d; name = $_.Name; command = $_.FullName; signature = $sig.status; signer = $sig.signer; modified_utc = Get-Utc $_.LastWriteTimeUtc }
      }
    }
  }
  if ($cat -eq 'all' -or $cat -eq 'wmi') {
    foreach ($cls in @('__EventFilter', 'CommandLineEventConsumer', 'ActiveScriptEventConsumer', '__FilterToConsumerBinding')) {
      Get-CimInstance -Namespace 'root\subscription' -ClassName $cls -ErrorAction SilentlyContinue | ForEach-Object {
        $cmd = ''
        foreach ($p in @('Query', 'CommandLineTemplate', 'ScriptText', 'Consumer')) { if ($_.PSObject.Properties[$p] -and $_.$p) { $cmd = [string]$_.$p; break } }
        $nm = if ($_.PSObject.Properties['Name'] -and $_.Name) { $_.Name } else { [string]$_.Filter }
        if (-not $ms -and $nm -match '^(SCM Event Log (Filter|Consumer)|BVTFilter)$') { return }
        [pscustomobject][ordered]@{ category = 'wmi'; location = "root\subscription:$cls"; name = $nm; command = $cmd; signature = ''; signer = ''; modified_utc = '' }
      }
    }
  }
}

function Tool-file_info($A) {
  $p = $A.path
  if (-not (Test-Path -LiteralPath $p)) { [pscustomobject]@{ field = 'exists'; value = 'False' }; return }
  $i = Get-Item -LiteralPath $p -Force
  $out = [ordered]@{ exists = $true; type = $(if ($i.PSIsContainer) { 'directory' } else { 'file' }); full_name = $i.FullName
    created_utc = Get-Utc $i.CreationTimeUtc; modified_utc = Get-Utc $i.LastWriteTimeUtc; accessed_utc = Get-Utc $i.LastAccessTimeUtc
    attributes = [string]$i.Attributes }
  try { $out.owner = (Get-Acl -LiteralPath $p).Owner } catch { }
  if (-not $i.PSIsContainer) {
    $out.size = $i.Length
    if ($i.Length -le 512MB) { try { $out.sha256 = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash } catch { $out.sha256 = "unavailable: $($_.Exception.Message)" } }
    else { $out.sha256 = 'not computed (over 512 MB)' }
    $s = Get-SignerInfo $p; $out.signature = $s.status; $out.signer = $s.signer
    $v = $i.VersionInfo
    if ($v) { $out.company = $v.CompanyName; $out.product = $v.ProductName; $out.original_name = $v.OriginalFilename; $out.file_version = $v.FileVersion; $out.description = $v.FileDescription }
    try {
      $z = Get-Content -LiteralPath $p -Stream Zone.Identifier -ErrorAction Stop
      $out.zone_identifier = (($z | Where-Object { $_ -match '^(ZoneId|ReferrerUrl|HostUrl)=' }) -join '; ')
    } catch { $out.zone_identifier = 'none' }
  } else {
    $out.entries = @(Get-ChildItem -LiteralPath $p -Force -ErrorAction SilentlyContinue).Count
  }
  foreach ($k in $out.Keys) { [pscustomobject]@{ field = $k; value = [string]$out[$k] } }
}

function Tool-recent_files($A) {
  if (-not (Test-Path -LiteralPath $A.directory -PathType Container)) { throw "directory not found: $($A.directory)" }
  $pattern = if ($A.ContainsKey('pattern')) { $A.pattern } else { '*' }
  $n = 0; $hits = New-Object System.Collections.ArrayList
  foreach ($f in (Get-ChildItem -LiteralPath $A.directory -Recurse -Force -File -Filter $pattern -ErrorAction SilentlyContinue)) {
    if (++$n -gt 100000) { break }
    $t = if ($f.CreationTimeUtc -gt $f.LastWriteTimeUtc) { $f.CreationTimeUtc } else { $f.LastWriteTimeUtc }
    if ($t -ge $A.start -and $t -le $A.end) { [void]$hits.Add($f) }
  }
  $hits | Sort-Object { if ($_.CreationTimeUtc -gt $_.LastWriteTimeUtc) { $_.CreationTimeUtc } else { $_.LastWriteTimeUtc } } -Descending | ForEach-Object {
    [pscustomobject][ordered]@{ path = $_.FullName; size = $_.Length; created_utc = Get-Utc $_.CreationTimeUtc; modified_utc = Get-Utc $_.LastWriteTimeUtc }
  }
}

function Tool-firewall_log($A) {
  $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
  $files = @($profiles | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.LogFileName) } | Sort-Object -Unique)
  $logging = (@($profiles | ForEach-Object { "$($_.Name): allowed=$($_.LogAllowed) blocked=$($_.LogBlocked)" }) -join '; ')
  if (-not @($profiles | Where-Object { $_.LogAllowed -eq 'True' -or $_.LogBlocked -eq 'True' })) {
    [pscustomobject][ordered]@{ time_utc = ''; action = ''; protocol = ''; src = ''; dst = ''; direction = ''; note = "firewall logging is off ($logging)" }
    return
  }
  $act = if ($A.ContainsKey('action')) { $A.action } else { 'any' }
  $n = 0
  foreach ($file in $files) {
    foreach ($path in @("$file.old", $file)) {
      if (-not (Test-Path -LiteralPath $path)) { continue }
      $fields = $null
      foreach ($line in [System.IO.File]::ReadLines($path)) {
        if ($line.StartsWith('#Fields:')) { $fields = $line.Substring(8).Trim() -split '\s+'; continue }
        if (-not $line -or $line[0] -eq '#' -or -not $fields) { continue }
        $v = $line -split '\s+'
        $r = @{}; for ($i = 0; $i -lt [math]::Min($fields.Count, $v.Count); $i++) { $r[$fields[$i]] = $v[$i] }
        $local = [DateTime]::MinValue
        if (-not [DateTime]::TryParse("$($r['date']) $($r['time'])", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeLocal, [ref]$local)) { continue }
        $utc = $local.ToUniversalTime()
        if ($utc -lt $A.start -or $utc -gt $A.end) { continue }
        if ($act -ne 'any' -and $r['action'] -ne $act) { continue }
        if ($A.ContainsKey('remote_address') -and $r['src-ip'] -ne $A.remote_address -and $r['dst-ip'] -ne $A.remote_address) { continue }
        if ($A.ContainsKey('port') -and $r['src-port'] -ne [string]$A.port -and $r['dst-port'] -ne [string]$A.port) { continue }
        [pscustomobject][ordered]@{ time_utc = Get-Utc $utc; action = $r['action']; protocol = $r['protocol']
          src = "$($r['src-ip']):$($r['src-port'])"; dst = "$($r['dst-ip']):$($r['dst-port'])"; direction = $r['path']; note = '' }
        if (++$n -ge $A.limit) { return }
      }
    }
  }
}

function Tool-defender_status($A) {
  try { $m = Get-MpComputerStatus -ErrorAction Stop } catch { throw "Microsoft Defender is not available: $($_.Exception.Message)" }
  $fields = @('AMServiceEnabled', 'AntivirusEnabled', 'RealTimeProtectionEnabled', 'BehaviorMonitorEnabled', 'IsTamperProtected',
              'AntivirusSignatureLastUpdated', 'QuickScanEndTime', 'FullScanEndTime', 'AMRunningMode')
  foreach ($f in $fields) {
    if ($m.PSObject.Properties[$f]) {
      $v = $m.$f; if ($v -is [DateTime]) { $v = Get-Utc $v }
      [pscustomobject][ordered]@{ kind = 'status'; time_utc = ''; name = $f; detail = [string]$v }
    }
  }
  $threats = @{}
  Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object { $threats[[string]$_.ThreatID] = $_.ThreatName }
  Get-MpThreatDetection -ErrorAction SilentlyContinue | Sort-Object InitialDetectionTime -Descending | Select-Object -First 50 | ForEach-Object {
    [pscustomobject][ordered]@{ kind = 'detection'; time_utc = Get-Utc $_.InitialDetectionTime; name = $threats[[string]$_.ThreatID]
      detail = "action=$($_.ActionSuccess) process=$($_.ProcessName) user=$($_.DomainUser) resources=$((@($_.Resources) | Select-Object -First 5) -join ', ')" }
  }
}

function Tool-local_accounts($A) {
  foreach ($u in @(Get-LocalUser -ErrorAction Stop)) {
    [pscustomobject][ordered]@{ kind = 'user'; name = $u.Name; enabled = $u.Enabled; last_logon_utc = Get-Utc $u.LastLogon
      password_last_set_utc = Get-Utc $u.PasswordLastSet; detail = $u.Description }
  }
  foreach ($sid in @('S-1-5-32-544', 'S-1-5-32-555')) {
    $g = Get-LocalGroup -SID $sid -ErrorAction SilentlyContinue
    if (-not $g) { continue }
    foreach ($m in @(Get-LocalGroupMember -SID $sid -ErrorAction SilentlyContinue)) {
      [pscustomobject][ordered]@{ kind = "member of $($g.Name)"; name = $m.Name; enabled = ''; last_logon_utc = ''; password_last_set_utc = ''; detail = "$($m.ObjectClass) ($($m.PrincipalSource))" }
    }
  }
}

function Invoke-FleetCollect {
  # Runs one validated tool call and returns its rows (objects).
  param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][hashtable]$ToolArgs)
  & "Tool-$Name" $ToolArgs
}

Export-ModuleMember -Function Get-FleetToolDeclarations, Get-FleetToolNames, Test-FleetToolArgs, Invoke-FleetCollect
