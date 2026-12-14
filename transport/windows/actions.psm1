# actions.psm1 - host remediation actions for Windows nodes (policy version 3).
#
# PowerShell port of transport/node/actions.js. exec-core.psm1 calls
# Invoke-FleetAction only after the policy gate and the single-use approval
# check. Each action:
#   1. refuses protected objects (accounts, services, processes, addresses,
#      files), here in the executor, whatever the approval says;
#   2. reads the prior state and records it, with a copy of every file or
#      registry value it changes (sha256, owner, times), in an evidence
#      directory <exec>\evidence\<evidence id>\ (SYSTEM and Administrators
#      only); the evidence id is the request's id, which its undo names;
#   3. succeeds without changing anything when the target state already holds;
#   4. runs cmdlets with every value passed as a parameter (no command
#      strings, no shell), only when the executor is live;
#   5. re-reads the state and reports what changed, what already held and
#      what failed.
# Nothing is deleted: services and accounts are disabled, files are moved
# aside, registry values are exported before they are removed.
# ASCII only (Windows PowerShell 5.1 reads scripts as the ANSI code page).

Set-StrictMode -Version 2.0
Import-Module (Join-Path $PSScriptRoot 'AgenticFleet.psm1')
Import-Module (Join-Path $PSScriptRoot 'contain.psm1')

$script:Builtin = @{
  Accounts = @('Administrator', 'SYSTEM', 'LocalService', 'NetworkService', 'DefaultAccount', 'WDAGUtilityAccount', 'Guest')
  # Elastic Agent, Elastic Defend, and what containment and logging need
  Services = @('Elastic Agent', 'elastic-agent', 'ElasticEndpoint', 'elastic-endpoint', 'EventLog', 'RpcSs', 'RpcEptMapper',
               'mpssvc', 'BFE', 'Dnscache', 'LSM', 'SamSs', 'Winmgmt', 'Schedule', 'WinDefend')
  Tasks    = @('\Agentic Fleet Poll', '\Agentic Fleet Exec')
  Groups   = @('Administrators')
}
$script:DefaultAgents = @('WinDefend', 'Elastic Agent', 'ElasticEndpoint', 'Sysmon', 'Sysmon64', 'EventLog', 'defender-realtime')
$script:FwGroup = 'agentic-fleet-block'
$script:HostsBegin = '# BEGIN agentic-fleet blocked domains (block_domain; unblock_domain removes)'
$script:HostsEnd = '# END agentic-fleet blocked domains'
$script:StartTolerance = 2

# ------------------------------------------------------------------ results

function New-FleetReport { return @{ changed = New-Object System.Collections.ArrayList; already = New-Object System.Collections.ArrayList
                                     failed = New-Object System.Collections.ArrayList; prior = $null; commands = @() } }
function Stop-FleetRefused([string]$m) { throw (New-Object System.InvalidOperationException ("FLEET-REFUSED: $m")) }
function Add-FleetChange($r, [string]$m) { [void]$r.changed.Add($m) }
function Add-FleetAlready($r, [string]$m) { [void]$r.already.Add($m) }
function Add-FleetFailed($r, [string]$m) { [void]$r.failed.Add($m) }

function Get-FleetCfgList($cfg, [string]$name, $default) {
  if ($cfg -and ($cfg -is [System.Collections.IDictionary]) -and $cfg.Contains($name) -and $null -ne $cfg[$name]) {
    return @(([string]$cfg[$name]) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
  }
  if ($cfg -and -not ($cfg -is [System.Collections.IDictionary]) -and $cfg.PSObject.Properties[$name] -and $null -ne $cfg.$name) {
    return @(([string]$cfg.$name) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
  }
  return @($default)
}

function Get-FleetProtected($cfg) {
  $root = if ($env:ProgramData) { $env:ProgramData } else { 'C:\ProgramData' }
  $win = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
  $pf = if ($env:ProgramFiles) { $env:ProgramFiles } else { 'C:\Program Files' }
  return @{
    Accounts = @($script:Builtin.Accounts + (Get-FleetCfgList $cfg 'PROTECTED_ACCOUNTS' @()))
    Services = @($script:Builtin.Services + (Get-FleetCfgList $cfg 'PROTECTED_SERVICES' @()))
    Agents   = @(Get-FleetCfgList $cfg 'SECURITY_AGENTS' $script:DefaultAgents)
    Paths    = @($win, (Join-Path $pf 'Elastic'), (Join-Path $pf 'Windows Defender'), (Join-Path $root 'agentic-fleet'),
                 (Join-Path $root 'Elastic'), (Join-Path $root 'Microsoft\Windows Defender'), (Split-Path -Parent $PSScriptRoot)) +
                @(Get-FleetCfgList $cfg 'PROTECTED_PATHS' @())
  }
}

function Test-FleetIn([string[]]$list, [string]$v) { return [bool](@($list | Where-Object { $_ -ieq $v }).Count) }

function Test-FleetProtectedPath([string]$p, $prot) {
  $n = [System.IO.Path]::GetFullPath($p).TrimEnd('\')
  foreach ($d in $prot.Paths) {
    if (-not $d) { continue }
    $d = $d.TrimEnd('\')
    if ($n -ieq $d -or $n.StartsWith($d + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
  }
  return $false
}

# ------------------------------------------------------------------ evidence

function Get-FleetEvidenceDir([string]$StateDir, [string]$Id) { return (Join-Path (Join-Path $StateDir 'evidence') $Id) }

function New-FleetPrivateDir([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Force -Path $Path | Out-Null }
  # SYSTEM and Administrators only, inheritance off
  try {
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
      $id = New-Object System.Security.Principal.SecurityIdentifier ($sid)
      $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule ($id, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
  } catch { }
}

function Save-FleetEvidence([string]$StateDir, [string]$Id, $Record) {
  New-FleetPrivateDir (Join-Path $StateDir 'evidence')
  $d = Get-FleetEvidenceDir $StateDir $Id
  New-FleetPrivateDir $d
  [System.IO.File]::WriteAllText((Join-Path $d 'record.json'), (ConvertTo-Json -InputObject $Record -Depth 12))
}

function Read-FleetEvidence([string]$StateDir, [string]$Id) {
  $f = Join-Path (Get-FleetEvidenceDir $StateDir $Id) 'record.json'
  if (-not (Test-Path -LiteralPath $f)) { return $null }
  try { return (ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($f))) } catch { return $null }
}

# SYSTEM and Administrators may read, write and delete; nobody may execute
function Set-FleetNoExecAcl([string]$p) {
  $acl = New-Object System.Security.AccessControl.FileSecurity
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
    $id = New-Object System.Security.Principal.SecurityIdentifier ($sid)
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule ($id, 'Read, Write, Delete', 'Allow')))
  }
  Set-Acl -LiteralPath $p -AclObject $acl
}

function Get-FleetFileMeta([string]$p) {
  $i = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
  if (-not $i) { return $null }
  $owner = $null; $sddl = $null
  try { $acl = Get-Acl -LiteralPath $p; $owner = $acl.Owner; $sddl = $acl.Sddl } catch { }
  return [ordered]@{ path = $p; sha256 = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant(); size = $i.Length
                     owner = $owner; sddl = $sddl; attributes = [string]$i.Attributes
                     created = $i.CreationTimeUtc.ToString('o'); modified = $i.LastWriteTimeUtc.ToString('o'); accessed = $i.LastAccessTimeUtc.ToString('o') }
}

function Copy-FleetEvidenceFile([string]$StateDir, [string]$Id, [string]$p, [string]$name) {
  $d = Get-FleetEvidenceDir $StateDir $Id
  New-FleetPrivateDir $d
  $dest = Join-Path $d $name
  if (-not (Test-Path -LiteralPath $dest)) { Copy-Item -LiteralPath $p -Destination $dest }
  $m = Get-FleetFileMeta $p; $m.copy = $dest
  return $m
}

# Edits a text file line by line through a script block; keeps a copy first
function Edit-FleetTextFile([string]$StateDir, [string]$Id, [string]$p, [string]$copyName, [scriptblock]$Fn, $r) {
  $text = [System.IO.File]::ReadAllText($p)
  # Keep the file's line endings (the hosts file is CRLF)
  $nl = if ($text.Contains("`r`n")) { "`r`n" } else { "`n" }
  $lines = New-Object System.Collections.ArrayList
  foreach ($l in ($text -split "`r?`n")) { [void]$lines.Add($l) }
  if (-not (& $Fn $lines)) { return $false }
  [void](Copy-FleetEvidenceFile $StateDir $Id $p $copyName)
  $acl = Get-Acl -LiteralPath $p
  [System.IO.File]::WriteAllText("$p.agentic-fleet-tmp", (($lines.ToArray()) -join $nl))
  Set-Acl -LiteralPath "$p.agentic-fleet-tmp" -AclObject $acl
  Move-Item -LiteralPath "$p.agentic-fleet-tmp" -Destination $p -Force
  Add-FleetChange $r "edited $p"
  return $true
}

function Get-FleetLineSha([string]$l) { return (Get-FleetSha256Hex -Text $l) }

# ------------------------------------------------------------------ addresses

function Test-FleetInNet([string]$ip, [string]$cidr) {
  $parts = $cidr.Split('/')
  $a = $null; $b = $null
  if (-not [System.Net.IPAddress]::TryParse($ip, [ref]$a) -or -not [System.Net.IPAddress]::TryParse($parts[0], [ref]$b)) { return $false }
  if ($a.AddressFamily -ne $b.AddressFamily) { return $false }
  $x = $a.GetAddressBytes(); $y = $b.GetAddressBytes()
  $bits = if ($parts.Count -gt 1) { [int]$parts[1] } else { $x.Length * 8 }
  for ($i = 0; $i -lt $x.Length; $i++) {
    $n = [Math]::Min(8, [Math]::Max(0, $bits - 8 * $i))
    if ($n -eq 0) { break }
    $mask = [byte]((0xFF -shl (8 - $n)) -band 0xFF)
    if (($x[$i] -band $mask) -ne ($y[$i] -band $mask)) { return $false }
  }
  return $true
}

function Resolve-FleetHost([string]$h, [scriptblock]$Lookup) {
  $ip = $null
  if ([System.Net.IPAddress]::TryParse($h, [ref]$ip)) { return @($h) }
  if ($Lookup) { return @(& $Lookup $h) }
  try { return @([System.Net.Dns]::GetHostAddresses($h) | ForEach-Object { $_.IPAddressToString }) } catch { return @() }
}

# Addresses that must stay reachable: orchestrator, model endpoint, DNS
# servers, the containment allowlist (protect) and a current containment.
function Get-FleetProtectedAddresses([string]$Protect, $Ctx) {
  $out = @()
  $eps = @(Get-FleetNodeEndpoints $Ctx.NodeConfig)
  if ($Protect) { foreach ($e in @(ConvertFrom-FleetEndpoints $Protect)) { $e.why = 'containment allowlist'; $eps += ,$e } }
  foreach ($e in $eps) { foreach ($ip in @(Resolve-FleetHost ([string]$e.host) $Ctx.Lookup)) { $out += ,@{ ip = $ip; why = "$($e.why) ($($e.host))" } } }
  $dns = if ($null -ne $Ctx.Resolvers) { $Ctx.Resolvers } else { Get-FleetDnsServers }
  foreach ($d in @($dns)) { if ($d) { $out += ,@{ ip = [string]$d; why = 'DNS server' } } }
  $st = Read-FleetContainState $Ctx.StateDir
  if ($st -and $st.PSObject.Properties['plan'] -and $st.plan) {
    foreach ($e in @($st.plan.endpoints)) { if ($e) { $out += ,@{ ip = [string]$e.ip; why = "contained-host allowlist ($($e.why))" } } }
  }
  return ,$out
}

function Get-FleetProtectedNames([string]$Protect, $Ctx) {
  $names = @('localhost')
  foreach ($e in @(Get-FleetNodeEndpoints $Ctx.NodeConfig)) { $names += ([string]$e.host).ToLowerInvariant() }
  if ($Protect) { foreach ($e in @(ConvertFrom-FleetEndpoints $Protect)) { $names += ([string]$e.host).ToLowerInvariant() } }
  return ,@($names | Where-Object { $ip = $null; -not [System.Net.IPAddress]::TryParse($_, [ref]$ip) })
}

# ------------------------------------------------------------------ accounts

function Get-FleetEnabledAdmins {
  # Local, enabled members of Administrators. Domain members are not counted
  # (their state cannot be checked here), so the last-admin check errs on the
  # side of refusing.
  $out = @()
  foreach ($m in @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue)) {
    if ([string]$m.PrincipalSource -ne 'Local' -or [string]$m.ObjectClass -ne 'User') { continue }
    $n = ([string]$m.Name).Split('\')[-1]
    $u = Get-LocalUser -Name $n -ErrorAction SilentlyContinue
    if ($u -and $u.Enabled) { $out += $n }
  }
  return ,$out
}

function Assert-FleetAccount([string]$User, $prot, [bool]$LastAdmin = $true) {
  if (Test-FleetIn $prot.Accounts $User) { Stop-FleetRefused "$User is a protected account" }
  $u = Get-LocalUser -Name $User -ErrorAction SilentlyContinue
  if (-not $u) { Stop-FleetRefused "no local account $User" }
  $sid = [string]$u.SID
  if ($sid -match '-50[0-3]$') { Stop-FleetRefused "$User is a built-in account ($sid) and is protected" }
  if ($LastAdmin) {
    $admins = Get-FleetEnabledAdmins
    if ((Test-FleetIn $admins $User) -and $admins.Count -le 1) { Stop-FleetRefused "$User is the host's last enabled administrator" }
  }
  return $u
}

function Get-FleetAdsiUser([string]$User) { return [ADSI]("WinNT://./$User,user") }

# ------------------------------------------------------------------ processes

function Get-FleetProc([int]$ProcId) {
  $p = Get-CimInstance -ClassName Win32_Process -Filter ("ProcessId = {0}" -f $ProcId) -ErrorAction SilentlyContinue
  if (-not $p) { return $null }
  return @{ pid = [int]$p.ProcessId; ppid = [int]$p.ParentProcessId; name = [string]$p.Name; exe = [string]$p.ExecutablePath
            cmdline = [string]$p.CommandLine; start = ([DateTime]$p.CreationDate).ToUniversalTime() }
}

function Get-FleetProcTree([int]$ProcId, [DateTime]$Start) {
  # Descendants first; a child must have started after its parent (a reused
  # parent PID does not adopt older processes).
  $out = @()
  foreach ($c in @(Get-CimInstance -ClassName Win32_Process -Filter ("ParentProcessId = {0}" -f $ProcId) -ErrorAction SilentlyContinue)) {
    $cs = ([DateTime]$c.CreationDate).ToUniversalTime()
    if ($cs -lt $Start) { continue }
    $out += Get-FleetProcTree ([int]$c.ProcessId) $cs
    $out += [int]$c.ProcessId
  }
  return $out
}

function Test-FleetProtectedProc($info, $prot) {
  if ($info.pid -le 4 -or $info.pid -eq $PID) { return 'it is a system process or the executor' }
  if ($info.cmdline -match 'agentic-fleet' -or $info.exe -match 'agentic-fleet') { return 'it is part of the AI Fleet' }
  if ($info.exe -match '\\Elastic\\|elastic-endpoint|elastic-agent' -or $info.name -match '^(elastic-agent|elastic-endpoint)\.exe$') { return 'it is the Elastic Agent or Elastic Defend' }
  foreach ($n in @('lsass.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe', 'services.exe', 'smss.exe', 'MsMpEng.exe')) {
    if ($info.name -ieq $n) { return "$n is a critical system process" }
  }
  $svc = @(Get-CimInstance -ClassName Win32_Service -Filter ("ProcessId = {0}" -f $info.pid) -ErrorAction SilentlyContinue)
  foreach ($s in $svc) { if (Test-FleetIn ($prot.Services + $prot.Agents) ([string]$s.Name)) { return "it runs the protected service $($s.Name)" } }
  return $null
}

# ------------------------------------------------------------------ autorun locations

function Get-FleetAutorunKey([string]$Location, [string]$User) {
  $map = @{ hklm_run = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; hklm_runonce = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
            hklm_run_wow64 = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
            hklm_runonce_wow64 = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce' }
  if ($map.ContainsKey($Location)) { return $map[$Location] }
  if ($Location -eq 'user_run' -or $Location -eq 'user_runonce') {
    if (-not $User) { Stop-FleetRefused "$Location needs user" }
    $u = Get-LocalUser -Name $User -ErrorAction SilentlyContinue
    if (-not $u) { Stop-FleetRefused "no local account $User" }
    $hive = "Registry::HKEY_USERS\$($u.SID)"
    if (-not (Test-Path -LiteralPath $hive)) { Stop-FleetRefused "$User's registry is not loaded (the user is not signed in)" }
    return "$hive\Software\Microsoft\Windows\CurrentVersion\$(if ($Location -eq 'user_run') { 'Run' } else { 'RunOnce' })"
  }
  return $null
}

function Get-FleetStartupDir([string]$Location, [string]$User) {
  if ($Location -eq 'startup_common') { return (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp') }
  if (-not $User) { Stop-FleetRefused 'startup_user needs user' }
  $u = Get-LocalUser -Name $User -ErrorAction SilentlyContinue
  if (-not $u) { Stop-FleetRefused "no local account $User" }
  $prof = (Get-CimInstance -ClassName Win32_UserProfile -Filter ("SID = '{0}'" -f $u.SID) -ErrorAction SilentlyContinue).LocalPath
  if (-not $prof) { Stop-FleetRefused "$User has no profile on this host" }
  return (Join-Path $prof 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup')
}

# ------------------------------------------------------------------ commands (preview)

function Get-FleetCommandFor([string]$op, $a) {
  # The cmdlets an op runs on Windows, for the dry-run preview and tests. Every
  # value is a parameter value, never part of a command string. $null: the op
  # does not run on Windows (dry-run(no-map)).
  $g = { param($n) if ($a -and $a.PSObject.Properties[$n]) { $a.$n } else { $null } }
  switch ($op) {
    'block_ip' {
      $dirs = switch (& $g 'direction') { 'outbound' { @('Outbound') } 'both' { @('Inbound', 'Outbound') } default { @('Inbound') } }
      return @($dirs | ForEach-Object { ,@('New-NetFirewallRule', '-Group', $script:FwGroup, '-Direction', $_, '-RemoteAddress', (& $g 'ip'), '-Action', 'Block', '-Profile', 'Any') })
    }
    'unblock_ip' { return @(,@('Remove-NetFirewallRule', '-Name', '<recorded rule names>')) }
    'kill_process' { return @(,@('Stop-Process', '-Id', [string](& $g 'pid'), '-Force')) }
    'disable_service' { return @(@('Set-Service', '-Name', (& $g 'name'), '-StartupType', 'Disabled'), @('Stop-Service', '-Name', (& $g 'name'), '-Force')) }
    'enable_service' { return @(@('Set-Service', '-Name', '<recorded>', '-StartupType', '<recorded>'), @('Start-Service', '-Name', '<recorded>')) }
    'quarantine_file' { return @(,@('Move-Item', '-LiteralPath', (& $g 'path'), '-Destination', '<exec>\quarantine\<evidence>\')) }
    'restore_file' { return @(,@('Move-Item', '-LiteralPath', '<quarantined>', '-Destination', '<recorded path>')) }
    'disable_local_account' { return @(,@('Disable-LocalUser', '-Name', (& $g 'user'))) }
    'enable_local_account' { return @(,@('Enable-LocalUser', '-Name', '<recorded>')) }
    'end_user_sessions' { return @(,@('logoff.exe', '<session id>')) }
    'remove_group_member' { return @(,@('Remove-LocalGroupMember', '-Group', (& $g 'group'), '-Member', (& $g 'user'))) }
    'add_group_member' { return @(,@('Add-LocalGroupMember', '-Group', '<recorded>', '-Member', '<recorded>')) }
    'require_password_change' { return @(,@('[ADSI]WinNT', (& $g 'user'), 'PasswordExpired=1')) }
    'cancel_password_change' { return @(,@('[ADSI]WinNT', '<recorded>', 'PasswordExpired=<recorded>')) }
    'revoke_ssh_key' { return @(,@('edit', 'authorized_keys', 'comment out', (& $g 'fingerprint'))) }
    'restore_ssh_key' { return @(,@('edit', 'authorized_keys', 'uncomment')) }
    'disable_scheduled_task' { return @(,@('Disable-ScheduledTask', '-TaskPath', '<path>', '-TaskName', (& $g 'name'))) }
    'enable_scheduled_task' { return @(,@('Enable-ScheduledTask', '-TaskPath', '<recorded>', '-TaskName', '<recorded>')) }
    'disable_autorun_entry' { return @(@('export', (& $g 'location'), (& $g 'name')), @('Remove-ItemProperty', '-LiteralPath', '<Run key>', '-Name', (& $g 'name'))) }
    'restore_autorun_entry' { return @(,@('New-ItemProperty', '-LiteralPath', '<recorded>', '-Name', '<recorded>', '-PropertyType', '<recorded>', '-Value', '<recorded>')) }
    'restore_security_agent' { return @(@('Set-Service', '-Name', (& $g 'name'), '-StartupType', 'Automatic'), @('Start-Service', '-Name', (& $g 'name'))) }
    'restore_audit_policy' { return @(@('auditpol.exe', '/backup', '/file:<evidence>\audit.before.csv'), @('auditpol.exe', '/restore', '/file:<exec>\baseline\audit.csv')) }
    'revert_audit_policy' { return @(,@('auditpol.exe', '/restore', '/file:<recorded>')) }
    'block_domain' { return @(@('edit', "$env:SystemRoot\System32\drivers\etc\hosts", "0.0.0.0 $(& $g 'domain')"), @('Clear-DnsClientCache')) }
    'unblock_domain' { return @(@('edit', "$env:SystemRoot\System32\drivers\etc\hosts", 'remove the tagged lines'), @('Clear-DnsClientCache')) }
  }
  return $null
}

function Format-FleetCommands($cmds) { return ((@($cmds) | ForEach-Object { (@($_) -join ' ') }) -join ' && ') }

# ------------------------------------------------------------------ the catalogue

function Get-FleetFwRules([string]$ip, [string]$Direction) {
  $out = @()
  foreach ($r in @(Get-NetFirewallRule -Group $script:FwGroup -ErrorAction SilentlyContinue)) {
    if ([string]$r.Direction -ne $Direction) { continue }
    $f = $r | Get-NetFirewallAddressFilter
    if (@($f.RemoteAddress) -contains $ip) { $out += [string]$r.Name }
  }
  return ,$out
}

function Get-FleetSvcState([string]$Name) {
  $s = Get-CimInstance -ClassName Win32_Service -Filter ("Name = '{0}'" -f $Name) -ErrorAction SilentlyContinue
  if (-not $s) { return $null }
  $delayed = $false
  try { $delayed = [bool](Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$Name" -Name DelayedAutostart -ErrorAction Stop).DelayedAutostart } catch { }
  return [ordered]@{ name = [string]$s.Name; start_mode = [string]$s.StartMode; delayed = $delayed; state = [string]$s.State }
}

function ConvertTo-FleetStartupType($st) {
  switch ($st.start_mode) { 'Auto' { if ($st.delayed) { return 'AutomaticDelayedStart' } else { return 'Automatic' } } 'Manual' { return 'Manual' } default { return 'Disabled' } }
}

function Invoke-FleetOp([string]$op, $a, $Ctx, $r, $rec) {
  $prot = Get-FleetProtected $Ctx.NodeConfig
  $live = [bool]$Ctx.Live; $id = [string]$Ctx.Id; $sd = $Ctx.StateDir
  $arg = { param($n) if ($a -and $a.PSObject.Properties[$n]) { $a.$n } else { $null } }
  switch ($op) {
    'block_ip' {
      $ip = [string](& $arg 'ip')
      foreach ($p in @(Get-FleetProtectedAddresses ([string](& $arg 'protect')) $Ctx)) {
        if (Test-FleetInNet $p.ip $ip) { Stop-FleetRefused "$ip covers $($p.ip), which must stay reachable ($($p.why))" }
      }
      $dirs = switch (& $arg 'direction') { 'outbound' { @('Outbound') } 'both' { @('Inbound', 'Outbound') } default { @('Inbound') } }
      $present = @{}; foreach ($d in $dirs) { $present[$d] = @(Get-FleetFwRules $ip $d).Count -gt 0 }
      $r.prior = @{ rules_present = $present }
      if (-not @($dirs | Where-Object { -not $present[$_] }).Count) { Add-FleetAlready $r "$ip is already blocked"; return $null }
      if (-not $live) { return $null }
      $names = @()
      foreach ($d in $dirs) {
        if ($present[$d]) { continue }
        $name = "agentic-fleet-block-$id-$($d.ToLowerInvariant())"
        # Windows Firewall rules persist across reboots
        New-NetFirewallRule -Name $name -DisplayName "AI Fleet block $ip ($d)" -Group $script:FwGroup -Direction $d -RemoteAddress $ip -Action Block -Profile Any -ErrorAction Stop | Out-Null
        $names += $name
      }
      foreach ($d in $dirs) { if (@(Get-FleetFwRules $ip $d).Count) { Add-FleetChange $r "blocked $ip ($d)" } else { Add-FleetFailed $r "no $d rule for $ip" } }
      return @{ ip = $ip; direction = (& $arg 'direction'); rules = $names }
    }
    'unblock_ip' {
      $names = @($rec.rules | Where-Object { Get-NetFirewallRule -Name $_ -ErrorAction SilentlyContinue })
      $r.prior = @{ rules = $names }
      if (-not $names.Count) { Add-FleetAlready $r "$($rec.ip) is not blocked"; return $null }
      if (-not $live) { return $null }
      foreach ($n in $names) { Remove-NetFirewallRule -Name $n -ErrorAction Stop; Add-FleetChange $r "removed rule $n" }
      return $null
    }
    'kill_process' {
      $info = Get-FleetProc ([int](& $arg 'pid'))
      if (-not $info) { Add-FleetAlready $r "process $(& $arg 'pid') is not running"; return $null }
      $want = [DateTime]::Parse([string](& $arg 'start_time'), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)
      if ([Math]::Abs(($info.start - $want).TotalSeconds) -gt $script:StartTolerance) {
        Stop-FleetRefused "process $($info.pid) started at $($info.start.ToString('o')), not $(& $arg 'start_time'): the process ID was probably reused"
      }
      $sha = & $arg 'exe_sha256'
      if ($sha) {
        $h = $null; try { $h = (Get-FileHash -LiteralPath $info.exe -Algorithm SHA256).Hash } catch { }
        if (-not $h -or $h -ine $sha) { Stop-FleetRefused "process $($info.pid)'s executable does not have sha256 $sha" }
      }
      $pids = @(); if (& $arg 'tree') { $pids += Get-FleetProcTree $info.pid $info.start }; $pids += $info.pid
      $infos = @($pids | ForEach-Object { if ($_ -eq $info.pid) { $info } else { Get-FleetProc $_ } } | Where-Object { $_ })
      foreach ($i in $infos) { $why = Test-FleetProtectedProc $i $prot; if ($why) { Stop-FleetRefused "process $($i.pid) ($($i.name)): $why" } }
      $r.prior = @{ processes = @($infos | ForEach-Object { [ordered]@{ pid = $_.pid; ppid = $_.ppid; name = $_.name; exe = $_.exe; start = $_.start.ToString('o') } }) }
      $r.commands = @($infos | ForEach-Object { ,@('Stop-Process', '-Id', [string]$_.pid, '-Force') })
      if (-not $live) { return $null }
      foreach ($i in $infos) {
        $now = Get-FleetProc $i.pid
        if ($now -and [Math]::Abs(($now.start - $i.start).TotalSeconds) -le 1) { Stop-Process -Id $i.pid -Force -ErrorAction SilentlyContinue }
      }
      Start-Sleep -Milliseconds 500
      foreach ($i in $infos) {
        $now = Get-FleetProc $i.pid
        if ($now -and [Math]::Abs(($now.start - $i.start).TotalSeconds) -le 1) { Add-FleetFailed $r "still running: $($i.pid) ($($i.name))" } else { Add-FleetChange $r "stopped: $($i.pid) ($($i.name))" }
      }
      return @{ processes = $r.prior.processes }
    }
    'disable_service' {
      $n = [string](& $arg 'name')
      if ((& $arg 'domain') -or $null -ne (& $arg 'uid')) { Stop-FleetRefused 'domain and uid apply to macOS only' }
      if ((Test-FleetIn $prot.Services $n) -or (Test-FleetIn $prot.Agents $n)) { Stop-FleetRefused "$n is a protected service" }
      $st = Get-FleetSvcState $n
      if (-not $st) { Stop-FleetRefused "no service $n" }
      $r.prior = $st
      if ($st.start_mode -eq 'Disabled' -and $st.state -ne 'Running') { Add-FleetAlready $r "$n is already disabled and stopped"; return $null }
      if (-not $live) { return $null }
      Set-Service -Name $n -StartupType Disabled -ErrorAction Stop
      if ($st.state -eq 'Running') { Stop-Service -Name $n -Force -ErrorAction Stop }
      $after = Get-FleetSvcState $n
      if ($after.start_mode -eq 'Disabled' -and $after.state -ne 'Running') { Add-FleetChange $r "$n disabled and stopped" } else { Add-FleetFailed $r "$n is $($after.start_mode), $($after.state)" }
      return @{ prior = $st }
    }
    'enable_service' {
      $p = $rec.prior; $now = Get-FleetSvcState ([string]$p.name)
      $r.prior = $now
      $type = ConvertTo-FleetStartupType $p
      $needType = (ConvertTo-FleetStartupType $now) -ne $type
      $needStart = ($p.state -eq 'Running') -and ($now.state -ne 'Running')
      if (-not $needType -and -not $needStart) { Add-FleetAlready $r "$($p.name) is already in its recorded state"; return $null }
      $cmds = New-Object System.Collections.ArrayList
      [void]$cmds.Add(@('Set-Service', '-Name', $p.name, '-StartupType', $type))
      if ($needStart) { [void]$cmds.Add(@('Start-Service', '-Name', $p.name)) }
      $r.commands = $cmds.ToArray()
      if (-not $live) { return $null }
      if ($needType) {
        if ($type -eq 'AutomaticDelayedStart') {
          # PowerShell 5.1's Set-Service has no delayed start
          Set-Service -Name $p.name -StartupType Automatic -ErrorAction Stop
          Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($p.name)" -Name DelayedAutostart -Value 1 -Type DWord
        } else { Set-Service -Name $p.name -StartupType $type -ErrorAction Stop }
      }
      if ($needStart) { Start-Service -Name $p.name -ErrorAction Stop }
      Add-FleetChange $r "$($p.name) restored to $type$(if ($needStart) { ', running' })"
      return $null
    }
    'quarantine_file' {
      $path = [string](& $arg 'path')
      if ($path -notmatch '^[A-Za-z]:\\') { Stop-FleetRefused "$path is not a path on this platform" }
      if (Test-FleetProtectedPath $path $prot) { Stop-FleetRefused "$path is in a protected directory" }
      $i = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
      if (-not $i) { Add-FleetAlready $r "$path is not there (already moved or removed)"; return $null }
      if ($i.PSIsContainer) { Stop-FleetRefused "$path is a directory" }
      if ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) { Stop-FleetRefused "$path is a link; quarantine the file it points to" }
      if ($i.Length -gt 1GB) { Stop-FleetRefused "$path is larger than 1 GiB" }
      $m = Get-FleetFileMeta $path
      $r.prior = $m
      $qdir = Join-Path (Join-Path $sd 'quarantine') $id
      $dest = Join-Path $qdir ($i.Name + '.quarantined')
      $r.commands = @(,@('Move-Item', '-LiteralPath', $path, '-Destination', $dest))
      if (-not $live) { return $null }
      New-FleetPrivateDir (Join-Path $sd 'quarantine'); New-FleetPrivateDir $qdir
      Move-Item -LiteralPath $path -Destination $dest -ErrorAction Stop
      Set-FleetNoExecAcl $dest
      $h = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant()
      if ($h -ne $m.sha256) { Add-FleetFailed $r "the quarantined copy's sha256 $h does not match $($m.sha256)" } else { Add-FleetChange $r "moved $path to quarantine (sha256 $h)" }
      if (Test-Path -LiteralPath $path) { Add-FleetFailed $r "$path still exists" }
      return @{ file = $m; quarantined = $dest }
    }
    'restore_file' {
      $f = $rec.file
      $r.prior = @{ quarantined = $rec.quarantined; original = $f }
      if (-not (Test-Path -LiteralPath $rec.quarantined)) {
        if ((Test-Path -LiteralPath $f.path) -and (Get-FileHash -LiteralPath $f.path -Algorithm SHA256).Hash -ieq $f.sha256) { Add-FleetAlready $r "$($f.path) is already back"; return $null }
        Stop-FleetRefused "the quarantined copy $($rec.quarantined) is missing"
      }
      if (Test-Path -LiteralPath $f.path) { Stop-FleetRefused "$($f.path) exists now; move it away first (nothing is overwritten)" }
      if (-not $live) { return $null }
      Move-Item -LiteralPath $rec.quarantined -Destination $f.path -ErrorAction Stop
      if ($f.sddl) { $acl = Get-Acl -LiteralPath $f.path; $acl.SetSecurityDescriptorSddlForm($f.sddl); Set-Acl -LiteralPath $f.path -AclObject $acl }
      $it = Get-Item -LiteralPath $f.path -Force
      $it.CreationTimeUtc = [DateTime]::Parse($f.created).ToUniversalTime(); $it.LastWriteTimeUtc = [DateTime]::Parse($f.modified).ToUniversalTime()
      $h = (Get-FileHash -LiteralPath $f.path -Algorithm SHA256).Hash.ToLowerInvariant()
      if ($h -eq $f.sha256) { Add-FleetChange $r "restored $($f.path) (sha256 $h)" } else { Add-FleetFailed $r "restored $($f.path) but its sha256 is $h" }
      return $null
    }
    'disable_local_account' {
      $u = Assert-FleetAccount ([string](& $arg 'user')) $prot $true
      $r.prior = @{ enabled = [bool]$u.Enabled }
      if (-not $u.Enabled) { Add-FleetAlready $r "$($u.Name) is already disabled"; return $null }
      if (-not $live) { return $null }
      Disable-LocalUser -Name $u.Name -ErrorAction Stop
      if (-not (Get-LocalUser -Name $u.Name).Enabled) { Add-FleetChange $r "$($u.Name) disabled" } else { Add-FleetFailed $r "$($u.Name) is still enabled" }
      return @{ user = $u.Name; prior = $r.prior }
    }
    'enable_local_account' {
      $u = Get-LocalUser -Name $rec.user -ErrorAction SilentlyContinue
      if (-not $u) { Stop-FleetRefused "no local account $($rec.user)" }
      if ($u.Enabled -or -not $rec.prior.enabled) { Add-FleetAlready $r "$($rec.user) is already in its recorded state"; return $null }
      if (-not $live) { return $null }
      Enable-LocalUser -Name $rec.user -ErrorAction Stop
      Add-FleetChange $r "$($rec.user) enabled"
      return $null
    }
    'end_user_sessions' {
      $u = Assert-FleetAccount ([string](& $arg 'user')) $prot $false
      $sessions = @()
      foreach ($l in @(& quser.exe 2>$null | Select-Object -Skip 1)) {
        $t = ([string]$l).Trim().TrimStart('>') -split '\s+'
        if ($t.Count -ge 3 -and $t[0] -ieq $u.Name) { $sid = @($t | Where-Object { $_ -match '^\d+$' })[0]; if ($sid) { $sessions += [int]$sid } }
      }
      $r.prior = @{ sessions = $sessions }
      $r.commands = @($sessions | ForEach-Object { ,@('logoff.exe', [string]$_) })
      if (-not $sessions.Count) { Add-FleetAlready $r "$($u.Name) has no sessions"; return $null }
      if (-not $live) { return $null }
      foreach ($s in $sessions) { & logoff.exe ([string]$s); if ($LASTEXITCODE -eq 0) { Add-FleetChange $r "ended session $s" } else { Add-FleetFailed $r "logoff $s exited $LASTEXITCODE" } }
      return @{ user = $u.Name; prior = $r.prior }
    }
    'remove_group_member' {
      $grp = [string](& $arg 'group')
      if ($grp -ne 'Administrators') { Stop-FleetRefused "$grp is not an administrators group on Windows (Administrators)" }
      $u = Assert-FleetAccount ([string](& $arg 'user')) $prot $true
      $member = [bool](@(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue | Where-Object { [string]$_.SID -eq [string]$u.SID }).Count)
      $r.prior = @{ member = $member }
      if (-not $member) { Add-FleetAlready $r "$($u.Name) is not in Administrators"; return $null }
      if (-not $live) { return $null }
      Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member $u.SID -ErrorAction Stop
      Add-FleetChange $r "$($u.Name) removed from Administrators"
      return @{ user = $u.Name; sid = [string]$u.SID; group = 'Administrators' }
    }
    'add_group_member' {
      $member = [bool](@(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue | Where-Object { [string]$_.SID -eq [string]$rec.sid }).Count)
      if ($member) { Add-FleetAlready $r "$($rec.user) is already in Administrators"; return $null }
      if (-not $live) { return $null }
      Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $rec.sid -ErrorAction Stop
      Add-FleetChange $r "$($rec.user) added back to Administrators"
      return $null
    }
    'require_password_change' {
      $u = Assert-FleetAccount ([string](& $arg 'user')) $prot $false
      $ad = Get-FleetAdsiUser $u.Name
      $cur = [int]$ad.PasswordExpired.Value
      $r.prior = @{ password_expired = $cur }
      if ($cur -eq 1) { Add-FleetAlready $r "$($u.Name) already has to change their password"; return $null }
      if (-not $live) { return $null }
      $ad.PasswordExpired = 1; $ad.SetInfo()
      Add-FleetChange $r "$($u.Name) must change their password at next sign-in"
      return @{ user = $u.Name; prior = $r.prior }
    }
    'cancel_password_change' {
      $ad = Get-FleetAdsiUser $rec.user
      if ([int]$ad.PasswordExpired.Value -eq [int]$rec.prior.password_expired) { Add-FleetAlready $r 'already in its recorded state'; return $null }
      if (-not $live) { return $null }
      $ad.PasswordExpired = [int]$rec.prior.password_expired; $ad.SetInfo()
      Add-FleetChange $r "$($rec.user)'s password-change state restored"
      return $null
    }
    'revoke_ssh_key' {
      $u = Assert-FleetAccount ([string](& $arg 'user')) $prot $false
      $fp = [string](& $arg 'fingerprint')
      $prof = (Get-CimInstance -ClassName Win32_UserProfile -Filter ("SID = '{0}'" -f $u.SID) -ErrorAction SilentlyContinue).LocalPath
      $files = @()
      if ($prof) { $files += (Join-Path $prof '.ssh\authorized_keys') }
      # Windows OpenSSH reads this file instead for members of Administrators
      if (@(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue | Where-Object { [string]$_.SID -eq [string]$u.SID }).Count) {
        $files += (Join-Path $env:ProgramData 'ssh\administrators_authorized_keys')
      }
      $files = @($files | Where-Object { Test-Path -LiteralPath $_ })
      $hits = @()
      foreach ($f in $files) { $i = 0; foreach ($l in ([System.IO.File]::ReadAllText($f) -split "`n")) { if ((Get-FleetKeyFingerprint $l) -eq $fp) { $hits += "${f}:$($i + 1)" }; $i++ } }
      $r.prior = @{ files = $files; matches = $hits }
      if (-not $hits.Count) {
        foreach ($f in $files) { foreach ($l in ([System.IO.File]::ReadAllText($f) -split "`n")) {
          if ($l -match '^#agentic-fleet-revoked:[^#]*# (.*)$' -and (Get-FleetKeyFingerprint $Matches[1]) -eq $fp) { Add-FleetAlready $r "the key $fp is already revoked"; return $null } } }
        Stop-FleetRefused "no authorized_keys entry of $($u.Name) has the fingerprint $fp"
      }
      if (-not $live) { return $null }
      $metas = @()
      $mk = "#agentic-fleet-revoked:$id# "
      foreach ($f in $files) {
        $before = Get-FleetFileMeta $f
        $done = Edit-FleetTextFile $sd $id $f ((Split-Path -Leaf $f) + '.before') {
          param($lines)
          $n = 0
          for ($j = 0; $j -lt $lines.Count; $j++) { if ((Get-FleetKeyFingerprint $lines[$j]) -eq $fp) { $lines[$j] = $mk + $lines[$j]; $n++ } }
          return ($n -gt 0)
        } $r
        if ($done) { $metas += ,$before }
      }
      return @{ user = $u.Name; fingerprint = $fp; files = $metas }
    }
    'restore_ssh_key' {
      $mk = "#agentic-fleet-revoked:$(& $arg 'evidence_id')# "
      $files = @($rec.files | ForEach-Object { $_.path } | Where-Object { Test-Path -LiteralPath $_ })
      $n = 0; foreach ($f in $files) { $n += @(([System.IO.File]::ReadAllText($f) -split "`n") | Where-Object { $_.StartsWith($mk) }).Count }
      $r.prior = @{ revoked_lines = $n }
      if (-not $n) { Add-FleetAlready $r 'no line revoked by that request remains commented out'; return $null }
      if (-not $live) { return $null }
      foreach ($f in $files) {
        [void](Edit-FleetTextFile $sd $id $f ((Split-Path -Leaf $f) + '.before-restore') {
          param($lines)
          $c = 0
          for ($j = 0; $j -lt $lines.Count; $j++) { if ($lines[$j].StartsWith($mk)) { $lines[$j] = $lines[$j].Substring($mk.Length); $c++ } }
          return ($c -gt 0)
        } $r)
      }
      return $null
    }
    'disable_scheduled_task' {
      if ((& $arg 'kind') -ne 'windows_task') { Stop-FleetRefused "$(& $arg 'kind') applies to Linux or macOS nodes only" }
      $full = [string](& $arg 'name')
      if (-not $full -or $full -notmatch '^\\') { Stop-FleetRefused 'name must be a task path such as \Folder\Name' }
      if (Test-FleetIn $script:Builtin.Tasks $full) { Stop-FleetRefused "$full is part of the AI Fleet" }
      if ($full -match '^\\Microsoft\\Windows\\(Windows Defender|WindowsUpdate|EventLog)\\') { Stop-FleetRefused "$full is a protected system task" }
      $i = $full.LastIndexOf('\'); $tp = $full.Substring(0, $i + 1); $tn = $full.Substring($i + 1)
      $t = Get-ScheduledTask -TaskPath $tp -TaskName $tn -ErrorAction SilentlyContinue
      if (-not $t) { Stop-FleetRefused "no scheduled task $full" }
      $r.prior = @{ path = $tp; name = $tn; state = [string]$t.State }
      $r.commands = @(,@('Disable-ScheduledTask', '-TaskPath', $tp, '-TaskName', $tn))
      if ([string]$t.State -eq 'Disabled') { Add-FleetAlready $r "$full is already disabled"; return $null }
      if (-not $live) { return $null }
      # Keep the task's definition
      $d = Get-FleetEvidenceDir $sd $id; New-FleetPrivateDir $d
      Export-ScheduledTask -TaskPath $tp -TaskName $tn | Out-File -LiteralPath (Join-Path $d 'task.xml') -Encoding unicode
      Disable-ScheduledTask -TaskPath $tp -TaskName $tn -ErrorAction Stop | Out-Null
      if ([string](Get-ScheduledTask -TaskPath $tp -TaskName $tn).State -eq 'Disabled') { Add-FleetChange $r "$full disabled" } else { Add-FleetFailed $r "$full is not disabled" }
      return @{ kind = 'windows_task'; prior = $r.prior }
    }
    'enable_scheduled_task' {
      $p = $rec.prior
      $t = Get-ScheduledTask -TaskPath $p.path -TaskName $p.name -ErrorAction SilentlyContinue
      if (-not $t) { Stop-FleetRefused "the task $($p.path)$($p.name) no longer exists" }
      if ([string]$t.State -ne 'Disabled' -or $p.state -eq 'Disabled') { Add-FleetAlready $r 'the task is already in its recorded state'; return $null }
      if (-not $live) { return $null }
      Enable-ScheduledTask -TaskPath $p.path -TaskName $p.name -ErrorAction Stop | Out-Null
      Add-FleetChange $r "$($p.path)$($p.name) enabled"
      return $null
    }
    'disable_autorun_entry' {
      $loc = [string](& $arg 'location'); $name = [string](& $arg 'name'); $user = [string](& $arg 'user')
      if ($name -match 'agentic-fleet|Elastic|SecurityHealth|WindowsDefender') { Stop-FleetRefused "$name is protected" }
      $d = Get-FleetEvidenceDir $sd $id
      if ($loc -like 'startup_*') {
        $dir = Get-FleetStartupDir $loc $user
        $p = Join-Path $dir $name
        if (-not (Test-Path -LiteralPath $p)) {
          if (Find-FleetEvidence $sd 'disable_autorun_entry' { param($e) $e.PSObject.Properties['path'] -and $e.path -eq $p }) { Add-FleetAlready $r "$p is already disabled"; return $null }
          Stop-FleetRefused "no startup item $p"
        }
        $m = Get-FleetFileMeta $p; $r.prior = $m
        $dest = Join-Path $d $name
        $r.commands = @(,@('Move-Item', '-LiteralPath', $p, '-Destination', $dest))
        if (-not $live) { return $null }
        New-FleetPrivateDir $d
        Move-Item -LiteralPath $p -Destination $dest -ErrorAction Stop
        Add-FleetChange $r "moved $p aside"
        return @{ kind = 'startup'; path = $p; file = $m; moved_to = $dest }
      }
      $key = Get-FleetAutorunKey $loc $user
      $item = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue
      if (-not $item -or @($item.GetValueNames()) -notcontains $name) {
        if (Find-FleetEvidence $sd 'disable_autorun_entry' { param($e) $e.PSObject.Properties['key'] -and $e.key -eq $key -and $e.name -eq $name }) { Add-FleetAlready $r "$name is already removed from $key"; return $null }
        Stop-FleetRefused "no value $name under $key"
      }
      $kind = [string]$item.GetValueKind($name)
      $val = $item.GetValue($name, $null, 'DoNotExpandEnvironmentNames')
      $r.prior = [ordered]@{ key = $key; name = $name; kind = $kind; value = $val }
      $r.commands = @(@('export', $key, $name), @('Remove-ItemProperty', '-LiteralPath', $key, '-Name', $name))
      if (-not $live) { return $null }
      New-FleetPrivateDir $d
      # A .reg export of the whole key, beside the record
      $native = $key -replace '^HKLM:\\', 'HKEY_LOCAL_MACHINE\' -replace '^Registry::', ''
      & reg.exe export $native (Join-Path $d 'autorun.reg') /y | Out-Null
      Remove-ItemProperty -LiteralPath $key -Name $name -ErrorAction Stop
      if (@((Get-Item -LiteralPath $key).GetValueNames()) -contains $name) { Add-FleetFailed $r "$name is still under $key" } else { Add-FleetChange $r "removed $name from $key (exported first)" }
      return @{ kind = 'registry'; key = $key; name = $name; value_kind = $kind; value = $val }
    }
    'restore_autorun_entry' {
      if ($rec.kind -eq 'startup') {
        if (-not (Test-Path -LiteralPath $rec.moved_to)) { if (Test-Path -LiteralPath $rec.path) { Add-FleetAlready $r "$($rec.path) is already back"; return $null }; Stop-FleetRefused "the moved item $($rec.moved_to) is missing" }
        if (Test-Path -LiteralPath $rec.path) { Stop-FleetRefused "$($rec.path) exists now; nothing is overwritten" }
        if (-not $live) { return $null }
        Move-Item -LiteralPath $rec.moved_to -Destination $rec.path -ErrorAction Stop
        Add-FleetChange $r "restored $($rec.path)"
        return $null
      }
      $item = Get-Item -LiteralPath $rec.key -ErrorAction SilentlyContinue
      if ($item -and @($item.GetValueNames()) -contains $rec.name) { Add-FleetAlready $r "$($rec.name) is already under $($rec.key)"; return $null }
      $r.commands = @(,@('New-ItemProperty', '-LiteralPath', $rec.key, '-Name', $rec.name, '-PropertyType', $rec.value_kind, '-Value', [string]$rec.value))
      if (-not $live) { return $null }
      New-ItemProperty -LiteralPath $rec.key -Name $rec.name -PropertyType $rec.value_kind -Value $rec.value -ErrorAction Stop | Out-Null
      Add-FleetChange $r "restored $($rec.name) under $($rec.key)"
      return $null
    }
    'restore_security_agent' {
      $n = [string](& $arg 'name')
      if (-not (Test-FleetIn $prot.Agents $n)) { Stop-FleetRefused "$n is not in this node's SECURITY_AGENTS list" }
      if ($n -eq 'defender-realtime') {
        $off = [bool](Get-MpPreference).DisableRealtimeMonitoring
        $r.prior = @{ realtime_disabled = $off }
        $r.commands = @(,@('Set-MpPreference', '-DisableRealtimeMonitoring', '$false'))
        if (-not $off) { Add-FleetAlready $r 'Defender real-time protection is on'; return $null }
        if (-not $live) { return $null }
        Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
        if ([bool](Get-MpPreference).DisableRealtimeMonitoring) { Add-FleetFailed $r 'real-time protection is still off (tamper protection or policy?)' } else { Add-FleetChange $r 'Defender real-time protection turned on' }
        return @{ prior = $r.prior }
      }
      $st = Get-FleetSvcState $n
      if (-not $st) { Stop-FleetRefused "no service $n" }
      $r.prior = $st
      if ($st.start_mode -eq 'Auto' -and $st.state -eq 'Running') { Add-FleetAlready $r "$n is automatic and running"; return $null }
      if (-not $live) { return $null }
      if ($st.start_mode -ne 'Auto') { Set-Service -Name $n -StartupType Automatic -ErrorAction Stop }
      if ($st.state -ne 'Running') { Start-Service -Name $n -ErrorAction Stop }
      $after = Get-FleetSvcState $n
      if ($after.state -eq 'Running') { Add-FleetChange $r "$n is $($after.start_mode) and running" } else { Add-FleetFailed $r "$n is $($after.state)" }
      return @{ prior = $st }
    }
    'restore_audit_policy' {
      $base = Join-Path (Join-Path $sd 'baseline') 'audit.csv'
      if (-not (Test-Path -LiteralPath $base)) { Stop-FleetRefused 'no audit baseline was captured at install (re-run the node installer)' }
      $d = Get-FleetEvidenceDir $sd $id
      $saved = Join-Path $d 'audit.before.csv'
      $r.commands = @(@('auditpol.exe', '/backup', "/file:$saved"), @('auditpol.exe', '/restore', "/file:$base"))
      $tmp = Join-Path $sd 'audit.now.csv'
      & auditpol.exe /backup "/file:$tmp" | Out-Null
      $same = (Test-Path -LiteralPath $tmp) -and ((Get-FleetAuditRows $tmp) -eq (Get-FleetAuditRows $base))
      Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue
      if ($same) { Add-FleetAlready $r 'the audit policy already matches the baseline'; return $null }
      if (-not $live) { return $null }
      New-FleetPrivateDir $d
      & auditpol.exe /backup "/file:$saved" | Out-Null
      if ($LASTEXITCODE -ne 0) { Add-FleetFailed $r "auditpol /backup exited $LASTEXITCODE"; return $null }
      & auditpol.exe /restore "/file:$base" | Out-Null
      if ($LASTEXITCODE -eq 0) { Add-FleetChange $r 'audit policy re-applied from the baseline' } else { Add-FleetFailed $r "auditpol /restore exited $LASTEXITCODE" }
      return @{ saved = $saved }
    }
    'revert_audit_policy' {
      if (-not (Test-Path -LiteralPath $rec.saved)) { Stop-FleetRefused "the saved audit policy $($rec.saved) is missing" }
      $r.commands = @(,@('auditpol.exe', '/restore', "/file:$($rec.saved)"))
      if (-not $live) { return $null }
      & auditpol.exe /restore "/file:$($rec.saved)" | Out-Null
      if ($LASTEXITCODE -eq 0) { Add-FleetChange $r 'audit policy put back as it was before restore_audit_policy' } else { Add-FleetFailed $r "auditpol /restore exited $LASTEXITCODE" }
      return $null
    }
    'block_domain' {
      $dom = ([string](& $arg 'domain')).ToLowerInvariant()
      foreach ($n in @(Get-FleetProtectedNames ([string](& $arg 'protect')) $Ctx)) {
        if ($n -eq $dom -or $n.EndsWith(".$dom")) { Stop-FleetRefused "$dom covers $n, which must stay reachable" }
      }
      $hosts = Get-FleetHostsFile
      $present = [bool](@(([System.IO.File]::ReadAllText($hosts) -split "`r?`n") | Where-Object { $_ -match "^\S+\s+$([regex]::Escape($dom))\s+# agentic-fleet:" }).Count)
      $r.prior = @{ blocked = $present; hosts = (Get-FleetFileMeta $hosts) }
      if ($present) { Add-FleetAlready $r "$dom is already blocked in $hosts"; return $null }
      if (-not $live) { return $null }
      $before = Get-FleetFileMeta $hosts
      [void](Edit-FleetTextFile $sd $id $hosts 'hosts.before' {
        param($lines)
        while ($lines.Count -and ($lines[$lines.Count - 1]).Trim() -eq '') { $lines.RemoveAt($lines.Count - 1) }
        $end = $lines.IndexOf($script:HostsEnd)
        if ($end -lt 0) { [void]$lines.Add($script:HostsBegin); [void]$lines.Add($script:HostsEnd); $end = $lines.Count - 1 }
        $lines.Insert($end, ":: $dom # agentic-fleet:$id"); $lines.Insert($end, "0.0.0.0 $dom # agentic-fleet:$id")
        [void]$lines.Add('')
        return $true
      } $r)
      Clear-DnsClientCache -ErrorAction SilentlyContinue
      return @{ domain = $dom; hosts = $before }
    }
    'unblock_domain' {
      $tag = "# agentic-fleet:$(& $arg 'evidence_id')"
      $hosts = Get-FleetHostsFile
      $n = @(([System.IO.File]::ReadAllText($hosts) -split "`r?`n") | Where-Object { $_.EndsWith($tag) }).Count
      if (-not $n) { Add-FleetAlready $r 'the domain is not blocked'; return $null }
      if (-not $live) { return $null }
      [void](Edit-FleetTextFile $sd $id $hosts 'hosts.before-unblock' {
        param($lines)
        for ($j = $lines.Count - 1; $j -ge 0; $j--) { if (([string]$lines[$j]).EndsWith($tag)) { $lines.RemoveAt($j) } }
        $b = $lines.IndexOf($script:HostsBegin)
        if ($b -ge 0 -and $b + 1 -lt $lines.Count -and $lines[$b + 1] -eq $script:HostsEnd) { $lines.RemoveAt($b); $lines.RemoveAt($b) }
        return $true
      } $r)
      Clear-DnsClientCache -ErrorAction SilentlyContinue
      return $null
    }
  }
  throw "no Windows implementation for $op"
}

function Get-FleetHostsFile { return (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts') }

function Get-FleetAuditRows([string]$csv) {
  # Subcategory GUID and setting value, sorted, for comparison
  return ((@(Import-Csv -LiteralPath $csv) | ForEach-Object { "$($_.'Subcategory GUID')=$($_.'Setting Value')" } | Sort-Object) -join ';')
}

function Find-FleetEvidence([string]$StateDir, [string]$Op, [scriptblock]$Match) {
  $root = Join-Path $StateDir 'evidence'
  foreach ($d in @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue)) {
    $e = Read-FleetEvidence $StateDir $d.Name
    if ($e -and $e.op -eq $Op -and -not ($e.PSObject.Properties['undone_at'] -and $e.undone_at) -and (& $Match $e)) { return $e }
  }
  return $null
}

# OpenSSH authorized_keys line -> SHA256:<base64 without padding>, or $null
function Get-FleetKeyFingerprint([string]$line) {
  $t = $line.Trim()
  if (-not $t -or $t.StartsWith('#')) { return $null }
  if ($t -notmatch '(?:^|\s)((?:ssh|ecdsa|sk)-[A-Za-z0-9@.-]+)\s+([A-Za-z0-9+/]+={0,3})(?:\s|$)') { return $null }
  try { $blob = [Convert]::FromBase64String($Matches[2]) } catch { return $null }
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try { return 'SHA256:' + ([Convert]::ToBase64String($sha.ComputeHash($blob))).TrimEnd('=') } finally { $sha.Dispose() }
}

# ------------------------------------------------------------------ entry point

$script:WinOps = @('block_ip', 'unblock_ip', 'kill_process', 'disable_service', 'enable_service', 'quarantine_file', 'restore_file',
  'disable_local_account', 'enable_local_account', 'end_user_sessions', 'remove_group_member', 'add_group_member',
  'require_password_change', 'cancel_password_change', 'revoke_ssh_key', 'restore_ssh_key', 'disable_scheduled_task',
  'enable_scheduled_task', 'disable_autorun_entry', 'restore_autorun_entry', 'restore_security_agent', 'restore_audit_policy',
  'revert_audit_policy', 'block_domain', 'unblock_domain')

function Get-FleetSupportedActions($Policy) {
  # Allowed ops this node runs, for status.json (the assistant offers only these)
  $out = @()
  foreach ($p in @($Policy.ops.PSObject.Properties)) {
    if (([string]$p.Value.verdict).ToLowerInvariant() -ne 'allow') { continue }
    if ($p.Name -eq 'contain_host' -or $p.Name -eq 'release_host' -or $script:WinOps -contains $p.Name) { $out += $p.Name }
  }
  return ,$out
}

function Invoke-FleetAction($intent, [hashtable]$Ctx) {
  # Returns @{ outcome; message }. outcome: executed | no-change | dry-run |
  # dry-run(no-map) | refused | exec-error | partial.
  $op = [string]$intent.op
  $a = if ($intent.PSObject.Properties['args']) { $intent.args } else { $null }
  $r = New-FleetReport
  if ($script:WinOps -notcontains $op) { return @{ outcome = 'dry-run(no-map)'; message = "DRY-RUN ${op}: not available on Windows" } }
  if (-not $Ctx.StateDir) { return @{ outcome = 'dry-run(no-map)'; message = "DRY-RUN ${op}: the executor has no state directory" } }
  $Ctx.Id = [string]$intent.task_id
  $live = [bool]$Ctx.Live
  $r.commands = @(Get-FleetCommandFor $op $a)
  $rec = $null
  if ($a -and $a.PSObject.Properties['evidence_id']) {
    $eid = [string]$a.evidence_id
    $rec = Read-FleetEvidence $Ctx.StateDir $eid
    if (-not $rec) { return @{ outcome = 'refused'; message = "REFUSED ${op}: no evidence record $eid on this node" } }
    $fwd = $Ctx.Policy.ops.PSObject.Properties[[string]$rec.op]
    if (-not $fwd -or [string]$fwd.Value.undo -ne $op) { return @{ outcome = 'refused'; message = "REFUSED ${op}: evidence $eid records $($rec.op), which $op does not undo" } }
    if ($rec.PSObject.Properties['undone_at'] -and $rec.undone_at) {
      Add-FleetAlready $r "already undone at $($rec.undone_at) by $($rec.undone_by)"
      return @{ outcome = 'no-change'; message = (Format-FleetSummary $op $r $live $null) }
    }
  }
  try {
    $record = Invoke-FleetOp $op $a $Ctx $r $rec
    if ($live -and $record) {
      $full = [ordered]@{ op = $op; args = $a; task_id = $Ctx.Id; at = [DateTime]::UtcNow.ToString('o')
                          undo = $Ctx.Policy.ops.$op.undo; report = @{ changed = @($r.changed); already = @($r.already); failed = @($r.failed); prior = $r.prior } }
      foreach ($k in $record.Keys) { $full[$k] = $record[$k] }
      Save-FleetEvidence $Ctx.StateDir $Ctx.Id $full
    }
    if ($live -and $rec -and $r.changed.Count -and -not $r.failed.Count) {
      $rec | Add-Member -NotePropertyName undone_at -NotePropertyValue ([DateTime]::UtcNow.ToString('o')) -Force
      $rec | Add-Member -NotePropertyName undone_by -NotePropertyValue $Ctx.Id -Force
      [System.IO.File]::WriteAllText((Join-Path (Get-FleetEvidenceDir $Ctx.StateDir ([string]$a.evidence_id)) 'record.json'), (ConvertTo-Json -InputObject $rec -Depth 12))
    }
    $outcome = if (-not $live) { 'dry-run' } elseif ($r.failed.Count) { if ($r.changed.Count) { 'partial' } else { 'exec-error' } } elseif ($r.changed.Count) { 'executed' } else { 'no-change' }
    $ev = if ($live -and $record) { $Ctx.Id } else { $null }
    return @{ outcome = $outcome; message = (Format-FleetSummary $op $r $live $ev) }
  } catch {
    $m = $_.Exception.Message
    if ($m.StartsWith('FLEET-REFUSED: ')) { return @{ outcome = 'refused'; message = "REFUSED ${op}: $($m.Substring(15))" } }
    return @{ outcome = 'exec-error'; message = "execution error in ${op}: $m" }
  }
}

function Format-FleetSummary([string]$op, $r, [bool]$live, $evidence) {
  $parts = @("$(if (-not $live) { 'DRY-RUN ' })$op")
  if ($r.changed.Count) { $parts += "changed: $(@($r.changed) -join '; ')" }
  if ($r.already.Count) { $parts += "already in place: $(@($r.already) -join '; ')" }
  if ($r.failed.Count) { $parts += "failed: $(@($r.failed) -join '; ')" }
  if (-not $live -and @($r.commands).Count) { $parts += "would run: $(Format-FleetCommands $r.commands)" }
  if ($null -ne $r.prior) { $p = ConvertTo-Json -InputObject $r.prior -Depth 6 -Compress; if ($p.Length -gt 1500) { $p = $p.Substring(0, 1500) }; $parts += "prior state: $p" }
  if ($evidence) { $parts += "evidence $evidence (its undo names this id)" }
  return ($parts -join '. ')
}

Export-ModuleMember -Function Invoke-FleetAction, Get-FleetCommandFor, Get-FleetSupportedActions, Get-FleetKeyFingerprint, Test-FleetInNet,
  Get-FleetProtected, Get-FleetProtectedAddresses, Read-FleetEvidence
