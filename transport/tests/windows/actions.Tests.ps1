# Pester 5 tests for the Windows remediation catalogue (transport/windows).
# Run on a Windows host (as Administrator is not needed: system cmdlets are
# mocked; files live under $TestDrive):
#   Install-Module Pester -MinimumVersion 5.3 -Scope CurrentUser -Force
#   Invoke-Pester transport/tests/windows -Output Detailed
# ASCII only.

BeforeAll {
  $win = Join-Path $PSScriptRoot '..\..\windows'
  Import-Module (Join-Path $win 'exec-core.psm1') -Force
  Import-Module (Join-Path $win 'actions.psm1') -Force
  $script:Policy = Get-Content -Raw (Join-Path $PSScriptRoot '..\..\node\policy.json') | ConvertFrom-Json
  $script:Seq = 0
  function New-Intent([string]$Op, [hashtable]$ArgsIn) {
    $script:Seq++
    return [pscustomobject]@{ op = $Op; task_id = ('rem-20261214T120000Z-{0:d8}' -f $script:Seq); nonce = '1234567890'; args = [pscustomobject]$ArgsIn }
  }
  function New-Ctx([bool]$Live = $true) {
    $sd = Join-Path $TestDrive ('exec-' + [guid]::NewGuid().ToString('n'))
    New-Item -ItemType Directory -Path $sd | Out-Null
    return @{ Policy = $script:Policy; Live = $Live; StateDir = $sd; Resolvers = @('10.0.0.53'); Lookup = { param($h) if ($h -eq 'elastic.example.org') { @('10.0.0.3') } else { @() } }
              NodeConfig = [pscustomobject]@{ poll_url = 'https://10.0.0.2:8773/poll'; report_url = 'https://10.0.0.2:8770/mcp'; LLM_BACKEND = 'litellm'; LLM_URL = 'https://203.0.113.7'
                                              PROTECTED_ACCOUNTS = 'svc-backup'; PROTECTED_SERVICES = 'WinRM'; SECURITY_AGENTS = 'WinDefend,Sysmon64' } }
  }
  function Invoke-Op([string]$Op, [hashtable]$ArgsIn, $Ctx) {
    $i = New-Intent $Op $ArgsIn
    $v = Get-FleetVerdict $i $script:Policy
    if ($v.verdict -ne 'ALLOW') { return @{ outcome = 'invalid'; message = $v.reason; id = $i.task_id } }
    $r = Invoke-FleetAction $i $Ctx
    $r.id = $i.task_id
    return $r
  }
}

Describe 'policy version 3 on Windows' {
  It 'has version 3, an undo field on every op, and a Windows command for every win32 op' {
    $script:Policy.version | Should -Be 3
    foreach ($p in $script:Policy.ops.PSObject.Properties) {
      $p.Value.PSObject.Properties['undo'] | Should -Not -BeNullOrEmpty
      $onWin = @($p.Value.platforms) -contains 'win32'
      if ($p.Name -in @('contain_host', 'release_host')) { continue }
      ($null -ne (Get-FleetCommandFor $p.Name ([pscustomobject]@{}))) | Should -Be $onWin -Because $p.Name
      ((Get-FleetSupportedActions $script:Policy) -contains $p.Name) | Should -Be $onWin -Because $p.Name
    }
  }
  It 'keeps macOS-only actions as dry-run(no-map)' {
    (Invoke-FleetAction (New-Intent 'disable_launch_item' @{ label = 'com.evil.agent' }) (New-Ctx)).outcome | Should -Be 'dry-run(no-map)'
  }
}

Describe 'argument validation mirrors intent.js' {
  It 'refuses injection shapes for every typed argument' {
    $bad = @('a;b', '$(id)', '`id`', 'a b"', "a'b", '../x', "a`nb", "a`rb", ([string][char]0x0430 + 'dmin'), '-rf', '', ('x' * 300))
    $good = @{ username = 'alice'; token = 'evil.service'; domain = 'evil.example'; label = 'com.evil.agent'; ipnet = '203.0.113.9'
               timestamp = '2026-12-14T11:50:00Z'; fingerprint = ('SHA256:' + ('A' * 43)); sha256 = ('a' * 64); evidence = 'rem-20261214T1-abcdef12' }
    foreach ($t in $good.Keys) {
      Test-ArgType $t $good[$t] | Should -BeTrue -Because $t
      foreach ($b in $bad) { Test-ArgType $t $b | Should -BeFalse -Because "$t / $b" }
    }
    foreach ($p in @("/tmp/x`nrm", '/etc/../etc/shadow', '/a/./b', 'C:\Windows\..\x', 'C:\a\b?.exe', '/a//b', 'relative\x')) { Test-ArgType 'filepath' $p | Should -BeFalse -Because $p }
    foreach ($ip in @('10.0.0.0/0', '::/0', '1.2.3.4/33', '1.2.3', 'fe80::1%eth0')) { Test-ArgType 'ipnet' $ip | Should -BeFalse -Because $ip }
    foreach ($ip in @('2001:db8::7', '203.0.113.0/24', '2001:db8::/48')) { Test-ArgType 'ipnet' $ip | Should -BeTrue -Because $ip }
    Test-ArgType 'taskname' '\Microsoft\Windows\Evil' | Should -BeTrue
    Test-ArgType 'taskname' '\..\Evil' | Should -BeFalse
    Test-ArgType 'bool?' $true | Should -BeTrue
    Test-ArgType 'bool' 'yes' | Should -BeFalse
  }
  It 'fails closed on unknown ops, missing or extra arguments, and accepts optional ones' {
    $ok = { param($op, $a) (Test-FleetIntent ([pscustomobject]@{ op = $op; task_id = 'rem-1'; nonce = '12345678'; args = [pscustomobject]$a }) $script:Policy).ok }
    & $ok 'rm_rf' @{} | Should -BeFalse
    & $ok 'kill_process' @{ pid = 4242 } | Should -BeFalse
    & $ok 'kill_process' @{ pid = 4242; start_time = '2026-12-14T11:50:00Z' } | Should -BeTrue
    & $ok 'kill_process' @{ pid = 4242; start_time = '2026-12-14T11:50:00Z'; tree = $true } | Should -BeTrue
    & $ok 'block_ip' @{ ip = '1.2.3.4'; direction = 'both'; shell = 'x' } | Should -BeFalse
  }
  It 'refuses a version 3 request on a version 2 policy' {
    $v2 = '{"version":2,"ops":{"kill_process":{"verdict":"allow","args":{"pid":"int"}},"block_ip":{"verdict":"allow","args":{"ip":"ipv4","direction":"enum:inbound,outbound,both"}}}}' | ConvertFrom-Json
    (Get-FleetVerdict (New-Intent 'disable_local_account' @{ user = 'alice' }) $v2).verdict | Should -Be 'DENY'
    (Get-FleetVerdict (New-Intent 'kill_process' @{ pid = 4242; start_time = '2026-12-14T11:50:00Z' }) $v2).verdict | Should -Be 'DENY'
  }
}

Describe 'commands' {
  It 'passes values as parameters' {
    $c = Get-FleetCommandFor 'block_ip' ([pscustomobject]@{ ip = '203.0.113.9'; direction = 'both' })
    $c.Count | Should -Be 2
    $c[0] | Should -Be @('New-NetFirewallRule', '-Group', 'agentic-fleet-block', '-Direction', 'Inbound', '-RemoteAddress', '203.0.113.9', '-Action', 'Block', '-Profile', 'Any')
    (Get-FleetCommandFor 'kill_process' ([pscustomobject]@{ pid = 4242 }))[0] | Should -Be @('Stop-Process', '-Id', '4242', '-Force')
  }
  It 'computes the same key fingerprint as actions.js' {
    Get-FleetKeyFingerprint 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBH3s2hKG8Ue2k2E2mI1m0nA2P0Lw2gQp3bJ8wXy0l7V alice@laptop' | Should -Be 'SHA256:fFO1tmQu5lv0LPv0GSx1k8166YiqZBvQ+/UrTT7Ms1w'
  }
  It 'matches CIDR ranges' {
    Test-FleetInNet '10.0.0.2' '10.0.0.0/24' | Should -BeTrue
    Test-FleetInNet '10.0.1.2' '10.0.0.0/24' | Should -BeFalse
    Test-FleetInNet '2001:db8::7' '2001:db8::/48' | Should -BeTrue
  }
}

Describe 'block_ip and unblock_ip' {
  BeforeEach {
    $script:Rules = @{}
    Mock -ModuleName actions Read-FleetContainState { [pscustomobject]@{ contained = $false } }
    Mock -ModuleName actions Get-NetFirewallRule { param($Group, $Name) if ($Name) { if ($script:Rules.ContainsKey($Name)) { [pscustomobject]@{ Name = $Name } } } else { $script:Rules.Values } }
    Mock -ModuleName actions Get-NetFirewallAddressFilter { [pscustomobject]@{ RemoteAddress = $script:Rules[$input.Name].RemoteAddress } }
    Mock -ModuleName actions New-NetFirewallRule { param($Name, $Direction, $RemoteAddress) $script:Rules[$Name] = [pscustomobject]@{ Name = $Name; Direction = $Direction; RemoteAddress = $RemoteAddress } }
    Mock -ModuleName actions Remove-NetFirewallRule { param($Name) $script:Rules.Remove($Name) }
  }
  It 'refuses the orchestrator, the model endpoint, DNS and the containment allowlist' {
    $ctx = New-Ctx
    foreach ($ip in @('10.0.0.2', '10.0.0.0/24', '203.0.113.7', '10.0.0.53')) { (Invoke-Op 'block_ip' @{ ip = $ip; direction = 'both' } $ctx).outcome | Should -Be 'refused' -Because $ip }
    (Invoke-Op 'block_ip' @{ ip = '10.0.0.3'; direction = 'both'; protect = 'elastic.example.org:9200' } $ctx).outcome | Should -Be 'refused'
    Should -Invoke -ModuleName actions New-NetFirewallRule -Times 0
  }
  It 'dry-runs, blocks, is idempotent, and undoes' {
    $ctx = New-Ctx $false
    (Invoke-Op 'block_ip' @{ ip = '198.51.100.0/24'; direction = 'both' } $ctx).outcome | Should -Be 'dry-run'
    $script:Rules.Count | Should -Be 0
    $ctx.Live = $true
    $r = Invoke-Op 'block_ip' @{ ip = '198.51.100.0/24'; direction = 'both' } $ctx
    $r.outcome | Should -Be 'executed' -Because $r.message
    $script:Rules.Count | Should -Be 2
    (Invoke-Op 'block_ip' @{ ip = '198.51.100.0/24'; direction = 'both' } $ctx).outcome | Should -Be 'no-change'
    (Invoke-Op 'unblock_ip' @{ evidence_id = $r.id } $ctx).outcome | Should -Be 'executed'
    $script:Rules.Count | Should -Be 0
    (Invoke-Op 'unblock_ip' @{ evidence_id = $r.id } $ctx).outcome | Should -Be 'no-change'
  }
}

Describe 'kill_process' {
  BeforeEach {
    $script:Procs = @{ 4242 = [pscustomobject]@{ ProcessId = 4242; ParentProcessId = 1000; Name = 'miner.exe'; ExecutablePath = 'C:\Users\Public\miner.exe'; CommandLine = 'miner.exe'; CreationDate = [DateTime]'2026-12-14T11:50:00Z' }
                       4243 = [pscustomobject]@{ ProcessId = 4243; ParentProcessId = 4242; Name = 'worker.exe'; ExecutablePath = 'C:\Users\Public\worker.exe'; CommandLine = 'worker.exe'; CreationDate = [DateTime]'2026-12-14T11:51:00Z' }
                       900 = [pscustomobject]@{ ProcessId = 900; ParentProcessId = 4; Name = 'elastic-agent.exe'; ExecutablePath = 'C:\Program Files\Elastic\Agent\elastic-agent.exe'; CommandLine = 'elastic-agent.exe'; CreationDate = [DateTime]'2026-12-14T08:00:00Z' } }
    Mock -ModuleName actions Get-CimInstance {
      param($ClassName, $Filter)
      if ($ClassName -eq 'Win32_Service') { return $null }
      if ($Filter -match 'ParentProcessId = (\d+)') { $pp = [int]$Matches[1]; return @($script:Procs.Values | Where-Object { $_.ParentProcessId -eq $pp }) }
      if ($Filter -match 'ProcessId = (\d+)') { return $script:Procs[[int]$Matches[1]] }
    }
    Mock -ModuleName actions Stop-Process { param($Id) $script:Procs.Remove([int]$Id) }
    Mock -ModuleName actions Start-Sleep { }
  }
  It 'refuses a reused process ID' {
    $r = Invoke-Op 'kill_process' @{ pid = 4242; start_time = '2026-12-14T09:00:00Z' } (New-Ctx)
    $r.outcome | Should -Be 'refused'
    $r.message | Should -Match 'reused'
    Should -Invoke -ModuleName actions Stop-Process -Times 0
  }
  It 'refuses the Elastic Agent' {
    (Invoke-Op 'kill_process' @{ pid = 900; start_time = '2026-12-14T08:00:00Z' } (New-Ctx)).outcome | Should -Be 'refused'
  }
  It 'kills the tree, children first, and is a no-change once gone' {
    $ctx = New-Ctx
    $d = Invoke-Op 'kill_process' @{ pid = 4242; start_time = '2026-12-14T11:50:00Z'; tree = $true } (New-Ctx $false)
    $d.outcome | Should -Be 'dry-run'
    $d.message | Should -Match 'Stop-Process -Id 4243 -Force && Stop-Process -Id 4242 -Force'
    (Invoke-Op 'kill_process' @{ pid = 4242; start_time = '2026-12-14T11:50:00Z'; tree = $true } $ctx).outcome | Should -Be 'executed'
    $script:Procs.ContainsKey(4242) | Should -BeFalse
    $script:Procs.ContainsKey(4243) | Should -BeFalse
    (Invoke-Op 'kill_process' @{ pid = 4242; start_time = '2026-12-14T11:50:00Z' } $ctx).outcome | Should -Be 'no-change'
  }
}

Describe 'accounts' {
  BeforeEach {
    $script:Users = @{ alice = [pscustomobject]@{ Name = 'alice'; SID = 'S-1-5-21-1-2-3-1001'; Enabled = $true }
                       bob = [pscustomobject]@{ Name = 'bob'; SID = 'S-1-5-21-1-2-3-1002'; Enabled = $true }
                       'svc-backup' = [pscustomobject]@{ Name = 'svc-backup'; SID = 'S-1-5-21-1-2-3-1003'; Enabled = $true }
                       Admin2 = [pscustomobject]@{ Name = 'Admin2'; SID = 'S-1-5-21-1-2-3-500'; Enabled = $true } }
    $script:Admins = @('alice', 'bob')
    Mock -ModuleName actions Get-LocalUser { param($Name) $script:Users[$Name] }
    Mock -ModuleName actions Get-LocalGroupMember { @($script:Admins | ForEach-Object { [pscustomobject]@{ Name = "HOST\$_"; SID = $script:Users[$_].SID; PrincipalSource = 'Local'; ObjectClass = 'User' } }) }
    Mock -ModuleName actions Disable-LocalUser { param($Name) $script:Users[$Name].Enabled = $false }
    Mock -ModuleName actions Enable-LocalUser { param($Name) $script:Users[$Name].Enabled = $true }
    Mock -ModuleName actions Remove-LocalGroupMember { param($SID, $Member) $script:Admins = @($script:Admins | Where-Object { $script:Users[$_].SID -ne [string]$Member }) }
    Mock -ModuleName actions Add-LocalGroupMember { param($SID, $Member) $script:Admins += @($script:Users.Values | Where-Object { $_.SID -eq [string]$Member })[0].Name }
  }
  It 'refuses built-in, configured and last-admin accounts' {
    $ctx = New-Ctx
    (Invoke-Op 'disable_local_account' @{ user = 'Administrator' } $ctx).outcome | Should -Be 'refused'
    (Invoke-Op 'disable_local_account' @{ user = 'Admin2' } $ctx).message | Should -Match 'built-in'
    (Invoke-Op 'disable_local_account' @{ user = 'svc-backup' } $ctx).outcome | Should -Be 'refused'
    (Invoke-Op 'disable_local_account' @{ user = 'bob' } $ctx).outcome | Should -Be 'executed'
    $r = Invoke-Op 'disable_local_account' @{ user = 'alice' } $ctx
    $r.outcome | Should -Be 'refused'
    $r.message | Should -Match 'last enabled administrator'
  }
  It 'records, re-runs and undoes disable_local_account' {
    $ctx = New-Ctx
    $r = Invoke-Op 'disable_local_account' @{ user = 'bob' } $ctx
    (Read-FleetEvidence $ctx.StateDir $r.id).prior.enabled | Should -BeTrue
    (Invoke-Op 'disable_local_account' @{ user = 'bob' } $ctx).outcome | Should -Be 'no-change'
    (Invoke-Op 'enable_local_account' @{ evidence_id = $r.id } $ctx).outcome | Should -Be 'executed'
    $script:Users.bob.Enabled | Should -BeTrue
    (Invoke-Op 'enable_local_account' @{ evidence_id = $r.id } $ctx).outcome | Should -Be 'no-change'
    (Invoke-Op 'add_group_member' @{ evidence_id = $r.id } $ctx).outcome | Should -Be 'refused'
  }
  It 'removes and re-adds an Administrators member' {
    $ctx = New-Ctx
    (Invoke-Op 'remove_group_member' @{ user = 'bob'; group = 'sudo' } $ctx).outcome | Should -Be 'refused'
    $r = Invoke-Op 'remove_group_member' @{ user = 'bob'; group = 'Administrators' } $ctx
    $r.outcome | Should -Be 'executed'
    $script:Admins | Should -Not -Contain 'bob'
    (Invoke-Op 'remove_group_member' @{ user = 'alice'; group = 'Administrators' } $ctx).outcome | Should -Be 'refused'
    (Invoke-Op 'add_group_member' @{ evidence_id = $r.id } $ctx).outcome | Should -Be 'executed'
    $script:Admins | Should -Contain 'bob'
  }
}

Describe 'files' {
  BeforeEach {
    Mock -ModuleName actions Get-LocalUser { [pscustomobject]@{ Name = 'alice'; SID = 'S-1-5-21-1-2-3-1001'; Enabled = $true } }
    Mock -ModuleName actions Get-LocalGroupMember { @() }
    Mock -ModuleName actions Set-FleetNoExecAcl { }
    Mock -ModuleName actions New-FleetPrivateDir { param($Path) if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Force -Path $Path | Out-Null } }
  }
  It 'quarantines and restores a file with its hash; refuses Windows and fleet paths' {
    $ctx = New-Ctx
    (Invoke-Op 'quarantine_file' @{ path = 'C:\Windows\System32\cmd.exe' } $ctx).outcome | Should -Be 'refused'
    $f = Join-Path $TestDrive 'dropper.exe'; Set-Content -LiteralPath $f -Value 'MZ evil' -NoNewline
    $hash = (Get-FileHash $f).Hash.ToLowerInvariant()
    $r = Invoke-Op 'quarantine_file' @{ path = $f } $ctx
    $r.outcome | Should -Be 'executed' -Because $r.message
    Test-Path $f | Should -BeFalse
    (Read-FleetEvidence $ctx.StateDir $r.id).file.sha256 | Should -Be $hash
    (Invoke-Op 'quarantine_file' @{ path = $f } $ctx).outcome | Should -Be 'no-change'
    (Invoke-Op 'restore_file' @{ evidence_id = $r.id } $ctx).outcome | Should -Be 'executed'
    (Get-FileHash $f).Hash.ToLowerInvariant() | Should -Be $hash
  }
  It 'blocks and unblocks a domain in a marked hosts block; refuses protected names' {
    $hosts = Join-Path $TestDrive 'hosts'
    [IO.File]::WriteAllText($hosts, "127.0.0.1 localhost`r`n")
    Mock -ModuleName actions Get-FleetHostsFile { $hosts }
    Mock -ModuleName actions Clear-DnsClientCache { }
    $ctx = New-Ctx
    $ctx.NodeConfig.poll_url = 'https://orch.example.org:8773/poll'
    (Invoke-Op 'block_domain' @{ domain = 'example.org' } $ctx).outcome | Should -Be 'refused'
    $r = Invoke-Op 'block_domain' @{ domain = 'evil.example' } $ctx
    $r.outcome | Should -Be 'executed' -Because $r.message
    [IO.File]::ReadAllText($hosts) | Should -Match "0\.0\.0\.0 evil\.example # agentic-fleet:$($r.id)`r`n:: evil\.example"
    (Invoke-Op 'block_domain' @{ domain = 'evil.example' } $ctx).outcome | Should -Be 'no-change'
    (Invoke-Op 'unblock_domain' @{ evidence_id = $r.id } $ctx).outcome | Should -Be 'executed'
    [IO.File]::ReadAllText($hosts) | Should -Be "127.0.0.1 localhost`r`n"
  }
  It 'revokes and restores an SSH key by fingerprint' {
    $prof = Join-Path $TestDrive 'alice'; New-Item -ItemType Directory -Path (Join-Path $prof '.ssh') -Force | Out-Null
    $ak = Join-Path $prof '.ssh\authorized_keys'
    $orig = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBH3s2hKG8Ue2k2E2mI1m0nA2P0Lw2gQp3bJ8wXy0l7V alice@laptop`n"
    [IO.File]::WriteAllText($ak, $orig)
    Mock -ModuleName actions Get-CimInstance { [pscustomobject]@{ LocalPath = $prof } }
    $ctx = New-Ctx
    $r = Invoke-Op 'revoke_ssh_key' @{ user = 'alice'; fingerprint = 'SHA256:fFO1tmQu5lv0LPv0GSx1k8166YiqZBvQ+/UrTT7Ms1w' } $ctx
    $r.outcome | Should -Be 'executed' -Because $r.message
    [IO.File]::ReadAllText($ak) | Should -Match '^#agentic-fleet-revoked:rem-'
    (Invoke-Op 'revoke_ssh_key' @{ user = 'alice'; fingerprint = 'SHA256:fFO1tmQu5lv0LPv0GSx1k8166YiqZBvQ+/UrTT7Ms1w' } $ctx).outcome | Should -Be 'no-change'
    (Invoke-Op 'restore_ssh_key' @{ evidence_id = $r.id } $ctx).outcome | Should -Be 'executed'
    [IO.File]::ReadAllText($ak) | Should -Be $orig
  }
}

Describe 'services and agents' {
  BeforeEach {
    $script:Svc = @{ EvilSvc = @{ start_mode = 'Auto'; state = 'Running' }; WinDefend = @{ start_mode = 'Disabled'; state = 'Stopped' } }
    Mock -ModuleName actions Get-FleetSvcState { param($Name) if ($script:Svc.ContainsKey($Name)) { [ordered]@{ name = $Name; start_mode = $script:Svc[$Name].start_mode; delayed = $false; state = $script:Svc[$Name].state } } }
    Mock -ModuleName actions Set-Service { param($Name, $StartupType) $script:Svc[$Name].start_mode = $(if ($StartupType -eq 'Automatic') { 'Auto' } else { [string]$StartupType }) }
    Mock -ModuleName actions Stop-Service { param($Name) $script:Svc[$Name].state = 'Stopped' }
    Mock -ModuleName actions Start-Service { param($Name) $script:Svc[$Name].state = 'Running' }
  }
  It 'refuses protected services and re-enables to the recorded start type' {
    $ctx = New-Ctx
    foreach ($n in @('WinRM', 'ElasticEndpoint', 'WinDefend')) { (Invoke-Op 'disable_service' @{ name = $n } $ctx).outcome | Should -Be 'refused' -Because $n }
    $r = Invoke-Op 'disable_service' @{ name = 'EvilSvc' } $ctx
    $r.outcome | Should -Be 'executed'
    (Invoke-Op 'disable_service' @{ name = 'EvilSvc' } $ctx).outcome | Should -Be 'no-change'
    (Invoke-Op 'enable_service' @{ evidence_id = $r.id } $ctx).outcome | Should -Be 'executed'
    $script:Svc.EvilSvc.start_mode | Should -Be 'Auto'
    $script:Svc.EvilSvc.state | Should -Be 'Running'
  }
  It 'restores only listed security agents' {
    $ctx = New-Ctx
    (Invoke-Op 'restore_security_agent' @{ name = 'EvilSvc' } $ctx).outcome | Should -Be 'refused'
    (Invoke-Op 'restore_security_agent' @{ name = 'WinDefend' } $ctx).outcome | Should -Be 'executed'
    (Invoke-Op 'restore_security_agent' @{ name = 'WinDefend' } $ctx).outcome | Should -Be 'no-change'
  }
}

Describe 'live or dry-run is set on the orchestrator' {
  BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\..\windows\AgenticFleet.psm1') -Force
    $script:Key = [Text.Encoding]::ASCII.GetBytes(('ab' * 32))
    function New-Req($mode) {
      $script:Seq++
      $i = [pscustomobject]@{ op = 'disable_local_account'; task_id = ('rem-20261214T130000Z-{0:d8}' -f $script:Seq); nonce = '1234567890'; args = [pscustomobject]@{ user = 'bob' } }
      if ($mode) { $i | Add-Member -NotePropertyName mode -NotePropertyValue $mode }
      return [pscustomobject]@{ intent = $i; approval = (Get-FleetHmacHex -Key $script:Key -Text (Get-FleetIntentDigest $i)) }
    }
    function New-ExecCtx([bool]$follows) {
      $d = Join-Path $TestDrive ('x-' + [guid]::NewGuid().ToString('n')); New-Item -ItemType Directory -Path $d | Out-Null
      return @{ Policy = $script:Policy; Key = $script:Key; ConsumedDir = (Join-Path $d 'consumed'); LogFile = (Join-Path $d 'log.jsonl'); Live = $follows; StateDir = $d }
    }
  }
  BeforeEach {
    Mock -ModuleName exec-core Invoke-FleetAction { param($intent, $Ctx) @{ outcome = $(if ($Ctx.Live) { 'executed' } else { 'dry-run' }); message = 'test' } }
  }
  It 'runs live only when the host follows the orchestrator and the signed intent says live' {
    (Invoke-FleetExecRequest -Request (New-Req 'live') -Ctx (New-ExecCtx $true)).outcome | Should -Be 'executed'
    (Invoke-FleetExecRequest -Request (New-Req 'dry-run') -Ctx (New-ExecCtx $true)).outcome | Should -Be 'dry-run'
    (Invoke-FleetExecRequest -Request (New-Req $null) -Ctx (New-ExecCtx $true)).outcome | Should -Be 'dry-run'
    (Invoke-FleetExecRequest -Request (New-Req 'live') -Ctx (New-ExecCtx $false)).outcome | Should -Be 'dry-run'
  }
  It 'refuses a mode changed after signing, and an unknown mode' {
    $r = New-Req 'dry-run'; $r.intent.mode = 'live'
    (Invoke-FleetExecRequest -Request $r -Ctx (New-ExecCtx $true)).code | Should -Be 5
    (Invoke-FleetExecRequest -Request (New-Req 'yes') -Ctx (New-ExecCtx $true)).code | Should -Be 3
  }
}
