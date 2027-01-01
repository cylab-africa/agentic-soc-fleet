# AgenticFleet.psm1 - shared helpers for the Windows security node.
#
# Windows PowerShell 5.1 (built into Windows) runs every fleet component on a
# Windows node: no Node.js, no OpenSSL, no OpenClaw. This module holds what
# they share: settings, logging, TLS to the orchestrator (fleet CA checked per
# request, never added to the machine's trusted roots), the node's client
# certificate, JSON helpers and the canonical JSON digest that remediation
# approvals bind to. Report submission is in report-client.psm1.
#
# Compatible with Windows PowerShell 5.1 and PowerShell 7 (the tests run on 7).

Set-StrictMode -Version 2.0

$script:IsWin = [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT
$script:KeyContainer = 'agentic-fleet-node'

# ------------------------------------------------------------------ paths

function Get-FleetRoot {
  if ($env:AGENTIC_FLEET_DATA) { return $env:AGENTIC_FLEET_DATA }
  $pd = if ($env:ProgramData) { $env:ProgramData } else { 'C:\ProgramData' }
  return (Join-Path $pd 'agentic-fleet')
}

function Get-FleetPaths {
  $root = Get-FleetRoot
  [pscustomobject]@{
    Root     = $root
    Config   = Join-Path $root 'node.json'
    Tls      = Join-Path $root 'tls'
    Secrets  = Join-Path $root 'secrets'
    Spool    = Join-Path $root 'spool'
    Logs     = Join-Path $root 'logs'
    Exec     = Join-Path $root 'exec'
  }
}

# ------------------------------------------------------------------ settings

# Defaults for every setting in node.json. Values in the file override these.
$script:Defaults = [ordered]@{
  hostname              = ''            # SIEM host.name; empty = computer name
  registration_url      = ''            # https://<orch>:8772/register
  poll_url              = ''            # https://<orch>:8773/poll
  report_url            = ''            # https://<orch>:8770/mcp
  poll_interval         = 300           # seconds
  max_concurrent        = 1
  report_deadline_min   = 30            # no report by then -> escalation
  stale_notice_min      = 15
  LLM_BACKEND           = 'ollama'
  LLM_URL               = ''
  LLM_MODEL             = ''
  LLM_CA_CERT           = ''
  LLM_TIMEOUT           = 0             # 0 = 900 s for ollama, 300 s otherwise
  LLM_MAX_TOKENS        = 16000
  OLLAMA_NUM_CTX        = 32768
  LLM_PROMPT_CACHE      = 'auto'        # auto, on or off (model.psm1)
  NODE_MAX_STEPS        = 8
  NODE_MAX_TOOL_CALLS   = 24
  NODE_CALLS_PER_STEP   = 4
  NODE_TOOL_TIMEOUT     = 60            # seconds per collection tool call
  NODE_DEADLINE_MIN     = 25            # whole investigation
  NODE_RESULT_CHARS     = 12000         # per tool result
  NODE_RECENT_CHARS     = 40000         # recent results carried into a step
  NODE_MAX_ROWS         = 200
  NODE_FIRST_ROUND      = $true         # false: skip the fixed opening queries
  NODE_DEPLOYMENT_CONTEXT = $true       # false: leave this host's fleet software out of the prompt
  EXEC_MODE             = 'orchestrator' # or dry-run: pinned on this host (installer -ExecDryRun)
  EXEC_LIVE             = $false         # older nodes only (EXEC_MODE replaces it)
  REMEDIATION_ENABLED   = $true         # false: investigation-only, no executor (installer -NoRemediation)
  EXEC_PORT             = 8774
}

function Read-FleetConfig {
  param([string]$Path)
  if (-not $Path) { $Path = (Get-FleetPaths).Config }
  $cfg = [ordered]@{}
  foreach ($k in $script:Defaults.Keys) { $cfg[$k] = $script:Defaults[$k] }
  if (Test-Path -LiteralPath $Path) {
    $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    if ($raw.Trim()) {
      $obj = ConvertFrom-Json -InputObject $raw
      foreach ($p in $obj.PSObject.Properties) { $cfg[$p.Name] = $p.Value }
    }
  }
  if (-not $cfg.hostname) { $cfg.hostname = [System.Environment]::MachineName }
  return [pscustomobject]$cfg
}

function Get-FleetSecret {
  # Reads a secret file from the secrets directory (or an absolute path),
  # trimmed. Returns $null when the file does not exist.
  param([Parameter(Mandatory)][string]$Name)
  $p = if ([System.IO.Path]::IsPathRooted($Name)) { $Name } else { Join-Path (Get-FleetPaths).Secrets $Name }
  if (-not (Test-Path -LiteralPath $p)) { return $null }
  return ([System.IO.File]::ReadAllText($p)).Trim()
}

# ------------------------------------------------------------------ logging

function Write-FleetLog {
  param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Message,
        [ValidateSet('info','warn','error')][string]$Level = 'info')
  $line = '{0} {1} {2}' -f ([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')), $Level.ToUpper(), $Message
  if ($Level -eq 'error') { [Console]::Error.WriteLine($line) } else { [Console]::Out.WriteLine($line) }
  try {
    $dir = (Get-FleetPaths).Logs
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $file = Join-Path $dir "$Name.log"
    if ((Test-Path -LiteralPath $file) -and (Get-Item -LiteralPath $file).Length -gt 5MB) {
      Move-Item -LiteralPath $file -Destination "$file.1" -Force
    }
    [System.IO.File]::AppendAllText($file, $line + [Environment]::NewLine, $script:Utf8)
  } catch { }
}

# ------------------------------------------------------------------ JSON

function ConvertTo-FleetJson {
  param($InputObject, [switch]$Pretty)
  if ($Pretty) { return (ConvertTo-Json -InputObject $InputObject -Depth 32) }
  return (ConvertTo-Json -InputObject $InputObject -Depth 32 -Compress)
}

function ConvertFrom-FleetJson {
  # Windows PowerShell 5.1's ConvertFrom-Json refuses input over 2 MB
  # (JavaScriptSerializer.MaxJsonLength); larger replies are an error anyway.
  param([Parameter(Mandatory)][AllowEmptyString()][string]$Json)
  if (-not $Json.Trim()) { return $null }
  # PowerShell 7 turns ISO date strings into DateTime; keep them as text, as
  # Windows PowerShell 5.1 does.
  if ($script:JsonDateKind) { return (ConvertFrom-Json -InputObject $Json -DateKind String) }
  return (ConvertFrom-Json -InputObject $Json)
}
$script:JsonDateKind = (Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')

# UTF-8 without a byte order mark, for every file the node writes.
$script:Utf8 = New-Object System.Text.UTF8Encoding ($false)
function Get-FleetUtf8 { return $script:Utf8 }

function ConvertTo-FleetJsString {
  # A string exactly as JavaScript's JSON.stringify writes it, so a digest
  # computed here matches the orchestrator's (transport/node/intent.js).
  param([AllowNull()][string]$Value)
  $sb = New-Object System.Text.StringBuilder
  [void]$sb.Append('"')
  foreach ($ch in $Value.ToCharArray()) {
    $c = [int]$ch
    switch ($c) {
      0x22 { [void]$sb.Append('\"'); continue }
      0x5C { [void]$sb.Append('\\'); continue }
      0x08 { [void]$sb.Append('\b'); continue }
      0x0C { [void]$sb.Append('\f'); continue }
      0x0A { [void]$sb.Append('\n'); continue }
      0x0D { [void]$sb.Append('\r'); continue }
      0x09 { [void]$sb.Append('\t'); continue }
      default {
        if ($c -lt 0x20) { [void]$sb.Append(('\u{0:x4}' -f $c)) }
        else { [void]$sb.Append($ch) }
      }
    }
  }
  [void]$sb.Append('"')
  return $sb.ToString()
}

function Get-FleetCanonicalJson {
  # Deterministic serialization with keys sorted by UTF-16 code unit (the
  # order of JavaScript's Array.prototype.sort), matching intent.js canonical().
  param([AllowNull()]$Value)
  if ($null -eq $Value) { return 'null' }
  if ($Value -is [bool]) { if ($Value) { return 'true' } else { return 'false' } }
  if ($Value -is [string]) { return (ConvertTo-FleetJsString $Value) }
  if ($Value -is [int] -or $Value -is [long] -or $Value -is [int16] -or $Value -is [byte] -or
      $Value -is [uint32] -or $Value -is [uint64]) {
    return ([string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0}', $Value))
  }
  if ($Value -is [double] -or $Value -is [decimal] -or $Value -is [single]) {
    $d = [double]$Value
    if ([double]::IsNaN($d) -or [double]::IsInfinity($d)) { return 'null' }
    if ($d -eq [math]::Floor($d) -and [math]::Abs($d) -lt 1e15) {
      return ([string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0:0}', $d))
    }
    return $d.ToString('R', [Globalization.CultureInfo]::InvariantCulture)
  }
  # PSCustomObject is tested by type name: "-is [pscustomobject]" is true for
  # any object PowerShell has wrapped, arrays included.
  $map = $null
  if ($Value -is [System.Collections.IDictionary]) {
    $map = @{}
    foreach ($k in $Value.Keys) { $map[[string]$k] = $Value[$k] }
  } elseif ($Value.GetType().FullName -eq 'System.Management.Automation.PSCustomObject') {
    $map = @{}
    foreach ($p in $Value.PSObject.Properties) { $map[$p.Name] = $p.Value }
  }
  if ($null -ne $map) {
    $sorted = [string[]]@($map.Keys)
    [Array]::Sort($sorted, [StringComparer]::Ordinal)
    $parts = foreach ($k in $sorted) { (ConvertTo-FleetJsString $k) + ':' + (Get-FleetCanonicalJson $map[$k]) }
    return '{' + (@($parts) -join ',') + '}'
  }
  if ($Value -is [System.Collections.IEnumerable]) {
    $parts = foreach ($v in $Value) { Get-FleetCanonicalJson $v }
    return '[' + (@($parts) -join ',') + ']'
  }
  return (ConvertTo-FleetJsString ([string]$Value))
}

function Get-FleetSha256Hex {
  param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $h = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text))
    return (($h | ForEach-Object { $_.ToString('x2') }) -join '')
  } finally { $sha.Dispose() }
}

function Get-FleetHmacHex {
  param([Parameter(Mandatory)][byte[]]$Key, [Parameter(Mandatory)][string]$Text)
  $hm = New-Object System.Security.Cryptography.HMACSHA256 (, $Key)
  try {
    $h = $hm.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text))
    return (($h | ForEach-Object { $_.ToString('x2') }) -join '')
  } finally { $hm.Dispose() }
}

# ------------------------------------------------------------------ TLS

$script:TlsReady = $false
function Initialize-FleetTls {
  if ($script:TlsReady) { return }
  try {
    [System.Net.ServicePointManager]::SecurityProtocol =
      [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
  } catch { }
  if (-not ('AgenticFleet.TlsValidator' -as [type])) {
    # C# 5 syntax only: Windows PowerShell 5.1 compiles Add-Type with the
    # .NET Framework compiler. A compiled callback runs safely on any thread,
    # unlike a script block.
    Add-Type -TypeDefinition @'
using System;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
namespace AgenticFleet {
  public class TlsValidator {
    private readonly X509Certificate2 ca;
    private readonly byte[] caRaw;
    public string LastError;
    // Capture: accept any certificate and keep it in LastLeafRaw. Used only
    // for the enrollment hello, whose reply proves the server's identity.
    public bool Capture;
    public byte[] LastLeafRaw;
    // The CA is passed as an object: the byte[] constructor is obsolete
    // (an error) in the .NET that PowerShell 7 uses.
    public TlsValidator(X509Certificate2 caCert) {
      ca = caCert;
      caRaw = caCert == null ? null : caCert.RawData;
    }
    public RemoteCertificateValidationCallback Callback {
      get { return new RemoteCertificateValidationCallback(Validate); }
    }
    public static string Sha256Hex(byte[] data) {
      using (SHA256 s = SHA256.Create()) {
        byte[] h = s.ComputeHash(data);
        return BitConverter.ToString(h).Replace("-", "").ToLowerInvariant();
      }
    }
    public bool Validate(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors) {
      if (certificate == null) { LastError = "no server certificate"; return false; }
      X509Certificate2 leaf = certificate as X509Certificate2;
      if (leaf == null) leaf = new X509Certificate2(certificate);
      LastLeafRaw = leaf.RawData;
      if (Capture) return true;
      if (caRaw == null) {
        if (errors == SslPolicyErrors.None) return true;
        LastError = "server certificate not trusted: " + errors;
        return false;
      }
      if ((errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0) {
        LastError = "server certificate does not match the host name";
        return false;
      }
      LastError = IssuedByCa(leaf);
      return LastError == null;
    }
    // null when the certificate chains to the fleet CA; otherwise the reason.
    public string IssuedByCa(X509Certificate2 leaf) {
      X509Chain ch = new X509Chain();
      ch.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
      ch.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
      ch.ChainPolicy.ExtraStore.Add(ca);
      ch.Build(leaf);
      foreach (X509ChainStatus st in ch.ChainStatus) {
        if (st.Status != X509ChainStatusFlags.NoError && st.Status != X509ChainStatusFlags.UntrustedRoot) {
          return "server certificate chain: " + st.Status + " " + st.StatusInformation;
        }
      }
      if (ch.ChainElements.Count < 2) return "server certificate is not issued by the fleet CA";
      byte[] root = ch.ChainElements[ch.ChainElements.Count - 1].Certificate.RawData;
      if (root.Length != caRaw.Length) return "server certificate is not issued by the fleet CA";
      for (int i = 0; i < root.Length; i++) {
        if (root[i] != caRaw[i]) return "server certificate is not issued by the fleet CA";
      }
      return null;
    }
  }
}
'@
  }
  $script:TlsReady = $true
}

function Read-PemCertificate {
  # Returns the first certificate in a PEM (or DER) file as X509Certificate2.
  param([Parameter(Mandatory)][string]$Path)
  $text = [System.IO.File]::ReadAllText($Path)
  $m = [regex]::Match($text, '-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----', 'Singleline')
  if ($m.Success) {
    $der = [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', ''))
    return (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, $der))
  }
  return (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $Path)
}

function Get-FleetKeyCsp {
  # The node's RSA key in a machine key container. -Create makes a new
  # non-exportable 2048-bit key (the installer, once); otherwise the existing
  # one is opened and an error is thrown if there is none.
  param([switch]$Create)
  $p = New-Object System.Security.Cryptography.CspParameters
  $p.KeyContainerName = $script:KeyContainer
  $p.ProviderType = 24          # PROV_RSA_AES: SHA-256 signatures
  $p.Flags = [System.Security.Cryptography.CspProviderFlags]::UseMachineKeyStore
  if ($Create) {
    $p.Flags = $p.Flags -bor [System.Security.Cryptography.CspProviderFlags]::UseNonExportableKey
  } else {
    $p.Flags = $p.Flags -bor [System.Security.Cryptography.CspProviderFlags]::UseExistingKey
  }
  $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider (2048, $p)
  $rsa.PersistKeyInCsp = $true
  return $rsa
}

function Remove-FleetKey {
  $p = New-Object System.Security.Cryptography.CspParameters
  $p.KeyContainerName = $script:KeyContainer
  $p.ProviderType = 24
  $p.Flags = [System.Security.Cryptography.CspProviderFlags]::UseMachineKeyStore -bor
             [System.Security.Cryptography.CspProviderFlags]::UseExistingKey
  try {
    $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider (2048, $p)
    $rsa.PersistKeyInCsp = $false
    $rsa.Clear()
  } catch { }
}

function Get-FleetClientCertificate {
  # node.crt with the private key attached in memory. Tests (and non-Windows
  # hosts) can point FLEET_CLIENT_PFX at a PFX file instead.
  if ($env:FLEET_CLIENT_PFX) {
    $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
    return (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 ($env:FLEET_CLIENT_PFX, [string]$env:FLEET_CLIENT_PFX_PASSWORD, $flags))
  }
  $crt = Join-Path (Get-FleetPaths).Tls 'node.crt'
  if (-not (Test-Path -LiteralPath $crt)) { throw "no node certificate at ${crt}: enroll the node first (register-node.ps1)" }
  $cert = Read-PemCertificate $crt
  $rsa = Get-FleetKeyCsp
  return [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($cert, $rsa)
}

function Invoke-FleetHttp {
  # One HTTPS (or loopback HTTP) request. Returns @{ Status; Body;
  # ServerCertificate }; throws on a network or TLS failure. -CaFile: the
  # server must chain to that CA and match the host name. -CaptureServerCertificate
  # (enrollment hello only): any certificate is accepted and returned as raw
  # bytes for the caller to check. Neither: the machine's trusted roots decide.
  param(
    [Parameter(Mandatory)][string]$Url,
    [string]$Method = 'POST',
    [AllowNull()][string]$Body,
    [hashtable]$Headers = @{},
    [System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
    [string]$CaFile,
    [switch]$CaptureServerCertificate,
    [int]$TimeoutSec = 60
  )
  Assert-FleetUrl -Name 'The request URL' -Url $Url      # every caller, whatever it checked itself
  Initialize-FleetTls
  $req = [System.Net.HttpWebRequest][System.Net.WebRequest]::Create($Url)
  $req.Method = $Method
  $req.Timeout = $TimeoutSec * 1000
  $req.ReadWriteTimeout = $TimeoutSec * 1000
  $req.AllowAutoRedirect = $false
  $req.Proxy = $null
  $req.UserAgent = 'agentic-fleet-node'
  $validator = $null
  if ($Url -like 'https:*') {
    $caCert = $null
    if ($CaFile) { $caCert = Read-PemCertificate $CaFile }
    $validator = New-Object AgenticFleet.TlsValidator (, $caCert)
    if ($CaptureServerCertificate) {
      $validator.Capture = $true
      $req.KeepAlive = $false       # this connection is never reused unchecked
    }
    $req.ServerCertificateValidationCallback = $validator.Callback
  }
  if ($ClientCertificate) { [void]$req.ClientCertificates.Add($ClientCertificate) }
  foreach ($k in $Headers.Keys) {
    switch ($k) {
      'Content-Type' { $req.ContentType = $Headers[$k] }
      'Accept'       { $req.Accept = $Headers[$k] }
      default        { $req.Headers[$k] = $Headers[$k] }
    }
  }
  if (-not $req.ContentType) { $req.ContentType = 'application/json' }
  try {
    if ($null -ne $Body) {
      $bytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
      $req.ContentLength = $bytes.Length
      $s = $req.GetRequestStream()
      try { $s.Write($bytes, 0, $bytes.Length) } finally { $s.Dispose() }
    }
    $resp = $req.GetResponse()
  } catch [System.Net.WebException] {
    $resp = $_.Exception.Response
    if (-not $resp) {
      $why = $_.Exception.Message
      if ($validator -and $validator.LastError) { $why = "$why ($($validator.LastError))" }
      throw "request to $Url failed: $why"
    }
  }
  try {
    $rs = $resp.GetResponseStream()
    $rd = New-Object System.IO.StreamReader ($rs, [System.Text.Encoding]::UTF8)
    $text = $rd.ReadToEnd()
    $rd.Dispose()
    $raw = $null
    if ($validator) { $raw = $validator.LastLeafRaw }
    return @{ Status = [int]$resp.StatusCode; Body = $text; ServerCertificate = $raw }
  } finally { $resp.Close() }
}

function Assert-FleetUrl {
  # The investigator's rule: https:// unless the endpoint is this machine.
  param([Parameter(Mandatory)][string]$Name, [AllowEmptyString()][string]$Url, [string]$What = 'data')
  $u = $null
  if (-not [System.Uri]::TryCreate($Url, 'Absolute', [ref]$u) -or ($u.Scheme -ne 'http' -and $u.Scheme -ne 'https')) {
    throw "$Name must be a full http:// or https:// URL, got '$Url'"
  }
  if ($u.Scheme -eq 'https') { return }
  $h = $u.Host.ToLowerInvariant().Trim('[', ']')
  if ($h -eq 'localhost' -or $h.EndsWith('.localhost') -or $h -eq '::1' -or $h -like '127.*') { return }
  throw "$Name uses plain HTTP to $h, which would send $What unencrypted. Use https:// (plain HTTP is allowed only for this machine)."
}

# When the fleet software was installed, upgraded or removed here, as the installer
# recorded it in install-times: "<start> <end or -> <action> <version>" lines, UTC.
function Get-FleetInstallTimes ([int]$Max = 5) {
  $out = @()
  $f = Join-Path (Get-FleetPaths).Root 'install-times'
  try { $lines = @([System.IO.File]::ReadAllLines($f)) } catch { return ,@() }
  foreach ($line in $lines) {
    if ($line -notmatch '^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) (\S+) (install|upgrade|uninstall)(?: ([\w.+-]{1,60}))?\s*$') { continue }
    $m = $Matches
    $fin = $null; if ($m[2] -match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$') { $fin = $Matches[0] }
    $ver = $null; if ($m.ContainsKey(4)) { $ver = $m[4] }
    $out += [ordered]@{ started = $m[1]; finished = $fin; action = $m[3]; version = $ver }
  }
  return ,@($out | Select-Object -Last $Max)
}

# ------------------------------------------------------------------ network identity

function Get-FleetHostId {
  # This host's MachineGuid: what Elastic Agent and the Beats report as host.id
  # on Windows, so the orchestrator can route a SIEM case to this node after a
  # rename or a new DHCP lease. $null when it cannot be read.
  try {
    $g = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid -ErrorAction Stop).MachineGuid
    if ($g -match '^[0-9A-Fa-f-]{36}$') { return $g.ToLowerInvariant() }
  } catch { }
  return $null
}

function Get-FleetHostName {
  # The name this host has now (it may differ from the enrolled name after a rename).
  try { return [System.Net.Dns]::GetHostName() } catch { return $env:COMPUTERNAME }
}

function Get-FleetNetwork {
  # Current non-loopback adapter addresses and MACs (lower-case, colon
  # separated, as Node's os.networkInterfaces() reports them).
  $ips = New-Object System.Collections.Generic.List[string]
  $macs = New-Object System.Collections.Generic.List[string]
  foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
    if ($nic.OperationalStatus -ne 'Up') { continue }
    if ($nic.NetworkInterfaceType -eq 'Loopback' -or $nic.NetworkInterfaceType -eq 'Tunnel') { continue }
    foreach ($ua in $nic.GetIPProperties().UnicastAddresses) {
      $a = $ua.Address
      if ([System.Net.IPAddress]::IsLoopback($a)) { continue }
      $s = $a.ToString()
      if ($a.AddressFamily -eq 'InterNetworkV6') { $s = ($s -split '%')[0] }
      if (-not $ips.Contains($s)) { $ips.Add($s) }
    }
    $b = $nic.GetPhysicalAddress().GetAddressBytes()
    if ($b.Length -eq 6 -and ($b | Where-Object { $_ -ne 0 })) {
      $m = (($b | ForEach-Object { $_.ToString('x2') }) -join ':')
      if (-not $macs.Contains($m)) { $macs.Add($m) }
    }
  }
  [pscustomobject]@{ ips = @($ips); macs = @($macs) }
}

# ------------------------------------------------------------------ access checks

function Test-FleetAdminOnly {
  # $true when only SYSTEM, Administrators and TrustedInstaller (and the
  # owner, if it is one of those) can modify the path. Used by the executor
  # to refuse code, policy or keys that an unprivileged account could change.
  param([Parameter(Mandatory)][string]$Path)
  if (-not $script:IsWin) { return $true }
  $ok = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
  # Only the bits that change something: WriteData 0x2, AppendData 0x4,
  # WriteExtendedAttributes 0x10, DeleteSubdirectoriesAndFiles 0x40,
  # WriteAttributes 0x100, Delete 0x10000, ChangePermissions 0x40000,
  # TakeOwnership 0x80000, GENERIC_ALL 0x10000000, GENERIC_WRITE 0x40000000.
  # Composite names (Modify, FullControl, Write) must not be used here:
  # they carry read bits too, so a read-only ACE (BUILTIN\Users
  # ReadAndExecute on the code directory) would count as write access.
  $writeMask = 0x500D0156
  $acl = Get-Acl -LiteralPath $Path
  foreach ($r in $acl.Access) {
    if ($r.AccessControlType -ne 'Allow') { continue }
    if ((([int]$r.FileSystemRights) -band $writeMask) -eq 0) { continue }
    try { $sid = $r.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value }
    catch { return $false }
    if ($sid -eq 'S-1-3-0') { continue }   # CREATOR OWNER: applies to children's creators only
    if ($ok -notcontains $sid) { return $false }
  }
  return $true
}

function Set-FleetAdminOnlyAcl {
  # SYSTEM and Administrators full control, nothing inherited, nobody else.
  # -ReadUsers adds read access for BUILTIN\Users (code directories).
  param([Parameter(Mandatory)][string]$Path, [switch]$ReadUsers)
  if (-not $script:IsWin) { return }
  $isDir = (Get-Item -LiteralPath $Path).PSIsContainer
  $acl = if ($isDir) { New-Object System.Security.AccessControl.DirectorySecurity } else { New-Object System.Security.AccessControl.FileSecurity }
  $acl.SetAccessRuleProtection($true, $false)
  $inherit = if ($isDir) { [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit' } else { [System.Security.AccessControl.InheritanceFlags]::None }
  $prop = [System.Security.AccessControl.PropagationFlags]::None
  $ids = @(
    @('S-1-5-18', 'FullControl'),
    @('S-1-5-32-544', 'FullControl')
  )
  if ($ReadUsers) { $ids += ,@('S-1-5-32-545', 'ReadAndExecute') }
  foreach ($e in $ids) {
    $sid = New-Object System.Security.Principal.SecurityIdentifier $e[0]
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule ($sid, $e[1], $inherit, $prop, 'Allow')
    $acl.AddAccessRule($rule)
  }
  $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
  Set-Acl -LiteralPath $Path -AclObject $acl
}

Export-ModuleMember -Function *-Fleet*, Read-PemCertificate, Get-FleetKeyCsp, Remove-FleetKey
