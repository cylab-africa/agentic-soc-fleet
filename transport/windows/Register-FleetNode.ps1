#Requires -Version 5.1
<#
.SYNOPSIS
  Enroll this Windows node with the orchestrator (v0.2 registration).

.DESCRIPTION
  PowerShell port of transport/registration/register-node.js. Creates the
  node's RSA key in a machine key container (non-exportable; it never touches
  a file), builds a CSR with .NET's CertificateRequest (no OpenSSL), sends it
  with the operator's enrollment secret to the registration port, and installs
  the returned fleet CA and client certificate in %ProgramData%\agentic-fleet\tls.

  The registration server is verified before the secret is sent, by the fleet
  CA file (-CaFile) or the SHA-256 fingerprint of its certificate (-Pin). With
  neither the script refuses to run.

  Requires .NET Framework 4.7.2 or later (Windows 10 1803+, Windows 11,
  Server 2019+) and an elevated session (machine key container, ProgramData).

.EXAMPLE
  .\Register-FleetNode.ps1 -Url https://orch:8772/register -Pin sha256:AB:CD:... -SecretFile .\enrollment.secret
#>
[CmdletBinding()]
param(
  [string]$Url,
  [string]$SecretFile,
  [string]$CaFile,
  [string]$Pin,
  [string]$Hostname,
  [switch]$NewKey
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'AgenticFleet.psm1') -Force

$cfg = Read-FleetConfig
$paths = Get-FleetPaths
if (-not $Url) { $Url = $cfg.registration_url }
if (-not $Hostname) { $Hostname = $cfg.hostname }
if (-not $Url) { throw 'pass -Url https://<orchestrator>:8772/register (or set registration_url in node.json)' }
if (-not $CaFile -and -not $Pin) { throw 'pass -CaFile <ca.crt> or -Pin sha256:<hex> to verify the registration server' }
if ($Hostname -notmatch '^[A-Za-z0-9._-]{1,253}$') { throw "invalid host name '$Hostname' (letters, digits, '.', '_' and '-' only)" }
$u = [Uri]$Url
if ($u.Scheme -ne 'https') { throw 'the registration URL must use https://' }

# The enrollment secret: from a file, or typed (never echoed, never stored).
if ($SecretFile) {
  $secret = ([System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $SecretFile))).Trim()
} else {
  $ss = Read-Host -AsSecureString 'Enrollment secret (from the orchestrator)'
  $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss)
  try { $secret = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}
if (-not $secret) { throw 'the enrollment secret is empty' }

# 1. Key and CSR. The private key stays in the machine key container.
$isWin = [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT
if ($isWin) {
  if ($NewKey) { Remove-FleetKey }
  $rsa = Get-FleetKeyCsp -Create
} else {
  # Test hosts only: an in-memory key, saved with the issued certificate as
  # the PFX named by FLEET_CLIENT_PFX.
  if (-not $env:FLEET_CLIENT_PFX) { throw 'not Windows: set FLEET_CLIENT_PFX to the PFX path to create (tests only)' }
  $rsa = [System.Security.Cryptography.RSA]::Create(2048)
}
if (-not ('System.Security.Cryptography.X509Certificates.CertificateRequest' -as [type])) {
  throw '.NET Framework 4.7.2 or later is required (CertificateRequest). Install it from Windows Update or the Microsoft download center.'
}
$dn = New-Object System.Security.Cryptography.X509Certificates.X500DistinguishedName ("CN=$Hostname")
$creq = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest ($dn, $rsa,
          [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
$b64 = [Convert]::ToBase64String($creq.CreateSigningRequest())
$csrPem = "-----BEGIN CERTIFICATE REQUEST-----`n" + (($b64 -split '(.{64})' | Where-Object { $_ }) -join "`n") + "`n-----END CERTIFICATE REQUEST-----`n"

# 2. Enroll, verifying the server by CA or pin before the secret is sent.
$net = Get-FleetNetwork
$body = ConvertTo-FleetJson ([ordered]@{ enrollment_secret = $secret; hostname = $Hostname; macs = $net.macs; csr_pem = $csrPem })
$params = @{ Url = $Url; Body = $body; TimeoutSec = 60 }
if ($CaFile) { $params.CaFile = (Resolve-Path -LiteralPath $CaFile).Path } else { $params.PinSha256 = ($Pin -replace '^sha256:', '') }
$r = Invoke-FleetHttp @params
$secret = $null; $body = $null
if ($r.Status -ne 200) { throw "registration failed: HTTP $($r.Status) $($r.Body)" }
$resp = ConvertFrom-FleetJson $r.Body
if (-not $resp -or -not $resp.ca_cert -or -not $resp.client_cert -or -not $resp.node_uid) { throw 'incomplete registration response' }

# 3. Check the issued certificate carries our public key, then install.
$tmp = [System.IO.Path]::GetTempFileName()
try {
  [System.IO.File]::WriteAllText($tmp, $resp.client_cert)
  $issued = Read-PemCertificate $tmp
} finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
$issuedKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($issued).ExportParameters($false)
$ourKey = $rsa.ExportParameters($false)
if ([Convert]::ToBase64String($issuedKey.Modulus) -ne [Convert]::ToBase64String($ourKey.Modulus)) {
  throw 'the issued certificate does not match this node''s key; nothing was installed'
}

foreach ($d in @($paths.Root, $paths.Tls)) {
  if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
}
Set-FleetAdminOnlyAcl $paths.Root
[System.IO.File]::WriteAllText((Join-Path $paths.Tls 'ca.crt'), $resp.ca_cert)
[System.IO.File]::WriteAllText((Join-Path $paths.Tls 'node.crt'), $resp.client_cert)
[System.IO.File]::WriteAllText((Join-Path $paths.Tls 'node-uid.txt'), [string]$resp.node_uid)
if (-not $isWin) {
  $withKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($issued, $rsa)
  [System.IO.File]::WriteAllBytes($env:FLEET_CLIENT_PFX, $withKey.Export('Pkcs12', [string]$env:FLEET_CLIENT_PFX_PASSWORD))
}
Write-FleetLog register "registered $Hostname as $($resp.node_uid); fleet CA and node certificate installed in $($paths.Tls) (valid about $($resp.cert_days) days)"
