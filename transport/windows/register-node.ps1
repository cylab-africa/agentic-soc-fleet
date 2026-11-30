#Requires -Version 5.1
<#
.SYNOPSIS
  Enroll this Windows node with the orchestrator (v0.2 registration).

.DESCRIPTION
  PowerShell port of transport/node/register-node.js. The operator
  gives only the orchestrator's address and the enrollment secret; the secret
  authenticates both ends and is never sent (protocol in
  transport/registration/registration-server.js):

    1. hello: a random nonce goes to the server, which answers with the fleet
       CA and an HMAC proof over both nonces, the CA and the certificate seen
       on this connection. A wrong proof, or a certificate that is not the one
       the proof names or is not issued by that CA, stops here.
    2. register: over TLS checked against that CA (host name included), the
       CSR and this node's new remediation key go with the node's own proof.

  The node's RSA key is made in a machine key container (non-exportable; it
  never touches a file) and the CSR with .NET's CertificateRequest (no
  OpenSSL). Installed: tls\ca.crt, tls\node.crt, secrets\report-ingest.token,
  exec\approval.key, and model-defaults.json (the orchestrator's model
  defaults, offered by the installer).

  Requires .NET Framework 4.7.2 or later (Windows 10 1803+, Windows 11,
  Server 2019+) and an elevated session (machine key container, ProgramData).

.EXAMPLE
  .\register-node.ps1 -Url https://orch:8772 -SecretFile .\enrollment.secret
#>
[CmdletBinding()]
param(
  [string]$Url,
  [string]$SecretFile,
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
if (-not $Url) { throw 'pass -Url https://<orchestrator>:8772 (or set registration_url in node.json)' }
if ($Hostname -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$') { throw "invalid host name '$Hostname' (letters, digits, '.', '_' and '-' only)" }
$base = ($Url -replace '/register/?$', '').TrimEnd('/')
$u = [Uri]$base
if ($u.Scheme -ne 'https') { throw 'the registration URL must use https://' }
$label = 'agentic-fleet-enroll-v1'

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

# 2. Hello: learn the fleet CA and check that the server knows the secret.
Initialize-FleetTls
$keyBytes = [System.Text.Encoding]::UTF8.GetBytes($secret)
$secret = $null
function New-FleetNonce {
  $b = New-Object byte[] 32
  $g = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  try { $g.GetBytes($b) } finally { $g.Dispose() }
  return (($b | ForEach-Object { $_.ToString('x2') }) -join '')
}
function ConvertFrom-FleetPem ([string]$Pem) {
  $m = [regex]::Match($Pem, '-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----', 'Singleline')
  if (-not $m.Success) { throw 'the orchestrator sent no fleet CA certificate' }
  $der = [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', ''))
  return (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, $der))
}
$clientNonce = New-FleetNonce
$h = Invoke-FleetHttp -Url "$base/enroll/hello" -CaptureServerCertificate -TimeoutSec 60 `
       -Body (ConvertTo-FleetJson ([ordered]@{ hostname = $Hostname; client_nonce = $clientNonce }))
if ($h.Status -ne 200) { throw "enrollment hello failed: HTTP $($h.Status) $($h.Body)" }
$hello = ConvertFrom-FleetJson $h.Body
if (-not $hello -or $hello.server_nonce -notmatch '^[0-9a-f]{64}$' -or -not $hello.ca_cert -or -not $h.ServerCertificate) {
  throw 'incomplete hello response'
}
$caCert = ConvertFrom-FleetPem $hello.ca_cert
$caSha = [AgenticFleet.TlsValidator]::Sha256Hex($caCert.RawData)
$seenSha = [AgenticFleet.TlsValidator]::Sha256Hex($h.ServerCertificate)
$want = Get-FleetHmacHex -Key $keyBytes -Text (($label, 'server', $Hostname, $clientNonce, $hello.server_nonce, $caSha, $seenSha) -join '|')
if ([string]$hello.proof -ne $want) {
  throw 'the server did not prove it knows the enrollment secret. Either the secret is wrong, or this is not your orchestrator (something between this node and it answered). Nothing was sent.'
}
$bc = $caCert.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] }
if (-not $bc -or -not $bc.CertificateAuthority) { throw 'the fleet CA the orchestrator sent is not a CA certificate' }
$check = New-Object AgenticFleet.TlsValidator (, $caCert)
$leaf = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, [byte[]]$h.ServerCertificate)
$why = $check.IssuedByCa($leaf)
if ($why) { throw "the orchestrator certificate does not check against the fleet CA it sent: $why" }

# 3. Register over TLS checked against the fleet CA (host name included).
foreach ($d in @($paths.Root, $paths.Tls, $paths.Secrets, $paths.Exec)) {
  if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
}
Set-FleetAdminOnlyAcl $paths.Root
$caTmp = Join-Path $paths.Tls 'ca.crt.new'
[System.IO.File]::WriteAllText($caTmp, $hello.ca_cert)
$execKey = New-FleetNonce
$net = Get-FleetNetwork
$proof = Get-FleetHmacHex -Key $keyBytes -Text (($label, 'client', $Hostname, $clientNonce, $hello.server_nonce,
           (Get-FleetSha256Hex $csrPem), (Get-FleetSha256Hex $execKey)) -join '|')
$keyBytes = $null
$body = ConvertTo-FleetJson ([ordered]@{ hostname = $Hostname; server_nonce = $hello.server_nonce; macs = $net.macs
                                         host_id = (Get-FleetHostId)
                                         csr_pem = $csrPem; exec_key = $execKey; proof = $proof })
try { $r = Invoke-FleetHttp -Url "$base/register" -Body $body -CaFile $caTmp -TimeoutSec 60 }
catch { Remove-Item -LiteralPath $caTmp -Force -ErrorAction SilentlyContinue; throw }
$body = $null
if ($r.Status -ne 200) { Remove-Item -LiteralPath $caTmp -Force -ErrorAction SilentlyContinue; throw "registration failed: HTTP $($r.Status) $($r.Body)" }
$resp = ConvertFrom-FleetJson $r.Body
if (-not $resp -or -not $resp.client_cert -or -not $resp.node_uid -or -not $resp.report_ingest_token) {
  Remove-Item -LiteralPath $caTmp -Force -ErrorAction SilentlyContinue
  throw 'incomplete registration response'
}

# 4. Check the issued certificate carries our public key, then install.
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

$utf8 = Get-FleetUtf8
Move-Item -LiteralPath $caTmp -Destination (Join-Path $paths.Tls 'ca.crt') -Force
[System.IO.File]::WriteAllText((Join-Path $paths.Tls 'node.crt'), $resp.client_cert, $utf8)
[System.IO.File]::WriteAllText((Join-Path $paths.Tls 'node-uid.txt'), [string]$resp.node_uid, $utf8)
[System.IO.File]::WriteAllText((Join-Path $paths.Secrets 'report-ingest.token'), [string]$resp.report_ingest_token, $utf8)
[System.IO.File]::WriteAllText((Join-Path $paths.Exec 'approval.key'), $execKey, $utf8)
$defaults = if ($resp.model_defaults) { $resp.model_defaults } else { [ordered]@{} }
[System.IO.File]::WriteAllText((Join-Path $paths.Root 'model-defaults.json'), (ConvertTo-FleetJson $defaults -Pretty), $utf8)
$execKey = $null
if (-not $isWin) {
  $withKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($issued, $rsa)
  [System.IO.File]::WriteAllBytes($env:FLEET_CLIENT_PFX, $withKey.Export('Pkcs12', [string]$env:FLEET_CLIENT_PFX_PASSWORD))
}
Write-FleetLog register "registered $Hostname as $($resp.node_uid): fleet CA, node certificate (valid about $($resp.cert_days) days), report-ingest token and remediation key installed"
