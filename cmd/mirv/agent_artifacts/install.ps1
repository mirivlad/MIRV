# Generic MIRV Agent Windows bootstrap script. Contains no registration secret.
# The manifest Ed25519 signature is verified with a trusted key embedded in
# this script before the artifact is downloaded or executed.
[CmdletBinding()]
param(
  [Alias("URL")][string]$ServerUrl = "",
  [Alias("KEY")][string]$Key = "",
  [Alias("ORG")][string]$Org = "",
  [Alias("DEPARTMENT")][string]$Department = "",
  [Alias("LOCATION")][string]$Location = "",
  [ValidateSet("exe", "msi")][string]$Format = "exe",
  [string]$Bootstrap = "",
  [switch]$Uninstall,
  [ValidateSet("preserve", "revoke")][string]$Credentials = "preserve",
  [switch]$NoStart
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version 2.0

function Fail([string]$message) {
  throw "MIRV Agent installation failed: $message"
}

function Assert-Administrator {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  $principal = New-Object Security.Principal.WindowsPrincipal($identity)
  if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail "administrator privileges are required"
  }
}

# Trusted Ed25519 verification key(s). Never read a verification key from the
# manifest or another unverified source.
$trustedKeys = @{
  "mirv-agent-2026-01" = "qoDi6R+CA8+RUxiRGx3XFOcNhPFxTq/SCOhKGyrqE7k="
}

function Get-BigIntegerLE([byte[]]$bytes) {
  $copy = New-Object byte[] ($bytes.Length + 1)
  for ($i = 0; $i -lt $bytes.Length; $i++) { $copy[$i] = $bytes[$i] }
  return New-Object System.Numerics.BigInteger -ArgumentList (,$copy)
}

function Get-Bytes32([System.Numerics.BigInteger]$value) {
  $raw = $value.ToByteArray()
  $result = New-Object byte[] 32
  $count = [Math]::Min(32, $raw.Length)
  for ($i = 0; $i -lt $count; $i++) { $result[$i] = $raw[$i] }
  return $result
}

function Mod-P([System.Numerics.BigInteger]$value, [System.Numerics.BigInteger]$modulus) {
  $result = $value % $modulus
  if ($result -lt 0) { $result += $modulus }
  return $result
}

function Add-Point($pointP, $pointQ, $modulus, $curveD) {
  $A = Mod-P (($pointP[1] - $pointP[0]) * ($pointQ[1] - $pointQ[0])) $modulus
  $B = Mod-P (($pointP[1] + $pointP[0]) * ($pointQ[1] + $pointQ[0])) $modulus
  $C = Mod-P (2 * $pointP[3] * $pointQ[3] * $curveD) $modulus
  $D = Mod-P (2 * $pointP[2] * $pointQ[2]) $modulus
  $E = Mod-P ($B - $A) $modulus
  $F = Mod-P ($D - $C) $modulus
  $G = Mod-P ($D + $C) $modulus
  $H = Mod-P ($B + $A) $modulus
  return @(
    (Mod-P ($E * $F) $modulus),
    (Mod-P ($G * $H) $modulus),
    (Mod-P ($F * $G) $modulus),
    (Mod-P ($E * $H) $modulus)
  )
}

function Multiply-Point($scalar, $point, $modulus, $curveD) {
  $result = @([System.Numerics.BigInteger]::Zero, [System.Numerics.BigInteger]::One,
    [System.Numerics.BigInteger]::One, [System.Numerics.BigInteger]::Zero)
  $addend = $point
  $value = $scalar
  while ($value -gt 0) {
    if (($value -band 1) -eq 1) {
      $result = Add-Point $result $addend $modulus $curveD
    }
    $addend = Add-Point $addend $addend $modulus $curveD
    $value = $value -shr 1
  }
  return $result
}

function Decode-Ed25519Point([byte[]]$encoded, $modulus, $curveD, $sqrtI) {
  if ($encoded.Length -ne 32) { return $null }
  $copy = New-Object byte[] 32
  for ($index = 0; $index -lt 32; $index++) { $copy[$index] = $encoded[$index] }
  $sign = ($copy[31] -shr 7) -band 1
  $copy[31] = $copy[31] -band 0x7f
  $y = Get-BigIntegerLE $copy
  if ($y -ge $modulus) { return $null }
  $y2 = Mod-P ($y * $y) $modulus
  $u = Mod-P ($y2 - 1) $modulus
  $v = Mod-P ($curveD * $y2 + 1) $modulus
  $invV = [System.Numerics.BigInteger]::ModPow($v, $modulus - 2, $modulus)
  $x2 = Mod-P ($u * $invV) $modulus
  if ($x2 -eq 0) {
    if ($sign -ne 0) { return $null }
    $x = [System.Numerics.BigInteger]::Zero
  } else {
    $x = [System.Numerics.BigInteger]::ModPow($x2, ($modulus + 3) / 8, $modulus)
    if ((Mod-P ($x * $x - $x2) $modulus) -ne 0) {
      $x = Mod-P ($x * $sqrtI) $modulus
    }
    if ((Mod-P ($x * $x - $x2) $modulus) -ne 0) { return $null }
    if (($x -band 1) -ne $sign) { $x = $modulus - $x }
  }
  return @($x, $y, [System.Numerics.BigInteger]::One, (Mod-P ($x * $y) $modulus))
}

function Verify-Ed25519([byte[]]$publicKey, [byte[]]$message, [byte[]]$signature) {
  Add-Type -AssemblyName System.Numerics
  if ($publicKey.Length -ne 32 -or $signature.Length -ne 64) { return $false }
  $modulus = [System.Numerics.BigInteger]::Pow(2, 255) - 19
  $order = [System.Numerics.BigInteger]::Parse("7237005577332262213973186563042994240857116359379907606001950938285454250989")
  $curveD = [System.Numerics.BigInteger]::Parse("37095705934669439343138083508754565189542113879843219016388785533085940283555")
  $sqrtI = [System.Numerics.BigInteger]::Parse("19681161376707505956807079304988542015446066515923890162744021073123829784752")
  $baseX = [System.Numerics.BigInteger]::Parse("15112221349535400772501151409588531511454012693041857206046113283949847762202")
  $baseY = [System.Numerics.BigInteger]::Parse("46316835694926478169428394003475163141307993866256225615783033603165251855960")
  $base = @($baseX, $baseY, [System.Numerics.BigInteger]::One, (Mod-P ($baseX * $baseY) $modulus))

  $rBytes = New-Object byte[] 32
  $sBytes = New-Object byte[] 32
  for ($index = 0; $index -lt 32; $index++) {
    $rBytes[$index] = $signature[$index]
    $sBytes[$index] = $signature[$index + 32]
  }
  $scalarS = Get-BigIntegerLE $sBytes
  if ($scalarS -ge $order) { return $false }
  $pointA = Decode-Ed25519Point $publicKey $modulus $curveD $sqrtI
  $pointR = Decode-Ed25519Point $rBytes $modulus $curveD $sqrtI
  if ($null -eq $pointA -or $null -eq $pointR) { return $false }

  $hashInput = New-Object byte[] (64 + $message.Length)
  [Array]::Copy($rBytes, 0, $hashInput, 0, 32)
  [Array]::Copy($publicKey, 0, $hashInput, 32, 32)
  [Array]::Copy($message, 0, $hashInput, 64, $message.Length)
  $sha = [System.Security.Cryptography.SHA512]::Create()
  $digest = $sha.ComputeHash($hashInput)
  $hashLE = Get-BigIntegerLE $digest
  $challenge = Mod-P $hashLE $order

  $left = Multiply-Point $scalarS $base $modulus $curveD
  $right = Add-Point $pointR (Multiply-Point $challenge $pointA $modulus $curveD) $modulus $curveD
  $leftX = Mod-P ($left[0] * $right[2]) $modulus
  $rightX = Mod-P ($right[0] * $left[2]) $modulus
  $leftY = Mod-P ($left[1] * $right[2]) $modulus
  $rightY = Mod-P ($right[1] * $left[2]) $modulus
  return ($leftX -eq $rightX -and $leftY -eq $rightY)
}

function Get-Utf8Bytes([string]$value) {
  return [System.Text.Encoding]::UTF8.GetBytes($value)
}

function Verify-ManifestRelease($release) {
  if (-not $trustedKeys.ContainsKey([string]$release.key_id)) {
    Fail "artifact manifest is signed by an untrusted key"
  }
  $publicKey = [Convert]::FromBase64String($trustedKeys[[string]$release.key_id])
  $signature = [Convert]::FromBase64String([string]$release.signature)
  $payload = "mirv-agent-update-manifest-v1`n"
  foreach ($field in @($release.version, $release.artifact, $release.os, $release.arch,
      $release.sha256, ([string][int64]$release.size), $release.min_version, $release.key_id)) {
    $text = [string]$field
    $byteLength = (Get-Utf8Bytes $text).Length
    $payload += ([string]$byteLength) + ":" + $text + "`n"
  }
  if (-not (Verify-Ed25519 $publicKey (Get-Utf8Bytes $payload) $signature)) {
    Fail "artifact manifest signature verification failed"
  }
}

function Protect-Path([string]$path) {
  & icacls.exe $path /inheritance:r /grant:r "SYSTEM:F" "Administrators:F" | Out-Null
  if ($LASTEXITCODE -ne 0) { Fail "cannot protect bootstrap path" }
}

function Test-LegacyWindows {
  return ([Environment]::OSVersion.Version.Major -lt 10)
}

function Get-Release($releases, [string]$format, [string]$arch, [bool]$legacy) {
  $candidates = @()
  foreach ($item in $releases) {
    if ([string]$item.os -ne "windows" -or [string]$item.arch -ne $arch) { continue }
    if ($format -eq "msi" -and ([string]$item.artifact) -notlike "*.msi") { continue }
    if ($format -eq "exe" -and ([string]$item.artifact) -notlike "mirv-agent-setup-*.exe") { continue }
    $candidates += $item
  }
  if ($candidates.Count -eq 0) { return $null }
  $preferred = @()
  foreach ($item in $candidates) {
    $isLegacyName = ([string]$item.artifact) -match "legacy"
    if ($isLegacyName -eq $legacy) { $preferred += $item }
  }
  if ($preferred.Count -gt 0) { return $preferred[0] }
  return $candidates[0]
}

if ($Uninstall) {
  Assert-Administrator
  $agent = Join-Path $env:ProgramFiles "MIRV\Agent\mirv-agent.exe"
  if (Test-Path -LiteralPath $agent) {
    & $agent uninstall "--credentials=$Credentials" --remove-binary
    if ($LASTEXITCODE -ne 0) { Fail "agent uninstallation failed" }
  } else {
    & sc.exe delete MirvAgent | Out-Null
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1060) { Fail "cannot remove MirvAgent service" }
  }
  if ($Credentials -eq "revoke") {
    Write-Output "MIRV Agent uninstalled (local credentials removed; server credential requires administrator revocation)"
  } else {
    Write-Output "MIRV Agent uninstalled (local credentials preserved)"
  }
  exit 0
}

Assert-Administrator

$work = Join-Path ([System.IO.Path]::GetTempPath()) ("mirv-agent-bootstrap-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work -Force | Out-Null
Protect-Path $work

try {
  $enrollmentPath = Join-Path $work "bootstrap.json"
  $artifactPath = ""
  $release = $null
  $arch = "amd64"
  if ($env:PROCESSOR_ARCHITECTURE -notmatch 'AMD64|ARM64') { Fail "unsupported CPU architecture" }
  if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { $arch = "arm64" }

  if (-not $ServerUrl) { Fail "ServerUrl is required" }
  if (-not $Bootstrap) {
    if (-not $Key) { Fail "Key is required" }
    if ($Key -notmatch '^mirvk_[A-Za-z0-9_-]{16,}$') { Fail "invalid registration key" }
  }
  if ($ServerUrl -notmatch '^https://' -and $ServerUrl -notmatch '^http://(127\.0\.0\.1|localhost)(:[0-9]+)?$') {
    Fail "HTTPS server URL is required (HTTP allowed only for loopback development)"
  }
  $ServerUrl = $ServerUrl.TrimEnd('/')

  $manifestPath = Join-Path $work "manifest.json"
  Invoke-WebRequest -UseBasicParsing -Uri "$ServerUrl/api/v1/mirv-agent/artifacts/manifest.json" -OutFile $manifestPath
  $manifest = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json
  $release = Get-Release $manifest.releases $Format $arch (Test-LegacyWindows)
  if ($null -eq $release) { Fail "no matching Windows artifact is published in the signed manifest" }
  if (([string]$release.version) -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' -or
      ([string]$release.artifact) -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$' -or
      ([string]$release.sha256) -notmatch '^[0-9a-f]{64}$') {
    Fail "invalid artifact metadata"
  }
  Verify-ManifestRelease $release

  $artifactPath = Join-Path $work ([string]$release.artifact)
  $artifactUri = "$ServerUrl/api/v1/mirv-agent/artifacts/$($release.version)/$($release.artifact)"
  Invoke-WebRequest -UseBasicParsing -Uri $artifactUri -OutFile $artifactPath
  $actualSize = (Get-Item -LiteralPath $artifactPath).Length
  if ($actualSize -ne [int64]$release.size) { Fail "artifact size verification failed" }
  $actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $artifactPath).Hash.ToLowerInvariant()
  if ($actualHash -ne ([string]$release.sha256).ToLowerInvariant()) { Fail "artifact SHA-256 verification failed" }

  if ($Bootstrap) {
    if (-not (Test-Path -LiteralPath $Bootstrap -PathType Leaf)) { Fail "bootstrap file is unavailable" }
    Copy-Item -LiteralPath $Bootstrap -Destination $enrollmentPath -Force
    Protect-Path $enrollmentPath
  } else {
    $enrollment = [ordered]@{
      server_url = $ServerUrl; key = $Key; os = "windows"; arch = $arch
      artifact = [string]$release.artifact
      version = [string]$release.version; min_version = [string]$release.min_version
      key_id = [string]$release.key_id; signature = [string]$release.signature
      sha256 = [string]$release.sha256; size = [int64]$release.size
    }
    if ($Org) { $enrollment.org_id = $Org }
    if ($Department) { $enrollment.department_id = $Department }
    if ($Location) { $enrollment.location_id = $Location }
    ($enrollment | ConvertTo-Json -Compress) | Set-Content -Encoding UTF8 -NoNewline -LiteralPath $enrollmentPath
    Protect-Path $enrollmentPath
  }

  if ($Format -eq "msi") {
    $arguments = @("/i", $artifactPath, "/qn", "/norestart", "BOOTSTRAP=$enrollmentPath")
    if ($ServerUrl) { $arguments += "URL=$ServerUrl" }
    if ($Org) { $arguments += "ORG=$Org" }
    if ($Department) { $arguments += "DEPARTMENT=$Department" }
    if ($Location) { $arguments += "LOCATION=$Location" }
    $p = Start-Process -FilePath "msiexec.exe" -ArgumentList $arguments -Wait -PassThru
    if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { Fail "MSI installation failed" }
  } else {
    $arguments = @("/S", "/BOOTSTRAP=$enrollmentPath")
    if ($ServerUrl) { $arguments += "/URL=$ServerUrl" }
    if ($Org) { $arguments += "/ORG=$Org" }
    if ($Department) { $arguments += "/DEPARTMENT=$Department" }
    if ($Location) { $arguments += "/LOCATION=$Location" }
    $p = Start-Process -FilePath $artifactPath -ArgumentList $arguments -Wait -PassThru
    if ($p.ExitCode -ne 0) { Fail "installer failed" }
  }
  Write-Output "MIRV Agent installed and enrolled"
} finally {
  Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
