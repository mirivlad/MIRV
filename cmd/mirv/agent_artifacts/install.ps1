# Generic MIRV Agent Windows bootstrap script. Contains no registration secret.
# The configured MIRV server is the trust source; the artifact size and
# SHA-256 are verified before execution.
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
    if ($Key) {
      if ($Key -notmatch '^mirvk_[A-Za-z0-9_-]{16,}$') { Fail "invalid registration key" }
    } elseif ($Org -or $Department -or $Location) {
      Fail "organization binding requires a registration key"
    }
  }
  if ($ServerUrl -notmatch '^https://' -and $ServerUrl -notmatch '^http://(127\.0\.0\.1|localhost)(:[0-9]+)?$') {
    Fail "HTTPS server URL is required (HTTP allowed only for loopback development)"
  }
  $ServerUrl = $ServerUrl.TrimEnd('/')

  $manifestPath = Join-Path $work "manifest.json"
  Invoke-WebRequest -UseBasicParsing -Uri "$ServerUrl/api/v1/mirv-agent/artifacts/manifest.json" -OutFile $manifestPath
  $manifest = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json
  $release = Get-Release $manifest.releases $Format $arch (Test-LegacyWindows)
  if ($null -eq $release) { Fail "no matching Windows artifact is published in the manifest" }
  if (([string]$release.version) -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' -or
      ([string]$release.artifact) -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$' -or
      ([string]$release.sha256) -notmatch '^[0-9a-f]{64}$') {
    Fail "invalid artifact metadata"
  }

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
      server_url = $ServerUrl; os = "windows"; arch = $arch
    }
    if ($Key) { $enrollment.key = $Key }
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
