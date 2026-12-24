# Generic MIRV Agent Windows bootstrap script. Contains no registration secret.
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$ServerUrl,
  [Parameter(Mandatory = $true)][string]$Key,
  [string]$Org = "",
  [string]$Department = "",
  [string]$Location = "",
  [ValidateSet("exe", "msi")][string]$Format = "exe"
)
$ErrorActionPreference = "Stop"
if ($Key -notmatch '^mirvk_[A-Za-z0-9_-]{16,}$') { throw "Invalid registration key" }
if ($ServerUrl -notmatch '^https://' -and $ServerUrl -notmatch '^http://(127\.0\.0\.1|localhost)(:[0-9]+)?$') {
  throw "HTTPS server URL is required (HTTP allowed only for loopback development)"
}
$ServerUrl = $ServerUrl.TrimEnd('/')
if ($env:PROCESSOR_ARCHITECTURE -notmatch 'AMD64|ARM64') { throw "Unsupported CPU architecture" }
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }

$work = Join-Path ([System.IO.Path]::GetTempPath()) ("mirv-agent-bootstrap-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work -Force | Out-Null
try {
  $manifestPath = Join-Path $work "manifest.json"
  Invoke-WebRequest -UseBasicParsing -Uri "$ServerUrl/api/v1/mirv-agent/artifacts/manifest.json" -OutFile $manifestPath
  $manifest = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json
  $release = $null
  foreach ($item in $manifest.releases) {
    if ($item.os -ne "windows" -or $item.arch -ne $arch) { continue }
    if ($Format -eq "msi" -and $item.artifact -notlike "*.msi") { continue }
    if ($Format -eq "exe" -and $item.artifact -notlike "*.exe") { continue }
    $release = $item
    break
  }
  if ($null -eq $release) { throw "No matching Windows artifact is published in the signed manifest" }
  if ($release.version -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' -or $release.artifact -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$') {
    throw "Invalid artifact metadata"
  }
  $artifactPath = Join-Path $work $release.artifact
  $artifactUri = "$ServerUrl/api/v1/mirv-agent/artifacts/$($release.version)/$($release.artifact)"
  Invoke-WebRequest -UseBasicParsing -Uri $artifactUri -OutFile $artifactPath
  $actualSize = (Get-Item -LiteralPath $artifactPath).Length
  if ($actualSize -ne [int64]$release.size) { throw "Artifact size verification failed" }
  $actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $artifactPath).Hash.ToLowerInvariant()
  if ($actualHash -ne $release.sha256) { throw "Artifact SHA-256 verification failed" }

  $configDir = Join-Path $env:ProgramData "MIRV\Agent"
  New-Item -ItemType Directory -Path $configDir -Force | Out-Null
  $enrollmentPath = Join-Path $configDir "enroll.json"
  $enrollment = [ordered]@{
    server_url = $ServerUrl; key = $Key; os = "windows"; arch = $arch
    artifact = $release.artifact
    version = $release.version; min_version = $release.min_version
    key_id = $release.key_id; signature = $release.signature
    sha256 = $release.sha256; size = [int64]$release.size
  }
  if ($Org) { $enrollment.org_id = $Org }
  if ($Department) { $enrollment.department_id = $Department }
  if ($Location) { $enrollment.location_id = $Location }
  ($enrollment | ConvertTo-Json -Compress) | Set-Content -Encoding UTF8 -NoNewline -LiteralPath $enrollmentPath
  try {
    & icacls.exe $enrollmentPath /inheritance:r /grant:r "SYSTEM:F" "Administrators:F" | Out-Null
  } catch { }
  if ($Format -eq "msi") {
    $p = Start-Process -FilePath "msiexec.exe" -ArgumentList @("/i", $artifactPath, "/qn", "/norestart") -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "MSI installation failed" }
  } else {
    $p = Start-Process -FilePath $artifactPath -ArgumentList @("/S") -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Installer failed" }
  }
  $agent = Join-Path $env:ProgramFiles "MIRV\Agent\mirv-agent.exe"
  if (-not (Test-Path -LiteralPath $agent)) { $agent = "mirv-agent.exe" }
  & $agent enroll --config $enrollmentPath
  if ($LASTEXITCODE -ne 0) { throw "Agent enrollment failed" }
  Remove-Item -LiteralPath $enrollmentPath -Force -ErrorAction SilentlyContinue
  Write-Output "MIRV Agent installed and enrolled"
} finally {
  Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
