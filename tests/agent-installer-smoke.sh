#!/usr/bin/env bash
# End-to-end installer smoke test for MIRV Agent (TMS #223).
# Uses isolated loopback fake API containers, never touches the host.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
work=".work/agent-installer-smoke-$$"
rm -rf "$work"
mkdir -p "$work/bin" "$work/e2e" "$work/artifacts/0.5.0" "$work/artifacts-update/0.5.0" "$work/artifacts-update/0.5.1" "$work/artifacts-update/0.5.2" "$work/packages" "$work/packages-051" "$work/winpkgs" "$work/winbin" "$work/telemetry"
containers=()
cleanup() {
  for name in "${containers[@]}"; do docker rm -f "$name" >/dev/null 2>&1 || true; done
  rm -rf "$repo/$work"
}
trap cleanup EXIT HUP INT TERM

AGENT_IMAGE=${AGENT_IMAGE:-golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0}
AGENT_LEGACY_IMAGE=${AGENT_LEGACY_IMAGE:-golang:1.20.14-bookworm@sha256:9fa9101141c01e9440216d32eb2b380b3c3079bea07aeab3546020cc91b3662c}
uid_host=$(id -u)
gid_host=$(id -g)

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

sh -n cmd/mirv/agent_artifacts/install.sh
sh -n agent/packaging/linux/build-packages.sh
sh -n agent/packaging/linux/mirv-agent-smbios.init
sh -n agent/packaging/windows/build-packages.sh
if grep -q '\[Unit\]\|BEGIN INIT INFO' cmd/mirv/agent_artifacts/install.sh; then
  fail "install.sh duplicates service templates"
fi
if grep -rnE 'net\.Listen|ListenAndServe|ListenPacket' agent --include='*.go' | grep -v '_test.go' | grep -q .; then
  fail "agent opens an inbound listener"
fi
if grep -rn 'github.com/mirivlad/mirvmon' agent --include='*.go' --include='go.mod' --include='go.sum' | grep -v '_test.go' | grep -q .; then
  fail "agent depends on or imports MirvMon; remote activation and runtime integration are excluded"
fi
if grep -rnE '"/api/v1/agent/|"/api/v1/management|/agent/install\.(sh|exe)' agent cmd/mirv --include='*.go' | grep -v '_test.go' | grep -q .; then
  fail "MIRV Agent references a MirvMon agent/management API namespace"
fi
grep -q 'atomicfile.Replace(temporaryPath, destination)' agent/internal/install/install_windows.go ||
  fail "Windows installer does not reuse atomicfile.Replace"
if grep -q 'os.Remove(destination)' agent/internal/install/install_windows.go; then
  fail "Windows installer still removes destination before replacement"
fi
if grep -q 'Return="ignore"' agent/packaging/windows/installer.wxs; then
  fail "MSI custom action still ignores failures"
fi
grep -q 'MIRV Agent uninstallation failed' agent/packaging/windows/installer.nsi ||
  fail "NSIS uninstaller does not check removal failure"
grep -q 'SetErrorLevel \$0' agent/packaging/windows/installer.nsi ||
  fail "NSIS uninstaller does not propagate failure exit code"
grep -q 'mirv-agent-smbios.path' agent/packaging/linux/build-packages.sh ||
  fail "Linux packaging does not clean up SMBIOS units"
grep -q 'mirv-agent-smbios' cmd/mirv/agent_artifacts/install.sh ||
  fail "install.sh does not clean up SMBIOS helper"
pass "static script, atomic replacement, MSI failure and no-listener checks"

# Build unsigned test agent binaries.
cat > "$repo/$work/e2e/build-agent.sh" <<'BUILDSCRIPT'
#!/bin/sh
set -eu
[ -z "${GOAMD64:-}" ] || export GOAMD64
CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" go build -trimpath -buildvcs=false \
  -ldflags "-s -w -X github.com/mirivlad/MIRV/agent/internal/buildinfo.Version=${VERSION} -X github.com/mirivlad/MIRV/agent/internal/buildinfo.Commit=test -X github.com/mirivlad/MIRV/agent/internal/buildinfo.BuildTime=2026-12-25T00:00:00Z -X github.com/mirivlad/MIRV/agent/internal/buildinfo.Artifact=$ARTIFACT" \
  -o "$OUTPUT" ./cmd/mirv-agent
BUILDSCRIPT
chmod 0755 "$repo/$work/e2e/build-agent.sh"

build_agent() {
  image=$1 goos=$2 goarch=$3 goamd64=$4 artifact=$5 output=$6
  version=${7:-0.5.0}
  docker run --rm -u "$uid_host:$gid_host" \
    -e HOME=/work/.work -e GOCACHE=/work/.work/gocache -e GOMODCACHE=/work/.work/gomodcache \
    -e GOOS="$goos" -e GOARCH="$goarch" -e GOAMD64="$goamd64" -e ARTIFACT="$artifact" \
    -e VERSION="$version" -e OUTPUT="/work/$work/$output" \
    -v "$repo:/work" -w /work/agent "$image" sh "/work/$work/e2e/build-agent.sh"
}

build_agent "$AGENT_IMAGE" linux amd64 "" mirv-agent-linux-amd64 artifacts/0.5.0/mirv-agent-linux-amd64 0.5.0
build_agent "$AGENT_IMAGE" linux arm64 "" mirv-agent-linux-arm64 winbin/mirv-agent-linux-arm64 0.5.0
build_agent "$AGENT_IMAGE" windows amd64 v1 windows-amd64 winbin/mirv-agent-windows-amd64.exe 0.5.0
build_agent "$AGENT_LEGACY_IMAGE" windows amd64 v1 windows-legacy-amd64 winbin/mirv-agent-windows-legacy-amd64.exe 0.5.0
build_agent "$AGENT_IMAGE" linux amd64 "" mirv-agent-linux-amd64 artifacts-update/0.5.0/mirv-agent-linux-amd64 0.5.0
build_agent "$AGENT_IMAGE" linux amd64 "" mirv-agent-linux-amd64 artifacts-update/0.5.1/mirv-agent-linux-amd64 0.5.1
build_agent "$AGENT_IMAGE" linux amd64 "" mirv-agent-linux-amd64 artifacts-update/0.5.2/mirv-agent-linux-amd64 0.5.2
pass "agent test binaries built (linux amd64/arm64, windows modern/legacy)"

# Build packages in a root container, then drop privileges so outputs stay owned by the caller.
cat > "$repo/$work/e2e/build-packages.sh" <<'BUILDPACKAGES'
set -eu
WORKDIR=${WORKDIR:?}
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends dpkg-dev rpm nsis msitools wixl >/dev/null
run_build() { setpriv --reuid="${UID_HOST:?}" --regid="${GID_HOST:?}" --clear-groups "$@"; }
run_build sh agent/packaging/linux/build-packages.sh --version 0.5.0 --output "/work/$WORKDIR/packages" \
  --amd64 "/work/$WORKDIR/artifacts/0.5.0/mirv-agent-linux-amd64" --arm64 "/work/$WORKDIR/winbin/mirv-agent-linux-arm64"
run_build sh agent/packaging/linux/build-packages.sh --version 0.5.1 --output "/work/$WORKDIR/packages-051" \
  --amd64 "/work/$WORKDIR/artifacts/0.5.0/mirv-agent-linux-amd64" --arm64 "/work/$WORKDIR/winbin/mirv-agent-linux-arm64"
run_build sh agent/packaging/windows/build-packages.sh --version 0.5.0 --output "/work/$WORKDIR/winpkgs" \
  --modern "/work/$WORKDIR/winbin/mirv-agent-windows-amd64.exe" --legacy "/work/$WORKDIR/winbin/mirv-agent-windows-legacy-amd64.exe"
msi="/work/$WORKDIR/winpkgs/mirv-agent-0.5.0-x64.msi"
msiinfo export "$msi" Property | tr -d '\r' > "/work/$WORKDIR/telemetry/msi-property.tsv"
msiinfo export "$msi" CustomAction | tr -d '\r' > "/work/$WORKDIR/telemetry/msi-customaction.tsv"
msiinfo export "$msi" InstallExecuteSequence | tr -d '\r' > "/work/$WORKDIR/telemetry/msi-sequence.tsv"
grep -q '^SecureCustomProperties	WIX_DOWNGRADE_DETECTED;WIX_UPGRADE_DETECTED;URL;KEY;ORG;DEPARTMENT;LOCATION;BOOTSTRAP;EMBEDDED_BOOTSTRAP;REVOKE;CREDENTIALS$' "/work/$WORKDIR/telemetry/msi-property.tsv"
grep -q '^MsiHiddenProperties	.*KEY.*CustomActionData' "/work/$WORKDIR/telemetry/msi-property.tsv"
grep -q '^SetInstallAgentBootstrap	2099	InstallAgentBootstrap	install --bootstrap' "/work/$WORKDIR/telemetry/msi-customaction.tsv"
grep -q '^SetInstallAgentProperties	2099	InstallAgentProperties	install --url' "/work/$WORKDIR/telemetry/msi-customaction.tsv"
grep -q '^SetInstallAgentEmbedded	2099	InstallAgentEmbedded	install --bootstrap-base64' "/work/$WORKDIR/telemetry/msi-customaction.tsv"
grep -q '^InstallAgentBootstrap	3090	mirvAgentExe	\[CustomActionData\]' "/work/$WORKDIR/telemetry/msi-customaction.tsv"
grep -q '^InstallAgentProperties	3090	mirvAgentExe	\[CustomActionData\]' "/work/$WORKDIR/telemetry/msi-customaction.tsv"
grep -q '^InstallAgentEmbedded	3090	mirvAgentExe	\[CustomActionData\]' "/work/$WORKDIR/telemetry/msi-customaction.tsv"
if grep -Eq '^(StopAgent|UninstallAgent).*	3154	' "/work/$WORKDIR/telemetry/msi-customaction.tsv"; then
  echo "MSI uninstall custom action ignores failures" >&2
  exit 1
fi
dpkg-deb -c /work/$WORKDIR/packages/mirv-agent_0.5.0_amd64.deb | grep -q 'etc/mirv-agent/embedded-bootstrap.json'
dpkg-deb -c /work/$WORKDIR/packages/mirv-agent_0.5.0_arm64.deb | grep -q 'etc/mirv-agent/embedded-bootstrap.json'
rpm -qlp /work/$WORKDIR/packages/mirv-agent-0.5.0-1.x86_64.rpm | grep -q '^/etc/mirv-agent/embedded-bootstrap.json$'
awk -F '\t' '
  $1 == "SetInstallAgentBootstrap" { bset = $3 }
  $1 == "InstallAgentBootstrap" { brun = $3 }
  $1 == "SetInstallAgentProperties" { pset = $3 }
  $1 == "InstallAgentProperties" { prun = $3 }
  $1 == "SetInstallAgentEmbedded" { eset = $3 }
  $1 == "InstallAgentEmbedded" { erun = $3 }
  $1 == "StopAgent" { stop = $3 }
  $1 == "UninstallAgentRevoke" { urev = $3 }
  $1 == "UninstallAgentPreserve" { upres = $3 }
  $1 == "RemoveFiles" { rm = $3 }
  END {
    if (bset < 1 || brun <= bset || pset < 1 || prun <= pset || eset < 1 || erun <= eset || stop < 1 || urev < 1 || upres < 1 || stop >= rm || urev >= rm || upres >= rm) exit 1
  }' "/work/$WORKDIR/telemetry/msi-sequence.tsv"
BUILDPACKAGES
chmod 0755 "$repo/$work/e2e/build-packages.sh"
docker run --rm -u 0:0 -e HOME=/work/.work -e WORKDIR="$work" -e UID_HOST="$uid_host" -e GID_HOST="$gid_host" \
  -v "$repo:/work" -w /work "$AGENT_IMAGE" sh "/work/$work/e2e/build-packages.sh"
for file in \
  "$work/packages/mirv-agent_0.5.0_amd64.deb" \
  "$work/packages/mirv-agent_0.5.0_arm64.deb" \
  "$work/packages/mirv-agent-0.5.0-1.x86_64.rpm" \
  "$work/packages/mirv-agent-0.5.0-1.aarch64.rpm" \
  "$work/winpkgs/mirv-agent-setup-0.5.0-x64.exe" \
  "$work/winpkgs/mirv-agent-0.5.0-x64.msi" \
  "$work/winpkgs/mirv-agent-0.5.0-legacy-x64.msi"; do
  [ -s "$file" ] || fail "missing package $file"
done
python3 - "$repo/$work" <<'PYTEST'
import sys
from pathlib import Path
work=Path(sys.argv[1])
for name in ("winpkgs/mirv-agent-setup-0.5.0-x64.exe","winpkgs/mirv-agent-0.5.0-x64.msi","winpkgs/mirv-agent-0.5.0-legacy-x64.msi"):
    data=(work/name).read_bytes()
    marker=b"MIRV-BOOTSTRAP-BASE64-PLACEHOLDER-V1" if name.endswith(".msi") else b"MIRV-BOOTSTRAP-PLACEHOLDER-V1"
    if data.count(marker)!=1:
        raise SystemExit(f"{name}: placeholder marker not stored once")
PYTEST
pass "Linux DEB/RPM and Windows EXE/MSI packages built with embedded bootstrap placeholders"

# Copy artifacts served by the fake API and write unsigned manifests.
cp "$repo/$work/packages/mirv-agent_0.5.0_amd64.deb" "$repo/$work/artifacts/0.5.0/"
cp "$repo/$work/packages/mirv-agent-0.5.0-1.x86_64.rpm" "$repo/$work/artifacts/0.5.0/"
cp "$repo/$work/winpkgs/mirv-agent-setup-0.5.0-x64.exe" "$repo/$work/artifacts/0.5.0/"
cp "$repo/$work/winpkgs/mirv-agent-0.5.0-x64.msi" "$repo/$work/artifacts/0.5.0/"
cp "$repo/$work/artifacts/0.5.0/"* "$repo/$work/artifacts-update/0.5.0/"
python3 - "$repo/$work" <<'PYTEST'
import hashlib, json, os, shutil, sys
work = sys.argv[1]
def entry(root, version, artifact, os_name, arch, min_version="0.5.0", published="2026-01-01T00:00:00Z"):
    data = open(os.path.join(root, version, artifact), "rb").read()
    return {"version": version, "artifact": artifact, "os": os_name, "arch": arch,
            "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
            "min_version": min_version, "published_at": published}
artifacts = os.path.join(work, "artifacts")
releases = [
    entry(artifacts, "0.5.0", "mirv-agent-linux-amd64", "linux", "amd64"),
    entry(artifacts, "0.5.0", "mirv-agent_0.5.0_amd64.deb", "linux", "amd64"),
    entry(artifacts, "0.5.0", "mirv-agent-0.5.0-1.x86_64.rpm", "linux", "amd64"),
    entry(artifacts, "0.5.0", "mirv-agent-setup-0.5.0-x64.exe", "windows", "amd64"),
    entry(artifacts, "0.5.0", "mirv-agent-0.5.0-x64.msi", "windows", "amd64"),
]
with open(os.path.join(artifacts, "manifest.json"), "w", encoding="utf-8") as handle:
    json.dump({"schema_version": 1, "releases": releases}, handle, separators=(",", ":"))

bad = os.path.join(work, "bad-artifacts")
shutil.copytree(artifacts, bad)
bad_manifest = os.path.join(bad, "manifest.json")
data = json.load(open(bad_manifest, encoding="utf-8"))
data["releases"][0]["sha256"] = "0" * 64
json.dump(data, open(bad_manifest, "w", encoding="utf-8"), separators=(",", ":"))

malformed = os.path.join(work, "malformed-artifacts")
shutil.copytree(artifacts, malformed)
malformed_manifest = os.path.join(malformed, "manifest.json")
data = json.load(open(malformed_manifest, encoding="utf-8"))
del data["releases"][0]["sha256"]
json.dump(data, open(malformed_manifest, "w", encoding="utf-8"), separators=(",", ":"))

update = os.path.join(work, "artifacts-update")
update_releases = [entry(update, "0.5.0", "mirv-agent-linux-amd64", "linux", "amd64")]
update_releases.append(entry(update, "0.5.1", "mirv-agent-linux-amd64", "linux", "amd64",
                             min_version="0.5.0", published="2026-01-02T00:00:00Z"))
with open(os.path.join(update, "manifest.json"), "w", encoding="utf-8") as handle:
    json.dump({"schema_version": 1, "releases": update_releases}, handle, separators=(",", ":"))
update052 = os.path.join(work, "artifacts-update-052")
for version in ("0.5.1", "0.5.2"):
    os.makedirs(os.path.join(update052, version), exist_ok=True)
    shutil.copy2(os.path.join(update, version, "mirv-agent-linux-amd64"), os.path.join(update052, version, "mirv-agent-linux-amd64"))
update052_releases = [
    entry(update052, "0.5.1", "mirv-agent-linux-amd64", "linux", "amd64", published="2026-01-02T00:00:00Z"),
    entry(update052, "0.5.2", "mirv-agent-linux-amd64", "linux", "amd64", published="2026-01-03T00:00:00Z"),
]
with open(os.path.join(update052, "manifest.json"), "w", encoding="utf-8") as handle:
    json.dump({"schema_version": 1, "releases": update052_releases}, handle, separators=(",", ":"))
bad_update = os.path.join(work, "artifacts-update-bad")
shutil.copytree(update, bad_update)
bad_update_manifest = os.path.join(bad_update, "manifest.json")
bad_update_data = json.load(open(bad_update_manifest, encoding="utf-8"))
bad_update_data["releases"][1]["sha256"] = "0" * 64
json.dump(bad_update_data, open(bad_update_manifest, "w", encoding="utf-8"), separators=(",", ":"))
min_update = os.path.join(work, "artifacts-update-min")
shutil.copytree(update, min_update)
min_update_manifest = os.path.join(min_update, "manifest.json")
min_update_data = json.load(open(min_update_manifest, encoding="utf-8"))
min_update_data["releases"][1]["min_version"] = "0.5.1"
json.dump(min_update_data, open(min_update_manifest, "w", encoding="utf-8"), separators=(",", ":"))
PYTEST

cp cmd/mirv/agent_artifacts/install.sh "$repo/$work/e2e/install-test.sh"
cp cmd/mirv/agent_artifacts/install.ps1 "$repo/$work/e2e/install-test.ps1"
chmod 0755 "$repo/$work/e2e/install-test.sh"

# PowerShell parse and platform selection check when pwsh is available.
if command -v pwsh >/dev/null 2>&1; then
  python3 - "$repo/$work/e2e/install-test.ps1" "$repo/$work/artifacts/manifest.json" "$repo/$work/e2e/ps-test.ps1" <<'PYTEST'
import sys
source = open(sys.argv[1], encoding="utf-8").read()
start = source.index("Set-StrictMode")
end = source.index("if ($Uninstall)")
ps = source[start:end] + f"""
$manifest = Get-Content -Raw -LiteralPath '{sys.argv[2]}' | ConvertFrom-Json
$modern = Get-Release $manifest.releases "exe" "amd64" $false
$legacy = Get-Release $manifest.releases "exe" "amd64" $true
if ($null -eq $modern -or [string]$modern.artifact -notlike "mirv-agent-setup-*.exe") {{ Fail "modern EXE not selected" }}
if ($null -eq $legacy -or [string]$legacy.artifact -notlike "mirv-agent-setup-*.exe") {{ Fail "legacy EXE not selected" }}
Write-Output "PS_VALID_OK"
"""
open(sys.argv[3], "w", encoding="utf-8").write(ps)
PYTEST
  ps_out=$(cd "$repo" && pwsh -NoLogo -NoProfile -Command "
    \$errors = \$null; \$tokens = \$null
    [System.Management.Automation.Language.Parser]::ParseFile('$repo/$work/e2e/install-test.ps1', [ref]\$tokens, [ref]\$errors) | Out-Null
    if (\$errors.Count -gt 0) { exit 1 }
    & '$repo/$work/e2e/ps-test.ps1'
  " 2>&1) || fail "PowerShell installer check failed: $ps_out"
  echo "$ps_out" | grep -q PS_VALID_OK || fail "PowerShell installer selection check failed"
  pass "PowerShell script parses and selects unsigned installer catalog"
else
  echo "SKIP: pwsh not installed; PowerShell installer check skipped"
fi

# Binary installer container: negative artifact checks, install/upgrade/uninstall and MirvMon coexistence.
name="mirv-installer-bin-$$"
containers+=("$name")
cat > "$repo/$work/e2e/binary-test.sh" <<'CONTAINER'
set -eu
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends curl python3 ca-certificates passwd init-system-helpers procps dpkg >/dev/null
WORKDIR=${WORKDIR:?}
W="/work/$WORKDIR"
KEY=mirvk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA

# Coexistence stub for MirvMon Agent paths/service (must never be touched).
mkdir -p /opt/mirvmon-agent /etc/mirvmon-agent /var/lib/mirvmon-agent
cat > /opt/mirvmon-agent/mirvmon-agent <<'EOF'
#!/bin/sh
trap 'exit 0' TERM INT
while :; do sleep 60; done
EOF
chmod 0755 /opt/mirvmon-agent/mirvmon-agent
printf '%s\n' '{"api_url":"http://127.0.0.1:1/api/v1/metrics"}' > /etc/mirvmon-agent/config.json
chmod 0600 /etc/mirvmon-agent/config.json
/opt/mirvmon-agent/mirvmon-agent >/tmp/mirvmon.log 2>&1 &
MIRVMON_PID=$!

# Malformed manifest must fail before any artifact download or execution.
python3 /work/tests/mirv-agent-fake-server.py --artifacts "$W/malformed-artifacts" --port-file /tmp/malformedport >/tmp/fake-malformed.log 2>&1 &
BAD=$!
for i in $(seq 1 50); do [ -s /tmp/malformedport ] && break; sleep 0.1; done
BADPORT=$(cat /tmp/malformedport)
if sh "$W/e2e/install-test.sh" --url "http://127.0.0.1:$BADPORT" --key "$KEY" --format binary >/tmp/malformed-install.log 2>&1; then
  echo "malformed manifest was accepted" >&2; exit 1
fi
BAD_STATE=$(curl -fsS "http://127.0.0.1:$BADPORT/__state")
echo "$BAD_STATE" | grep -q '"manifest_downloads": 1'
echo "$BAD_STATE" | grep -q '"artifact_downloads": 0'
echo "$BAD_STATE" | grep -q '"enroll": 0'
kill $BAD || true

# Artifact checksum mismatch must fail before execution or enrollment.
python3 /work/tests/mirv-agent-fake-server.py --artifacts "$W/bad-artifacts" --port-file /tmp/badport >/tmp/fake-bad.log 2>&1 &
BAD=$!
for i in $(seq 1 50); do [ -s /tmp/badport ] && break; sleep 0.1; done
BADPORT=$(cat /tmp/badport)
if sh "$W/e2e/install-test.sh" --url "http://127.0.0.1:$BADPORT" --key "$KEY" --format binary >/tmp/bad-install.log 2>&1; then
  echo "checksum-mismatched artifact was accepted" >&2; exit 1
fi
BAD_STATE=$(curl -fsS "http://127.0.0.1:$BADPORT/__state")
echo "$BAD_STATE" | grep -q '"manifest_downloads": 1'
echo "$BAD_STATE" | grep -q '"artifact_downloads": 1'
echo "$BAD_STATE" | grep -q '"enroll": 0'
[ ! -e /opt/mirv-agent/mirv-agent ]
kill $BAD || true
echo "negative manifest/checksum checks passed"

python3 /work/tests/mirv-agent-fake-server.py --artifacts "$W/artifacts" --port-file /tmp/port >/tmp/fake.log 2>&1 &
FAKE=$!
for i in $(seq 1 50); do [ -s /tmp/port ] && break; sleep 0.1; done
PORT=$(cat /tmp/port)
sh "$W/e2e/install-test.sh" --url "http://127.0.0.1:$PORT" --key "$KEY" --format binary >/tmp/install.log
for i in $(seq 1 60); do
  STATE=$(curl -fsS "http://127.0.0.1:$PORT/__state")
  echo "$STATE" | grep -q '"snapshots": 1' && break
  sleep 0.5
done
echo "$STATE" | grep -q '"enroll": 1'
echo "$STATE" | grep -q '"snapshots": 1'
[ ! -e /etc/mirv-agent/bootstrap.json ]
[ "$(stat -c %a /etc/mirv-agent/config.json)" = 600 ]
[ "$(stat -c %U /etc/mirv-agent/config.json)" = mirv-agent ]
[ "$(stat -c %a /etc/systemd/system/mirv-agent.service)" = 644 ]
[ "$(stat -c %a /etc/systemd/system/mirv-agent-smbios.service)" = 644 ]
[ "$(stat -c %a /etc/systemd/system/mirv-agent-smbios.path)" = 644 ]
[ -x /etc/init.d/mirv-agent-smbios ]
ps -eo user:20,args | grep -Eq '^mirv-agent +/opt/mirv-agent/mirv-agent run'
cat /var/lib/mirv-agent/health.json | grep -q '"agent_version":"0.5.0"'
kill -0 $MIRVMON_PID
[ -f /etc/mirvmon-agent/config.json ]
[ "$(stat -c %a /etc/mirvmon-agent/config.json)" = 600 ]

# Upgrade preserves credentials and does not enroll again.
sh "$W/e2e/install-test.sh" --url "http://127.0.0.1:$PORT" --key "$KEY" --format binary >/tmp/upgrade.log
sleep 1
STATE=$(curl -fsS "http://127.0.0.1:$PORT/__state")
echo "$STATE" | grep -q '"enroll": 1'
CRED_BEFORE=$(grep -o 'mirva_[A-Za-z0-9_-]*' /etc/mirv-agent/config.json | head -n 1)

sh "$W/e2e/install-test.sh" --uninstall --preserve-credentials >/tmp/uninstall.log
[ -f /etc/mirv-agent/config.json ]
[ -f /var/lib/mirv-agent/queue.json ]
! pgrep -x mirv-agent >/dev/null
[ ! -e /etc/init.d/mirv-agent ]
[ ! -e /etc/init.d/mirv-agent-smbios ]
[ ! -e /etc/systemd/system/mirv-agent.service ]
[ ! -e /etc/systemd/system/mirv-agent-smbios.service ]
kill -0 $MIRVMON_PID
[ -f /etc/mirvmon-agent/config.json ]

sh "$W/e2e/install-test.sh" --uninstall --revoke-credentials >/tmp/revoke.log
[ ! -e /etc/mirv-agent/config.json ]
[ ! -e /var/lib/mirv-agent/queue.json ]
grep -q "$CRED_BEFORE" /etc/mirvmon-agent/config.json && echo "unexpected credential overlap" >&2 && exit 1 || true
kill -0 $MIRVMON_PID
kill $FAKE || true
kill $MIRVMON_PID || true
echo "binary installer e2e passed"
CONTAINER
if ! docker run --rm -u 0:0 --name "$name" -e WORKDIR="$work" -v "$repo:/work" -w /work "$AGENT_IMAGE" sh "/work/$work/e2e/binary-test.sh" 2>&1 | tee "$repo/$work/e2e/binary.log" | tail -40; then
  tail -80 "$repo/$work/e2e/binary.log" >&2
  fail "binary installer e2e failed"
fi
grep -q "binary installer e2e passed" "$repo/$work/e2e/binary.log" || fail "binary installer e2e incomplete"
pass "binary installer e2e (negative checks, install/upgrade/uninstall, coexistence)"

# Update container: unsigned manifest update from the configured server.
name="mirv-installer-update-$$"
containers+=("$name")
cat > "$repo/$work/e2e/update-test.sh" <<'CONTAINER'
set -eu
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends curl python3 ca-certificates passwd init-system-helpers procps dpkg >/dev/null
W="/work/WORKDIR"
python3 /work/tests/mirv-agent-fake-server.py --artifacts "$W/artifacts-update" --port-file /tmp/port \
  --update-version 0.5.1 --update-artifact mirv-agent-linux-amd64 >/tmp/fake.log 2>&1 &
FAKE=$!
for i in $(seq 1 50); do [ -s /tmp/port ] && break; sleep 0.1; done
PORT=$(cat /tmp/port)
KEY=mirvk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
sh "$W/e2e/install-test.sh" --url "http://127.0.0.1:$PORT" --key "$KEY" --format binary >/tmp/install.log
for i in $(seq 1 60); do
  STATE=$(curl -fsS "http://127.0.0.1:$PORT/__state")
  echo "$STATE" | grep -q '"snapshots": 1' && break
  sleep 0.5
done
echo "$STATE" | grep -q '"snapshots": 1'
CRED_BEFORE=$(grep -o 'mirva_[A-Za-z0-9_-]*' /etc/mirv-agent/config.json | head -n 1)
AGENT_BEFORE=$(grep -o '"agent_id":"[^"]*"' /etc/mirv-agent/config.json | head -n 1)
[ "$(/opt/mirv-agent/mirv-agent version | awk '{print $1}')" = "0.5.0" ]
for i in $(seq 1 160); do
  STATE=$(curl -fsS "http://127.0.0.1:$PORT/__state")
  echo "$STATE" | grep -q '"update_reported": true' && break
  sleep 0.5
done
echo "$STATE" | grep -q '"update_reported": true'
echo "$STATE" | grep -q '"update_downloads": 1'
[ "$(/opt/mirv-agent/mirv-agent version | awk '{print $1}')" = "0.5.1" ]
cat /var/lib/mirv-agent/health.json | grep -q '"agent_version":"0.5.1"'
CRED_AFTER=$(grep -o 'mirva_[A-Za-z0-9_-]*' /etc/mirv-agent/config.json | head -n 1)
AGENT_AFTER=$(grep -o '"agent_id":"[^"]*"' /etc/mirv-agent/config.json | head -n 1)
[ "$CRED_BEFORE" = "$CRED_AFTER" ]
[ "$AGENT_BEFORE" = "$AGENT_AFTER" ]
[ -f /var/lib/mirv-agent/update-state.json ]
grep -q '"state":"succeeded"' /var/lib/mirv-agent/update-state.json
[ -x /opt/mirv-agent/mirv-agent.previous ]
[ "$(/opt/mirv-agent/mirv-agent.previous version | awk '{print $1}')" = "0.5.0" ]
ps -eo user:20,args | grep -Eq '^mirv-agent +/opt/mirv-agent/mirv-agent run'
kill $FAKE || true
echo "update installer e2e passed"
CONTAINER
sed -i "s#WORKDIR#$work#" "$repo/$work/e2e/update-test.sh"
if ! docker run --rm -u 0:0 --name "$name" -v "$repo:/work" -w /work "$AGENT_IMAGE" sh "/work/$work/e2e/update-test.sh" 2>&1 | tee "$repo/$work/e2e/update.log" | tail -60; then
  tail -120 "$repo/$work/e2e/update.log" >&2
  fail "update e2e failed"
fi
grep -q "update installer e2e passed" "$repo/$work/e2e/update.log" || fail "update installer e2e incomplete"
pass "unsigned update e2e from configured server (version, hash, restart, backup, credential config preserved)"

# Update container: 0.5.1 -> 0.5.2 from configured server preserves data/credentials.
name="mirv-installer-update-052-$$"
containers+=("$name")
cat > "$repo/$work/e2e/update-052-test.sh" <<'CONTAINER'
set -eu
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends curl python3 ca-certificates passwd init-system-helpers procps dpkg >/dev/null
W="/work/WORKDIR"
python3 /work/tests/mirv-agent-fake-server.py --artifacts "$W/artifacts-update-052" --port-file /tmp/port \
  --update-version 0.5.2 --update-artifact mirv-agent-linux-amd64 >/tmp/fake.log 2>&1 &
FAKE=$!
for i in $(seq 1 50); do [ -s /tmp/port ] && break; sleep 0.1; done
PORT=$(cat /tmp/port)
KEY=mirvk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
sh "$W/e2e/install-test.sh" --url "http://127.0.0.1:$PORT" --key "$KEY" --format binary >/tmp/install.log
for i in $(seq 1 60); do
  STATE=$(curl -fsS "http://127.0.0.1:$PORT/__state")
  echo "$STATE" | grep -q '"snapshots": 1' && break
  sleep 0.5
done
echo "$STATE" | grep -q '"snapshots": 1'
CRED_BEFORE=$(grep -o 'mirva_[A-Za-z0-9_-]*' /etc/mirv-agent/config.json | head -n 1)
AGENT_BEFORE=$(grep -o '"agent_id":"[^"]*"' /etc/mirv-agent/config.json | head -n 1)
[ "$(/opt/mirv-agent/mirv-agent version | awk '{print $1}')" = "0.5.1" ]
[ -f /var/lib/mirv-agent/queue.json ]
for i in $(seq 1 160); do
  STATE=$(curl -fsS "http://127.0.0.1:$PORT/__state")
  echo "$STATE" | grep -q '"update_reported": true' && break
  sleep 0.5
done
echo "$STATE" | grep -q '"update_reported": true'
echo "$STATE" | grep -q '"update_downloads": 1'
[ "$(/opt/mirv-agent/mirv-agent version | awk '{print $1}')" = "0.5.2" ]
cat /var/lib/mirv-agent/health.json | grep -q '"agent_version":"0.5.2"'
CRED_AFTER=$(grep -o 'mirva_[A-Za-z0-9_-]*' /etc/mirv-agent/config.json | head -n 1)
AGENT_AFTER=$(grep -o '"agent_id":"[^"]*"' /etc/mirv-agent/config.json | head -n 1)
[ "$CRED_BEFORE" = "$CRED_AFTER" ]
[ "$AGENT_BEFORE" = "$AGENT_AFTER" ]
[ -f /var/lib/mirv-agent/queue.json ]
grep -q '"state":"succeeded"' /var/lib/mirv-agent/update-state.json
[ -x /opt/mirv-agent/mirv-agent.previous ]
[ "$(/opt/mirv-agent/mirv-agent.previous version | awk '{print $1}')" = "0.5.1" ]
ps -eo user:20,args | grep -Eq '^mirv-agent +/opt/mirv-agent/mirv-agent run'
kill $FAKE || true
echo "update 0.5.1 to 0.5.2 installer e2e passed"
CONTAINER
sed -i "s#WORKDIR#$work#" "$repo/$work/e2e/update-052-test.sh"
if ! docker run --rm -u 0:0 --name "$name" -v "$repo:/work" -w /work "$AGENT_IMAGE" sh "/work/$work/e2e/update-052-test.sh" 2>&1 | tee "$repo/$work/e2e/update-052.log" | tail -60; then
  tail -120 "$repo/$work/e2e/update-052.log" >&2
  fail "0.5.1 to 0.5.2 update e2e failed"
fi
grep -q "update 0.5.1 to 0.5.2 installer e2e passed" "$repo/$work/e2e/update-052.log" || fail "0.5.1 to 0.5.2 update e2e incomplete"
pass "unsigned 0.5.1 -> 0.5.2 update e2e preserves config, credentials and rollback"

# Negative update container: bad artifact digest must fail without replacing.
name="mirv-installer-update-bad-$$"
containers+=("$name")
cat > "$repo/$work/e2e/update-bad-test.sh" <<'CONTAINER'
set -eu
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends curl python3 ca-certificates passwd init-system-helpers procps dpkg >/dev/null
W="/work/WORKDIR"
python3 /work/tests/mirv-agent-fake-server.py --artifacts "$W/artifacts-update-bad" --port-file /tmp/port \
  --update-version 0.5.1 --update-artifact mirv-agent-linux-amd64 >/tmp/fake.log 2>&1 &
FAKE=$!
for i in $(seq 1 50); do [ -s /tmp/port ] && break; sleep 0.1; done
PORT=$(cat /tmp/port)
KEY=mirvk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
sh "$W/e2e/install-test.sh" --url "http://127.0.0.1:$PORT" --key "$KEY" --format binary >/tmp/install.log
for i in $(seq 1 60); do
  STATE=$(curl -fsS "http://127.0.0.1:$PORT/__state")
  echo "$STATE" | grep -q '"snapshots": 1' && break
  sleep 0.5
done
for i in $(seq 1 80); do
  STATE=$(curl -fsS "http://127.0.0.1:$PORT/__state")
  echo "$STATE" | grep -q '"update_reported": true' && break
  sleep 0.5
done
echo "$STATE" | grep -q '"update_reported": true'
echo "$STATE" | grep -q '"update_downloads": 1'
[ "$(/opt/mirv-agent/mirv-agent version | awk '{print $1}')" = "0.5.0" ]
cat /var/lib/mirv-agent/health.json | grep -q '"agent_version":"0.5.0"'
grep -q '"state":"failed"' /var/lib/mirv-agent/update-state.json
grep -q '"detail_code":"checksum_mismatch"' /var/lib/mirv-agent/update-state.json
[ ! -e /opt/mirv-agent/mirv-agent.previous ]
ps -eo user:20,args | grep -Eq '^mirv-agent +/opt/mirv-agent/mirv-agent run'
kill $FAKE || true
echo "negative update installer e2e passed"
CONTAINER
sed -i "s#WORKDIR#$work#" "$repo/$work/e2e/update-bad-test.sh"
if ! docker run --rm -u 0:0 --name "$name" -v "$repo:/work" -w /work "$AGENT_IMAGE" sh "/work/$work/e2e/update-bad-test.sh" 2>&1 | tee "$repo/$work/e2e/update-bad.log" | tail -60; then
  tail -120 "$repo/$work/e2e/update-bad.log" >&2
  fail "negative update e2e failed"
fi
grep -q "negative update installer e2e passed" "$repo/$work/e2e/update-bad.log" || fail "negative update installer e2e incomplete"
pass "negative update e2e rejects checksum mismatch and keeps installed agent/version"

# Negative update container: an incompatible min_version must fail before download.
name="mirv-installer-update-min-$$"
containers+=("$name")
cat > "$repo/$work/e2e/update-min-test.sh" <<'CONTAINER'
set -eu
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends curl python3 ca-certificates passwd init-system-helpers procps dpkg >/dev/null
W="/work/WORKDIR"
python3 /work/tests/mirv-agent-fake-server.py --artifacts "$W/artifacts-update-min" --port-file /tmp/port \
  --update-version 0.5.1 --update-artifact mirv-agent-linux-amd64 >/tmp/fake.log 2>&1 &
FAKE=$!
for i in $(seq 1 50); do [ -s /tmp/port ] && break; sleep 0.1; done
PORT=$(cat /tmp/port)
KEY=mirvk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
sh "$W/e2e/install-test.sh" --url "http://127.0.0.1:$PORT" --key "$KEY" --format binary >/tmp/install.log
for i in $(seq 1 60); do
  STATE=$(curl -fsS "http://127.0.0.1:$PORT/__state")
  echo "$STATE" | grep -q '"snapshots": 1' && break
  sleep 0.5
done
for i in $(seq 1 80); do
  STATE=$(curl -fsS "http://127.0.0.1:$PORT/__state")
  echo "$STATE" | grep -q '"update_reported": true' && break
  sleep 0.5
done
echo "$STATE" | grep -q '"update_reported": true'
echo "$STATE" | grep -q '"update_downloads": 0'
echo "$STATE" | grep -q '"detail_code": "min_version_not_met"'
[ "$(/opt/mirv-agent/mirv-agent version | awk '{print $1}')" = "0.5.0" ]
cat /var/lib/mirv-agent/health.json | grep -q '"agent_version":"0.5.0"'
[ ! -e /opt/mirv-agent/mirv-agent.previous ]
ps -eo user:20,args | grep -Eq '^mirv-agent +/opt/mirv-agent/mirv-agent run'
kill $FAKE || true
echo "min-version negative update installer e2e passed"
CONTAINER
sed -i "s#WORKDIR#$work#" "$repo/$work/e2e/update-min-test.sh"
if ! docker run --rm -u 0:0 --name "$name" -v "$repo:/work" -w /work "$AGENT_IMAGE" sh "/work/$work/e2e/update-min-test.sh" 2>&1 | tee "$repo/$work/e2e/update-min.log" | tail -60; then
  tail -120 "$repo/$work/e2e/update-min.log" >&2
  fail "min-version negative update e2e failed"
fi
grep -q "min-version negative update installer e2e passed" "$repo/$work/e2e/update-min.log" || fail "min-version negative update installer e2e incomplete"
pass "negative update e2e rejects incompatible min_version before download"

# DEB container.
name="mirv-installer-deb-$$"
containers+=("$name")
cat > "$repo/$work/e2e/deb-test.sh" <<'CONTAINER'
set -eu
diagnose() {
  rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "container script failed: exit $rc" >&2
    for f in /tmp/install.log /tmp/upgrade.log /tmp/uninstall.log /tmp/revoke.log /tmp/deb-*.log /tmp/rpm-*.log /tmp/fake.log; do
      if [ -f "$f" ]; then echo "===== $f" >&2; cat "$f" >&2; fi
    done
    ps -ef >&2 || true
    ls -la /etc/init.d /etc/mirv-agent /opt/mirv-agent /var/lib/mirv-agent /run/mirv-agent* >&2 || true
  fi
  exit "$rc"
}
trap diagnose EXIT
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends curl python3 ca-certificates passwd init-system-helpers procps dpkg >/dev/null
W="/work/WORKDIR"
KEY=mirvk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
python3 /work/tests/mirv-agent-fake-server.py --artifacts "$W/artifacts" --port-file /tmp/port >/tmp/fake.log 2>&1 &
FAKE=$!
for i in $(seq 1 50); do [ -s /tmp/port ] && break; sleep 0.1; done
PORT=$(cat /tmp/port)
KEY=mirvk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
sh "$W/e2e/install-test.sh" --url "http://127.0.0.1:$PORT" --key "$KEY" --format deb >/tmp/deb-install.log
for i in $(seq 1 60); do
  STATE=$(curl -fsS "http://127.0.0.1:$PORT/__state")
  echo "$STATE" | grep -q '"snapshots": 1' && break
  sleep 0.5
done
echo "$STATE" | grep -q '"enroll": 1'
[ ! -e /etc/mirv-agent/bootstrap.json ]
[ "$(stat -c %a /etc/mirv-agent/config.json)" = 600 ]
[ "$(stat -c %U /etc/mirv-agent/config.json)" = mirv-agent ]
dpkg -i "$W/packages-051/mirv-agent_0.5.1_amd64.deb" >/tmp/deb-upgrade.log
sleep 1
STATE=$(curl -fsS "http://127.0.0.1:$PORT/__state")
echo "$STATE" | grep -q '"enroll": 1'
[ -x /etc/init.d/mirv-agent-smbios ]
dpkg -r mirv-agent >/tmp/deb-remove.log
[ -f /etc/mirv-agent/config.json ]
[ -f /var/lib/mirv-agent/queue.json ]
! pgrep -x mirv-agent >/dev/null
dpkg -P mirv-agent >/tmp/deb-purge.log
[ ! -e /etc/mirv-agent ]
[ ! -e /etc/init.d/mirv-agent-smbios ]
[ ! -e /var/lib/mirv-agent ]
kill $FAKE || true
echo "deb installer e2e passed"
CONTAINER
sed -i "s#WORKDIR#$work#" "$repo/$work/e2e/deb-test.sh"
if ! docker run --rm -u 0:0 --name "$name" -v "$repo:/work" -w /work "$AGENT_IMAGE" sh "/work/$work/e2e/deb-test.sh" 2>&1 | tee "$repo/$work/e2e/deb.log" | tail -40; then
  tail -80 "$repo/$work/e2e/deb.log" >&2
  fail "DEB installer e2e failed"
fi
grep -q "deb installer e2e passed" "$repo/$work/e2e/deb.log" || fail "DEB installer e2e incomplete"
pass "DEB installer e2e (preseed, upgrade, remove preserve, purge revoke)"

# RPM container.
name="mirv-installer-rpm-$$"
containers+=("$name")
cat > "$repo/$work/e2e/rpm-test.sh" <<'CONTAINER'
set -eu
diagnose() {
  rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "container script failed: exit $rc" >&2
    for f in /tmp/install.log /tmp/upgrade.log /tmp/uninstall.log /tmp/revoke.log /tmp/deb-*.log /tmp/rpm-*.log /tmp/fake.log; do
      if [ -f "$f" ]; then echo "===== $f" >&2; cat "$f" >&2; fi
    done
    ps -ef >&2 || true
    ls -la /etc/init.d /etc/mirv-agent /opt/mirv-agent /var/lib/mirv-agent /run/mirv-agent* >&2 || true
  fi
  exit "$rc"
}
trap diagnose EXIT
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends curl python3 ca-certificates passwd init-system-helpers procps rpm >/dev/null
# Debian's rpmdb does not know apt-installed ca-certificates; skip dependency
# resolution only inside this isolated package-script test container.
printf '%s\n' '#!/bin/sh' 'exec /usr/bin/rpm --nodeps "$@"' > /usr/local/bin/rpm
chmod 0755 /usr/local/bin/rpm
W="/work/WORKDIR"
python3 /work/tests/mirv-agent-fake-server.py --artifacts "$W/artifacts" --port-file /tmp/port >/tmp/fake.log 2>&1 &
FAKE=$!
for i in $(seq 1 50); do [ -s /tmp/port ] && break; sleep 0.1; done
PORT=$(cat /tmp/port)
KEY=mirvk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
sh "$W/e2e/install-test.sh" --url "http://127.0.0.1:$PORT" --key "$KEY" --format rpm >/tmp/rpm-install.log 2>&1
for i in $(seq 1 60); do
  STATE=$(curl -fsS "http://127.0.0.1:$PORT/__state")
  echo "$STATE" | grep -q '"snapshots": 1' && break
  sleep 0.5
done
echo "$STATE" | grep -q '"enroll": 1'
[ ! -e /etc/mirv-agent/bootstrap.json ]
[ "$(stat -c %a /etc/mirv-agent/config.json)" = 600 ]
[ -x /etc/init.d/mirv-agent-smbios ]
rpm -Uvh --nodeps "$W/packages-051/mirv-agent-0.5.1-1.x86_64.rpm" >/tmp/rpm-upgrade.log 2>&1
sleep 1
STATE=$(curl -fsS "http://127.0.0.1:$PORT/__state")
echo "$STATE" | grep -q '"enroll": 1'
rpm -e --nodeps mirv-agent >/tmp/rpm-remove.log 2>&1
[ -f /etc/mirv-agent/config.json ]
[ -f /var/lib/mirv-agent/queue.json ]
! pgrep -x mirv-agent >/dev/null
rpm -ivh --nodeps "$W/packages/mirv-agent-0.5.0-1.x86_64.rpm" >/tmp/rpm-reinstall.log 2>&1
MIRV_AGENT_UNINSTALL_CREDENTIALS=revoke rpm -e --nodeps mirv-agent >/tmp/rpm-revoke.log 2>&1
[ ! -e /etc/mirv-agent ]
[ ! -e /etc/init.d/mirv-agent-smbios ]
[ ! -e /var/lib/mirv-agent ]
kill $FAKE || true
echo "rpm installer e2e passed"
CONTAINER
sed -i "s#WORKDIR#$work#" "$repo/$work/e2e/rpm-test.sh"
if ! docker run --rm -u 0:0 --name "$name" -v "$repo:/work" -w /work "$AGENT_IMAGE" sh "/work/$work/e2e/rpm-test.sh" 2>&1 | tee "$repo/$work/e2e/rpm.log" | tail -40; then
  tail -120 "$repo/$work/e2e/rpm.log" >&2
  fail "RPM installer e2e failed"
fi
grep -q "rpm installer e2e passed" "$repo/$work/e2e/rpm.log" || fail "RPM installer e2e incomplete"
pass "RPM installer e2e (preseed, upgrade, remove preserve, revoke)"

echo "PASS: MIRV Agent installer smoke suite"
