#!/usr/bin/env bash
# End-to-end installer smoke test for MIRV Agent (TMS #223).
# Uses isolated loopback fake API containers, never touches the host.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
work=".work/agent-installer-smoke-$$"
rm -rf "$work"
mkdir -p "$work/bin" "$work/e2e" "$work/artifacts/0.5.0" "$work/packages" "$work/packages-051" "$work/winpkgs" "$work/winbin" "$work/telemetry"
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
pass "static script, atomic replacement, MSI failure and no-listener checks"

# Build offline signing tool.
docker run --rm -u "$uid_host:$gid_host" \
  -e HOME=/work/.work -e GOCACHE=/work/.work/gocache -e GOMODCACHE=/work/.work/gomodcache \
  -v "$repo:/work" -w /work/agent "$AGENT_IMAGE" sh -ec \
  "go build -trimpath -buildvcs=false -o /work/$work/bin/mirv-agentsign ./cmd/mirv-agentsign"

sign="$repo/$work/bin/mirv-agentsign"
"$sign" keygen --key-id test-key --private-key "$repo/$work/e2e/test.key" > "$repo/$work/e2e/keyring.json"
pub=$(sed -n 's/.*"public_key":"\([^"]*\)".*/\1/p' "$repo/$work/e2e/keyring.json")
keyring_json='[{"key_id":"test-key","public_key":"'"$pub"'"}]'
cat > "$repo/$work/e2e/build-agent.sh" <<'BUILDSCRIPT'
#!/bin/sh
set -eu
[ -z "${GOAMD64:-}" ] || export GOAMD64
CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" go build -trimpath -buildvcs=false \
  -ldflags "-s -w -X github.com/mirivlad/MIRV/agent/internal/buildinfo.Version=0.5.0 -X github.com/mirivlad/MIRV/agent/internal/buildinfo.Commit=test -X github.com/mirivlad/MIRV/agent/internal/buildinfo.BuildTime=2026-12-25T00:00:00Z -X github.com/mirivlad/MIRV/agent/internal/buildinfo.Artifact=$ARTIFACT -X 'github.com/mirivlad/MIRV/agent/internal/update.embeddedPublicKeysOverride=$KEYRING_JSON' -X 'github.com/mirivlad/MIRV/agent/internal/update.embeddedMinimumVersionOverride=0.5.0'" \
  -o "$OUTPUT" ./cmd/mirv-agent
BUILDSCRIPT
chmod 0755 "$repo/$work/e2e/build-agent.sh"

build_agent() {
  image=$1 goos=$2 goarch=$3 goamd64=$4 artifact=$5 output=$6
  docker run --rm -u "$uid_host:$gid_host" \
    -e HOME=/work/.work -e GOCACHE=/work/.work/gocache -e GOMODCACHE=/work/.work/gomodcache \
    -e KEYRING_JSON="$keyring_json" -e GOOS="$goos" -e GOARCH="$goarch" -e GOAMD64="$goamd64" -e ARTIFACT="$artifact" \
    -e OUTPUT="/work/$work/$output" \
    -v "$repo:/work" -w /work/agent "$image" sh "/work/$work/e2e/build-agent.sh"
}

build_agent "$AGENT_IMAGE" linux amd64 "" mirv-agent-linux-amd64 artifacts/0.5.0/mirv-agent-linux-amd64
build_agent "$AGENT_IMAGE" linux arm64 "" mirv-agent-linux-arm64 winbin/mirv-agent-linux-arm64
build_agent "$AGENT_IMAGE" windows amd64 v1 windows-amd64 winbin/mirv-agent-windows-amd64.exe
build_agent "$AGENT_LEGACY_IMAGE" windows amd64 v1 windows-legacy-amd64 winbin/mirv-agent-windows-legacy-amd64.exe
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
grep -q '^SecureCustomProperties	WIX_DOWNGRADE_DETECTED;WIX_UPGRADE_DETECTED;URL;KEY;ORG;DEPARTMENT;LOCATION;BOOTSTRAP;REVOKE;CREDENTIALS$' "/work/$WORKDIR/telemetry/msi-property.tsv"
grep -q '^MsiHiddenProperties	.*KEY.*CustomActionData' "/work/$WORKDIR/telemetry/msi-property.tsv"
grep -q '^SetInstallAgentBootstrap	2099	InstallAgentBootstrap	install --bootstrap' "/work/$WORKDIR/telemetry/msi-customaction.tsv"
grep -q '^SetInstallAgentProperties	2099	InstallAgentProperties	install --url' "/work/$WORKDIR/telemetry/msi-customaction.tsv"
grep -q '^InstallAgentBootstrap	3090	mirvAgentExe	\[CustomActionData\]' "/work/$WORKDIR/telemetry/msi-customaction.tsv"
grep -q '^InstallAgentProperties	3090	mirvAgentExe	\[CustomActionData\]' "/work/$WORKDIR/telemetry/msi-customaction.tsv"
if grep -Eq '^(StopAgent|UninstallAgent).*	3154	' "/work/$WORKDIR/telemetry/msi-customaction.tsv"; then
  echo "MSI uninstall custom action ignores failures" >&2
  exit 1
fi
awk -F '\t' '
  $1 == "SetInstallAgentBootstrap" { bset = $3 }
  $1 == "InstallAgentBootstrap" { brun = $3 }
  $1 == "SetInstallAgentProperties" { pset = $3 }
  $1 == "InstallAgentProperties" { prun = $3 }
  $1 == "StopAgent" { stop = $3 }
  $1 == "UninstallAgentRevoke" { urev = $3 }
  $1 == "UninstallAgentPreserve" { upres = $3 }
  $1 == "RemoveFiles" { rm = $3 }
  END {
    if (bset < 1 || brun <= bset || pset < 1 || prun <= pset || stop < 1 || urev < 1 || upres < 1 || stop >= rm || urev >= rm || upres >= rm) exit 1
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
pass "Linux DEB/RPM and Windows EXE/MSI packages built"

# Copy artifact names served by the fake API and sign each one.
cp "$repo/$work/packages/mirv-agent_0.5.0_amd64.deb" "$repo/$work/artifacts/0.5.0/"
cp "$repo/$work/packages/mirv-agent-0.5.0-1.x86_64.rpm" "$repo/$work/artifacts/0.5.0/"
sign_artifact() {
  file=$1 artifact=$2 os=$3 arch=$4 out=$5
  "$sign" sign --private-key "$repo/$work/e2e/test.key" --key-id test-key \
    --artifact-file "$repo/$file" --artifact "$artifact" --version 0.5.0 --os "$os" --arch "$arch" \
    --min-version 0.5.0 --published-at 2026-01-01T00:00:00Z > "$repo/$out"
}
sign_artifact "$work/artifacts/0.5.0/mirv-agent-linux-amd64" mirv-agent-linux-amd64 linux amd64 "$work/e2e/release-bin.json"
sign_artifact "$work/artifacts/0.5.0/mirv-agent_0.5.0_amd64.deb" mirv-agent_0.5.0_amd64.deb linux amd64 "$work/e2e/release-deb.json"
sign_artifact "$work/artifacts/0.5.0/mirv-agent-0.5.0-1.x86_64.rpm" mirv-agent-0.5.0-1.x86_64.rpm linux amd64 "$work/e2e/release-rpm.json"
sign_artifact "$work/winpkgs/mirv-agent-setup-0.5.0-x64.exe" mirv-agent-setup-0.5.0-x64.exe windows amd64 "$work/e2e/release-exe.json"
sign_artifact "$work/winpkgs/mirv-agent-0.5.0-x64.msi" mirv-agent-0.5.0-x64.msi windows amd64 "$work/e2e/release-msi.json"
python3 - "$repo/$work/e2e" "$repo/$work/artifacts/manifest.json" <<'PY'
import json, os, sys
root, output = sys.argv[1], sys.argv[2]
releases = [json.load(open(os.path.join(root, name))) for name in
            ("release-bin.json", "release-deb.json", "release-rpm.json", "release-exe.json", "release-msi.json")]
json.dump({"schema_version": 1, "releases": releases}, open(output, "w"), separators=(",", ":"))
PY
cp -r "$repo/$work/artifacts" "$repo/$work/bad-artifacts"
python3 - "$repo/$work/bad-artifacts/manifest.json" <<'PY'
import json, sys
path = sys.argv[1]
data = json.load(open(path))
for release in data["releases"]:
    sig = release["signature"]
    pos = 10
    replacement = "A" if sig[pos] != "A" else "B"
    release["signature"] = sig[:pos] + replacement + sig[pos + 1:]
json.dump(data, open(path, "w"), separators=(",", ":"))
PY

sed "s/mirv-agent-2026-01/test-key/; s#qoDi6R+CA8+RUxiRGx3XFOcNhPFxTq/SCOhKGyrqE7k=#$pub#" \
  cmd/mirv/agent_artifacts/install.sh > "$repo/$work/e2e/install-test.sh"
sed "s/mirv-agent-2026-01/test-key/; s#qoDi6R+CA8+RUxiRGx3XFOcNhPFxTq/SCOhKGyrqE7k=#$pub#" \
  cmd/mirv/agent_artifacts/install.ps1 > "$repo/$work/e2e/install-test.ps1"
chmod 0755 "$repo/$work/e2e/install-test.sh"

# PowerShell verifier check when pwsh is available (CI ubuntu-latest provides it).
if command -v pwsh >/dev/null 2>&1; then
  python3 - "$repo/$work/e2e/install-test.ps1" "$repo/$work/e2e/release-bin.json" "$repo/$work/e2e/ps-test.ps1" <<'PY'
import sys
source = open(sys.argv[1]).read()
start = source.index("Set-StrictMode")
end = source.index("if ($Uninstall)")
ps = source[start:end] + """
$release = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot "release-bin.json") | ConvertFrom-Json
Verify-ManifestRelease $release
Write-Output "PS_VALID_OK"
$bad = $release.PSObject.Copy()
$bad.version = "9.9.9"
try { Verify-ManifestRelease $bad; Write-Output "PS_BAD_ACCEPTED"; exit 1 } catch { Write-Output "PS_BAD_REJECTED" }
"""
open(sys.argv[3], "w").write(ps)
PY
  ps_out=$(cd "$repo" && pwsh -NoLogo -NoProfile -Command "
    \$errors = \$null; \$tokens = \$null
    [System.Management.Automation.Language.Parser]::ParseFile('$repo/$work/e2e/install-test.ps1', [ref]\$tokens, [ref]\$errors) | Out-Null
    if (\$errors.Count -gt 0) { exit 1 }
    & '$repo/$work/e2e/ps-test.ps1'
  " 2>&1) || fail "PowerShell signature verifier failed: $ps_out"
  echo "$ps_out" | grep -q PS_VALID_OK || fail "PowerShell verifier did not accept valid manifest"
  echo "$ps_out" | grep -q PS_BAD_REJECTED || fail "PowerShell verifier did not reject tampered manifest"
  pass "PowerShell script parses and verifies Ed25519 manifest signatures"
else
  echo "SKIP: pwsh not installed; PowerShell signature verifier check skipped"
fi

# Binary installer container: negative signature, install/upgrade/uninstall and MirvMon coexistence.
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

# Tampered manifest must fail before any artifact download or execution.
python3 /work/tests/mirv-agent-fake-server.py --artifacts "$W/bad-artifacts" --port-file /tmp/badport >/tmp/fake-bad.log 2>&1 &
BAD=$!
for i in $(seq 1 50); do [ -s /tmp/badport ] && break; sleep 0.1; done
BADPORT=$(cat /tmp/badport)
if sh "$W/e2e/install-test.sh" --url "http://127.0.0.1:$BADPORT" --key "$KEY" --format binary >/tmp/bad-install.log 2>&1; then
  echo "tampered manifest was accepted" >&2; exit 1
fi
BAD_STATE=$(curl -fsS "http://127.0.0.1:$BADPORT/__state")
echo "$BAD_STATE" | grep -q '"manifest_downloads": 1'
echo "$BAD_STATE" | grep -q '"artifact_downloads": 0'
echo "$BAD_STATE" | grep -q '"enroll": 0'
kill $BAD || true
echo "negative signature check passed"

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
[ ! -e /etc/systemd/system/mirv-agent.service ]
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
pass "binary installer e2e (signature negative, install/upgrade/uninstall, coexistence)"

# DEB container.
name="mirv-installer-deb-$$"
containers+=("$name")
cat > "$repo/$work/e2e/deb-test.sh" <<'CONTAINER'
set -eu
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
dpkg -r mirv-agent >/tmp/deb-remove.log
[ -f /etc/mirv-agent/config.json ]
[ -f /var/lib/mirv-agent/queue.json ]
! pgrep -x mirv-agent >/dev/null
dpkg -P mirv-agent >/tmp/deb-purge.log
[ ! -e /etc/mirv-agent ]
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
