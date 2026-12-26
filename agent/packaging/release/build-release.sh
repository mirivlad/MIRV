#!/usr/bin/env bash
# Build, sign and stage MIRV Agent release artifacts using the existing
# reproducible build, packaging scripts, mirv-agentsign and artifact catalog.
# Run only from an explicitly authorized manual release workflow or a test.
set -euo pipefail
umask 022

script_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../../.." && pwd)
agent_image=${AGENT_IMAGE:-golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0}
agent_legacy_image=${AGENT_LEGACY_IMAGE:-golang:1.20.14-bookworm@sha256:9fa9101141c01e9440216d32eb2b380b3c3079bea07aeab3546020cc91b3662c}

fail() { echo "agent release build failed: $*" >&2; exit 1; }
usage() {
  cat >&2 <<'EOF'
Usage: build-release.sh --version VERSION --commit SHA --key-id ID --private-key FILE --output DIR
                        [--keyring-output FILE] [--context DIR] [--min-version VERSION]
                        [--published-at RFC3339]
EOF
  exit 2
}

version="" commit="" key_id="" private_key="" output="" keyring_output="" context="" min_version="" published_at=""
while [ $# -gt 0 ]; do
  case "$1" in
    --version) [ $# -ge 2 ] || usage; version=$2; shift 2 ;;
    --commit) [ $# -ge 2 ] || usage; commit=$2; shift 2 ;;
    --key-id) [ $# -ge 2 ] || usage; key_id=$2; shift 2 ;;
    --private-key) [ $# -ge 2 ] || usage; private_key=$2; shift 2 ;;
    --output) [ $# -ge 2 ] || usage; output=$2; shift 2 ;;
    --keyring-output) [ $# -ge 2 ] || usage; keyring_output=$2; shift 2 ;;
    --context) [ $# -ge 2 ] || usage; context=$2; shift 2 ;;
    --min-version) [ $# -ge 2 ] || usage; min_version=$2; shift 2 ;;
    --published-at) [ $# -ge 2 ] || usage; published_at=$2; shift 2 ;;
    -h|--help) usage ;;
    *) echo "Unknown argument: $1" >&2; usage ;;
  esac
done

[ -n "$version" ] && [ -n "$commit" ] && [ -n "$key_id" ] && [ -n "$private_key" ] && [ -n "$output" ] || usage
printf '%s' "$version" | grep -Eq '^([0-9]+)\.([0-9]+)\.([0-9]+)(-rc\.[1-9][0-9]*)?$' || fail "invalid release version"
printf '%s' "$commit" | grep -Eq '^[a-f0-9]{40}$' || fail "invalid commit SHA"
printf '%s' "$key_id" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' || fail "invalid key id"
min_version=${min_version:-$version}
printf '%s' "$min_version" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' || fail "invalid minimum version"
published_at=${published_at:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}
python3 - "$published_at" <<'PY' || fail "invalid publication timestamp"
import sys, time
time.strptime(sys.argv[1], "%Y-%m-%dT%H:%M:%SZ")
PY
[ -f "$private_key" ] && [ -s "$private_key" ] || fail "private signing key file is required"
case "$(stat -c '%a' "$private_key")" in
  *00) ;;
  *) fail "private signing key permissions must not allow group or other access" ;;
esac
private_key=$(cd "$(dirname -- "$private_key")" && pwd)/$(basename -- "$private_key")
python3 - "$private_key" <<'PY' || fail "invalid private signing key"
import base64, sys
try:
    raw = open(sys.argv[1], "rb").read().strip()
    if len(base64.b64decode(raw, validate=True)) != 32:
        sys.exit(1)
except Exception:
    sys.exit(1)
PY
[ -n "$output" ] || fail "output directory is required"
mkdir -p "$(dirname -- "$output")"
output=$(cd "$(dirname -- "$output")" && pwd)/$(basename -- "$output")
if [ -e "$output" ] && [ -n "$(ls -A "$output")" ]; then
  fail "output directory must be empty"
fi
if [ -n "$context" ]; then
  mkdir -p "$(dirname -- "$context")"
  context=$(cd "$(dirname -- "$context")" && pwd)/$(basename -- "$context")
  if [ -e "$context" ] && [ -n "$(ls -A "$context")" ]; then
    fail "context directory must be empty"
  fi
fi
if [ -n "$keyring_output" ]; then
  mkdir -p "$(dirname -- "$keyring_output")"
  keyring_output=$(cd "$(dirname -- "$keyring_output")" && pwd)/$(basename -- "$keyring_output")
  case "$keyring_output" in
    "$output"/*) fail "keyring output must not be inside the artifact catalog" ;;
  esac
fi
case "$private_key" in
  "$output"/*) fail "private key must not be inside the artifact catalog" ;;
esac
if [ -n "$context" ]; then
  case "$private_key" in "$context"/*) fail "private key must not be inside the build context" ;; esac
fi
build_time=$(git -C "$repo_root" show -s --format=%cI "$commit" 2>/dev/null) || fail "commit is not available in repository"
[ -n "$build_time" ] || fail "commit build time unavailable"

mkdir -p "$repo_root/.work"
work=$(mktemp -d "$repo_root/.work/agent-release-build.XXXXXX")
cleanup_work() {
  chmod -R u+w "$work" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup_work EXIT HUP INT TERM
work_rel=${work#"$repo_root"/}
mkdir -p "$work/bin" "$work/packages" "$work/winpkgs" "$work/entries" \
  "$work/gocache" "$work/gomodcache" "$work/bin"

run_build_root() {
  docker run --rm -u "$(id -u):$(id -g)" \
    -e HOME="/work/$work_rel" -e GOCACHE="/work/$work_rel/gocache" \
    -e GOMODCACHE="/work/$work_rel/gomodcache" \
    -v "$repo_root:/work" -w /work/agent "$1" sh -ec "$2"
}
run_build_root "$agent_image" "go build -trimpath -buildvcs=false -o '/work/$work_rel/bin/mirv-agentsign' ./cmd/mirv-agentsign"
sign="$work/bin/mirv-agentsign"

keyring="$work/keyring.json"
"$sign" public-key --key-id "$key_id" --private-key "$private_key" > "$keyring" || fail "invalid signing key"
[ -s "$keyring" ] || fail "could not derive public keyring"
python3 - "$keyring" <<'PY' || fail "invalid public keyring"
import json, re, sys
items = json.load(open(sys.argv[1]))
if not isinstance(items, list) or not items:
    sys.exit(1)
ids = set()
for item in items:
    if not isinstance(item, dict) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', str(item.get('key_id', ''))):
        sys.exit(1)
    if item.get('key_id') in ids or not re.fullmatch(r'[A-Za-z0-9+/]{43}=', str(item.get('public_key', ''))):
        sys.exit(1)
    ids.add(item.get('key_id'))
PY
keyring_json=$(cat "$keyring")

cat > "$work/build-agent.sh" <<'SCRIPT'
#!/bin/sh
set -eu
[ -z "${GOAMD64:-}" ] || export GOAMD64
ldflags="-s -w -X github.com/mirivlad/MIRV/agent/internal/buildinfo.Version=${VERSION} -X github.com/mirivlad/MIRV/agent/internal/buildinfo.Commit=${COMMIT} -X github.com/mirivlad/MIRV/agent/internal/buildinfo.BuildTime=${BUILD_TIME} -X github.com/mirivlad/MIRV/agent/internal/buildinfo.Artifact=${ARTIFACT} -X 'github.com/mirivlad/MIRV/agent/internal/update.embeddedPublicKeysOverride=${KEYRING_JSON}' -X 'github.com/mirivlad/MIRV/agent/internal/update.embeddedMinimumVersionOverride=${MIN_VERSION}'"
CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" \
  go build -trimpath -buildvcs=false -ldflags "$ldflags" -o "${OUT}" ./cmd/mirv-agent
CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" \
  go build -trimpath -buildvcs=false -ldflags "$ldflags" -o "${OUT}.reproducible" ./cmd/mirv-agent
cmp "${OUT}" "${OUT}.reproducible"
rm "${OUT}.reproducible"
SCRIPT
chmod 0755 "$work/build-agent.sh"

build_agent() {
  image=$1 goos=$2 goarch=$3 goamd64=$4 artifact=$5
  docker run --rm -u "$(id -u):$(id -g)" \
    -e HOME="/work/$work_rel" -e GOCACHE="/work/$work_rel/gocache" \
    -e GOMODCACHE="/work/$work_rel/gomodcache" \
    -e KEYRING_JSON="$keyring_json" -e GOOS="$goos" -e GOARCH="$goarch" \
    -e GOAMD64="$goamd64" -e ARTIFACT="$artifact" -e VERSION="$version" \
    -e COMMIT="$commit" -e BUILD_TIME="$build_time" -e MIN_VERSION="$min_version" \
    -e OUT="/work/$work_rel/bin/$artifact" \
    -v "$repo_root:/work" -w /work/agent "$image" sh "/work/$work_rel/build-agent.sh"
}
build_agent "$agent_image" linux amd64 "" mirv-agent-linux-amd64
build_agent "$agent_image" linux arm64 "" mirv-agent-linux-arm64
build_agent "$agent_image" windows amd64 v1 mirv-agent-windows-amd64.exe
build_agent "$agent_legacy_image" windows amd64 v1 mirv-agent-windows-legacy-amd64.exe

public_key=$(python3 - "$keyring" <<'PY'
import json, sys
items = json.load(open(sys.argv[1], encoding="utf-8"))
if len(items) != 1:
    sys.exit(1)
print(items[0]["public_key"])
PY
) || fail "could not read derived public key"
for binary in mirv-agent-linux-amd64 mirv-agent-linux-arm64 mirv-agent-windows-amd64.exe mirv-agent-windows-legacy-amd64.exe; do
  grep -Fq "$public_key" "$work/bin/$binary" || fail "embedded public key missing from $binary"
done

cat > "$work/build-packages-container.sh" <<'SCRIPT'
#!/bin/sh
set -eu
WORKDIR=${WORKDIR:?}
VERSION=${VERSION:?}
UID_HOST=${UID_HOST:?}
GID_HOST=${GID_HOST:?}
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends dpkg-dev rpm nsis msitools wixl >/dev/null
run_build() { setpriv --reuid="$UID_HOST" --regid="$GID_HOST" --clear-groups "$@"; }
run_build sh agent/packaging/linux/build-packages.sh --version "$VERSION" --output "/work/$WORKDIR/packages" \
  --amd64 "/work/$WORKDIR/bin/mirv-agent-linux-amd64" --arm64 "/work/$WORKDIR/bin/mirv-agent-linux-arm64"
run_build sh agent/packaging/windows/build-packages.sh --version "$VERSION" --output "/work/$WORKDIR/winpkgs" \
  --modern "/work/$WORKDIR/bin/mirv-agent-windows-amd64.exe" \
  --legacy "/work/$WORKDIR/bin/mirv-agent-windows-legacy-amd64.exe"
SCRIPT
chmod 0755 "$work/build-packages-container.sh"
docker run --rm -u 0:0 \
  -e HOME="/work/$work_rel" -e WORKDIR="$work_rel" -e VERSION="$version" \
  -e UID_HOST="$(id -u)" -e GID_HOST="$(id -g)" \
  -v "$repo_root:/work" -w /work "$agent_image" sh "/work/$work_rel/build-packages-container.sh"

debs=("$work"/packages/*.deb)
rpms=("$work"/packages/*.rpm)
[ "${#debs[@]}" -eq 2 ] || fail "expected two Linux DEB packages"
[ "${#rpms[@]}" -eq 2 ] || fail "expected two Linux RPM packages"
win_exe="$work/winpkgs/mirv-agent-setup-${version}-x64.exe"
win_msi="$work/winpkgs/mirv-agent-${version}-x64.msi"
win_legacy_msi="$work/winpkgs/mirv-agent-${version}-legacy-x64.msi"
for file in "$win_exe" "$win_msi" "$win_legacy_msi"; do
  [ -s "$file" ] || fail "missing Windows package: $(basename "$file")"
done

artifacts_tsv="$work/artifacts.tsv"
: > "$artifacts_tsv"
add_artifact() {
  local path=$1 artifact=$2 os_name=$3 arch=$4
  [ -s "$path" ] || fail "missing artifact: $artifact"
  printf '%s\t%s\t%s\t%s\n' "$path" "$artifact" "$os_name" "$arch" >> "$artifacts_tsv"
}
add_artifact "$work/bin/mirv-agent-linux-amd64" mirv-agent-linux-amd64 linux amd64
add_artifact "$work/bin/mirv-agent-linux-arm64" mirv-agent-linux-arm64 linux arm64
add_artifact "$work/bin/mirv-agent-windows-amd64.exe" mirv-agent-windows-amd64.exe windows amd64
add_artifact "$work/bin/mirv-agent-windows-legacy-amd64.exe" mirv-agent-windows-legacy-amd64.exe windows amd64
for file in "${debs[@]}" "${rpms[@]}"; do
  base=$(basename "$file")
  case "$base" in
    *_amd64.deb|*.x86_64.rpm) arch=amd64 ;;
    *_arm64.deb|*.aarch64.rpm) arch=arm64 ;;
    *) fail "unexpected Linux package name: $base" ;;
  esac
  add_artifact "$file" "$base" linux "$arch"
done
add_artifact "$win_exe" "$(basename "$win_exe")" windows amd64
add_artifact "$win_msi" "$(basename "$win_msi")" windows amd64
add_artifact "$win_legacy_msi" "$(basename "$win_legacy_msi")" windows amd64
[ "$(wc -l < "$artifacts_tsv" | tr -d ' ')" = 11 ] || fail "unexpected artifact count"

: > "$work/releases.lines"
while IFS=$'\t' read -r path artifact os_name arch; do
  "$sign" sign --private-key "$private_key" --key-id "$key_id" \
    --artifact-file "$path" --artifact "$artifact" --version "$version" \
    --os "$os_name" --arch "$arch" --min-version "$min_version" \
    --published-at "$published_at" >> "$work/releases.lines"
done < "$artifacts_tsv"
[ "$(wc -l < "$work/releases.lines" | tr -d ' ')" = 11 ] || fail "release manifest entry count mismatch"

mkdir -p "$output/$version"
while IFS=$'\t' read -r path artifact os_name arch; do
  cp "$path" "$output/$version/$artifact"
done < "$artifacts_tsv"
python3 - "$work/releases.lines" "$output/manifest.json" <<'PY'
import json, sys
releases = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
with open(sys.argv[2], "w", encoding="utf-8") as handle:
    json.dump({"schema_version": 1, "releases": releases}, handle, separators=(",", ":"))
PY
python3 - "$keyring" "$repo_root/cmd/mirv/agent_artifacts/install.sh" "$repo_root/cmd/mirv/agent_artifacts/install.ps1" "$output/install.sh" "$output/install.ps1" <<'PY'
import json, re, sys
keyring = json.load(open(sys.argv[1], encoding="utf-8"))
sh_source = open(sys.argv[2], encoding="utf-8").read()
ps_source = open(sys.argv[3], encoding="utf-8").read()
sh_lines = "\n".join(f'{item["key_id"]} {item["public_key"]}' for item in keyring)
sh_pattern = r"(<<'MIRV_AGENT_TRUSTED_KEYS'\n).*?(\nMIRV_AGENT_TRUSTED_KEYS)"
sh_result, sh_count = re.subn(sh_pattern, lambda m: m.group(1) + sh_lines + m.group(2), sh_source, count=1, flags=re.S)
if sh_count != 1:
    raise SystemExit("shell installer trusted key block not found")
ps_lines = "\n".join(f'  "{item["key_id"]}" = "{item["public_key"]}"' for item in keyring)
ps_pattern = r"(\$trustedKeys = @\{\n).*?(\n\})"
ps_result, ps_count = re.subn(ps_pattern, lambda m: m.group(1) + ps_lines + m.group(2), ps_source, count=1, flags=re.S)
if ps_count != 1:
    raise SystemExit("PowerShell installer trusted key block not found")
open(sys.argv[4], "w", encoding="utf-8").write(sh_result)
open(sys.argv[5], "w", encoding="utf-8").write(ps_result)
PY
chmod 0755 "$output/install.sh"
chmod 0644 "$output/install.ps1" "$output/manifest.json"

python3 - "$private_key" "$keyring" "$output/install.sh" "$output/install.ps1" "$output/manifest.json" <<'PY'
import json, sys
secret = open(sys.argv[1], encoding="utf-8").read().strip()
if not secret:
    raise SystemExit("empty private key")
keyring = json.load(open(sys.argv[2], encoding="utf-8"))
for path in sys.argv[3:]:
    if secret in open(path, encoding="utf-8").read():
        raise SystemExit("private key leaked into release catalog")
sh = open(sys.argv[3], encoding="utf-8").read()
ps = open(sys.argv[4], encoding="utf-8").read()
for item in keyring:
    if f'{item["key_id"]} {item["public_key"]}' not in sh:
        raise SystemExit("public key missing from shell installer")
    if f'"{item["key_id"]}" = "{item["public_key"]}"' not in ps:
        raise SystemExit("public key missing from PowerShell installer")
PY
"$sign" verify --keyring "$keyring" --manifest "$output/manifest.json" \
  --artifacts "$output" --expected-version "$version" >/dev/null || fail "signed catalog verification failed"

if [ -n "$keyring_output" ]; then
  cp "$keyring" "$keyring_output"
  chmod 0644 "$keyring_output"
fi
if [ -n "$context" ]; then
  mkdir -p "$context"
  tar -C "$repo_root" \
    --exclude='cmd/mirv/agent_artifacts' --exclude='web/node_modules' --exclude='web/dist' \
    -cf - Dockerfile .dockerignore go.mod go.sum cmd web | tar -C "$context" -xf -
  mkdir -p "$context/cmd/mirv/agent_artifacts"
  cp -a "$output/." "$context/cmd/mirv/agent_artifacts/"
  # The staged context must not contain the private signing key.
  if [ -e "$context/$(basename -- "$private_key")" ]; then
    fail "private key unexpectedly present in build context"
  fi
fi
printf 'built and signed MIRV Agent %s release artifacts (%s entries)\n' "$version" 11
