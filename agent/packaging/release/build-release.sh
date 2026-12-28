#!/usr/bin/env bash
# Build and stage MIRV Agent release artifacts using the existing reproducible
# builds and packaging scripts. The configured MIRV server is the trust source;
# no publisher signing keys or signatures are generated or embedded.
set -euo pipefail
umask 022

script_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../../.." && pwd)
agent_image=${AGENT_IMAGE:-golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0}
agent_legacy_image=${AGENT_LEGACY_IMAGE:-golang:1.20.14-bookworm@sha256:9fa9101141c01e9440216d32eb2b380b3c3079bea07aeab3546020cc91b3662c}

fail() { echo "agent release build failed: $*" >&2; exit 1; }
usage() {
  cat >&2 <<'EOF'
Usage: build-release.sh --version VERSION --commit SHA --output DIR
                        --min-version VERSION [--context DIR]
                        [--published-at RFC3339]
EOF
  exit 2
}

version="" commit="" output="" context="" min_version="" published_at=""
while [ $# -gt 0 ]; do
  case "$1" in
    --version) [ $# -ge 2 ] || usage; version=$2; shift 2 ;;
    --commit) [ $# -ge 2 ] || usage; commit=$2; shift 2 ;;
    --output) [ $# -ge 2 ] || usage; output=$2; shift 2 ;;
    --context) [ $# -ge 2 ] || usage; context=$2; shift 2 ;;
    --min-version) [ $# -ge 2 ] || usage; min_version=$2; shift 2 ;;
    --published-at) [ $# -ge 2 ] || usage; published_at=$2; shift 2 ;;
    -h|--help) usage ;;
    *) echo "Unknown argument: $1" >&2; usage ;;
  esac
done

[ -n "$version" ] && [ -n "$commit" ] && [ -n "$output" ] && [ -n "$min_version" ] || usage
version_pattern='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$'
printf '%s' "$version" | grep -Eq "$version_pattern" || fail "invalid release version"
printf '%s' "$commit" | grep -Eq '^[a-f0-9]{40}$' || fail "invalid commit SHA"
printf '%s' "$min_version" | grep -Eq "$version_pattern" || fail "invalid minimum version"
python3 - "$min_version" "$version" <<'PY' || fail "minimum version exceeds release version"
import re, sys
pattern = re.compile(r'^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-rc\.([1-9][0-9]*))?$')
def key(value):
    match = pattern.fullmatch(value)
    if not match:
        raise SystemExit(1)
    rc = match.group(4)
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)),
            1 if rc is None else 0, int(rc) if rc else 0)
if key(sys.argv[1]) > key(sys.argv[2]):
    raise SystemExit(1)
PY
published_at=${published_at:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}
python3 - "$published_at" <<'PY' || fail "invalid publication timestamp"
import sys, time
time.strptime(sys.argv[1], "%Y-%m-%dT%H:%M:%SZ")
PY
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
mkdir -p "$work/bin" "$work/packages" "$work/winpkgs" "$work/gocache" "$work/gomodcache"

cat > "$work/build-agent.sh" <<'SCRIPT'
#!/bin/sh
set -eu
[ -z "${GOAMD64:-}" ] || export GOAMD64
ldflags="-s -w -X github.com/mirivlad/MIRV/agent/internal/buildinfo.Version=${VERSION} -X github.com/mirivlad/MIRV/agent/internal/buildinfo.Commit=${COMMIT} -X github.com/mirivlad/MIRV/agent/internal/buildinfo.BuildTime=${BUILD_TIME} -X github.com/mirivlad/MIRV/agent/internal/buildinfo.Artifact=${ARTIFACT}"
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
    -e GOOS="$goos" -e GOARCH="$goarch" -e GOAMD64="$goamd64" \
    -e ARTIFACT="$artifact" -e VERSION="$version" -e COMMIT="$commit" \
    -e BUILD_TIME="$build_time" -e OUT="/work/$work_rel/bin/$artifact" \
    -v "$repo_root:/work" -w /work/agent "$image" sh "/work/$work_rel/build-agent.sh"
}
build_agent "$agent_image" linux amd64 "" mirv-agent-linux-amd64
build_agent "$agent_image" linux arm64 "" mirv-agent-linux-arm64
build_agent "$agent_image" windows amd64 v1 mirv-agent-windows-amd64.exe
build_agent "$agent_legacy_image" windows amd64 v1 mirv-agent-windows-legacy-amd64.exe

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

mkdir -p "$output/$version"
while IFS=$'\t' read -r path artifact os_name arch; do
  cp "$path" "$output/$version/$artifact"
done < "$artifacts_tsv"
cp "$repo_root/cmd/mirv/agent_artifacts/install.sh" "$output/install.sh"
cp "$repo_root/cmd/mirv/agent_artifacts/install.ps1" "$output/install.ps1"
chmod 0755 "$output/install.sh"
chmod 0644 "$output/install.ps1"

python3 - "$artifacts_tsv" "$output" "$version" "$min_version" "$published_at" <<'PY'
import hashlib, json, os, sys
tsv, output, version, min_version, published_at = sys.argv[1:]
releases = []
for line in open(tsv, encoding="utf-8"):
    path, artifact, os_name, arch = line.rstrip("\n").split("\t")
    data = open(os.path.join(output, version, artifact), "rb").read()
    releases.append({
        "version": version,
        "artifact": artifact,
        "os": os_name,
        "arch": arch,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "min_version": min_version,
        "published_at": published_at,
    })
with open(os.path.join(output, "manifest.json"), "w", encoding="utf-8") as handle:
    json.dump({"schema_version": 1, "releases": releases}, handle, separators=(",", ":"))
PY
chmod 0644 "$output/manifest.json"

python3 - "$output" "$version" "$min_version" <<'PY'
import hashlib, json, os, re, sys
output, version, min_version = sys.argv[1:]
manifest_path = os.path.join(output, "manifest.json")
manifest = json.load(open(manifest_path, encoding="utf-8"))
if manifest.get("schema_version") != 1 or len(manifest.get("releases", [])) != 11:
    raise SystemExit("invalid generated manifest")
seen = set()
for release in manifest["releases"]:
    if set(release) != {"version", "artifact", "os", "arch", "sha256", "size", "min_version", "published_at"}:
        raise SystemExit("unexpected release metadata fields")
    key = release["version"] + "/" + release["artifact"]
    if release["version"] != version or key in seen:
        raise SystemExit("duplicate or wrong-version release")
    if release["min_version"] != min_version:
        raise SystemExit("wrong minimum version metadata")
    seen.add(key)
    data = open(os.path.join(output, release["version"], release["artifact"]), "rb").read()
    if len(data) != release["size"] or hashlib.sha256(data).hexdigest() != release["sha256"]:
        raise SystemExit("artifact digest mismatch")
for name in ("install.sh", "install.ps1"):
    text = open(os.path.join(output, name), encoding="utf-8").read()
    for forbidden in ("MIRV_AGENT_TRUSTED_KEYS", "Verify-ManifestRelease", "Verify-Ed25519", "sha256Pattern", "key_id", "signature"):
        if forbidden in text:
            raise SystemExit(f"installer {name} still references {forbidden}")
if "sha256sum" not in open(os.path.join(output, "install.sh"), encoding="utf-8").read():
    raise SystemExit("shell installer missing SHA-256 verification")
if "Get-FileHash" not in open(os.path.join(output, "install.ps1"), encoding="utf-8").read():
    raise SystemExit("PowerShell installer missing SHA-256 verification")
PY

if [ -n "$context" ]; then
  mkdir -p "$context"
  tar -C "$repo_root" \
    --exclude='cmd/mirv/agent_artifacts' --exclude='web/node_modules' --exclude='web/dist' \
    -cf - Dockerfile .dockerignore go.mod go.sum cmd web | tar -C "$context" -xf -
  mkdir -p "$context/cmd/mirv/agent_artifacts"
  cp -a "$output/." "$context/cmd/mirv/agent_artifacts/"
fi
printf 'built MIRV Agent %s release artifacts without publisher signing (11 entries)\n' "$version"
