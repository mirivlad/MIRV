#!/usr/bin/env bash
# Local/CI smoke test for MIRV Agent release build, serving, install and
# updating without publisher keys or signatures (TMS #300, revised architecture).
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
work=".work/agent-release-smoke-$$"
work_rel=$work
rm -rf "$repo/$work"
mkdir -p "$repo/$work/gocache" "$repo/$work/gomodcache"
image="mirv-agent-release-smoke:$$"
containers=()
cleanup() {
  for name in "${containers[@]}"; do docker rm -f "$name" >/dev/null 2>&1 || true; done
  docker image rm -f "$image" >/dev/null 2>&1 || true
  chmod -R u+w "$repo/$work" 2>/dev/null || true
  rm -rf "$repo/$work"
}
trap cleanup EXIT HUP INT TERM

AGENT_IMAGE=${AGENT_IMAGE:-golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0}
AGENT_LEGACY_IMAGE=${AGENT_LEGACY_IMAGE:-golang:1.20.14-bookworm@sha256:9fa9101141c01e9440216d32eb2b380b3c3079bea07aeab3546020cc91b3662c}
sha=$(git rev-parse HEAD)
export AGENT_IMAGE AGENT_LEGACY_IMAGE

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

# Static guardrails for the manual release workflow and unsigned catalog.
python3 - <<'PY' || fail "release workflow guardrails failed"
from pathlib import Path
w = Path(".github/workflows/preview-release.yml").read_text()
on = w.split("\npermissions:", 1)[0]
if "workflow_dispatch:" not in on or "\n  push:" in on or "\n  pull_request:" in on:
    raise SystemExit("release workflow must remain manual workflow_dispatch only")
for forbidden in ("AGENT_SIGNING_KEY", "AGENT_KEY_ID", "key-id", "private-key", "keygen", "mirv-agentsign", "keyring"):
    if forbidden in w:
        raise SystemExit(f"release workflow still references publisher signing: {forbidden}")
for needle in ("build-release.sh", "MIRV_EXPECT_AGENT_MANIFEST", "PUBLISHED_DIGEST", "IMAGE_ID", "gh release create", "--min-version", "min_version", "MIN_VERSION"):
    if needle not in w:
        raise SystemExit(f"release workflow missing {needle}")
if "min_version=${min_version:-" in Path("agent/packaging/release/build-release.sh").read_text():
    raise SystemExit("build-release.sh still silently defaults min_version to version")
for name in ("cmd/mirv/agent_artifacts/install.sh", "cmd/mirv/agent_artifacts/install.ps1"):
    text = Path(name).read_text()
    for forbidden in ("MIRV_AGENT_TRUSTED_KEYS", "Verify-ManifestRelease", "Verify-Ed25519", "key_id", "signature"):
        if forbidden in text:
            raise SystemExit(f"{name} still references publisher signing: {forbidden}")
if "mirv-agent-setup-*.exe" not in Path("cmd/mirv/agent_artifacts/install.ps1").read_text():
    raise SystemExit("PowerShell installer still selects raw binary as EXE installer")
if Path("agent/cmd/mirv-agentsign").exists():
    raise SystemExit("publisher signing tool still exists")
PY
pass "static release workflow and unsigned installer guardrails"

# Explicit validated minimum: missing, malformed and too-new values fail early.
if ./agent/packaging/release/build-release.sh --version 0.5.2 --commit "$sha" \
  --output "$repo/$work/missing-min" >/dev/null 2>&1; then
  fail "build accepted missing --min-version"
fi
if ./agent/packaging/release/build-release.sh --version 0.5.2 --min-version bad --commit "$sha" \
  --output "$repo/$work/bad-min" >/dev/null 2>&1; then
  fail "build accepted malformed --min-version"
fi
if ./agent/packaging/release/build-release.sh --version 0.5.2 --min-version 0.5.3 --commit "$sha" \
  --output "$repo/$work/too-new-min" >/dev/null 2>&1; then
  fail "build accepted min_version newer than release"
fi
[ ! -e "$repo/$work/missing-min" ] && [ ! -e "$repo/$work/bad-min" ] && [ ! -e "$repo/$work/too-new-min" ] || fail "rejected build created output"
pass "invalid minimum versions rejected before build"

# Full path: build all 11 v0.5.2 artifacts, catalog and staged server context.
./agent/packaging/release/build-release.sh --version 0.5.2 --min-version 0.5.0 --commit "$sha" \
  --output "$repo/$work/release" --context "$repo/$work/context" \
  --published-at 2026-01-01T00:00:00Z
python3 - "$repo/$work/release/manifest.json" <<'PY' || fail "unexpected artifact catalog"
import json, sys
m = json.load(open(sys.argv[1]))
names = {r["artifact"] for r in m["releases"]}
expected = {
    "mirv-agent-linux-amd64", "mirv-agent-linux-arm64",
    "mirv-agent-windows-amd64.exe", "mirv-agent-windows-legacy-amd64.exe",
    "mirv-agent_0.5.2_amd64.deb", "mirv-agent_0.5.2_arm64.deb",
    "mirv-agent-0.5.2-1.x86_64.rpm", "mirv-agent-0.5.2-1.aarch64.rpm",
    "mirv-agent-setup-0.5.2-x64.exe", "mirv-agent-0.5.2-x64.msi",
    "mirv-agent-0.5.2-legacy-x64.msi",
}
fields = {"version", "artifact", "os", "arch", "sha256", "size", "min_version", "published_at"}
if m.get("schema_version") != 1 or len(m["releases"]) != 11 or names != expected:
    raise SystemExit(f"unexpected artifacts: {sorted(names)}")
for release in m["releases"]:
    if set(release) != fields:
        raise SystemExit(f"unexpected release fields: {sorted(release)}")
    if release["version"] != "0.5.2" or release["min_version"] != "0.5.0":
        raise SystemExit(f"unexpected version metadata: {release}")
    if release["published_at"] != "2026-01-01T00:00:00Z":
        raise SystemExit(f"unexpected published_at: {release}")
PY
[ ! -e "$repo/$work/context/.work" ] || fail "build context includes .work"
pass "all 11 v0.5.2 artifacts built with min_version 0.5.0 and staged without publisher keys"

# Build the server image from the staged exact catalog and verify it serves it.
tag="v0.5.2"
docker build --build-arg VERSION="$tag" --build-arg COMMIT="$sha" \
  --build-arg BUILT_AT=2026-01-01T00:00:00Z \
  --label "org.opencontainers.image.source=https://github.com/mirivlad/MIRV" \
  --label "org.opencontainers.image.revision=$sha" \
  --label "org.opencontainers.image.version=$tag" \
  -t "$image" "$repo/$work/context"
pass "release image built from staged catalog"
MIRV_AGENT_RELEASE_ONLY=1 MIRV_TEST_IMAGE="$image" MIRV_EXPECT_VERSION="$tag" \
  MIRV_COMMIT="$sha" MIRV_BUILT_AT=2026-01-01T00:00:00Z \
  MIRV_EXPECT_AGENT_MANIFEST="$repo/$work/release/manifest.json" \
  ./tests/compose-smoke.sh
pass "exact release image serves manifest, artifacts and unsigned scripts"

# A mismatched manifest must be rejected for the same exact image.
python3 - "$repo/$work/release/manifest.json" "$repo/$work/tampered-manifest.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
m["releases"][0]["sha256"] = "0" * 64
json.dump(m, open(sys.argv[2], "w"), separators=(",", ":"))
PY
if MIRV_AGENT_RELEASE_ONLY=1 MIRV_TEST_IMAGE="$image" MIRV_EXPECT_VERSION="$tag" \
  MIRV_COMMIT="$sha" MIRV_BUILT_AT=2026-01-01T00:00:00Z \
  MIRV_EXPECT_AGENT_MANIFEST="$repo/$work/tampered-manifest.json" \
  ./tests/compose-smoke.sh >/dev/null 2>&1; then
  fail "exact image accepted mismatched manifest"
fi
pass "exact image verification rejects mismatched manifest"

MIRV_TEST_IMAGE="$image" MIRV_EXPECT_VERSION="$tag" ./tests/agent-install-packages-smoke.sh || fail "configured package e2e smoke failed"
pass "configured keyless/auto packages install and enroll end-to-end"

# Install the exact built release artifact from the configured server without keys.
name="mirv-release-install-$$"
containers+=("$name")
cat > "$repo/$work/install-test.sh" <<'CONTAINER'
set -eu
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends curl python3 ca-certificates passwd init-system-helpers procps >/dev/null
W="/work/WORKDIR"
python3 /work/tests/mirv-agent-fake-server.py --artifacts "$W/release" --port-file /tmp/port >/tmp/fake.log 2>&1 &
FAKE=$!
for i in $(seq 1 50); do [ -s /tmp/port ] && break; sleep 0.1; done
PORT=$(cat /tmp/port)
KEY=mirvk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
sh "$W/release/install.sh" --url "http://127.0.0.1:$PORT" --key "$KEY" --format binary >/tmp/install.log
for i in $(seq 1 60); do
  STATE=$(curl -fsS "http://127.0.0.1:$PORT/__state")
  echo "$STATE" | grep -q '"snapshots": 1' && break
  sleep 0.5
done
echo "$STATE" | grep -q '"enroll": 1'
echo "$STATE" | grep -q '"snapshots": 1'
[ "$(/opt/mirv-agent/mirv-agent version | awk '{print $1}')" = "0.5.2" ]
[ "$(stat -c %a /etc/mirv-agent/config.json)" = 600 ]
[ "$(stat -c %U /etc/mirv-agent/config.json)" = mirv-agent ]
ps -eo user:20,args | grep -Eq '^mirv-agent +/opt/mirv-agent/mirv-agent run'
kill $FAKE || true
echo "release install passed"
CONTAINER
sed -i "s#WORKDIR#$work#" "$repo/$work/install-test.sh"
if ! docker run --rm -u 0:0 --name "$name" -v "$repo:/work" -w /work "$AGENT_IMAGE" sh "/work/$work/install-test.sh" 2>&1 | tee "$repo/$work/install.log" | tail -40; then
  tail -80 "$repo/$work/install.log" >&2
  fail "release artifact install failed"
fi
grep -q "release install passed" "$repo/$work/install.log" || fail "release artifact install incomplete"
pass "all artifacts available via built catalog; exact built release installs and enrolls without keys"

echo "PASS: MIRV Agent release build/serve/install smoke suite"
