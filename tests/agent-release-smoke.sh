#!/usr/bin/env bash
# Local/CI smoke test for MIRV Agent release signing and embedding (TMS #300).
# Uses only a disposable test key under .work; never reads production secrets.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
work=".work/agent-release-smoke-$$"
work_rel=$work
rm -rf "$repo/$work"
mkdir -p "$repo/$work/bin" "$repo/$work/keys" "$repo/$work/gocache" "$repo/$work/gomodcache"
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

# Static guardrails for the manual release workflow.
python3 - <<'PY' || fail "release workflow guardrails failed"
from pathlib import Path
w = Path(".github/workflows/preview-release.yml").read_text()
on = w.split("\npermissions:", 1)[0]
if "workflow_dispatch:" not in on or "\n  push:" in on or "\n  pull_request:" in on:
    raise SystemExit("release workflow must remain manual workflow_dispatch only")
if "secrets.AGENT_SIGNING_KEY" not in w or "AGENT_SIGNING_KEY secret is not configured" not in w:
    raise SystemExit("release workflow does not require the signing secret")
if "keygen" in w:
    raise SystemExit("release workflow must not generate production keys")
for needle in ("build-release.sh", "MIRV_EXPECT_AGENT_MANIFEST", "MIRV_EXPECT_AGENT_KEYRING",
               "PUBLISHED_DIGEST", "IMAGE_ID", "gh release create"):
    if needle not in w:
        raise SystemExit(f"release workflow missing {needle}")
if "mirv-agent-setup-*.exe" not in Path("cmd/mirv/agent_artifacts/install.ps1").read_text():
    raise SystemExit("PowerShell installer still selects raw binary as EXE installer")
PY
pass "static release workflow guardrails"

# Build only the offline signing test tool for key setup and negative checks.
docker run --rm -u "$(id -u):$(id -g)" \
  -e HOME="/work/$work_rel" -e GOCACHE="/work/$work_rel/gocache" \
  -e GOMODCACHE="/work/$work_rel/gomodcache" \
  -v "$repo:/work" -w /work/agent "$AGENT_IMAGE" sh -ec \
  "go build -trimpath -buildvcs=false -o '/work/$work_rel/bin/mirv-agentsign' ./cmd/mirv-agentsign"
sign="$repo/$work/bin/mirv-agentsign"
"$sign" keygen --key-id test-release-key --private-key "$repo/$work/keys/test.key" > "$repo/$work/keyring.json"

# Missing, malformed and unsafe-permission signing keys fail before any build.
if ./agent/packaging/release/build-release.sh --version 0.5.0 --commit "$sha" \
  --key-id test-release-key --private-key "$repo/$work/keys/missing.key" \
  --output "$repo/$work/bad-missing" >/dev/null 2>&1; then
  fail "missing signing key accepted"
fi
printf 'c2hvcnQ=\n' > "$repo/$work/keys/bad.key"
chmod 0600 "$repo/$work/keys/bad.key"
if ./agent/packaging/release/build-release.sh --version 0.5.0 --commit "$sha" \
  --key-id test-release-key --private-key "$repo/$work/keys/bad.key" \
  --output "$repo/$work/bad-key" >/dev/null 2>&1; then
  fail "malformed signing key accepted"
fi
cp "$repo/$work/keys/test.key" "$repo/$work/keys/unsafe.key"
chmod 0644 "$repo/$work/keys/unsafe.key"
if ./agent/packaging/release/build-release.sh --version 0.5.0 --commit "$sha" \
  --key-id test-release-key --private-key "$repo/$work/keys/unsafe.key" \
  --output "$repo/$work/bad-perm" >/dev/null 2>&1; then
  fail "unsafe private key permissions accepted"
fi
pass "missing/invalid/unsafe signing keys reject release build"

# Full path with a disposable test key: build all artifacts, sign, stage catalog.
./agent/packaging/release/build-release.sh --version 0.5.0 --commit "$sha" \
  --key-id test-release-key --private-key "$repo/$work/keys/test.key" \
  --output "$repo/$work/release" --keyring-output "$repo/$work/keyring-public.json" \
  --context "$repo/$work/context" --published-at 2026-01-01T00:00:00Z
python3 - "$repo/$work/release/manifest.json" <<'PY' || fail "unexpected signed artifact set"
import json, sys
m = json.load(open(sys.argv[1]))
names = {r["artifact"] for r in m["releases"]}
expected = {
    "mirv-agent-linux-amd64", "mirv-agent-linux-arm64",
    "mirv-agent-windows-amd64.exe", "mirv-agent-windows-legacy-amd64.exe",
    "mirv-agent_0.5.0_amd64.deb", "mirv-agent_0.5.0_arm64.deb",
    "mirv-agent-0.5.0-1.x86_64.rpm", "mirv-agent-0.5.0-1.aarch64.rpm",
    "mirv-agent-setup-0.5.0-x64.exe", "mirv-agent-0.5.0-x64.msi",
    "mirv-agent-0.5.0-legacy-x64.msi",
}
if m.get("schema_version") != 1 or len(m["releases"]) != 11 or names != expected:
    raise SystemExit(f"unexpected artifacts: {sorted(names)}")
PY
[ ! -e "$repo/$work/context/.work" ] || fail "build context includes .work"
python3 - "$repo/$work/keys/test.key" "$repo/$work/release" "$repo/$work/context" <<'PY' || fail "private key leaked into release or context"
import os, sys
secret = open(sys.argv[1], encoding="utf-8").read().strip().encode()
for root in sys.argv[2:]:
    for dirpath, _, names in os.walk(root):
        for name in names:
            if name == "test.key":
                raise SystemExit("key file copied into release")
            path = os.path.join(dirpath, name)
            if os.path.basename(path) in ("manifest.json", "install.sh", "install.ps1", "Dockerfile", "build-agent.sh"):
                if secret and secret in open(path, "rb").read():
                    raise SystemExit("private key content leaked")
PY
pass "all 11 artifacts built, signed and staged"

# Signature/artifact negative checks against the signed catalog.
"$sign" verify --keyring "$repo/$work/keyring-public.json" \
  --manifest "$repo/$work/release/manifest.json" --artifacts "$repo/$work/release" >/dev/null
cp "$repo/$work/release/manifest.json" "$repo/$work/tampered-manifest.json"
python3 - "$repo/$work/tampered-manifest.json" <<'PY'
import json, sys
path = sys.argv[1]
m = json.load(open(path))
sig = m["releases"][0]["signature"]
pos = 10
m["releases"][0]["signature"] = sig[:pos] + ("A" if sig[pos] != "A" else "B") + sig[pos + 1:]
json.dump(m, open(path, "w"), separators=(",", ":"))
PY
if "$sign" verify --keyring "$repo/$work/keyring-public.json" --manifest "$repo/$work/tampered-manifest.json" >/dev/null 2>&1; then
  fail "tampered manifest signature accepted"
fi
"$sign" keygen --key-id test-release-key --private-key "$repo/$work/keys/other.key" >/dev/null
"$sign" public-key --key-id test-release-key --private-key "$repo/$work/keys/other.key" > "$repo/$work/other-keyring.json"
if "$sign" verify --keyring "$repo/$work/other-keyring.json" --manifest "$repo/$work/release/manifest.json" --artifacts "$repo/$work/release" >/dev/null 2>&1; then
  fail "manifest accepted under wrong public key"
fi
cp -a "$repo/$work/release" "$repo/$work/release-missing"
rm "$repo/$work/release-missing/0.5.0/mirv-agent-linux-amd64"
if "$sign" verify --keyring "$repo/$work/keyring-public.json" --manifest "$repo/$work/release-missing/manifest.json" --artifacts "$repo/$work/release-missing" >/dev/null 2>&1; then
  fail "missing artifact accepted"
fi
pass "tampered signature, wrong key and missing artifact rejected"

# Build the server image from the staged exact catalog and verify it serves it.
tag="v0.5.0"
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
  MIRV_EXPECT_AGENT_KEYRING="$repo/$work/keyring-public.json" \
  ./tests/compose-smoke.sh
pass "exact release image serves signed manifest, artifacts and public key"

# A mismatched manifest must be rejected for the same exact image.
if MIRV_AGENT_RELEASE_ONLY=1 MIRV_TEST_IMAGE="$image" MIRV_EXPECT_VERSION="$tag" \
  MIRV_COMMIT="$sha" MIRV_BUILT_AT=2026-01-01T00:00:00Z \
  MIRV_EXPECT_AGENT_MANIFEST="$repo/$work/tampered-manifest.json" \
  MIRV_EXPECT_AGENT_KEYRING="$repo/$work/keyring-public.json" \
  ./tests/compose-smoke.sh >/dev/null 2>&1; then
  fail "exact image accepted mismatched manifest"
fi
pass "exact image verification rejects mismatched manifest"

echo "PASS: MIRV Agent release signing smoke suite"
