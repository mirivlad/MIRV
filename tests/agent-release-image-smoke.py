#!/usr/bin/env python3
"""Verify the exact release image serves its embedded agent artifact catalog."""
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request

VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
ARTIFACT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")
SHA = re.compile(r"^[0-9a-f]{64}$")


def fetch(base, path, timeout=60):
    request = urllib.request.Request(base + path, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.headers, error.read()


def fail(message):
    print(f"FAIL: {message}", file=sys.stderr)
    raise SystemExit(1)


def main():
    if len(sys.argv) != 3:
        fail("usage: agent-release-image-smoke.py BASE_URL EXPECTED_MANIFEST")
    base = sys.argv[1].rstrip("/")
    expected_path = sys.argv[2]

    expected = open(expected_path, "rb").read()
    status, headers, manifest_raw = fetch(base, "/api/v1/mirv-agent/artifacts/manifest.json")
    if status != 200:
        fail(f"manifest endpoint returned {status}")
    if manifest_raw != expected:
        fail("image manifest does not match the built release manifest")
    etag = headers.get("ETag", "").strip('"')
    if etag and etag != hashlib.sha256(expected).hexdigest():
        fail("image manifest ETag mismatch")
    try:
        manifest = json.loads(manifest_raw)
    except Exception as error:
        fail(f"invalid image manifest JSON: {error}")
    releases = manifest.get("releases")
    if manifest.get("schema_version") != 1 or not isinstance(releases, list) or not releases:
        fail("image manifest has no release entries")
    print(f"PASS: exact image serves manifest with {len(releases)} releases")

    total_bytes = 0
    seen = set()
    for release in releases:
        if set(release) != {"version", "artifact", "os", "arch", "sha256", "size", "min_version", "published_at"}:
            fail("unexpected release metadata fields in image manifest")
        version = str(release.get("version", ""))
        artifact = str(release.get("artifact", ""))
        sha = str(release.get("sha256", ""))
        size = release.get("size")
        if not VERSION.match(version) or not ARTIFACT.match(artifact) or not SHA.match(sha) or not isinstance(size, int) or size < 1:
            fail("invalid release metadata in image manifest")
        key = version + "/" + artifact
        if key in seen:
            fail(f"duplicate artifact in image manifest: {key}")
        seen.add(key)
        status, headers, data = fetch(base, f"/api/v1/mirv-agent/artifacts/{version}/{artifact}", timeout=120)
        if status != 200:
            fail(f"artifact {key} returned {status}")
        if len(data) != size:
            fail(f"artifact {key} size mismatch")
        if hashlib.sha256(data).hexdigest() != sha:
            fail(f"artifact {key} SHA-256 mismatch")
        if headers.get("X-MIRV-SHA256") != sha or headers.get("X-MIRV-Version") != version:
            fail(f"artifact {key} headers mismatch")
        total_bytes += len(data)
    print(f"PASS: exact image serves all {len(releases)} immutable artifacts ({total_bytes} bytes)")

    expected_dir = os.path.dirname(os.path.abspath(expected_path))
    for name, marker in (("install.sh", b"sha256sum"), ("install.ps1", b"Get-FileHash")):
        status, _, data = fetch(base, f"/api/v1/mirv-agent/artifacts/{name}")
        if status != 200:
            fail(f"{name} returned {status}")
        if marker not in data:
            fail(f"{name} does not verify artifact SHA-256")
        for forbidden in (b"MIRV_AGENT_TRUSTED_KEYS", b"Verify-ManifestRelease", b"Verify-Ed25519", b"key_id", b"signature"):
            if forbidden in data:
                fail(f"{name} still references publisher signing: {forbidden!r}")
        expected_script = os.path.join(expected_dir, name)
        if os.path.exists(expected_script) and data != open(expected_script, "rb").read():
            fail(f"{name} in image does not match built release script")
    print("PASS: exact image install scripts verify hashes without publisher keys")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
