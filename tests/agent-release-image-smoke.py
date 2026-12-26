#!/usr/bin/env python3
"""Verify the exact release image serves its embedded signed agent catalog."""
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
    if len(sys.argv) < 3:
        fail("usage: agent-release-image-smoke.py BASE_URL EXPECTED_MANIFEST [KEYRING]")
    base = sys.argv[1].rstrip("/")
    expected_path = sys.argv[2]
    keyring_path = sys.argv[3] if len(sys.argv) > 3 else ""

    expected = open(expected_path, "rb").read()
    status, headers, manifest_raw = fetch(base, "/api/v1/mirv-agent/artifacts/manifest.json")
    if status != 200:
        fail(f"manifest endpoint returned {status}")
    if manifest_raw != expected:
        fail("image manifest does not match the signed release manifest")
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
    print(f"PASS: exact image serves signed manifest with {len(releases)} releases")

    total_bytes = 0
    seen = set()
    for release in releases:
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

    if keyring_path:
        keyring = json.load(open(keyring_path, encoding="utf-8"))
        if not isinstance(keyring, list) or not keyring:
            fail("invalid expected public keyring")
        status, _, sh = fetch(base, "/api/v1/mirv-agent/artifacts/install.sh")
        if status != 200:
            fail(f"install.sh returned {status}")
        status, _, ps = fetch(base, "/api/v1/mirv-agent/artifacts/install.ps1")
        if status != 200:
            fail(f"install.ps1 returned {status}")
        sh_text = sh.decode("utf-8")
        ps_text = ps.decode("utf-8")
        for item in keyring:
            key_id = str(item.get("key_id", ""))
            public_key = str(item.get("public_key", ""))
            if not key_id or not public_key:
                fail("invalid expected public keyring entry")
            if f"{key_id} {public_key}" not in sh_text:
                fail("install.sh does not embed the expected public key")
            if f'"{key_id}" = "{public_key}"' not in ps_text:
                fail("install.ps1 does not embed the expected public key")
        if "PRIVATE KEY" in sh_text or "PRIVATE KEY" in ps_text:
            fail("install scripts contain private key material")
        print("PASS: exact image install scripts embed the expected public key")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
