import json, os, urllib.error, urllib.request

BASE = os.environ["MIRV_TEST_BASE"]
AP = BASE + "/api/v1/mirv-agent"


def post(path, payload, xff=None, extra=None):
    headers = {"Content-Type": "application/json"}
    if xff is not None:
        headers["X-Forwarded-For"] = xff
    if extra:
        headers.update(extra)
    req = urllib.request.Request(BASE + path, data=json.dumps(payload).encode(),
                                 headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


# Fixed canonical prime-order Ed25519 public keys for independent challenge clients.
VALID_PUBLIC_KEYS = {
    1: "ebVWLo_mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ",
    2: "Q83AI9ItX54QfRoGk0V9NdHRDrfSHHIRkvVvXeQGZdM",
}


def public_key(index):
    return VALID_PUBLIC_KEYS[index]


def challenge(pub, xff=None, extra=None):
    return post("/api/v1/mirv-agent/enroll/challenge",
                {"schema_version": 1, "identity": {"algorithm": "ed25519", "public_key": pub}},
                xff=xff, extra=extra)


def expect_rate_limited(pub, xff, extra=None):
    for allowed in range(240):
        status, value = challenge(pub, xff, extra)
        assert status == 200, (allowed, status, value)
    status, value = challenge(pub, xff, extra)
    assert status == 429 and value.get("error") == "rate_limited", (status, value)


# Independent clients behind one trusted proxy have independent challenge buckets.
first = "203.0.113.10"
expect_rate_limited(public_key(1), first)
status, value = challenge(public_key(1), "198.51.100.200, " + first)
assert status == 429 and value.get("error") == "rate_limited", (status, value)
status, _ = challenge(public_key(1), "203.0.113.11")
assert status == 200, status
status, _ = challenge(public_key(1), "2001:db8::10")
assert status == 200, status
# Malformed forwarding headers safely fall back to the trusted TCP peer bucket.
for allowed in range(240):
    status, _ = challenge(public_key(2), "garbage")
    assert status == 200, (allowed, status)
status, value = challenge(public_key(2), "garbage")
assert status == 429 and value.get("error") == "rate_limited", (status, value)
status, value = challenge(public_key(2), None, {"X-Real-IP": "203.0.113.50", "Forwarded": "for=203.0.113.51"})
assert status == 429 and value.get("error") == "rate_limited", (status, value)
status, _ = challenge(public_key(2), "203.0.113.12")
assert status == 200, status

# Weak/non-canonical Ed25519 keys are rejected before signature verification.
status, value = challenge("A" * 43, "203.0.113.9")
assert status == 400 and value.get("error") == "invalid_input", (status, value)

# Invalid keyless signatures use the same trusted client IP selection.
# The all-zero signature is deterministically invalid for this fixed valid
# prime-order key and exercises the invalid-signature bucket.
invalid = {
    "schema_version": 1,
    "binding": {"org_id": None, "department_id": None, "location_id": None},
    "hostname": "trusted-proxy-smoke",
    "os": "linux",
    "arch": "amd64",
    "agent_version": "1.0.0",
    "capabilities": ["snapshot_v1"],
    "nonce": "nonce1234567890123456",
    "challenge": "A" * 43,
    "identity": {"algorithm": "ed25519", "public_key": VALID_PUBLIC_KEYS[1], "signature": "A" * 86},
}
bad_client = "198.51.100.30"
for allowed in range(60):
    status, value = post("/api/v1/mirv-agent/enroll", invalid, xff=bad_client)
    assert status == 401 and value.get("error") == "invalid_enrollment_signature", (allowed, status, value)
status, value = post("/api/v1/mirv-agent/enroll", invalid, xff=bad_client)
assert status == 429 and value.get("error") == "rate_limited", (status, value)
status, value = post("/api/v1/mirv-agent/enroll", invalid, xff="192.0.2.99, " + bad_client)
assert status == 429 and value.get("error") == "rate_limited", (status, value)
status, value = post("/api/v1/mirv-agent/enroll", invalid, xff="198.51.100.31")
assert status == 401 and value.get("error") == "invalid_enrollment_signature", (status, value)
status, value = post("/api/v1/mirv-agent/enroll", invalid, xff="2001:db8::20")
assert status == 401 and value.get("error") == "invalid_enrollment_signature", (status, value)

print("PASS: trusted proxy client IP isolation (IPv4/IPv6, NAT, chain, malformed fallback)")
