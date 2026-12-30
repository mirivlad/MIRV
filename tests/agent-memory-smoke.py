"""API checks for TMS #381: SMBIOS memory modules, slot identity, unavailable
DMI carry-forward and unchanged snapshot fact recovery."""
import copy
import json
import os
import urllib.error
import urllib.request
import http.cookiejar
import uuid

BASE = os.environ["MIRV_TEST_BASE"]
ORIGIN = os.environ["MIRV_PUBLIC_ORIGIN"]
ADMIN_PW = os.environ["MIRV_TEST_ADMIN_PASSWORD"]
SUF = uuid.uuid4().hex[:8]
AP = "/api/v1"


def raw(path, method="GET", payload=None, headers=None, opener=None, csrf=False, raw_body=None):
    h = dict(headers or {})
    data = None
    if raw_body is not None:
        data = raw_body
    elif payload is not None:
        data = json.dumps(payload).encode()
        h["Content-Type"] = "application/json"
    if csrf:
        h.update({"Origin": ORIGIN, "X-MIRV-CSRF": "1"})
    req = urllib.request.Request(BASE + path, data=data, headers=h, method=method)
    op = opener or urllib.request.build_opener()
    try:
        resp = op.open(req, timeout=60)
    except urllib.error.HTTPError as e:
        resp = e
    with resp:
        body = resp.read()
        ctype = resp.headers.get("Content-Type", "")
        try:
            val = json.loads(body) if body and "json" in ctype else body
        except Exception:
            val = body
        return resp.status, val


def expect(path, status, method=None, payload=None, opener=None, csrf=False, headers=None):
    if method is None:
        method = "POST" if payload is not None else "GET"
    st, val = raw(path, method, payload, headers=headers, opener=opener, csrf=csrf)
    assert st == status, (method, path, st, val)
    return val


def admin(c, path, status=200, method=None, payload=None):
    if method is None:
        method = "POST" if payload is not None else "GET"
    return expect(AP + path, status, method, payload, opener=c, csrf=method == "POST")


def rkey(prefix):
    return prefix + "-" + uuid.uuid4().hex[:12]


jar = http.cookiejar.CookieJar()
root = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
expect(AP + "/auth/login", 200, "POST", {"username": "rootadmin", "password": ADMIN_PW}, opener=root, csrf=True)
org = admin(root, "/organizations", 200, "POST", {"name": "Memory smoke " + SUF, "request_key": rkey("org")})["id"]
key = admin(root, "/agents/registration-keys", 200, "POST", {
    "scope": "org", "org_id": org, "label": "memory", "binding": {}, "request_key": rkey("key")})
enroll_body = {
    "schema_version": 1, "registration_key": key["secret"], "binding": {"org_id": org},
    "hostname": "memory-pc-" + SUF, "os": "linux", "arch": "amd64", "agent_version": "0.5.6",
    "capabilities": ["snapshot_v1", "offline_collect"], "nonce": "n" + uuid.uuid4().hex}
st, enrolled = raw(AP + "/mirv-agent/enroll", "POST", enroll_body)
assert st == 201, (st, enrolled)
agent_id, auth = enrolled["agent_id"], {"Authorization": "Bearer " + enrolled["credential"]}

base = json.load(open("tests/fixtures/mirv-agent/snapshot-real-pc.json"))
base["source"] = "agent"
base["agent_id"] = agent_id
base["sample_id"] = str(uuid.uuid4())
base["host"]["hostname"] = "memory-pc-" + SUF
base["sections"]["system"]["hostname"] = "memory-pc-" + SUF
base["sections"]["memory"] = {
    "total_bytes": 32742666240,
    "modules": [
        {"locator": "DIMM_A1", "bank": "BANK 0", "size_bytes": 17179869184, "type": "DDR5"},
        {"locator": "DIMM_B1", "bank": "BANK 0", "size_bytes": 17179869184, "type": "DDR5"},
    ],
}
base["warnings"] = []
base["errors"] = []
up = expect(AP + "/mirv-agent/snapshots", 201, "POST", base,
            headers={"Content-Type": "application/json", **auth})
assert up["status"] == "accepted" and up["changed"] is True, up

rows = admin(root, "/agents/discovered-systems?org_id=" + org + "&offset=0")
assert len(rows) == 1, rows
obs_id = rows[0]["id"]
detail = admin(root, "/agents/discovered/" + obs_id)
assert detail["facts"]["memory_total_bytes"] == 32742666240
assert detail["facts"]["memory_modules"] == 2
modules = [c for c in detail["components"] if c["facts"].get("component") == "memory_module"]
assert len(modules) == 2, modules
by_locator = {m["facts"].get("locator"): m for m in modules}
assert set(by_locator) == {"DIMM_A1", "DIMM_B1"}
assert by_locator["DIMM_A1"]["identifiers"] == []  # no serial invented
assert by_locator["DIMM_A1"]["facts"]["size_bytes"] == 17179869184
first_ids = {loc: by_locator[loc]["id"] for loc in by_locator}

# A new snapshot with the same slot but no vendor/serial changes module facts
# in place, preserving the observation identity within PC+slot.
changed = copy.deepcopy(base)
changed["sample_id"] = str(uuid.uuid4())
changed["collected_at"] = "2026-12-30T05:00:00Z"
changed["sections"]["memory"]["modules"][0]["size_bytes"] = 34359738368
changed["sections"]["memory"]["modules"][0]["type"] = "DDR5"
up2 = expect(AP + "/mirv-agent/snapshots", 201, "POST", changed,
             headers={"Content-Type": "application/json", **auth})
assert up2["changed"] is True, up2
detail2 = admin(root, "/agents/discovered/" + obs_id)
modules2 = {c["facts"].get("locator"): c for c in detail2["components"] if c["facts"].get("component") == "memory_module"}
assert modules2["DIMM_A1"]["id"] == first_ids["DIMM_A1"], "slot identity must stay stable"
assert modules2["DIMM_A1"]["facts"]["size_bytes"] == 34359738368
assert detail2["facts"]["memory_modules"] == 2

# DMI/SMBIOS unavailable: incomplete snapshot must not make modules disappear
# or create missing discrepancies. The previous module facts/count are kept.
unavailable = copy.deepcopy(base)
unavailable["sample_id"] = str(uuid.uuid4())
unavailable["collected_at"] = "2026-12-30T06:00:00Z"
unavailable["sections"]["memory"] = {"total_bytes": 32742666240, "modules": []}
unavailable["warnings"] = [{
    "code": "collector.smbios_unavailable", "collector": "memory",
    "message": "SMBIOS memory module details are unavailable", "occurred_at": "2026-12-30T06:00:00Z"}]
up3 = expect(AP + "/mirv-agent/snapshots", 201, "POST", unavailable,
             headers={"Content-Type": "application/json", **auth})
assert up3["changed"] is True, up3
detail3 = admin(root, "/agents/discovered/" + obs_id)
modules3 = {c["facts"].get("locator"): c for c in detail3["components"] if c["facts"].get("component") == "memory_module"}
assert set(modules3) == {"DIMM_A1", "DIMM_B1"}, modules3
assert detail3["facts"]["memory_modules"] == 2
missing = [d for d in detail3.get("context_discrepancies", []) if d.get("kind") == "missing" and d.get("component") == "memory_module"]
assert missing == [], missing
assert not any(d.get("kind") == "missing" and "memory" in json.dumps(d) for d in detail3.get("context_discrepancies", []))

# Cross-tenant/unauthenticated access still denied.
st, _ = raw(AP + "/agents/discovered/" + obs_id)
assert st == 401, st
st, _ = raw(AP + "/agents/" + agent_id + "/snapshots/" + base["sample_id"])
assert st == 401, st
print("PASS: memory facts/modules API, slot identity, unavailable-DMI preservation and auth checks")
