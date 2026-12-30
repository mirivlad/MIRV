"""End-to-end API checks for TMS #380: discovered PC workflow, grouped systems,
adoption into primary inventory, standalone peripherals, conflicts and ACL."""
import copy
import hashlib
import json
import os
import threading
import urllib.error
import urllib.request
import urllib.parse
import http.cookiejar
import uuid

BASE = os.environ["MIRV_TEST_BASE"]
ORIGIN = os.environ["MIRV_PUBLIC_ORIGIN"]
ADMIN_PW = os.environ["MIRV_TEST_ADMIN_PASSWORD"]
SUF = uuid.uuid4().hex[:8]
AP = "/api/v1"


def new_client(username="rootadmin"):
    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    st, body, _ = raw("/api/v1/auth/login", "POST", {"username": username, "password": ADMIN_PW}, opener=op, csrf=True)
    assert st == 200, (username, st, body)
    return op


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
        return resp.status, val, resp.headers


def expect(path, status, method=None, payload=None, opener=None, csrf=False, error=None, headers=None):
    if method is None:
        method = "POST" if payload is not None else "GET"
    st, val, _ = raw(path, method, payload, headers=headers, opener=opener, csrf=csrf)
    assert st == status, (method, path, st, val)
    if error is not None:
        assert isinstance(val, dict) and val.get("error") == error, (path, st, val, error)
    return val


def admin(c, path, status=200, method=None, payload=None, error=None):
    if method is None:
        method = "POST" if payload is not None else "GET"
    return expect(AP + path, status, method, payload, opener=c, csrf=method in ("POST", "PUT", "DELETE"), error=error)


def agent_req(path, method, payload, headers, status):
    st, val, _ = raw(AP + "/mirv-agent" + path, method, payload, headers={"Content-Type": "application/json", **headers})
    assert st == status, (path, st, val)
    return val


def rkey(prefix):
    return prefix + "-" + uuid.uuid4().hex[:12]


def fixture(name):
    return json.load(open("tests/fixtures/mirv-agent/" + name))


created_orgs = []


def new_org(c, name):
    org_id = admin(c, "/organizations", 200, "POST", {"name": name + " " + SUF, "request_key": rkey("org")})["id"]
    created_orgs.append(org_id)
    return org_id


def purge_delete(c, org):
    admin(c, "/organizations/" + org + "/change", 200, "POST", {"action": "archive"})
    impact = admin(c, "/runbooks/purge-impact?id=" + org)
    admin(c, "/organizations/" + org + "/purge", 200, "POST", {
        "mode": "delete", "confirmation": org, "snapshot": impact["snapshot"]})


def enroll(c, org, host, max_uses=1):
    key = admin(c, "/agents/registration-keys", 200, "POST", {
        "scope": "org", "org_id": org, "label": host, "binding": {}, "max_uses": max_uses, "request_key": rkey("key")})
    body = {"schema_version": 1, "registration_key": key["secret"], "binding": {"org_id": org},
            "hostname": host, "os": "linux", "arch": "amd64", "agent_version": "0.6.0",
            "capabilities": ["snapshot_v1", "offline_collect"], "nonce": "n" + uuid.uuid4().hex}
    val = agent_req("/enroll", "POST", body, {}, 201)
    return val["agent_id"], {"Authorization": "Bearer " + val["credential"]}


def upload(agent_id, auth, snap, expected=201):
    snap = copy.deepcopy(snap)
    snap["agent_id"] = agent_id
    snap["sample_id"] = str(uuid.uuid4())
    snap["source"] = "agent"
    return expect(AP + "/mirv-agent/snapshots", expected, "POST", snap,
                  headers={**auth, "Content-Type": "application/json"})


def import_offline(org, snap):
    snap = copy.deepcopy(snap)
    snap["agent_id"] = None
    snap["sample_id"] = str(uuid.uuid4())
    snap["source"] = "offline"
    return expect(AP + "/agents/import", 201, "POST",
                  {"org_id": org, "snapshot": snap, "request_key": rkey("imp")}, opener=root, csrf=True)


def systems(c, org, match="", query="", offset=0):
    p = ["org_id=" + org, "offset=" + str(offset)]
    if match:
        p.append("match_state=" + match)
    if query:
        p.append("q=" + urllib.parse.quote(query))
    return admin(c, "/agents/discovered-systems?" + "&".join(p))


def system_detail(c, obs_id):
    return admin(c, "/agents/discovered/" + obs_id)


def preview(c, obs_id, asset=None):
    return admin(c, "/agents/discovered/" + obs_id + "/adoption-preview" + (("?asset_id=" + asset) if asset else ""))


def adopt(c, obs_id, detail, fields, peripherals, key=None, expected=200, error=None, version=None, asset_id=None):
    body = {"version": detail["version"] if version is None else version,
            "request_key": key or rkey("adopt"), "fields": fields, "peripherals": peripherals}
    if asset_id:
        body["asset_id"] = asset_id
    return admin(c, "/agents/discovered/" + obs_id + "/adopt", expected, "POST", body, error=error)


def asset(c, asset_id):
    return admin(c, "/inventory/assets/" + asset_id)


def components(c, asset_id):
    return admin(c, "/inventory/assets/" + asset_id + "/components?offset=0")


def assets(c, org, query=""):
    return admin(c, "/inventory/assets?org=" + org + "&offset=0" + ("&q=" + query if query else ""))


def dir_record(c, org, kind, name):
    return admin(c, "/directory/write", 200, "POST", {
        "org_id": org, "kind": kind, "action": "create", "request_key": rkey(kind), "name": name})


def upload_variant(agent_id, auth, base, mutate):
    snap = copy.deepcopy(base)
    mutate(snap)
    return upload(agent_id, auth, snap)


root = new_client()
print("SUF", SUF)

# ---------------------------------------------------------------------------
# 1. Real working PC fixture: grouped system, readable components/peripherals,
#    preview, one-step adoption, standalone peripheral links, unchanged rescan.
# ---------------------------------------------------------------------------
org = new_org(root, "PC Workflow")
dept = dir_record(root, org, "department", "IT department")["id"]
loc = dir_record(root, org, "location", "Office 101")["id"]
staff = dir_record(root, org, "staff", "Ivan Petrov")["id"]
responsible = dir_record(root, org, "staff", "Petr Sidorov")["id"]

agent, auth = enroll(root, org, "mirv.office.kp.ru")
real = fixture("snapshot-real-pc.json")
real["host"]["hostname"] = "mirv"
real["sections"]["system"]["hostname"] = "mirv"
up = upload(agent, auth, real)
assert up["status"] == "accepted" and up.get("changed") is True, up
snapshot_sample = up["sample_id"]

# Raw technical snapshot keeps virtual NIC data.
raw_snap = admin(root, "/agents/" + agent + "/snapshots/" + snapshot_sample)
raw_nics = {n.get("name") for n in raw_snap["payload"]["sections"]["nics"]}
assert {"eth0", "veth13ab", "docker0", "br-0f31a2"} <= raw_nics, raw_nics
assert raw_snap["payload"]["sections"]["memory"]["modules"] == []

rows = systems(root, org)
assert len(rows) == 1, rows
row = rows[0]
assert row["hostname"] == "mirv" and row["os"] == "Debian GNU/Linux"
assert row["has_strong_id"] is False and row["strong_identifiers"] == []
assert row["linked_asset"] is None and row["component_count"] == 7, row
assert row["peripheral_count"] == 6, row
assert len(systems(root, org, "unmatched")) == 1
assert len(systems(root, org, "", "KINGSTON")) == 1, "component facts must be searchable on grouped systems"
assert systems(root, org, "", "no-such-system-" + SUF) == []

detail = system_detail(root, row["id"])
assert detail["entity_kind"] == "system" and detail["snapshot_sample_id"] == snapshot_sample
assert detail["facts"]["memory_total_bytes"] == 34359738368
assert detail["facts"]["memory_modules"] == 0
internal = [c for c in detail["components"] if c["class"] == "internal"]
peripherals = [c for c in detail["components"] if c["class"] == "peripheral"]
assert len(internal) == 7 and len(peripherals) == 6, (len(internal), len(peripherals))
assert not any("veth" in json.dumps(c) or "docker0" in json.dumps(c) or "br-0f31a2" in json.dumps(c) for c in detail["components"])
assert not any(i.get("kind") == "mac" and i.get("value") == "aabbccddee01" for i in detail["identifiers"])
assert {p["peripheral_kind"] for p in peripherals} == {"monitor", "printer", "keyboard", "mouse", "peripheral"}
assert any(p["facts"].get("model") == "24EA53" for p in peripherals)
assert any(p["facts"].get("model") == "VE258" for p in peripherals)
assert any(p["facts"].get("name") == "HP LaserJet P1005" for p in peripherals)
comp_list = admin(root, "/agents/discovered-components?org_id=" + org + "&class=peripheral&offset=0")
assert len(comp_list) == 6 and all(c["class"] == "peripheral" for c in comp_list)
assert not any("veth" in json.dumps(c) or "docker0" in json.dumps(c) for c in admin(root, "/agents/discovered-components?org_id=" + org + "&offset=0"))

pv = preview(root, detail["id"])
assert pv["can_create"] is True and "weak_identity" in pv["warnings"], pv
assert pv["suggested"]["name"] == "mirv" and pv["suggested"]["kind"] == "pc"
assert pv["suggested"]["serial_number"] == ""
assert len(pv["components"]) == 7 and len(pv["peripherals"]) == 6
assert {p["peripheral_kind"] for p in pv["peripherals"]} == {"monitor", "printer", "keyboard", "mouse", "peripheral"}

stock_before = admin(root, "/inventory/stock?org=" + org + "&offset=0")
periph_by_kind = {}
for p in pv["peripherals"]:
    periph_by_kind.setdefault(p["peripheral_kind"], []).append(p)
monitors = periph_by_kind["monitor"]
printer = periph_by_kind["printer"][0]
keyboard = periph_by_kind["keyboard"][0]
mouse = periph_by_kind["mouse"][0]
other = periph_by_kind["peripheral"][0]
monitor_24 = next(m for m in monitors if m["name"] == "24EA53")
monitor_ve = next(m for m in monitors if m["name"] == "VE258")
assert monitor_24["action"] == "create" and printer["action"] == "create"

fields = {"name": "PC mirv", "kind": "pc", "inventory_number": "INV-" + SUF + "-01",
          "accounting": "booked", "department_id": dept, "location_id": loc,
          "user_id": staff, "responsible_id": responsible, "notes": "Primary acceptance"}
periph_payload = [
    {"observation_id": monitor_24["observation_id"], "include": True, "inventory_number": "MON-INV-" + SUF, "asset_id": None},
    {"observation_id": monitor_ve["observation_id"], "include": True, "inventory_number": None, "asset_id": None},
    {"observation_id": printer["observation_id"], "include": True, "inventory_number": "PRN-INV-" + SUF, "asset_id": None},
    {"observation_id": keyboard["observation_id"], "include": True, "inventory_number": "KB-INV-" + SUF, "asset_id": None},
    {"observation_id": mouse["observation_id"], "include": False, "inventory_number": None, "asset_id": None},
    {"observation_id": other["observation_id"], "include": False, "inventory_number": None, "asset_id": None},
]
adopt_key = rkey("adopt-pc")
adopted = adopt(root, detail["id"], detail, fields, periph_payload, key=adopt_key)
host_id = adopted["asset_id"]
host = adopted["asset"]
assert host["kind"] == "pc" and host["origin"] == "primary_inventory"
assert host["name"] == "PC mirv" and host["inventory_number"] == "INV-" + SUF + "-01"
assert host["accounting"] == "booked" and host["user_name"] == "Ivan Petrov"
assert host["department_name"] == "IT department" and host["location_name"] == "Office 101"
assert host["responsible_name"] == "Petr Sidorov"

created_components = components(root, host_id)
assert len(created_components) == 7, created_components
assert all(c["kind"] == "component" and c["parent_id"] == host_id and c["origin"] == "primary_inventory" for c in created_components)
assert {c["component_type"] for c in created_components} == {"baseboard", "cpu", "disk", "gpu", "nic", "chassis"}
assert sum(1 for c in created_components if c["component_type"] == "disk") == 2
assert any("KINGSTON SA400S3" in c["name"] for c in created_components)
assert any(c["serial_number"] == "MSI-M450-SERIAL-001" for c in created_components)
assert not any(c["serial_number"].lower().startswith("aabbccddee") for c in created_components)

# Peripherals: separate assets linked to the PC, optional inventory numbers; mouse/ITE stay observed.
ok_assets = [a for a in assets(root, org) if a["kind"] == "peripheral"]
assert len(ok_assets) == 4, ok_assets
by_serial = {a["serial_number"]: a for a in ok_assets if a.get("serial_number")}
mon_asset = by_serial["MON-LG-24EA53-1"]
assert mon_asset["parent_id"] is None and mon_asset["accounting"] == "booked"
assert mon_asset["inventory_number"] == "MON-INV-" + SUF and mon_asset["location_id"] == loc and mon_asset["user_id"] == staff
assert any(a["name"] == "HP LaserJet P1005" and a["inventory_number"] == "PRN-INV-" + SUF for a in ok_assets)
kb_asset = by_serial["KB-REAL-001"]
assert kb_asset["inventory_number"] == "KB-INV-" + SUF
assert not any(a["serial_number"] in ("MOUSE-REAL-001",) or a["name"] == "ITE Device" for a in ok_assets)

# Adopted/reused peripheral observations are visibly linked to their own standalone cards;
# observed-only keyboard/mouse/other devices remain unlinked.
detail_after = system_detail(root, detail["id"])
periph_after = {c["id"]: c for c in detail_after["components"] if c["class"] == "peripheral"}
mon_after = periph_after[monitor_24["observation_id"]]
assert mon_after["match_state"] == "matched" and mon_after["matches"][0]["asset_id"] == mon_asset["id"]
assert mon_after["matches"][0]["asset_name"] == mon_asset["name"]
assert periph_after[monitor_ve["observation_id"]]["match_state"] == "matched"
printer_asset = next(a for a in ok_assets if a["name"] == "HP LaserJet P1005")
assert periph_after[printer["observation_id"]]["matches"][0]["asset_id"] == printer_asset["id"]
assert periph_after[keyboard["observation_id"]]["matches"][0]["asset_id"] == kb_asset["id"]
assert periph_after[mouse["observation_id"]]["match_state"] == "ignored"
assert periph_after[other["observation_id"]]["match_state"] == "ignored"

ctx = admin(root, "/inventory/assets/" + host_id + "/agent")
assert ctx["linked"] is True and ctx["agent"]["id"] == agent
assert ctx["observation"]["id"] == detail["id"] and ctx["observation"]["snapshot_sample_id"] == snapshot_sample
assert len(ctx["snapshots"]) == 1 and ctx["latest_snapshot"]["sample_id"] == snapshot_sample
linked_periph_ids = {p["id"] for p in ctx["connected_peripherals"]}
assert len(linked_periph_ids) == 4 and mon_asset["id"] in linked_periph_ids
assert ctx["discrepancies"] == []
assert ctx["inventory_suggestions"] == []
assert admin(root, "/inventory/stock?org=" + org + "&offset=0") == stock_before, "acceptance must not move warehouse stock"

history = admin(root, "/agents/" + agent + "/history?offset=0")
assert any(h.get("action") == "agent.discovered.adopt" for h in history), history

# Idempotent replay returns the same result with no duplicates.
replay = adopt(root, detail["id"], detail, fields, periph_payload, key=adopt_key, version=detail["version"])
assert replay["asset_id"] == host_id and replay["asset"]["version"] == adopted["asset"]["version"]
assert len(components(root, host_id)) == 7
assert len([a for a in assets(root, org) if a["kind"] == "peripheral"]) == 4

# Rescan with only volatile network/connection changes creates no new snapshot or card duplicates.
rescan = copy.deepcopy(real)
rescan["sections"]["nics"][0]["ips"] = [{"address": "192.168.1.99", "observed_at": "2026-12-30T03:50:00Z"}]
rescan["sections"]["nics"][1]["name"] = "veth999999"
rescan["sections"]["nics"][1]["mac"] = "aa:bb:cc:dd:ee:99"
rescan["sections"]["peripherals"][0]["connected"] = False
rescan_up = upload(agent, auth, rescan)
assert rescan_up["status"] == "accepted" and rescan_up.get("changed") is False, rescan_up
assert len(admin(root, "/agents/" + agent + "/snapshots")) == 1
assert len(components(root, host_id)) == 7
ctx2 = admin(root, "/inventory/assets/" + host_id + "/agent")
assert len(ctx2["snapshots"]) == 1 and ctx2["observation"]["id"] == detail["id"]

# A real component disappearance creates a new snapshot and reconciliation proposal
# without moving stock or editing the card automatically.
changed = copy.deepcopy(real)
changed["sections"]["disks"] = changed["sections"]["disks"][:1]
changed_up = upload(agent, auth, changed)
assert changed_up["status"] == "accepted" and changed_up.get("changed") is True, changed_up
assert len(admin(root, "/agents/" + agent + "/snapshots?offset=0")) == 2
assert len(components(root, host_id)) == 7
assert admin(root, "/inventory/stock?org=" + org + "&offset=0") == stock_before
proposals = admin(root, "/agents/inventory-suggestions?org_id=" + org + "&status=suggested&offset=0")
assert any(g["operation"] == "remove_component" and g["system_observation_id"] == detail["id"] for g in proposals), proposals
assert any(g["operation"] == "remove_component" for g in system_detail(root, detail["id"])["inventory_suggestions"])

print("PASS: grouped real-PC system, readable configuration, one-step acceptance, peripherals, unchanged and changed rescan")

# ---------------------------------------------------------------------------
# 2. Strong identifier conflict, duplicate inventory number rollback and link existing.
# ---------------------------------------------------------------------------
org_s = new_org(root, "Strong conflict")
existing = admin(root, "/inventory/write", 200, "POST", {
    "org_id": org_s, "action": "create", "version": 0, "request_key": rkey("asset"),
    "fields": {"name": "Existing PC", "kind": "pc", "serial_number": "STRONG-SYS-" + SUF, "manufacturer": "Gigabyte"}})["id"]
ag_s, auth_s = enroll(root, org_s, "strong-" + SUF)
strong_snap = fixture("snapshot-linux-agent.json")
strong_snap["sections"]["smbios"]["serial_number"] = "STRONG-SYS-" + SUF
strong_snap["sections"]["smbios"]["manufacturer"] = "Gigabyte"
strong_snap["sections"]["system"]["manufacturer"] = "Gigabyte"
upload(ag_s, auth_s, strong_snap)
srow = systems(root, org_s)[0]
sdet = system_detail(root, srow["id"])
assert sdet["has_strong_id"] is True and srow["component_count"] == 6
pv_s = preview(root, sdet["id"])
assert pv_s["strong_state"] == "matched" and pv_s["can_create"] is False and "strong_match" in pv_s["warnings"]
assert any(c["asset_id"] == existing for c in pv_s["candidates"])
before_assets = len(assets(root, org_s))
adopt(root, sdet["id"], sdet, {"name": "Duplicate strong", "kind": "pc", "inventory_number": "NEW-" + SUF, "accounting": "unrecorded"}, [], expected=409, error="lifecycle_conflict")
assert len(assets(root, org_s)) == before_assets
# Linking a strong-match system to any other card is refused; explicit linking to the matched card is allowed.
wrong_target = admin(root, "/inventory/write", 200, "POST", {
    "org_id": org_s, "action": "create", "version": 0, "request_key": rkey("asset"),
    "fields": {"name": "Other PC", "kind": "pc", "inventory_number": "OTHER-" + SUF}})["id"]
pv_wrong = preview(root, sdet["id"], wrong_target)
assert pv_wrong["can_create"] is False and "invalid_target" in pv_wrong["warnings"], pv_wrong
adopt(root, sdet["id"], sdet, {}, [], asset_id=wrong_target, expected=409, error="lifecycle_conflict")
assert components(root, wrong_target) == []
# Link existing mode sends empty fields and links components into the existing card.
linked = adopt(root, sdet["id"], sdet, {}, [], asset_id=existing)
assert linked["asset_id"] == existing and len(components(root, existing)) == 6

# Duplicate inventory number: server rejects and rolls back the whole acceptance.
org_d = new_org(root, "Duplicate inventory")
ag_d, auth_d = enroll(root, org_d, "dup-inv-" + SUF)
base_d = fixture("snapshot-real-pc.json")
base_d["sections"]["memory"] = {"total_bytes": 8 << 30, "modules": []}
upload(ag_d, auth_d, base_d)
drow = systems(root, org_d)[0]
ddet = system_detail(root, drow["id"])
existing_d = admin(root, "/inventory/write", 200, "POST", {
    "org_id": org_d, "action": "create", "version": 0, "request_key": rkey("asset"),
    "fields": {"name": "Existing dated PC", "kind": "pc", "inventory_number": "DUP-INV-" + SUF}})["id"]
n_assets_before = len(assets(root, org_d))

# Optimistic version is mandatory (0 does not bypass the check), and directory
# references must belong to this organization and matching kind.
adopt(root, ddet["id"], ddet, {"name": "Zero version", "kind": "pc", "inventory_number": "ZERO-" + SUF, "accounting": "unrecorded"}, [], version=0, expected=400, error="invalid_input")
assert len(assets(root, org_d)) == n_assets_before and system_detail(root, ddet["id"])["primary_adopted"] is False
dept_d = dir_record(root, org_d, "department", "Duplicate dept")["id"]
staff_d = dir_record(root, org_d, "staff", "Duplicate staff")["id"]
dept_s = dir_record(root, org_s, "department", "Foreign dept")["id"]
adopt(root, ddet["id"], ddet, {"name": "Bad dept", "kind": "pc", "department_id": dept_s}, [], expected=409, error="invalid_parent")
adopt(root, ddet["id"], ddet, {"name": "Wrong kind", "kind": "pc", "department_id": staff_d}, [], expected=409, error="invalid_parent")
adopt(root, ddet["id"], ddet, {"name": "Bad uuid", "kind": "pc", "department_id": "not-a-uuid"}, [], expected=400, error="invalid_input")
assert len(assets(root, org_d)) == n_assets_before

adopt(root, ddet["id"], ddet, {"name": "Rollback PC", "kind": "pc", "inventory_number": "DUP-INV-" + SUF, "accounting": "booked"}, [], expected=409, error="duplicate_inventory_number")
after_assets = assets(root, org_d)
assert len(after_assets) == n_assets_before and existing_d in [a["id"] for a in after_assets]
ddet_after = system_detail(root, ddet["id"])
assert ddet_after["linked_asset"] is None and ddet_after["primary_adopted"] is False
assert preview(root, ddet["id"])["can_create"] is True
# Failure after the host/components would be created (invalid peripheral) rolls back everything.
adopt(root, ddet["id"], ddet_after, {"name": "Rollback peripheral", "kind": "pc",
     "inventory_number": "ROLLBACK-" + SUF, "accounting": "booked"},
     [{"observation_id": "00000000-0000-4000-8000-000000000000", "include": True}],
     expected=409, error="lifecycle_conflict")
assert len(assets(root, org_d)) == n_assets_before
ddet_rollback = system_detail(root, ddet["id"])
assert ddet_rollback["linked_asset"] is None and ddet_rollback["primary_adopted"] is False
assert preview(root, ddet["id"])["can_create"] is True

# Duplicate peripheral inventory number after host/component/first-peripheral work
# must roll back the whole acceptance, and the failed request key is free to retry.
existing_periph_inv = admin(root, "/inventory/write", 200, "POST", {
    "org_id": org_d, "action": "create", "version": 0, "request_key": rkey("asset"),
    "fields": {"name": "Existing peripheral inv", "kind": "peripheral", "inventory_number": "PDUP-INV-" + SUF}})["id"]
n_assets_before = len(assets(root, org_d))
pv_d = preview(root, ddet["id"])
first_periphs = pv_d["peripherals"][:2]
periph_dup_key = rkey("periph-dup")
dup_payload = [
    {"observation_id": first_periphs[0]["observation_id"], "include": True, "inventory_number": None, "asset_id": None},
    {"observation_id": first_periphs[1]["observation_id"], "include": True, "inventory_number": "PDUP-INV-" + SUF, "asset_id": None},
]
adopt(root, ddet["id"], ddet, {"name": "Rollback periph inv", "kind": "pc", "inventory_number": "OK-PC-" + SUF, "accounting": "booked"},
      dup_payload, key=periph_dup_key, expected=409, error="duplicate_inventory_number")
assert len(assets(root, org_d)) == n_assets_before and existing_periph_inv in [a["id"] for a in assets(root, org_d)]
ddet_rollback = system_detail(root, ddet["id"])
assert ddet_rollback["primary_adopted"] is False and preview(root, ddet["id"])["can_create"] is True
fixed_payload = copy.deepcopy(dup_payload)
fixed_payload[1]["inventory_number"] = None
retry = adopt(root, ddet["id"], ddet_rollback, {"name": "Retry after rollback", "kind": "pc",
     "inventory_number": "OK-PC-" + SUF, "accounting": "booked", "department_id": dept_d}, fixed_payload, key=periph_dup_key)
assert retry["asset_id"] and len(components(root, retry["asset_id"])) == 7
print("PASS: strong conflict cannot be bypassed, link-existing adopts components, version/directory validation and all rollback paths")

# ---------------------------------------------------------------------------
# 3. Concurrent/repeated acceptance is atomic and idempotent.
# ---------------------------------------------------------------------------
org_c = new_org(root, "Concurrent accept")
ag_c, auth_c = enroll(root, org_c, "concurrent-" + SUF)
upload(ag_c, auth_c, fixture("snapshot-real-pc.json"))
crow = systems(root, org_c)[0]
cdet = system_detail(root, crow["id"])
cfields = {"name": "Concurrent PC", "kind": "pc", "inventory_number": "CONC-" + SUF, "accounting": "unrecorded"}
ckey = rkey("concurrent")
results = []


def worker_accept():
    try:
        results.append(("ok", adopt(root, cdet["id"], cdet, cfields, [], key=ckey)))
    except AssertionError as exc:
        results.append(("err", str(exc)))


threads = [threading.Thread(target=worker_accept) for _ in range(2)]
for th in threads:
    th.start()
for th in threads:
    th.join()
assert all(kind == "ok" for kind, _ in results), results
assert len({value["asset_id"] for _, value in results}) == 1, results
created_hosts = [a for a in assets(root, org_c) if a["name"] == "Concurrent PC"]
assert len(created_hosts) == 1 and len(components(root, created_hosts[0]["id"])) == 7
# Same request key with changed payload is rejected without touching the original.
adopt(root, cdet["id"], cdet, {"name": "Concurrent changed", "kind": "pc", "inventory_number": "CONCCHG-" + SUF, "accounting": "unrecorded"}, [], key=ckey, expected=409, error="request_key_conflict")
assert len([a for a in assets(root, org_c) if a["name"].startswith("Concurrent PC") or a["name"] == "Concurrent changed"]) == 1
# A stale different request key is rejected as a revision conflict, not a duplicate.
adopt(root, cdet["id"], cdet, {"name": "Concurrent PC 2", "kind": "pc", "inventory_number": "CONC2-" + SUF, "accounting": "unrecorded"}, [], expected=409, error="revision_conflict")
assert len([a for a in assets(root, org_c) if a["name"].startswith("Concurrent PC")]) == 1

def run_threads(fns):
    out = []
    def wrap(fn):
        try:
            out.append(("ok", fn()))
        except AssertionError as exc:
            out.append(("err", str(exc)))
    threads = [threading.Thread(target=wrap, args=(fn,)) for fn in fns]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    return out

# Two different keys racing on the same system/version: one wins, one conflicts.
ag_cd, auth_cd = enroll(root, org_c, "concurrent-diff-" + SUF)
snap_cd = fixture("snapshot-real-pc.json")
snap_cd["host"]["hostname"] = "concurrent-diff-" + SUF
snap_cd["sections"]["system"]["hostname"] = "concurrent-diff-" + SUF
upload(ag_cd, auth_cd, snap_cd)
cd_det = system_detail(root, next(r["id"] for r in systems(root, org_c) if r["hostname"] == "concurrent-diff-" + SUF))
diff_res = run_threads([
    lambda: adopt(root, cd_det["id"], cd_det, {"name": "Concurrent diff", "kind": "pc", "inventory_number": "CD-A-" + SUF, "accounting": "unrecorded"}, [], key=rkey("cd-a")),
    lambda: adopt(root, cd_det["id"], cd_det, {"name": "Concurrent diff", "kind": "pc", "inventory_number": "CD-B-" + SUF, "accounting": "unrecorded"}, [], key=rkey("cd-b")),
])
assert sum(1 for k, _ in diff_res if k == "ok") == 1 and sum(1 for k, _ in diff_res if k == "err") == 1, diff_res
assert "revision_conflict" in next(v for k, v in diff_res if k == "err")
assert len([a for a in assets(root, org_c) if a["name"] == "Concurrent diff"]) == 1

# Two systems racing for the same inventory number: one succeeds, one rolls back.
ag_r1, auth_r1 = enroll(root, org_c, "race-inv-1-" + SUF)
ag_r2, auth_r2 = enroll(root, org_c, "race-inv-2-" + SUF)
for host_race, auth_race in [("race-inv-1-" + SUF, auth_r1), ("race-inv-2-" + SUF, auth_r2)]:
    snap_race = fixture("snapshot-real-pc.json")
    snap_race["host"]["hostname"] = host_race
    snap_race["sections"]["system"]["hostname"] = host_race
    upload(ag_r1 if host_race.startswith("race-inv-1-") else ag_r2, auth_race, snap_race)
race_dets = [system_detail(root, r["id"]) for r in systems(root, org_c) if r["hostname"].startswith("race-inv-")]
assert len(race_dets) == 2
race_inv = "RACE-INV-" + SUF
race_res = run_threads([
    lambda: adopt(root, race_dets[0]["id"], race_dets[0], {"name": "Race inv 1", "kind": "pc", "inventory_number": race_inv, "accounting": "unrecorded"}, [], key=rkey("ri-1")),
    lambda: adopt(root, race_dets[1]["id"], race_dets[1], {"name": "Race inv 2", "kind": "pc", "inventory_number": race_inv, "accounting": "unrecorded"}, [], key=rkey("ri-2")),
])
assert sum(1 for k, _ in race_res if k == "ok") == 1 and sum(1 for k, _ in race_res if k == "err") == 1, race_res
assert "duplicate_inventory_number" in next(v for k, v in race_res if k == "err")
assert len([a for a in assets(root, org_c) if a["inventory_number"] == race_inv]) == 1
assert len([a for a in assets(root, org_c) if a["name"].startswith("Race inv")]) == 1

# Shared serial-less printer: one explicit card can be reused across PCs, but
# model/name alone never auto-merges. Two later PCs select the existing card
# concurrently and both link it atomically.
org_sh = new_org(root, "Concurrent shared peripheral")
for n in (1, 2, 3):
    ag, auth = enroll(root, org_sh, "shared-%d-%s" % (n, SUF))
    upload(ag, auth, fixture("snapshot-real-pc.json"))
sh_dets = [system_detail(root, r["id"]) for r in systems(root, org_sh)]
assert len(sh_dets) == 3
sh_printer_obs = []
for sd in sh_dets:
    pr = next(p for p in preview(root, sd["id"])["peripherals"] if p["peripheral_kind"] == "printer")
    assert pr["action"] == "create" and pr["candidates"] == [], pr
    sh_printer_obs.append(pr["observation_id"])
sh_first = adopt(root, sh_dets[0]["id"], sh_dets[0], {"name": "Shared PC 1", "kind": "pc", "inventory_number": "SH1-" + SUF, "accounting": "booked"},
                 [{"observation_id": sh_printer_obs[0], "include": True, "inventory_number": None, "asset_id": None}], key=rkey("sh-1"))
sh_assets = [a for a in assets(root, org_sh) if a["kind"] == "peripheral"]
assert len(sh_assets) == 1
shared_printer_id = sh_assets[0]["id"]
sh2_preview = next(p for p in preview(root, sh_dets[1]["id"])["peripherals"] if p["peripheral_kind"] == "printer")
assert sh2_preview["action"] == "ambiguous" and [c["asset_id"] for c in sh2_preview["candidates"]] == [shared_printer_id]
assert sh2_preview["candidates"][0]["reason"] == "name", sh2_preview
# Ambiguous weak printer requires explicit choice: no auto-merge and no partial PC card.
sh2_key = rkey("sh-2")
adopt(root, sh_dets[1]["id"], sh_dets[1], {"name": "Shared PC 2", "kind": "pc", "inventory_number": "SH2-" + SUF, "accounting": "booked"},
      [{"observation_id": sh_printer_obs[1], "include": True, "inventory_number": None, "asset_id": None}], key=sh2_key, expected=409, error="lifecycle_conflict")
assert system_detail(root, sh_dets[1]["id"])["primary_adopted"] is False
assert len([a for a in assets(root, org_sh) if a["kind"] == "pc"]) == 1
sh_res = run_threads([
    lambda: adopt(root, sh_dets[1]["id"], sh_dets[1], {"name": "Shared PC 2", "kind": "pc", "inventory_number": "SH2-" + SUF, "accounting": "booked"},
                  [{"observation_id": sh_printer_obs[1], "include": True, "inventory_number": None, "asset_id": shared_printer_id}], key=sh2_key),
    lambda: adopt(root, sh_dets[2]["id"], sh_dets[2], {"name": "Shared PC 3", "kind": "pc", "inventory_number": "SH3-" + SUF, "accounting": "booked"},
                  [{"observation_id": sh_printer_obs[2], "include": True, "inventory_number": None, "asset_id": shared_printer_id}], key=rkey("sh-3")),
])
assert all(k == "ok" for k, _ in sh_res), sh_res
assert len([a for a in assets(root, org_sh) if a["kind"] == "peripheral"]) == 1
for _, value in sh_res:
    ctx_sh = admin(root, "/inventory/assets/" + value["asset_id"] + "/agent")
    assert shared_printer_id in {p["id"] for p in ctx_sh["connected_peripherals"]}
ctx_sh1 = admin(root, "/inventory/assets/" + sh_first["asset_id"] + "/agent")
assert shared_printer_id in {p["id"] for p in ctx_sh1["connected_peripherals"]}
print("PASS: concurrent same/different keys, inventory race and explicit shared-printer reuse are atomic")

# ---------------------------------------------------------------------------
# 4. SSD conflict between PCs yields a move proposal, never a duplicate disk.
# ---------------------------------------------------------------------------
org_m = new_org(root, "SSD move proposal")
shared_disk = ("SSD-MOVE-" + SUF).upper()
ag_m1, auth_m1 = enroll(root, org_m, "move-pc1-" + SUF)
snap_m1 = fixture("snapshot-real-pc.json")
snap_m1["sections"]["disks"][1]["serial_number"] = shared_disk
upload(ag_m1, auth_m1, snap_m1)
m1row = systems(root, org_m)[0]
m1det = system_detail(root, m1row["id"])
m1pv = preview(root, m1det["id"])
m1 = adopt(root, m1det["id"], m1det, {"name": "Source PC", "kind": "pc", "inventory_number": "SRC-" + SUF, "accounting": "booked"},
           [{"observation_id": p["observation_id"], "include": False} for p in m1pv["peripherals"]])
src_pc = m1["asset_id"]
disk_id = next(c["id"] for c in components(root, src_pc) if c["serial_number"] == shared_disk)

ag_m2, auth_m2 = enroll(root, org_m, "move-pc2-" + SUF)
snap_m2 = fixture("snapshot-real-pc.json")
snap_m2["host"]["hostname"] = "move-pc2-" + SUF
snap_m2["sections"]["system"]["hostname"] = "move-pc2-" + SUF
snap_m2["sections"]["disks"][1]["serial_number"] = shared_disk
upload(ag_m2, auth_m2, snap_m2)
m2row = next(r for r in systems(root, org_m) if r["id"] != m1det["id"])
m2det = system_detail(root, m2row["id"])
m2pv = preview(root, m2det["id"])
m2 = adopt(root, m2det["id"], m2det, {"name": "Target PC", "kind": "pc", "inventory_number": "DST-" + SUF, "accounting": "booked"},
           [{"observation_id": p["observation_id"], "include": False} for p in m2pv["peripherals"]])
dst_pc = m2["asset_id"]
assert disk_id not in [c["id"] for c in components(root, dst_pc)], "conflicting disk must not be duplicated on target"
assert len([a for a in assets(root, org_m, shared_disk) if a["kind"] == "component"]) == 1
suggestions = admin(root, "/agents/inventory-suggestions?org_id=" + org_m + "&status=suggested&offset=0")
assert any(s["operation"] == "move_component" and s["asset_id"] == disk_id and s["source_host_id"] == src_pc and s["target_host_id"] == dst_pc for s in suggestions), suggestions
m2links = admin(root, "/inventory/assets/" + dst_pc + "/agent")
assert any(s["operation"] == "move_component" for s in m2links["inventory_suggestions"])
assert admin(root, "/inventory/stock?org=" + org_m + "&offset=0") == []
print("PASS: SSD observed in another PC is proposed for move without duplicate or automatic movement")

# ---------------------------------------------------------------------------
# 5. Shared monitor/printer cards are reused across PCs, not duplicated.
# ---------------------------------------------------------------------------
org_p = new_org(root, "Shared peripherals")
ag_p1, auth_p1 = enroll(root, org_p, "periph-pc1-" + SUF)
upload(ag_p1, auth_p1, fixture("snapshot-real-pc.json"))
p1row = systems(root, org_p)[0]
p1det = system_detail(root, p1row["id"])
p1pv = preview(root, p1det["id"])
p1 = adopt(root, p1det["id"], p1det, {"name": "Peripheral PC 1", "kind": "pc", "inventory_number": "PER1-" + SUF, "accounting": "booked"},
           [{"observation_id": p["observation_id"], "include": p["peripheral_kind"] in ("monitor", "printer"), "inventory_number": None, "asset_id": None} for p in p1pv["peripherals"]])
p1_periphs = admin(root, "/inventory/assets/" + p1["asset_id"] + "/agent")["connected_peripherals"]
assert len(p1_periphs) == 3
# Add an explicit link from the second PC card to an existing first-PC peripheral later; test direct reuse of monitor/printer.
ag_p2, auth_p2 = enroll(root, org_p, "periph-pc2-" + SUF)
snap_p2 = fixture("snapshot-real-pc.json")
snap_p2["host"]["hostname"] = "periph-pc2-" + SUF
snap_p2["sections"]["system"]["hostname"] = "periph-pc2-" + SUF
upload(ag_p2, auth_p2, snap_p2)
p2row = next(r for r in systems(root, org_p) if r["id"] != p1det["id"])
p2det = system_detail(root, p2row["id"])
p2pv = preview(root, p2det["id"])
# Strong serial monitors are verified automatically; the serial-less shared
# printer is only a name suggestion requiring explicit operator choice.
shared = [p for p in p2pv["peripherals"] if p["peripheral_kind"] in ("monitor", "printer")]
assert len(shared) == 3
shared_monitors = [p for p in shared if p["peripheral_kind"] == "monitor"]
shared_printer = next(p for p in shared if p["peripheral_kind"] == "printer")
assert len(shared_monitors) == 2
for item in shared_monitors:
    assert item["action"] == "reuse" and len(item["candidates"]) == 1 and item["candidates"][0]["reason"] == "strong", item
printer_asset_id = next(p["id"] for p in p1_periphs if p["name"] == "HP LaserJet P1005")
assert shared_printer["action"] == "ambiguous" and len(shared_printer["candidates"]) == 1, shared_printer
assert shared_printer["candidates"][0]["asset_id"] == printer_asset_id and shared_printer["candidates"][0]["reason"] == "name", shared_printer
p2_payload = []
for item in shared:
    p2_payload.append({"observation_id": item["observation_id"], "include": True, "inventory_number": None,
                       "asset_id": printer_asset_id if item["peripheral_kind"] == "printer" else None})
p2 = adopt(root, p2det["id"], p2det, {"name": "Peripheral PC 2", "kind": "pc", "inventory_number": "PER2-" + SUF, "accounting": "booked"},
           p2_payload)
p2_periphs = admin(root, "/inventory/assets/" + p2["asset_id"] + "/agent")["connected_peripherals"]
assert {p["id"] for p in p2_periphs} <= {p["id"] for p in p1_periphs}
assert {p["id"] for p in p2_periphs} == {p["id"] for p in p1_periphs}
periph_assets = [a for a in assets(root, org_p) if a["kind"] == "peripheral"]
assert len(periph_assets) == 3, periph_assets
print("PASS: strong-serial monitors reuse automatically; shared printer reuses only on explicit selection")

# 5b. Legacy 0.5.2 monitor cards stored as component_type=monitor are reused via
#     host<->peripheral link without duplicating or rewriting the legacy card.
org_lm = new_org(root, "Legacy monitor reuse")
legacy_monitor = admin(root, "/inventory/write", 200, "POST", {
    "org_id": org_lm, "action": "create", "version": 0, "request_key": rkey("asset"),
    "fields": {"name": "Legacy LG 24EA53", "kind": "component", "component_type": "monitor",
               "serial_number": "MON-LG-24EA53-1", "manufacturer": "LG"}})["id"]
ag_lm, auth_lm = enroll(root, org_lm, "legacy-monitor-" + SUF)
upload(ag_lm, auth_lm, fixture("snapshot-real-pc.json"))
lm_det = system_detail(root, systems(root, org_lm)[0]["id"])
lm_pv = preview(root, lm_det["id"])
lm_mon = next(p for p in lm_pv["peripherals"] if p["peripheral_kind"] == "monitor" and p["name"] == "24EA53")
assert lm_mon["action"] == "reuse" and [c["asset_id"] for c in lm_mon["candidates"]] == [legacy_monitor], lm_mon
lm_res = adopt(root, lm_det["id"], lm_det, {"name": "Legacy monitor PC", "kind": "pc",
     "inventory_number": "LM-PC-" + SUF, "accounting": "booked"},
     [{"observation_id": lm_mon["observation_id"], "include": True, "inventory_number": None, "asset_id": None}])
assert lm_res["peripherals"][0]["asset_id"] == legacy_monitor and lm_res["peripherals"][0]["status"] == "reused"
lm_ctx = admin(root, "/inventory/assets/" + lm_res["asset_id"] + "/agent")
assert legacy_monitor in {p["id"] for p in lm_ctx["connected_peripherals"]}
assert not [a for a in assets(root, org_lm) if a["kind"] == "peripheral"]
legacy_after = asset(root, legacy_monitor)
assert legacy_after["kind"] == "component" and legacy_after["component_type"] == "monitor" and legacy_after["name"] == "Legacy LG 24EA53"
print("PASS: legacy 0.5.2 monitor card is reused and linked without rewriting or duplication")

# ---------------------------------------------------------------------------
# 5c. 0.5.4 review regression: same model monitors with distinct serials are
#     distinct assets; weak model names never merge them; explicit choice is
#     validated for type/org/strong-ID conflict/compatibility; shared printer
#     reuse (section 5) stays intact.
# ---------------------------------------------------------------------------
org_mon = new_org(root, "Monitor serial identity")

def monitor_snapshot(host, serial):
    snap = fixture("snapshot-real-pc.json")
    snap["host"]["hostname"] = host
    snap["sections"]["system"]["hostname"] = host
    mon = copy.deepcopy(next(m for m in snap["sections"]["monitors"] if m["model"] == "24EA53"))
    mon["serial_number"] = serial
    mon["edid_hash"] = "sha256:" + hashlib.sha256(serial.encode()).hexdigest()
    snap["sections"]["monitors"] = [mon]
    snap["sections"]["peripherals"] = []
    return snap

# PC1 creates the first LG 24EA53 asset with REVIEW-DISTINCT-1.
ag_m1, auth_m1 = enroll(root, org_mon, "mon-pc1-" + SUF)
upload(ag_m1, auth_m1, monitor_snapshot("mon-pc1-" + SUF, "REVIEW-DISTINCT-1"))
m1_det = system_detail(root, systems(root, org_mon)[0]["id"])
m1_pv = preview(root, m1_det["id"])
m1_mon = next(p for p in m1_pv["peripherals"] if p["peripheral_kind"] == "monitor")
assert m1_mon["action"] == "create" and m1_mon["candidates"] == [], m1_mon
m1_res = adopt(root, m1_det["id"], m1_det, {"name": "Monitor PC 1", "kind": "pc",
     "inventory_number": "MON-PC1-" + SUF, "accounting": "booked"},
     [{"observation_id": m1_mon["observation_id"], "include": True, "inventory_number": None, "asset_id": None}])
assert m1_res["peripherals"][0]["status"] == "created"
mon1 = m1_res["peripherals"][0]["asset_id"]
mon1_asset = asset(root, mon1)
assert mon1_asset["kind"] == "peripheral" and mon1_asset["serial_number"] == "REVIEW-DISTINCT-1"

# PC2 has the same model but REVIEW-DISTINCT-2: must create a separate asset,
# not reuse mon1 by weak model/name matching.
ag_m2, auth_m2 = enroll(root, org_mon, "mon-pc2-" + SUF)
snap_m2 = monitor_snapshot("mon-pc2-" + SUF, "REVIEW-DISTINCT-2")
upload(ag_m2, auth_m2, snap_m2)
m2_det = system_detail(root, next(r["id"] for r in systems(root, org_mon) if r["hostname"] == "mon-pc2-" + SUF))
m2_pv = preview(root, m2_det["id"])
m2_mon = next(p for p in m2_pv["peripherals"] if p["peripheral_kind"] == "monitor")
assert m2_mon["action"] == "create" and m2_mon["candidates"] == [], m2_mon
m2_res = adopt(root, m2_det["id"], m2_det, {"name": "Monitor PC 2", "kind": "pc",
     "inventory_number": "MON-PC2-" + SUF, "accounting": "booked"},
     [{"observation_id": m2_mon["observation_id"], "include": True, "inventory_number": None, "asset_id": None}])
assert m2_res["peripherals"][0]["status"] == "created"
mon2 = m2_res["peripherals"][0]["asset_id"]
assert mon2 != mon1 and asset(root, mon2)["serial_number"] == "REVIEW-DISTINCT-2"
monitor_assets = [a for a in assets(root, org_mon) if a["kind"] == "peripheral" and a["serial_number"] in ("REVIEW-DISTINCT-1", "REVIEW-DISTINCT-2")]
assert len(monitor_assets) == 2, monitor_assets
# Repeat snapshot delivery for PC2 remains unchanged and creates no duplicates.
repeat = copy.deepcopy(snap_m2)
repeat_up = upload(ag_m2, auth_m2, repeat)
assert repeat_up["status"] == "accepted" and repeat_up.get("changed") is False, repeat_up
assert len(admin(root, "/agents/" + ag_m2 + "/snapshots?offset=0")) == 1
assert len([a for a in assets(root, org_mon) if a["kind"] == "peripheral" and a["serial_number"] in ("REVIEW-DISTINCT-1", "REVIEW-DISTINCT-2")]) == 2

# A standalone manually-created generic peripheral card with the matching serial
# is still reusable by the strong identifier (never by model alone).
manual_monitor = admin(root, "/inventory/write", 200, "POST", {
    "org_id": org_mon, "action": "create", "version": 0, "request_key": rkey("asset"),
    "fields": {"name": "LG 24EA53 manual", "kind": "peripheral", "serial_number": "REVIEW-MANUAL-1"}})["id"]
ag_mm, auth_mm = enroll(root, org_mon, "mon-manual-" + SUF)
upload(ag_mm, auth_mm, monitor_snapshot("mon-manual-" + SUF, "REVIEW-MANUAL-1"))
mm_det = system_detail(root, next(r["id"] for r in systems(root, org_mon) if r["hostname"] == "mon-manual-" + SUF))
mm_mon = next(p for p in preview(root, mm_det["id"])["peripherals"] if p["peripheral_kind"] == "monitor")
assert mm_mon["action"] == "reuse" and [c["asset_id"] for c in mm_mon["candidates"]] == [manual_monitor], mm_mon
mm_res = adopt(root, mm_det["id"], mm_det, {"name": "Manual monitor PC", "kind": "pc",
     "inventory_number": "MON-MAN-" + SUF, "accounting": "booked"},
     [{"observation_id": mm_mon["observation_id"], "include": True, "inventory_number": None, "asset_id": manual_monitor}])
assert mm_res["peripherals"][0]["asset_id"] == manual_monitor and mm_res["peripherals"][0]["status"] == "reused"

# PC3 with the same serial REVIEW-DISTINCT-1 can explicitly select mon1; repeat
# adoption is idempotent and keeps one card per serial.
ag_m3, auth_m3 = enroll(root, org_mon, "mon-pc3-" + SUF)
upload(ag_m3, auth_m3, monitor_snapshot("mon-pc3-" + SUF, "REVIEW-DISTINCT-1"))
m3_det = system_detail(root, next(r["id"] for r in systems(root, org_mon) if r["hostname"] == "mon-pc3-" + SUF))
m3_pv = preview(root, m3_det["id"])
m3_mon = next(p for p in m3_pv["peripherals"] if p["peripheral_kind"] == "monitor")
assert m3_mon["action"] == "reuse" and [c["asset_id"] for c in m3_mon["candidates"]] == [mon1], m3_mon
m3_key = rkey("mon3")
m3_body = {"name": "Monitor PC 3", "kind": "pc", "inventory_number": "MON-PC3-" + SUF, "accounting": "booked"}
m3_periphs = [{"observation_id": m3_mon["observation_id"], "include": True, "inventory_number": None, "asset_id": mon1}]
m3_res = adopt(root, m3_det["id"], m3_det, m3_body, m3_periphs, key=m3_key)
assert m3_res["peripherals"][0]["asset_id"] == mon1 and m3_res["peripherals"][0]["status"] == "reused"
m3_replay = adopt(root, m3_det["id"], m3_det, m3_body, m3_periphs, key=m3_key)
assert m3_replay["asset_id"] == m3_res["asset_id"] and len([a for a in assets(root, org_mon) if a["kind"] == "peripheral" and a["serial_number"] in ("REVIEW-DISTINCT-1", "REVIEW-DISTINCT-2")]) == 2

# PC4 wants REVIEW-DISTINCT-2 but explicitly selects mon1 (serial REVIEW-DISTINCT-1):
# server rejects the strong-ID conflict and rolls back every write; retry with
# the same key and no explicit card succeeds by reusing mon2.
ag_m4, auth_m4 = enroll(root, org_mon, "mon-pc4-" + SUF)
upload(ag_m4, auth_m4, monitor_snapshot("mon-pc4-" + SUF, "REVIEW-DISTINCT-2"))
m4_det = system_detail(root, next(r["id"] for r in systems(root, org_mon) if r["hostname"] == "mon-pc4-" + SUF))
m4_pv = preview(root, m4_det["id"])
m4_mon = next(p for p in m4_pv["peripherals"] if p["peripheral_kind"] == "monitor")
assert m4_mon["action"] == "reuse" and [c["asset_id"] for c in m4_mon["candidates"]] == [mon2], m4_mon
before_assets = len(assets(root, org_mon))
m4_key = rkey("mon4")
conflict_payload = [{"observation_id": m4_mon["observation_id"], "include": True, "inventory_number": None, "asset_id": mon1}]
adopt(root, m4_det["id"], m4_det, {"name": "Monitor PC 4", "kind": "pc", "inventory_number": "MON-PC4-" + SUF, "accounting": "booked"}, conflict_payload, key=m4_key, expected=409, error="lifecycle_conflict")
assert len(assets(root, org_mon)) == before_assets
m4_after_fail = system_detail(root, m4_det["id"])
assert m4_after_fail["linked_asset"] is None and m4_after_fail["primary_adopted"] is False
retry_payload = [{"observation_id": m4_mon["observation_id"], "include": True, "inventory_number": None, "asset_id": None}]
m4_ok = adopt(root, m4_det["id"], m4_after_fail, {"name": "Monitor PC 4", "kind": "pc", "inventory_number": "MON-PC4-" + SUF, "accounting": "booked"}, retry_payload, key=m4_key)
assert m4_ok["peripherals"][0]["asset_id"] == mon2 and m4_ok["peripherals"][0]["status"] == "reused"

# Explicit type conflict: monitor observation selecting a printer card is rejected.
printer_card = admin(root, "/inventory/write", 200, "POST", {
    "org_id": org_mon, "action": "create", "version": 0, "request_key": rkey("asset"),
    "fields": {"name": "HP LaserJet P1005", "kind": "peripheral"}})["id"]
ag_m5, auth_m5 = enroll(root, org_mon, "mon-pc5-" + SUF)
upload(ag_m5, auth_m5, monitor_snapshot("mon-pc5-" + SUF, "REVIEW-DISTINCT-5"))
m5_det = system_detail(root, next(r["id"] for r in systems(root, org_mon) if r["hostname"] == "mon-pc5-" + SUF))
m5_mon = next(p for p in preview(root, m5_det["id"])["peripherals"] if p["peripheral_kind"] == "monitor")
before_assets = len(assets(root, org_mon))
adopt(root, m5_det["id"], m5_det, {"name": "Monitor PC 5", "kind": "pc", "inventory_number": "MON-PC5-" + SUF, "accounting": "booked"},
      [{"observation_id": m5_mon["observation_id"], "include": True, "inventory_number": None, "asset_id": printer_card}],
      expected=409, error="lifecycle_conflict")
assert len(assets(root, org_mon)) == before_assets and system_detail(root, m5_det["id"])["primary_adopted"] is False

# Explicit target from another organization must not be accepted or leak data.
org_other = new_org(root, "Other monitor org")
other_card = admin(root, "/inventory/write", 200, "POST", {
    "org_id": org_other, "action": "create", "version": 0, "request_key": rkey("asset"),
    "fields": {"name": "24EA53", "kind": "peripheral", "manufacturer": "LG", "serial_number": "REVIEW-DISTINCT-6"}})["id"]
ag_m6, auth_m6 = enroll(root, org_mon, "mon-pc6-" + SUF)
upload(ag_m6, auth_m6, monitor_snapshot("mon-pc6-" + SUF, "REVIEW-DISTINCT-6"))
m6_det = system_detail(root, next(r["id"] for r in systems(root, org_mon) if r["hostname"] == "mon-pc6-" + SUF))
m6_mon = next(p for p in preview(root, m6_det["id"])["peripherals"] if p["peripheral_kind"] == "monitor")
before_assets = len(assets(root, org_mon))
adopt(root, m6_det["id"], m6_det, {"name": "Monitor PC 6", "kind": "pc", "inventory_number": "MON-PC6-" + SUF, "accounting": "booked"},
      [{"observation_id": m6_mon["observation_id"], "include": True, "inventory_number": None, "asset_id": other_card}],
      expected=404, error="not_found")
assert len(assets(root, org_mon)) == before_assets and system_detail(root, m6_det["id"])["primary_adopted"] is False

# Viewer ACL: read allowed, explicit adoption denied with no writes.
mon_viewer_name = "mon-viewer-" + SUF
admin(root, "/accounts", 200, "POST", {"username": mon_viewer_name, "display_name": "Monitor Viewer", "password": ADMIN_PW, "request_key": rkey("acc")})
admin(root, "/organizations/" + org_mon + "/members", 200, "POST", {"username": mon_viewer_name, "role": "viewer", "expected": "none"})
mon_viewer = new_client(mon_viewer_name)
assert preview(mon_viewer, m5_det["id"])["can_create"] is True
adopt(mon_viewer, m5_det["id"], m5_det, {"name": "Viewer PC", "kind": "pc", "inventory_number": "MON-V-" + SUF, "accounting": "unrecorded"},
      [{"observation_id": m5_mon["observation_id"], "include": True, "inventory_number": None, "asset_id": None}],
      expected=404, error="not_found")
assert len(assets(root, org_mon)) == before_assets
print("PASS: distinct monitor serials create separate assets; explicit target conflicts/type/org/ACL and idempotent retries are enforced")

# ---------------------------------------------------------------------------
# 5d. 0.5.5 review regressions: identical monitors without serial never merge
#     globally by model/name/EDID; weak suggestions require an explicit choice
#     (existing card or explicit create_new); inventory_number alone is strong
#     identity on a card; explicit selection still reuses a shared printer.
# ---------------------------------------------------------------------------
org_sm = new_org(root, "Serial-less monitor with EDID")

def serialless_monitor_snapshot(host, with_edid=True):
    snap = fixture("snapshot-real-pc.json")
    snap["host"]["hostname"] = host
    snap["sections"]["system"]["hostname"] = host
    mon = copy.deepcopy(next(m for m in snap["sections"]["monitors"] if m["model"] == "24EA53"))
    mon["serial_number"] = None
    if with_edid:
        mon["edid_hash"] = "sha256:" + "b" * 64
    else:
        mon.pop("edid_hash", None)
    snap["sections"]["monitors"] = [mon]
    snap["sections"]["peripherals"] = []
    return snap

# Same EDID hash / model / no serial on two PCs: create two distinct cards.
import_offline(org_sm, serialless_monitor_snapshot("nomon-serial-1-" + SUF))
sm1_det = system_detail(root, systems(root, org_sm)[0]["id"])
sm1_mon = next(p for p in preview(root, sm1_det["id"])["peripherals"] if p["peripheral_kind"] == "monitor")
assert sm1_mon["action"] == "create" and sm1_mon["candidates"] == [], sm1_mon
sm1_res = adopt(root, sm1_det["id"], sm1_det, {"name": "No serial monitor PC 1", "kind": "pc",
     "inventory_number": "NOMON1-" + SUF, "accounting": "booked"},
     [{"observation_id": sm1_mon["observation_id"], "include": True, "inventory_number": None, "asset_id": None}])
assert sm1_res["peripherals"][0]["status"] == "created"
sm_card1 = sm1_res["peripherals"][0]["asset_id"]
assert asset(root, sm_card1)["serial_number"] == ""
# Another identical monitor does not merge.
import_offline(org_sm, serialless_monitor_snapshot("nomon-serial-2-" + SUF))
sm2_det = system_detail(root, next(r["id"] for r in systems(root, org_sm) if r["hostname"] == "nomon-serial-2-" + SUF))
sm2_mon = next(p for p in preview(root, sm2_det["id"])["peripherals"] if p["peripheral_kind"] == "monitor")
assert sm2_mon["action"] == "create" and sm2_mon["candidates"] == [], sm2_mon
sm2_res = adopt(root, sm2_det["id"], sm2_det, {"name": "No serial monitor PC 2", "kind": "pc",
     "inventory_number": "NOMON2-" + SUF, "accounting": "booked"},
     [{"observation_id": sm2_mon["observation_id"], "include": True, "inventory_number": None, "asset_id": None}])
sm_card2 = sm2_res["peripherals"][0]["asset_id"]
assert sm_card2 != sm_card1 and asset(root, sm_card2)["serial_number"] == ""
assert len([a for a in assets(root, org_sm) if a["kind"] == "peripheral"]) == 2

# No serial and no strong ID at all: name suggestion is ambiguous, not auto.
org_smw = new_org(root, "Serial-less monitor weak identity")
import_offline(org_smw, serialless_monitor_snapshot("nomon-weak-1-" + SUF, with_edid=False))
sw1_det = system_detail(root, systems(root, org_smw)[0]["id"])
sw1_mon = next(p for p in preview(root, sw1_det["id"])["peripherals"] if p["peripheral_kind"] == "monitor")
assert sw1_mon["action"] == "create" and sw1_mon["candidates"] == [], sw1_mon
sw1_res = adopt(root, sw1_det["id"], sw1_det, {"name": "Weak monitor PC 1", "kind": "pc",
     "inventory_number": "WEAKMON1-" + SUF, "accounting": "booked"},
     [{"observation_id": sw1_mon["observation_id"], "include": True, "inventory_number": None, "asset_id": None}])
sw_card1 = sw1_res["peripherals"][0]["asset_id"]
import_offline(org_smw, serialless_monitor_snapshot("nomon-weak-2-" + SUF, with_edid=False))
sw2_det = system_detail(root, next(r["id"] for r in systems(root, org_smw) if r["hostname"] == "nomon-weak-2-" + SUF))
sw2_mon = next(p for p in preview(root, sw2_det["id"])["peripherals"] if p["peripheral_kind"] == "monitor")
assert sw2_mon["action"] == "ambiguous" and len(sw2_mon["candidates"]) == 1, sw2_mon
assert sw2_mon["candidates"][0]["asset_id"] == sw_card1 and sw2_mon["candidates"][0]["reason"] == "name", sw2_mon
sw2_key = rkey("weakmon2")
sw2_fields = {"name": "Weak monitor PC 2", "kind": "pc", "inventory_number": "WEAKMON2-" + SUF, "accounting": "booked"}
before_sw_assets = len(assets(root, org_smw))
adopt(root, sw2_det["id"], sw2_det, sw2_fields,
      [{"observation_id": sw2_mon["observation_id"], "include": True, "inventory_number": None, "asset_id": None}],
      key=sw2_key, expected=409, error="lifecycle_conflict")
assert len(assets(root, org_smw)) == before_sw_assets and system_detail(root, sw2_det["id"])["primary_adopted"] is False
sw2_new_payload = [{"observation_id": sw2_mon["observation_id"], "include": True, "inventory_number": None, "asset_id": None, "create_new": True}]
sw2_res = adopt(root, sw2_det["id"], sw2_det, sw2_fields, sw2_new_payload, key=sw2_key)
assert sw2_res["peripherals"][0]["status"] == "created"
sw_card2 = sw2_res["peripherals"][0]["asset_id"]
assert sw_card2 != sw_card1
sw2_replay = adopt(root, sw2_det["id"], sw2_det, sw2_fields, sw2_new_payload, key=sw2_key)
assert sw2_replay["asset_id"] == sw2_res["asset_id"] and sw2_replay["peripherals"][0]["asset_id"] == sw_card2
assert len([a for a in assets(root, org_smw) if a["kind"] == "peripheral"]) == 2
# A third weak monitor sees both suggestions; explicit existing-card selection
# reuses the chosen card while no-choice remains rejected.
import_offline(org_smw, serialless_monitor_snapshot("nomon-weak-3-" + SUF, with_edid=False))
sw3_det = system_detail(root, next(r["id"] for r in systems(root, org_smw) if r["hostname"] == "nomon-weak-3-" + SUF))
sw3_mon = next(p for p in preview(root, sw3_det["id"])["peripherals"] if p["peripheral_kind"] == "monitor")
assert sw3_mon["action"] == "ambiguous" and {c["asset_id"] for c in sw3_mon["candidates"]} == {sw_card1, sw_card2}, sw3_mon
adopt(root, sw3_det["id"], sw3_det, {"name": "Weak monitor PC 3", "kind": "pc", "inventory_number": "WEAKMON3-" + SUF, "accounting": "booked"},
      [{"observation_id": sw3_mon["observation_id"], "include": True, "inventory_number": None, "asset_id": None}],
      expected=409, error="lifecycle_conflict")
sw3_res = adopt(root, sw3_det["id"], sw3_det, {"name": "Weak monitor PC 3", "kind": "pc", "inventory_number": "WEAKMON3-" + SUF, "accounting": "booked"},
                [{"observation_id": sw3_mon["observation_id"], "include": True, "inventory_number": None, "asset_id": sw_card1}])
assert sw3_res["peripherals"][0]["asset_id"] == sw_card1 and sw3_res["peripherals"][0]["status"] == "reused"
assert len([a for a in assets(root, org_smw) if a["kind"] == "peripheral"]) == 2

# Strong match cannot be bypassed with explicit create_new.
strong_mon_snap = serialless_monitor_snapshot("nomon-serial-strong-" + SUF)
strong_mon_snap["sections"]["monitors"][0]["serial_number"] = "REVIEW-STRONG-ONLY-" + SUF
import_offline(org_sm, strong_mon_snap)
sm7_det = system_detail(root, next(r["id"] for r in systems(root, org_sm) if r["hostname"] == "nomon-serial-strong-" + SUF))
sm7_mon = next(p for p in preview(root, sm7_det["id"])["peripherals"] if p["peripheral_kind"] == "monitor")
assert sm7_mon["action"] == "create" and sm7_mon["candidates"] == [], sm7_mon
sm7_res = adopt(root, sm7_det["id"], sm7_det, {"name": "Strong serial monitor PC", "kind": "pc",
      "inventory_number": "NOMONSTR-" + SUF, "accounting": "booked"},
      [{"observation_id": sm7_mon["observation_id"], "include": True, "inventory_number": None, "asset_id": None}])
sm7_card = sm7_res["peripherals"][0]["asset_id"]
snap_sm8 = copy.deepcopy(strong_mon_snap)
snap_sm8["host"]["hostname"] = "nomon-serial-strong-2-" + SUF
snap_sm8["sections"]["system"]["hostname"] = "nomon-serial-strong-2-" + SUF
import_offline(org_sm, snap_sm8)
sm8_det = system_detail(root, next(r["id"] for r in systems(root, org_sm) if r["hostname"] == "nomon-serial-strong-2-" + SUF))
sm8_mon = next(p for p in preview(root, sm8_det["id"])["peripherals"] if p["peripheral_kind"] == "monitor")
assert sm8_mon["action"] == "reuse" and [c["asset_id"] for c in sm8_mon["candidates"]] == [sm7_card], sm8_mon
before_sm_assets = len(assets(root, org_sm))
adopt(root, sm8_det["id"], sm8_det, {"name": "Strong conflict via create_new", "kind": "pc", "inventory_number": "NOMONSTR2-" + SUF, "accounting": "booked"},
      [{"observation_id": sm8_mon["observation_id"], "include": True, "inventory_number": None, "asset_id": None, "create_new": True}],
      expected=409, error="lifecycle_conflict")
assert len(assets(root, org_sm)) == before_sm_assets

# Manual card with inventory_number and no serial is strong on the card side:
# weak name observation is not auto-matched; explicit selection still reuses it.
org_invnum = new_org(root, "Inventory-number-only peripheral")
inv_only_card = admin(root, "/inventory/write", 200, "POST", {
    "org_id": org_invnum, "action": "create", "version": 0, "request_key": rkey("asset"),
    "fields": {"name": "HP LaserJet P1005", "kind": "peripheral", "inventory_number": "PRN-ONLY-INV-" + SUF}})["id"]

def printer_only_snapshot(host):
    snap = fixture("snapshot-real-pc.json")
    snap["host"]["hostname"] = host
    snap["sections"]["system"]["hostname"] = host
    snap["sections"]["monitors"] = []
    printer = copy.deepcopy(next(p for p in snap["sections"]["peripherals"] if p["kind"] == "printer"))
    snap["sections"]["peripherals"] = [printer]
    return snap

import_offline(org_invnum, printer_only_snapshot("printer-inv-1-" + SUF))
pi1_det = system_detail(root, systems(root, org_invnum)[0]["id"])
pi1_pr = next(p for p in preview(root, pi1_det["id"])["peripherals"] if p["peripheral_kind"] == "printer")
assert pi1_pr["action"] == "create" and pi1_pr["candidates"] == [], pi1_pr
pi1_res = adopt(root, pi1_det["id"], pi1_det, {"name": "Printer inv PC 1", "kind": "pc",
     "inventory_number": "PRINV1-" + SUF, "accounting": "booked"},
     [{"observation_id": pi1_pr["observation_id"], "include": True, "inventory_number": None, "asset_id": None}])
pi1_card = pi1_res["peripherals"][0]["asset_id"]
assert pi1_card != inv_only_card and asset(root, inv_only_card)["serial_number"] == ""
assert len([a for a in assets(root, org_invnum) if a["kind"] == "peripheral"]) == 2
import_offline(org_invnum, printer_only_snapshot("printer-inv-2-" + SUF))
pi2_det = system_detail(root, next(r["id"] for r in systems(root, org_invnum) if r["hostname"] == "printer-inv-2-" + SUF))
pi2_pr = next(p for p in preview(root, pi2_det["id"])["peripherals"] if p["peripheral_kind"] == "printer")
# Only the weak card created by PC1 is a suggestion; the inventory-number card is not auto-matched.
assert pi2_pr["action"] == "ambiguous" and [c["asset_id"] for c in pi2_pr["candidates"]] == [pi1_card], pi2_pr
assert all(c["asset_id"] != inv_only_card for c in pi2_pr["candidates"])
pi2_res = adopt(root, pi2_det["id"], pi2_det, {"name": "Printer inv PC 2", "kind": "pc",
     "inventory_number": "PRINV2-" + SUF, "accounting": "booked"},
     [{"observation_id": pi2_pr["observation_id"], "include": True, "inventory_number": None, "asset_id": inv_only_card}])
assert pi2_res["peripherals"][0]["asset_id"] == inv_only_card and pi2_res["peripherals"][0]["status"] == "reused"
pi2_ctx = admin(root, "/inventory/assets/" + pi2_res["asset_id"] + "/agent")
assert inv_only_card in {p["id"] for p in pi2_ctx["connected_peripherals"]}
assert len([a for a in assets(root, org_invnum) if a["kind"] == "peripheral"]) == 2
print("PASS: serial-less/no-strong monitors stay separate, weak choices are explicit, inventory_number is strong, shared-printer explicit reuse works")

# ---------------------------------------------------------------------------
# 6. Weak-ID manual acceptance, existing card reuse and safe relink after
#    agent re-registration; multiple PCs with the same hostname stay separate.
# ---------------------------------------------------------------------------
org_w = new_org(root, "Weak relink")
existing_w = admin(root, "/inventory/write", 200, "POST", {
    "org_id": org_w, "action": "create", "version": 0, "request_key": rkey("asset"),
    "fields": {"name": "weak-host-" + SUF, "kind": "pc", "inventory_number": "WEAK-" + SUF}})["id"]
ag_w1, auth_w1 = enroll(root, org_w, "weak-host-" + SUF)
snap_w = fixture("snapshot-real-pc.json")
snap_w["host"]["hostname"] = "weak-host-" + SUF
snap_w["sections"]["system"]["hostname"] = "weak-host-" + SUF
snap_w["sections"]["smbios"]["serial_number"] = None
snap_w["sections"]["smbios"]["uuid"] = None
upload(ag_w1, auth_w1, snap_w)
wrow1 = systems(root, org_w)[0]
wdet1 = system_detail(root, wrow1["id"])
wpv1 = preview(root, wdet1["id"])
assert wpv1["can_create"] is True and "weak_identity" in wpv1["warnings"]
assert any(c["asset_id"] == existing_w for c in wpv1["candidates"])
linked_w = adopt(root, wdet1["id"], wdet1, {}, [], asset_id=existing_w)
assert linked_w["asset_id"] == existing_w
comp_ids = {c["id"] for c in components(root, existing_w)}
assert len(comp_ids) == 7

# New agent registration (OS reinstall) with same hardware/disk serial can safely relink to the same PC.
ag_w2, auth_w2 = enroll(root, org_w, "weak-host-reinstalled-" + SUF)
snap_w2 = fixture("snapshot-real-pc.json")
snap_w2["host"]["hostname"] = "weak-host-" + SUF
snap_w2["sections"]["system"]["hostname"] = "weak-host-" + SUF
snap_w2["sections"]["os"]["version"] = "13"
upload(ag_w2, auth_w2, snap_w2)
wrows = systems(root, org_w)
assert len(wrows) == 2, "two agents with the same hostname must remain separate systems"
wrow2 = next(r for r in wrows if r["id"] != wdet1["id"])
wdet2 = system_detail(root, wrow2["id"])
wpv2 = preview(root, wdet2["id"])
assert any(c["asset_id"] == existing_w for c in wpv2["candidates"]), wpv2["candidates"]
# Reuse the exact existing component cards when linking the reinstalled system.
relinked = adopt(root, wdet2["id"], wdet2, {}, [], asset_id=existing_w)
assert relinked["asset_id"] == existing_w
assert {c["id"] for c in components(root, existing_w)} == comp_ids
assert len(components(root, existing_w)) == 7
assert len([a for a in assets(root, org_w) if a["kind"] == "pc"]) == 1
print("PASS: weak-ID manual link, agent reregistration relink and same-hostname separation")

# ---------------------------------------------------------------------------
# 7. >100 systems pagination and search.
# ---------------------------------------------------------------------------
org_f = new_org(root, "Fleet pagination")
fleet_count = 102
minimal = fixture("snapshot-linux-agent.json")
minimal["sections"]["software"] = {"packages": [], "total": 0, "truncated": False}
for i in range(fleet_count):
    host = "fleet-%03d-%s" % (i, SUF)
    snap = copy.deepcopy(minimal)
    snap["source"] = "offline"
    snap["agent_id"] = None
    snap["sample_id"] = str(uuid.uuid4())
    snap["host"]["hostname"] = host
    snap["sections"]["system"]["hostname"] = host
    snap["sections"]["smbios"]["serial_number"] = "FLEET-%03d-%s" % (i, SUF)
    snap["sections"]["smbios"]["uuid"] = None
    # Offline imports avoid the enrollment IP budget and exercise the same
    # observation/matching pipeline for a large system inventory.
    expect(AP + "/agents/import", 201, "POST", {"org_id": org_f, "snapshot": snap, "request_key": rkey("imp")}, opener=root, csrf=True)
page1 = systems(root, org_f, offset=0)
page2 = systems(root, org_f, offset=100)
assert len(page1) == 100 and len(page2) == 2, (len(page1), len(page2))
all_ids = [r["id"] for r in page1 + page2]
assert len(set(all_ids)) == fleet_count
found = systems(root, org_f, "", "fleet-101-" + SUF)
assert len(found) == 1 and found[0]["hostname"] == "fleet-101-" + SUF
print("PASS: >100 systems pagination and search")

# ---------------------------------------------------------------------------
# 8. Cross-organization ACL for systems/detail/preview/adopt/asset context.
# ---------------------------------------------------------------------------
org_b = new_org(root, "ACL other")
other_user = "viewer-" + SUF
admin(root, "/accounts", 200, "POST", {"username": other_user, "display_name": "ACL editor", "password": ADMIN_PW, "request_key": rkey("acc")})
admin(root, "/organizations/" + org_b + "/members", 200, "POST", {"username": other_user, "role": "editor", "expected": "none"})
other = new_client(other_user)
ag_b, auth_b = enroll(root, org_b, "acl-b-" + SUF)
upload(ag_b, auth_b, fixture("snapshot-real-pc.json"))
b_rows = systems(other, org_b)
assert len(b_rows) == 1
b_detail = system_detail(other, b_rows[0]["id"])
assert preview(other, b_detail["id"])["can_create"] is True
# Organization A resources are not visible or mutable from an editor of B.
expect(AP + "/agents/discovered-systems?org_id=" + org + "&offset=0", 403, "GET", opener=other, error="forbidden")
expect(AP + "/agents/discovered/" + detail["id"], 404, "GET", opener=other, error="not_found")
expect(AP + "/agents/discovered/" + detail["id"] + "/adoption-preview", 404, "GET", opener=other, error="not_found")
expect(AP + "/agents/discovered/" + detail["id"] + "/adopt", 404, "POST", {"version": detail["version"], "request_key": rkey("x"), "fields": {}, "peripherals": []}, opener=other, csrf=True, error="not_found")
expect(AP + "/inventory/assets/" + host_id + "/agent", 404, "GET", opener=other, error="not_found")
# Viewer of B cannot adopt even in B.
viewer_name = "ro-viewer-" + SUF
admin(root, "/accounts", 200, "POST", {"username": viewer_name, "display_name": "Read only", "password": ADMIN_PW, "request_key": rkey("acc")})
admin(root, "/organizations/" + org_b + "/members", 200, "POST", {"username": viewer_name, "role": "viewer", "expected": "none"})
viewer = new_client(viewer_name)
vd = system_detail(viewer, b_rows[0]["id"])
assert preview(viewer, vd["id"])["can_create"] is True
expect(AP + "/agents/discovered/" + vd["id"] + "/adopt", 404, "POST", {"version": vd["version"], "request_key": rkey("ro"), "fields": {"name": "No", "kind": "pc", "inventory_number": "", "accounting": "unrecorded"}, "peripherals": []}, opener=viewer, csrf=True, error="not_found")
# Archived organizations are inaccessible through org_role for detailed views/adoption
# (no existence leak); restoring re-enables access.
org_arch = new_org(root, "Archive block")
ag_arch, auth_arch = enroll(root, org_arch, "archived-" + SUF)
upload(ag_arch, auth_arch, fixture("snapshot-real-pc.json"))
arch_det = system_detail(root, systems(root, org_arch)[0]["id"])
admin(root, "/organizations/" + org_arch + "/change", 200, "POST", {"action": "archive"})
adopt(root, arch_det["id"], arch_det, {"name": "Archived PC", "kind": "pc", "inventory_number": "", "accounting": "unrecorded"}, [], expected=404, error="not_found")
admin(root, "/organizations/" + org_arch + "/change", 200, "POST", {"action": "restore"})
assert assets(root, org_arch) == []
print("PASS: organization ACL enforced for systems, detail, preview, adoption, asset card context and archived orgs")

for created in created_orgs:
    purge_delete(root, created)

print("PASS: all TMS #380 PC adoption API checks and cleanup")
