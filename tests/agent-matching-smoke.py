"""End-to-end checks for TMS #222 Inventory matching, conflicts, races,
manual resolution, discrepancy history and confirmed warehouse suggestions."""
import copy
import json
import os
import re
import threading
import urllib.error
import urllib.request
import uuid
from decimal import Decimal

BASE = os.environ["MIRV_TEST_BASE"]
ORIGIN = os.environ["MIRV_PUBLIC_ORIGIN"]
ADMIN_PW = os.environ["MIRV_TEST_ADMIN_PASSWORD"]
SUF = uuid.uuid4().hex[:8]
AP = "/api/v1"


def new_client(username="rootadmin"):
    jar = __import__("http.cookiejar", fromlist=["CookieJar"]).CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    status, body, _ = rawreq("/api/v1/auth/login", "POST", {"username": username, "password": ADMIN_PW}, opener=op, csrf=True)
    assert status == 200, (username, status, body)
    return op


def rawreq(path, method="GET", payload=None, headers=None, opener=None, csrf=False):
    h = dict(headers or {})
    data = None
    if payload is not None:
        data = json.dumps(payload).encode()
        h["Content-Type"] = "application/json"
    if csrf:
        h.update({"Origin": ORIGIN, "X-MIRV-CSRF": "1"})
    req = urllib.request.Request(BASE + path, data=data, headers=h, method=method)
    op = opener or urllib.request.build_opener()
    try:
        resp = op.open(req, timeout=30)
    except urllib.error.HTTPError as e:
        resp = e
    with resp:
        raw = resp.read()
        ctype = resp.headers.get("Content-Type", "")
        try:
            val = json.loads(raw) if raw and "json" in ctype else raw
        except Exception:
            val = raw
        return resp.status, val, resp.headers


def expect(path, status, method=None, payload=None, opener=None, csrf=False, error=None):
    if method is None:
        method = "POST" if payload is not None else "GET"
    st, val, _ = rawreq(path, method, payload, opener=opener, csrf=csrf)
    assert st == status, (method, path, st, val)
    if error is not None:
        assert isinstance(val, dict) and val.get("error") == error, (path, st, val, error)
    return val


def admin(c, path, expected=200, method=None, payload=None):
    if method is None:
        method = "POST" if payload is not None else "GET"
    return expect(AP + path, expected, method, payload, opener=c, csrf=method in ("POST", "PUT", "DELETE"))


def rkey(prefix):
    return prefix + "-" + uuid.uuid4().hex[:12]


def norm(v):
    return re.sub(r"[^A-Za-z0-9]", "", v).lower()


def fixture(name):
    return json.load(open("tests/fixtures/mirv-agent/" + name))


root = new_client()
created_orgs = []


def new_org(name):
    org = admin(root, "/organizations", 200, "POST", {"name": name + " " + SUF, "request_key": rkey("org")})["id"]
    created_orgs.append(org)
    return org


def purge_delete(c, org):
    admin(c, "/organizations/" + org + "/change", 200, "POST", {"action": "archive"})
    impact = admin(c, "/runbooks/purge-impact?id=" + org)
    admin(c, "/organizations/" + org + "/purge", 200, "POST", {"mode": "delete", "confirmation": org, "snapshot": impact["snapshot"]})


def enroll(c, org, host):
    key = admin(c, "/agents/registration-keys", 200, "POST", {
        "scope": "org", "org_id": org, "label": host, "binding": {}, "request_key": rkey("key")})
    payload = {"schema_version": 1, "registration_key": key["secret"], "binding": {"org_id": org},
               "hostname": host, "os": "linux", "arch": "amd64", "agent_version": "1.0.0",
               "capabilities": ["snapshot_v1"], "nonce": "n" + uuid.uuid4().hex}
    st, val, _ = rawreq(AP + "/mirv-agent/enroll", "POST", payload, opener=urllib.request.build_opener())
    assert st == 201, (st, val)
    return val["agent_id"], {"Authorization": "Bearer " + val["credential"]}


def upload_auth(auth, snap, expected=201):
    st, val, _ = rawreq(AP + "/mirv-agent/snapshots", "POST", snap, headers={**auth, "Content-Type": "application/json"},
                        opener=urllib.request.build_opener())
    assert st == expected, (st, val)
    return val


def upload_agent(agent_id, auth, snap, expected=201):
    snap = copy.deepcopy(snap)
    snap["agent_id"] = agent_id
    snap["sample_id"] = str(uuid.uuid4())
    snap["source"] = "agent"
    return upload_auth(auth, snap, expected)


def asset_create(c, org, fields):
    return admin(c, "/inventory/write", 200, "POST", {
        "org_id": org, "action": "create", "version": 0, "request_key": rkey("asset"), "fields": fields})


def asset_get(c, asset_id):
    return admin(c, "/inventory/assets/" + asset_id)


def asset_list(c, org, q=""):
    return admin(c, "/inventory/assets?org=" + org + "&offset=0" + (("&q=" + q) if q else ""))


def discovered(c, org, match="", q=""):
    return admin(c, "/agents/discovered?org_id=" + org + "&offset=0" +
                 (("&match_state=" + match) if match else "") + (("&q=" + q) if q else ""))


def system_detail(c, org, hostname):
    rows = [r for r in discovered(c, org) if r["entity_kind"] == "system" and r["facts"].get("hostname") == hostname]
    assert rows, (hostname, discovered(c, org))
    return admin(c, "/agents/discovered/" + rows[0]["id"])


def put_policy(c, org, auto, version):
    return admin(c, "/agents/policies/" + org, 200, "PUT", {
        "auto_create_unrecorded": auto, "retention_days": 365, "version": version, "request_key": rkey("pol")})


def login_fresh():
    return new_client()


# 1. Reinstall with stable strong identifiers, duplicate prevention and component match.
orgA = new_org("Match A")
agentA, authA = enroll(root, orgA, "match-a-" + SUF)
linux = fixture("snapshot-linux-agent.json")
linux["host"]["hostname"] = "reinstall-" + SUF
linux["sections"]["system"]["hostname"] = "reinstall-" + SUF
linux["sections"]["smbios"]["serial_number"] = "STRONG-" + SUF
linux["sections"]["baseboard"]["serial_number"] = "BB-" + SUF
first = upload_agent(agentA, authA, linux)
assert first["status"] == "accepted" and first["changed"] is True
obs1 = system_detail(root, orgA, "reinstall-" + SUF)
assert obs1["match_state"] == "unmatched" and not obs1["matches"]
assert not [a for a in asset_list(root, orgA) if norm(a.get("serial_number", "")) == norm("STRONG-" + SUF)]
asset_a = asset_create(root, orgA, {"name": "Accounting host " + SUF, "kind": "server", "serial_number": "STRONG-" + SUF})["id"]
linux2 = copy.deepcopy(linux)
linux2["host"]["hostname"] = "reinstalled-" + SUF
linux2["sections"]["system"]["hostname"] = "reinstalled-" + SUF
linux2["sections"]["os"]["version"] = "10.0.99999"
upload_agent(agentA, authA, linux2)
obs2 = system_detail(root, orgA, "reinstalled-" + SUF)
assert obs2["id"] == obs1["id"], "component/system observation must be reused across changed snapshots"
assert obs2["match_state"] == "matched" and obs2["matches"][0]["asset_id"] == asset_a
assert len([a for a in asset_list(root, orgA) if norm(a.get("serial_number", "")) == norm("STRONG-" + SUF)]) == 1
assert any(d["kind"] == "changed" and d["details"].get("observed_hostname") == "reinstalled-" + SUF
           for d in admin(root, "/agents/discrepancies?org_id=" + orgA))
# A strong component serial is matched to its component card independently.
disk_serial = "DISKSTRONG-" + SUF
disk_asset = asset_create(root, orgA, {"name": "Disk " + SUF, "kind": "component", "serial_number": disk_serial})["id"]
linux3 = copy.deepcopy(linux2)
linux3["sections"]["disks"][0]["serial_number"] = disk_serial
upload_agent(agentA, authA, linux3)
disks = [r for r in discovered(root, orgA) if r["entity_kind"] == "component" and r["facts"].get("component") == "disk"
         and r["facts"].get("serial_number") == disk_serial]
assert disks and disks[0]["match_state"] == "matched"
disk_detail = admin(root, "/agents/discovered/" + disks[0]["id"])
assert disk_detail["matches"][0]["asset_id"] == disk_asset
print("PASS: strong matching, reinstall dedup and component matching")

# 2. Weak-only match is a candidate and requires explicit manual choice.
orgW = new_org("Match Weak")
agentW, authW = enroll(root, orgW, "weak-a-" + SUF)
weak_host = "weakhost-" + SUF
weak_asset = asset_create(root, orgW, {"name": weak_host, "kind": "server"})["id"]
snapW = copy.deepcopy(linux)
snapW["host"]["hostname"] = weak_host
snapW["sections"]["system"]["hostname"] = weak_host
snapW["sections"]["smbios"]["serial_number"] = "WEAK-SER-" + SUF
upload_agent(agentW, authW, snapW)
weak_obs = system_detail(root, orgW, weak_host)
assert weak_obs["match_state"] == "unmatched" and not weak_obs["matches"], "weak hostname must not auto-match"
assert any(c["asset_id"] == weak_asset for c in weak_obs["candidates"])
linked = admin(root, "/agents/discovered/" + weak_obs["id"] + "/match", 200, "POST", {
    "action": "link_existing", "asset_id": weak_asset, "version": weak_obs["version"], "request_key": rkey("link")})
assert linked["match_state"] == "matched" and linked["matches"][0]["asset_id"] == weak_asset
print("PASS: weak-only candidate requires manual link")

# 3. Ambiguous duplicate strong IDs and conflicting strong IDs require manual resolution;
# create_asset cannot duplicate an existing strong candidate.
orgX = new_org("Match Conflict")
agentX, authX = enroll(root, orgX, "conflict-a-" + SUF)
asset_dup1 = asset_create(root, orgX, {"name": "Dup 1 " + SUF, "kind": "server", "serial_number": "DUP-" + SUF})["id"]
asset_dup2 = asset_create(root, orgX, {"name": "Dup 2 " + SUF, "kind": "server", "serial_number": "DUP-" + SUF})["id"]
snapX = copy.deepcopy(linux)
snapX["host"]["hostname"] = "conflict-" + SUF
snapX["sections"]["system"]["hostname"] = "conflict-" + SUF
snapX["sections"]["smbios"]["serial_number"] = "DUP-" + SUF
upload_agent(agentX, authX, snapX)
obsX = system_detail(root, orgX, "conflict-" + SUF)
assert obsX["match_state"] == "ambiguous" and not obsX["matches"]
asset_c = asset_create(root, orgX, {"name": "Serial card " + SUF, "kind": "server", "serial_number": "CONF-C-" + SUF})["id"]
uuid_conf = "11111111-2222-4333-8444-555555555555"
asset_d = asset_create(root, orgX, {"name": "UUID card " + SUF, "kind": "server", "inventory_number": uuid_conf})["id"]
snapX2 = copy.deepcopy(snapX)
snapX2["sections"]["smbios"]["serial_number"] = "CONF-C-" + SUF
snapX2["sections"]["smbios"]["uuid"] = uuid_conf
snapX2["sections"]["os"]["version"] = "10.0.12345"
upload_agent(agentX, authX, snapX2)
obsX2 = system_detail(root, orgX, "conflict-" + SUF)
assert obsX2["match_state"] == "conflict" and not obsX2["matches"]
expect(AP + "/agents/discovered/" + obsX2["id"] + "/match", 409, "POST", {
    "action": "create_asset", "version": obsX2["version"], "request_key": rkey("dupcreate")}, opener=root, csrf=True, error="lifecycle_conflict")
manualX = admin(root, "/agents/discovered/" + obsX2["id"] + "/match", 200, "POST", {
    "action": "link_existing", "asset_id": asset_c, "version": obsX2["version"], "request_key": rkey("mlink")})
assert manualX["match_state"] == "matched" and manualX["matches"][0]["asset_id"] == asset_c
ulX = admin(root, "/agents/discovered/" + obsX2["id"] + "/match", 200, "POST", {
    "action": "unlink", "version": manualX["version"], "request_key": rkey("unlink")})
assert ulX["match_state"] == "unmatched" and not ulX["matches"]
assert asset_get(root, asset_c)["id"] == asset_c
print("PASS: ambiguous/conflict strong IDs, manual link/unlink and duplicate rejection")

# 4. Placeholder identifiers are filtered even when auto-create policy is enabled.
orgP = new_org("Match Placeholder")
agentP, authP = enroll(root, orgP, "placeholder-a-" + SUF)
polP = admin(root, "/agents/policies/" + orgP)
assert polP["auto_create_unrecorded"] is False
put_policy(root, orgP, True, polP["version"])
snapP = copy.deepcopy(linux)
snapP["host"]["hostname"] = "placeholder-" + SUF
snapP["sections"]["system"]["hostname"] = "placeholder-" + SUF
snapP["sections"]["smbios"]["serial_number"] = "To be filled by O.E.M."
snapP["sections"]["smbios"]["uuid"] = "00000000-0000-0000-0000-000000000000"
snapP["sections"]["smbios"]["asset_tag"] = "None"
snapP["sections"]["disks"] = []
snapP["sections"]["memory"] = None
snapP["sections"]["cpu"] = None
upload_agent(agentP, authP, snapP)
obsP = system_detail(root, orgP, "placeholder-" + SUF)
assert not [i for i in obsP["identifiers"] if i["strength"] == "strong"], obsP["identifiers"]
assert not asset_list(root, orgP), "placeholder identifiers must not trigger auto-create"
print("PASS: placeholder identifier filtering and auto-create guard")

# 5. Auto-create default off and race-safe when enabled (agent and offline imports).
orgR = new_org("Match Race")
agentR1, authR1 = enroll(root, orgR, "race1-" + SUF)
agentR2, authR2 = enroll(root, orgR, "race2-" + SUF)
polR = admin(root, "/agents/policies/" + orgR)
assert polR["auto_create_unrecorded"] is False
race_off1 = copy.deepcopy(linux)
race_off2 = copy.deepcopy(linux)
for snap, host in ((race_off1, "raceoff1-" + SUF), (race_off2, "raceoff2-" + SUF)):
    snap["host"]["hostname"] = host
    snap["sections"]["system"]["hostname"] = host
    snap["sections"]["smbios"]["serial_number"] = "RACEOFF-" + SUF
results = []
def worker(fn):
    try:
        fn()
    except Exception as e:
        results.append(e)
threads = []
for agent_id, auth, snap in ((agentR1, authR1, race_off1), (agentR2, authR2, race_off2)):
    t = threading.Thread(target=lambda a=agent_id, au=auth, s=snap: worker(lambda: upload_agent(a, au, s)))
    threads.append(t)
for t in threads:
    t.start()
for t in threads:
    t.join()
assert not results, results
assert not asset_list(root, orgR), "auto-create must be off by default"
put_policy(root, orgR, True, polR["version"])
race_on1 = copy.deepcopy(linux)
race_on2 = copy.deepcopy(linux)
for snap, host in ((race_on1, "raceon1-" + SUF), (race_on2, "raceon2-" + SUF)):
    snap["host"]["hostname"] = host
    snap["sections"]["system"]["hostname"] = host
    snap["sections"]["smbios"]["serial_number"] = "RACEAUTO-" + SUF
results = []
threads = []
for agent_id, auth, snap in ((agentR1, authR1, race_on1), (agentR2, authR2, race_on2)):
    t = threading.Thread(target=lambda a=agent_id, au=auth, s=snap: worker(lambda: upload_agent(a, au, s)))
    threads.append(t)
for t in threads:
    t.start()
for t in threads:
    t.join()
assert not results, results
auto_assets = [a for a in asset_list(root, orgR) if norm(a.get("serial_number", "")) == norm("RACEAUTO-" + SUF)]
assert len(auto_assets) == 1, auto_assets
assert auto_assets[0]["accounting"] == "unrecorded" and auto_assets[0]["kind"] == "server"
for host in ("raceon1-" + SUF, "raceon2-" + SUF):
    obs = system_detail(root, orgR, host)
    assert obs["match_state"] == "matched" and obs["matches"][0]["asset_id"] == auto_assets[0]["id"]
print("PASS: auto-create off by default and race-safe for agent snapshots")

# Offline imports racing with the same new serial also produce one asset.
orgI = new_org("Match Import Race")
put_policy(root, orgI, True, admin(root, "/agents/policies/" + orgI)["version"])
imp1_client, imp2_client = login_fresh(), login_fresh()
imp_snaps = []
for i in (1, 2):
    snap = copy.deepcopy(linux)
    snap["source"] = "offline"
    snap["agent_id"] = None
    snap["sample_id"] = str(uuid.uuid4())
    snap["host"]["hostname"] = "importrace%d-%s" % (i, SUF)
    snap["sections"]["system"]["hostname"] = "importrace%d-%s" % (i, SUF)
    snap["sections"]["smbios"]["serial_number"] = "IMPRACE-" + SUF
    imp_snaps.append(snap)
results = []
def import_worker(client, snap):
    try:
        st, val, _ = rawreq(AP + "/agents/import", "POST", {"org_id": orgI, "snapshot": snap, "request_key": rkey("imprace")}, opener=client, csrf=True)
        assert st == 201, (st, val)
    except Exception as e:
        results.append(e)
threads = [threading.Thread(target=import_worker, args=(c, s)) for c, s in ((imp1_client, imp_snaps[0]), (imp2_client, imp_snaps[1]))]
for t in threads:
    t.start()
for t in threads:
    t.join()
assert not results, results
import_assets = [a for a in asset_list(root, orgI) if norm(a.get("serial_number", "")) == norm("IMPRACE-" + SUF)]
assert len(import_assets) == 1, import_assets
for host in ("importrace1-" + SUF, "importrace2-" + SUF):
    obs = system_detail(root, orgI, host)
    assert obs["match_state"] == "matched" and obs["matches"][0]["asset_id"] == import_assets[0]["id"]
print("PASS: offline import auto-create race produces one unrecorded asset")

# 6. Hardware disappearance creates discrepancy history without Inventory changes.
orgH = new_org("Match History")
agentH, authH = enroll(root, orgH, "history-a-" + SUF)
host_h = "history-host-" + SUF
asset_h = asset_create(root, orgH, {"name": "History host " + SUF, "kind": "server", "serial_number": "HOSTH-" + SUF})["id"]
snapH = copy.deepcopy(linux)
snapH["host"]["hostname"] = host_h
snapH["sections"]["system"]["hostname"] = host_h
snapH["sections"]["smbios"]["serial_number"] = "HOSTH-" + SUF
snapH["sections"]["disks"][0]["serial_number"] = "HDISK-" + SUF
upload_agent(agentH, authH, snapH)
obsH = system_detail(root, orgH, host_h)
assert obsH["match_state"] == "matched" and obsH["matches"][0]["asset_id"] == asset_h
before_h = asset_get(root, asset_h)
snapH2 = copy.deepcopy(snapH)
snapH2["agent_id"] = agentH
snapH2["sample_id"] = str(uuid.uuid4())
snapH2["collected_at"] = "2026-12-22T00:00:00Z"
snapH2["sections"]["disks"] = []
upload_auth(authH, snapH2, 201)
diffs = admin(root, "/agents/discrepancies?org_id=" + orgH)
missing = [d for d in diffs if d["kind"] == "missing" and d["details"].get("component") == "disk"]
assert missing, diffs
after_h = asset_get(root, asset_h)
assert after_h["version"] == before_h["version"] and after_h["allocation"] == before_h["allocation"]
assert after_h["accounting"] == before_h["accounting"] and after_h["disposition"] == before_h["disposition"]
resolved = admin(root, "/agents/discrepancies/" + missing[0]["id"] + "/resolve", 200, "POST", {
    "action": "acknowledge", "version": missing[0]["version"], "request_key": rkey("discack")})
assert resolved["status"] == "acknowledged"
after_resolve = asset_get(root, asset_h)
assert after_resolve["version"] == before_h["version"] and after_resolve["allocation"] == before_h["allocation"]
print("PASS: hardware disappearance records discrepancy history without Inventory changes")

# 7. Warehouse suggestion confirmation uses the existing Inventory lifecycle extract transaction.
orgS = new_org("Match Stock")
agentS, authS = enroll(root, orgS, "stock-a-" + SUF)
host_s = "stock-host-" + SUF
asset_s = asset_create(root, orgS, {"name": "Stock host " + SUF, "kind": "server", "serial_number": "STOCKHOST-" + SUF})["id"]
stock_created = admin(root, "/inventory/stock/write", 200, "POST", {
    "org_id": orgS, "id": "", "action": "create", "version": 0, "request_key": rkey("stockcreate"),
    "fields": {"name": "Example NVMe 1T", "unit": "piece"}})
stock_id = stock_created["id"]
stock_recv = admin(root, "/inventory/stock/write", 200, "POST", {
    "org_id": orgS, "id": stock_id, "action": "receive", "version": stock_created["version"], "request_key": rkey("stockrecv"),
    "fields": {"quantity": "2", "date": "2026-12-01"}})
assert asset_get(root, asset_s)["id"] == asset_s
snapS = copy.deepcopy(linux)
snapS["host"]["hostname"] = host_s
snapS["sections"]["system"]["hostname"] = host_s
snapS["sections"]["smbios"]["serial_number"] = "STOCKHOST-" + SUF
snapS["sections"]["disks"][0]["model"] = "Example NVMe 1T"
snapS["sections"]["disks"][0]["serial_number"] = "STOCKDISK-" + SUF
upload_agent(agentS, authS, snapS)
suggestions = admin(root, "/agents/stock-suggestions?org_id=" + orgS + "&status=suggested")
sug = next((g for g in suggestions if g["serial_normalized"] == norm("STOCKDISK-" + SUF)), None)
assert sug is not None, suggestions
assert sug["candidate_stock_item_id"] == stock_id and sug["candidate_asset_id"] == asset_s
confirm_payload = {"action": "confirm", "version": sug["version"], "request_key": rkey("sconfirm")}
confirmed = admin(root, "/agents/stock-suggestions/" + sug["id"] + "/resolve", 200, "POST", confirm_payload)
assert confirmed["status"] == "confirmed" and confirmed["asset_id"]
created_component = asset_get(root, confirmed["asset_id"])
assert created_component["parent_id"] == asset_s and created_component["kind"] == "component"
assert Decimal(admin(root, "/inventory/stock/" + stock_id)["quantity"]) == Decimal("1")
hist = admin(root, "/inventory/stock/" + stock_id + "/history")
assert any(e["action"] == "extract" and e["data"].get("asset_id") == confirmed["asset_id"] for e in hist)
# Exact replay must not extract a second piece.
st, replay, _ = rawreq(AP + "/agents/stock-suggestions/" + sug["id"] + "/resolve", "POST", confirm_payload, opener=root, csrf=True)
assert st == 200 and replay["asset_id"] == confirmed["asset_id"]
assert Decimal(admin(root, "/inventory/stock/" + stock_id)["quantity"]) == Decimal("1")
print("PASS: confirmed stock suggestion extracts through Inventory lifecycle with idempotent replay")

# 8. Cross-tenant ACL, Inventory transfer/purge isolation and cleanup.
orgB = new_org("Match Tenant B")
owner_b = "match-owner-" + SUF
admin(root, "/accounts", 200, "POST", {"username": owner_b, "display_name": "Match Tenant Owner", "password": ADMIN_PW, "request_key": rkey("acc")})
admin(root, "/organizations/" + orgB + "/members", 200, "POST", {"username": owner_b, "role": "owner", "expected": "none"})
cb = new_client(owner_b)
expect(AP + "/agents/discovered?org_id=" + orgA + "&offset=0", 403, "GET", opener=cb, error="forbidden")
expect(AP + "/agents/discovered/" + obs2["id"], 404, "GET", opener=cb, error="not_found")
expect(AP + "/agents/discrepancies?org_id=" + orgA + "&offset=0", 403, "GET", opener=cb, error="forbidden")
expect(AP + "/agents/stock-suggestions?org_id=" + orgA + "&offset=0", 403, "GET", opener=cb, error="forbidden")
expect(AP + "/agents/discovered/" + obs2["id"] + "/match", 404, "POST", {
    "action": "ignore", "version": obs2["version"], "request_key": rkey("xmatch")}, opener=cb, csrf=True, error="not_found")
# Transfer the matched accounting asset away, then purge the destination:
# source observation loses its match without cross-tenant leak or purge FK failure.
orgT = new_org("Match Transfer Target")
asset_before = asset_get(root, asset_a)
admin(root, "/inventory/lifecycle", 200, "POST", {
    "org_id": orgA, "id": asset_a, "action": "transfer", "version": asset_before["version"],
    "request_key": rkey("transfer"), "fields": {"target_org_id": orgT, "notes": "transfer " + SUF}})
transferred = asset_get(root, asset_a)
assert transferred["org_id"] == orgT
source_obs = system_detail(root, orgA, "reinstalled-" + SUF)
assert source_obs["match_state"] == "unmatched" and not source_obs["matches"]
assert asset_a not in json.dumps(source_obs)
purge_delete(root, orgT)
expect(AP + "/inventory/assets/" + asset_a, 404, "GET", opener=root, error="not_found")
assert system_detail(root, orgA, "reinstalled-" + SUF)["id"] == source_obs["id"]
# Viewer/editor policy write is denied; viewer can read discovered metadata.
editor_b = "match-editor-" + SUF
admin(root, "/accounts", 200, "POST", {"username": editor_b, "display_name": "Match Editor", "password": ADMIN_PW, "request_key": rkey("acc")})
admin(root, "/organizations/" + orgB + "/members", 200, "POST", {"username": editor_b, "role": "editor", "expected": "none"})
ce = new_client(editor_b)
expect(AP + "/agents/policies/" + orgB, 403, "PUT", {
    "auto_create_unrecorded": True, "retention_days": 365, "version": 0, "request_key": rkey("poledit")},
    opener=ce, csrf=True, error="forbidden")
print("PASS: cross-tenant ACL, Inventory transfer isolation and destination purge")

for org in created_orgs:
    if org != orgT:
        purge_delete(root, org)
print("PASS: all matching fixtures cleaned up")
