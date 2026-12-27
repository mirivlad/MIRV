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


def canon_serial(v):
    return re.sub(r"\s+", " ", v.strip()).upper()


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
asset_a = asset_create(root, orgA, {"name": "Accounting host " + SUF, "kind": "server", "manufacturer": "Example ARM", "serial_number": "STRONG-" + SUF})["id"]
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
# A standalone component matching an observed disk now yields an install proposal
# instead of silently treating it as installed in the known PC.
disk_serial = "DISKSTRONG-" + SUF
disk_asset = asset_create(root, orgA, {"name": "Disk " + SUF, "kind": "component", "component_type": "disk", "serial_number": disk_serial})["id"]
linux3 = copy.deepcopy(linux2)
linux3["sections"]["disks"][0]["serial_number"] = disk_serial
upload_agent(agentA, authA, linux3)
disks = [r for r in discovered(root, orgA) if r["entity_kind"] == "component" and r["facts"].get("component") == "disk"
         and r["facts"].get("serial_number") == disk_serial]
assert disks and disks[0]["match_state"] == "conflict"
disk_detail = admin(root, "/agents/discovered/" + disks[0]["id"])
assert [s for s in disk_detail["inventory_suggestions"]
        if s["operation"] == "install_asset" and s["asset_id"] == disk_asset and s["status"] == "suggested"]
print("PASS: strong matching, reinstall dedup and standalone component install proposal")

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

# 3. Duplicate serial scope, different manufacturer, conflicting strong IDs and
# missing manufacturer require manual/standard resolution; create_asset cannot
# duplicate an existing strong candidate.
orgX = new_org("Match Conflict")
agentX, authX = enroll(root, orgX, "conflict-a-" + SUF)
asset_dup1 = asset_create(root, orgX, {"name": "Dup 1 " + SUF, "kind": "server", "manufacturer": "Example ARM", "serial_number": "DUP-" + SUF})["id"]
expect(AP + "/inventory/write", 409, "POST", {
    "org_id": orgX, "action": "create", "version": 0, "request_key": rkey("dupserial"),
    "fields": {"name": "Dup forbidden " + SUF, "kind": "server", "manufacturer": "example arm", "serial_number": "dup-" + SUF}},
    opener=root, csrf=True, error="duplicate_serial_number")
asset_dup2 = asset_create(root, orgX, {"name": "Other mfr " + SUF, "kind": "server", "manufacturer": "OtherCorp", "serial_number": "DUP-" + SUF})["id"]
snapX = copy.deepcopy(linux)
snapX["host"]["hostname"] = "conflict-" + SUF
snapX["sections"]["system"]["hostname"] = "conflict-" + SUF
snapX["sections"]["smbios"]["serial_number"] = "DUP-" + SUF
upload_agent(agentX, authX, snapX)
obsX = system_detail(root, orgX, "conflict-" + SUF)
assert obsX["match_state"] == "matched" and obsX["matches"][0]["asset_id"] == asset_dup1
assert asset_dup2 not in [c["asset_id"] for c in obsX["candidates"]]
asset_c = asset_create(root, orgX, {"name": "Serial card " + SUF, "kind": "server", "manufacturer": "Example ARM", "serial_number": "CONF-C-" + SUF})["id"]
uuid_conf = "11111111-2222-4333-8444-555555555555"
asset_d = asset_create(root, orgX, {"name": "UUID card " + SUF, "kind": "server", "manufacturer": "Example ARM", "inventory_number": uuid_conf})["id"]
# Same serial on a card without manufacturer is not a false strong match.
asset_m = asset_create(root, orgX, {"name": "Missing mfr " + SUF, "kind": "server", "serial_number": "MISSING-MFR-" + SUF})["id"]
snapM = copy.deepcopy(linux)
snapM["host"]["hostname"] = "missingmfr-" + SUF
snapM["sections"]["system"]["hostname"] = "missingmfr-" + SUF
snapM["sections"]["smbios"]["serial_number"] = "MISSING-MFR-" + SUF
upload_agent(agentX, authX, snapM)
obsM = system_detail(root, orgX, "missingmfr-" + SUF)
assert obsM["match_state"] == "conflict" and not obsM["matches"], obsM
assert any(c["asset_id"] == asset_m for c in obsM["candidates"])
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
assert auto_assets[0]["accounting"] == "unrecorded" and auto_assets[0]["kind"] == "pc"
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
asset_h = asset_create(root, orgH, {"name": "History host " + SUF, "kind": "server", "manufacturer": "Example ARM", "serial_number": "HOSTH-" + SUF})["id"]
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
asset_s = asset_create(root, orgS, {"name": "Stock host " + SUF, "kind": "server", "manufacturer": "Example ARM", "serial_number": "STOCKHOST-" + SUF})["id"]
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
sug = next((g for g in suggestions if g["serial_normalized"] == canon_serial("STOCKDISK-" + SUF)), None)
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
# A card with the same serial created after suggestion generation makes confirm stale, never duplicate.
snapS2 = copy.deepcopy(snapS)
snapS2["sample_id"] = str(uuid.uuid4())
snapS2["sections"]["os"]["version"] = "12.2"
snapS2["sections"]["disks"][0]["serial_number"] = "STOCKDUP-" + SUF
upload_agent(agentS, authS, snapS2)
sug_dup = next(g for g in admin(root, "/agents/stock-suggestions?org_id=" + orgS + "&status=suggested")
               if g["serial_normalized"] == canon_serial("STOCKDUP-" + SUF))
existing_dup = asset_create(root, orgS, {"name": "Existing duplicate " + SUF, "kind": "component",
    "component_type": "disk", "serial_number": "STOCKDUP-" + SUF})["id"]
expect(AP + "/agents/stock-suggestions/" + sug_dup["id"] + "/resolve", 409, "POST", {
    "action": "confirm", "version": sug_dup["version"], "request_key": rkey("sdupconfirm")},
    opener=root, csrf=True, error="lifecycle_conflict")
dup_row = next(g for g in admin(root, "/agents/stock-suggestions?org_id=" + orgS) if g["id"] == sug_dup["id"])
assert dup_row["status"] == "stale" and dup_row["details"].get("stale_reason") == "existing_component"
assert Decimal(admin(root, "/inventory/stock/" + stock_id)["quantity"]) == Decimal("1")
assert len([a for a in asset_list(root, orgS) if a["serial_number"].upper() == ("STOCKDUP-" + SUF).upper()]) == 1
assert asset_get(root, existing_dup)["id"] == existing_dup

# 7b. Type-specific safe normalization and no false matches.
orgN = new_org("Match Norm")
agentN, authN = enroll(root, orgN, "norm-a-" + SUF)
asset_n = asset_create(root, orgN, {"name": "Norm card " + SUF, "kind": "server", "manufacturer": "Example ARM", "serial_number": "ABCD1234"})["id"]
snapN = copy.deepcopy(linux)
snapN["host"]["hostname"] = "norm-" + SUF
snapN["sections"]["system"]["hostname"] = "norm-" + SUF
snapN["sections"]["smbios"]["serial_number"] = "ABCD-1234"
snapN["sections"]["smbios"]["uuid"] = "4f9d2a7c-3b1e-4d8a-a6c5-2e7b9d0f1a3c"
upload_agent(agentN, authN, snapN)
obsN = system_detail(root, orgN, "norm-" + SUF)
assert obsN["match_state"] == "unmatched", "serial punctuation must not be stripped for matching"
canon_uuid_asset = asset_create(root, orgN, {
    "name": "UUID normalized card " + SUF, "kind": "server", "manufacturer": "Example ARM",
    "inventory_number": "{4F9D2A7C-3B1E-4D8A-A6C5-2E7B9D0F1A3C}"})["id"]
snapN2 = copy.deepcopy(snapN)
snapN2["sections"]["smbios"]["serial_number"] = "NORM-OTHER-" + SUF
upload_agent(agentN, authN, snapN2)
obsN2 = system_detail(root, orgN, "norm-" + SUF)
assert obsN2["match_state"] == "matched" and obsN2["matches"][0]["asset_id"] == canon_uuid_asset
assert obsN2["matches"][0]["asset_id"] != asset_n
assert any(i["kind"] == "uuid" and i["value"] == "4f9d2a7c-3b1e-4d8a-a6c5-2e7b9d0f1a3c" for i in obsN2["identifiers"])
print("PASS: type-specific normalization avoids false matches and canonicalizes UUID")

# 7c. Manual primary inventory into an empty organization with zero stock.
root_id = admin(root, "/auth/me")["id"]
orgM = new_org("Primary Manual")
agentM, authM = enroll(root, orgM, "primary-m-" + SUF)
snapM = copy.deepcopy(linux)
host_m = "primary-m-" + SUF
snapM["host"]["hostname"] = host_m
snapM["sections"]["system"]["hostname"] = host_m
snapM["sections"]["smbios"]["serial_number"] = "PRIMARY-M-" + SUF
snapM["sections"]["baseboard"]["serial_number"] = "PM-BB-" + SUF
snapM["sections"]["chassis"]["serial_number"] = "PM-CH-" + SUF
snapM["sections"]["memory"]["modules"][0]["serial_number"] = "PM-RAM-" + SUF
snapM["sections"]["disks"][0]["serial_number"] = "PM-DISK-" + SUF
upload_agent(agentM, authM, snapM)
obsM = system_detail(root, orgM, host_m)
assert obsM["match_state"] == "unmatched" and not asset_list(root, orgM)
created_m = admin(root, "/agents/discovered/" + obsM["id"] + "/match", 200, "POST", {
    "action": "create_asset", "version": obsM["version"], "request_key": rkey("primarym")})
assert created_m["match_state"] == "matched" and created_m["primary_adopted"]
host_m_id = created_m["matches"][0]["asset_id"]
host_m_asset = asset_get(root, host_m_id)
assert host_m_asset["kind"] == "pc" and host_m_asset["origin"] == "primary_inventory"
assert host_m_asset["component_count"] == 6
comps_m = admin(root, "/inventory/assets/" + host_m_id + "/components?offset=0")
assert len(comps_m) == 6, comps_m
assert all(c["kind"] == "component" and c["parent_id"] == host_m_id and c["origin"] == "primary_inventory" for c in comps_m)
hm_hist = admin(root, "/inventory/assets/" + host_m_id + "/history")
assert all(h["actor_type"] == "user" and h["actor_id"] == root_id for h in hm_hist), hm_hist
assert any(h["action"] == "create" and h["snapshot"].get("origin") == "primary_inventory" for h in hm_hist)
assert any(h["action"] == "component_added" and h["snapshot"].get("event", {}).get("origin") == "primary_inventory" for h in hm_hist)
cm_hist = admin(root, "/inventory/assets/" + comps_m[0]["id"] + "/history")
assert cm_hist[0]["actor_type"] == "user" and cm_hist[0]["actor_id"] == root_id
assert cm_hist[0]["snapshot"].get("origin") == "primary_inventory"
assert admin(root, "/inventory/stock?org=" + orgM + "&offset=0") == []
print("PASS: manual primary inventory creates attached components with user audit and no stock")

# 7d. Manual link_existing also performs primary inventory for an unadopted system.
orgL = new_org("Primary Link")
agentL, authL = enroll(root, orgL, "primary-l-" + SUF)
host_l = "primary-l-" + SUF
asset_l = asset_create(root, orgL, {"name": "Prepared host " + SUF, "kind": "pc",
    "manufacturer": "Example ARM", "serial_number": "PRIMARY-L-" + SUF})["id"]
snapL = copy.deepcopy(linux)
snapL["host"]["hostname"] = host_l
snapL["sections"]["system"]["hostname"] = host_l
snapL["sections"]["smbios"]["serial_number"] = "PRIMARY-L-" + SUF
snapL["sections"]["disks"][0]["serial_number"] = "PL-DISK-" + SUF
upload_agent(agentL, authL, snapL)
obsL = system_detail(root, orgL, host_l)
assert obsL["match_state"] == "matched" and not obsL["primary_adopted"]
linked_l = admin(root, "/agents/discovered/" + obsL["id"] + "/match", 200, "POST", {
    "action": "link_existing", "asset_id": asset_l, "version": obsL["version"], "request_key": rkey("primarylink")})
assert linked_l["primary_adopted"]
asset_l_after = asset_get(root, asset_l)
assert asset_l_after["kind"] == "pc" and asset_l_after["component_count"] == 6
comps_l = admin(root, "/inventory/assets/" + asset_l + "/components?offset=0")
assert len(comps_l) == 6 and all(c["origin"] == "primary_inventory" for c in comps_l)
print("PASS: manual link_existing adopts missing components through primary inventory")

# 7e. Five empty-organization PCs, zero warehouse, replay/reinstall and later lifecycle.
orgF = new_org("Primary Fleet")
put_policy(root, orgF, True, admin(root, "/agents/policies/" + orgF)["version"])
fleet = []
for i in range(1, 6):
    agent_id, auth = enroll(root, orgF, "fleet%d-%s" % (i, SUF))
    snap = copy.deepcopy(linux)
    host = "fleet%d-%s" % (i, SUF)
    snap["host"]["hostname"] = host
    snap["sections"]["system"]["hostname"] = host
    snap["sections"]["smbios"]["serial_number"] = "FLEET-SER-%d-%s" % (i, SUF)
    snap["sections"]["smbios"]["asset_tag"] = "FLEET-TAG-%d-%s" % (i, SUF)
    snap["sections"]["disks"][0]["asset_tag"] = "FLEET-DISK-TAG-%d-%s" % (i, SUF)
    snap["sections"]["smbios"]["uuid"] = str(uuid.uuid4())
    snap["sections"]["baseboard"]["serial_number"] = "FS-BB-%d-%s" % (i, SUF)
    snap["sections"]["chassis"]["serial_number"] = "FS-CH-%d-%s" % (i, SUF)
    snap["sections"]["cpu"]["sockets"][0]["serial_number"] = "FS-CPU-%d-%s" % (i, SUF)
    snap["sections"]["memory"]["modules"][0]["serial_number"] = "FS-RAM-%d-%s" % (i, SUF)
    snap["sections"]["disks"][0]["serial_number"] = "FS-DISK-%d-%s" % (i, SUF)
    snap["sections"]["nics"][0]["permanent_mac"] = "02:00:00:00:0%d:01" % i
    snap["sections"]["nics"][0]["mac"] = "02:00:00:00:0%d:01" % i
    uploaded = upload_agent(agent_id, auth, snap)
    fleet.append({"agent": agent_id, "auth": auth, "host": host, "serial": snap["sections"]["smbios"]["serial_number"],
                  "snap": snap, "sample": uploaded["sample_id"]})
fleet_assets = asset_list(root, orgF)
assert len(fleet_assets) == 35, ("fleet asset count", len(fleet_assets))
assert admin(root, "/inventory/stock?org=" + orgF + "&offset=0") == []
assert admin(root, "/agents/stock-suggestions?org_id=" + orgF + "&status=suggested") == []
for pc in fleet:
    hosts = [a for a in fleet_assets if a["origin"] == "primary_inventory"
             and a["serial_number"].upper() == pc["serial"].upper() and a["kind"] == "pc"]
    assert len(hosts) == 1, hosts
    assert hosts[0]["accounting"] == "unrecorded" and hosts[0]["component_count"] == 6
    comps = admin(root, "/inventory/assets/" + hosts[0]["id"] + "/components?offset=0")
    assert len(comps) == 6 and all(c["parent_id"] == hosts[0]["id"] and c["kind"] == "component" for c in comps)
    hist = admin(root, "/inventory/assets/" + hosts[0]["id"] + "/history")
    assert all(h["actor_type"] == "system" and h["actor_id"] is None for h in hist), hist
    assert any(h["action"] == "create" and h["snapshot"].get("origin") == "primary_inventory" for h in hist)
    assert sum(1 for h in hist if h["action"] == "component_added") == 6
    for c in comps:
        ch = admin(root, "/inventory/assets/" + c["id"] + "/history")
        assert ch[0]["actor_type"] == "system" and ch[0]["actor_id"] is None
        assert ch[0]["snapshot"].get("origin") == "primary_inventory"
pc0 = next(a for a in fleet_assets if a["serial_number"].upper() == fleet[0]["serial"].upper())
pc0_id = pc0["id"]
pc0_comp_ids_initial = {c["id"] for c in admin(root, "/inventory/assets/" + pc0_id + "/components?offset=0")}
# Exact replay of an accepted snapshot does not change assets.
replay_snap = copy.deepcopy(fleet[0]["snap"])
replay_snap["agent_id"] = fleet[0]["agent"]
replay_snap["sample_id"] = fleet[0]["sample"]
st, replay_val, _ = rawreq(AP + "/mirv-agent/snapshots", "POST", replay_snap,
    headers={**fleet[0]["auth"], "Content-Type": "application/json"}, opener=urllib.request.build_opener())
assert st == 200 and replay_val["status"] == "duplicate", (st, replay_val)
assert len(asset_list(root, orgF)) == 35
# OS reinstall with stable hardware IDs reuses the host/components and creates no duplicates.
reinstall = copy.deepcopy(fleet[0]["snap"])
reinstall["sample_id"] = str(uuid.uuid4())
reinstall["collected_at"] = "2026-12-23T00:00:00Z"
reinstall["host"]["hostname"] = "fleet1-reinstalled-" + SUF
reinstall["sections"]["system"]["hostname"] = "fleet1-reinstalled-" + SUF
reinstall["sections"]["os"]["version"] = "12.9"
reinstall["sections"]["os"]["installed_at"] = "2026-12-23"
upload_agent(fleet[0]["agent"], fleet[0]["auth"], reinstall)
assert len(asset_list(root, orgF)) == 35
pc0_reinst = asset_get(root, pc0_id)
assert pc0_reinst["component_count"] == 6
pc0_comp_ids = {c["id"] for c in admin(root, "/inventory/assets/" + pc0_id + "/components?offset=0")}
assert pc0_comp_ids == pc0_comp_ids_initial
# Later disappearance is a discrepancy, not a disposal or movement.
pc1 = fleet[1]
pc1_asset = next(a for a in asset_list(root, orgF) if a["serial_number"].upper() == pc1["serial"].upper())
pc1_components = admin(root, "/inventory/assets/" + pc1_asset["id"] + "/components?offset=0")
disk1 = next(c for c in pc1_components if "FS-DISK-2-" in c["serial_number"])
pc1_before = asset_get(root, pc1_asset["id"])
disk1_before = asset_get(root, disk1["id"])
removed = copy.deepcopy(pc1["snap"])
removed["sample_id"] = str(uuid.uuid4())
removed["collected_at"] = "2026-12-24T00:00:00Z"
removed["sections"]["disks"] = []
upload_agent(pc1["agent"], pc1["auth"], removed)
assert len(asset_list(root, orgF)) == 35
pc1_after = asset_get(root, pc1_asset["id"])
disk1_after = asset_get(root, disk1["id"])
assert pc1_after["version"] == pc1_before["version"] and pc1_after["component_count"] == 6
assert disk1_after["version"] == disk1_before["version"] and disk1_after["parent_id"] == pc1_asset["id"]
assert disk1_after["disposition"] == "retained" and disk1_after["allocation"] == "service"
orgf_disc = admin(root, "/agents/discrepancies?org_id=" + orgF)
assert any(d["kind"] == "missing" and d["asset_id"] == disk1["id"] for d in orgf_disc), orgf_disc
# Further disassembly uses the standard Inventory lifecycle transaction.
pc2 = fleet[2]
pc2_asset = next(a for a in asset_list(root, orgF) if a["serial_number"].upper() == pc2["serial"].upper())
pc2_components = admin(root, "/inventory/assets/" + pc2_asset["id"] + "/components?offset=0")
disk2 = next(c for c in pc2_components if "FS-DISK-3-" in c["serial_number"])
host_ver = asset_get(root, pc2_asset["id"])["version"]
moved = admin(root, "/inventory/lifecycle", 200, "POST", {
    "org_id": orgF, "id": disk2["id"], "action": "move", "version": disk2["version"],
    "request_key": rkey("fleetmove"), "fields": {"source_version": host_ver, "allocation": "warehouse"}})
disk2_after = asset_get(root, disk2["id"])
assert disk2_after["parent_id"] is None and disk2_after["allocation"] == "warehouse"
assert asset_get(root, pc2_asset["id"])["component_count"] == 5
assert any(h["action"] == "component_removed" for h in admin(root, "/inventory/assets/" + pc2_asset["id"] + "/history"))
assert admin(root, "/inventory/stock?org=" + orgF + "&offset=0") == []
print("PASS: five empty-org PCs filled with primary components, replay/reinstall dedup, discrepancy and lifecycle disassembly")

# The same already enrolled fleet agents cover dismount/reinstall and new-component acceptance.
pc3 = fleet[3]
pc3_asset = next(a for a in asset_list(root, orgF) if a["serial_number"].upper() == pc3["serial"].upper())
disk3 = next(c for c in admin(root, "/inventory/assets/" + pc3_asset["id"] + "/components?offset=0")
             if "FS-DISK-4-" in c["serial_number"])
removed3 = copy.deepcopy(pc3["snap"])
removed3["sample_id"] = str(uuid.uuid4())
removed3["collected_at"] = "2026-12-26T00:00:00Z"
removed3["sections"]["os"]["version"] = "12.8"
removed3["sections"]["disks"] = []
upload_agent(pc3["agent"], pc3["auth"], removed3)
sys3 = system_detail(root, orgF, pc3["host"])
sug_remove3 = next(s for s in sys3["inventory_suggestions"]
                   if s["operation"] == "remove_component" and s["asset_id"] == disk3["id"]
                   and s["source_host_id"] == pc3_asset["id"] and s["status"] == "suggested")
assert asset_get(root, disk3["id"])["parent_id"] == pc3_asset["id"]
confirm_rm3 = admin(root, "/agents/inventory-suggestions/" + sug_remove3["id"] + "/resolve", 200, "POST", {
    "action": "confirm", "version": sug_remove3["version"], "request_key": rkey("rm3confirm")})
assert confirm_rm3["status"] == "confirmed" and confirm_rm3["operation"] == "remove_component"
disk3_after = asset_get(root, disk3["id"])
assert disk3_after["parent_id"] is None and disk3_after["allocation"] == "warehouse"
assert asset_get(root, pc3_asset["id"])["component_count"] == 5
assert admin(root, "/inventory/stock?org=" + orgF + "&offset=0") == []
reinst3 = copy.deepcopy(pc3["snap"])
reinst3["sample_id"] = str(uuid.uuid4())
reinst3["collected_at"] = "2026-12-26T01:00:00Z"
reinst3["sections"]["os"]["version"] = "12.9"
upload_agent(pc3["agent"], pc3["auth"], reinst3)
obs3_disk = next(r for r in discovered(root, orgF) if r["entity_kind"] == "component"
                 and (r["facts"].get("serial_number") or "").upper() == disk3["serial_number"].upper())
detail3 = admin(root, "/agents/discovered/" + obs3_disk["id"])
sug_inst3 = next(s for s in detail3["inventory_suggestions"]
                 if s["operation"] == "install_asset" and s["asset_id"] == disk3["id"]
                 and s["status"] == "suggested")
confirm_in3 = admin(root, "/agents/inventory-suggestions/" + sug_inst3["id"] + "/resolve", 200, "POST", {
    "action": "confirm", "version": sug_inst3["version"], "request_key": rkey("in3confirm")})
assert confirm_in3["status"] == "confirmed"
assert asset_get(root, disk3["id"])["parent_id"] == pc3_asset["id"]
assert asset_get(root, pc3_asset["id"])["component_count"] == 6
assert admin(root, "/inventory/stock?org=" + orgF + "&offset=0") == []
# A proposal confirmed after its Inventory source changed externally goes stale at confirm.
removed3b = copy.deepcopy(reinst3)
removed3b["sample_id"] = str(uuid.uuid4())
removed3b["collected_at"] = "2026-12-26T01:30:00Z"
removed3b["sections"]["os"]["version"] = "13.0"
removed3b["sections"]["disks"] = []
upload_agent(pc3["agent"], pc3["auth"], removed3b)
sys3b = system_detail(root, orgF, pc3["host"])
sug_remove3b = next(s for s in sys3b["inventory_suggestions"]
                    if s["operation"] == "remove_component" and s["asset_id"] == disk3["id"]
                    and s["status"] == "suggested")
disk3_cur = asset_get(root, disk3["id"])
host3_cur = asset_get(root, pc3_asset["id"])
admin(root, "/inventory/lifecycle", 200, "POST", {
    "org_id": orgF, "id": disk3["id"], "action": "move", "version": disk3_cur["version"],
    "request_key": rkey("externalrm3"), "fields": {"source_version": host3_cur["version"], "allocation": "warehouse"}})
expect(AP + "/agents/inventory-suggestions/" + sug_remove3b["id"] + "/resolve", 409, "POST", {
    "action": "confirm", "version": sug_remove3b["version"], "request_key": rkey("staleinv3")},
    opener=root, csrf=True, error="lifecycle_conflict")
stale_row3 = next(s for s in admin(root, "/agents/inventory-suggestions?org_id=" + orgF)
                  if s["id"] == sug_remove3b["id"])
assert stale_row3["status"] == "stale" and stale_row3["details"].get("stale_reason") == "source_changed"
assert asset_get(root, disk3["id"])["parent_id"] is None

pc4 = fleet[4]
pc4_asset = next(a for a in asset_list(root, orgF) if a["serial_number"].upper() == pc4["serial"].upper())
snap4 = copy.deepcopy(pc4["snap"])
snap4["sample_id"] = str(uuid.uuid4())
snap4["collected_at"] = "2026-12-26T02:00:00Z"
snap4["sections"]["os"]["version"] = "12.9"
snap4["sections"]["disks"] = list(snap4["sections"]["disks"]) + [
    {"model": "Accepted New Disk", "serial_number": "ACCEPT-NEW-" + SUF,
     "size_bytes": 2000000000000, "media_type": "nvme", "interface": "NVMe", "firmware": "FW2"}]
upload_agent(pc4["agent"], pc4["auth"], snap4)
obs4_new = next(r for r in discovered(root, orgF) if r["entity_kind"] == "component"
                and r["facts"].get("serial_number") == "ACCEPT-NEW-" + SUF)
detail4 = admin(root, "/agents/discovered/" + obs4_new["id"])
assert detail4["match_state"] == "unmatched"
sug_accept4 = next(s for s in detail4["inventory_suggestions"]
                   if s["operation"] == "accept_component" and s["asset_id"] is None
                   and s["target_host_id"] == pc4_asset["id"] and s["status"] == "suggested")
confirm_ac4 = admin(root, "/agents/inventory-suggestions/" + sug_accept4["id"] + "/resolve", 200, "POST", {
    "action": "confirm", "version": sug_accept4["version"], "request_key": rkey("ac4confirm")})
assert confirm_ac4["status"] == "confirmed" and confirm_ac4["operation"] == "accept_component"
acc4_asset = asset_get(root, confirm_ac4["asset_id"])
assert acc4_asset["parent_id"] == pc4_asset["id"] and acc4_asset["origin"] == "primary_inventory"
assert asset_get(root, pc4_asset["id"])["component_count"] == 7
assert admin(root, "/inventory/stock?org=" + orgF + "&offset=0") == []
# Rejected proposal is preserved and not recreated while the same reason remains.
snap4b = copy.deepcopy(snap4)
snap4b["sample_id"] = str(uuid.uuid4())
snap4b["collected_at"] = "2026-12-26T03:00:00Z"
snap4b["sections"]["os"]["version"] = "13.0"
snap4b["sections"]["disks"] = list(snap4b["sections"]["disks"]) + [
    {"model": "Rejected New Disk", "serial_number": "REJECT-NEW-" + SUF,
     "size_bytes": 1000000000000, "media_type": "ssd", "interface": "SATA", "firmware": "FW1"}]
upload_agent(pc4["agent"], pc4["auth"], snap4b)
obs4_rej = next(r for r in discovered(root, orgF) if r["entity_kind"] == "component"
                and r["facts"].get("serial_number") == "REJECT-NEW-" + SUF)
detail4_rej = admin(root, "/agents/discovered/" + obs4_rej["id"])
sug_rej = next(s for s in detail4_rej["inventory_suggestions"]
               if s["operation"] == "accept_component" and s["status"] == "suggested")
rejected4 = admin(root, "/agents/inventory-suggestions/" + sug_rej["id"] + "/resolve", 200, "POST", {
    "action": "reject", "version": sug_rej["version"], "request_key": rkey("rej4")})
assert rejected4["status"] == "rejected" and rejected4["operation"] == "accept_component"
assert not [a for a in asset_list(root, orgF) if a["serial_number"].upper() == ("REJECT-NEW-" + SUF).upper()]
snap4c = copy.deepcopy(snap4b)
snap4c["sample_id"] = str(uuid.uuid4())
snap4c["collected_at"] = "2026-12-26T04:00:00Z"
snap4c["sections"]["os"]["version"] = "13.1"
upload_agent(pc4["agent"], pc4["auth"], snap4c)
detail4_rej2 = admin(root, "/agents/discovered/" + obs4_rej["id"])
assert not [s for s in detail4_rej2["inventory_suggestions"]
            if s["operation"] == "accept_component" and s["status"] == "suggested"]
assert any(s["id"] == sug_rej["id"] and s["status"] == "rejected" for s in detail4_rej2["inventory_suggestions"])
assert not [a for a in asset_list(root, orgF) if a["serial_number"].upper() == ("REJECT-NEW-" + SUF).upper()]
print("PASS: dismount/reinstall proposals and new component acceptance confirm via Inventory lifecycle")

# 7f. Manual ignore/unlink persists across changed snapshots.
orgJ = new_org("Ignore Persist")
agentJ, authJ = enroll(root, orgJ, "ignore-j-" + SUF)
asset_j = asset_create(root, orgJ, {"name": "Ignored card " + SUF, "kind": "pc", "manufacturer": "Example ARM", "serial_number": "IGNORE-" + SUF})["id"]
snapJ = copy.deepcopy(linux)
snapJ["host"]["hostname"] = "ignore-j-" + SUF
snapJ["sections"]["system"]["hostname"] = "ignore-j-" + SUF
snapJ["sections"]["smbios"]["serial_number"] = "IGNORE-" + SUF
upload_agent(agentJ, authJ, snapJ)
obsJ = system_detail(root, orgJ, "ignore-j-" + SUF)
assert obsJ["match_state"] == "matched" and obsJ["matches"][0]["asset_id"] == asset_j
ignJ = admin(root, "/agents/discovered/" + obsJ["id"] + "/match", 200, "POST", {
    "action": "ignore", "version": obsJ["version"], "request_key": rkey("ignj")})
assert ignJ["match_state"] == "ignored" and ignJ["manual_action"] == "ignored"
snapJ2 = copy.deepcopy(snapJ)
snapJ2["sample_id"] = str(uuid.uuid4())
snapJ2["sections"]["os"]["version"] = "13.0"
upload_agent(agentJ, authJ, snapJ2)
obsJ2 = system_detail(root, orgJ, "ignore-j-" + SUF)
assert obsJ2["match_state"] == "ignored" and obsJ2["manual_action"] == "ignored" and not obsJ2["matches"]
orgK = new_org("Unlink Persist")
agentK, authK = enroll(root, orgK, "unlink-k-" + SUF)
asset_k = asset_create(root, orgK, {"name": "Unlinked card " + SUF, "kind": "pc", "manufacturer": "Example ARM", "serial_number": "UNLINK-" + SUF})["id"]
snapK = copy.deepcopy(linux)
snapK["host"]["hostname"] = "unlink-k-" + SUF
snapK["sections"]["system"]["hostname"] = "unlink-k-" + SUF
snapK["sections"]["smbios"]["serial_number"] = "UNLINK-" + SUF
upload_agent(agentK, authK, snapK)
obsK = system_detail(root, orgK, "unlink-k-" + SUF)
ulK = admin(root, "/agents/discovered/" + obsK["id"] + "/match", 200, "POST", {
    "action": "unlink", "version": obsK["version"], "request_key": rkey("ulnk")})
assert ulK["match_state"] == "unmatched" and ulK["manual_action"] == "unlinked"
snapK2 = copy.deepcopy(snapK)
snapK2["sample_id"] = str(uuid.uuid4())
snapK2["sections"]["os"]["version"] = "13.1"
upload_agent(agentK, authK, snapK2)
obsK2 = system_detail(root, orgK, "unlink-k-" + SUF)
assert obsK2["match_state"] == "unmatched" and obsK2["manual_action"] == "unlinked" and not obsK2["matches"]
assert asset_get(root, asset_k)["id"] == asset_k
print("PASS: manual ignore and unlink persist across changed snapshots")

# 7g. Stock suggestions require reasoned unique match; stale ones are revoked and rechecked.
orgG = new_org("Stock Stale")
agentG, authG = enroll(root, orgG, "stock-g-" + SUF)
host_g = "stock-g-" + SUF
asset_g = asset_create(root, orgG, {"name": "Stock G host " + SUF, "kind": "pc", "manufacturer": "Example ARM", "serial_number": "STOCKG-" + SUF})["id"]
# Different stock item name must not produce an arbitrary fallback suggestion.
other_stock = admin(root, "/inventory/stock/write", 200, "POST", {
    "org_id": orgG, "id": "", "action": "create", "version": 0, "request_key": rkey("stother"),
    "fields": {"name": "Unrelated Spare", "unit": "piece"}})["id"]
admin(root, "/inventory/stock/write", 200, "POST", {
    "org_id": orgG, "id": other_stock, "action": "receive", "version": 1, "request_key": rkey("stotherrecv"),
    "fields": {"quantity": "1", "date": "2026-12-01"}})
snapG = copy.deepcopy(linux)
snapG["host"]["hostname"] = host_g
snapG["sections"]["system"]["hostname"] = host_g
snapG["sections"]["smbios"]["serial_number"] = "STOCKG-" + SUF
snapG["sections"]["disks"][0]["model"] = "Example NVMe 1T"
snapG["sections"]["disks"][0]["serial_number"] = "STOCKG-DISK-" + SUF
upload_agent(agentG, authG, snapG)
assert not [s for s in admin(root, "/agents/stock-suggestions?org_id=" + orgG) if s["status"] == "suggested"], "unrelated stock must not be suggested"
g_stock = admin(root, "/inventory/stock/write", 200, "POST", {
    "org_id": orgG, "id": "", "action": "create", "version": 0, "request_key": rkey("gstock"),
    "fields": {"name": "Example NVMe 1T", "unit": "piece"}})["id"]
admin(root, "/inventory/stock/write", 200, "POST", {
    "org_id": orgG, "id": g_stock, "action": "receive", "version": 1, "request_key": rkey("gstockrecv"),
    "fields": {"quantity": "2", "date": "2026-12-01"}})
snapG2 = copy.deepcopy(snapG)
snapG2["sample_id"] = str(uuid.uuid4())
snapG2["sections"]["os"]["version"] = "12.1"
upload_agent(agentG, authG, snapG2)
suggested_g = [s for s in admin(root, "/agents/stock-suggestions?org_id=" + orgG + "&status=suggested")
               if s["serial_normalized"] == canon_serial("STOCKG-DISK-" + SUF)]
assert len(suggested_g) == 1 and suggested_g[0]["candidate_stock_item_id"] == g_stock
old_sug = suggested_g[0]
# Observation change stales the old suggestion and no new one appears without a match.
snapG3 = copy.deepcopy(snapG2)
snapG3["sample_id"] = str(uuid.uuid4())
snapG3["sections"]["disks"][0]["model"] = "Changed Model"
upload_agent(agentG, authG, snapG3)
all_g = admin(root, "/agents/stock-suggestions?org_id=" + orgG)
old_row = next(s for s in all_g if s["id"] == old_sug["id"])
assert old_row["status"] == "stale"
assert not [s for s in all_g if s["status"] == "suggested"]
expect(AP + "/agents/stock-suggestions/" + old_sug["id"] + "/resolve", 409, "POST", {
    "action": "confirm", "version": old_row["version"], "request_key": rkey("staleconfirm")},
    opener=root, csrf=True, error="lifecycle_conflict")
assert Decimal(admin(root, "/inventory/stock/" + g_stock)["quantity"]) == Decimal("2")
# Restore exact model -> new suggestion; renaming stock item stales/rechecks it at confirm.
snapG4 = copy.deepcopy(snapG2)
snapG4["sample_id"] = str(uuid.uuid4())
snapG4["sections"]["os"]["version"] = "12.2"
upload_agent(agentG, authG, snapG4)
suggested_g2 = [s for s in admin(root, "/agents/stock-suggestions?org_id=" + orgG + "&status=suggested")
                if s["serial_normalized"] == canon_serial("STOCKG-DISK-" + SUF)]
assert len(suggested_g2) == 1
sug_g2 = suggested_g2[0]
stock_cur = admin(root, "/inventory/stock/" + g_stock)
admin(root, "/inventory/stock/write", 200, "POST", {
    "org_id": orgG, "id": g_stock, "action": "update", "version": stock_cur["version"],
    "request_key": rkey("gstockrename"), "fields": {"name": "Renamed NVMe", "unit": "piece"}})
expect(AP + "/agents/stock-suggestions/" + sug_g2["id"] + "/resolve", 409, "POST", {
    "action": "confirm", "version": sug_g2["version"], "request_key": rkey("renameconfirm")},
    opener=root, csrf=True, error="lifecycle_conflict")
sug_g2_row = next(s for s in admin(root, "/agents/stock-suggestions?org_id=" + orgG) if s["id"] == sug_g2["id"])
assert sug_g2_row["status"] == "stale"
assert Decimal(admin(root, "/inventory/stock/" + g_stock)["quantity"]) == Decimal("2")
assert not any(h["action"] == "extract" for h in admin(root, "/inventory/stock/" + g_stock + "/history"))
print("PASS: stock suggestions require reasoned match and stale suggestions are revoked/rechecked")
# Rejecting a justified suggestion leaves stock untouched and is audited.
orgQ = new_org("Stock Reject")
agentQ, authQ = enroll(root, orgQ, "stock-q-" + SUF)
host_q = "stock-q-" + SUF
asset_create(root, orgQ, {"name": "Stock Q host " + SUF, "kind": "pc", "manufacturer": "Example ARM", "serial_number": "STOCKQ-" + SUF})
q_stock = admin(root, "/inventory/stock/write", 200, "POST", {
    "org_id": orgQ, "id": "", "action": "create", "version": 0, "request_key": rkey("qstock"),
    "fields": {"name": "Example NVMe 1T", "unit": "piece"}})["id"]
admin(root, "/inventory/stock/write", 200, "POST", {
    "org_id": orgQ, "id": q_stock, "action": "receive", "version": 1, "request_key": rkey("qstockrecv"),
    "fields": {"quantity": "1", "date": "2026-12-01"}})
snapQ = copy.deepcopy(linux)
snapQ["host"]["hostname"] = host_q
snapQ["sections"]["system"]["hostname"] = host_q
snapQ["sections"]["smbios"]["serial_number"] = "STOCKQ-" + SUF
snapQ["sections"]["disks"][0]["model"] = "Example NVMe 1T"
snapQ["sections"]["disks"][0]["serial_number"] = "STOCKQ-DISK-" + SUF
upload_agent(agentQ, authQ, snapQ)
sug_q = [s for s in admin(root, "/agents/stock-suggestions?org_id=" + orgQ + "&status=suggested")
         if s["serial_normalized"] == canon_serial("STOCKQ-DISK-" + SUF)]
assert len(sug_q) == 1
rej_q = admin(root, "/agents/stock-suggestions/" + sug_q[0]["id"] + "/resolve", 200, "POST", {
    "action": "reject", "version": sug_q[0]["version"], "request_key": rkey("qreject")})
assert rej_q["status"] == "rejected"
assert Decimal(admin(root, "/inventory/stock/" + q_stock)["quantity"]) == Decimal("1")
print("PASS: rejected stock suggestion leaves stock untouched")

# 7h. Identical components without unique IDs preserve multiplicity and order stability.
orgT = new_org("Twin Components")
agentT, authT = enroll(root, orgT, "twin-a-" + SUF)
host_t = "twin-" + SUF
snapT = copy.deepcopy(linux)
snapT["host"]["hostname"] = host_t
snapT["sections"]["system"]["hostname"] = host_t
snapT["sections"]["smbios"]["serial_number"] = "TWIN-PC-" + SUF
disk_t_base = {"model": "TwinDisk-" + SUF, "size_bytes": 1000000000000, "media_type": "nvme", "interface": "NVMe"}
snapT["sections"]["disks"] = [{**disk_t_base, "firmware": "FWA"}, {**disk_t_base, "firmware": "FWB"}]
upload_agent(agentT, authT, snapT)
twins = [r for r in discovered(root, orgT) if r["entity_kind"] == "component"
         and r["facts"].get("component") == "disk" and r["facts"].get("model") == disk_t_base["model"]]
assert len(twins) == 2, twins
twin_ids = {r["facts"].get("firmware"): r["id"] for r in twins}
assert set(twin_ids) == {"FWA", "FWB"}
# Changed snapshot with permuted component order keeps the same two observations.
snapT2 = copy.deepcopy(snapT)
snapT2["sections"]["disks"] = list(reversed(snapT["sections"]["disks"]))
snapT2["sections"]["os"]["version"] = "12.3"
upload_agent(agentT, authT, snapT2)
twins2 = [r for r in discovered(root, orgT) if r["entity_kind"] == "component"
          and r["facts"].get("component") == "disk" and r["facts"].get("model") == disk_t_base["model"]]
assert len(twins2) == 2 and {r["facts"].get("firmware"): r["id"] for r in twins2} == twin_ids, twins2
assert not [d for d in admin(root, "/agents/discrepancies?org_id=" + orgT)
            if d["details"].get("component") == "disk" and d["kind"] in ("added", "missing")]
print("PASS: identical components without unique IDs preserve multiplicity and stable order")

# 7i. Different device types never match; org-wide component duplicates conflict without moving property.
orgY = new_org("Kind Isolation")
agentY, authY = enroll(root, orgY, "kind-a-" + SUF)
host_y = "kind-" + SUF
snapY = copy.deepcopy(linux)
snapY["host"]["hostname"] = host_y
snapY["sections"]["system"]["hostname"] = host_y
snapY["sections"]["smbios"]["serial_number"] = "KIND-PC-" + SUF
snapY["sections"]["disks"][0]["serial_number"] = "KIND-DISK-" + SUF
wrong_system_kind = asset_create(root, orgY, {"name": "Wrong system kind " + SUF, "kind": "component",
                                               "serial_number": "KIND-PC-" + SUF})["id"]
wrong_disk_kind = asset_create(root, orgY, {"name": "Wrong disk kind " + SUF, "kind": "server",
                                             "serial_number": "KIND-DISK-" + SUF})["id"]
wrong_disk_type = asset_create(root, orgY, {"name": "Wrong disk component type " + SUF, "kind": "component",
                                             "component_type": "cpu", "serial_number": "KIND-DISK-" + SUF})["id"]
upload_agent(agentY, authY, snapY)
sysY = system_detail(root, orgY, host_y)
assert sysY["match_state"] == "unmatched" and not sysY["matches"]
assert all(c["asset_id"] != wrong_system_kind for c in sysY["candidates"])
diskY = next(r for r in discovered(root, orgY) if r["entity_kind"] == "component"
             and r["facts"].get("component") == "disk" and r["facts"].get("serial_number") == "KIND-DISK-" + SUF)
assert diskY["match_state"] == "unmatched" and not diskY["matches"]
disk_candidates = admin(root, "/agents/discovered/" + diskY["id"])["candidates"]
assert all(c["asset_id"] not in (wrong_disk_kind, wrong_disk_type) for c in disk_candidates)
expect(AP + "/agents/discovered/" + sysY["id"] + "/match", 409, "POST", {
    "action": "link_existing", "asset_id": wrong_system_kind, "version": sysY["version"],
    "request_key": rkey("wrongkind")}, opener=root, csrf=True, error="lifecycle_conflict")
print("PASS: different device kinds are not matched or linked")

orgZ = new_org("Component Conflicts")
agentZ, authZ = enroll(root, orgZ, "compc-a-" + SUF)
standalone_id = asset_create(root, orgZ, {"name": "Standalone disk " + SUF, "kind": "component", "component_type": "disk",
                                           "serial_number": "CONF-STANDALONE-" + SUF})["id"]
old_host_id = asset_create(root, orgZ, {"name": "Old host " + SUF, "kind": "pc", "manufacturer": "Example ARM",
                                         "serial_number": "CONF-OLD-" + SUF})["id"]
old_child_id = asset_create(root, orgZ, {"name": "Old host disk " + SUF, "kind": "component", "component_type": "disk",
                                          "serial_number": "CONF-OTHER-" + SUF})["id"]
old_host = asset_get(root, old_host_id)
old_child = asset_get(root, old_child_id)
admin(root, "/inventory/lifecycle", 200, "POST", {
    "org_id": orgZ, "id": old_child_id, "action": "move", "version": old_child["version"],
    "request_key": rkey("oldinstall"), "fields": {
    "target_id": old_host_id, "target_version": old_host["version"]}})
host_z = "compc-" + SUF
snapZ = copy.deepcopy(linux)
snapZ["host"]["hostname"] = host_z
snapZ["sections"]["system"]["hostname"] = host_z
snapZ["sections"]["smbios"]["serial_number"] = "CONF-PC-" + SUF
snapZ["sections"]["disks"] = [
    {"model": "Conflict disk A", "serial_number": "CONF-STANDALONE-" + SUF, "size_bytes": 1000, "media_type": "nvme", "interface": "NVMe"},
    {"model": "Conflict disk B", "serial_number": "CONF-OTHER-" + SUF, "size_bytes": 2000, "media_type": "nvme", "interface": "NVMe"}]
upload_agent(agentZ, authZ, snapZ)
obs_standalone = next(r for r in discovered(root, orgZ) if r["entity_kind"] == "component"
                      and r["facts"].get("serial_number") == "CONF-STANDALONE-" + SUF)
assert obs_standalone["match_state"] == "matched" and obs_standalone["matches"][0]["asset_id"] == standalone_id
obs_other = next(r for r in discovered(root, orgZ) if r["entity_kind"] == "component"
                 and r["facts"].get("serial_number") == "CONF-OTHER-" + SUF)
assert obs_other["match_state"] == "unmatched"
sysZ = system_detail(root, orgZ, host_z)
acceptedZ = admin(root, "/agents/discovered/" + sysZ["id"] + "/match", 200, "POST", {
    "action": "create_asset", "version": sysZ["version"], "request_key": rkey("compc")})
host_z_id = acceptedZ["matches"][0]["asset_id"]
assert asset_get(root, standalone_id)["parent_id"] is None
assert asset_get(root, old_child_id)["parent_id"] == old_host_id
orgz_assets = asset_list(root, orgZ)
assert len([a for a in orgz_assets if a["serial_number"].upper() == ("CONF-STANDALONE-" + SUF).upper()]) == 1
assert len([a for a in orgz_assets if a["serial_number"].upper() == ("CONF-OTHER-" + SUF).upper()]) == 1
standalone_after = admin(root, "/agents/discovered/" + obs_standalone["id"])
other_after = admin(root, "/agents/discovered/" + obs_other["id"])
assert standalone_after["match_state"] == "conflict" and not standalone_after["matches"]
assert any(c["asset_id"] == standalone_id for c in standalone_after["candidates"])
assert other_after["match_state"] == "conflict" and not other_after["matches"]
assert any(c["asset_id"] == old_child_id for c in other_after["candidates"])
install_sugg = next(s for s in standalone_after["inventory_suggestions"]
                    if s["operation"] == "install_asset" and s["asset_id"] == standalone_id
                    and s["target_host_id"] == host_z_id and s["status"] == "suggested")
move_sugg = next(s for s in other_after["inventory_suggestions"]
                 if s["operation"] == "move_component" and s["asset_id"] == old_child_id
                 and s["source_host_id"] == old_host_id and s["target_host_id"] == host_z_id
                 and s["status"] == "suggested")
assert asset_get(root, host_z_id)["component_count"] == 5
assert not [a for a in asset_list(root, orgZ) if a.get("parent_id") == host_z_id
            and a["serial_number"].upper() in (("CONF-STANDALONE-" + SUF).upper(), ("CONF-OTHER-" + SUF).upper())]
# Changed snapshot keeps conflicts and the same suggestion rows while reasons remain.
snapZ2 = copy.deepcopy(snapZ)
snapZ2["sections"]["os"]["version"] = "13.1"
upload_agent(agentZ, authZ, snapZ2)
standalone_repeat = admin(root, "/agents/discovered/" + obs_standalone["id"])
other_repeat = admin(root, "/agents/discovered/" + obs_other["id"])
assert standalone_repeat["match_state"] == "conflict" and other_repeat["match_state"] == "conflict"
assert next(s for s in standalone_repeat["inventory_suggestions"] if s["operation"] == "install_asset")["id"] == install_sugg["id"]
assert next(s for s in other_repeat["inventory_suggestions"] if s["operation"] == "move_component")["id"] == move_sugg["id"]
print("PASS: organization-wide accounted components conflict without duplicates or automatic moves")

orgA2 = new_org("Ambiguous Child")
agentA2, authA2 = enroll(root, orgA2, "ambchild-a-" + SUF)
amb_host_id = asset_create(root, orgA2, {"name": "Ambiguous host " + SUF, "kind": "pc", "manufacturer": "Example ARM",
                                          "serial_number": "AMB-PC-" + SUF})["id"]
amb_child_ids = []
for n in (1, 2):
    child_id = asset_create(root, orgA2, {"name": "Ambiguous child %d %s" % (n, SUF), "kind": "component",
                                           "component_type": "disk", "manufacturer": "Mfr %d" % n,
                                           "serial_number": "AMB-DISK-" + SUF})["id"]
    amb_child_ids.append(child_id)
    child = asset_get(root, child_id)
    host_now = asset_get(root, amb_host_id)
    admin(root, "/inventory/lifecycle", 200, "POST", {
        "org_id": orgA2, "id": child_id, "action": "move", "version": child["version"],
        "request_key": rkey("ambinstall"), "fields": {
        "target_id": amb_host_id, "target_version": host_now["version"]}})
host_a2 = "ambchild-" + SUF
snapA2 = copy.deepcopy(linux)
snapA2["host"]["hostname"] = host_a2
snapA2["sections"]["system"]["hostname"] = host_a2
snapA2["sections"]["smbios"]["serial_number"] = "AMB-PC-" + SUF
snapA2["sections"]["disks"][0]["serial_number"] = "AMB-DISK-" + SUF
upload_agent(agentA2, authA2, snapA2)
sysA2 = system_detail(root, orgA2, host_a2)
assert sysA2["match_state"] == "matched" and sysA2["matches"][0]["asset_id"] == amb_host_id
linkedA2 = admin(root, "/agents/discovered/" + sysA2["id"] + "/match", 200, "POST", {
    "action": "link_existing", "asset_id": amb_host_id, "version": sysA2["version"],
    "request_key": rkey("amblink")})
amb_obs = next(r for r in discovered(root, orgA2) if r["entity_kind"] == "component"
               and r["facts"].get("serial_number") == "AMB-DISK-" + SUF)
amb_detail = admin(root, "/agents/discovered/" + amb_obs["id"])
assert amb_detail["match_state"] == "ambiguous" and not amb_detail["matches"]
assert {c["asset_id"] for c in amb_detail["candidates"]} == set(amb_child_ids)
amb_children_after = admin(root, "/inventory/assets/" + amb_host_id + "/components?offset=0")
amb_matching = [c for c in amb_children_after if c["serial_number"].upper() == ("AMB-DISK-" + SUF).upper()]
assert {c["id"] for c in amb_matching} == set(amb_child_ids), amb_children_after
assert all(asset_get(root, cid)["parent_id"] == amb_host_id for cid in amb_child_ids)
print("PASS: ambiguous child assets are not chosen arbitrarily")

# 7j. Stock suggestion confirmation rechecks the system observation -> target PC binding.
orgSB = new_org("Stock Binding")
agentSB, authSB = enroll(root, orgSB, "stockbind-a-" + SUF)
host_sb = "stockbind-" + SUF
host_sb_a = asset_create(root, orgSB, {"name": "Stock bind host A " + SUF, "kind": "pc", "manufacturer": "Example ARM",
                                        "serial_number": "SB-PC-" + SUF})["id"]
host_sb_b = asset_create(root, orgSB, {"name": "Stock bind host B " + SUF, "kind": "pc", "manufacturer": "Example ARM",
                                        "serial_number": "SB-PC-B-" + SUF})["id"]
snapSB = copy.deepcopy(linux)
snapSB["host"]["hostname"] = host_sb
snapSB["sections"]["system"]["hostname"] = host_sb
snapSB["sections"]["smbios"]["serial_number"] = "SB-PC-" + SUF
snapSB["sections"]["disks"] = []
upload_agent(agentSB, authSB, snapSB)
sysSB = system_detail(root, orgSB, host_sb)
assert sysSB["match_state"] == "matched" and sysSB["matches"][0]["asset_id"] == host_sb_a
admin(root, "/agents/discovered/" + sysSB["id"] + "/match", 200, "POST", {
    "action": "link_existing", "asset_id": host_sb_a, "version": sysSB["version"],
    "request_key": rkey("sbattach")})
stock_sb = admin(root, "/inventory/stock/write", 200, "POST", {
    "org_id": orgSB, "id": "", "action": "create", "version": 0, "request_key": rkey("sbstock"),
    "fields": {"name": "StockBindDisk-" + SUF, "unit": "piece"}})["id"]
admin(root, "/inventory/stock/write", 200, "POST", {
    "org_id": orgSB, "id": stock_sb, "action": "receive", "version": 1,
    "request_key": rkey("sbstockrecv"), "fields": {"quantity": "2", "date": "2026-12-01"}})
snapSB2 = copy.deepcopy(snapSB)
snapSB2["sections"]["os"]["version"] = "12.5"
snapSB2["sections"]["disks"] = [{"model": "StockBindDisk-" + SUF, "serial_number": "SB-DISK-" + SUF,
                                 "size_bytes": 1000, "media_type": "nvme", "interface": "NVMe"}]
upload_agent(agentSB, authSB, snapSB2)
suggestionsSB = admin(root, "/agents/stock-suggestions?org_id=" + orgSB + "&status=suggested")
sug_sb = next(g for g in suggestionsSB if g["serial_normalized"] == canon_serial("SB-DISK-" + SUF))
assert sug_sb["candidate_asset_id"] == host_sb_a
sysSB2 = system_detail(root, orgSB, host_sb)
admin(root, "/agents/discovered/" + sysSB2["id"] + "/match", 200, "POST", {
    "action": "link_existing", "asset_id": host_sb_b, "version": sysSB2["version"],
    "request_key": rkey("sbrebind")})
expect(AP + "/agents/stock-suggestions/" + sug_sb["id"] + "/resolve", 409, "POST", {
    "action": "confirm", "version": sug_sb["version"], "request_key": rkey("sbconfirm1")},
    opener=root, csrf=True, error="lifecycle_conflict")
sug_sb_row = next(g for g in admin(root, "/agents/stock-suggestions?org_id=" + orgSB) if g["id"] == sug_sb["id"])
assert sug_sb_row["status"] == "stale" and sug_sb_row["details"].get("stale_reason") == "host_binding_changed"
assert Decimal(admin(root, "/inventory/stock/" + stock_sb)["quantity"]) == Decimal("2")
assert not any(h["action"] == "extract" for h in admin(root, "/inventory/stock/" + stock_sb + "/history"))
snapSB3 = copy.deepcopy(snapSB2)
snapSB3["sections"]["os"]["version"] = "12.6"
upload_agent(agentSB, authSB, snapSB3)
sug_sb2 = next(g for g in admin(root, "/agents/stock-suggestions?org_id=" + orgSB + "&status=suggested")
               if g["serial_normalized"] == canon_serial("SB-DISK-" + SUF))
assert sug_sb2["candidate_asset_id"] == host_sb_b
sysSB3 = system_detail(root, orgSB, host_sb)
admin(root, "/agents/discovered/" + sysSB3["id"] + "/match", 200, "POST", {
    "action": "unlink", "version": sysSB3["version"], "request_key": rkey("sbunlink")})
expect(AP + "/agents/stock-suggestions/" + sug_sb2["id"] + "/resolve", 409, "POST", {
    "action": "confirm", "version": sug_sb2["version"], "request_key": rkey("sbconfirm2")},
    opener=root, csrf=True, error="lifecycle_conflict")
sug_sb2_row = next(g for g in admin(root, "/agents/stock-suggestions?org_id=" + orgSB) if g["id"] == sug_sb2["id"])
assert sug_sb2_row["status"] == "stale" and sug_sb2_row["details"].get("stale_reason") == "host_binding_changed"
assert Decimal(admin(root, "/inventory/stock/" + stock_sb)["quantity"]) == Decimal("2")
assert not any(h["action"] == "extract" for h in admin(root, "/inventory/stock/" + stock_sb + "/history"))
print("PASS: stock suggestion confirmation rechecks target PC binding on rebind and unlink")

# 7k. Manual host rebind detects component bindings left on the previous PC without moving property.
orgRB = new_org("Manual Rebind")
agentRB, authRB = enroll(root, orgRB, "rebind-a-" + SUF)
host_rb = "rebind-" + SUF
snapRB = copy.deepcopy(linux)
snapRB["host"]["hostname"] = host_rb
snapRB["sections"]["system"]["hostname"] = host_rb
snapRB["sections"]["smbios"]["serial_number"] = "RB-PC-" + SUF
snapRB["sections"]["disks"][0]["serial_number"] = "RB-DISK-" + SUF
upload_agent(agentRB, authRB, snapRB)
sysRB = system_detail(root, orgRB, host_rb)
acceptedRB = admin(root, "/agents/discovered/" + sysRB["id"] + "/match", 200, "POST", {
    "action": "create_asset", "version": sysRB["version"], "request_key": rkey("rbcreate")})
host_rb_a = acceptedRB["matches"][0]["asset_id"]
host_rb_b = asset_create(root, orgRB, {"name": "Rebind target B " + SUF, "kind": "pc", "manufacturer": "Example ARM",
                                        "serial_number": "RB-PC-B-" + SUF})["id"]
host_before = asset_get(root, host_rb_a)
comps_before = admin(root, "/inventory/assets/" + host_rb_a + "/components?offset=0")
disk_rb_obs = next(r for r in discovered(root, orgRB) if r["entity_kind"] == "component"
                   and r["facts"].get("serial_number") == "RB-DISK-" + SUF)
disk_rb_asset = next(a for a in comps_before if a["serial_number"].upper() == ("RB-DISK-" + SUF).upper())
disk_asset_before = asset_get(root, disk_rb_asset["id"])
sysRB_cur = system_detail(root, orgRB, host_rb)
rebound = admin(root, "/agents/discovered/" + sysRB_cur["id"] + "/match", 200, "POST", {
    "action": "link_existing", "asset_id": host_rb_b, "version": sysRB_cur["version"],
    "request_key": rkey("rbrebind")})
assert rebound["match_state"] == "matched" and rebound["matches"][0]["asset_id"] == host_rb_b
assert any(d["kind"] == "accounting" and d["details"].get("reason") == "component_host_mismatch"
           and d["details"].get("previous_host_id") == host_rb_a and d["details"].get("new_host_id") == host_rb_b
           and disk_rb_asset["id"] in d["details"].get("component_asset_ids", []) for d in rebound["discrepancies"]), rebound["discrepancies"]
host_after = asset_get(root, host_rb_a)
assert host_after["version"] == host_before["version"] and host_after["component_count"] == 6
assert asset_get(root, disk_rb_asset["id"])["parent_id"] == host_rb_a
assert asset_get(root, disk_rb_asset["id"])["version"] == disk_asset_before["version"]
assert asset_get(root, host_rb_b)["component_count"] == 0
disk_rb_after = next(r for r in discovered(root, orgRB) if r["id"] == disk_rb_obs["id"])
assert disk_rb_after["match_state"] == "conflict"
print("PASS: manual host rebind flags previous-PC component bindings without moving property")

def make_linux_pc(host, serial, tag, disk_serial=None, disk_model="Proposal NVMe"):
    snap = copy.deepcopy(linux)
    snap["host"]["hostname"] = host
    snap["sections"]["system"]["hostname"] = host
    snap["sections"]["smbios"]["serial_number"] = serial
    snap["sections"]["smbios"]["asset_tag"] = tag + "-TAG"
    snap["sections"]["baseboard"]["serial_number"] = tag + "-BB"
    snap["sections"]["chassis"]["serial_number"] = tag + "-CH"
    for i, sock in enumerate(snap["sections"].get("cpu", {}).get("sockets", [])):
        sock["serial_number"] = "%s-CPU-%d" % (tag, i)
    for i, mod in enumerate(snap["sections"].get("memory", {}).get("modules", [])):
        mod["serial_number"] = "%s-RAM-%d" % (tag, i)
    mac_tail = (int(uuid.uuid4().hex[:4], 16) % 65536)
    for i, nic in enumerate(snap["sections"].get("nics", [])):
        mac = "02:00:00:00:%02x:%02x" % ((mac_tail >> 8) & 255, (mac_tail + i) & 255)
        nic["permanent_mac"] = mac
        nic["mac"] = mac
    if disk_serial is None:
        snap["sections"]["disks"] = []
    else:
        snap["sections"]["disks"] = [{"model": disk_model, "serial_number": disk_serial,
            "size_bytes": 1000000000000, "media_type": "nvme", "interface": "NVMe", "firmware": "FW1"}]
    return snap


# 7l. Appeared component matching a standalone asset proposes install; repeated snapshots
# keep the suggestion, disappeared basis stales it, and confirmation moves via lifecycle.
orgIS = new_org("Install Proposal")
agentIS, authIS = enroll(root, orgIS, "installp-a-" + SUF)
host_is = "installp-" + SUF
snapIS = make_linux_pc(host_is, "INSTALL-PC-" + SUF, "IS-" + SUF)
upload_agent(agentIS, authIS, snapIS)
sysIS = system_detail(root, orgIS, host_is)
createdIS = admin(root, "/agents/discovered/" + sysIS["id"] + "/match", 200, "POST", {
    "action": "create_asset", "version": sysIS["version"], "request_key": rkey("iscreate")})
host_is_id = createdIS["matches"][0]["asset_id"]
standalone_is = asset_create(root, orgIS, {"name": "Standalone Install Disk " + SUF, "kind": "component",
                                           "component_type": "disk", "serial_number": "INSTALL-DISK-" + SUF})["id"]
snapIS2 = make_linux_pc(host_is, "INSTALL-PC-" + SUF, "IS-" + SUF,
                        disk_serial="INSTALL-DISK-" + SUF, disk_model="Install Model")
snapIS2["sections"]["os"]["version"] = "13.0"
upload_agent(agentIS, authIS, snapIS2)
obsIS = next(r for r in discovered(root, orgIS) if r["entity_kind"] == "component"
             and r["facts"].get("serial_number") == "INSTALL-DISK-" + SUF)
detailIS = admin(root, "/agents/discovered/" + obsIS["id"])
assert detailIS["match_state"] == "conflict" and not detailIS["matches"]
sug_is = next(s for s in detailIS["inventory_suggestions"]
              if s["operation"] == "install_asset" and s["asset_id"] == standalone_is
              and s["target_host_id"] == host_is_id and s["status"] == "suggested")
snapIS3 = copy.deepcopy(snapIS2)
snapIS3["sections"]["os"]["version"] = "13.1"
upload_agent(agentIS, authIS, snapIS3)
detailIS2 = admin(root, "/agents/discovered/" + obsIS["id"])
sug_is2 = next(s for s in detailIS2["inventory_suggestions"] if s["operation"] == "install_asset")
assert sug_is2["id"] == sug_is["id"] and sug_is2["status"] == "suggested"
# Disappearance removes the basis and stales the suggestion without moving Inventory.
snapIS4 = make_linux_pc(host_is, "INSTALL-PC-" + SUF, "IS-" + SUF)
snapIS4["sections"]["os"]["version"] = "13.2"
upload_agent(agentIS, authIS, snapIS4)
sysIS_stale = system_detail(root, orgIS, host_is)
stale_is = next(s for s in sysIS_stale["inventory_suggestions"] if s["id"] == sug_is["id"])
assert stale_is["status"] == "stale"
assert any(s["id"] == sug_is["id"] for s in
           admin(root, "/agents/inventory-suggestions?org_id=" + orgIS + "&status=stale"))
expect(AP + "/agents/inventory-suggestions/" + sug_is["id"] + "/resolve", 409, "POST", {
    "action": "confirm", "version": stale_is["version"], "request_key": rkey("isstale")},
    opener=root, csrf=True, error="lifecycle_conflict")
assert asset_get(root, standalone_is)["parent_id"] is None
# Reappearance creates a new suggestion; confirmation reuses Inventory lifecycle move.
snapIS5 = copy.deepcopy(snapIS3)
snapIS5["sections"]["os"]["version"] = "13.3"
upload_agent(agentIS, authIS, snapIS5)
detailIS3 = admin(root, "/agents/discovered/" + obsIS["id"])
sug_is3 = next(s for s in detailIS3["inventory_suggestions"]
               if s["id"] != sug_is["id"] and s["status"] == "suggested")
confirm_is_payload = {"action": "confirm", "version": sug_is3["version"], "request_key": rkey("isconfirm")}
confirmed_is = admin(root, "/agents/inventory-suggestions/" + sug_is3["id"] + "/resolve", 200, "POST", confirm_is_payload)
assert confirmed_is["status"] == "confirmed" and confirmed_is["operation"] == "install_asset"
assert confirmed_is["asset_id"] == standalone_is
asset_is_after = asset_get(root, standalone_is)
assert asset_is_after["parent_id"] == host_is_id and asset_is_after["allocation"] == "service"
assert asset_get(root, host_is_id)["component_count"] == 6
obs_is_matched = admin(root, "/agents/discovered/" + obsIS["id"])
assert obs_is_matched["match_state"] == "matched" and obs_is_matched["matches"][0]["asset_id"] == standalone_is
st, replay_is, _ = rawreq(AP + "/agents/inventory-suggestions/" + sug_is3["id"] + "/resolve", "POST",
    confirm_is_payload, opener=root, csrf=True)
assert st == 200 and replay_is["status"] == "confirmed" and replay_is["asset_id"] == standalone_is
assert asset_get(root, host_is_id)["component_count"] == 6
print("PASS: standalone component install proposal persists, stales and confirms via lifecycle")

# 7m. Component appeared in another PC proposes move between PCs; missing source does not
# duplicate as warehouse removal, and confirmation uses Inventory lifecycle move.
orgMV = new_org("Move Proposal")
agentMVA, authMVA = enroll(root, orgMV, "movep-a-" + SUF)
host_mva = "movep-a-" + SUF
snapMVA = make_linux_pc(host_mva, "MOVE-PC-A-" + SUF, "MVA-" + SUF, disk_serial="MOVE-DISK-" + SUF)
upload_agent(agentMVA, authMVA, snapMVA)
sysMVA = system_detail(root, orgMV, host_mva)
createdMVA = admin(root, "/agents/discovered/" + sysMVA["id"] + "/match", 200, "POST", {
    "action": "create_asset", "version": sysMVA["version"], "request_key": rkey("mvacreate")})
asset_mva_host = createdMVA["matches"][0]["asset_id"]
asset_mv_disk = next(a for a in admin(root, "/inventory/assets/" + asset_mva_host + "/components?offset=0")
                     if a["serial_number"].upper() == ("MOVE-DISK-" + SUF).upper())["id"]
agentMVB, authMVB = enroll(root, orgMV, "movep-b-" + SUF)
host_mvb = "movep-b-" + SUF
snapMVB0 = make_linux_pc(host_mvb, "MOVE-PC-B-" + SUF, "MVB-" + SUF)
upload_agent(agentMVB, authMVB, snapMVB0)
sysMVB0 = system_detail(root, orgMV, host_mvb)
createdMVB = admin(root, "/agents/discovered/" + sysMVB0["id"] + "/match", 200, "POST", {
    "action": "create_asset", "version": sysMVB0["version"], "request_key": rkey("mvbcreate")})
asset_mvb_host = createdMVB["matches"][0]["asset_id"]
snapMVB1 = make_linux_pc(host_mvb, "MOVE-PC-B-" + SUF, "MVB-" + SUF, disk_serial="MOVE-DISK-" + SUF)
snapMVB1["sections"]["os"]["version"] = "13.1"
upload_agent(agentMVB, authMVB, snapMVB1)
obsMVB_disk = next(r for r in discovered(root, orgMV) if r["entity_kind"] == "component"
                   and r["facts"].get("serial_number") == "MOVE-DISK-" + SUF)
detailMVB = admin(root, "/agents/discovered/" + obsMVB_disk["id"])
assert detailMVB["match_state"] == "conflict"
sug_move = next(s for s in detailMVB["inventory_suggestions"]
                if s["operation"] == "move_component" and s["asset_id"] == asset_mv_disk
                and s["source_host_id"] == asset_mva_host and s["target_host_id"] == asset_mvb_host
                and s["status"] == "suggested")
# Source PC changed snapshot no longer sees disk; it must not add a competing warehouse removal.
snapMVA2 = make_linux_pc(host_mva, "MOVE-PC-A-" + SUF, "MVA-" + SUF)
snapMVA2["sections"]["os"]["version"] = "13.2"
upload_agent(agentMVA, authMVA, snapMVA2)
sysMVA2 = system_detail(root, orgMV, host_mva)
assert not [s for s in sysMVA2["inventory_suggestions"]
            if s["operation"] == "remove_component" and s["asset_id"] == asset_mv_disk and s["status"] == "suggested"]
detailMVB_again = admin(root, "/agents/discovered/" + obsMVB_disk["id"])
sug_move_again = next(s for s in detailMVB_again["inventory_suggestions"] if s["id"] == sug_move["id"])
assert sug_move_again["status"] == "suggested"
confirm_mv = admin(root, "/agents/inventory-suggestions/" + sug_move["id"] + "/resolve", 200, "POST", {
    "action": "confirm", "version": sug_move_again["version"], "request_key": rkey("mvconfirm")})
assert confirm_mv["status"] == "confirmed" and confirm_mv["operation"] == "move_component"
assert confirm_mv["asset_id"] == asset_mv_disk and confirm_mv["inventory_result"]["version"]
disk_moved = asset_get(root, asset_mv_disk)
assert disk_moved["parent_id"] == asset_mvb_host and disk_moved["allocation"] == "service"
assert asset_get(root, asset_mvb_host)["component_count"] == 6
assert asset_get(root, asset_mva_host)["component_count"] == 5
assert any(h["action"] == "component_move" for h in admin(root, "/inventory/assets/" + asset_mv_disk + "/history"))
print("PASS: component move proposal between PCs confirms via Inventory lifecycle without duplicates")

# 7p. Incomplete snapshots never prove absence; ignored/unlinked observed components
# remain present for removal checks; confirm rechecks completeness.
base_is = snapIS5
rem_full_is = copy.deepcopy(base_is)
rem_full_is["sections"]["os"]["version"] = "14.1"
rem_full_is["sections"]["disks"] = []
rem_full_is["warnings"] = []
rem_full_is["errors"] = []
upload_agent(agentIS, authIS, rem_full_is)
detail_is_rem = admin(root, "/agents/discovered/" + obsIS["id"])
sug_rem_is = next(s for s in detail_is_rem["inventory_suggestions"]
                  if s["operation"] == "remove_component" and s["asset_id"] == standalone_is
                  and s["source_host_id"] == host_is_id and s["status"] == "suggested")
inc_is = copy.deepcopy(rem_full_is)
inc_is["sections"]["os"]["version"] = "14.2"
inc_is["warnings"] = [{"code": "collector.limited", "message": "partial collection", "occurred_at": "2026-12-26T06:00:00Z"}]
inc_is["errors"] = []
upload_agent(agentIS, authIS, inc_is)
sug_list_inc = admin(root, "/agents/inventory-suggestions?org_id=" + orgIS + "&status=suggested")
inc_row = next(s for s in sug_list_inc if s["id"] == sug_rem_is["id"])
assert inc_row["status"] == "suggested"
expect(AP + "/agents/inventory-suggestions/" + sug_rem_is["id"] + "/resolve", 409, "POST", {
    "action": "confirm", "version": inc_row["version"], "request_key": rkey("incrm")},
    opener=root, csrf=True, error="lifecycle_conflict")
row_after_inc = next(s for s in admin(root, "/agents/inventory-suggestions?org_id=" + orgIS)
                     if s["id"] == sug_rem_is["id"])
assert row_after_inc["status"] == "suggested" and asset_get(root, standalone_is)["parent_id"] == host_is_id
full_with_is = copy.deepcopy(base_is)
full_with_is["sections"]["os"]["version"] = "14.3"
full_with_is["warnings"] = []
full_with_is["errors"] = []
upload_agent(agentIS, authIS, full_with_is)
row_stale_is = next(s for s in admin(root, "/agents/inventory-suggestions?org_id=" + orgIS)
                    if s["id"] == sug_rem_is["id"])
assert row_stale_is["status"] == "stale" and asset_get(root, standalone_is)["parent_id"] == host_is_id
# Ignored and unlinked observed disk still counts as present for removal checks.
cur_is = admin(root, "/agents/discovered/" + obsIS["id"])
admin(root, "/agents/discovered/" + obsIS["id"] + "/match", 200, "POST", {
    "action": "ignore", "version": cur_is["version"], "request_key": rkey("isignore")})
assert not [s for s in admin(root, "/agents/inventory-suggestions?org_id=" + orgIS + "&status=suggested")
            if s["operation"] == "remove_component" and s["asset_id"] == standalone_is]
cur_is = admin(root, "/agents/discovered/" + obsIS["id"])
admin(root, "/agents/discovered/" + obsIS["id"] + "/match", 200, "POST", {
    "action": "link_existing", "asset_id": standalone_is, "version": cur_is["version"], "request_key": rkey("isrelink1")})
cur_is = admin(root, "/agents/discovered/" + obsIS["id"])
admin(root, "/agents/discovered/" + obsIS["id"] + "/match", 200, "POST", {
    "action": "unlink", "version": cur_is["version"], "request_key": rkey("isunlink")})
assert not [s for s in admin(root, "/agents/inventory-suggestions?org_id=" + orgIS + "&status=suggested")
            if s["operation"] == "remove_component" and s["asset_id"] == standalone_is]
cur_is = admin(root, "/agents/discovered/" + obsIS["id"])
admin(root, "/agents/discovered/" + obsIS["id"] + "/match", 200, "POST", {
    "action": "link_existing", "asset_id": standalone_is, "version": cur_is["version"], "request_key": rkey("isrelink2")})
full_no_is = copy.deepcopy(rem_full_is)
full_no_is["sections"]["os"]["version"] = "14.4"
upload_agent(agentIS, authIS, full_no_is)
new_rem_is = next(s for s in admin(root, "/agents/inventory-suggestions?org_id=" + orgIS + "&status=suggested")
                  if s["operation"] == "remove_component" and s["asset_id"] == standalone_is)
confirm_rem_is = admin(root, "/agents/inventory-suggestions/" + new_rem_is["id"] + "/resolve", 200, "POST", {
    "action": "confirm", "version": new_rem_is["version"], "request_key": rkey("isrmfinal")})
assert confirm_rem_is["status"] == "confirmed"
assert asset_get(root, standalone_is)["parent_id"] is None and asset_get(root, standalone_is)["allocation"] == "warehouse"
assert asset_get(root, host_is_id)["component_count"] == 5
print("PASS: incomplete snapshots and ignored/unlinked observations preserve removal safety")

# 7q. Known PC re-registration matches serial-less components by normalized payload
# name/locator, compares multiplicity and creates only real surplus/deficit.
def dimm_snapshot(host, pc_serial, os_version, count, disk_serial=None):
    snap = copy.deepcopy(linux)
    snap["host"]["hostname"] = host
    snap["sections"] = {
        "system": copy.deepcopy(linux["sections"]["system"]),
        "smbios": copy.deepcopy(linux["sections"]["smbios"]),
        "os": copy.deepcopy(linux["sections"]["os"]),
        "memory": {"modules": []},
    }
    snap["sections"]["system"]["hostname"] = host
    snap["sections"]["smbios"]["serial_number"] = pc_serial
    snap["sections"]["smbios"]["uuid"] = str(uuid.uuid4())
    snap["sections"]["smbios"]["asset_tag"] = None
    snap["sections"]["os"]["version"] = os_version
    mod = copy.deepcopy(linux["sections"]["memory"]["modules"][0])
    for k in ("serial_number", "asset_tag", "locator", "model", "name", "bank", "manufacturer", "part_number"):
        mod.pop(k, None)
    mod["part_number"] = "Twin DIMM 32G"
    mod["type"] = "DDR4"
    mod["size_bytes"] = 34359738368
    mod["speed_mts"] = 3200
    snap["sections"]["memory"]["modules"] = [copy.deepcopy(mod) for _ in range(count)]
    if disk_serial is not None:
        snap["sections"]["disks"] = [{"model": "Pick Disk", "serial_number": disk_serial,
            "size_bytes": 512000000000, "media_type": "ssd", "interface": "SATA"}]
    else:
        snap["sections"]["disks"] = []
    snap["warnings"] = []
    snap["errors"] = []
    return snap

orgKG = new_org("Group Reconcile")
agentKG, authKG = enroll(root, orgKG, "group-a-" + SUF)
host_kg = "group-pc-" + SUF
host_kg_id = asset_create(root, orgKG, {"name": "Group PC " + SUF, "kind": "pc", "manufacturer": "Example ARM",
                                         "serial_number": "GROUP-PC-" + SUF})["id"]
kg_children = []
for _ in range(2):
    cid = asset_create(root, orgKG, {"name": "Twin DIMM 32G", "kind": "component", "component_type": "memory_module"})["id"]
    kg_children.append(cid)
    ch = asset_get(root, cid)
    hnow = asset_get(root, host_kg_id)
    admin(root, "/inventory/lifecycle", 200, "POST", {
        "org_id": orgKG, "id": cid, "action": "move", "version": ch["version"],
        "request_key": rkey("kgdimm"), "fields": {"target_id": host_kg_id, "target_version": hnow["version"]}})
snapKG = dimm_snapshot(host_kg, "GROUP-PC-" + SUF, "14.0", 2)
upload_agent(agentKG, authKG, snapKG)
assert admin(root, "/agents/inventory-suggestions?org_id=" + orgKG + "&status=suggested") == []
assert asset_get(root, host_kg_id)["component_count"] == 2
snapKG2 = dimm_snapshot(host_kg, "GROUP-PC-" + SUF, "14.1", 2)
snapKG2["sections"]["memory"]["modules"] = list(reversed(snapKG2["sections"]["memory"]["modules"]))
upload_agent(agentKG, authKG, snapKG2)
assert admin(root, "/agents/inventory-suggestions?org_id=" + orgKG + "&status=suggested") == []
assert asset_get(root, host_kg_id)["component_count"] == 2
assert len([a for a in asset_list(root, orgKG) if a["name"] == "Twin DIMM 32G"]) == 2
# Third identical serial-less DIMM: exactly one surplus acceptance, no removal.
upload_agent(agentKG, authKG, dimm_snapshot(host_kg, "GROUP-PC-" + SUF, "14.2", 3))
sug_kg = admin(root, "/agents/inventory-suggestions?org_id=" + orgKG + "&status=suggested")
assert sum(1 for s in sug_kg if s["operation"] == "accept_component") == 1
assert not [s for s in sug_kg if s["operation"] == "remove_component"]
sug_kg_acc = next(s for s in sug_kg if s["operation"] == "accept_component")
confirm_kg_acc = admin(root, "/agents/inventory-suggestions/" + sug_kg_acc["id"] + "/resolve", 200, "POST", {
    "action": "confirm", "version": sug_kg_acc["version"], "request_key": rkey("kgacc")})
assert confirm_kg_acc["status"] == "confirmed"
new_kg_asset = confirm_kg_acc["asset_id"]
assert new_kg_asset not in kg_children
assert asset_get(root, host_kg_id)["component_count"] == 3
assert len([a for a in asset_list(root, orgKG) if a["name"] == "Twin DIMM 32G"]) == 3
# Decrease back to two DIMMs: only one factual deficit removal, no acceptance.
upload_agent(agentKG, authKG, dimm_snapshot(host_kg, "GROUP-PC-" + SUF, "14.3", 2))
sug_kg2 = admin(root, "/agents/inventory-suggestions?org_id=" + orgKG + "&status=suggested")
assert sum(1 for s in sug_kg2 if s["operation"] == "remove_component") == 1
assert not [s for s in sug_kg2 if s["operation"] == "accept_component"]
sug_kg_rem = next(s for s in sug_kg2 if s["operation"] == "remove_component")
confirm_kg_rem = admin(root, "/agents/inventory-suggestions/" + sug_kg_rem["id"] + "/resolve", 200, "POST", {
    "action": "confirm", "version": sug_kg_rem["version"], "request_key": rkey("kgrem")})
assert confirm_kg_rem["status"] == "confirmed"
assert asset_get(root, host_kg_id)["component_count"] == 2
print("PASS: known PC serial-less DIMM groups preserve multiplicity and only net surplus/deficit")

# 7r. Manual choice among multiple candidates survives reconcile and produces a
# lifecycle move/install suggestion for the selected asset; contradictory link is conflict.
cand1 = asset_create(root, orgKG, {"name": "Pick Candidate 1 " + SUF, "kind": "component",
                                    "component_type": "disk", "manufacturer": "Pick A",
                                    "serial_number": "PICK-DISK-" + SUF})["id"]
cand2 = asset_create(root, orgKG, {"name": "Pick Candidate 2 " + SUF, "kind": "component",
                                    "component_type": "disk", "manufacturer": "Pick B",
                                    "serial_number": "PICK-DISK-" + SUF})["id"]
snapPick = dimm_snapshot(host_kg, "GROUP-PC-" + SUF, "14.4", 2, disk_serial="PICK-DISK-" + SUF)
upload_agent(agentKG, authKG, snapPick)
obs_pick = next(r for r in discovered(root, orgKG) if r["entity_kind"] == "component"
                and r["facts"].get("component") == "disk"
                and (r["facts"].get("serial_number") or "").upper() == ("PICK-DISK-" + SUF).upper())
assert obs_pick["match_state"] == "ambiguous"
admin(root, "/agents/discovered/" + obs_pick["id"] + "/match", 200, "POST", {
    "action": "link_existing", "asset_id": cand2, "version": obs_pick["version"],
    "request_key": rkey("picklink")})
pick_detail = admin(root, "/agents/discovered/" + obs_pick["id"])
assert pick_detail["match_state"] == "matched" and pick_detail["matches"][0]["asset_id"] == cand2
pick_install = next(s for s in pick_detail["inventory_suggestions"]
                    if s["operation"] == "install_asset" and s["asset_id"] == cand2
                    and s["target_host_id"] == host_kg_id and s["status"] == "suggested")
snapPick2 = dimm_snapshot(host_kg, "GROUP-PC-" + SUF, "14.5", 2, disk_serial="PICK-DISK-" + SUF)
upload_agent(agentKG, authKG, snapPick2)
pick_detail2 = admin(root, "/agents/discovered/" + obs_pick["id"])
assert pick_detail2["match_state"] == "matched" and pick_detail2["matches"][0]["asset_id"] == cand2
assert any(s["id"] == pick_install["id"] and s["status"] == "suggested"
           for s in pick_detail2["inventory_suggestions"])
# Move selected standalone asset to another PC; next snapshot must keep the manual
# choice and emit a move suggestion for that chosen asset, not ambiguous candidates.
other_pick_host = asset_create(root, orgKG, {"name": "Other Pick Host " + SUF, "kind": "pc", "manufacturer": "OtherPC",
                                             "serial_number": "OTHER-PICK-" + SUF})["id"]
cand2_now = asset_get(root, cand2)
other_now = asset_get(root, other_pick_host)
admin(root, "/inventory/lifecycle", 200, "POST", {
    "org_id": orgKG, "id": cand2, "action": "move", "version": cand2_now["version"],
    "request_key": rkey("pickmove"), "fields": {"target_id": other_pick_host,
    "target_version": other_now["version"]}})
snapPick3 = dimm_snapshot(host_kg, "GROUP-PC-" + SUF, "14.6", 2, disk_serial="PICK-DISK-" + SUF)
upload_agent(agentKG, authKG, snapPick3)
pick_detail3 = admin(root, "/agents/discovered/" + obs_pick["id"])
assert pick_detail3["match_state"] == "matched" and pick_detail3["matches"][0]["asset_id"] == cand2
pick_move = next(s for s in pick_detail3["inventory_suggestions"]
                 if s["operation"] == "move_component" and s["asset_id"] == cand2
                 and s["source_host_id"] == other_pick_host and s["target_host_id"] == host_kg_id
                 and s["status"] == "suggested")
assert pick_move["details"].get("manual_choice") is True
# Contradictory manual link becomes explicit conflict.
wrong_pick = asset_create(root, orgKG, {"name": "Wrong Candidate " + SUF, "kind": "component",
                                         "component_type": "disk", "manufacturer": "Pick C", "serial_number": "WRONG-PICK-" + SUF})["id"]
admin(root, "/agents/discovered/" + obs_pick["id"] + "/match", 200, "POST", {
    "action": "link_existing", "asset_id": wrong_pick, "version": pick_detail3["version"],
    "request_key": rkey("pickwrong")})
pick_conflict = admin(root, "/agents/discovered/" + obs_pick["id"])
assert pick_conflict["match_state"] == "conflict" and not pick_conflict["matches"]
print("PASS: manual component choice persists across snapshots and survives move proposals")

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
expect(AP + "/agents/inventory-suggestions?org_id=" + orgA + "&offset=0", 403, "GET", opener=cb, error="forbidden")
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
