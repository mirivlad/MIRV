"""Inventory identifier uniqueness, entity fields and concurrency regression."""
import base64
import csv
import http.cookiejar
import io
import os
import threading
import urllib.error
import urllib.request


def exercise_identity(req, root, editor, viewer):
    def org(name):
        return req(root, "/organizations", 200, {"name": name, "request_key": "identity-" + name.replace(" ", "-")})["id"]

    def client():
        jar = http.cookiejar.CookieJar()
        op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        req(op, "/auth/login", 200, {"username": "rootadmin", "password": os.environ["MIRV_TEST_ADMIN_PASSWORD"]})
        return op

    o = org("Identity uniqueness")
    def write(action, key, status=200, aid=None, version=0, fields=None, c=root):
        body = {"org_id": o, "action": action, "request_key": key, "version": version}
        if aid is not None:
            body["id"] = aid
        if fields is not None:
            body["fields"] = fields
        return req(c, "/inventory/write", status, body)

    def create(name, **kw):
        fields = {"name": name, **kw}
        return write("create", "identity-" + name.replace(" ", "-"), fields=fields)

    def detail(aid, c=root):
        return req(c, "/inventory/assets/" + aid, 200)

    def assets(c=root):
        return req(c, "/inventory/assets?org=" + o, 200)

    base = {"kind": "server", "manufacturer": "Acme Corp", "serial_number": "SN-1", "inventory_number": "INV-1"}
    a = create("Primary host", **base)
    assert detail(a["id"])["manufacturer"] == "Acme Corp"
    dup = write("create", "identity-dup-serial", 409,
                fields={"name": "Dup serial", "kind": "server", "manufacturer": "  ACME, corp. ",
                        "serial_number": " sn-1 ", "inventory_number": "INV-2"})
    assert dup.get("error") == "duplicate_serial_number", dup
    same_serial_other_mfr = create("Other manufacturer", kind="server", manufacturer="Other Ltd", serial_number="SN-1")
    same_serial_other_kind = create("Other kind", kind="pc", manufacturer="Acme Corp", serial_number="SN-1")
    assert same_serial_other_mfr["id"] != a["id"] and same_serial_other_kind["id"] != a["id"]
    dup_inv = write("create", "identity-dup-inv", 409,
                    fields={"name": "Dup inventory", "kind": "network", "manufacturer": "Other Ltd",
                            "serial_number": "SN-NEW", "inventory_number": "inv-1"})
    assert dup_inv.get("error") == "duplicate_inventory_number", dup_inv
    # Empty and known placeholder identifiers are not identifiers.
    for idx, (serial, inv) in enumerate([("", ""), ("", ""), ("To be filled by O.E.M.", "NONE"),
                                         ("n/a", "unknown")]):
        create("Unidentified %d" % idx, kind="pc", serial_number=serial, inventory_number=inv)
    # Component types are separate identity scopes and are never merged into kind=component.
    disk = create("Disk A", kind="component", component_type="disk", manufacturer="Seagate",
                  serial_number="DSP-1", inventory_number="C-DISK-1")
    assert detail(disk["id"])["component_type"] == "disk"
    cpu = create("CPU A", kind="component", component_type="cpu", manufacturer="Seagate",
                 serial_number="DSP-1", inventory_number="C-CPU-1")
    assert detail(cpu["id"])["component_type"] == "cpu"
    create("Disk other mfr", kind="component", component_type="disk", manufacturer="WD",
           serial_number="DSP-1", inventory_number="C-DISK-2")
    dup_comp = write("create", "identity-dup-comp", 409,
                     fields={"name": "Disk dup", "kind": "component", "component_type": "disk",
                             "manufacturer": "seagate", "serial_number": " DSP-1 ", "inventory_number": "C-DISK-3"})
    assert dup_comp.get("error") == "duplicate_serial_number", dup_comp
    create("Untyped component", kind="component", manufacturer="Seagate",
           serial_number="UNTYPED-1", inventory_number="C-DISK-4")
    missing_type = write("create", "identity-missing-type", 409,
                         fields={"name": "Untyped component dup", "kind": "component",
                                 "manufacturer": "Seagate", "serial_number": "untyped-1", "inventory_number": "C-DISK-5"})
    assert missing_type.get("error") == "duplicate_serial_number", missing_type
    create("Typed component same serial", kind="component", component_type="disk",
           manufacturer="Seagate", serial_number="UNTYPED-1", inventory_number="C-DISK-6")
    write("create", "identity-bad-type", 400,
          fields={"name": "Bad type", "kind": "component", "component_type": "not-a-type"})
    write("create", "identity-type-noncomponent", 400,
          fields={"name": "Bad kind type", "kind": "server", "component_type": "disk"})
    # Editing and resolving conflicts never bypasses uniqueness.
    fields_a = {"name": "Primary host", "kind": "server", "manufacturer": "Acme Corp",
                "serial_number": "SN-1", "inventory_number": "INV-1"}
    dup_edit = write("update", "identity-edit-dup", 409, aid=a["id"], version=1,
                     fields={**fields_a, "serial_number": "DSP-1", "kind": "component", "component_type": "disk",
                             "manufacturer": "Seagate"})
    assert dup_edit.get("error") == "duplicate_serial_number", dup_edit
    dup_edit_inv = write("update", "identity-edit-dup-inv", 409, aid=a["id"], version=1,
                         fields={**fields_a, "inventory_number": "c-disk-1"})
    assert dup_edit_inv.get("error") == "duplicate_inventory_number", dup_edit_inv
    cleared = write("update", "identity-clear", aid=a["id"], version=1,
                    fields={**fields_a, "serial_number": "", "inventory_number": ""})
    assert cleared["version"] == 2 and detail(a["id"])["serial_number"] == ""
    assert write("update", "identity-restore", aid=a["id"], version=2, fields=fields_a)["version"] == 3
    # Import uses the same uniqueness via the shared write path and preserves new fields.
    def import_csv(text, key, status=200):
        body = {"org_id": o, "request_key": key, "format": "csv", "preview": False,
                "data": base64.b64encode(text.encode()).decode()}
        return req(root, "/inventory/import", status, body)
    head = "name,kind,serial_number,manufacturer,component_type,inventory_number\n"
    assert import_csv(head + "Imported disk,component,IMP-1,BrandX,disk,IMP-INV-1\n", "identity-import-1")["count"] == 1
    imp = next(x for x in assets() if x["name"] == "Imported disk")
    assert imp["manufacturer"] == "BrandX" and imp["component_type"] == "disk"
    bad = import_csv(head + "Imported dup,component,imp-1,brandx,disk,IMP-INV-2\n", "identity-import-2", 400)
    assert bad.get("error") == "invalid_import_row", bad
    bad_inv = import_csv(head + "Imported dup inv,server,IMP-9,BrandX,,imp-inv-1\n", "identity-import-3", 400)
    assert bad_inv.get("error") == "invalid_import_row", bad_inv
    assert import_csv(head + "Imported cpu,component,IMP-1,brandx,cpu,IMP-INV-3\n", "identity-import-4")["count"] == 1
    export = root.open(os.environ["MIRV_TEST_BASE"] + "/api/v1/inventory/export?org=" + o + "&format=csv")
    with export:
        raw = export.read().decode("utf-8-sig")
    header = next(csv.reader(io.StringIO(raw)))
    assert "manufacturer" in header and "component_type" in header, header
    # Warehouse extraction is one of the asset write paths and enforces the same rules.
    def stock(key, action, status=200, sid="", version=0, fields=None):
        return req(root, "/inventory/stock/write", status,
                   {"org_id": o, "id": sid, "action": action, "version": version,
                    "request_key": "identity-stock-" + key, "fields": fields or {}})
    item = stock("create", "create", fields={"name": "Stock disks", "unit": "piece"})["id"]
    stock("receive", "receive", sid=item, version=1, fields={"quantity": "5", "date": "2026-12-20"})
    stock("m1", "extract", sid=item, version=2, fields={"quantity": "1", "date": "2026-12-20",
          "serial_number": "STK-1", "manufacturer": "WD", "component_type": "disk"})
    stock("m2", "extract", 409, sid=item, version=3, fields={"quantity": "1", "date": "2026-12-20",
          "serial_number": "stk-1", "manufacturer": "wd", "component_type": "disk"})
    stock("m3", "extract", sid=item, version=3, fields={"quantity": "1", "date": "2026-12-20",
          "serial_number": "STK-1", "manufacturer": "WD", "component_type": "cpu"})
    extracted = [x for x in assets() if x["serial_number"].upper() == "STK-1"]
    assert len(extracted) == 2 and {x["component_type"] for x in extracted} == {"disk", "cpu"}, extracted
    # Concurrent writes are serialized by the database identity guard/index.
    barrier = threading.Barrier(2)
    def raw_create(c, key, fields):
        import json
        body = json.dumps({"org_id": o, "action": "create", "version": 0, "request_key": key, "fields": fields}).encode()
        request = urllib.request.Request(os.environ["MIRV_TEST_BASE"] + "/api/v1/inventory/write", data=body,
            method="POST", headers={"Content-Type": "application/json", "Origin": os.environ["MIRV_PUBLIC_ORIGIN"],
                                    "X-MIRV-CSRF": "1"})
        try:
            with c.open(request, timeout=15) as resp:
                return resp.status, json.load(resp)
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.load(e)
    race_results = []
    c1, c2 = client(), client()
    def raw_race(key, fields):
        barrier.wait()
        race_results.append(raw_create(c1 if key.endswith("1") else c2, key, fields))
    t1 = threading.Thread(target=raw_race, args=("race-serial-1", {"name": "Race serial 1", "kind": "server",
        "manufacturer": "RaceCo", "serial_number": "RACE-SN-1", "inventory_number": "RACE-INV-1"}))
    t2 = threading.Thread(target=raw_race, args=("race-serial-2", {"name": "Race serial 2", "kind": "server",
        "manufacturer": "RaceCo", "serial_number": "race-sn-1", "inventory_number": "RACE-INV-2"}))
    t1.start(); t2.start(); t1.join(); t2.join()
    statuses = sorted(x[0] for x in race_results)
    assert statuses == [200, 409], race_results
    assert [x[1].get("error") for x in race_results if x[0] == 409] == ["duplicate_serial_number"], race_results
    assert len([x for x in assets() if (x["serial_number"] or "").upper() == "RACE-SN-1"]) == 1
    barrier = threading.Barrier(2); race_results = []
    t1 = threading.Thread(target=raw_race, args=("race-inv-1", {"name": "Race inv 1", "kind": "server",
        "manufacturer": "RaceCo", "serial_number": "RACE-SN-2", "inventory_number": "RACE-INV-9"}))
    t2 = threading.Thread(target=raw_race, args=("race-inv-2", {"name": "Race inv 2", "kind": "pc",
        "manufacturer": "OtherCo", "serial_number": "RACE-SN-3", "inventory_number": "race-inv-9"}))
    t1.start(); t2.start(); t1.join(); t2.join()
    assert sorted(x[0] for x in race_results) == [200, 409], race_results
    assert [x[1].get("error") for x in race_results if x[0] == 409] == ["duplicate_inventory_number"], race_results
    req(root, "/organizations/" + o + "/change", 200, {"action": "archive"})
    impact = req(root, "/runbooks/purge-impact?id=" + o, 200)
    req(root, "/organizations/" + o + "/purge", 200, {"mode": "delete", "confirmation": o, "snapshot": impact["snapshot"]})
    print("PASS: identifier uniqueness by type/manufacturer/component, inventory number, blanks, edits, import, extraction, conflicts and concurrent writes")
