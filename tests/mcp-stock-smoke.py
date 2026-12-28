"""Isolated MCP coverage for quantitative stock, components and lifecycle."""
import json, os, http.cookiejar, urllib.request, urllib.error
from decimal import Decimal

base = os.environ["MIRV_TEST_BASE"]
origin = os.environ["MIRV_PUBLIC_ORIGIN"]
plain = urllib.request.build_opener()

def opener():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

def request(path, expected, payload=None, source=None, headers=None):
    h = dict(headers or {})
    body = None
    if payload is not None:
        body = json.dumps(payload).encode()
        h.update({"Content-Type": "application/json", "Origin": origin, "X-MIRV-CSRF": "1"})
    try:
        resp = (source or client).open(urllib.request.Request(base + path, data=body, headers=h), timeout=15)
    except urllib.error.HTTPError as e:
        resp = e
    with resp:
        data = resp.read()
        assert resp.status == expected, (path, resp.status, data[:200])
        if not data:
            return None
        return json.loads(data)

def api(path, status=200, body=None, source=None):
    return request("/api/v1" + path, status, body, source=source)

client = opener()
request("/api/v1/auth/login", 200, {"username": "rootadmin", "password": os.environ["MIRV_TEST_ADMIN_PASSWORD"]})

def org(name, key):
    return api("/organizations", body={"name": name, "request_key": key})["id"]

def token(orgs, write, label, source=None):
    return api("/integrations/tokens", body={"scope_mode": "include", "org_ids": orgs, "outside": False,
        "label": label, "can_write": write, "days": 1}, source=source)

def revoke(entry, source=None):
    api("/integrations/tokens/" + entry["credential"]["id"] + "/revoke", body={}, source=source)

def rpc(credential, method, params=None, status=200, ident=1):
    p = {"jsonrpc": "2.0", "method": method}
    if ident is not None:
        p["id"] = ident
    if params is not None:
        p["params"] = params
    h = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}
    if credential:
        h["Authorization"] = "Bearer " + credential
    return request("/mcp", status, p, source=plain, headers=h)

def init(credential):
    x = rpc(credential, "initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
        "clientInfo": {"name": "MIRV stock smoke", "version": "1"}})
    assert x["result"]["serverInfo"]["name"] == "M.I.R.V. Runbooks"
    rpc(credential, "notifications/initialized", status=202, ident=None)

def tools(credential):
    return {x["name"] for x in rpc(credential, "tools/list")["result"]["tools"]}

def call(credential, name, args, error=False):
    x = rpc(credential, "tools/call", {"name": name, "arguments": args})
    if error:
        assert "error" in x or x.get("result", {}).get("isError"), (name, x)
        return None
    assert not x["result"].get("isError"), (name, x)
    return json.loads(x["result"]["content"][0]["text"])

def call_error(credential, name, args):
    x = rpc(credential, "tools/call", {"name": name, "arguments": args})
    assert "error" in x or x.get("result", {}).get("isError"), (name, x)
    return json.dumps(x).lower()

def stock(credential, org_id, item_id):
    return call(credential, "get_stock", {"org_id": org_id, "id": item_id})

def amount(value):
    return Decimal(str(value))

c = org("MCP stock fixture", "mcp-stock-fixture")
d = org("MCP stock destination", "mcp-stock-destination")
loc_c = api("/directory/write", body={"org_id": c, "kind": "location", "action": "create",
    "request_key": "mcp-stock-loc-c", "name": "Stock room C"})["id"]
loc_d = api("/directory/write", body={"org_id": d, "kind": "location", "action": "create",
    "request_key": "mcp-stock-loc-d", "name": "Stock room D"})["id"]
w_entry = token([c, d], True, "stock writer")
r_entry = token([c], False, "stock reader")
cw_entry = token([c], True, "stock source writer")
d_entry = token([d], False, "stock destination reader")
w, r, cw, dr = (x["token"] for x in (w_entry, r_entry, cw_entry, d_entry))
for credential in (w, r, cw, dr):
    init(credential)
assert "list_stock" in tools(r) and "get_stock" in tools(r)
assert "write_stock" not in tools(r) and "asset_lifecycle" not in tools(r)
assert {"list_stock", "get_stock", "write_stock", "write_asset", "asset_lifecycle", "list_asset_components"} <= tools(w)

# Stock read/search, create/update, receipt, consumption, return, adjustment and sale.
created = call(w, "write_stock", {"org_id": c, "action": "create", "version": 0, "request_key": "mcp-stock-item-create",
    "fields": {"name": "MCP stock item", "unit": "piece", "minimum": "2", "notes": "initial"}})
item = created["id"]
assert call(w, "write_stock", {"org_id": c, "action": "create", "version": 0, "request_key": "mcp-stock-item-create",
    "fields": {"name": "MCP stock item", "unit": "piece", "minimum": "2", "notes": "initial"}}) == created
assert created["version"] == 1 and stock(r, c, item)["low"] is True
assert item in {x["id"] for x in call(r, "list_stock", {"org_id": c, "low": True})}
call(r, "list_stock", {"org_id": d}, True)
updated = call(w, "write_stock", {"org_id": c, "id": item, "action": "update", "version": 1,
    "request_key": "mcp-stock-item-update", "fields": {"name": "MCP stock item", "unit": "piece", "minimum": "2", "notes": "updated"}})
assert updated["version"] == 2 and stock(r, c, item)["notes"] == "updated"

received = {"org_id": c, "id": item, "action": "receive", "version": 2, "request_key": "mcp-stock-receive",
    "fields": {"quantity": "5", "date": "2026-11-10", "supplier": "MCP Supplier", "location_id": loc_c}}
rec = call(w, "write_stock", received)
assert rec["version"] == 3 and call(w, "write_stock", received) == rec
assert "conflict" in call_error(w, "write_stock", {**received, "fields": {**received["fields"], "quantity": "6"}})
assert amount(stock(r, c, item)["quantity"]) == 5 and stock(r, c, item)["low"] is False
lots = call(r, "get_stock", {"org_id": c, "id": item, "view": "lots"})
assert len(lots) == 1 and amount(lots[0]["quantity"]) == 5 and amount(lots[0]["initial_quantity"]) == 5
assert lots[0]["received_on"] == "2026-11-10" and lots[0]["supplier"] == "MCP Supplier"
assert lots[0]["location_id"] == loc_c and lots[0]["location_name"] == "Stock room C"
lot1 = lots[0]["id"]
hist = call(r, "get_stock", {"org_id": c, "id": item, "view": "history"})
assert hist[0]["action"] == "receive" and hist[0]["version"] == 3 and hist[0]["data"]["supplier"] == "MCP Supplier"

consume = {"org_id": c, "id": item, "action": "consume", "version": 3, "request_key": "mcp-stock-consume",
    "fields": {"quantity": "2", "date": "2026-11-12", "notes": "deployment"}}
consumed = call(w, "write_stock", consume)
assert consumed["version"] == 4 and amount(stock(w, c, item)["quantity"]) == 3
consume_event = consumed["event_id"]
hist = call(r, "get_stock", {"org_id": c, "id": item, "view": "history"})
assert hist[0]["id"] == consume_event and hist[0]["action"] == "consume"
assert [(x["lot_id"], amount(x["quantity"])) for x in hist[0]["data"]["allocations"]] == [(lot1, Decimal("2"))]
overdraw = call_error(w, "write_stock", {"org_id": c, "id": item, "action": "consume", "version": 4,
    "request_key": "mcp-stock-overdraw", "fields": {"quantity": "99", "date": "2026-11-12"}})
assert "insufficient stock" in overdraw, overdraw
assert amount(stock(w, c, item)["quantity"]) == 3 and stock(w, c, item)["version"] == 4

returned = call(w, "write_stock", {"org_id": c, "id": item, "action": "return", "version": 4,
    "request_key": "mcp-stock-return", "fields": {"quantity": "1", "date": "2026-11-13",
        "return_event_id": consume_event, "location_id": loc_c}})
assert returned["version"] == 5 and amount(stock(w, c, item)["quantity"]) == 4
lots = call(r, "get_stock", {"org_id": c, "id": item, "view": "lots"})
assert len(lots) == 2 and amount(lots[1]["quantity"]) == 1 and lots[1]["received_on"] == "2026-11-13"
overreturn = call_error(w, "write_stock", {"org_id": c, "id": item, "action": "return", "version": 5,
    "request_key": "mcp-stock-overreturn", "fields": {"quantity": "2", "date": "2026-11-13",
        "return_event_id": consume_event}})
assert "lifecycle conflict" in overreturn and amount(stock(w, c, item)["quantity"]) == 4

adjust_bad = call_error(w, "write_stock", {"org_id": c, "id": item, "action": "adjust", "version": 5,
    "request_key": "mcp-stock-adjust-reason", "fields": {"quantity": "4", "date": "2026-11-14", "lot_id": lot1}})
assert "invalid arguments" in adjust_bad
adjusted = call(w, "write_stock", {"org_id": c, "id": item, "action": "adjust", "version": 5,
    "request_key": "mcp-stock-adjust", "fields": {"quantity": "4", "date": "2026-11-14", "lot_id": lot1, "notes": "Recount"}})
assert adjusted["version"] == 6 and amount(stock(w, c, item)["quantity"]) == 5
hist = call(r, "get_stock", {"org_id": c, "id": item, "view": "history"})
assert hist[0]["action"] == "adjust" and amount(hist[0]["data"]["before"]) == 3 and amount(hist[0]["data"]["delta"]) == 1
sold = call(w, "write_stock", {"org_id": c, "id": item, "action": "dispose", "version": 6,
    "request_key": "mcp-stock-dispose", "fields": {"quantity": "1", "date": "2026-11-15",
        "disposition": "sold", "recipient": "MCP Buyer"}})
assert sold["version"] == 7 and amount(stock(w, c, item)["quantity"]) == 4
hist = call(r, "get_stock", {"org_id": c, "id": item, "view": "history"})
assert hist[0]["action"] == "dispose" and hist[0]["data"]["disposition"] == "sold" and hist[0]["data"]["recipient"] == "MCP Buyer"

# Cross-organization stock transfer, automatic destination, ambiguity and scope checks.
move_auto = {"org_id": c, "id": item, "action": "move", "version": 7, "request_key": "mcp-stock-move-auto",
    "fields": {"quantity": "2", "date": "2026-11-20", "target_org_id": d, "location_id": loc_d}}
moved = call(w, "write_stock", move_auto)
assert moved["version"] == 8 and call(w, "write_stock", move_auto) == moved
assert amount(stock(w, c, item)["quantity"]) == 2
dest_items = call(w, "list_stock", {"org_id": d, "q": "MCP stock item"})
assert len(dest_items) == 1
dest = dest_items[0]["id"]
assert dest != item and stock(w, d, dest)["minimum"] is None and stock(w, d, dest)["notes"] == ""
dest_detail = stock(w, d, dest)
assert amount(dest_detail["quantity"]) == 2
dest_lots = call(w, "get_stock", {"org_id": d, "id": dest, "view": "lots"})
assert len(dest_lots) == 1 and amount(dest_lots[0]["quantity"]) == 2
assert dest_lots[0]["received_on"] == "2026-11-10" and dest_lots[0]["supplier"] == "MCP Supplier"
assert dest_lots[0]["location_id"] == loc_d and dest_lots[0]["location_name"] == "Stock room D"
dest_hist = call(w, "get_stock", {"org_id": d, "id": dest, "view": "history"})
assert dest_hist[0]["action"] == "move_in" and dest_hist[0]["data"]["created_item"] is True
assert amount(dest_hist[0]["data"]["quantity"]) == 2 and dest_hist[0]["data"]["location"] == "Stock room D"
source_hist = call(w, "get_stock", {"org_id": c, "id": item, "view": "history"})
assert source_hist[0]["action"] == "move" and source_hist[0]["data"]["destination_item_id"] == dest
assert source_hist[0]["data"]["destination_location"] == "Stock room D"

second = call(w, "write_stock", {"org_id": d, "action": "create", "version": 0,
    "request_key": "mcp-stock-dest-second", "fields": {"name": "MCP stock item", "unit": "piece"}})["id"]
ambig = {"org_id": c, "id": item, "action": "move", "version": 8, "request_key": "mcp-stock-move-ambiguous",
    "fields": {"quantity": "1", "date": "2026-11-21", "target_org_id": d}}
ambig_error = call_error(w, "write_stock", ambig)
assert "ambiguous stock destination" in ambig_error, ambig_error
assert amount(stock(w, c, item)["quantity"]) == 2 and stock(w, c, item)["version"] == 8
explicit = call(w, "write_stock", {"org_id": c, "id": item, "action": "move", "version": 8,
    "request_key": "mcp-stock-move-explicit", "fields": {"quantity": "1", "date": "2026-11-21",
        "target_org_id": d, "target_item_id": second, "target_version": "1"}})
assert explicit["version"] == 9 and amount(stock(w, d, second)["quantity"]) == 1
second_hist = call(w, "get_stock", {"org_id": d, "id": second, "view": "history"})
assert second_hist[0]["action"] == "move_in" and second_hist[0]["data"]["created_item"] is False
assert second_hist[0]["version"] == 2
overmove = call_error(w, "write_stock", {"org_id": c, "id": item, "action": "move", "version": 9,
    "request_key": "mcp-stock-move-over", "fields": {"quantity": "5", "date": "2026-11-22",
        "target_org_id": d, "target_item_id": second, "target_version": "2"}})
assert "insufficient stock" in overmove, overmove
assert amount(stock(w, c, item)["quantity"]) == 1 and stock(w, c, item)["version"] == 9
assert amount(stock(w, d, second)["quantity"]) == 1 and stock(w, d, second)["version"] == 2
denied = call_error(cw, "write_stock", {"org_id": c, "id": item, "action": "move", "version": 9,
    "request_key": "mcp-stock-move-denied", "fields": {"quantity": "1", "date": "2026-11-22",
        "target_org_id": d}})
assert "access denied" in denied, denied
assert stock(w, c, item)["version"] == 9 and item in {x["id"] for x in call(r, "list_stock", {"org_id": c, "low": True})}
call(r, "get_stock", {"org_id": d, "id": dest}, True)
call(dr, "get_stock", {"org_id": c, "id": item}, True)
assert amount(stock(dr, d, dest)["quantity"]) == 2

# Minimum balance, archive/restore and zero-balance rules.
low_item = call(w, "write_stock", {"org_id": c, "action": "create", "version": 0,
    "request_key": "mcp-stock-low-create", "fields": {"name": "MCP low item", "unit": "piece", "minimum": "5"}})["id"]
low_details = stock(w, c, low_item)
assert low_details["low"] is True and amount(low_details["quantity"]) == 0
call(w, "write_stock", {"org_id": c, "id": low_item, "action": "receive", "version": 1,
    "request_key": "mcp-stock-low-in", "fields": {"quantity": "2", "date": "2026-11-10"}})
assert low_item in {x["id"] for x in call(r, "list_stock", {"org_id": c, "low": True})}
assert "lifecycle conflict" in call_error(w, "write_stock", {"org_id": c, "id": low_item,
    "action": "archive", "version": 2, "request_key": "mcp-stock-low-archive-nonzero"})
call(w, "write_stock", {"org_id": c, "id": low_item, "action": "consume", "version": 2,
    "request_key": "mcp-stock-low-out", "fields": {"quantity": "2", "date": "2026-11-11"}})
archived = call(w, "write_stock", {"org_id": c, "id": low_item, "action": "archive", "version": 3,
    "request_key": "mcp-stock-low-archive"})
assert archived["version"] == 4 and stock(w, c, low_item)["archived_at"] is not None
assert low_item not in {x["id"] for x in call(r, "list_stock", {"org_id": c})}
assert low_item in {x["id"] for x in call(r, "list_stock", {"org_id": c, "archived": True})}
restored = call(w, "write_stock", {"org_id": c, "id": low_item, "action": "restore", "version": 4,
    "request_key": "mcp-stock-low-restore"})
assert restored["version"] == 5 and stock(w, c, low_item)["archived_at"] is None

# Extraction origin, conflicts, install/uninstall and cross-organization component transfer.
ram = call(w, "write_stock", {"org_id": c, "action": "create", "version": 0,
    "request_key": "mcp-stock-ram-create", "fields": {"name": "MCP RAM module", "unit": "piece"}})["id"]
call(w, "write_stock", {"org_id": c, "id": ram, "action": "receive", "version": 1,
    "request_key": "mcp-stock-ram-in", "fields": {"quantity": "4", "date": "2026-11-15",
        "supplier": "RAM Supplier", "location_id": loc_c}})
ram_lot = call(r, "get_stock", {"org_id": c, "id": ram, "view": "lots"})[0]["id"]
extracted = call(w, "write_stock", {"org_id": c, "id": ram, "action": "extract", "version": 2,
    "request_key": "mcp-stock-extract-loose", "fields": {"quantity": "1", "date": "2026-11-16",
        "serial_number": "MCP-RAM-1", "manufacturer": "RAMCorp", "component_type": "memory_module",
        "notes": "Extracted loose"}})
assert extracted["version"] == 3 and extracted["asset_id"]
loose = extracted["asset_id"]
assert amount(stock(w, c, ram)["quantity"]) == 3
loose_detail = call(r, "get_asset", {"org_id": c, "id": loose})
assert loose_detail["kind"] == "component" and loose_detail["allocation"] == "warehouse"
assert loose_detail["serial_number"] == "MCP-RAM-1" and loose_detail["manufacturer"] == "RAMCorp"
assert loose_detail["component_type"] == "memory_module" and loose_detail["supplier"] == "RAM Supplier"
assert loose_detail["purchased_on"] == "2026-11-15" and loose_detail["parent_id"] is None
assert loose_detail["location_id"] == loc_c and loose_detail["location_name"] == "Stock room C"
loose_history = call(r, "list_asset_history", {"org_id": c, "id": loose})
assert loose_history[0]["action"] == "create" and loose_history[0]["actor_type"] == "user"
event = loose_history[0]["snapshot"]["event"]
assert event["stock_item_id"] == ram and event["stock_lot_id"] == ram_lot
assert event["stock_item_name"] == "MCP RAM module"
ram_history = call(r, "get_stock", {"org_id": c, "id": ram, "view": "history"})
assert ram_history[0]["action"] == "extract" and ram_history[0]["data"]["asset_id"] == loose
assert ram_history[0]["data"]["allocations"][0]["lot_id"] == ram_lot
duplicate = call_error(w, "write_stock", {"org_id": c, "id": ram, "action": "extract", "version": 3,
    "request_key": "mcp-stock-extract-duplicate", "fields": {"quantity": "1", "date": "2026-11-16",
        "serial_number": "MCP-RAM-1", "manufacturer": "RAMCorp", "component_type": "memory_module"}})
assert "duplicate serial number" in duplicate, duplicate
assert amount(stock(w, c, ram)["quantity"]) == 3 and stock(w, c, ram)["version"] == 3

host = call(w, "write_asset", {"org_id": c, "action": "create", "version": 0,
    "request_key": "mcp-stock-host-create", "fields": {"name": "MCP stock host", "kind": "server"}})["id"]
installed_from_stock = call(w, "write_stock", {"org_id": c, "id": ram, "action": "extract", "version": 3,
    "request_key": "mcp-stock-extract-host", "fields": {"quantity": "1", "date": "2026-11-17",
        "serial_number": "MCP-RAM-2", "manufacturer": "RAMCorp", "component_type": "memory_module",
        "host_id": host, "host_version": "1"}})
assert installed_from_stock["version"] == 4 and installed_from_stock["asset_id"]
attached = installed_from_stock["asset_id"]
assert call(r, "get_asset", {"org_id": c, "id": attached})["parent_id"] == host
assert call(r, "get_asset", {"org_id": c, "id": host})["version"] == 2
assert [x["id"] for x in call(r, "list_asset_components", {"org_id": c, "id": host})] == [attached]
stale_host = call_error(w, "write_stock", {"org_id": c, "id": ram, "action": "extract", "version": 4,
    "request_key": "mcp-stock-extract-stale", "fields": {"quantity": "1", "date": "2026-11-17",
        "serial_number": "MCP-RAM-3", "manufacturer": "RAMCorp", "component_type": "memory_module",
        "host_id": host, "host_version": "1"}})
assert "revision conflict" in stale_host and amount(stock(w, c, ram)["quantity"]) == 2

installed = call(w, "asset_lifecycle", {"org_id": c, "id": loose, "version": 1,
    "request_key": "mcp-stock-install-existing", "action": "move", "fields": {"target_id": host, "target_version": 2}})
assert installed["version"] == 2
loose_detail = call(r, "get_asset", {"org_id": c, "id": loose})
assert loose_detail["parent_id"] == host and loose_detail["allocation"] == "service"
host_detail = call(r, "get_asset", {"org_id": c, "id": host})
assert host_detail["version"] == 3 and host_detail["component_count"] == 2
assert {x["id"] for x in call(r, "list_asset_components", {"org_id": c, "id": host})} == {loose, attached}
assert call(r, "list_asset_history", {"org_id": c, "id": loose})[0]["snapshot"]["event"]["to_parent_id"] == host
assert call(r, "list_asset_history", {"org_id": c, "id": host})[0]["snapshot"]["event"]["component_id"] == loose
removed = call(w, "asset_lifecycle", {"org_id": c, "id": loose, "version": 2,
    "request_key": "mcp-stock-uninstall-existing", "action": "move", "fields": {"source_version": 3, "allocation": "warehouse"}})
assert removed["version"] == 3
loose_detail = call(r, "get_asset", {"org_id": c, "id": loose})
assert loose_detail["parent_id"] is None and loose_detail["allocation"] == "warehouse"
host_detail = call(r, "get_asset", {"org_id": c, "id": host})
assert host_detail["version"] == 4 and host_detail["component_count"] == 1
assert [x["id"] for x in call(r, "list_asset_components", {"org_id": c, "id": host})] == [attached]
removed_event = call(r, "list_asset_history", {"org_id": c, "id": loose})[0]["snapshot"]["event"]
assert removed_event["from_parent_id"] == host and removed_event["to_allocation"] == "warehouse"
assert call(r, "list_asset_history", {"org_id": c, "id": host})[0]["snapshot"]["event"]["component_id"] == loose

transferred = call(w, "asset_lifecycle", {"org_id": c, "id": loose, "version": 3,
    "request_key": "mcp-stock-component-transfer", "action": "transfer", "fields": {"target_org_id": d, "children": []}})
assert transferred["target_org_id"] == d and transferred["version"] == 5
assert call(w, "asset_lifecycle", {"org_id": c, "id": loose, "version": 3,
    "request_key": "mcp-stock-component-transfer", "action": "transfer", "fields": {"target_org_id": d, "children": []}}) == transferred
call(r, "get_asset", {"org_id": c, "id": loose}, True)
moved_component = call(dr, "get_asset", {"org_id": d, "id": loose})
assert moved_component["org_id"] == d and moved_component["parent_id"] is None and moved_component["allocation"] == "warehouse"
assert moved_component["version"] == 5
assert [x["action"] for x in call(dr, "list_asset_history", {"org_id": d, "id": loose})] == ["transfer_in"]
w_history = [x["action"] for x in call(w, "list_asset_history", {"org_id": d, "id": loose})]
assert w_history[:2] == ["transfer_in", "transfer_out"] and "component_move" in w_history and "create" in w_history, w_history

host_transfer = {"org_id": c, "id": host, "version": 4, "request_key": "mcp-stock-host-transfer",
    "action": "transfer", "fields": {"target_org_id": d, "children": [{"id": attached, "version": 1}]}}
transferred_host = call(w, "asset_lifecycle", host_transfer)
assert transferred_host["target_org_id"] == d and transferred_host["version"] == 6
assert call(w, "asset_lifecycle", host_transfer) == transferred_host
call(r, "get_asset", {"org_id": c, "id": host}, True)
assert call(dr, "get_asset", {"org_id": d, "id": host})["component_count"] == 1
assert [x["id"] for x in call(dr, "list_asset_components", {"org_id": d, "id": host})] == [attached]
assert call(dr, "get_asset", {"org_id": d, "id": attached})["parent_id"] == host
assert [x["action"] for x in call(dr, "list_asset_history", {"org_id": d, "id": host})] == ["transfer_in"]
w_host_history = [x["action"] for x in call(w, "list_asset_history", {"org_id": d, "id": host})]
assert w_host_history[:2] == ["transfer_in", "transfer_out"] and "component_added" in w_host_history and "component_removed" in w_host_history, w_host_history

# Assembly disassembly and sale: child decisions, atomic validation and single total price.
disk_item = call(w, "write_stock", {"org_id": c, "action": "create", "version": 0,
    "request_key": "mcp-stock-disk-create", "fields": {"name": "MCP sale disk", "unit": "piece"}})["id"]
call(w, "write_stock", {"org_id": c, "id": disk_item, "action": "receive", "version": 1,
    "request_key": "mcp-stock-disk-in", "fields": {"quantity": "2", "date": "2026-11-18",
        "supplier": "Disk Supplier", "location_id": loc_c}})
sale_host = call(w, "write_asset", {"org_id": c, "action": "create", "version": 0,
    "request_key": "mcp-stock-sale-host", "fields": {"name": "MCP assembly host", "kind": "server"}})["id"]
disk1 = call(w, "write_stock", {"org_id": c, "id": disk_item, "action": "extract", "version": 2,
    "request_key": "mcp-stock-disk-one", "fields": {"quantity": "1", "date": "2026-11-18",
        "serial_number": "MCP-DISK-1", "manufacturer": "DiskCorp", "component_type": "disk",
        "host_id": sale_host, "host_version": "1"}})["asset_id"]
disk2 = call(w, "write_stock", {"org_id": c, "id": disk_item, "action": "extract", "version": 3,
    "request_key": "mcp-stock-disk-two", "fields": {"quantity": "1", "date": "2026-11-18",
        "serial_number": "MCP-DISK-2", "manufacturer": "DiskCorp", "component_type": "disk",
        "host_id": sale_host, "host_version": "2"}})["asset_id"]
assert amount(stock(w, c, disk_item)["quantity"]) == 0
sale_host_detail = call(r, "get_asset", {"org_id": c, "id": sale_host})
assert sale_host_detail["version"] == 3 and sale_host_detail["component_count"] == 2
assert {x["id"] for x in call(r, "list_asset_components", {"org_id": c, "id": sale_host})} == {disk1, disk2}

dispose_fields = {"disposition": "sold", "date": "2026-12-20", "recipient": "MCP Assembly Buyer",
    "price": "1250.50", "currency": "usd", "sanitization": "recorded", "notes": "sold assembly"}
incomplete = call_error(w, "asset_lifecycle", {"org_id": c, "id": sale_host, "version": 3,
    "request_key": "mcp-stock-dispose-incomplete", "action": "dispose",
    "fields": {**dispose_fields, "children": [{"id": disk1, "version": 1, "decision": "include"}]}})
assert "assembly changed or incomplete" in incomplete, incomplete
assert call(r, "get_asset", {"org_id": c, "id": sale_host})["version"] == 3
no_currency = call_error(w, "asset_lifecycle", {"org_id": c, "id": sale_host, "version": 3,
    "request_key": "mcp-stock-dispose-no-currency", "action": "dispose",
    "fields": {**dispose_fields, "currency": "", "children": [
        {"id": disk1, "version": 1, "decision": "include"},
        {"id": disk2, "version": 1, "decision": "warehouse"}]}})
assert "invalid arguments" in no_currency, no_currency
assert call(r, "get_asset", {"org_id": c, "id": sale_host})["version"] == 3

disposal = {"org_id": c, "id": sale_host, "version": 3, "request_key": "mcp-stock-dispose-sale",
    "action": "dispose", "fields": {**dispose_fields, "children": [
        {"id": disk1, "version": 1, "decision": "include"},
        {"id": disk2, "version": 1, "decision": "warehouse"}]}}
disposed = call(w, "asset_lifecycle", disposal)
assert disposed["version"] == 4
sale_host_detail = call(r, "get_asset", {"org_id": c, "id": sale_host})
assert sale_host_detail["disposition"] == "sold" and sale_host_detail["disposition_on"] == "2026-12-20"
assert sale_host_detail["archived_at"] is None and sale_host_detail["component_count"] == 0
sale_history = call(r, "list_asset_history", {"org_id": c, "id": sale_host})
sale_event = sale_history[0]["snapshot"]["event"]
assert sale_history[0]["action"] == "dispose" and sale_event["price"] == "1250.50"
assert sale_event["currency"] == "USD" and sale_event["recipient"] == "MCP Assembly Buyer"
assert {x["id"]: x["decision"] for x in sale_event["children"]} == {disk1: "include", disk2: "warehouse"}
disk1_detail = call(r, "get_asset", {"org_id": c, "id": disk1})
assert disk1_detail["disposition"] == "sold" and disk1_detail["disposition_on"] == "2026-12-20"
assert disk1_detail["parent_id"] is None and disk1_detail["allocation"] == "service" and disk1_detail["version"] == 2
disk1_event = call(r, "list_asset_history", {"org_id": c, "id": disk1})[0]["snapshot"]["event"]
assert disk1_event["included_in_id"] == sale_host and disk1_event["decision"] == "include"
assert all(key not in disk1_event for key in ("price", "currency", "sanitization"))
disk2_detail = call(r, "get_asset", {"org_id": c, "id": disk2})
assert disk2_detail["parent_id"] is None and disk2_detail["allocation"] == "warehouse"
assert disk2_detail["disposition"] == "retained" and disk2_detail["version"] == 2
disk2_event = call(r, "list_asset_history", {"org_id": c, "id": disk2})[0]["snapshot"]["event"]
assert disk2_event["from_parent_id"] == sale_host and disk2_event["to_allocation"] == "warehouse"

# Live role checks: viewer can read but cannot mutate; editor can; removed membership is denied.
username = "mcp-stock-member-317"
password = "synthetic-stock-mcp-password"
api("/accounts", body={"username": username, "display_name": "MCP stock member",
    "password": password, "request_key": "mcp-stock-member-account"})
member_client = opener()
request("/api/v1/auth/login", 200, {"username": username, "password": password}, source=member_client)
member_entry = api("/integrations/tokens", body={"scope_mode": "all", "org_ids": [], "outside": False,
    "label": "stock member", "can_write": True, "days": 1}, source=member_client)
member_token = member_entry["token"]
init(member_token)
api("/organizations/" + c + "/members", body={"username": username, "role": "viewer", "expected": "none"})
assert item in {x["id"] for x in call(member_token, "list_stock", {"org_id": c})}
call(member_token, "list_stock", {"org_id": d}, True)
viewer_error = call_error(member_token, "write_stock", {"org_id": c, "id": item, "action": "consume",
    "version": 9, "request_key": "mcp-stock-viewer-write", "fields": {"quantity": "1", "date": "2026-11-23"}})
assert "access denied" in viewer_error, viewer_error
role_component = call(w, "write_asset", {"org_id": c, "action": "create", "version": 0,
    "request_key": "mcp-stock-role-component", "fields": {"name": "MCP ACL component", "kind": "component",
        "component_type": "disk", "allocation": "warehouse"}})["id"]
role_dispose = {"org_id": c, "id": role_component, "version": 1, "request_key": "mcp-stock-viewer-dispose",
    "action": "dispose", "fields": {"disposition": "sold", "date": "2026-12-20", "recipient": "MCP Buyer"}}
assert "access denied" in call_error(member_token, "asset_lifecycle", role_dispose), "viewer lifecycle write allowed"
assert call(r, "get_asset", {"org_id": c, "id": role_component})["version"] == 1
api("/organizations/" + c + "/members", body={"username": username, "role": "editor", "expected": "viewer"})
editor_item = call(member_token, "write_stock", {"org_id": c, "action": "create", "version": 0,
    "request_key": "mcp-stock-editor-create", "fields": {"name": "MCP editor stock", "unit": "piece"}})["id"]
assert call(member_token, "write_stock", {"org_id": c, "id": editor_item, "action": "receive", "version": 1,
    "request_key": "mcp-stock-editor-in", "fields": {"quantity": "1", "date": "2026-11-23"}})["version"] == 2
assert amount(stock(member_token, c, editor_item)["quantity"]) == 1
assert call(member_token, "asset_lifecycle", {**role_dispose, "request_key": "mcp-stock-editor-dispose"})["version"] == 2
assert call(r, "get_asset", {"org_id": c, "id": role_component})["disposition"] == "sold"
api("/organizations/" + c + "/members", body={"username": username, "role": "none", "expected": "editor"})
call(member_token, "list_stock", {"org_id": c}, True)
call(member_token, "get_stock", {"org_id": c, "id": item}, True)
call(member_token, "write_stock", {"org_id": c, "id": editor_item, "action": "consume", "version": 2,
    "request_key": "mcp-stock-removed-write", "fields": {"quantity": "1", "date": "2026-11-23"}}, True)
revoke(member_entry, source=member_client)

for entry in (w_entry, r_entry, cw_entry, d_entry):
    revoke(entry)
rpc(r, "tools/list", status=401)
for o in (c, d):
    api("/organizations/" + o + "/change", body={"action": "archive"})
    impact = api("/runbooks/purge-impact?id=" + o)
    api("/organizations/" + o + "/purge", body={"mode": "delete", "confirmation": o, "snapshot": impact["snapshot"]})
print("PASS: MCP stock search/balances, receive/consume/return/adjust/dispose, cross-org moves, archive/restore, component extraction origin/conflicts, install/uninstall, transfers, disassembly/sale, ACL and scope checks")
