"""Runbooks MCP parity: lifecycle, templates, attachments, revisions, scopes and ACL."""
import base64, json, os, http.cookiejar, urllib.request, urllib.error

base = os.environ["MIRV_TEST_BASE"]
origin = os.environ["MIRV_PUBLIC_ORIGIN"]
password = os.environ["MIRV_TEST_ADMIN_PASSWORD"]


def client():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


root, editor, viewer = client(), client(), client()


def request(c, path, expected, payload=None, opener=None, headers=None):
    h = dict(headers or {})
    data = None
    if payload is not None:
        data = json.dumps(payload).encode()
        h.setdefault("Content-Type", "application/json")
        h.setdefault("Origin", origin)
        h.setdefault("X-MIRV-CSRF", "1")
    try:
        resp = (opener or c).open(urllib.request.Request(base + path, data=data, headers=h), timeout=20)
    except urllib.error.HTTPError as e:
        resp = e
    with resp:
        body = resp.read()
        assert resp.status == expected, (path, resp.status, body[:300])
        return json.loads(body) if body else None


for c, username in ((root, "rootadmin"), (editor, "acl-editor"), (viewer, "acl-viewer")):
    request(c, "/api/v1/auth/login", 200, {"username": username, "password": password})


def make_org(name, key):
    return request(root, "/api/v1/organizations", 200, {"name": name, "request_key": key})["id"]


a = make_org("MCP runbooks A", "mcp-runbooks-a")
b = make_org("MCP runbooks B", "mcp-runbooks-b")
viewer_id = request(viewer, "/api/v1/auth/me", 200)["id"]
request(root, f"/api/v1/organizations/{a}/members", 200,
        {"username": "acl-editor", "role": "editor", "expected": "none"})
request(root, f"/api/v1/organizations/{a}/members", 200,
        {"username": "acl-viewer", "role": "viewer", "expected": "none"})


def token(c, body):
    return request(c, "/api/v1/integrations/tokens", 200, body)


ro_token = token(root, {"org_id": a, "label": "runbooks ro", "can_write": False, "days": 1})
rw_token = token(root, {"org_id": a, "label": "runbooks rw", "can_write": True, "days": 1})
broad_token = token(root, {"scope_mode": "include", "org_ids": [a, b], "outside": True,
                           "label": "runbooks broad", "can_write": True, "days": 1})
ed_token = token(editor, {"scope_mode": "include", "org_ids": [a], "outside": False,
                          "label": "runbooks editor", "can_write": True, "days": 1})
vw_token = token(viewer, {"scope_mode": "include", "org_ids": [a], "outside": False,
                          "label": "runbooks viewer", "can_write": True, "days": 1})
vout_token = token(viewer, {"scope_mode": "none", "org_ids": [], "outside": True,
                            "label": "runbooks viewer outside", "can_write": True, "days": 1})
ro, rw, broad = ro_token["token"], rw_token["token"], broad_token["token"]
ed, vw, vout = ed_token["token"], vw_token["token"], vout_token["token"]
plain = urllib.request.build_opener()


def rpc(credential, method, params=None, status=200, ident=1):
    payload = {"jsonrpc": "2.0", "method": method}
    if ident is not None:
        payload["id"] = ident
    if params is not None:
        payload["params"] = params
    headers = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}
    if credential:
        headers["Authorization"] = "Bearer " + credential
    return request(None, "/mcp", status, payload, opener=plain, headers=headers)


def init(credential):
    out = rpc(credential, "initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                          "clientInfo": {"name": "MIRV runbooks smoke", "version": "1"}})
    assert out["result"]["serverInfo"]["name"] == "M.I.R.V. Runbooks"
    rpc(credential, "notifications/initialized", status=202, ident=None)


for credential in (ro, rw, broad, ed, vw, vout):
    init(credential)


def call(credential, name, args, error=False):
    out = rpc(credential, "tools/call", {"name": name, "arguments": args})
    if error:
        assert "error" in out or out.get("result", {}).get("isError"), (name, out)
        return json.dumps(out)
    assert not out["result"].get("isError"), (name, out)
    return json.loads(out["result"]["content"][0]["text"])


def tool_names(credential):
    return {x["name"] for x in rpc(credential, "tools/list")["result"]["tools"]}


read_names, write_names = tool_names(ro), tool_names(rw)
assert len(read_names) == 31 and len(write_names) == 62
assert "add_attachment" in write_names and "add_attachment" not in read_names
assert "delete_attachment" in write_names and "delete_attachment" not in read_names
assert {"rename_collection", "move_collection", "move_document", "write_template",
        "list_attachments", "get_attachment", "list_templates", "delete_attachment"} <= write_names | read_names

# Collection lifecycle, document rename through update_document, archive/restore and revisions.
ca = call(rw, "create_collection", {"org_id": a, "title": "Runbooks MCP A", "request_key": "mcr-col-a"})["id"]
assert call(rw, "create_collection", {"org_id": a, "title": "Runbooks MCP A", "request_key": "mcr-col-a"})["id"] == ca
col = next(x for x in call(ro, "list_collections", {"org_id": a}) if x["id"] == ca)
assert col["lifecycle_version"] == 1
doc = call(rw, "create_document", {"collection_id": ca, "title": "First", "body": "first body",
                                   "request_key": "mcr-doc-1"})["id"]
upd = call(rw, "update_document", {"id": doc, "title": "Renamed document", "body": "second body",
                                   "revision": 1, "request_key": "mcr-doc-upd"})
assert upd["revision"] == 2
assert call(ro, "get_document", {"id": doc})["title"] == "Renamed document"
assert len(call(ro, "list_revisions", {"id": doc})) == 2
assert call(ro, "get_revision", {"id": doc, "offset": 1})["body"] == "first body"
renamed = call(rw, "rename_collection", {"id": ca, "name": "Runbooks MCP A renamed", "version": 1,
                                         "request_key": "mcr-col-rename"})
assert renamed["lifecycle_version"] == 2
assert call(rw, "rename_collection", {"id": ca, "name": "Runbooks MCP A renamed", "version": 1,
                                      "request_key": "mcr-col-rename"}) == renamed
stale = call(rw, "rename_collection", {"id": ca, "name": "Stale", "version": 1,
                                       "request_key": "mcr-col-stale"}, True)
assert "revision conflict" in stale, stale
call(rw, "archive_collection", {"id": ca, "version": 2, "request_key": "mcr-col-archive"})
assert ca not in [x["id"] for x in call(ro, "list_collections", {"org_id": a})]
assert ca in [x["id"] for x in call(ro, "list_collections", {"org_id": a, "archived": True})]
assert call(ro, "get_document", {"id": doc})["collection_archived_at"] is not None
assert doc not in [x["id"] for x in call(ro, "search_documents", {"collection_id": ca})]
assert doc in [x["id"] for x in call(ro, "search_documents", {"collection_id": ca, "archived": True})]
err = call(rw, "update_document", {"id": doc, "title": "No", "body": "No", "revision": 2,
                                   "request_key": "mcr-arch-edit"}, True)
assert "lifecycle conflict" in err, err
err = call(rw, "create_document", {"collection_id": ca, "title": "No", "body": "No",
                                   "request_key": "mcr-arch-create"}, True)
assert "lifecycle conflict" in err, err
call(rw, "restore_collection", {"id": ca, "version": 3, "request_key": "mcr-col-restore"})
assert call(ro, "get_document", {"id": doc})["collection_archived_at"] is None
archived_doc = call(rw, "archive_document", {"id": doc, "version": 2, "request_key": "mcr-doc-archive"})
assert archived_doc["revision"] == 3
assert call(ro, "get_document", {"id": doc})["archived_at"] is not None
assert doc not in [x["id"] for x in call(ro, "search_documents", {"collection_id": ca})]
assert doc in [x["id"] for x in call(ro, "search_documents", {"collection_id": ca, "archived": True})]
assert [r["revision"] for r in call(ro, "list_revisions", {"id": doc})][:3] == [3, 2, 1]
assert "lifecycle conflict" in call(rw, "update_document", {"id": doc, "title": "No", "body": "No",
                                                             "revision": 3, "request_key": "mcr-doc-arch-edit"}, True)
restored = call(rw, "restore_document", {"id": doc, "version": 3, "request_key": "mcr-doc-restore"})
assert restored["revision"] == 4 and call(ro, "get_document", {"id": doc})["archived_at"] is None

# Attachments: list, base64 read/add, idempotency, conflicts, archived state and write denial.
png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a0u8AAAAASUVORK5CYII=")
att_args = {"document_id": doc, "filename": "schema.png", "mime": "image/png",
            "content_base64": base64.b64encode(png).decode(), "request_key": "mcr-att-1"}
att = call(ed, "add_attachment", att_args)
assert att["filename"] == "schema.png" and att["mime"] == "image/png" and att["size"] == len(png)
assert call(ed, "add_attachment", att_args) == att
assert "conflict" in call(ed, "add_attachment", {**att_args, "content_base64": base64.b64encode(b"changed").decode()}, True)
listed = call(ro, "list_attachments", {"document_id": doc})
assert len(listed) == 1 and listed[0]["id"] == att["id"]
got = call(ro, "get_attachment", {"id": att["id"]})
assert got["filename"] == "schema.png" and got["mime"] == "image/png" and got["size"] == len(png)
assert got["content_base64"] == base64.b64encode(png).decode()
assert base64.b64decode(got["content_base64"]) == png
call(vw, "add_attachment", {**att_args, "request_key": "mcr-att-viewer"}, True)
call(ro, "add_attachment", {**att_args, "request_key": "mcr-att-readonly"}, True)
call(rw, "archive_document", {"id": doc, "version": 4, "request_key": "mcr-doc-archive-att"})
err = call(ed, "add_attachment", {**att_args, "request_key": "mcr-att-archived"}, True)
assert "lifecycle conflict" in err, err
assert call(ro, "list_attachments", {"document_id": doc})[0]["id"] == att["id"]
assert call(ro, "get_attachment", {"id": att["id"]})["content_base64"] == base64.b64encode(png).decode()
call(rw, "restore_document", {"id": doc, "version": 5, "request_key": "mcr-doc-restore-att"})
# Deletion is physical, follows ACL/scope and never rewrites current or historical links.
linked_body = "See [schema](/api/v1/runbooks/attachment/" + att["id"] + ")"
linked = call(ed, "update_document", {"id": doc, "title": "Renamed document", "body": linked_body,
                                      "revision": 6, "request_key": "mcr-doc-link-att"})
assert linked["revision"] == 7
call(vw, "delete_attachment", {"document_id": doc, "id": att["id"],
                               "request_key": "mcr-att-delete-viewer"}, True)
call(ro, "delete_attachment", {"document_id": doc, "id": att["id"],
                               "request_key": "mcr-att-delete-ro"}, True)
other_doc = call(rw, "create_document", {"collection_id": ca, "title": "Other document",
                                         "body": "other", "request_key": "mcr-doc-other"})["id"]
err = call(ed, "delete_attachment", {"document_id": other_doc, "id": att["id"],
                                     "request_key": "mcr-att-delete-other"}, True)
assert "access denied" in err or "not found" in err, err
assert call(ro, "list_attachments", {"document_id": doc})[0]["id"] == att["id"]
deleted = call(ed, "delete_attachment", {"document_id": doc, "id": att["id"],
                                         "request_key": "mcr-att-delete"})
assert deleted == {"document_id": doc, "deleted": 1, "ids": [att["id"]]}
assert call(ro, "list_attachments", {"document_id": doc}) == []
call(ro, "get_attachment", {"id": att["id"]}, True)
unchanged = call(ro, "get_document", {"id": doc})
assert unchanged["body"] == linked_body and unchanged["revision"] == 7
assert call(ro, "get_revision", {"id": doc, "offset": 7})["body"] == linked_body
assert call(ed, "delete_attachment", {"document_id": doc, "id": att["id"],
                                      "request_key": "mcr-att-delete"}) == deleted
att2 = call(ed, "add_attachment", {"document_id": doc, "filename": "second.bin",
                                   "content_base64": base64.b64encode(b"second").decode(),
                                   "request_key": "mcr-att-2"})
assert "conflict" in call(ed, "delete_attachment", {"document_id": doc, "id": att2["id"],
                                                    "request_key": "mcr-att-delete"}, True)
assert call(ro, "list_attachments", {"document_id": doc})[0]["id"] == att2["id"]
call(rw, "archive_document", {"id": doc, "version": 7, "request_key": "mcr-doc-archive-delete"})
assert "lifecycle conflict" in call(ed, "delete_attachment", {"document_id": doc, "id": att2["id"],
                                                               "request_key": "mcr-att-delete-archived"}, True)
assert call(ro, "list_attachments", {"document_id": doc})[0]["id"] == att2["id"]
call(rw, "restore_document", {"id": doc, "version": 8, "request_key": "mcr-doc-restore-delete"})
assert call(ed, "delete_attachment", {"document_id": doc, "id": att2["id"],
                                      "request_key": "mcr-att-delete-2"})["deleted"] == 1
assert call(ro, "list_attachments", {"document_id": doc}) == []

# Templates: mark/unmark, listing, same-collection instantiate, versioning and eligibility.
tpl = call(rw, "create_document", {"collection_id": ca, "title": "Reusable template",
                                   "body": "# Template\n", "request_key": "mcr-tpl-doc"})["id"]
assert call(ro, "list_templates", {"collection_id": ca}) == []
assert call(vw, "list_templates", {"collection_id": ca}) == []
marked = call(rw, "write_template", {"id": tpl, "action": "mark", "version": 1,
                                     "request_key": "mcr-tpl-mark"})
assert marked["revision"] == 2
assert call(ed, "list_templates", {"collection_id": ca}) == [{"id": tpl, "collection_id": ca,
                                                               "title": "Reusable template", "revision": 2}]
call(ed, "write_template", {"id": tpl, "action": "mark", "version": 2,
                            "request_key": "mcr-tpl-editor-mark"}, True)
clone = call(ed, "write_template", {"id": tpl, "action": "instantiate", "title": "From template",
                                    "version": 2, "request_key": "mcr-tpl-inst"})
assert clone["id"] != tpl and clone["collection_id"] == ca and clone["revision"] == 1
cloned = call(ro, "get_document", {"id": clone["id"]})
assert cloned["body"] == "# Template\n" and cloned["revision"] == 1 and not cloned["is_template"]
assert len(call(ro, "list_revisions", {"id": clone["id"]})) == 1
assert call(ed, "write_template", {"id": tpl, "action": "instantiate", "title": "From template",
                                   "version": 2, "request_key": "mcr-tpl-inst"}) == clone
assert "revision conflict" in call(ed, "write_template", {"id": tpl, "action": "instantiate",
                                                           "title": "Stale", "version": 1,
                                                           "request_key": "mcr-tpl-stale"}, True)
unmarked = call(rw, "write_template", {"id": tpl, "action": "unmark", "version": 2,
                                       "request_key": "mcr-tpl-unmark"})
assert unmarked["revision"] == 3 and call(ro, "list_templates", {"collection_id": ca}) == []
bad_template = call(rw, "create_document", {"collection_id": ca, "title": "Attachment template",
                                            "body": "no attachments allowed",
                                            "request_key": "mcr-tpl-att-doc"})["id"]
bad_att = call(rw, "add_attachment", {"document_id": bad_template, "filename": "bad.txt",
                                      "content_base64": base64.b64encode(b"x").decode(),
                                      "request_key": "mcr-tpl-att"})
err = call(rw, "write_template", {"id": bad_template, "action": "mark", "version": 1,
                                  "request_key": "mcr-tpl-att-mark"}, True)
assert "template unavailable" in err, err
assert call(rw, "delete_attachment", {"document_id": bad_template, "id": bad_att["id"],
                                      "request_key": "mcr-tpl-att-delete"})["deleted"] == 1
marked_after = call(rw, "write_template", {"id": bad_template, "action": "mark", "version": 1,
                                           "request_key": "mcr-tpl-att-mark-after"})
assert marked_after["revision"] == 2
call(rw, "write_template", {"id": bad_template, "action": "unmark", "version": 2,
                            "request_key": "mcr-tpl-att-unmark-after"})

# Document ACL restriction keeps the document and attachments hidden from an editor.
restricted_doc = call(rw, "create_document", {"collection_id": ca, "title": "Restricted doc",
                                              "body": "restricted body",
                                              "request_key": "mcr-doc-restricted"})["id"]
restricted_att = call(rw, "add_attachment", {"document_id": restricted_doc, "filename": "secret.txt",
                                             "content_base64": base64.b64encode(b"secret").decode(),
                                             "request_key": "mcr-att-restricted"})["id"]
acl = request(root, "/api/v1/runbooks/acl?kind=document&id=" + restricted_doc, 200)
request(root, "/api/v1/runbooks/acl", 200, {"kind": "document", "id": restricted_doc,
                                            "restricted": True, "users": [], "editors": [],
                                            "version": acl["version"]})
assert call(ro, "get_document", {"id": restricted_doc})["body"] == "restricted body"
for name, args in (("get_document", {"id": restricted_doc}),
                   ("list_revisions", {"id": restricted_doc}),
                   ("list_attachments", {"document_id": restricted_doc}),
                   ("get_attachment", {"id": restricted_att}),
                   ("delete_attachment", {"document_id": restricted_doc, "id": restricted_att,
                                          "request_key": "mcr-restricted-delete-denied"})):
    call(ed, name, args, True)
    call(vw, name, args, True)
assert call(ro, "get_attachment", {"id": restricted_att})["filename"] == "secret.txt"

# Document and collection moves, cross-organization scope, version/confirmation checks.
ca2 = call(rw, "create_collection", {"org_id": a, "title": "Runbooks MCP A2",
                                     "request_key": "mcr-col-a2"})["id"]
rev = call(ro, "get_document", {"id": doc})["revision"]
moved = call(ed, "move_document", {"id": doc, "destination": ca2, "version": rev, "confirmed": True,
                                   "request_key": "mcr-doc-move-same"})
assert moved["collection_id"] == ca2 and moved["revision"] == rev + 1
rev = call(ro, "get_document", {"id": doc})["revision"]
assert "invalid arguments" in call(ed, "move_document", {"id": doc, "destination": ca, "version": rev,
                                                          "confirmed": False,
                                                          "request_key": "mcr-doc-move-noconf"}, True)
cb = call(broad, "create_collection", {"org_id": b, "title": "Runbooks MCP B",
                                       "request_key": "mcr-col-b"})["id"]
rev = call(ro, "get_document", {"id": doc})["revision"]
assert "access denied" in call(rw, "move_document", {"id": doc, "destination": cb, "version": rev,
                                                      "confirmed": True,
                                                      "request_key": "mcr-doc-move-b-denied"}, True)
moved = call(broad, "move_document", {"id": doc, "destination": cb, "version": rev, "confirmed": True,
                                      "request_key": "mcr-doc-move-b"})
assert moved["collection_id"] == cb
call(ro, "get_document", {"id": doc}, True)
assert call(broad, "get_document", {"id": doc})["org_id"] == b
rev = call(broad, "get_document", {"id": doc})["revision"]
call(broad, "move_document", {"id": doc, "destination": ca2, "version": rev, "confirmed": True,
                              "request_key": "mcr-doc-move-back"})
assert call(ro, "get_document", {"id": doc})["collection_id"] == ca2
col = next(x for x in call(ro, "list_collections", {"org_id": a}) if x["id"] == ca2)
moved_col = call(broad, "move_collection", {"id": ca2, "destination": b,
                                            "version": col["lifecycle_version"], "confirmed": True,
                                            "request_key": "mcr-col-move-b"})
assert moved_col["scope_type"] == "organization" and moved_col["org_id"] == b
call(ro, "get_document", {"id": doc}, True)
moved_col = call(broad, "move_collection", {"id": ca2, "destination": a,
                                            "version": moved_col["lifecycle_version"],
                                            "confirmed": True, "request_key": "mcr-col-move-a"})
assert moved_col["org_id"] == a and call(ro, "get_document", {"id": doc})["org_id"] == a
assert "access denied" in call(rw, "move_collection", {"id": ca2, "destination": b,
                                                        "version": moved_col["lifecycle_version"],
                                                        "confirmed": True,
                                                        "request_key": "mcr-col-move-denied"}, True)
col = next(x for x in call(ro, "list_collections", {"org_id": a}) if x["id"] == ca2)
assert "access denied" in call(ed, "rename_collection", {"id": ca2, "name": "Editor rename",
                                                          "version": col["lifecycle_version"],
                                                          "request_key": "mcr-col-ed-rename"}, True)
call(ed, "archive_collection", {"id": ca2, "version": col["lifecycle_version"],
                                "request_key": "mcr-col-ed-archive"}, True)
assert "invalid arguments" in call(broad, "move_collection", {"id": ca2, "destination": "shared",
                                                               "version": col["lifecycle_version"],
                                                               "confirmed": False,
                                                               "request_key": "mcr-col-move-noconf"}, True)

# Shared and restricted standalone scopes and explicit scope transitions.
assert "access denied" in call(rw, "move_collection", {"id": ca2, "destination": "shared",
                                                        "version": col["lifecycle_version"],
                                                        "confirmed": True,
                                                        "request_key": "mcr-scope-denied"}, True)
scope_move = call(broad, "move_collection", {"id": ca2, "destination": "shared",
                                             "version": col["lifecycle_version"], "confirmed": True,
                                             "request_key": "mcr-scope-shared"})
assert scope_move["scope_type"] == "shared" and scope_move["org_id"] is None
assert ca2 in [x["id"] for x in call(broad, "list_collections", {"outside": True})]
assert ca2 not in [x["id"] for x in call(ro, "list_collections", {})]
assert ca2 in [x["id"] for x in call(vout, "list_collections", {"outside": True})]
assert call(vout, "get_document", {"id": doc})["body"] == linked_body
call(vout, "archive_collection", {"id": ca2, "version": scope_move["lifecycle_version"],
                                  "request_key": "mcr-shared-viewer-archive"}, True)
scope_move = call(broad, "move_collection", {"id": ca2, "destination": "restricted",
                                             "version": scope_move["lifecycle_version"],
                                             "confirmed": True, "request_key": "mcr-scope-restricted"})
assert scope_move["scope_type"] == "restricted" and scope_move["org_id"] is None
call(vout, "get_document", {"id": doc}, True)
acl = request(root, "/api/v1/runbooks/acl?kind=collection&id=" + ca2, 200)
updated = request(root, "/api/v1/runbooks/acl", 200, {"kind": "collection", "id": ca2,
                                                      "restricted": True, "users": [viewer_id],
                                                      "editors": [], "version": acl["version"]})
assert call(vout, "get_document", {"id": doc})["body"] == linked_body
request(root, "/api/v1/runbooks/acl", 200, {"kind": "collection", "id": ca2, "restricted": True,
                                            "users": [], "editors": [], "version": updated["version"]})
call(vout, "get_document", {"id": doc}, True)
scope_move = call(broad, "move_collection", {"id": ca2, "destination": a,
                                             "version": scope_move["lifecycle_version"],
                                             "confirmed": True, "request_key": "mcr-scope-org"})
assert scope_move["scope_type"] == "organization" and scope_move["org_id"] == a
assert call(ro, "get_document", {"id": doc})["org_id"] == a

# New standalone collections keep shared/restricted visibility and template/attachment rules.
shared = call(broad, "create_collection", {"scope_type": "shared", "title": "MCP shared collection",
                                           "request_key": "mcr-shared-col"})["id"]
assert call(broad, "create_collection", {"scope_type": "shared", "title": "MCP shared collection",
                                         "request_key": "mcr-shared-col"})["id"] == shared
assert shared in [x["id"] for x in call(vout, "list_collections", {"outside": True})]
assert shared not in [x["id"] for x in call(ro, "list_collections", {})]
sdoc = call(broad, "create_document", {"collection_id": shared, "title": "Shared doc",
                                       "body": "shared body", "request_key": "mcr-shared-doc"})["id"]
assert call(vout, "get_document", {"id": sdoc})["body"] == "shared body"
call(vout, "write_template", {"id": sdoc, "action": "mark", "version": 1,
                              "request_key": "mcr-shared-mark-denied"}, True)
call(broad, "write_template", {"id": sdoc, "action": "mark", "version": 1,
                               "request_key": "mcr-shared-mark"})
assert call(broad, "list_templates", {"collection_id": shared})[0]["id"] == sdoc
assert call(vout, "list_templates", {"collection_id": shared}) == []
call(vout, "write_template", {"id": sdoc, "action": "instantiate", "title": "Denied",
                              "version": 2, "request_key": "mcr-shared-inst-denied"}, True)
inst = call(broad, "write_template", {"id": sdoc, "action": "instantiate", "title": "Shared clone",
                                      "version": 2, "request_key": "mcr-shared-inst"})
assert call(broad, "get_document", {"id": inst["id"]})["body"] == "shared body"
satt = call(broad, "add_attachment", {"document_id": sdoc, "filename": "shared.txt",
                                      "content_base64": base64.b64encode(b"shared").decode(),
                                      "request_key": "mcr-shared-att"})
assert base64.b64decode(call(vout, "get_attachment", {"id": satt["id"]})["content_base64"]) == b"shared"
call(vout, "delete_attachment", {"document_id": sdoc, "id": satt["id"],
                                 "request_key": "mcr-shared-att-delete-denied"}, True)
assert call(broad, "delete_attachment", {"document_id": sdoc, "id": satt["id"],
                                         "request_key": "mcr-shared-att-delete"})["deleted"] == 1
assert call(broad, "list_attachments", {"document_id": sdoc}) == []
call(vout, "get_attachment", {"id": satt["id"]}, True)
restricted = call(broad, "create_collection", {"scope_type": "restricted",
                                               "title": "MCP restricted collection",
                                               "request_key": "mcr-restricted-col"})["id"]
rdoc = call(broad, "create_document", {"collection_id": restricted, "title": "Restricted standalone",
                                       "body": "private", "request_key": "mcr-restricted-doc"})["id"]
call(vout, "get_document", {"id": rdoc}, True)
assert restricted in [x["id"] for x in call(broad, "list_collections", {"outside": True})]
for cid, key in ((shared, "mcr-shared-to-org"), (restricted, "mcr-restricted-to-org")):
    col = next(x for x in call(broad, "list_collections", {"outside": True}) if x["id"] == cid)
    res = call(broad, "move_collection", {"id": cid, "destination": a,
                                          "version": col["lifecycle_version"], "confirmed": True,
                                          "request_key": key})
    assert res["org_id"] == a

# Cross-domain moves reject historical Vault references.
guard = call(rw, "create_collection", {"org_id": a, "title": "Vault guard collection",
                                       "request_key": "mcr-guard-col"})["id"]
call(rw, "create_document", {"collection_id": guard, "title": "Guard doc",
                             "body": "[v](/vault/ref/" + a + "/00000000-0000-4000-8000-000000000001)",
                             "request_key": "mcr-guard-doc"})
col = next(x for x in call(ro, "list_collections", {"org_id": a}) if x["id"] == guard)
err = call(broad, "move_collection", {"id": guard, "destination": "shared",
                                      "version": col["lifecycle_version"], "confirmed": True,
                                      "request_key": "mcr-guard-move"}, True)
assert "incompatible Vault reference" in err, err

# Live membership removal revokes MCP access; explicit token revocation returns 401.
request(root, f"/api/v1/organizations/{a}/members", 200,
        {"username": "acl-editor", "role": "none", "expected": "editor"})
call(ed, "get_document", {"id": doc}, True)
assert call(ed, "list_collections", {}) == []
request(editor, f"/api/v1/integrations/tokens/{ed_token['credential']['id']}/revoke", 200, {})
rpc(ed, "tools/list", status=401)
request(root, f"/api/v1/organizations/{a}/members", 200,
        {"username": "acl-viewer", "role": "none", "expected": "viewer"})
call(vw, "get_document", {"id": doc}, True)
assert call(vw, "list_collections", {}) == []
request(viewer, f"/api/v1/integrations/tokens/{vw_token['credential']['id']}/revoke", 200, {})
rpc(vw, "tools/list", status=401)
request(viewer, f"/api/v1/integrations/tokens/{vout_token['credential']['id']}/revoke", 200, {})
rpc(vout, "tools/list", status=401)
for t in (ro_token, rw_token, broad_token):
    request(root, f"/api/v1/integrations/tokens/{t['credential']['id']}/revoke", 200, {})
rpc(broad, "tools/list", status=401)

for org_id in (a, b):
    request(root, f"/api/v1/organizations/{org_id}/change", 200, {"action": "archive"})
    impact = request(root, f"/api/v1/runbooks/purge-impact?id={org_id}", 200)
    request(root, f"/api/v1/organizations/{org_id}/purge", 200,
            {"mode": "delete", "confirmation": org_id, "snapshot": impact["snapshot"]})
print("PASS: Runbooks MCP lifecycle, templates, attachments, revisions, ACL, scopes, moves and cleanup")
