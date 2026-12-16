"""Standalone Runbooks are deliberately shared or restricted, never implicit."""
import json, os, http.cookiejar, urllib.request, urllib.error, io, zipfile

base=os.environ["MIRV_TEST_BASE"]+"/api/v1"
origin=os.environ["MIRV_PUBLIC_ORIGIN"]
password=os.environ["MIRV_TEST_ADMIN_PASSWORD"]
def client():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def req(c,path,status,body=None,raw=None,media="application/octet-stream",key="standalone-upload"):
    data=None
    headers={}
    if body is not None:
        data=json.dumps(body).encode()
        headers={"Content-Type":"application/json","Origin":origin,"X-MIRV-CSRF":"1"}
    if raw is not None:
        data=raw
        headers={"Content-Type":media,"Origin":origin,"X-MIRV-CSRF":"1","X-MIRV-Request-Key":key}
    try: resp=c.open(urllib.request.Request(base+path,data=data,headers=headers),timeout=15)
    except urllib.error.HTTPError as e: resp=e
    with resp:
        b=resp.read()
        assert resp.status==status,(path,resp.status,b[:300])
        return json.loads(b) if "application/json" in resp.headers.get("Content-Type","") else b

root,editor,viewer,outsider,anonymous=[client() for _ in range(5)]
for c,user in [(root,"rootadmin"),(editor,"acl-editor"),(viewer,"acl-viewer"),(outsider,"bob")]:
    req(c,"/auth/login",200,{"username":user,"password":password})
e=req(editor,"/auth/me",200)["id"]
v=req(viewer,"/auth/me",200)["id"]
def write(c,action,key,status=200,**fields):
    return req(c,"/runbooks/write",status,{"action":action,"request_key":"standalone-"+key,**fields})
def read(c,id,status=200):return req(c,"/runbooks/document?id="+id,status)
def acl(c,kind,id,status=200):return req(c,"/runbooks/acl?kind="+kind+"&id="+id,status)
def grant(kind,id,users,editors=(),restricted=True,version=None,status=200):
    if version is None:version=acl(root,kind,id)["version"]
    return req(root,"/runbooks/acl",status,{"kind":kind,"id":id,"users":users,"editors":list(editors),"restricted":restricted,"version":version})
def manage(c,action,id,version,key,status=200,**extra):
    return req(c,"/runbooks/manage",status,{"action":action,"confirmed":True,"id":id,"version":version,"request_key":"standalone-"+key,**extra})
def col_ids(c,archived=False):
    return {x["id"]:x for x in req(c,"/runbooks/"+("archived-collections" if archived else "collections")+"?outside=1",200)}
shared=write(root,"collection.create_shared","shared",title="Outside shared fixture")["id"]
assert write(root,"collection.create_shared","shared",title="Outside shared fixture")["id"]==shared
private=write(root,"collection.create_restricted","restricted",title="Outside restricted fixture")["id"]
write(editor,"collection.create_shared","editor-create",403,title="Denied")
assert col_ids(root)[shared]["scope_type"]=="shared"
assert col_ids(root)[private]["scope_type"]=="restricted"
assert col_ids(viewer)[shared]["role"]=="viewer" and private not in col_ids(viewer)
req(anonymous,"/runbooks/collections?outside=1",401)
req(root,"/runbooks/collections?outside=1&org=00000000-0000-0000-0000-000000000001",400)
d=write(root,"document.create","shared-doc",collection_id=shared,title="Shared standalone marker",body="standalone visible fixture")["id"]
p=write(root,"document.create","private-doc",collection_id=private,title="Private standalone marker",body="standalone private fixture")["id"]
assert read(outsider,d)["role"]=="viewer"
read(outsider,p,404)
write(viewer,"document.update","viewer-update",403,id=d,title="Denied",body="Denied",revision=1)
assert {x["id"] for x in req(viewer,"/runbooks/documents?outside=1&q=standalone",200)}=={d}
req(viewer,"/runbooks/history?id="+p,404)
req(viewer,"/runbooks/acl?kind=collection&id="+shared,403)
req(viewer,"/runbooks/acl?kind=collection&id="+shared+"&candidates=0",403)
assert e in {x["id"] for x in req(root,"/runbooks/acl?kind=collection&id="+shared+"&candidates=0",200)}
grant("collection",shared,[],[e],restricted=False)
assert read(editor,d)["role"]=="editor"
write(editor,"document.update","editor-update",id=d,title="Shared standalone marker",body="updated by editor",revision=1)
grant("collection",private,[v],[e],status=400)
grant("collection",private,[e,v],[e])
assert read(viewer,p)["role"]=="viewer" and read(editor,p)["role"]=="editor"
grant("document",p,[e])
read(viewer,p,404)
assert read(editor,p)["role"]=="editor"
req(editor,"/runbooks/acl?kind=document&id="+p,403)
# An attachment must follow the document ACL for both list and download.
file=req(editor,"/runbooks/attachments?id="+p+"&name=fixture.txt",200,raw=b"private fixture")["id"]
req(viewer,"/runbooks/attachment/"+file,404)
assert req(editor,"/runbooks/attachment/"+file,200)==b"private fixture"
req(viewer,"/runbooks/bundle?id="+p,404)
bundle=req(editor,"/runbooks/bundle?id="+p,200)
assert zipfile.is_zipfile(io.BytesIO(bundle))
imported=req(root,"/runbooks/bundle?collection="+shared,200,raw=bundle,media="application/zip",key="standalone-import")["id"]
read(viewer,imported,404)
# Template and history stay within the same standalone ACL.
req(root,"/runbooks/template",200,{"action":"mark","id":d,"version":2,"request_key":"standalone-template"})
assert req(viewer,"/runbooks/templates?id="+shared,200)==[]
assert req(editor,"/runbooks/templates?id="+shared,200)[0]["id"]==d
clone=req(editor,"/runbooks/template",200,{"action":"instantiate","id":d,"version":3,"title":"Shared clone","request_key":"standalone-clone"})["id"]
assert read(viewer,clone)["body"]=="updated by editor"
assert len(req(viewer,"/runbooks/history?id="+d,200))==3
manage(root,"collection.rename",shared,1,"rename",name="Outside shared renamed")
manage(editor,"document.archive",d,3,"archive-doc")
manage(editor,"document.restore",d,4,"restore-doc")
manage(root,"collection.archive",shared,2,"archive")
assert shared in col_ids(viewer,True) and shared not in col_ids(viewer)
manage(root,"collection.restore",shared,3,"restore")
grant("collection",private,[v],[])
read(editor,p,404)
req(editor,"/runbooks/attachment/"+file,404)
grant("collection",shared,[],[],restricted=False)
assert read(editor,d)["role"]=="viewer"
# The ordinary ACL endpoint cannot silently convert a standalone scope.
grant("collection",shared,[],restricted=True,status=400)
# Existing organizational API credentials cannot access standalone records,
# even when the issuing browser account owns the standalone collection.
org=req(root,"/organizations",200,{"name":"Standalone isolation fixture","request_key":"standalone-token-org"})["id"]
credential=req(root,"/integrations/tokens",200,{"org_id":org,"label":"Outside isolation fixture","can_write":True,"days":1})
def rpc(method,params=None,notify=False):
    data={"jsonrpc":"2.0","method":method}
    if not notify:data["id"]=1
    if params is not None:data["params"]=params
    h={"Authorization":"Bearer "+credential["token"],"Content-Type":"application/json","Accept":"application/json, text/event-stream","MCP-Protocol-Version":"2025-11-25","Origin":origin}
    with urllib.request.urlopen(urllib.request.Request(os.environ["MIRV_TEST_BASE"]+"/mcp",data=json.dumps(data).encode(),headers=h),timeout=15) as result:
        if notify: assert result.status==202;return
        return json.load(result)
rpc("initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"Standalone smoke","version":"1"}})
rpc("notifications/initialized",notify=True)
listed=rpc("tools/call",{"name":"list_collections","arguments":{}})
assert not listed["result"].get("isError")
assert all(x["id"] not in (shared,private) for x in json.loads(listed["result"]["content"][0]["text"]))
for name,args in [("get_document",{"id":d}),("create_document",{"collection_id":shared,"title":"Denied","body":"Denied","request_key":"standalone-mcp-denied"}),("get_revision",{"id":p,"offset":1})]:
    denied=rpc("tools/call",{"name":name,"arguments":args})
    assert "error" in denied or denied.get("result",{}).get("isError"),(name,denied)
req(root,"/integrations/tokens/"+credential["credential"]["id"]+"/revoke",200,{})
# Scope changes require an explicit confirmation, current version, and
# permissions on both sides. A historical reference cannot escape its domain.
req(root,"/runbooks/manage",400,{"action":"collection.move","id":shared,"destination":"restricted","version":4,"request_key":"missing-confirm"})
manage(viewer,"collection.move",shared,4,"scope-viewer",403,destination="restricted")
res=manage(root,"collection.move",shared,4,"scope-restrict",destination="restricted")
assert res["scope_type"]=="restricted" and res["lifecycle_version"]==5
assert manage(root,"collection.move",shared,4,"scope-restrict",destination="restricted")==res
read(viewer,d,404)
manage(root,"collection.move",shared,4,"scope-stale",409,destination="shared")
manage(root,"collection.move",shared,5,"scope-share",destination="shared")
assert read(viewer,d)["role"]=="viewer"
read(viewer,imported,404)
assert acl(root,"collection",shared)["editors"]==[]
manage(root,"collection.move",shared,6,"scope-org",destination=org)
assert read(root,d)["org_id"]==org
read(viewer,d,404)
guard=write(root,"collection.create","scope-guard",title="History guard",org_id=org)["id"]
ref="[Reference](/vault/ref/"+org+"/00000000-0000-4000-8000-000000000001)"
protected=write(root,"document.create","scope-guard-doc",collection_id=guard,title="Historical reference",body=ref)["id"]
write(root,"document.update","scope-guard-update",id=protected,revision=1,title="Historical reference",body="Plain text")
manage(root,"collection.move",guard,1,"scope-guard-deny",409,destination="shared")
assert read(root,protected)["org_id"]==org
assert req(root,"/runbooks/revision?id="+protected+"&offset=1",200)["body"]==ref

print("PASS: standalone collection scope, ACL inheritance, viewers/editors, lists/search, history, attachments, ZIP, templates and lifecycle")
