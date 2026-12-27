import json,os,http.cookiejar,urllib.request,urllib.error
base=os.environ["MIRV_TEST_BASE"]+"/api/v1"
origin=os.environ["MIRV_PUBLIC_ORIGIN"]
def client():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
root=client(); editor=client(); viewer=client()
def req(c,path,status,body=None):
    data=None;headers={}
    if body is not None:
        data=json.dumps(body).encode()
        headers={"Content-Type":"application/json","Origin":origin,"X-MIRV-CSRF":"1"}
    try:r=c.open(urllib.request.Request(base+path,data=data,headers=headers),timeout=15)
    except urllib.error.HTTPError as e:r=e
    with r:
        out=json.load(r)
        assert r.status==status,(path,r.status,out)
        return out
for c,name in [(root,"rootadmin"),(editor,"acl-editor"),(viewer,"acl-viewer")]:
    req(c,"/auth/login",200,{"username":name,"password":os.environ["MIRV_TEST_ADMIN_PASSWORD"]})
org=req(root,"/organizations",200,{"name":"Template fixtures","request_key":"template-org"})["id"]
for name,role in [("acl-editor","editor"),("acl-viewer","viewer")]:
    req(root,"/organizations/"+org+"/members",200,{"username":name,"role":role,"expected":"none"})
def write(c,action,key,**fields):return req(c,"/runbooks/write",200,{"action":action,"request_key":key,**fields})
col=write(root,"collection.create","template-col",org_id=org,title="Templates")["id"]
body="# Checklist\n\n- [ ] Test service\n"
doc=write(root,"document.create","template-source",collection_id=col,title="Source template",body=body)["id"]
def change(c,action,key,status=200,id=doc,version=1,**fields):
    return req(c,"/runbooks/template",status,{"action":action,"id":id,"version":version,"request_key":key,**fields})
def read(c,id=doc):return req(c,"/runbooks/document?id="+id,200)
def list_templates(c):return req(c,"/runbooks/templates?id="+col,200)
assert list_templates(root)==[]
change(editor,"mark","template-editor-mark",403)
marked=change(root,"mark","template-mark")
assert change(root,"mark","template-mark")==marked
assert read(root)["is_template"] and marked["revision"]==2
assert len(list_templates(editor))==1 and list_templates(viewer)==[]
change(viewer,"instantiate","template-viewer",403,version=2,title="Forbidden")
change(editor,"instantiate","template-stale",409,version=1,title="Stale")
clone=change(editor,"instantiate","template-clone",version=2,title="New checklist")
assert change(editor,"instantiate","template-clone",version=2,title="New checklist")==clone
assert clone["id"]!=doc and clone["collection_id"]==col
assert read(editor,clone["id"])["body"]==body and read(editor,clone["id"])["revision"]==1
assert not read(editor,clone["id"])["is_template"]
assert len(req(editor,"/runbooks/history?id="+clone["id"],200))==1
assert read(root)["revision"]==2
# A private document is excluded from the reusable template directory.
acl=req(root,"/runbooks/acl?kind=document&id="+doc,200)
req(root,"/runbooks/acl",200,{"kind":"document","id":doc,"restricted":True,"users":[],"version":acl["version"]})
assert list_templates(root)==[] and list_templates(editor)==[]
change(root,"instantiate","template-private",409,version=2,title="Private")
acl=req(root,"/runbooks/acl?kind=document&id="+doc,200)
req(root,"/runbooks/acl",200,{"kind":"document","id":doc,"restricted":False,"users":[],"version":acl["version"]})
change(root,"unmark","template-unmark",version=2)
assert list_templates(root)==[]
linked=write(root,"document.create","template-linked",collection_id=col,title="Attachment link",body="[file](/api/v1/runbooks/attachment/00000000-0000-0000-0000-000000000001)")["id"]
change(root,"mark","template-linked-mark",409,id=linked)
# Exercise the portable format using the already authenticated test clients.
import io,zipfile
def binary(c,path,expected,body=None,media="application/zip",key="portable-import"):
    headers={"Content-Type":media,"Origin":origin,"X-MIRV-CSRF":"1","X-MIRV-Request-Key":key} if body is not None else {}
    try: r=c.open(urllib.request.Request(base+path,data=body,headers=headers),timeout=30)
    except urllib.error.HTTPError as e: r=e
    with r:
        out=r.read()
        assert r.status==expected,(path,r.status)
        return out
file_bytes=b"portable test fixture"
attached=json.loads(binary(root,"/runbooks/attachments?id="+clone["id"]+"&name=fixture.txt",200,file_bytes,"application/octet-stream","portable-attachment"))
aid=attached["id"]
write(root,"document.update","portable-link",id=clone["id"],title="Portable example",body="[fixture](/api/v1/runbooks/attachment/"+aid+")",revision=1)
bundle=binary(root,"/runbooks/bundle?id="+clone["id"],200)
with zipfile.ZipFile(io.BytesIO(bundle)) as z:
    assert z.read("attachments/"+aid)==file_bytes
    assert z.read("document.md").decode()=="[fixture](attachments/"+aid+")"
destination="/runbooks/bundle?collection="+col
binary(viewer,destination,403,bundle)
created=json.loads(binary(root,destination,200,bundle))
assert json.loads(binary(root,destination,200,bundle))==created
assert created["id"]!=clone["id"]
new_doc=read(root,created["id"])
new_files=req(root,"/runbooks/attachments?id="+created["id"],200)
assert new_doc["restricted"] and new_doc["revision"]==1 and len(new_files)==1
new_id=new_files[0]["id"]
assert new_id!=aid and new_doc["body"]=="[fixture](/api/v1/runbooks/attachment/"+new_id+")"
assert binary(root,"/runbooks/attachment/"+new_id,200)==file_bytes
req(viewer,"/runbooks/document?id="+created["id"],404)
binary(root,destination,400,b"not a zip",key="portable-invalid")
print("PASS: portable ZIP roundtrip, attachment remap, restricted import, replay, invalid archive rejection")
req(root,"/organizations/"+org+"/change",200,{"action":"archive"})
impact=req(root,"/runbooks/purge-impact?id="+org,200)
req(root,"/organizations/"+org+"/purge",200,{"mode":"delete","confirmation":org,"snapshot":impact["snapshot"]})
print("PASS: custom templates, same-collection instantiation, idempotency, version conflicts, access restrictions and no attachment copying")

from directory_smoke import exercise_directory
exercise_directory(req, root, editor, viewer)

from inventory_smoke import exercise_inventory
exercise_inventory(req, root, editor, viewer)
from inventory_identity_smoke import exercise_identity
exercise_identity(req, root, editor, viewer)
from inventory_composition_smoke import exercise_composition
exercise_composition(req, root, editor, viewer)
from stock_smoke import exercise_stock
exercise_stock(req, root, editor, viewer)
from stock_transfer_smoke import exercise_stock_transfer
exercise_stock_transfer(req, root, editor, viewer)
from inventory_transfer_smoke import exercise_transfer
exercise_transfer(req, root, editor, viewer)
from inventory_software_smoke import exercise_software
exercise_software(req, root, editor, viewer)
from inventory_exchange_smoke import exercise_exchange
exercise_exchange(req, root, editor, viewer)
from inventory_links_smoke import exercise_links
exercise_links(req, root, editor, viewer)
