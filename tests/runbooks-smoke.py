import json
import os
import http.cookiejar
import urllib.request
import urllib.error
import urllib.parse
import base64

base=os.environ["MIRV_TEST_BASE"]
origin=os.environ["MIRV_PUBLIC_ORIGIN"]
client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def request(path,expected,payload=None):
    headers={}
    data=None
    if payload is not None:
        data=json.dumps(payload).encode()
        headers={"Content-Type":"application/json","Origin":origin,"X-MIRV-CSRF":"1"}
    req=urllib.request.Request(base+path,data=data,headers=headers)
    try: resp=client.open(req,timeout=15)
    except urllib.error.HTTPError as e: resp=e
    with resp:
        body=json.load(resp)
        assert resp.status==expected,(path,resp.status,body)
        return body
kb="/api/v1/runbooks/"
org="/api/v1/organizations"
login="/api/v1/auth/login"
logout="/api/v1/auth/logout"
request(kb+"collections",401)
request(login,200,{"username":"rootadmin","password":os.environ["MIRV_TEST_ADMIN_PASSWORD"]})
target=next(o for o in request(org,200) if o["name"]=="Test organization")
other=next(o for o in request(org,200) if o["name"]=="Browser test organization")
def write(action,key,expected=200,**fields):
    return request(kb+"write",expected,{"action":action,"request_key":key,**fields})
col=write("collection.create","kb-col",org_id=target["id"],title="Operations")
assert write("collection.create","kb-col",org_id=target["id"],title="Operations")==col
cid=col["id"]
write("collection.create","kb-forbidden",403,org_id="20000000-0000-4000-8000-000000000001",title="Forbidden")
d=write("document.create","kb-doc",collection_id=cid,title="Database recovery",body="# Restore\n\nunique restored database")
did=d["id"]
assert write("document.create","kb-doc",collection_id=cid,title="Database recovery",body="# Restore\n\nunique restored database")==d
assert request(kb+"document?id="+did,200)["revision"]==1
assert len(request(kb+"documents?q=unique+restored",200))==1
assert request(kb+"documents?org="+other["id"],200)==[]
updated=write("document.update","kb-edit",id=did,title="Database recovery v2",body="## Verification",revision=1)
assert updated["revision"]==2
write("document.update","kb-stale",409,id=did,title="Stale",body="old",revision=1)
assert [r["revision"] for r in request(kb+"history?id="+did,200)]==[2,1]
assert "unique restored database" in request(kb+"revision?id="+did+"&offset=1",200)["body"]
def upload(name,data,key,expected=200,doc=did):
    path=kb+"attachments?id="+doc+"&name="+urllib.parse.quote(name)
    req=urllib.request.Request(base+path,data=data,headers={"Content-Type":"application/octet-stream","Origin":origin,"X-MIRV-CSRF":"1","X-MIRV-Request-Key":key})
    try: resp=client.open(req,timeout=15)
    except urllib.error.HTTPError as e: resp=e
    with resp:
        out=json.load(resp)
        assert resp.status==expected,(resp.status,out)
        return out
def fetch_attachment(aid,expected=200,inline=False,opener=None):
    req=urllib.request.Request(base+kb+"attachment/"+aid+("?inline=1" if inline else ""))
    try: resp=(opener or client).open(req,timeout=15)
    except urllib.error.HTTPError as e: resp=e
    with resp:
        assert resp.status==expected,resp.status
        return resp.read(),resp.headers
png=base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a0u8AAAAASUVORK5CYII=")
pic=upload("схема.png",png,"kb-image")
assert upload("схема.png",png,"kb-image")==pic
upload("схема.png",b"changed","kb-image",409)
upload("../bad",b"test","kb-invalid-name",400)
assert pic["mime"]=="image/png"
file=upload("sample.html",b"<html>not executed</html>","kb-html")
assert file["mime"]=="application/octet-stream"
assert len(request(kb+"attachments?id="+did,200))==2
data,h=fetch_attachment(pic["id"],inline=True)
assert data==png and h["Content-Type"]=="image/png" and h["Content-Disposition"].startswith("inline")
data,h=fetch_attachment(file["id"],inline=True)
assert h["Content-Type"]=="application/octet-stream" and h["Content-Disposition"].startswith("attachment")
fetch_attachment(pic["id"],401,opener=urllib.request.build_opener())
# Attachment deletion fixture: its own document/collection/organization so the
# main lifecycle fixture below keeps its counts.
del_org=request(org,200,{"name":"Attachment delete fixture","request_key":"kb-del-org"})["id"]
del_col=write("collection.create","kb-del-col",org_id=del_org,title="Delete fixture")["id"]
del_doc=write("document.create","kb-del-doc",collection_id=del_col,title="Delete fixture doc",body="body")["id"]
del_other=write("document.create","kb-del-other-doc",collection_id=del_col,title="Other delete fixture",body="body")["id"]
d1=upload("a.txt",b"alpha","kb-del-a",doc=del_doc)
d2=upload("b.txt",b"beta","kb-del-b",doc=del_doc)
other_att=upload("other.txt",b"other","kb-del-other",doc=del_other)
del_body="[a](/api/v1/runbooks/attachment/"+d1["id"]+") [b](/api/v1/runbooks/attachment/"+d2["id"]+")"
write("document.update","kb-del-link",id=del_doc,title="Delete fixture doc",body=del_body,revision=1)
def delete_att(doc,ids,key,expected=200):
    return request(kb+"attachments/delete",expected,{"document_id":doc,"ids":ids,"request_key":key})
# A different organization member cannot access the file even with its UUID.
request(logout,200,{})
request(login,200,{"username":"bob","password":os.environ["MIRV_TEST_ADMIN_PASSWORD"]})
fetch_attachment(pic["id"],404)
request(kb+"attachments?id="+did,404)
upload("forbidden.txt",b"test","kb-forbidden-attachment",403)
delete_att(del_doc,[d1["id"]],"kb-del-bob",403)
request(logout,200,{})
request(login,200,{"username":"rootadmin","password":os.environ["MIRV_TEST_ADMIN_PASSWORD"]})
def manage(action,id,version,key,expected=200,**fields):
    return request(kb+"manage",expected,{"action":action,"confirmed":True,"id":id,"version":version,"request_key":key,**fields})
def collection_info(id,archived=False):
    return next(c for c in request(kb+("archived-collections" if archived else "collections"),200) if c["id"]==id)
def current():
    return request(kb+"document?id="+did,200)
# Attachment deletion: CSRF, physical removal, links in current/historical revisions,
# ownership checks, idempotency, batch selection, archive lifecycle and cleanup.
csrf_req=urllib.request.Request(base+kb+"attachments/delete",data=json.dumps({"document_id":del_doc,"ids":[d1["id"]],"request_key":"kb-del-csrf"}).encode(),headers={"Content-Type":"application/json","Origin":origin})
try: csrf_resp=client.open(csrf_req,timeout=15)
except urllib.error.HTTPError as e: csrf_resp=e
with csrf_resp:
    assert csrf_resp.status==403 and json.load(csrf_resp)["error"]=="csrf_rejected"
assert {x["id"] for x in request(kb+"attachments?id="+del_doc,200)}=={d1["id"],d2["id"]}
delete_att(del_doc,[other_att["id"]],"kb-del-wrong",404)
assert {x["id"] for x in request(kb+"attachments?id="+del_doc,200)}=={d1["id"],d2["id"]}
assert fetch_attachment(other_att["id"])[0]==b"other"
deleted_one=delete_att(del_doc,[d1["id"]],"kb-del-one")
assert deleted_one=={"document_id":del_doc,"deleted":1,"ids":[d1["id"]]}
assert [x["id"] for x in request(kb+"attachments?id="+del_doc,200)]==[d2["id"]]
fetch_attachment(d1["id"],404)
doc_after=request(kb+"document?id="+del_doc,200)
assert doc_after["body"]==del_body and doc_after["revision"]==2
assert request(kb+"revision?id="+del_doc+"&offset=1",200)["body"]=="body"
assert request(kb+"revision?id="+del_doc+"&offset=2",200)["body"]==del_body
assert delete_att(del_doc,[d1["id"]],"kb-del-one")==deleted_one
delete_att(del_doc,[d1["id"]],"kb-del-again",404)
delete_att(del_doc,[d2["id"]],"kb-del-one",409)
assert [x["id"] for x in request(kb+"attachments?id="+del_doc,200)]==[d2["id"]]
d3=upload("c.txt",b"gamma","kb-del-c",doc=del_doc)
d4=upload("d.txt",b"delta","kb-del-d",doc=del_doc)
delete_att(del_doc,[d3["id"],other_att["id"]],"kb-del-mixed",404)
assert {d2["id"],d3["id"],d4["id"]} <= {x["id"] for x in request(kb+"attachments?id="+del_doc,200)}
assert fetch_attachment(other_att["id"])[0]==b"other"
batch=delete_att(del_doc,[d2["id"],d3["id"],d4["id"]],"kb-del-batch")
assert batch["deleted"]==3 and set(batch["ids"])=={d2["id"],d3["id"],d4["id"]}
for aid in (d2["id"],d3["id"],d4["id"]): fetch_attachment(aid,404)
assert request(kb+"attachments?id="+del_doc,200)==[]
d5=upload("e.txt",b"epsilon","kb-del-e",doc=del_doc)
manage("document.archive",del_doc,2,"kb-del-arch")
delete_att(del_doc,[d5["id"]],"kb-del-arch-rm",409)
assert [x["id"] for x in request(kb+"attachments?id="+del_doc,200)]==[d5["id"]]
manage("document.restore",del_doc,3,"kb-del-restore")
assert delete_att(del_doc,[d5["id"]],"kb-del-e-rm")["deleted"]==1
delete_att(del_doc,[],"kb-del-empty",400)
delete_att(del_doc,["not-a-uuid"],"kb-del-bad",400)
delete_att(del_other,[other_att["id"]],"kb-del-other-rm")
assert request(kb+"attachments?id="+del_other,200)==[]
request(org+"/"+del_org+"/change",200,{"action":"archive"})
impact=request(kb+"purge-impact?id="+del_org,200)
request(org+"/"+del_org+"/purge",200,{"mode":"delete","confirmation":del_org,"snapshot":impact["snapshot"]})
assert collection_info(cid)["lifecycle_version"]==1
rename=manage("collection.rename",cid,1,"kb-col-rename",name="Renamed operations")
assert manage("collection.rename",cid,1,"kb-col-rename",name="Renamed operations")==rename
manage("collection.rename",cid,1,"kb-col-stale",409,name="Stale")
assert collection_info(cid)["name"]=="Renamed operations"
manage("collection.archive",cid,2,"kb-col-archive")
assert not request(kb+"documents",200)
assert collection_info(cid,True)["archived_at"]
assert request(kb+"archived-documents",200)[0]["id"]==did
assert current()["collection_archived_at"]
write("document.update","kb-archived-edit",409,id=did,title="No",body="No",revision=2)
write("document.create","kb-archived-create",409,collection_id=cid,title="No",body="No")
upload("archived.txt",b"test","kb-archived-upload",409)
assert fetch_attachment(pic["id"],inline=True)[0]==png
manage("document.archive",did,2,"kb-parent-archived",409)
manage("collection.restore",cid,3,"kb-col-restore")
assert current()["collection_archived_at"] is None
manage("document.archive",did,2,"kb-doc-archive")
assert current()["archived_at"]
assert request(kb+"documents",200)==[]
assert request(kb+"archived-documents",200)[0]["id"]==did
write("document.update","kb-doc-archived-edit",409,id=did,title="No",body="No",revision=3)
upload("archived.txt",b"test","kb-doc-archived-upload",409)
manage("document.restore",did,3,"kb-doc-restore")
assert current()["revision"]==4 and current()["archived_at"] is None
# The viewer of the destination must gain only the rights of that destination.
dst=write("collection.create","kb-move-destination",org_id=other["id"],title="Destination")["id"]
manage("document.move",did,4,"kb-doc-move",destination=dst)
assert current()["org_id"]==other["id"] and current()["collection_id"]==dst
assert fetch_attachment(pic["id"],inline=True)[0]==png
request(logout,200,{})
request(login,200,{"username":"bob","password":os.environ["MIRV_TEST_ADMIN_PASSWORD"]})
assert current()["role"]=="viewer"
assert fetch_attachment(pic["id"],inline=True)[0]==png
manage("document.move",did,5,"kb-viewer-move",403,destination=cid)
manage("document.archive",did,5,"kb-viewer-archive",403)
request(logout,200,{})
request(login,200,{"username":"rootadmin","password":os.environ["MIRV_TEST_ADMIN_PASSWORD"]})
manage("document.move",did,5,"kb-doc-move-back",destination=cid)
assert current()["revision"]==6 and current()["org_id"]==target["id"]
manage("collection.move",cid,4,"kb-unauthorized-destination",403,destination="20000000-0000-4000-8000-000000000001")
manage("collection.move",cid,4,"kb-col-move",destination=other["id"])
assert current()["org_id"]==other["id"]
manage("collection.move",cid,5,"kb-col-move-back",destination=target["id"])
assert current()["org_id"]==target["id"] and current()["revision"]==6
assert [r["revision"] for r in request(kb+"history?id="+did,200)]==[6,5,4,3,2,1]
request(logout,200,{})
request(login,200,{"username":"bob","password":os.environ["MIRV_TEST_ADMIN_PASSWORD"]})
request(kb+"document?id="+did,404)
fetch_attachment(pic["id"],404)
request(logout,200,{})
request(login,200,{"username":"rootadmin","password":os.environ["MIRV_TEST_ADMIN_PASSWORD"]})
print("PASS: collection rename/archive/restore, document archive/restore/move, stale writes and cross-organization permissions")
request(org+"/"+target["id"]+"/change",200,{"action":"archive"})
fetch_attachment(pic["id"],404)
assert all(c["id"]!=cid for c in request(kb+"collections",200))
request(kb+"document?id="+did,404)
impact=request(kb+"purge-impact?id="+target["id"],200)
assert impact["collections"]==1 and impact["documents"]==1 and impact["attachments"]==2
endpoint=org+"/"+target["id"]+"/purge"
request(endpoint,409,{"mode":"detach","confirmation":target["id"],"snapshot":"stale"})
request(endpoint,200,{"mode":"detach","confirmation":target["id"],"snapshot":impact["snapshot"]})
assert request(kb+"document?id="+did,200)["org_id"] is None
assert len(request(kb+"history?id="+did,200))==6
assert fetch_attachment(pic["id"],inline=True)[0]==png
manage("collection.move",cid,6,"kb-assign",destination=other["id"])
assert request(kb+"document?id="+did,200)["org_id"]==other["id"]
assert fetch_attachment(pic["id"],inline=True)[0]==png
request(org+"/"+other["id"]+"/change",200,{"action":"archive"})
impact=request(kb+"purge-impact?id="+other["id"],200)
request(org+"/"+other["id"]+"/purge",200,{"mode":"delete","confirmation":other["id"],"snapshot":impact["snapshot"]})
request(kb+"document?id="+did,404)
request(kb+"history?id="+did,404)
fetch_attachment(pic["id"],404)
fetch_attachment(file["id"],404)
print("PASS: attachments, safe MIME, idempotency, cross-tenant denial, detach/reassign and purge")
request(logout,200,{})
print("PASS: Runbooks collection/doc creation, FTS, immutable history, revision conflict, ACL, detach/reassign and permanent deletion")
