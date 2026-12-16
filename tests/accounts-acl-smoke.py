import json,os,http.cookiejar,urllib.request,urllib.error,urllib.parse
base=os.environ["MIRV_TEST_BASE"]
origin=os.environ["MIRV_PUBLIC_ORIGIN"]
password=os.environ["MIRV_TEST_ADMIN_PASSWORD"]
def client():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
root=client(); editor=client(); viewer=client(); outsider=client()
def req(c,path,status,body=None,raw=None):
    data=None; headers={}
    if body is not None:
        data=json.dumps(body).encode();headers={"Content-Type":"application/json","Origin":origin,"X-MIRV-CSRF":"1"}
    if raw is not None:
        data=raw;headers={"Content-Type":"application/octet-stream","Origin":origin,"X-MIRV-CSRF":"1","X-MIRV-Request-Key":"acl-attachment"}
    try: resp=c.open(urllib.request.Request(base+"/api/v1"+path,data=data,headers=headers),timeout=15)
    except urllib.error.HTTPError as e: resp=e
    with resp:
        b=resp.read()
        assert resp.status==status,(path,resp.status,b[:300])
        return json.loads(b) if "application/json" in resp.headers.get("Content-Type","") else b
def login(c,user):
    req(c,"/auth/login",200,{"username":user,"password":password})
def create(name):
    body={"username":name,"display_name":name,"password":password,"request_key":"create-"+name}
    x=req(root,"/accounts",200,body)
    assert req(root,"/accounts",200,body)==x
    return x["id"]
login(root,"rootadmin")
e=create("acl-editor");v=create("acl-viewer")
assert len(req(root,"/accounts?q=acl-",200))==2
req(root,"/accounts",409,{"username":"acl-editor","display_name":"Duplicate","password":password,"request_key":"duplicate"})
req(root,"/accounts/"+e+"/change",200,{"action":"rename","display_name":"ACL Editor"})
assert req(root,"/accounts?q=acl-editor",200)[0]["display_name"]=="ACL Editor"
login(editor,"acl-editor");login(viewer,"acl-viewer");login(outsider,"bob")
req(editor,"/accounts",403)
req(editor,"/accounts",403,{"username":"no","display_name":"No","password":password,"request_key":"no"})
def org(name):
    return req(root,"/organizations",200,{"name":name,"request_key":"acl-"+name.replace(" ","-")})["id"]
a=org("ACL source");b=org("ACL destination")
def member(c,o,name,role,expected,status=200):
    return req(c,"/organizations/"+o+"/members",status,{"username":name,"role":role,"expected":expected})
member(root,a,"acl-editor","editor","none")
member(root,a,"acl-viewer","viewer","none")
member(root,b,"acl-viewer","viewer","none")
member(root,a,"acl-editor","viewer","none",409)
req(editor,"/organizations/"+a+"/members",403)
member(editor,a,"acl-viewer","owner","viewer",403)
assert len(req(root,"/organizations/"+a+"/members",200))==3
def write(c,action,key,status=200,**fields):
    return req(c,"/runbooks/write",status,{"action":action,"request_key":key,**fields})
cid=write(root,"collection.create","acl-col",org_id=a,title="Restricted")["id"]
other=write(root,"collection.create","acl-other",org_id=b,title="Destination")["id"]
did=write(root,"document.create","acl-doc",collection_id=cid,title="ACL secret marker",body="Synthetic private documentation")["id"]
file=req(root,"/runbooks/attachments?id="+did+"&name=fixture.txt",200,raw=b"synthetic attachment")["id"]
def document(c,status=200):return req(c,"/runbooks/document?id="+did,status)
def acl(c,kind,id,status=200):return req(c,"/runbooks/acl?kind="+kind+"&id="+id,status)
def change(kind,id,users,status=200,restricted=True,version=None):
    if version is None:version=acl(root,kind,id)["version"]
    return req(root,"/runbooks/acl",status,{"kind":kind,"id":id,"users":users,"restricted":restricted,"version":version})
def denied(c):
    document(c,404)
    req(c,"/runbooks/history?id="+did,404)
    req(c,"/runbooks/revision?id="+did+"&offset=1",404)
    req(c,"/runbooks/attachments?id="+did,404)
    req(c,"/runbooks/attachment/"+file,404)
    assert req(c,"/runbooks/documents?q=secret+marker",200)==[]
assert document(editor)["role"]=="editor"
assert document(viewer)["role"]=="viewer"
change("document",did,[e])
denied(viewer)
assert document(editor)["role"]=="editor"
acl(editor,"document",did,403)
req(editor,"/runbooks/acl",403,{"kind":"document","id":did,"users":[e],"restricted":True,"version":1})
change("document",did,[v],409,version=1)
change("document",did,["10000000-0000-4000-8000-000000000002"],409)
change("collection",cid,[v])
denied(editor);denied(viewer);denied(outsider)
change("collection",cid,[e,v])
assert document(editor)["role"]=="editor";denied(viewer)
write(editor,"document.update","acl-edit",id=did,title="ACL secret marker",body="Editor update",revision=1)
# A restricted document cannot be moved by an editor to bypass its policy.
req(editor,"/runbooks/manage",403,{"action":"document.move","confirmed":True,"id":did,"version":2,"destination":other,"request_key":"acl-forbidden-move"})
member(root,a,"acl-editor","none","editor")
denied(editor)
member(root,a,"acl-editor","editor","none")
denied(editor)
assert e not in acl(root,"collection",cid)["users"] and e not in acl(root,"document",did)["users"]
change("collection",cid,[e,v]);change("document",did,[e])
req(root,"/accounts/"+e+"/change",200,{"action":"disable"})
req(editor,"/auth/me",401)
req(editor,"/auth/login",401,{"username":"acl-editor","password":password})
req(root,"/accounts/"+e+"/change",200,{"action":"enable"})
req(editor,"/auth/me",401)
login(editor,"acl-editor")
assert document(editor)["role"]=="editor"
rootid=req(root,"/auth/me",200)["id"]
req(root,"/accounts/"+rootid+"/change",403,{"action":"disable"})
# Destination viewer remains denied after restricted cross-tenant move.
req(root,"/runbooks/manage",200,{"action":"document.move","confirmed":True,"id":did,"version":2,"destination":other,"request_key":"acl-move"})
denied(editor);denied(viewer)
assert acl(root,"document",did)["restricted"] and acl(root,"document",did)["users"]==[]
change("document",did,[v])
assert document(viewer)["role"]=="viewer"
assert req(viewer,"/runbooks/attachment/"+file,200)==b"synthetic attachment"
write(viewer,"document.update","acl-viewer-write",403,id=did,title="No",body="No",revision=3)
# Disable a sole active owner is prohibited (make editor an owner in a dedicated org via fixture? owner changes itself forbidden).
# Remove synthetic orgs through normal lifecycle; no private data affected.
for o in (a,b):
    req(root,"/organizations/"+o+"/change",200,{"action":"archive"})
    impact=req(root,"/runbooks/purge-impact?id="+o,200)
    req(root,"/organizations/"+o+"/purge",200,{"mode":"delete","confirmation":o,"snapshot":impact["snapshot"]})
print("PASS: user directory, membership roles, ACL inheritance, FTS/history/attachment isolation, grant removal, disable/re-enable, cross-tenant restricted move")
