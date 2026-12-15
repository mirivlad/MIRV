import json,os,http.cookiejar,urllib.request,urllib.error
base=os.environ["MIRV_TEST_BASE"]
origin=os.environ["MIRV_PUBLIC_ORIGIN"]
client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def request(path,expected,payload=None,opener=client,headers=None):
    h=dict(headers or {})
    body=None
    if payload is not None:
        body=json.dumps(payload).encode()
        h.update({"Content-Type":"application/json","Origin":origin,"X-MIRV-CSRF":"1"})
    try: resp=opener.open(urllib.request.Request(base+path,data=body,headers=h),timeout=15)
    except urllib.error.HTTPError as e: resp=e
    with resp:
        data=resp.read()
        assert resp.status==expected,(path,resp.status,data[:200])
        if not data:return None
        return json.loads(data)
request("/api/v1/auth/login",200,{"username":"rootadmin","password":os.environ["MIRV_TEST_ADMIN_PASSWORD"]})
def api(path,status=200,body=None):
    return request("/api/v1"+path,status,body)
def org(name,key):
    return api("/organizations",body={"name":name,"request_key":key})["id"]
a=org("MCP fixture A","mcp-fixture-a");b=org("MCP fixture B","mcp-fixture-b")
def write(action,key,**fields):
    return api("/runbooks/write",body={"action":action,"request_key":key,**fields})
ca=write("collection.create","mcp-col-a",org_id=a,title="A docs")["id"]
cb=write("collection.create","mcp-col-b",org_id=b,title="B docs")["id"]
da=write("document.create","mcp-doc-a",collection_id=ca,title="Visible",body="synthetic text A")["id"]
db=write("document.create","mcp-doc-b",collection_id=cb,title="Invisible",body="synthetic text B")["id"]
def issue(write):
    return api("/integrations/tokens",body={"org_id":a,"label":"fixture","can_write":write,"days":1})
ro=issue(False);rw=issue(True)
plain=urllib.request.build_opener()
def rpc(credential,method,params=None,status=200,ident=1):
    p={"jsonrpc":"2.0","method":method}
    if ident is not None:p["id"]=ident
    if params is not None:p["params"]=params
    h={"Accept":"application/json, text/event-stream","MCP-Protocol-Version":"2025-11-25"}
    if credential:h["Authorization"]="Bearer "+credential
    return request("/mcp",status,p,opener=plain,headers=h)
rpc(None,"tools/list",status=401)
def init(t):
    x=rpc(t,"initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"MIRV smoke","version":"1"}})
    assert x["result"]["serverInfo"]["name"]=="M.I.R.V. Runbooks"
    rpc(t,"notifications/initialized",status=202,ident=None)
for entry in (ro,rw):init(entry["token"])
def call(t,name,args,error=False):
    x=rpc(t,"tools/call",{"name":name,"arguments":args})
    if error:
        assert "error" in x or x.get("result",{}).get("isError"),(name,x)
        return
    assert not x["result"].get("isError"),(name,x)
    return json.loads(x["result"]["content"][0]["text"])
r=ro["token"];w=rw["token"]
assert len(rpc(r,"tools/list")["result"]["tools"])==5
assert len(rpc(w,"tools/list")["result"]["tools"])==8
assert [x["id"] for x in call(r,"list_collections",{})]==[ca]
assert call(r,"get_document",{"id":da})["body"]=="synthetic text A"
call(r,"get_document",{"id":db},True)
assert call(r,"search_documents",{"q":"Invisible"})==[]
call(r,"create_document",{"collection_id":ca,"title":"Denied","body":"x","request_key":"mcp-no-write"},True)
call(w,"create_document",{"collection_id":cb,"title":"Denied","body":"x","request_key":"mcp-no-other-org"},True)
created=call(w,"create_document",{"collection_id":ca,"title":"Created through MCP","body":"test","request_key":"mcp-create-doc"})
assert call(w,"create_document",{"collection_id":ca,"title":"Created through MCP","body":"test","request_key":"mcp-create-doc"})==created
did=created["id"]
assert call(w,"update_document",{"id":did,"title":"Updated through MCP","body":"changed","revision":1,"request_key":"mcp-update-doc"})["revision"]==2
assert len(call(r,"list_revisions",{"id":did}))==2
assert call(r,"get_revision",{"id":did,"offset":1})["body"]=="test"
assert all("token" not in x and "token_hash" not in x for x in api("/integrations/tokens"))
api("/integrations/tokens/"+ro["credential"]["id"]+"/revoke",body={})
rpc(r,"tools/list",status=401)
api("/organizations/"+a+"/change",body={"action":"archive"})
rpc(w,"tools/list",status=401)
api("/organizations/"+a+"/change",body={"action":"restore"})
rpc(w,"tools/list",status=401)
for o in (a,b):
    api("/organizations/"+o+"/change",body={"action":"archive"})
    impact=api("/runbooks/purge-impact?id="+o)
    api("/organizations/"+o+"/purge",body={"mode":"delete","confirmation":o,"snapshot":impact["snapshot"]})
print("PASS: MCP HTTP handshake, scoped tools, tenant isolation, read/write, revision history, replay, revocation and purge")
