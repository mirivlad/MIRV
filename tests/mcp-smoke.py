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
# OAuth uses the same isolated organization and MCP tools.
import base64,hashlib,html,re,urllib.parse
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):return None
browser=urllib.request.build_opener(NoRedirect(),urllib.request.HTTPCookieProcessor(client.handlers[0].cookiejar if hasattr(client.handlers[0],"cookiejar") else next(h.cookiejar for h in client.handlers if isinstance(h,urllib.request.HTTPCookieProcessor))))
def exchange(path,expected,fields=None,opener=plain):
    headers={}
    data=None
    if fields is not None:
        headers={"Content-Type":"application/x-www-form-urlencoded","Origin":origin}
        data=urllib.parse.urlencode(fields).encode()
    try:resp=opener.open(urllib.request.Request(base+path,data=data,headers=headers),timeout=15)
    except urllib.error.HTTPError as e:resp=e
    with resp:
        content=resp.read()
        assert resp.status==expected,(path.split("?")[0],resp.status)
        return content,resp.headers
def js(path,expected,fields=None):return request(path,expected,fields,opener=plain)
meta=js("/.well-known/oauth-protected-resource/mcp",200)
issuer=js("/.well-known/oauth-authorization-server",200)
resource=origin+"/mcp"
assert meta["resource"]==resource and issuer["issuer"]==origin
assert issuer["code_challenge_methods_supported"]==["S256"]
callback="https://example.invalid/callback"
cid=js("/oauth/register",201,{"client_name":"OAuth fixture","redirect_uris":[callback],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"response_types":["code"]})["client_id"]
js("/oauth/register",400,{"client_name":"Bad","redirect_uris":["http://example.invalid/callback"],"token_endpoint_auth_method":"none"})
verifier="v"*64
challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
q={"client_id":cid,"redirect_uri":callback,"resource":resource,"response_type":"code","code_challenge":challenge,"code_challenge_method":"S256","scope":"runbooks:read runbooks:write","state":"fixture-state"}
def consent(decision="allow"):
    query=urllib.parse.urlencode(q)
    content,_=exchange("/oauth/authorize?"+query,200,opener=browser)
    page=content.decode()
    csrf=html.unescape(re.search(r'name="csrf" value="([^"]+)"',page).group(1))
    canonical=html.unescape(re.search(r'name="request" value="([^"]+)"',page).group(1))
    fields={"request":canonical,"csrf":csrf,"org":a,"decision":decision}
    _,h=exchange("/oauth/authorize",303,fields,browser)
    result=urllib.parse.parse_qs(urllib.parse.urlparse(h["Location"]).query)
    assert result["iss"]==[origin] and result["state"]==["fixture-state"]
    return result
assert consent("deny")["error"]==["access_denied"]
code=consent()["code"][0]
form={"grant_type":"authorization_code","code":code,"client_id":cid,"redirect_uri":callback,"resource":resource,"code_verifier":verifier}
exchange("/oauth/token",400,{**form,"code_verifier":"x"*64})
exchange("/oauth/token",400,{**form,"redirect_uri":callback+"/different"})
exchange("/oauth/token",400,{**form,"resource":origin+"/other"})
tokens=json.loads(exchange("/oauth/token",200,form)[0])
exchange("/oauth/token",400,form)
access=tokens["access_token"];refresh=tokens["refresh_token"]
init(access)
assert len(rpc(access,"tools/list")["result"]["tools"])==8
assert call(access,"get_document",{"id":da})["body"]=="synthetic text A"
call(access,"get_document",{"id":db},True)
refresh_form={"grant_type":"refresh_token","client_id":cid,"resource":resource,"refresh_token":refresh,"scope":"runbooks:read"}
rotated=json.loads(exchange("/oauth/token",200,refresh_form)[0])
rpc(access,"tools/list",status=401)
assert len(rpc(rotated["access_token"],"tools/list")["result"]["tools"])==5
exchange("/oauth/token",400,refresh_form)
rpc(rotated["access_token"],"tools/list",status=401)
# Revoke a separate OAuth grant through settings and verify refresh is blocked.
second=json.loads(exchange("/oauth/token",200,{**form,"code":consent()["code"][0]})[0])
grants=[x for x in api("/integrations/tokens") if x["kind"]=="oauth" and not x["revoked_at"]]
assert len(grants)==1
api("/integrations/tokens/"+grants[0]["id"]+"/revoke",body={})
rpc(second["access_token"],"tools/list",status=401)
exchange("/oauth/token",400,{**refresh_form,"refresh_token":second["refresh_token"]})
print("PASS: OAuth discovery, DCR, consent, issuer, PKCE, resource binding, MCP ACL, rotating refresh and revocation")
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
