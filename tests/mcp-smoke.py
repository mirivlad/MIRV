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
def call_error(t,name,args):
    x=rpc(t,"tools/call",{"name":name,"arguments":args})
    assert "error" in x or x.get("result",{}).get("isError"),(name,x)
    return json.dumps(x)
r=ro["token"];w=rw["token"]
assert len(rpc(r,"tools/list")["result"]["tools"])==31
assert len(rpc(w,"tools/list")["result"]["tools"])==61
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
# Inventory MCP: explicit scope, versions, idempotency, cards, filters,
# composition, snapshots, conflicts, links and write denial.
card={"org_id":a,"action":"create","version":0,"request_key":"mcp-asset-create","fields":{"name":"MCP server","kind":"server"}}
asset=call(w,"write_asset",card)
assert call(w,"write_asset",card)==asset
aid=asset["id"]
assert call(r,"list_assets",{"org_id":a,"q":"MCP server"})[0]["id"]==aid
assert call(r,"get_asset",{"org_id":a,"id":aid})["version"]==1
history=call(r,"list_asset_history",{"org_id":a,"id":aid})
assert len(history)==1 and history[0]["action"]=="create" and history[0]["actor_type"]=="user"
assert history[0]["snapshot"]["name"]=="MCP server" and history[0]["snapshot"]["kind"]=="server"
assert call(r,"list_asset_components",{"org_id":a,"id":aid})==[]
call(r,"write_asset",card,True)
call(r,"list_assets",{"org_id":b},True)
foreign=api("/inventory/write",body={**card,"org_id":b,"request_key":"mcp-foreign"})["id"]
call(r,"get_asset",{"org_id":a,"id":foreign},True)
call(r,"list_asset_targets",{"org_id":a,"id":foreign},True)
call(w,"asset_lifecycle",{"org_id":a,"id":aid,"version":1,"request_key":"mcp-transfer-deny","action":"transfer","fields":{"target_org_id":b,"children":[]}},True)
# Card create/update/archive/restore, full replacement metadata and duplicate errors.
editable_fields={"name":"MCP editable PC","kind":"pc","manufacturer":"TestCo","serial_number":"MCP-EDIT-SN","inventory_number":"MCP-EDIT-INV","allocation":"service","condition":"working","accounting":"booked","obsolescence":"current","supplier":"Supplier A","purchased_on":"2025-01-02","warranty_until":"2028-01-02","notes":"initial"}
editable=call(w,"write_asset",{"org_id":a,"action":"create","version":0,"request_key":"mcp-edit-create","fields":editable_fields})
eid=editable["id"]
detail=call(r,"get_asset",{"org_id":a,"id":eid})
assert detail["manufacturer"]=="TestCo" and detail["serial_number"]=="MCP-EDIT-SN" and detail["notes"]=="initial"
assert detail["serial_conflict"] is False and detail["inventory_conflict"] is False
dup_err=call_error(w,"write_asset",{"org_id":a,"action":"create","version":0,"request_key":"mcp-edit-dup-sn","fields":{"name":"Duplicate serial","kind":"pc","manufacturer":"TestCo","serial_number":" mcp-edit-sn ","inventory_number":"MCP-DUP-SN"}})
assert "duplicate serial number" in dup_err,dup_err
dup_err=call_error(w,"write_asset",{"org_id":a,"action":"create","version":0,"request_key":"mcp-edit-dup-inv","fields":{"name":"Duplicate inventory","kind":"server","manufacturer":"OtherCo","serial_number":"MCP-DUP-INV","inventory_number":"mcp-edit-inv"}})
assert "duplicate inventory number" in dup_err,dup_err
updated_fields={**editable_fields,"name":"MCP editable PC updated","condition":"faulty","notes":"updated"}
updated=call(w,"write_asset",{"org_id":a,"id":eid,"action":"update","version":1,"request_key":"mcp-edit-update","fields":updated_fields})
assert updated["version"]==2
call(w,"write_asset",{"org_id":a,"id":eid,"action":"update","version":1,"request_key":"mcp-edit-stale","fields":updated_fields},True)
detail=call(r,"get_asset",{"org_id":a,"id":eid})
assert detail["name"]=="MCP editable PC updated" and detail["condition"]=="faulty" and detail["notes"]=="updated" and detail["purchased_on"]=="2025-01-02"
assert len(call(r,"list_asset_history",{"org_id":a,"id":eid}))==2
archived=call(w,"write_asset",{"org_id":a,"id":eid,"action":"archive","version":2,"request_key":"mcp-edit-archive"})
assert archived["version"]==3
assert eid not in [x["id"] for x in call(r,"list_assets",{"org_id":a,"q":"MCP editable"})]
assert eid in [x["id"] for x in call(r,"list_assets",{"org_id":a,"q":"MCP editable","archived":True})]
restored=call(w,"write_asset",{"org_id":a,"id":eid,"action":"restore","version":3,"request_key":"mcp-edit-restore"})
assert restored["version"]==4
assert call(r,"get_asset",{"org_id":a,"id":eid})["archived_at"] is None
# Warehouse/reserve filter and expiring software metadata.
warehouse=call(w,"write_asset",{"org_id":a,"action":"create","version":0,"request_key":"mcp-stock-asset","fields":{"name":"MCP warehouse PC","kind":"pc","allocation":"warehouse"}})["id"]
stock_rows=call(r,"list_assets",{"org_id":a,"stock":True})
assert warehouse in [x["id"] for x in stock_rows] and eid not in [x["id"] for x in stock_rows]
assert all(x["allocation"] in ("warehouse","reserve") for x in stock_rows)
assert call(r,"list_assets",{"org_id":a,"kind":"pc","q":"MCP warehouse"})[0]["id"]==warehouse
import datetime
license_until=(datetime.date.today()+datetime.timedelta(days=5)).isoformat()
software=call(w,"write_asset",{"org_id":a,"action":"create","version":0,"request_key":"mcp-license","fields":{"name":"MCP expiring license","kind":"software","software_version":"1.0","license_type":"subscription","license_seats":"10","license_until":license_until}})
soft_id=software["id"]
soft_detail=call(r,"get_asset",{"org_id":a,"id":soft_id})
assert soft_detail["software_version"]=="1.0" and soft_detail["license_type"]=="subscription" and soft_detail["license_seats"]==10 and soft_detail["license_until"]==license_until
assert [x["id"] for x in call(r,"list_expiring_software",{"org_id":a})]==[soft_id]
call(r,"list_expiring_software",{"org_id":b},True)
# Shared REST/MCP expiring software service: stable ordered pagination over 100 rows.
lic_org=org("MCP license pagination","mcp-license-org")
lictok=api("/integrations/tokens",body={"scope_mode":"include","org_ids":[lic_org],"outside":False,"label":"license pagination","can_write":True,"days":1})
init(lictok["token"]);lt=lictok["token"]
license_rows=[]
for i in range(105):
    until=(datetime.date.today()+datetime.timedelta(days=1+(i%29))).isoformat()
    made=call(lt,"write_asset",{"org_id":lic_org,"action":"create","version":0,"request_key":f"mcp-license-page-{i}","fields":{"name":f"License {i:03d}","kind":"software","license_until":until}})
    license_rows.append((until,made["id"]))
expected_order=sorted(license_rows)
page1=call(lt,"list_expiring_software",{"org_id":lic_org})
page2=call(lt,"list_expiring_software",{"org_id":lic_org,"offset":100})
assert len(page1)==100 and len(page2)==5
assert [(x["license_until"],x["id"]) for x in page1]==expected_order[:100]
assert [(x["license_until"],x["id"]) for x in page2]==expected_order[100:]
assert call(lt,"list_expiring_software",{"org_id":lic_org,"offset":100})==page2
assert call(lt,"list_expiring_software",{"org_id":lic_org,"offset":200})==[]
call(lt,"list_expiring_software",{"org_id":lic_org,"offset":-1},True)
call(r,"list_expiring_software",{"org_id":lic_org},True)
rest_expiring=api("/inventory/software/expiring")
assert len(rest_expiring)==100
assert [(x["license_until"],x["id"]) for x in rest_expiring]==sorted((x["license_until"],x["id"]) for x in rest_expiring)
assert {x["id"] for x in rest_expiring}.issubset({x[1] for x in license_rows}|{soft_id})
api("/integrations/tokens/"+lictok["credential"]["id"]+"/revoke",body={})
rpc(lt,"tools/list",status=401)
# Component composition: targets, install, components, move out and dispose.
host=call(w,"write_asset",{"org_id":a,"action":"create","version":0,"request_key":"mcp-comp-host","fields":{"name":"MCP composition host","kind":"pc","allocation":"service","manufacturer":"HostCo"}})
host_id=host["id"]
comp=call(w,"write_asset",{"org_id":a,"action":"create","version":0,"request_key":"mcp-comp-disk","fields":{"name":"MCP disk","kind":"component","component_type":"disk","manufacturer":"DiskCo","serial_number":"MCP-DISK-1","allocation":"warehouse"}})
comp_id=comp["id"]
targets=call(r,"list_asset_targets",{"org_id":a,"id":comp_id,"q":"composition"})
assert [x["id"] for x in targets]==[host_id]
installed=call(w,"asset_lifecycle",{"org_id":a,"id":comp_id,"version":1,"request_key":"mcp-comp-install","action":"move","fields":{"target_id":host_id,"target_version":1}})
assert installed["version"]==2
host_detail=call(r,"get_asset",{"org_id":a,"id":host_id})
assert host_detail["component_count"]==1 and host_detail["version"]==2
assert [x["id"] for x in call(r,"list_asset_components",{"org_id":a,"id":host_id})]==[comp_id]
assert host_id not in [x["id"] for x in call(r,"list_asset_targets",{"org_id":a,"id":comp_id})]
moved=call(w,"asset_lifecycle",{"org_id":a,"id":comp_id,"version":2,"request_key":"mcp-comp-remove","action":"move","fields":{"source_version":2,"allocation":"reserve"}})
assert moved["version"]==3
comp_detail=call(r,"get_asset",{"org_id":a,"id":comp_id})
assert comp_detail["parent_id"] is None and comp_detail["allocation"]=="reserve"
assert call(r,"list_asset_components",{"org_id":a,"id":host_id})==[]
disposed=call(w,"asset_lifecycle",{"org_id":a,"id":comp_id,"version":3,"request_key":"mcp-comp-dispose","action":"dispose","fields":{"disposition":"sold","date":"2026-12-17","recipient":"Synthetic buyer","price":"10.00","currency":"RUB","sanitization":"recorded","notes":"sold via MCP"}})
assert disposed["version"]==4
comp_detail=call(r,"get_asset",{"org_id":a,"id":comp_id})
assert comp_detail["disposition"]=="sold" and comp_detail["disposition_on"]=="2026-12-17" and comp_detail["archived_at"] is None
assert call(r,"list_asset_history",{"org_id":a,"id":comp_id})[0]["snapshot"]["event"]["price"]=="10.00"
# Stock tools and transfer denial.
mat=call(w,"write_stock",{"org_id":a,"action":"create","version":0,"request_key":"mcp-stock","fields":{"name":"MCP cables","unit":"meter"}})["id"]
received={"org_id":a,"id":mat,"action":"receive","version":1,"request_key":"mcp-stock-in","fields":{"quantity":"10.5","date":"2026-12-17"}}
assert call(w,"write_stock",received)==call(w,"write_stock",received)
assert call(r,"get_stock",{"org_id":a,"id":mat})["quantity"] in ("10.500","10.5")
assert len(call(r,"get_stock",{"org_id":a,"id":mat,"view":"lots"}))==1
assert call(r,"list_stock",{"org_id":a,"q":"MCP cables"})[0]["id"]==mat
call(w,"write_stock",{**received,"action":"move","version":2,"request_key":"mcp-stock-cross","fields":{"quantity":"1","target_org_id":b}},True)
call(w,"write_stock",{**received,"action":"consume","version":2,"request_key":"mcp-stock-overdraw","fields":{"quantity":"11"}},True)
assert call(r,"get_stock",{"org_id":a,"id":mat})["quantity"] in ("10.500","10.5")
# Links: candidate search, kind/query filters and Vault exclusion.
linked=call(w,"write_asset",{**card,"request_key":"mcp-linked-asset"})["id"]
candidates=call(r,"list_asset_link_targets",{"org_id":a,"id":linked,"kind":"runbook","q":"Visible"})
assert [x["target_id"] for x in candidates]==[da]
call(r,"list_asset_link_targets",{"org_id":a,"id":linked,"kind":"vault"},True)
link_args={"org_id":a,"id":linked,"version":1,"target_id":da,"kind":"runbook","action":"add","request_key":"mcp-link"}
assert call(w,"write_asset_link",link_args)==call(w,"write_asset_link",link_args)
assert [x["target_id"] for x in call(r,"list_asset_links",{"org_id":a,"id":linked})]==[da]
assert [x["target_id"] for x in call(r,"list_asset_links",{"org_id":a,"id":linked,"kind":"runbook","q":"Visible"})]==[da]
assert call(r,"list_asset_links",{"org_id":a,"id":linked,"kind":"asset"})==[]
assert da not in [x["target_id"] for x in call(r,"list_asset_link_targets",{"org_id":a,"id":linked,"kind":"runbook"})]
call(w,"write_asset_link",{**link_args,"target_id":db,"version":2,"request_key":"mcp-link-cross"},True)
call(w,"write_asset_link",{**link_args,"action":"remove","version":2,"request_key":"mcp-link-remove"})
assert not call(r,"list_asset_links",{"org_id":a,"id":linked})
assert da in [x["target_id"] for x in call(r,"list_asset_link_targets",{"org_id":a,"id":linked,"kind":"runbook","q":"Visible"})]
# Seeded legacy duplicate identity conflicts are visible and resolved through write_asset.
conflict_org="30000000-0000-4000-8000-000000000316"
conflict_a="30000000-0000-4000-8000-000000000317";conflict_b="30000000-0000-4000-8000-000000000318"
ctok=api("/integrations/tokens",body={"scope_mode":"include","org_ids":[conflict_org],"outside":False,"label":"conflict fixture","can_write":True,"days":1})
init(ctok["token"]);ct=ctok["token"]
conflict_rows=call(ct,"list_assets",{"org_id":conflict_org})
assert {x["id"] for x in conflict_rows}=={conflict_a,conflict_b}
assert all(x["serial_conflict"] and x["inventory_conflict"] for x in conflict_rows)
conflict_detail=call(ct,"get_asset",{"org_id":conflict_org,"id":conflict_a})
assert conflict_detail["serial_conflict"] and conflict_detail["inventory_conflict"] and conflict_detail["manufacturer"]=="Acme"
resolved=call(ct,"write_asset",{"org_id":conflict_org,"id":conflict_a,"action":"update","version":1,"request_key":"mcp-conflict-resolve","fields":{"name":"Conflict card A resolved","kind":"server","manufacturer":"Acme","serial_number":"CONF-S-NEW","inventory_number":"CONF-I-NEW","allocation":"service","condition":"unknown","accounting":"unrecorded","obsolescence":"unknown","supplier":"","purchased_on":None,"warranty_until":None,"notes":""}})
assert resolved["version"]==2
resolved_detail=call(ct,"get_asset",{"org_id":conflict_org,"id":conflict_a})
assert not resolved_detail["serial_conflict"] and not resolved_detail["inventory_conflict"]
assert resolved_detail["serial_number"]=="CONF-S-NEW" and resolved_detail["inventory_number"]=="CONF-I-NEW"
other_detail=call(ct,"get_asset",{"org_id":conflict_org,"id":conflict_b})
assert not other_detail["serial_conflict"] and not other_detail["inventory_conflict"]
conflict_history=call(ct,"list_asset_history",{"org_id":conflict_org,"id":conflict_a})
assert any(h["action"]=="update" and h["actor_type"]=="user" for h in conflict_history)
dup_err=call_error(ct,"write_asset",{"org_id":conflict_org,"action":"create","version":0,"request_key":"mcp-conflict-dup","fields":{"name":"Conflict duplicate","kind":"server","manufacturer":"Acme","serial_number":"CONF-S-NEW","inventory_number":"CONF-I-NEW"}})
assert "duplicate serial number" in dup_err or "duplicate inventory number" in dup_err,dup_err
api("/integrations/tokens/"+ctok["credential"]["id"]+"/revoke",body={})
rpc(ct,"tools/list",status=401)
print("PASS: Inventory MCP assets, filters, composition, snapshots, conflicts, stock, links, idempotency and scope denial")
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
        data=urllib.parse.urlencode(fields,doseq=True).encode()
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
def consent(decision="allow",extra=None):
    query=urllib.parse.urlencode(q)
    content,_=exchange("/oauth/authorize?"+query,200,opener=browser)
    page=content.decode()
    csrf=html.unescape(re.search(r'name="csrf" value="([^"]+)"',page).group(1))
    canonical=html.unescape(re.search(r'name="request" value="([^"]+)"',page).group(1))
    fields={"request":canonical,"csrf":csrf,"org":a,"decision":decision}
    if extra:fields.update(extra)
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
assert len(rpc(access,"tools/list")["result"]["tools"])==61
assert call(access,"get_document",{"id":da})["body"]=="synthetic text A"
call(access,"get_document",{"id":db},True)
refresh_form={"grant_type":"refresh_token","client_id":cid,"resource":resource,"refresh_token":refresh,"scope":"runbooks:read"}
rotated=json.loads(exchange("/oauth/token",200,refresh_form)[0])
rpc(access,"tools/list",status=401)
assert len(rpc(rotated["access_token"],"tools/list")["result"]["tools"])==31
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
# Flexible scope and nullable expiration. Organization scopes and standalone
# permission are independent, and restrictions apply before pagination.
def flexible(mode,ids,outside=False,days=0,write=True):
    return api("/integrations/tokens",body={"scope_mode":mode,"org_ids":ids,"outside":outside,"label":"scope fixture","can_write":write,"days":days})
for days in (-1,1.5,999999999):
    api("/integrations/tokens",400,{"scope_mode":"all","org_ids":[],"outside":False,"label":"invalid days","can_write":False,"days":days})
all_scope=flexible("all",[],True,0)
assert all_scope["credential"]["expires_at"] is None
subset=flexible("include",[a,b],False,360)
assert subset["credential"]["expires_at"]
excluded=flexible("exclude",[b],False,30)
outside=flexible("none",[],True)
none=flexible("none",[],False)
for item in (all_scope,subset,excluded,outside,none):init(item["token"])
at,st,xt,ot,nt=[item["token"] for item in (all_scope,subset,excluded,outside,none)]
assert {x["id"] for x in call(st,"list_collections",{})}=={ca,cb}
assert ca in {x["id"] for x in call(xt,"list_collections",{})} and cb not in {x["id"] for x in call(xt,"list_collections",{})}
# An all-access token follows current membership and role; it grants no new rights.
member_client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
api("/accounts",body={"username":"mcp-member-fixture","display_name":"MCP member fixture","password":"synthetic-mcp-test-password","request_key":"mcp-member"})
request("/api/v1/auth/login",200,{"username":"mcp-member-fixture","password":"synthetic-mcp-test-password"},opener=member_client)
mt=request("/api/v1/integrations/tokens",200,{"scope_mode":"all","org_ids":[],"outside":False,"label":"live scope","can_write":True,"days":0},opener=member_client)["token"]
assert call(mt,"list_organizations",{})==[]
def member(role,expected):
    api("/organizations/"+a+"/members",body={"username":"mcp-member-fixture","role":role,"expected":expected})
member("viewer","none")
assert call(mt,"get_document",{"id":da})["body"]=="synthetic text A"
call(mt,"create_document",{"collection_id":ca,"title":"Denied","body":"x","request_key":"mcp-viewer-write"},True)
assert any(x["id"]==aid for x in call(mt,"list_assets",{"org_id":a}))
call(mt,"write_asset",{"org_id":a,"action":"create","version":0,"request_key":"mcp-viewer-asset","fields":{"name":"Denied viewer asset","kind":"pc"}},True)
call(mt,"list_asset_link_targets",{"org_id":a,"id":aid},True)
member("editor","viewer")
assert call(mt,"create_document",{"collection_id":ca,"title":"Member fixture","body":"x","request_key":"mcp-editor-write"})["revision"]==1
assert call(mt,"write_asset",{"org_id":a,"action":"create","version":0,"request_key":"mcp-editor-asset","fields":{"name":"Member asset","kind":"pc"}})["version"]==1
assert isinstance(call(mt,"list_asset_link_targets",{"org_id":a,"id":aid}),list)
member("none","editor")
call(mt,"get_document",{"id":da},True)
call(mt,"get_asset",{"org_id":a,"id":aid},True)
assert call(mt,"list_organizations",{})==[]
member("viewer","none")
assert call(mt,"get_document",{"id":da})["body"]=="synthetic text A"
assert call(mt,"get_asset",{"org_id":a,"id":aid})["id"]==aid
member("none","viewer")

call(xt,"get_document",{"id":db},True)
assert call(nt,"list_collections",{})==[] and call(nt,"list_organizations",{})==[]
shared=call(ot,"create_collection",{"scope_type":"shared","title":"MCP common fixture","request_key":"mcp-common-scope"})["id"]
shared_doc=call(ot,"create_document",{"collection_id":shared,"title":"MCP common document","body":"Shared MCP data","request_key":"mcp-common-doc"})["id"]
assert call(ot,"get_document",{"id":shared_doc})["body"]=="Shared MCP data"
# Same scope survives OAuth code exchange and refresh, including outside data.
flex_oauth=json.loads(exchange("/oauth/token",200,{**form,"code":consent(extra={"scope_mode":"exclude","org":[b],"outside":"1"})["code"][0]})[0])
fa=flex_oauth["access_token"]
init(fa)
assert call(fa,"get_document",{"id":da})["body"]=="synthetic text A"
assert call(fa,"get_document",{"id":shared_doc})["body"]=="Shared MCP data"
call(fa,"get_document",{"id":db},True)
fo=json.loads(exchange("/oauth/token",200,{**refresh_form,"refresh_token":flex_oauth["refresh_token"]})[0])
rpc(fa,"tools/list",status=401)
assert call(fo["access_token"],"get_document",{"id":shared_doc})["body"]=="Shared MCP data"
call(fo["access_token"],"get_document",{"id":db},True)
grants=[x for x in api("/integrations/tokens") if x["kind"]=="oauth" and not x["revoked_at"]]
assert len(grants)==1
api("/integrations/tokens/"+grants[0]["id"]+"/revoke",body={})
rpc(fo["access_token"],"tools/list",status=401)
print("PASS: flexible OAuth scopes persist across exchange and refresh")

call(st,"get_document",{"id":shared_doc},True)
call(ot,"get_document",{"id":da},True)
assert [x["id"] for x in call(ot,"list_collections",{})]==[shared]
assert shared in {x["id"] for x in call(at,"list_collections",{})}
assert {a,b} <= {x["id"] for x in call(at,"list_organizations",{"q":"MCP fixture"})}
neworg=call(at,"create_organization",{"name":"MCP created organization","request_key":"mcp-org-create"})["id"]
assert call(at,"create_organization",{"name":"MCP created organization","request_key":"mcp-org-create"})["id"]==neworg
call(st,"create_organization",{"name":"Denied org","request_key":"mcp-denied-org"},True)
rename={"id":neworg,"name":"MCP renamed organization","expected_name":"MCP created organization","request_key":"mcp-org-rename"}
assert call(at,"rename_organization",rename)==call(at,"rename_organization",rename)
call(at,"rename_organization",{**rename,"request_key":"mcp-org-stale"},True)
department=call(at,"create_directory_record",{"org_id":neworg,"kind":"department","name":"IT","request_key":"mcp-dir-dept"})["id"]
staff={"org_id":neworg,"kind":"staff","name":"Test employee","parent_id":department,"request_key":"mcp-dir-staff"}
record=call(at,"create_directory_record",staff)
assert call(at,"create_directory_record",staff)==record
assert call(at,"list_directory",{"org_id":neworg,"kind":"staff"})[0]["id"]==record["id"]
location=call(at,"create_directory_record",{"org_id":neworg,"kind":"location","name":"Server room","request_key":"mcp-room"})
assert call(at,"list_directory",{"org_id":neworg,"kind":"location","q":"Server"})[0]["id"]==location["id"]

call(st,"list_directory",{"org_id":neworg,"kind":"staff"},True)
call(at,"create_directory_record",{**staff,"org_id":a,"request_key":"mcp-cross-parent"},True)
changed=call(at,"update_directory_record",{**staff,"id":record["id"],"version":1,"name":"Updated employee","request_key":"mcp-dir-update"})
assert changed["version"]==2
call(at,"update_directory_record",{**staff,"id":record["id"],"version":1,"request_key":"mcp-dir-stale"},True)
# Broad credential can transfer; destination-only token must not see previous source snapshots.
move={"org_id":a,"id":aid,"version":1,"request_key":"mcp-asset-transfer","action":"transfer","fields":{"target_org_id":b,"children":[]}}
assert call(at,"asset_lifecycle",move)==call(at,"asset_lifecycle",move)
assert call(at,"get_asset",{"org_id":b,"id":aid})["org_id"]==b
bt=api("/integrations/tokens",body={"org_id":b,"label":"destination only","can_write":False,"days":1})
assert [x["action"] for x in call(bt["token"],"list_asset_history",{"org_id":b,"id":aid})]==["transfer_in"]
call(r,"get_asset",{"org_id":a,"id":aid},True)
api("/integrations/tokens/"+bt["credential"]["id"]+"/revoke",body={})
for item in (all_scope,subset,excluded,outside,none):api("/integrations/tokens/"+item["credential"]["id"]+"/revoke",body={})
rpc(at,"tools/list",status=401)
api("/organizations/"+neworg+"/change",body={"action":"archive"})
impact=api("/runbooks/purge-impact?id="+neworg)
api("/organizations/"+neworg+"/purge",body={"mode":"delete","confirmation":neworg,"snapshot":impact["snapshot"]})
print("PASS: flexible token scopes, nullable expiry, organization/directory tools, standalone direct-ID isolation and version conflicts")

api("/integrations/tokens/"+ro["credential"]["id"]+"/revoke",body={})
rpc(r,"tools/list",status=401)
api("/organizations/"+a+"/change",body={"action":"archive"})
rpc(w,"tools/list",status=401)
api("/organizations/"+a+"/change",body={"action":"restore"})
rpc(w,"tools/list",status=401)
for o in (a,b,conflict_org,lic_org):
    api("/organizations/"+o+"/change",body={"action":"archive"})
    impact=api("/runbooks/purge-impact?id="+o)
    api("/organizations/"+o+"/purge",body={"mode":"delete","confirmation":o,"snapshot":impact["snapshot"]})
print("PASS: MCP HTTP handshake, scoped tools, tenant isolation, read/write, revision history, replay, revocation and purge")
