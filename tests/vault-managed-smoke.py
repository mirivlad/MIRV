"""Only synthetic credentials in an isolated test stack."""
import http.cookiejar,json,os,sys,urllib.request,urllib.error
base=os.environ["MIRV_TEST_BASE"]+"/api/v1"
origin=os.environ["MIRV_PUBLIC_ORIGIN"]
client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def req(path,status=200,body=None):
    data=None;headers={}
    if body is not None:
        data=json.dumps(body).encode()
        headers={"Content-Type":"application/json","Origin":origin,"X-MIRV-CSRF":"1"}
    try:r=client.open(urllib.request.Request(base+path,data=data,headers=headers),timeout=15)
    except urllib.error.HTTPError as e:r=e
    with r:
        out=json.load(r)
        assert r.status==status,(path,r.status,list(out) if isinstance(out,dict) else type(out))
        return out
req("/auth/login",body={"username":"rootadmin","password":os.environ["MIRV_TEST_ADMIN_PASSWORD"]})
mode=sys.argv[1]
status=req("/vault/status")
if mode=="create":
    assert status=={"configured":False,"state":"not_configured","can_initialize":True},status
    req("/vault/initialize",400,{"confirmed":False})
    assert req("/vault/initialize",body={"confirmed":True})["configured"]
    assert req("/vault/initialize",body={"confirmed":True})["configured"]
elif mode=="blocked":
    assert not status["configured"] and status["state"]=="key_error" and not status["can_initialize"],status
    req("/vault/initialize",409,{"confirmed":True})
    req("/vault/catalog",503)
    print("PASS: missing/wrong root blocked, no automatic replacement")
    sys.exit(0)
else:
    assert status["configured"] and status["state"]=="ready",status
org=req("/organizations",body={"name":"Managed Vault fixture","request_key":"managed-vault-org"})["id"]
id="9cc27b17-eaf9-4dfc-b6ad-1343e204bbee"
if mode=="create":
    req("/vault/write",body={"org_id":org,"id":id,"label":"Managed fixture","revision":0,"fields":[{"name":"password","value":"synthetic-managed-value"}]})
if mode=="create":
    asset=req("/inventory/write",body={"org_id":org,"action":"create","version":0,"request_key":"managed-linked-asset","fields":{"name":"Managed Vault host","kind":"server"}})["id"]
    req("/inventory/link",body={"id":asset,"version":1,"target_id":id,"kind":"vault","action":"add","request_key":"managed-vault-link"})
else:
    asset=req("/inventory/assets?org="+org+"&q=Managed%20Vault%20host")[0]["id"]
linked=req("/inventory/assets/"+asset+"/links")
assert len(linked)==1 and linked[0]["target_id"]==id and linked[0]["kind"]=="vault"
assert "synthetic-managed-value" not in json.dumps(linked) and "envelope" not in json.dumps(linked)
rows=req("/vault/catalog")
assert any(r["id"]==id and r["org_id"]==org for r in rows)
assert "synthetic-managed-value" not in json.dumps(rows)
record=req("/vault/reveal",body={"org_id":org,"id":id,"purpose":"view"})
assert record["fields"]==[{"name":"password","value":"synthetic-managed-value"}]
print("PASS: managed Vault initialization/readback" if mode=="create" else "PASS: restored/rotated Vault decrypts original nonempty record")
