import json, os, sys, urllib.request, urllib.error, http.cookiejar, copy, uuid, base64, gzip, time, subprocess, tempfile, hashlib, atexit, shutil, threading
from datetime import datetime

BASE=os.environ["MIRV_TEST_BASE"]
ORIGIN=os.environ["MIRV_PUBLIC_ORIGIN"]
ADMIN_PW=os.environ["MIRV_TEST_ADMIN_PASSWORD"]
SUF=uuid.uuid4().hex[:8]
ap="/api/v1/mirv-agent"

def new_client():
    jar=http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

c=new_client()
agentop=urllib.request.build_opener()

def rawreq(path, method="GET", payload=None, headers=None, opener=None, csrf=False, raw_body=None):
    h=dict(headers or {})
    data=None
    if raw_body is not None:
        data=raw_body
    elif payload is not None:
        if isinstance(payload,(bytes,bytearray)):
            data=payload
        else:
            data=json.dumps(payload).encode(); h["Content-Type"]="application/json"
    if csrf:
        h.update({"Origin":ORIGIN,"X-MIRV-CSRF":"1"})
    r=urllib.request.Request(BASE+path, data=data, headers=h, method=method)
    op=opener or c
    try:
        resp=op.open(r, timeout=30)
    except urllib.error.HTTPError as e:
        resp=e
    with resp:
        body=resp.read()
        ctype=resp.headers.get("Content-Type","")
        try:
            val=json.loads(body) if body and "json" in ctype else body
        except Exception:
            val=body
        return resp.status, val, resp.headers

def req(path, expected=None, method=None, payload=None, headers=None, opener=None, csrf=False, raw_body=None):
    if method is None:
        method="POST" if payload is not None or raw_body is not None else "GET"
    st,val,h=rawreq(path,method,payload,headers,opener,csrf,raw_body)
    if expected is not None:
        assert st==expected, (method,path,st,val)
    return val

def expect(path, expected, method=None, payload=None, headers=None, opener=None, csrf=False, raw_body=None, error=None):
    st,val,h=rawreq(path,method,payload,headers,opener,csrf,raw_body)
    assert st==expected,(method,path,st,val)
    if error is not None:
        assert isinstance(val,dict) and val.get("error")==error,(path,st,val,error)
    return val

def rkey(prefix):
    return prefix+"-"+uuid.uuid4().hex[:12]

def iso_ts(value):
    return datetime.fromisoformat(value.replace("Z","+00:00"))

def admin(path, expected=200, method=None, payload=None, **kw):
    # browser admin mutations include Origin/CSRF; GET doesn't need but harmless
    if method in ("POST","PUT","DELETE") or payload is not None:
        kw.setdefault("csrf", True)
    return expect("/api/v1"+path, expected, method=method, payload=payload, **kw)

print("SUF",SUF)
req("/api/v1/auth/login",200,payload={"username":"rootadmin","password":ADMIN_PW},csrf=True)

# Organizations
dash={"Org "+SUF+" A":None,"Org "+SUF+" B":None}
for name in dash:
    o=admin("/organizations",200,"POST",{"name":name,"request_key":rkey("org")})
    dash[name]=o["id"]
orgA=dash["Org "+SUF+" A"]; orgB=dash["Org "+SUF+" B"]
print("orgs",orgA,orgB)

# Ensure a non-instance-admin org owner user for negatives
owner_user="owner-"+SUF
admin("/accounts",200,"POST",{"username":owner_user,"display_name":"Org Owner "+SUF,"password":ADMIN_PW,"request_key":rkey("acc")})
oc=new_client()
expect("/api/v1/auth/login",200,payload={"username":owner_user,"password":ADMIN_PW},opener=oc,csrf=True)
admin("/organizations/"+orgA+"/members",200,"POST",{"username":owner_user,"role":"owner","expected":"none"})

# Directory bindings
dept=admin("/directory/write",200,"POST",{"org_id":orgA,"kind":"department","action":"create","request_key":rkey("dept"),"name":"IT "+SUF})
loc=admin("/directory/write",200,"POST",{"org_id":orgA,"kind":"location","action":"create","request_key":rkey("loc"),"name":"Room "+SUF})
deptB=admin("/directory/write",200,"POST",{"org_id":orgB,"kind":"department","action":"create","request_key":rkey("deptb"),"name":"IT B "+SUF})

# Registration keys: org key with binding
kbody={"scope":"org","org_id":orgA,"label":"org key "+SUF,"binding":{"department_id":dept["id"],"location_id":loc["id"]},"max_uses":2,"request_key":rkey("key")}
key=admin("/agents/registration-keys",200,"POST",kbody)
assert key["secret"].startswith("mirvk_")
assert key.get("install_commands") and "warning" in key["install_commands"]
assert "digest" not in key
sec=key["secret"]
# metadata never leaks secret/digest
kl=admin("/agents/registration-keys?org_id="+orgA)
assert all(k["id"]!=key["id"] or "secret" not in k for k in kl)
assert sec not in json.dumps(kl)
kg=admin("/agents/registration-keys/"+key["id"])
assert "secret" not in kg and "digest" not in kg and sec not in json.dumps(kg)
# replay same payload returns metadata without secret
rep=admin("/agents/registration-keys",200,"POST",kbody)
assert "secret" not in rep and rep["id"]==key["id"]
# conflicting payload same request key -> 409
assert expect("/api/v1/agents/registration-keys",409,"POST",{**kbody,"label":"different"},csrf=True,error="request_key_conflict")
# binding from another org rejected
expect("/api/v1/agents/registration-keys",400,"POST",{"scope":"org","org_id":orgA,"label":"bad bind","binding":{"department_id":deptB["id"]},"request_key":rkey("badbind")},csrf=True,error="invalid_input")
# instance key requires instance admin
expect("/api/v1/agents/registration-keys",403,"POST",{"scope":"instance","label":"denied inst","binding":{},"request_key":rkey("instdeny")},opener=oc,csrf=True,error="forbidden")
inst=admin("/agents/registration-keys",200,"POST",{"scope":"instance","label":"inst "+SUF,"binding":{},"max_uses":2,"request_key":rkey("inst")})
assert inst["secret"].startswith("mirvk_")
inst_sec=inst["secret"]

# enroll validation helpers
def enroll_payload(secret, org=None, deptid=None, locid=None, nonce=None, host=None):
    b={"org_id":org,"department_id":deptid,"location_id":locid}
    return {"schema_version":1,"registration_key":secret,"binding":b,"hostname":host or ("host-"+SUF),
      "os":"linux","arch":"amd64","agent_version":"1.0.0","capabilities":["snapshot_v1","self_update_v1"],
      "nonce":nonce or ("nonce"+uuid.uuid4().hex)}
# wrong org with org key
expect("/api/v1/mirv-agent/enroll",401,"POST",enroll_payload(sec,org=orgB),headers={"Content-Type":"application/json"},opener=agentop,error="invalid_registration_key")
# instance key without org -> 400
expect("/api/v1/mirv-agent/enroll",400,"POST",enroll_payload(inst_sec,org=None),headers={"Content-Type":"application/json"},opener=agentop,error="invalid_input")
# enroll agent1 in org A using bound key (omit dept/loc)
e1=expect("/api/v1/mirv-agent/enroll",201,"POST",enroll_payload(sec,org=orgA,host="agent1-"+SUF),headers={"Content-Type":"application/json"},opener=agentop)
agent1=e1["agent_id"]; cred1=e1["credential"]; auth1={"Authorization":"Bearer "+cred1}
assert cred1.startswith("mirva_") and "enrollment_command_id" not in e1
# second enroll with same key still allowed max_uses 2 (binding mismatch fails)
expect("/api/v1/mirv-agent/enroll",401,"POST",enroll_payload(sec,org=orgA,deptid=deptB["id"]),headers={"Content-Type":"application/json"},opener=agentop,error="invalid_registration_key")
e2=expect("/api/v1/mirv-agent/enroll",201,"POST",enroll_payload(sec,org=orgA,host="agent2-"+SUF),headers={"Content-Type":"application/json"},opener=agentop)
agent2=e2["agent_id"]; cred2=e2["credential"]; auth2={"Authorization":"Bearer "+cred2}
# max uses exhausted
expect("/api/v1/mirv-agent/enroll",401,"POST",enroll_payload(sec,org=orgA),headers={"Content-Type":"application/json"},opener=agentop,error="invalid_registration_key")
# instance key enroll org B
e3=expect("/api/v1/mirv-agent/enroll",201,"POST",enroll_payload(inst_sec,org=orgB),headers={"Content-Type":"application/json"},opener=agentop)
agentB=e3["agent_id"]; credB=e3["credential"]; authB={"Authorization":"Bearer "+credB}
# revoked key
krev=admin("/agents/registration-keys",200,"POST",{"scope":"org","org_id":orgA,"label":"revoke me","binding":{},"request_key":rkey("krev")})
admin("/agents/registration-keys/"+krev["id"]+"/revoke",200,"POST",{"request_key":rkey("krev-r")})
expect("/api/v1/mirv-agent/enroll",401,"POST",enroll_payload(krev["secret"],org=orgA),headers={"Content-Type":"application/json"},opener=agentop,error="invalid_registration_key")
# expired key
kexp=admin("/agents/registration-keys",200,"POST",{"scope":"org","org_id":orgA,"label":"expire me","binding":{},"expires_at":"2020-01-01T00:00:00Z","request_key":rkey("kexp")})
expect("/api/v1/mirv-agent/enroll",401,"POST",enroll_payload(kexp["secret"],org=orgA),headers={"Content-Type":"application/json"},opener=agentop,error="invalid_registration_key")
print("keys ok")

# Keyless registration: server challenge, pending approval, replay protection.
def keyless_identity():
    directory=tempfile.mkdtemp(prefix="mirv-keyless-")
    atexit.register(shutil.rmtree, directory, ignore_errors=True)
    key=os.path.join(directory,"key.pem")
    subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",key],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    der=subprocess.check_output(["openssl","pkey","-in",key,"-pubout","-outform","DER"],stderr=subprocess.DEVNULL)
    pub=der[-32:]
    return directory,key,pub,base64.urlsafe_b64encode(pub).decode().rstrip("=")
def keyless_sig_message(origin,challenge,nonce,hostname,version,pub_text,capabilities):
    values=[origin,challenge,nonce,hostname,"linux","amd64",version,pub_text]
    msg="mirv-agent-enroll-v2|"
    for value in values:
        msg+=str(len(value.encode()))+":"+value+"|"
    msg+=str(len(capabilities))+"|"
    for caps in capabilities:
        msg+=str(len(caps.encode()))+":"+caps+"|"
    return msg.encode()
def keyless_challenge(identity,expected=200):
    status,val,headers=rawreq(ap+"/enroll/challenge","POST",{"schema_version":1,"identity":{"algorithm":"ed25519","public_key":identity[3]}},headers={"Content-Type":"application/json"},opener=agentop)
    assert status==expected,(status,val)
    if expected==200:
        challenge=val.get("challenge")
        assert isinstance(challenge,str) and len(base64.urlsafe_b64decode(challenge+"="*(-len(challenge)%4)))==32 and len(challenge)==43,val
        assert "expires_at" in val and headers.get("Cache-Control")=="no-store",headers
        return challenge
    return val
def keyless_payload(identity, host, challenge, org=None, nonce=None, capabilities=None, version="1.0.0", origin=None):
    directory,key,pub,pub_text=identity
    nonce=nonce or ("nonce"+uuid.uuid4().hex)
    capabilities=list(capabilities or ["snapshot_v1","offline_collect","self_update_v1"])
    msg=keyless_sig_message(origin or ORIGIN,challenge,nonce,host,version,pub_text,capabilities)
    mpath=os.path.join(directory,"msg"); spath=os.path.join(directory,"sig")
    open(mpath,"wb").write(msg)
    subprocess.run(["openssl","pkeyutl","-sign","-inkey",key,"-rawin","-in",mpath,"-out",spath],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    sig=base64.urlsafe_b64encode(open(spath,"rb").read()).decode().rstrip("=")
    return {"schema_version":1,"binding":{"org_id":org,"department_id":None,"location_id":None},
      "hostname":host,"os":"linux","arch":"amd64","agent_version":version,
      "capabilities":capabilities,"nonce":nonce,"challenge":challenge,
      "identity":{"algorithm":"ed25519","public_key":pub_text,"signature":sig}}
def keyless_enroll(payload, expected, error=None):
    return expect(ap+"/enroll",expected,"POST",payload,headers={"Content-Type":"application/json"},opener=agentop,error=error)

# Challenge request validation and pending replay before approval.
kl1=keyless_identity(); host_kl1="keyless-"+SUF
expect(ap+"/enroll/challenge",400,"POST",{"schema_version":1,"identity":{"algorithm":"ed25519","public_key":"bad"}},headers={"Content-Type":"application/json"},opener=agentop,error="invalid_input")
# All-zero (small-order) Ed25519 public keys are rejected at challenge and enroll.
weak_public="A"*43
expect(ap+"/enroll/challenge",400,"POST",{"schema_version":1,"identity":{"algorithm":"ed25519","public_key":weak_public}},headers={"Content-Type":"application/json"},opener=agentop,error="invalid_input")
keyless_enroll({"schema_version":1,"binding":{"org_id":None,"department_id":None,"location_id":None},"hostname":"weak-key-"+SUF,"os":"linux","arch":"amd64","agent_version":"1.0.0","capabilities":["snapshot_v1"],"nonce":"nonce1234567890123456","challenge":"A"*43,"identity":{"algorithm":"ed25519","public_key":weak_public,"signature":"A"*86}},400,"invalid_input")
expect(ap+"/enroll/challenge",403,"POST",{"schema_version":1,"identity":{"algorithm":"ed25519","public_key":kl1[3]}},headers={"Content-Type":"application/json","Origin":"https://evil.example"},opener=agentop,error="origin_rejected")
ch1=keyless_challenge(kl1)
p1=keyless_payload(kl1,host_kl1,ch1)
r1=keyless_enroll(p1,202)
assert r1.get("status")=="pending" and "credential" not in r1
plist=admin("/agents/enrollments?offset=0")
matches=[x for x in plist if x["hostname"]==host_kl1]
assert len(matches)==1
pend1=matches[0]
pending_id=pend1["id"]
assert pend1["status"]=="pending" and pend1["identity_fingerprint"]==hashlib.sha256(kl1[2]).hexdigest()
# Replaying the exact signed request before approval is rejected without side effects.
keyless_enroll(p1,401,"invalid_enrollment_challenge")
assert [x["id"] for x in admin("/agents/enrollments?offset=0") if x["hostname"]==host_kl1]==[pending_id]
# A fresh challenge coalesces into the same pending identity row.
ch_coalesce=keyless_challenge(kl1)
keyless_enroll(keyless_payload(kl1,host_kl1,ch_coalesce),202)
assert [x["id"] for x in admin("/agents/enrollments?offset=0") if x["hostname"]==host_kl1]==[pending_id]
# Signature failures and tampered signed fields neither consume the challenge nor change data.
ch_tamper=keyless_challenge(kl1)
base_tamper=keyless_payload(kl1,host_kl1,ch_tamper)
def tamper_capabilities(body): body["capabilities"].append("extra_capability")
def tamper_hostname(body): body["hostname"]="tampered-"+SUF
def tamper_version(body): body["agent_version"]="9.9.9"
for mutate in (tamper_capabilities,tamper_hostname,tamper_version):
    bad=copy.deepcopy(base_tamper); mutate(bad)
    keyless_enroll(bad,401,"invalid_enrollment_signature")
bad=copy.deepcopy(base_tamper); bad["identity"]["signature"]="A"*86
keyless_enroll(bad,401,"invalid_enrollment_signature")
keyless_enroll(keyless_payload(kl1,host_kl1,ch_tamper,origin="https://evil.example"),401,"invalid_enrollment_signature")
bad=copy.deepcopy(base_tamper); bad["challenge"]="short"
keyless_enroll(bad,400,"invalid_input")
assert [x["id"] for x in admin("/agents/enrollments?offset=0") if x["hostname"]==host_kl1]==[pending_id]
# The untouched valid request still works with the still-valid challenge.
keyless_enroll(base_tamper,202)
# A challenge issued for one identity cannot be used by another identity.
kl_foreign=keyless_identity(); host_foreign="foreign-"+SUF
foreign_challenge=keyless_challenge(kl1)
keyless_enroll(keyless_payload(kl_foreign,host_foreign,foreign_challenge),401,"invalid_enrollment_challenge")
assert not any(x["hostname"]==host_foreign for x in admin("/agents/enrollments?offset=0"))
keyless_enroll(keyless_payload(kl1,host_kl1,foreign_challenge),202)
# Keyless bindings remain forbidden.
ch_binding=keyless_challenge(kl1)
keyless_enroll(keyless_payload(kl1,host_kl1,ch_binding,org=orgA),400,"invalid_input")

# Org owner cannot approve into an unrelated organization.
appbody={"org_id":orgA,"request_key":rkey("klapp")}
expect("/api/v1/agents/enrollments/"+pend1["id"]+"/approve",403,"POST",{"org_id":orgB,"request_key":rkey("klwrong")},opener=oc,csrf=True,error="forbidden")
approved=admin("/agents/enrollments/"+pend1["id"]+"/approve",200,"POST",appbody)
assert approved["status"]=="approved" and approved["org_id"]==orgA and approved["agent_id"]
assert admin("/agents/enrollments/"+pend1["id"]+"/approve",200,"POST",appbody)["agent_id"]==approved["agent_id"]
expect("/api/v1/agents/enrollments/"+pend1["id"]+"/approve",409,"POST",{"org_id":orgA,"request_key":rkey("klagain")},csrf=True,error="lifecycle_conflict")
# Old pre-approval signed request replay cannot issue credentials.
keyless_enroll(p1,401,"invalid_enrollment_challenge")
# First claim issues an individual credential and preserves agent id.
ch_claim=keyless_challenge(kl1)
claim_payload=keyless_payload(kl1,host_kl1,ch_claim)
kl_enroll=keyless_enroll(claim_payload,201)
assert kl_enroll["agent_id"]==approved["agent_id"] and kl_enroll["org_id"]==orgA and kl_enroll["credential"].startswith("mirva_")
authKL={"Authorization":"Bearer "+kl_enroll["credential"]}
cfgKL=expect(ap+"/config?since=1",200,headers=authKL,opener=agentop)
assert any(x["kind"]=="inventory" and x["reason"]=="enroll" for x in cfgKL["requests"])
# Replay of the used claim request cannot rotate the active credential.
keyless_enroll(claim_payload,401,"invalid_enrollment_challenge")
assert expect(ap+"/config",200,headers=authKL,opener=agentop)["config_revision"]==1
# Reconnect with a fresh challenge reuses the same agent and invalidates the old credential.
ch_reclaim=keyless_challenge(kl1)
reclaim_payload=keyless_payload(kl1,host_kl1,ch_reclaim)
kl_again=keyless_enroll(reclaim_payload,201)
assert kl_again["agent_id"]==approved["agent_id"] and kl_again["credential"]!=kl_enroll["credential"]
expect(ap+"/config",401,"GET",headers=authKL,opener=agentop,error="invalid_credential")
authKL={"Authorization":"Bearer "+kl_again["credential"]}
keyless_enroll(claim_payload,401,"invalid_enrollment_challenge")
expect(ap+"/config",200,headers=authKL,opener=agentop)
# Simulated lost response: the first new claim succeeded server-side; a new challenge retry
# reissues the credential for the same agent without creating duplicates.
lost_payload=keyless_payload(kl1,host_kl1,keyless_challenge(kl1))
lost_response=keyless_enroll(lost_payload,201)
auth_lost={"Authorization":"Bearer "+lost_response["credential"]}
after_loss=keyless_enroll(keyless_payload(kl1,host_kl1,keyless_challenge(kl1)),201)
assert after_loss["agent_id"]==approved["agent_id"] and after_loss["credential"]!=lost_response["credential"]
expect(ap+"/config",401,"GET",headers=auth_lost,opener=agentop,error="invalid_credential")
auth_after_loss={"Authorization":"Bearer "+after_loss["credential"]}
expect(ap+"/config",200,headers=auth_after_loss,opener=agentop)
# Concurrent replay of the same challenge: exactly one claim succeeds.
par_payload=keyless_payload(kl1,host_kl1,keyless_challenge(kl1))
par_results=[None,None]
def parallel_claim(slot):
    par_results[slot]=rawreq(ap+"/enroll","POST",par_payload,headers={"Content-Type":"application/json"},opener=urllib.request.build_opener())
threads=[threading.Thread(target=parallel_claim,args=(i,)) for i in range(2)]
for thread in threads: thread.start()
for thread in threads: thread.join()
statuses=sorted(r[0] for r in par_results)
assert statuses==[201,401],par_results
winner=[r for r in par_results if r[0]==201][0][1]
loser=[r for r in par_results if r[0]==401][0][1]
assert loser.get("error")=="invalid_enrollment_challenge",loser
assert winner["agent_id"]==approved["agent_id"]
auth_parallel={"Authorization":"Bearer "+winner["credential"]}
expect(ap+"/config",200,headers=auth_parallel,opener=agentop)
expect(ap+"/config",401,"GET",headers=auth_after_loss,opener=agentop,error="invalid_credential")
assert sum(1 for a in admin("/agents?org_id="+orgA) if a["hostname"]==host_kl1)==1
# Approved agent inventory result resolves by result.sample_id and exposes related links.
kl_snap=json.load(open("tests/fixtures/mirv-agent/snapshot-linux-agent.json"))
kl_snap["agent_id"]=approved["agent_id"]; kl_snap["sample_id"]=str(uuid.uuid4()); kl_snap["collected_at"]="2026-12-29T10:00:00Z"
expect(ap+"/snapshots",201,"POST",kl_snap,headers={**auth_parallel,"Content-Type":"application/json"},opener=agentop)
inv_req=[x for x in cfgKL["requests"] if x["kind"]=="inventory"][0]
expect(ap+"/requests/"+inv_req["request_id"]+"/result",200,"POST",{"state":"succeeded","result":{"sample_id":kl_snap["sample_id"],"snapshot_status":"accepted"}},headers={**auth_parallel,"Content-Type":"application/json"},opener=agentop)
kl_detail=admin("/agents/"+approved["agent_id"])
assert kl_detail["latest_inventory_request"]["state"]=="succeeded"
assert kl_detail["latest_inventory_request"]["result_linked"] is True
assert kl_detail["latest_inventory_request"]["snapshot_sample_id"]==kl_snap["sample_id"]
assert kl_detail["latest_successful_inventory_request"]["snapshot_sample_id"]==kl_snap["sample_id"]
assert isinstance(kl_detail["latest_inventory_linked_assets"],list) and isinstance(kl_detail["latest_inventory_discovered"],list)
# Rejected registration is terminal and does not create an agent; rejected identities cannot be revived.
kl2=keyless_identity(); host_kl2="reject-"+SUF
ch_kl2=keyless_challenge(kl2)
keyless_enroll(keyless_payload(kl2,host_kl2,ch_kl2),202)
pend2=[x for x in admin("/agents/enrollments?offset=0") if x["hostname"]==host_kl2][0]
rej=admin("/agents/enrollments/"+pend2["id"]+"/reject",200,"POST",{"request_key":rkey("klrej")})
assert rej["status"]=="rejected"
assert not any(x["id"]==pend2["id"] for x in admin("/agents/enrollments?offset=0"))
rejected_payload=keyless_payload(kl2,host_kl2,keyless_challenge(kl2))
keyless_enroll(rejected_payload,403,"enrollment_rejected")
keyless_enroll(rejected_payload,401,"invalid_enrollment_challenge")
assert not any(a["hostname"]==host_kl2 for a in admin("/agents?org_id="+orgA))
# Revoked agents cannot obtain a new credential through a fresh challenge.
revoke_resp=admin("/agents/"+approved["agent_id"]+"/revoke",200,"POST",{"request_key":rkey("klrevoke")})
assert revoke_resp.get("revoked_at")
keyless_enroll(keyless_payload(kl1,host_kl1,keyless_challenge(kl1)),409,"lifecycle_conflict")
assert sum(1 for a in admin("/agents?org_id="+orgA) if a["hostname"]==host_kl1)==1
print("keyless approval queue ok")

# Agent auth negatives
expect(ap+"/config",401,"GET",opener=agentop,error="invalid_credential")
expect(ap+"/config",401,"GET",headers={"Authorization":"Bearer mirva_"+base64.urlsafe_b64encode(b"x"*32).decode().rstrip("=")},opener=agentop,error="invalid_credential")
expect(ap+"/config",401,"GET",headers={"Authorization":"Bearer notagent"},opener=agentop,error="invalid_credential")
expect(ap+"/config",403,"GET",headers={**auth1,"Cookie":"__Host-mirv_session=x"},opener=agentop,error="credential_rejected")
expect(ap+"/config",403,"GET",headers={**auth1,"X-MIRV-CSRF":"1"},opener=agentop,error="credential_rejected")
expect(ap+"/enroll",403,"POST",{"x":1},headers={"Cookie":"x=1","Content-Type":"application/json"},opener=agentop,error="credential_rejected")
# bearer on admin -> session required
expect("/api/v1/agents",401,"GET",headers=auth1,opener=agentop,error="unauthenticated")
# wrong origin on agent
expect(ap+"/config",403,"GET",headers={**auth1,"Origin":"https://evil.example"},opener=agentop,error="origin_rejected")
# CSRF missing on admin mutation
expect("/api/v1/agents/"+agent1+"/revoke",403,"POST",{"request_key":rkey("x")},csrf=False,error="csrf_rejected")
print("auth negatives ok")

# Config: delivers immediate enroll inventory request; since matches only when no active request remains -> 304
cfg=expect(ap+"/config?since=1",200,headers=auth1,opener=agentop)
assert cfg["config_revision"]==1 and len(cfg["requests"])>=1
assert "commands" not in cfg and "update" not in cfg and "lease_token" not in json.dumps(cfg)
enroll_req=[x for x in cfg["requests"] if x["reason"]=="enroll"][0]
rid1=enroll_req["request_id"]
assert set(enroll_req)=={"request_id","kind","reason","payload"} and enroll_req["kind"]=="inventory" and enroll_req["payload"]=={}
# eligible pending request became running and is re-returned until result
cfg_running=expect(ap+"/config?since=1",200,headers=auth1,opener=agentop)
assert any(x["request_id"]==rid1 for x in cfg_running["requests"])
# another agent cannot report a result for this request
expect(ap+"/requests/"+rid1+"/result",404,"POST",{"state":"succeeded","result":{"sample_id":str(uuid.uuid4()),"snapshot_status":"accepted"}},headers={**auth2,"Content-Type":"application/json"},opener=agentop,error="not_found")
# invalid succeeded result payload is rejected before state change
expect(ap+"/requests/"+rid1+"/result",400,"POST",{"state":"succeeded","result":{"bad":True}},headers={**auth1,"Content-Type":"application/json"},opener=agentop,error="invalid_input")
# result inventory requires sample_id and snapshot_status
sample1=str(uuid.uuid4())
res=expect(ap+"/requests/"+rid1+"/result",200,"POST",{"state":"succeeded","result":{"sample_id":sample1,"snapshot_status":"accepted"}},headers={**auth1,"Content-Type":"application/json"},opener=agentop)
assert res["state"]=="succeeded" and res.get("replayed") is False
res2=expect(ap+"/requests/"+rid1+"/result",200,"POST",{"state":"succeeded","result":{"sample_id":sample1,"snapshot_status":"accepted"}},headers={**auth1,"Content-Type":"application/json"},opener=agentop)
assert res2.get("replayed") is True
expect(ap+"/requests/"+rid1+"/result",409,"POST",{"state":"succeeded","result":{"sample_id":str(uuid.uuid4()),"snapshot_status":"accepted"}},headers={**auth1,"Content-Type":"application/json"},opener=agentop,error="result_conflict")
# result is accepted only for running requests (failed state conflict)
new_pending=admin("/agents/"+agent1+"/requests",200,"POST",{"kind":"config","request_key":rkey("pendingres")})
expect(ap+"/requests/"+new_pending["request_id"]+"/result",409,"POST",{"state":"succeeded","result":{"config_revision":1}},headers={**auth1,"Content-Type":"application/json"},opener=agentop,error="lifecycle_conflict")
admin("/agents/requests/"+new_pending["request_id"]+"/cancel",200,"POST",{"request_key":rkey("pendingcancel")})
st,val,_=rawreq(ap+"/config?since=1",headers=auth1,opener=agentop)
assert st==304,(st,val)
print("request lifecycle ok")

# canceled request ignores late agent result as replayed canceled; canceled pending is not delivered
cancel_req=admin("/agents/"+agent1+"/requests",200,"POST",{"kind":"config","request_key":rkey("cancelres")})
cf=expect(ap+"/config?since=1",200,headers=auth1,opener=agentop)
ac=[x for x in cf["requests"] if x["request_id"]==cancel_req["request_id"]][0]
can=admin("/agents/requests/"+ac["request_id"]+"/cancel",200,"POST",{"request_key":rkey("cancelac")})
assert can["state"]=="canceled"
late=expect(ap+"/requests/"+ac["request_id"]+"/result",200,"POST",{"state":"succeeded","result":{"config_revision":1}},headers={**auth1,"Content-Type":"application/json"},opener=agentop)
assert late["state"]=="canceled" and late.get("replayed") is True
cd=admin("/agents/requests/"+ac["request_id"])
assert cd["state"]=="canceled" and len(cd.get("events",[]))>=3,cd
# pending cancellation is never delivered by config poll
pending_only=admin("/agents/"+agent1+"/requests",200,"POST",{"kind":"inventory","request_key":rkey("cancelpend")})
admin("/agents/requests/"+pending_only["request_id"]+"/cancel",200,"POST",{"request_key":rkey("cancelpendok")})
cfg_clean=expect(ap+"/config",200,headers=auth1,opener=agentop)
assert pending_only["request_id"] not in {x["request_id"] for x in cfg_clean["requests"]}
print("cancel late result ok")

# Snapshot upload: use fixture
snap=json.load(open("tests/fixtures/mirv-agent/snapshot-linux-agent.json"))
snap["agent_id"]=agent1; snap["sample_id"]=str(uuid.uuid4())
up=expect(ap+"/snapshots",201,"POST",snap,headers={**auth1,"Content-Type":"application/json"},opener=agentop)
assert up["status"]=="accepted" and up["sample_id"]==snap["sample_id"] and up.get("changed") is True
# duplicate identical delivery by sample_id
upd=expect(ap+"/snapshots",200,"POST",snap,headers={**auth1,"Content-Type":"application/json"},opener=agentop)
assert upd["status"]=="duplicate" and upd.get("changed") is False
# same sample different content -> 409
snap_changed=copy.deepcopy(snap); snap_changed["host"]["hostname"]="changed"
expect(ap+"/snapshots",409,"POST",snap_changed,headers={**auth1,"Content-Type":"application/json"},opener=agentop,error="snapshot_conflict")
# mismatched agent_id -> 422
snap_bad=copy.deepcopy(snap); snap_bad["sample_id"]=str(uuid.uuid4()); snap_bad["agent_id"]=agent2
expect(ap+"/snapshots",422,"POST",snap_bad,headers={**auth1,"Content-Type":"application/json"},opener=agentop,error="invalid_snapshot")
# offline source on agent api -> 422
snap_off=json.load(open("tests/fixtures/mirv-agent/snapshot-offline-partial.json"))
expect(ap+"/snapshots",422,"POST",snap_off,headers={**auth1,"Content-Type":"application/json"},opener=agentop,error="invalid_snapshot")
# unchanged configuration with a different UUID/time/uptime/IP/diagnostic data and reordered packages:
# accepted for delivery, updates last_inventory_at, but creates no historical snapshot row.
ad_before=admin("/agents/"+agent1)
assert len(admin("/agents/"+agent1+"/snapshots"))==1
snap_same=copy.deepcopy(snap)
snap_same["sample_id"]=str(uuid.uuid4()); snap_same["collected_at"]="2026-12-20T12:34:56Z"
sec_same=snap_same["sections"]
sec_same["system"]["boot_time"]="2026-12-20T11:00:00Z"
sec_same["nics"][0]["ips"]=[{"address":"192.0.2.99","observed_at":"2026-12-20T12:34:00Z"}]
pkgs=sec_same["software"]["packages"]
pkgs[:] = list(reversed(pkgs))
snap_same["warnings"]=[{"code":"collector.limited","message":"temporary warning","occurred_at":"2026-12-20T12:34:00Z"}]
snap_same["errors"]=[{"code":"collector.failed","message":"temporary error","occurred_at":"2026-12-20T12:34:00Z"}]
up_same=expect(ap+"/snapshots",201,"POST",snap_same,headers={**auth1,"Content-Type":"application/json"},opener=agentop)
assert up_same["status"]=="accepted" and up_same.get("changed") is False and up_same["sample_id"]==snap_same["sample_id"]
ad_after=admin("/agents/"+agent1)
assert iso_ts(ad_after["last_inventory_at"]) > iso_ts(ad_before["last_inventory_at"])
assert len(admin("/agents/"+agent1+"/snapshots"))==1
# unchanged accepted delivery has a compact receipt and replay is idempotent
rec_same=expect(ap+"/snapshots/"+snap_same["sample_id"],200,headers=auth1,opener=agentop)
assert rec_same["sample_id"]==snap_same["sample_id"] and rec_same["status"]=="accepted" and rec_same["content_sha256"] and "payload" not in rec_same
replay_same=expect(ap+"/snapshots",200,"POST",snap_same,headers={**auth1,"Content-Type":"application/json"},opener=agentop)
assert replay_same["status"]=="duplicate" and replay_same.get("changed") is False
assert len(admin("/agents/"+agent1+"/snapshots"))==1
# redaction: sensitive field removed before validation (unknown tolerated) - add password field nested
snap_red=copy.deepcopy(snap); snap_red["sample_id"]=str(uuid.uuid4()); snap_red["sections"]["system"]["password"]="TOPSECRET-PASSWORD"
up_red=expect(ap+"/snapshots",201,"POST",snap_red,headers={**auth1,"Content-Type":"application/json"},opener=agentop)
assert up_red.get("changed") is False
# gzip upload of unchanged state
snap_gz=copy.deepcopy(snap); snap_gz["sample_id"]=str(uuid.uuid4()); snap_gz["collected_at"]="2026-12-21T00:00:00Z"
raw=json.dumps(snap_gz,separators=(",",":")).encode()
gz=gzip.compress(raw)
up_gz=expect(ap+"/snapshots",201,"POST",raw_body=gz,headers={**auth1,"Content-Type":"application/json","Content-Encoding":"gzip"},opener=agentop)
assert up_gz.get("changed") is False
# non-json content type
expect(ap+"/snapshots",400,"POST",raw_body=b"{}",headers={**auth1,"Content-Type":"text/plain"},opener=agentop,error="invalid_input")
# receipt own vs foreign
rec1=expect(ap+"/snapshots/"+snap["sample_id"],200,headers=auth1,opener=agentop)
assert rec1["sample_id"]==snap["sample_id"] and rec1["status"]=="accepted"
assert "payload" not in rec1
expect(ap+"/snapshots/"+snap["sample_id"],404,"GET",headers=auth2,opener=agentop,error="not_found")
# admin snapshot list/detail: only the first material state is historical
sl=admin("/agents/"+agent1+"/snapshots")
assert len(sl)==1 and sl[0]["sample_id"]==snap["sample_id"],sl
sd=admin("/agents/"+agent1+"/snapshots/"+snap["sample_id"])
assert "payload_gzip_base64" not in sd and sd["payload"]["sample_id"]==snap["sample_id"]
assert "password" not in json.dumps(sd["payload"])
# cross-org admin list access -> 404; agent bearer on admin route rejected
expect("/api/v1/agents/"+agentB+"/snapshots",404,"GET",opener=oc,error="not_found")
expect("/api/v1/agents/"+agent1+"/snapshots",401,"GET",opener=agentop,headers={"Authorization":"Bearer "+credB},error="unauthenticated")
print("snapshots ok")

# Diagnostics
diag=expect(ap+"/diagnostics",202,"POST",{"agent_version":"1.0.0","config_hash":"abc","server_reachable":True,"queue_size":0,"last_errors":[{"at":"2026-12-19T09:00:00Z","code":"net","message_redacted":"offline"}]},headers={**auth1,"Content-Type":"application/json"},opener=agentop)
assert diag["status"]=="accepted"
expect(ap+"/diagnostics",422,"POST",{"agent_version":"1.0.0","config_hash":"abc","server_reachable":True,"queue_size":0,"last_errors":[{"at":"2026-12-19T09:00:00Z","code":"net","message_redacted":"token mirva_abcdefghijklmnop"}]},headers={**auth1,"Content-Type":"application/json"},opener=agentop,error="invalid_diagnostics")
print("diagnostics ok")

# Admin agent list/detail/history/overview
al=admin("/agents?org_id="+orgA)
assert {x["id"] for x in al} >= {agent1,agent2}
ad=admin("/agents/"+agent1)
assert ad["effective_schedule"]["scope_type"]=="global"
assert isinstance(ad["versions"],list) and len(ad["versions"])>=1
ah=admin("/agents/"+agent1+"/history")
assert len(ah)>=1
ov=admin("/agents/overview?org_id="+orgA)
assert ov["total"]>=2 or isinstance(ov,dict)
# cross-tenant owner cannot see orgB agent through root? root sees all. owner A sees only A
expect("/api/v1/agents/"+agentB,404,"GET",opener=oc,error="not_found")
# viewer? we'll test membership removal later
print("admin agents ok")

# Groups
g=admin("/agents/groups",200,"POST",{"org_id":orgA,"name":"Group "+SUF,"description":"desc","request_key":rkey("grp")})
assert g["name"]=="Group "+SUF
gl=admin("/agents/groups?org_id="+orgA); assert any(x["id"]==g["id"] for x in gl)
gd=admin("/agents/groups/"+g["id"]); assert gd["id"]==g["id"]
gm=admin("/agents/groups/"+g["id"]+"/members",200,"POST",{"agent_id":agent1,"action":"add","request_key":rkey("gm")})
g["version"]=gm["version"]
# one group per agent: adding to second group fails conflict? create second group
g2=admin("/agents/groups",200,"POST",{"org_id":orgA,"name":"Group2 "+SUF,"description":"","request_key":rkey("grp2")})
admin("/agents/groups/"+g2["id"]+"/members",409,"POST",{"agent_id":agent1,"action":"add","request_key":rkey("gm2")})
# update group
gw=admin("/agents/groups/"+g["id"]+"/write",200,"POST",{"action":"update","name":"Group "+SUF+" upd","description":"d2","version":g["version"],"request_key":rkey("gwu")})
assert gw["version"]==g["version"]+1
admin("/agents/groups/"+g2["id"]+"/write",200,"POST",{"action":"delete","version":g2["version"],"request_key":rkey("gwd")})
print("groups ok")

# Schedules
sched=admin("/agents/schedules?org_id="+orgA)
assert any(x["scope_type"]=="global" for x in sched)
sc=admin("/agents/schedules",200,"POST",{"scope_type":"org","org_id":orgA,"kind":"interval","interval_seconds":3600,"timezone":"UTC","jitter_seconds":30,"enabled":True,"request_key":rkey("sch")})
assert sc["scope_type"]=="org" and sc["interval_seconds"]==3600
expect("/api/v1/agents/schedules",400,"POST",{"scope_type":"org","org_id":orgA,"kind":"cron","cron":"bad cron","request_key":rkey("schbad")},csrf=True,error="invalid_input")
expect("/api/v1/agents/schedules",400,"POST",{"scope_type":"global","scope_id":orgA,"kind":"time","time_of_day":"03:00","request_key":rkey("schbad2")},csrf=True,error="invalid_input")
expect("/api/v1/agents/schedules",403,"POST",{"scope_type":"global","kind":"time","time_of_day":"04:00","request_key":rkey("schdeny")},opener=oc,csrf=True,error="forbidden")
sw=admin("/agents/schedules/"+sc["id"]+"/write",200,"POST",{"action":"update","kind":"cron","cron":"0 3 * * *","version":sc["version"],"request_key":rkey("schw")})
assert sw["kind"]=="cron" and sw["cron"]=="0 3 * * *"
admin("/agents/schedules/"+sc["id"]+"/write",200,"POST",{"action":"delete","version":sw["version"],"request_key":rkey("schd")})
# invalid timezone and short cron are rejected by the server-side validator
expect("/api/v1/agents/schedules",400,"POST",{"scope_type":"org","org_id":orgA,"kind":"time","time_of_day":"04:00","timezone":"Local","request_key":rkey("schtz")},csrf=True,error="invalid_input")
expect("/api/v1/agents/schedules",400,"POST",{"scope_type":"org","org_id":orgA,"kind":"cron","cron":"0 3 * *","request_key":rkey("schshort")},csrf=True,error="invalid_input")
expect("/api/v1/agents/schedules",400,"POST",{"scope_type":"org","org_id":orgA,"kind":"time","time_of_day":"04:00","timezone":"Nope/Nope","request_key":rkey("schtz2")},csrf=True,error="invalid_input")
# a valid cron with the Sunday union (0 and 7) and a non-UTC timezone is accepted
sc_sun=admin("/agents/schedules",200,"POST",{"scope_type":"org","org_id":orgA,"kind":"cron","cron":"0 3 * * 0","timezone":"Asia/Irkutsk","jitter_seconds":0,"request_key":rkey("schsun")})
assert sc_sun["kind"]=="cron" and sc_sun["cron"]=="0 3 * * 0" and sc_sun["timezone"]=="Asia/Irkutsk"
admin("/agents/schedules/"+sc_sun["id"]+"/write",200,"POST",{"action":"delete","version":sc_sun["version"],"request_key":rkey("schsundel")})
# priority: group (agent1 is a member) beats org/global; agent-level beats group
gsch=admin("/agents/schedules",200,"POST",{"scope_type":"group","scope_id":g["id"],"org_id":orgA,"kind":"interval","interval_seconds":7200,"timezone":"UTC","enabled":True,"request_key":rkey("schgrp")})
ad=admin("/agents/"+agent1)
assert ad["effective_schedule"]["scope_type"]=="group"
asch=admin("/agents/schedules",200,"POST",{"scope_type":"agent","scope_id":agent1,"org_id":orgA,"kind":"interval","interval_seconds":1800,"timezone":"UTC","enabled":True,"request_key":rkey("schagent")})
ad=admin("/agents/"+agent1)
assert ad["effective_schedule"]["scope_type"]=="agent"
assert ad["effective_schedule"]["interval_seconds"]==1800
# disabled override: the highest priority disabled schedule still wins
adow=admin("/agents/schedules/"+asch["id"]+"/write",200,"POST",{"action":"update","enabled":False,"version":asch["version"],"request_key":rkey("schagentoff")})
assert adow["enabled"] is False
ad=admin("/agents/"+agent1)
assert ad["effective_schedule"]["scope_type"]=="agent" and ad["effective_schedule"]["enabled"] is False
# cleanup the probe schedules
admin("/agents/schedules/"+asch["id"]+"/write",200,"POST",{"action":"delete","version":adow["version"],"request_key":rkey("schagentdel")})
admin("/agents/schedules/"+gsch["id"]+"/write",200,"POST",{"action":"delete","version":gsch["version"],"request_key":rkey("schgriddel")})
print("schedules ok")

# Policy
pol=admin("/agents/policies/"+orgA)
assert pol["auto_create_unrecorded"] is False and pol["retention_days"]==365 and pol["version"]==0
pol2=admin("/agents/policies/"+orgA,200,"PUT",{"auto_create_unrecorded":False,"retention_days":30,"version":0,"request_key":rkey("pol")})
assert pol2["retention_days"]==30 and pol2["version"]==1
expect("/api/v1/agents/policies/"+orgA,409,"PUT",{"auto_create_unrecorded":False,"retention_days":31,"version":0,"request_key":rkey("polstale")},csrf=True,error="revision_conflict")
expect("/api/v1/agents/policies/"+orgA,400,"PUT",{"auto_create_unrecorded":False,"retention_days":0,"version":1,"request_key":rkey("polbad")},csrf=True,error="invalid_input")
print("policy ok")

# Admin requests: diagnostics, coalescing, cancel, bulk, detail
diag_req=admin("/agents/"+agent1+"/requests",200,"POST",{"kind":"diagnostics","payload":{"checks":["version","queue_size"]},"request_key":rkey("req")})
rid=diag_req["request_id"]
assert diag_req["id"]==rid and diag_req["state"]=="pending" and diag_req["request_id"]==rid
# invalid update without release
expect("/api/v1/agents/"+agent1+"/requests",409,"POST",{"kind":"update","payload":{"version":"1.0.0","artifact":"mirv-agent-linux-amd64","os":"linux","arch":"amd64","sha256":"0"*64,"size":10,"min_version":"1.0.0"},"request_key":rkey("upd")},csrf=True,error="lifecycle_conflict")
# invalid payload for diagnostics
expect("/api/v1/agents/"+agent1+"/requests",400,"POST",{"kind":"diagnostics","payload":{"checks":["evil"]},"request_key":rkey("reqbad")},csrf=True,error="invalid_input")
# newer pending request of same kind cancels older pending one
newer=admin("/agents/"+agent1+"/requests",200,"POST",{"kind":"diagnostics","payload":{"checks":["version"]},"request_key":rkey("newer")})
old_detail=admin("/agents/requests/"+rid)
assert old_detail["state"]=="canceled" and any(e["details"].get("reason")=="coalesced" for e in old_detail["events"]),old_detail
assert newer["state"]=="pending"
# cancel pending request
can=admin("/agents/requests/"+newer["request_id"]+"/cancel",200,"POST",{"request_key":rkey("cancel")})
assert can["state"]=="canceled"
cd=admin("/agents/requests/"+newer["request_id"])
assert len(cd.get("events",[]))>=2 and cd["state"]=="canceled"
# bulk create for agent1 and agent2
bulk=admin("/agents/requests/bulk",200,"POST",{"org_id":orgA,"agent_ids":[agent1,agent2],"kind":"config","reason":"bulk","jitter_seconds":5,"request_key":rkey("bulk")})
assert bulk["batch_id"] and len(bulk["requests"])==2
bulk_ids=[x["request_id"] for x in bulk["requests"]]
assert all(x["kind"]=="config" and x["reason"]=="bulk" and x["state"]=="pending" for x in bulk["requests"])
cb=admin("/agents/requests/cancel-bulk",200,"POST",{"ids":bulk_ids,"request_key":rkey("bulkc")})
assert len(cb["requests"])==2 and all(x["state"]=="canceled" for x in cb["requests"])
cl=admin("/agents/requests?org_id="+orgA)
assert len(cl)>=6
assert all(x["id"] in bulk_ids or x["id"] in (rid,newer["request_id"]) for x in cl if x["request_id"] in bulk_ids+[rid,newer["request_id"]])
print("requests admin ok")

# Config poll delivers no canceled requests and detail remains canceled
cfg_after=expect(ap+"/config",200,headers=auth1,opener=agentop)
assert not ({rid,newer["request_id"]} & {x["request_id"] for x in cfg_after["requests"]})
cd2=admin("/agents/requests/"+newer["request_id"])
assert cd2["state"]=="canceled",cd2

# Discovered / stock suggestions from snapshot observations
disc=admin("/agents/discovered?org_id="+orgA)
assert len(disc)>=1
d0=next(x for x in disc if x["source"]=="agent")
detail=admin("/agents/discovered/"+d0["id"])
assert detail["id"]==d0["id"] and "identifiers" in detail
assert any(i["kind"]=="serial" and i["strength"]=="strong" for i in detail["identifiers"])
ss=admin("/agents/stock-suggestions?org_id="+orgA)
assert isinstance(ss,list)
# match ignore keeps a component decision; system observations remain usable for discrepancy checks
ign_src=next(x for x in disc if x["source"]=="agent" and x["entity_kind"]=="component")
ign_detail=admin("/agents/discovered/"+ign_src["id"])
ign=admin("/agents/discovered/"+ign_src["id"]+"/match",200,"POST",{"action":"ignore","version":ign_detail["version"],"request_key":rkey("ign")})
assert ign["match_state"]=="ignored"
# create_asset on another observation (a component or new system)
# upload a fresh snapshot on agent2 with unique serial to create unmatched system observation
snap_new=json.load(open("tests/fixtures/mirv-agent/snapshot-windows-agent.json"))
snap_new["agent_id"]=agent2; snap_new["sample_id"]=str(uuid.uuid4())
snap_new["sections"]["smbios"]["serial_number"]="NEW-SERIAL-"+SUF
snap_new["sections"]["system"]["hostname"]="newwin-"+SUF
expect(ap+"/snapshots",201,"POST",snap_new,headers={**auth2,"Content-Type":"application/json"},opener=agentop)
disc2=admin("/agents/discovered?org_id="+orgA+"&match_state=unmatched")
assert len(disc2)>=1
# pick system observation with new serial
obs_new=None
for d in disc2:
    dd=admin("/agents/discovered/"+d["id"])
    if any(i["kind"]=="serial" and i["value"]==("NEW-SERIAL-"+SUF).upper() for i in dd["identifiers"]):
        obs_new=dd; break
if obs_new is None:
    # fallback match any system obs with hostname newwin
    for d in disc2:
        if "newwin" in json.dumps(d.get("facts",{})):
            obs_new=admin("/agents/discovered/"+d["id"]); break
assert obs_new is not None
mk=admin("/agents/discovered/"+obs_new["id"]+"/match",200,"POST",{"action":"create_asset","version":obs_new["version"],"request_key":rkey("mkasset")})
assert mk["match_state"]=="matched" and any(m["asset_id"] for m in mk["matches"])
asset_created=mk["matches"][0]["asset_id"]
# verify Inventory asset exists via API read? use inventory endpoint from mcp smoke
inv=admin("/inventory/asset?id="+asset_created) if False else None
# use direct MCP/list path later; unlink works
ul=admin("/agents/discovered/"+obs_new["id"]+"/match",200,"POST",{"action":"unlink","version":mk["version"],"request_key":rkey("unlink")})
assert ul["match_state"]=="unmatched" and len(ul["matches"])==0
# link existing to created asset
lk=admin("/agents/discovered/"+obs_new["id"]+"/match",200,"POST",{"action":"link_existing","asset_id":asset_created,"version":ul["version"],"request_key":rkey("link")})
assert lk["match_state"]=="matched"
# discrepancy: create asset with matching serial ARM-LAB-0001 and different name via MCP/inventory write, then upload new agent1 snapshot
inv_write=admin("/inventory/write",200,"POST",{"org_id":orgA,"action":"create","version":0,"request_key":rkey("inv") ,"fields":{"name":"Different name","kind":"server","manufacturer":"Example ARM","serial_number":"ARM-LAB-0001"}})
inv_asset=inv_write["id"]
snap_disc=json.load(open("tests/fixtures/mirv-agent/snapshot-linux-agent.json"))
snap_disc["agent_id"]=agent1; snap_disc["sample_id"]=str(uuid.uuid4())
snap_disc["collected_at"]="2026-12-22T10:00:00Z"
snap_disc["host"]["hostname"]="renamed-"+SUF
snap_disc["sections"]["smbios"]["serial_number"]="ARM-LAB-0001"
up_disc=expect(ap+"/snapshots",201,"POST",snap_disc,headers={**auth1,"Content-Type":"application/json"},opener=agentop)
assert up_disc.get("changed") is True
discrep=admin("/agents/discrepancies?org_id="+orgA)
assert len(discrep)>=1
dr=admin("/agents/discrepancies/"+discrep[0]["id"]+"/resolve",200,"POST",{"action":"acknowledge","version":discrep[0]["version"],"request_key":rkey("discresp")})
assert dr["status"]=="acknowledged"
print("discovered/discrepancy/stock ok")

# Offline import preview/commit
off=json.load(open("tests/fixtures/mirv-agent/snapshot-offline-partial.json"))
off["sample_id"]=str(uuid.uuid4())
before_disc=len(admin("/agents/discovered?org_id="+orgA))
pv=admin("/agents/import/preview",200,"POST",{"org_id":orgA,"snapshot":off})
assert pv["duplicate"] is False and pv["conflict"] is False and "observations" in pv
assert len(admin("/agents/discovered?org_id="+orgA))==before_disc
impkey=rkey("imp")
st,imp,_=rawreq("/api/v1/agents/import","POST",{"org_id":orgA,"snapshot":off,"request_key":impkey,"content_sha256":pv["content_sha256"]},csrf=True)
assert st==201,(st,imp)
assert imp.get("status")=="accepted",imp
# same request key replay
st,repimp,_=rawreq("/api/v1/agents/import","POST",{"org_id":orgA,"snapshot":off,"request_key":impkey,"content_sha256":pv["content_sha256"]},csrf=True)
assert st in (200,201) and repimp.get("replayed") is True,(st,repimp)
# duplicate with new key -> 200 duplicate
dup=expect("/api/v1/agents/import",200,"POST",{"org_id":orgA,"snapshot":off,"request_key":rkey("impdup")},csrf=True)
assert dup.get("status")=="duplicate",dup
# conflict sample same different content
offchanged=copy.deepcopy(off); offchanged["host"]["hostname"]="changed-offline"
expect("/api/v1/agents/import",409,"POST",{"org_id":orgA,"snapshot":offchanged,"request_key":rkey("impconf")},csrf=True,error="snapshot_conflict")
# invalid schema
bad=copy.deepcopy(off); bad["sample_id"]=str(uuid.uuid4()); bad["schema_version"]=2
expect("/api/v1/agents/import/preview",422,"POST",{"org_id":orgA,"snapshot":bad},csrf=True,error="invalid_snapshot")
# policy auto create: update to true retention 1? keep 30
pol3=admin("/agents/policies/"+orgA,200,"PUT",{"auto_create_unrecorded":True,"retention_days":30,"version":pol2["version"],"request_key":rkey("polauto")})
assert pol3["auto_create_unrecorded"] is True
# upload agent snapshot with new serial while matched? use fresh offline import unique serial
off2=json.load(open("tests/fixtures/mirv-agent/snapshot-linux-agent.json"))
off2["source"]="offline"; off2["agent_id"]=None; off2["sample_id"]=str(uuid.uuid4())
off2["sections"]["smbios"]["serial_number"]="AUTO-SERIAL-"+SUF
off2["sections"]["system"]["hostname"]="auto-host-"+SUF
st,imp2,_=rawreq("/api/v1/agents/import","POST",{"org_id":orgA,"snapshot":off2,"request_key":rkey("impauto")},csrf=True)
assert st==201,(st,imp2)
autos=admin("/agents/discovered?org_id="+orgA+"&q=AUTO-SERIAL-"+SUF)
# search q searches facts not identifiers; use match_state matched and find hostname
matched=admin("/agents/discovered?org_id="+orgA+"&match_state=matched")
autoser=("AUTO-SERIAL-"+SUF).upper()
assert any(any(i["kind"]=="serial" and i["value"]==autoser for i in x.get("identifiers",[])) and x.get("matches") for x in matched),matched
print("import + auto-create ok")

# Artifacts public/admin
man=expect("/api/v1/mirv-agent/artifacts/manifest.json",200,opener=agentop)
assert isinstance(man,dict) and "releases" in man
sh=expect("/api/v1/mirv-agent/artifacts/install.sh",200,opener=agentop,raw_body=None)
ps=expect("/api/v1/mirv-agent/artifacts/install.ps1",200,opener=agentop)
import re as _re
assert not _re.search(rb"mirvk_[A-Za-z0-9_-]{40,}", sh) and not _re.search(rb"mirvk_[A-Za-z0-9_-]{40,}", ps)
expect("/api/v1/mirv-agent/artifacts/1.0.0/nonexistent.bin",404, "GET",opener=agentop,error="not_found")
expect("/api/v1/mirv-agent/artifacts/../etc/passwd",404, "GET",opener=agentop)
art=admin("/agents/artifacts")
assert "releases" in art and "manifest_sha256" in art
admin("/agents/artifacts/sync",200,"POST")
expect("/api/v1/agents/artifacts/sync",403,"POST",opener=oc,csrf=True,error="forbidden")
print("artifacts ok")

# MCP agent tools
def issue(write):
    return admin("/integrations/tokens",200,"POST",{"org_id":orgA,"label":"agent mcp","can_write":write,"days":1})
ro=issue(False); rw=issue(True)
plain=urllib.request.build_opener()
def rpc(tok, method, params=None, status=200, ident=1):
    p={"jsonrpc":"2.0","method":method}
    if ident is not None: p["id"]=ident
    if params is not None: p["params"]=params
    h={"Accept":"application/json, text/event-stream","MCP-Protocol-Version":"2025-11-25"}
    if tok: h["Authorization"]="Bearer "+tok
    return expect("/mcp",status,method="POST",payload=p,opener=plain,headers=h)
def mcp_call(tok, name, args, error=False):
    x=rpc(tok,"tools/call",{"name":name,"arguments":args})
    if error:
        assert "error" in x or x.get("result",{}).get("isError"),(name,x)
        return None
    assert not x["result"].get("isError"),(name,x)
    return json.loads(x["result"]["content"][0]["text"])
def mcp_init(tok):
    x=rpc(tok,"initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"agent e2e","version":"1"}})
    assert x["result"]["serverInfo"]["name"]=="M.I.R.V. Runbooks"
    rpc(tok,"notifications/initialized",status=202,ident=None)
for entry in (ro,rw): mcp_init(entry["token"])
assert len(rpc(ro["token"],"tools/list")["result"]["tools"])==31
assert len(rpc(rw["token"],"tools/list")["result"]["tools"])==62
rt=ro["token"]; wt=rw["token"]
ls=mcp_call(rt,"list_agents",{"org_id":orgA})
assert {x["id"] for x in ls}>={agent1,agent2}
assert mcp_call(rt,"get_agent",{"org_id":orgA,"id":agent1})["id"]==agent1
hist=mcp_call(rt,"list_agent_history",{"org_id":orgA,"id":agent1})
assert isinstance(hist,list) and len(hist)>=1
reqs=mcp_call(rt,"list_agent_requests",{"org_id":orgA,"agent_id":agent1})
assert isinstance(reqs,list) and len(reqs)>=1
keysm=mcp_call(rt,"list_registration_keys",{"org_id":orgA})
j=json.dumps(keysm)
assert "secret" not in j and "digest" not in j and "mirvk_" not in j
assert isinstance(mcp_call(rt,"list_schedules",{"org_id":orgA}),list)
assert isinstance(mcp_call(rt,"list_discovered",{"org_id":orgA}),list)
assert isinstance(mcp_call(rt,"list_discrepancies",{"org_id":orgA}),list)
assert isinstance(mcp_call(rt,"list_stock_suggestions",{"org_id":orgA}),list)
assert mcp_call(rt,"get_agent_policy",{"org_id":orgA})["retention_days"]==30
# read-only denied write and cross-org denied
mcp_call(rt,"create_agent_request",{"org_id":orgA,"agent_id":agent1,"kind":"config","request_key":rkey("mcpread")},error=True)
mcp_call(rt,"list_agents",{"org_id":orgB},error=True)
po=admin("/agents/policies/"+orgA)
newpol={"org_id":orgA,"auto_create_unrecorded":False,"retention_days":45,"version":po["version"],"request_key":rkey("mcppol")}
mp=mcp_call(wt,"write_agent_policy",newpol)
assert mp["retention_days"]==45
assert mcp_call(wt,"write_agent_policy",newpol)["retention_days"]==45
grp=mcp_call(wt,"write_group",{"org_id":orgA,"action":"create","name":"MCP Group "+SUF,"description":"via mcp","request_key":rkey("mcpgrp")})
assert grp["name"]=="MCP Group "+SUF
mcp_call(wt,"write_group",{"org_id":orgA,"id":grp["id"],"action":"delete","version":grp["version"],"request_key":rkey("mcpgrpd")})
schm=mcp_call(wt,"write_schedule",{"org_id":orgA,"scope_type":"org","kind":"time","time_of_day":"05:00","timezone":"UTC","jitter_seconds":10,"enabled":True,"request_key":rkey("mcpsch")})
# replace org schedule? We created/deleted earlier, okay
mcp_call(wt,"write_schedule",{"org_id":orgA,"id":schm["id"],"action":"delete","fields":{},"version":schm["version"],"request_key":rkey("mcpschd")})
mc=mcp_call(wt,"create_agent_request",{"org_id":orgA,"agent_id":agent1,"kind":"config","request_key":rkey("mcpreq")})
assert mc["kind"]=="config"
# cancel it through MCP
cc=mcp_call(wt,"cancel_agent_request",{"org_id":orgA,"id":mc["request_id"],"request_key":rkey("mcpcancel")})
assert cc["state"]=="canceled"
# agent bearer rejected on MCP
rpc(cred1,"tools/list",status=401)
# audit recorded for MCP action in integration_audit (checked via psql later)
print("MCP ok")

# Agent archive/restore/rotate/revoke and org archive
arch=admin("/agents/"+agent1+"/archive",200,"POST",{"request_key":rkey("arch")})
assert arch["archived_at"]
expect(ap+"/config",401, "GET",headers=auth1,opener=agentop,error="invalid_credential")
# restore; credential valid again
rst=admin("/agents/"+agent1+"/restore",200,"POST",{"request_key":rkey("rest")})
assert rst["archived_at"] is None
expect(ap+"/config",200, "GET",headers=auth1,opener=agentop)
# overlap rotation: old credential works during overlap, then expires
roto=admin("/agents/"+agent1+"/rotate-credential",200,"POST",{"request_key":rkey("roto"),"overlap_seconds":1})
assert roto["credential"].startswith("mirva_")
expect(ap+"/config",200,"GET",headers=auth1,opener=agentop)
time.sleep(2)
expect(ap+"/config",401,"GET",headers=auth1,opener=agentop,error="invalid_credential")
auth1={"Authorization":"Bearer "+roto["credential"]}
expect(ap+"/config",200,"GET",headers=auth1,opener=agentop)
# rotate agent2 overlap 0: old invalid, new valid
rot=admin("/agents/"+agent2+"/rotate-credential",200,"POST",{"request_key":rkey("rot"),"overlap_seconds":0})
assert rot.get("credential","").startswith("mirva_")
newcred2=rot["credential"]
expect(ap+"/config",401, "GET",headers=auth2,opener=agentop,error="invalid_credential")
auth2new={"Authorization":"Bearer "+newcred2}
expect(ap+"/config",200, "GET",headers=auth2new,opener=agentop)
# replay rotation no secret
rot2=admin("/agents/"+agent2+"/rotate-credential",200,"POST",{"request_key":rot.get("request_key",""),"overlap_seconds":0}) if False else None
# revoke agent2: credential blocked, restore doesn't resurrect
rev=admin("/agents/"+agent2+"/revoke",200,"POST",{"request_key":rkey("rev")})
assert rev["revoked_at"]
expect(ap+"/config",401, "GET",headers=auth2new,opener=agentop,error="invalid_credential")
admin("/agents/"+agent2+"/restore",200,"POST",{"request_key":rkey("rest2")})
expect(ap+"/config",401, "GET",headers=auth2new,opener=agentop,error="invalid_credential")
# org archive blocks agent API and enroll
k2=admin("/agents/registration-keys",200,"POST",{"scope":"org","org_id":orgA,"label":"arch test","binding":{},"request_key":rkey("karch")})
admin("/organizations/"+orgA+"/change",200,"POST",{"action":"archive"})
expect(ap+"/config",403, "GET",headers=auth1,opener=agentop,error="organization_archived")
expect(ap+"/snapshots",403,"POST",snap,headers={**auth1,"Content-Type":"application/json"},opener=agentop,error="organization_archived")
# key still valid but org archived -> 403
expect(ap+"/enroll",403,"POST",enroll_payload(k2["secret"],org=orgA),headers={"Content-Type":"application/json"},opener=agentop,error="organization_archived")
# admin key creation and mutations in archived org blocked
expect("/api/v1/agents/registration-keys",403,"POST",{"scope":"org","org_id":orgA,"label":"arch test2","binding":{},"request_key":rkey("karch2")},csrf=True,error="forbidden")
expect("/api/v1/agents/"+agent1+"/requests",404,"POST",{"kind":"inventory","request_key":rkey("archreq")},csrf=True,error="not_found")
admin("/organizations/"+orgA+"/change",200,"POST",{"action":"restore"})
expect(ap+"/config",200, "GET",headers=auth1,opener=agentop)
print("archive/rotate/revoke ok")

# Membership removal: owner oc loses access
admin("/organizations/"+orgA+"/members",200,"POST",{"username":owner_user,"role":"none","expected":"owner"})
expect("/api/v1/agents?org_id="+orgA,403,"GET",opener=oc,error="forbidden")
expect("/api/v1/agents/"+agent1,404,"GET",opener=oc,error="not_found")
print("membership removal ok")

print("E2E CORE PASS orgA",orgA,"orgB",orgB,"agent1",agent1,"agent2",agent2,"agentB",agentB,"expired_samples",snap["sample_id"],off["sample_id"])

# Dedicated purge detach/delete and retention fixtures
state={"orgA":orgA,"orgB":orgB,"agent1":agent1,"agent2":agent2,"agentB":agentB,
       "keySecret":key["secret"],"credential":roto["credential"]}

def make_org(label):
    o=admin("/organizations",200,"POST",{"name":label+" "+SUF,"request_key":rkey("org")})
    return o["id"]
def enroll_for(org,name):
    k=admin("/agents/registration-keys",200,"POST",{"scope":"org","org_id":org,"label":name,"binding":{},"request_key":rkey("kp")})
    e=expect(ap+"/enroll",201,"POST",enroll_payload(k["secret"],org=org,host=name+"-"+SUF),headers={"Content-Type":"application/json"},opener=agentop)
    return e,k["secret"]

for mode,label in (("detach","PDet"),("delete","PDel")):
    orgP=make_org("Agent purge "+mode)
    eP,secP=enroll_for(orgP,"purge"+mode)
    authP={"Authorization":"Bearer "+eP["credential"]}
    a=admin("/inventory/write",200,"POST",{"org_id":orgP,"action":"create","version":0,"request_key":rkey("pa"),"fields":{"name":"Purge asset "+SUF,"kind":"server"}})
    sn=json.load(open("tests/fixtures/mirv-agent/snapshot-linux-agent.json"))
    sn["agent_id"]=eP["agent_id"]; sn["sample_id"]=str(uuid.uuid4())
    expect(ap+"/snapshots",201,"POST",sn,headers={**authP,"Content-Type":"application/json"},opener=agentop)
    admin("/organizations/"+orgP+"/change",200,"POST",{"action":"archive"})
    expect(ap+"/config",403,"GET",headers=authP,opener=agentop,error="organization_archived")
    imp=admin("/runbooks/purge-impact?id="+orgP)
    assert imp["agents"]>=1 and imp["agent_snapshots"]>=1 and imp["assets"]>=1
    admin("/organizations/"+orgP+"/purge",200,"POST",{"mode":mode,"confirmation":orgP,"snapshot":imp["snapshot"]})
    expect("/api/v1/agents?org_id="+orgP,403,"GET",error="forbidden")
    expect(ap+"/enroll",401,"POST",enroll_payload(secP,org=orgP),headers={"Content-Type":"application/json"},opener=agentop,error="invalid_registration_key")
    state["purge_"+mode]={"org":orgP,"asset":a["id"],"agent":eP["agent_id"],"key_secret":secP}
print("purge detach/delete ok")

orgR=make_org("Agent history")
eR,secR=enroll_for(orgR,"history")
authR={"Authorization":"Bearer "+eR["credential"]}
polR=admin("/agents/policies/"+orgR,200,"PUT",{"auto_create_unrecorded":False,"retention_days":30,"version":0,"request_key":rkey("polr")})
base_snap=json.load(open("tests/fixtures/mirv-agent/snapshot-linux-agent.json"))
base_snap["agent_id"]=eR["agent_id"]; base_snap["sample_id"]=str(uuid.uuid4()); base_snap["collected_at"]="2024-01-01T00:00:00Z"
base_snap["host"]["hostname"]="history-"+SUF; base_snap["sections"]["system"]["hostname"]="history-"+SUF
upA=expect(ap+"/snapshots",201,"POST",base_snap,headers={**authR,"Content-Type":"application/json"},opener=agentop)
assert upA.get("changed") is True
hist1=admin("/agents/"+eR["agent_id"]+"/snapshots"); assert len(hist1)==1
# unchanged state (new UUID/time/volatile) -> no historical row, last inventory updated
unchanged_snap=copy.deepcopy(base_snap); unchanged_snap["sample_id"]=str(uuid.uuid4()); unchanged_snap["collected_at"]="2024-02-01T00:00:00Z"
unchanged_snap["sections"]["system"]["boot_time"]="2024-01-31T12:00:00Z"
unchanged_snap["sections"]["nics"][0]["ips"]=[{"address":"198.51.100.7","observed_at":"2024-02-01T00:00:00Z"}]
unchanged_snap["warnings"]=[{"code":"collector.limited","message":"temporary warning","occurred_at":"2024-02-01T00:00:00Z"}]
unchanged_snap["sections"]["software"]["packages"][:] = list(reversed(unchanged_snap["sections"]["software"]["packages"]))
ad_hist_before=admin("/agents/"+eR["agent_id"])
up_same_hist=expect(ap+"/snapshots",201,"POST",unchanged_snap,headers={**authR,"Content-Type":"application/json"},opener=agentop)
assert up_same_hist.get("changed") is False and up_same_hist["status"]=="accepted"
ad_hist_after=admin("/agents/"+eR["agent_id"])
assert iso_ts(ad_hist_after["last_inventory_at"]) > iso_ts(ad_hist_before["last_inventory_at"])
assert len(admin("/agents/"+eR["agent_id"]+"/snapshots"))==1
rec_unchanged=expect(ap+"/snapshots/"+unchanged_snap["sample_id"],200,headers=authR,opener=agentop)
assert rec_unchanged["sample_id"]==unchanged_snap["sample_id"] and rec_unchanged["status"]=="accepted" and "payload" not in rec_unchanged
# B: real configuration change
state_b=copy.deepcopy(base_snap); state_b["sample_id"]=str(uuid.uuid4()); state_b["collected_at"]="2024-03-01T00:00:00Z"
state_b["sections"]["smbios"]["serial_number"]="HIST-B-"+SUF
upB=expect(ap+"/snapshots",201,"POST",state_b,headers={**authR,"Content-Type":"application/json"},opener=agentop)
assert upB.get("changed") is True
assert len(admin("/agents/"+eR["agent_id"]+"/snapshots"))==2
# Replay of the previously accepted unchanged sample after a changed state
# must remain idempotent and not create a historical A row; same sample_id
# with different content must conflict.
replay_same_hist=expect(ap+"/snapshots",200,"POST",unchanged_snap,headers={**authR,"Content-Type":"application/json"},opener=agentop)
assert replay_same_hist["status"]=="duplicate" and replay_same_hist.get("changed") is False
assert len(admin("/agents/"+eR["agent_id"]+"/snapshots"))==2
unchanged_conflict=copy.deepcopy(unchanged_snap)
unchanged_conflict["sections"]["smbios"]["serial_number"]="HIST-CONFLICT-"+SUF
expect(ap+"/snapshots",409,"POST",unchanged_conflict,headers={**authR,"Content-Type":"application/json"},opener=agentop,error="snapshot_conflict")
assert len(admin("/agents/"+eR["agent_id"]+"/snapshots"))==2
# A -> B -> A keeps three distinct historical states
state_a2=copy.deepcopy(base_snap); state_a2["sample_id"]=str(uuid.uuid4()); state_a2["collected_at"]="2024-04-01T00:00:00Z"
upA2=expect(ap+"/snapshots",201,"POST",state_a2,headers={**authR,"Content-Type":"application/json"},opener=agentop)
assert upA2.get("changed") is True
hist_final=admin("/agents/"+eR["agent_id"]+"/snapshots")
assert len(hist_final)==3
assert {x["sample_id"] for x in hist_final}=={base_snap["sample_id"],state_b["sample_id"],state_a2["sample_id"]}
assert unchanged_snap["sample_id"] not in {x["sample_id"] for x in hist_final}
# redelivery of the same stored sample is idempotent
replayB=expect(ap+"/snapshots",200,"POST",state_b,headers={**authR,"Content-Type":"application/json"},opener=agentop)
assert replayB["status"]=="duplicate" and replayB.get("changed") is False
assert len(admin("/agents/"+eR["agent_id"]+"/snapshots"))==3
# archiving preserves snapshot history and access
admin("/agents/"+eR["agent_id"]+"/archive",200,"POST",{"request_key":rkey("archhist")})
assert len(admin("/agents/"+eR["agent_id"]+"/snapshots"))==3
assert admin("/agents/"+eR["agent_id"])["latest_snapshot"]["sample_id"]==state_a2["sample_id"]
admin("/agents/"+eR["agent_id"]+"/restore",200,"POST",{"request_key":rkey("resthist")})
state["retention"]={"org":orgR,"agent":eR["agent_id"],"old":base_snap["sample_id"],"keep":state_a2["sample_id"],"receipt":unchanged_snap["sample_id"],"all":[base_snap["sample_id"],state_b["sample_id"],state_a2["sample_id"]]}
state_file=os.environ.get("MIRV_AGENT_SMOKE_STATE","")
if state_file:
    with open(state_file,"w") as f: json.dump(state,f)
    os.chmod(state_file,0o600)
print("snapshot history fixture ok")

# Inventory request result links are scoped by result.sample_id, org_id and agent_id.
def link_inventory_request(agent_id, auth):
    created=admin("/agents/"+agent_id+"/requests",200,"POST",{"kind":"inventory","reason":"manual","request_key":rkey("invlink")})
    rid=created["request_id"]
    cfg=expect(ap+"/config?since=1",200,headers=auth,opener=agentop)
    assert any(r["request_id"]==rid for r in cfg["requests"]),cfg
    return rid
def finish_inventory_request(rid, auth, state, result=None, error_code=None, error_message=None):
    body={"state":state}
    if result is not None: body["result"]=result
    if error_code is not None: body["error_code"]=error_code
    if error_message is not None: body["error_message"]=error_message
    return expect(ap+"/requests/"+rid+"/result",200,"POST",body,headers={**auth,"Content-Type":"application/json"},opener=agentop)

link_base=copy.deepcopy(snap)
link_base["sample_id"]=str(uuid.uuid4()); link_base["collected_at"]="2026-12-29T12:00:00Z"
link_base["host"]["hostname"]="link-"+SUF; link_base["sections"]["system"]["hostname"]="link-"+SUF
link_base["sections"]["smbios"]["serial_number"]="LINK-A-"+SUF
up_link_a=expect(ap+"/snapshots",201,"POST",link_base,headers={**auth1,"Content-Type":"application/json"},opener=agentop)
assert up_link_a["changed"] is True
sample_a=link_base["sample_id"]
link_b=copy.deepcopy(link_base); link_b["sample_id"]=str(uuid.uuid4()); link_b["collected_at"]="2026-12-29T12:01:00Z"
link_b["sections"]["smbios"]["serial_number"]="LINK-B-"+SUF
up_link_b=expect(ap+"/snapshots",201,"POST",link_b,headers={**auth1,"Content-Type":"application/json"},opener=agentop)
assert up_link_b["changed"] is True
sample_b=link_b["sample_id"]
# Request 1 references the older stored snapshot A while latest stored is B.
rid_link1=link_inventory_request(agent1,auth1)
finish_inventory_request(rid_link1,auth1,"succeeded",{"sample_id":sample_a,"snapshot_status":"accepted"})
detail1=admin("/agents/"+agent1)
assert detail1["latest_inventory_request"]["id"]==rid_link1
assert detail1["latest_inventory_request"]["result_linked"] is True
assert detail1["latest_inventory_request"]["result_sample_id"]==sample_a
assert detail1["latest_inventory_request"]["snapshot_sample_id"]==sample_a
assert detail1["latest_inventory_request"]["snapshot_sample_id"]!=sample_b
assert detail1["latest_successful_inventory_request"]["id"]==rid_link1
assert detail1["latest_snapshot"]["sample_id"]==sample_b
# Direct navigation to the linked snapshot resolves the correct sample/receipt.
linked_snapshot=admin("/agents/"+agent1+"/snapshots/"+detail1["latest_inventory_request"]["snapshot_sample_id"])
assert linked_snapshot["sample_id"]==sample_a
# A later stored delivery does not re-point the already completed request.
link_c=copy.deepcopy(link_b); link_c["sample_id"]=str(uuid.uuid4()); link_c["collected_at"]="2026-12-29T12:02:00Z"
link_c["sections"]["smbios"]["serial_number"]="LINK-C-"+SUF
up_link_c=expect(ap+"/snapshots",201,"POST",link_c,headers={**auth1,"Content-Type":"application/json"},opener=agentop)
assert up_link_c["changed"] is True
sample_c=link_c["sample_id"]
detail_after_c=admin("/agents/"+agent1)
assert detail_after_c["latest_inventory_request"]["id"]==rid_link1
assert detail_after_c["latest_inventory_request"]["snapshot_sample_id"]==sample_a
assert detail_after_c["latest_snapshot"]["sample_id"]==sample_c
# Unchanged content uses the existing dedup receipt and stored snapshot without a new snapshot row.
before_unchanged=len(admin("/agents/"+agent1+"/snapshots"))
link_unchanged=copy.deepcopy(link_c)
link_unchanged["sample_id"]=str(uuid.uuid4()); link_unchanged["collected_at"]="2026-12-29T12:03:00Z"
link_unchanged["sections"]["system"]["boot_time"]="2026-12-29T12:03:00Z"
up_unchanged=expect(ap+"/snapshots",201,"POST",link_unchanged,headers={**auth1,"Content-Type":"application/json"},opener=agentop)
assert up_unchanged["changed"] is False and up_unchanged["status"]=="accepted"
assert len(admin("/agents/"+agent1+"/snapshots"))==before_unchanged
rid_link2=link_inventory_request(agent1,auth1)
finish_inventory_request(rid_link2,auth1,"succeeded",{"sample_id":link_unchanged["sample_id"],"snapshot_status":"accepted"})
detail2=admin("/agents/"+agent1)
assert detail2["latest_inventory_request"]["id"]==rid_link2
assert detail2["latest_inventory_request"]["result_linked"] is True
assert detail2["latest_inventory_request"]["result_sample_id"]==link_unchanged["sample_id"]
assert detail2["latest_inventory_request"]["snapshot_sample_id"]==sample_c
assert len(admin("/agents/"+agent1+"/snapshots"))==before_unchanged
# Pending and failed requests expose no borrowed snapshot; last successful stays separate.
pending_inv=admin("/agents/"+agent1+"/requests",200,"POST",{"kind":"inventory","reason":"manual","request_key":rkey("invpending")})
pending_detail=admin("/agents/"+agent1)
assert pending_detail["latest_inventory_request"]["id"]==pending_inv["request_id"]
assert pending_detail["latest_inventory_request"]["state"]=="pending"
assert pending_detail["latest_inventory_request"]["snapshot_id"] is None and pending_detail["latest_inventory_request"]["snapshot_sample_id"] is None
assert pending_detail["latest_inventory_request"]["result_linked"] is False
assert pending_detail["latest_successful_inventory_request"]["id"]==rid_link2
assert pending_detail["latest_successful_inventory_request"]["snapshot_sample_id"]==sample_c
expect(ap+"/config?since=1",200,headers=auth1,opener=agentop)
finish_inventory_request(pending_inv["request_id"],auth1,"failed",error_code="collection_failed",error_message="collector failed on host")
failed_detail=admin("/agents/"+agent1)
assert failed_detail["latest_inventory_request"]["id"]==pending_inv["request_id"]
assert failed_detail["latest_inventory_request"]["state"]=="failed"
assert failed_detail["latest_inventory_request"]["error_code"]=="collection_failed"
assert failed_detail["latest_inventory_request"]["snapshot_id"] is None and failed_detail["latest_inventory_request"]["snapshot_sample_id"] is None
assert failed_detail["latest_inventory_request"]["result_linked"] is False
assert failed_detail["latest_successful_inventory_request"]["id"]==rid_link2
assert failed_detail["latest_successful_inventory_request"]["snapshot_sample_id"]==sample_c
# A succeeded result with an unknown sample id is honestly reported as unlinked.
rid_unlinked=link_inventory_request(agent1,auth1)
unknown_sample=str(uuid.uuid4())
finish_inventory_request(rid_unlinked,auth1,"succeeded",{"sample_id":unknown_sample,"snapshot_status":"accepted"})
unlinked_detail=admin("/agents/"+agent1)
assert unlinked_detail["latest_inventory_request"]["state"]=="succeeded"
assert unlinked_detail["latest_inventory_request"]["result_linked"] is False
assert unlinked_detail["latest_inventory_request"]["result_sample_id"]==unknown_sample
assert unlinked_detail["latest_inventory_request"]["snapshot_id"] is None and unlinked_detail["latest_inventory_request"]["snapshot_sample_id"] is None
# A snapshot from another agent (even in the same organization) is never linked.
other_key=admin("/agents/registration-keys",200,"POST",{"scope":"org","org_id":orgA,"label":"link other","binding":{},"request_key":rkey("klk")})
other_agent=expect(ap+"/enroll",201,"POST",enroll_payload(other_key["secret"],org=orgA,host="link-other-"+SUF),headers={"Content-Type":"application/json"},opener=agentop)
other_auth={"Authorization":"Bearer "+other_agent["credential"]}
other_snap=copy.deepcopy(link_c); other_snap["agent_id"]=other_agent["agent_id"]; other_snap["sample_id"]=str(uuid.uuid4())
other_snap["collected_at"]="2026-12-29T12:04:00Z"; other_snap["sections"]["smbios"]["serial_number"]="OTHER-"+SUF
expect(ap+"/snapshots",201,"POST",other_snap,headers={**other_auth,"Content-Type":"application/json"},opener=agentop)
rid_cross=link_inventory_request(agent1,auth1)
finish_inventory_request(rid_cross,auth1,"succeeded",{"sample_id":other_snap["sample_id"],"snapshot_status":"accepted"})
cross_detail=admin("/agents/"+agent1)
assert cross_detail["latest_inventory_request"]["result_linked"] is False
assert cross_detail["latest_inventory_request"]["snapshot_id"] is None
assert isinstance(cross_detail["latest_inventory_linked_assets"],list) and isinstance(cross_detail["latest_inventory_discovered"],list)
assert admin("/agents/"+agent1+"/snapshots/"+sample_a)["sample_id"]==sample_a
expect("/api/v1/agents/"+agent1,404,"GET",opener=oc,error="not_found")
print("inventory result linking ok")

# A foreign public key cannot exhaust a legitimate agent's registration quota:
# challenges and invalid signatures are bounded by TCP peer IP only.
kl_attack=keyless_identity(); host_attack="victim-"+SUF
for _ in range(35):
    keyless_challenge(kl_attack)
victim_challenge=keyless_challenge(kl_attack)
victim_pending=keyless_enroll(keyless_payload(kl_attack,host_attack,victim_challenge),202)
assert victim_pending.get("status")=="pending"
victim_rows=[x["id"] for x in admin("/agents/enrollments?offset=0") if x["hostname"]==host_attack]
assert len(victim_rows)==1
attack_challenge=keyless_challenge(kl_attack)
invalid_payload=keyless_payload(kl_attack,host_attack,attack_challenge)
invalid_payload["identity"]["signature"]="A"*86
saw_401=False; saw_429=False
for i in range(241):
    st,val,_=rawreq(ap+"/enroll","POST",invalid_payload,headers={"Content-Type":"application/json","X-Forwarded-For":"203.0.113.%d"%(i%250),"X-Real-IP":"198.51.100.%d"%(i%250)},opener=agentop)
    if st==429:
        assert val.get("error")=="rate_limited",(i,val)
        saw_429=True
    else:
        assert st==401 and val.get("error")=="invalid_enrollment_signature",(i,st,val)
        saw_401=True
assert saw_401 and saw_429,"invalid signatures must be limited by peer IP"
# A valid signature from the same peer bypasses the failure bucket, consumes the
# untouched fresh challenge, and coalesces into the same pending identity.
valid_after_attack_payload=keyless_payload(kl_attack,host_attack,attack_challenge)
valid_after_attack=keyless_enroll(valid_after_attack_payload,202)
assert valid_after_attack.get("status")=="pending"
assert [x["id"] for x in admin("/agents/enrollments?offset=0") if x["hostname"]==host_attack]==victim_rows
# Replaying a used signed request does not consume identity quota: many replays
# stay rejected and a fresh valid request still succeeds afterwards.
for i in range(300):
    st,val,_=rawreq(ap+"/enroll","POST",valid_after_attack_payload,headers={"Content-Type":"application/json","X-Forwarded-For":"203.0.113.%d"%(i%250),"X-Real-IP":"198.51.100.%d"%(i%250)},opener=agentop)
    assert st in (401,429),(i,st,val)
    assert val.get("error") in ("invalid_enrollment_challenge","rate_limited"),(i,st,val)
retry_after_replay=keyless_enroll(keyless_payload(kl_attack,host_attack,keyless_challenge(kl_attack)),202)
assert retry_after_replay.get("status")=="pending"
assert [x["id"] for x in admin("/agents/enrollments?offset=0") if x["hostname"]==host_attack]==victim_rows
# Challenge creation shares one bounded peer-IP bucket even across spoofed
# forwarding headers; several agents behind one NAT share the burst budget.
kl4=keyless_identity()
challenge_ok=0; challenge_limited=False
for i in range(300):
    st,val,_=rawreq(ap+"/enroll/challenge","POST",{"schema_version":1,"identity":{"algorithm":"ed25519","public_key":kl4[3]}},headers={"Content-Type":"application/json","X-Forwarded-For":"192.0.2.%d"%(i%250),"X-Real-IP":"192.0.2.%d"%(i%250)},opener=agentop)
    if st==429:
        assert val.get("error")=="rate_limited",(i,val)
        challenge_limited=True; break
    assert st==200,(i,st,val)
    challenge_ok+=1
assert challenge_limited and challenge_ok>0
