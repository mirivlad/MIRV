"""Cross-organization asset transfer and history isolation."""
def exercise_transfer(req,root,editor,viewer):
    def org(name):return req(root,"/organizations",200,{"name":name,"request_key":"transfer-"+name.replace(" ","-")})["id"]
    source=org("Transfer source");dest=org("Transfer destination")
    req(root,"/organizations/"+source+"/members",200,{"username":"acl-editor","role":"editor","expected":"none"})
    req(root,"/organizations/"+dest+"/members",200,{"username":"acl-viewer","role":"viewer","expected":"none"})
    loc=req(root,"/directory/write",200,{"org_id":source,"kind":"location","action":"create","request_key":"transfer-loc","name":"Room source"})["id"]
    def create(name,kind,allocation,**fields):
        return req(root,"/inventory/write",200,{"org_id":source,"action":"create","version":0,"request_key":"transfer-"+name,"fields":{"name":name,"kind":kind,"allocation":allocation,**fields}})["id"]
    host=create("Host","server","service",location_id=loc);child=create("Disk","component","warehouse")
    def detail(id,c=root,status=200):return req(c,"/inventory/assets/"+id,status)
    def hist(id,c=root):return req(c,"/inventory/assets/"+id+"/history",200)
    req(root,"/inventory/lifecycle",200,{"org_id":source,"id":child,"version":1,"request_key":"transfer-install","action":"move","fields":{"target_id":host,"target_version":1}})
    body={"org_id":source,"id":host,"version":detail(host)["version"],"request_key":"transfer-host","action":"transfer","fields":{"target_org_id":dest,"children":[{"id":child,"version":detail(child)["version"]}],"notes":"Moved assembly"}}
    def send(b=body,c=root,status=200):return req(c,"/inventory/lifecycle",status,b)
    send(c=editor,status=403);send(c=viewer,status=403)
    send({**body,"fields":{"target_org_id":dest,"children":[]}},status=409)
    send({**body,"version":1},status=409)
    assert detail(host)["org_id"]==source and detail(child)["parent_id"]==host
    result=send();assert send()==result
    send({**body,"fields":{**body["fields"],"notes":"different"}},status=409)
    assert detail(host)["org_id"]==dest and detail(host)["location_id"] is None
    assert detail(child)["org_id"]==dest and detail(child)["parent_id"]==host
    assert [x["id"] for x in req(root,"/inventory/assets/"+host+"/components",200)]==[child]
    detail(host,editor,404)
    assert [x["action"] for x in hist(host,viewer)]==["transfer_in"]
    assert [x["action"] for x in hist(host)][:2]==["transfer_in","transfer_out"]
    body={"org_id":dest,"id":child,"version":detail(child)["version"],"request_key":"transfer-child","action":"transfer","fields":{"target_org_id":source,"source_version":detail(host)["version"],"children":[]}}
    send(body)
    assert detail(child)["org_id"]==source and detail(child)["parent_id"] is None and detail(child)["allocation"]=="warehouse"
    assert detail(host)["component_count"]==0 and hist(host)[0]["action"]=="component_removed"
    for o in (source,dest):
        req(root,"/organizations/"+o+"/change",200,{"action":"archive"})
        impact=req(root,"/runbooks/purge-impact?id="+o,200)
        req(root,"/organizations/"+o+"/purge",200,{"mode":"delete","confirmation":o,"snapshot":impact["snapshot"]})
    detail(host,status=404);detail(child,status=404)
    print("PASS: direct cross-org asset and assembly transfer, identity, atomicity, ACL, historical scopes, replay, stale versions, detach to destination warehouse")
