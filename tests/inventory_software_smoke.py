def exercise_software(req,root,editor,viewer):
    org=req(root,"/organizations",200,{"name":"Software test","request_key":"sw-org"})["id"]
    req(root,"/organizations/"+org+"/members",200,{"username":"acl-viewer","role":"viewer","expected":"none"})
    body={"org_id":org,"action":"create","version":0,"request_key":"sw-create","fields":{"name":"Office","kind":"software","software_version":"2024","license_type":"Subscription","license_seats":"10","license_until":"2000-01-01"}}
    def send(b=body,c=root,status=200):return req(c,"/inventory/write",status,b)
    send(c=viewer,status=403)
    send({**body,"request_key":"sw-bad","fields":{**body["fields"],"license_seats":"0"}},status=400)
    send({**body,"request_key":"sw-kind","fields":{**body["fields"],"kind":"pc"}},status=400)
    a=send();assert send()==a
    id=a["id"];path="/inventory/assets/"+id
    assert req(viewer,path,200)["license_seats"]==10
    assert req(editor,path,404)
    assert id in [x["id"] for x in req(viewer,"/inventory/software/expiring",200)]
    assert id not in [x["id"] for x in req(editor,"/inventory/software/expiring",200)]
    edit={**body,"id":id,"action":"update","version":1,"request_key":"sw-edit","fields":{"name":"Office","kind":"software","license_until":None,"license_seats":"15"}}
    assert send(edit)["version"]==2
    assert req(root,path,200)["software_version"]=="2024"
    assert req(root,path,200)["license_until"] is None
    assert id not in [x["id"] for x in req(root,"/inventory/software/expiring",200)]
    assert req(root,path+"/history",200)[1]["snapshot"]["license_seats"]==10
    send({**edit,"request_key":"sw-stale"},status=409)
    req(root,"/organizations/"+org+"/change",200,{"action":"archive"})
    impact=req(root,"/runbooks/purge-impact?id="+org,200)
    req(root,"/organizations/"+org+"/purge",200,{"mode":"delete","confirmation":org,"snapshot":impact["snapshot"]})
    req(root,path,404)
    print("PASS: software metadata, nullable expiry, history, ACL, replay, validation, expiry overview and purge")
