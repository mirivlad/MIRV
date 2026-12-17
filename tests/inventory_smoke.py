"""Live HTTP tests of Inventory in the disposable compose stack."""

def exercise_inventory(req, root, editor, viewer):
    def org(name):
        return req(root, "/organizations", 200, {"name": name, "request_key": "inv-org-"+name.replace(" ","-")})["id"]
    source=org("Inventory source")
    dest=org("Inventory target")
    req(root,"/organizations/"+source+"/members",200,{"username":"acl-editor","role":"editor","expected":"none"})
    req(root,"/organizations/"+source+"/members",200,{"username":"acl-viewer","role":"viewer","expected":"none"})
    req(root,"/organizations/"+dest+"/members",200,{"username":"acl-viewer","role":"viewer","expected":"none"})
    def directory(o,kind,key,name):
        return req(root,"/directory/write",200,{"org_id":o,"kind":kind,"action":"create","request_key":key,"name":name})["id"]
    staff=directory(source,"staff","inv-staff","Source staff")
    custodian=directory(source,"staff","inv-custodian","Material custodian")
    room=directory(source,"location","inv-room","Source room")
    dept=directory(source,"department","inv-dept","Source department")
    foreign=directory(dest,"location","inv-foreign-room","Foreign room")
    def write(o,action,key,status=200,client=root,id=None,version=0,fields=None):
        data={"org_id":o,"action":action,"request_key":key,"version":version}
        if id is not None:data["id"]=id
        if fields is not None:data["fields"]=fields
        return req(client,"/inventory/write",status,data)
    def read(o,client=root,status=200,extra=""):
        return req(client,"/inventory/assets?org="+o+extra,status)
    def detail(id,client=root,status=200):
        return req(client,"/inventory/assets/"+id,status)
    def history(id,client=root,status=200):
        return req(client,"/inventory/assets/"+id+"/history",status)

    fields={"name":"Test reserve PC","kind":"pc","inventory_number":"INV-147","serial_number":"SN-123",
            "allocation":"reserve","condition":"working","accounting":"written_off","obsolescence":"obsolete",
            "supplier":"Test supplier","purchased_on":"2025-01-02","warranty_until":"2028-01-02",
            "notes":"Synthetic asset","user_id":staff,"responsible_id":custodian,"department_id":dept,"location_id":room}
    row=write(source,"create","inv-first",client=editor,fields=fields)
    aid=row["id"]
    assert row["version"]==1
    assert write(source,"create","inv-first",client=editor,fields=fields)==row
    write(source,"create","inv-first",409,editor,fields={**fields,"name":"different"})
    assert detail(aid,viewer)["role"]=="viewer"
    assert detail(aid,viewer)["user_id"]==staff and detail(aid)["responsible_id"]==custodian
    assert detail(aid)["location_name"]=="Source room" and detail(aid)["department_name"]=="Source department"
    assert detail(aid)["allocation"]=="reserve" and detail(aid)["condition"]=="working" and detail(aid)["accounting"]=="written_off"
    assert detail(aid)["disposition"]=="retained" and detail(aid)["purchased_on"]=="2025-01-02"
    assert len(history(aid))==1 and history(aid)[0]["snapshot"]["user_name"]=="Source staff"
    assert [a["id"] for a in read(source,extra="&stock=1&q=INV-147")]==[aid]
    assert [a["id"] for a in read(source,extra="&q=SN-123")]==[aid]
    assert not read(source,extra="&kind=vm")
    assert not read(source,extra="&offset=1")
    assert {x["org_id"] for x in req(editor,"/inventory/assets",200)}=={source}
    read(dest,editor,403)
    write(source,"create","inv-denied",403,viewer,fields=fields)
    write(dest,"create","inv-cross-org",403,editor,fields={"name":"No","kind":"pc"})
    write(source,"create","inv-cross-ref",409,fields={**fields,"location_id":foreign})
    write(source,"create","inv-wrong-kind",409,fields={**fields,"user_id":room})
    write(source,"create","inv-bad-date",400,fields={"name":"Bad","kind":"pc","purchased_on":"2026-02-31"})
    write(source,"create","inv-exit-edit",400,fields={"name":"Bad","kind":"pc","disposition":"sold"})
    # New references to archived directory entries are rejected; an existing
    # asset retains identity and label while unrelated fields can be edited.
    req(root,"/directory/write",200,{"org_id":source,"kind":"staff","action":"archive","id":staff,"version":1,"request_key":"inv-archive-staff"})
    assert detail(aid)["user_archived"] is True
    write(source,"create","inv-archived-ref",409,fields=fields)
    edit={**fields,"allocation":"warehouse"}
    assert write(source,"update","inv-edit",id=aid,version=1,fields=edit)["version"]==2
    write(source,"update","inv-stale",409,id=aid,version=1,fields=edit)
    assert history(aid)[0]["snapshot"]["allocation"]=="warehouse"
    assert write(source,"archive","inv-archive",id=aid,version=2)["version"]==3
    assert not read(source) and read(source,extra="&archived=1")[0]["id"]==aid
    write(source,"update","inv-archived-edit",409,id=aid,version=3,fields=edit)
    assert write(source,"restore","inv-restore",id=aid,version=3)["version"]==4
    # A blank asset requires only its name, type, and organization.
    other=write(dest,"create","inv-minimal",fields={"name":"Test VM","kind":"vm"})["id"]
    assert detail(other)["condition"]=="unknown"
    detail(other,editor,404); history(other,editor,404)
    req(root,"/organizations/"+source+"/change",200,{"action":"archive"})
    detail(aid,root,404); detail(aid,viewer,404)
    assert all(a["id"]!=aid for a in req(root,"/inventory/assets",200))
    impact=req(root,"/runbooks/purge-impact?id="+source,200)
    assert impact["assets"]==1 and impact["staff"]==2
    req(root,"/organizations/"+source+"/purge",409,{"mode":"detach","confirmation":source,"snapshot":"stale"})
    req(root,"/organizations/"+source+"/purge",200,{"mode":"detach","confirmation":source,"snapshot":impact["snapshot"]})
    req(root,"/organizations/"+source+"/purge",200,{"mode":"detach","confirmation":source,"snapshot":impact["snapshot"]})
    assert req(root,"/inventory/assets?unassigned=1",200)[0]["id"]==aid
    assert not req(viewer,"/inventory/assets?unassigned=1",200)
    detail(aid,viewer,404);history(aid,viewer,404)
    detached=detail(aid)
    assert detached["org_id"] is None and detached["role"]=="custodian" and detached["version"]==5
    assert all(detached[k] is None for k in ("user_id","responsible_id","location_id","department_id"))
    assert history(aid)[0]["action"]=="detach" and history(aid)[0]["snapshot"]["user_name"]=="Source staff"
    write(dest,"assign","inv-forbidden-assign",403,viewer,id=aid,version=5)
    assert write(dest,"assign","inv-assign",id=aid,version=5)["version"]==6
    assert write(dest,"assign","inv-assign",id=aid,version=5)["version"]==6
    assert not req(root,"/inventory/assets?unassigned=1",200)
    assert detail(aid,viewer)["org_id"]==dest and detail(aid,viewer)["user_id"] is None
    assert len(history(aid,viewer))==1 and history(aid,viewer)[0]["action"]=="assign"
    assert len(history(aid))==6
    # Directory group may be assigned independently; no implicit asset remap.
    group=next(x for x in req(root,"/directory/unassigned",200) if x["records"]==4)
    req(root,"/directory/assign",200,{"book_id":group["id"],"org_id":dest})
    assert detail(aid)["user_id"] is None
    req(root,"/organizations/"+dest+"/change",200,{"action":"archive"})
    impact=req(root,"/runbooks/purge-impact?id="+dest,200)
    assert impact["assets"]==2
    req(root,"/organizations/"+dest+"/purge",200,{"mode":"delete","confirmation":dest,"snapshot":impact["snapshot"]})
    detail(aid,root,404);detail(other,root,404);history(aid,root,404)
    # Verify a non-instance-admin custodian cannot be disabled or bypassed.
    third=org("Inventory custodian source")
    fourth=org("Inventory custodian target")
    req(root,"/organizations/"+third+"/members",200,{"username":"acl-editor","role":"owner","expected":"none"})
    req(root,"/organizations/"+fourth+"/members",200,{"username":"acl-editor","role":"admin","expected":"none"})
    private=write(third,"create","inv-custody-asset",client=editor,fields={"name":"Test custody asset","kind":"component"})["id"]
    req(root,"/organizations/"+third+"/change",200,{"action":"archive"})
    impact=req(editor,"/runbooks/purge-impact?id="+third,200)
    req(editor,"/organizations/"+third+"/purge",200,{"mode":"detach","confirmation":third,"snapshot":impact["snapshot"]})
    detail(private,root,404)
    assert detail(private,editor)["role"]=="custodian"
    editor_id=req(editor,"/auth/me",200)["id"]
    req(root,"/accounts/"+editor_id+"/change",409,{"action":"disable"})
    assert detail(private,editor)["role"]=="custodian"
    write(fourth,"assign","inv-custody-assign",client=editor,id=private,version=2)
    assert detail(private,root)["org_id"]==fourth
    req(root,"/organizations/"+fourth+"/change",200,{"action":"archive"})
    impact=req(root,"/runbooks/purge-impact?id="+fourth,200)
    req(root,"/organizations/"+fourth+"/purge",200,{"mode":"delete","confirmation":fourth,"snapshot":impact["snapshot"]})
    print("PASS: private asset custodian protected from account disable; instance admin cannot bypass custody")
    print("PASS: Inventory fields, independent states, directory integrity, ACL, stale writes, replay, archive/restore, private detach, reassignment, history isolation and delete")
