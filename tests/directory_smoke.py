"""Directory API tests using the existing disposable browser/API test accounts."""

def exercise_directory(req, root, editor, viewer):
    def org(name):
        return req(root, "/organizations", 200, {"name": name, "request_key": "dir-" + name.replace(" ", "-")})["id"]
    source=org("Directory source")
    dest=org("Directory target")
    req(root,"/organizations/"+source+"/members",200,{"username":"acl-viewer","role":"viewer","expected":"none"})
    def write(o, kind, action, key, status=200, client=root, **fields):
        return req(client, "/directory/write", status, {"org_id":o,"kind":kind,"action":action,"request_key":key,**fields})
    def read(o, kind, client=root, status=200, archived=False):
        return req(client, "/directory?org="+o+"&kind="+kind+"&archived="+str(int(archived)), status)
    before=req(root,"/accounts",200)
    dept=write(source,"department","create","dir-dept",name="Accounting")["id"]
    record=write(source,"staff","create","dir-staff",name="Synthetic employee",parent_id=dept,position="Accountant",code="TEST-001")
    assert write(source,"staff","create","dir-staff",name="Synthetic employee",parent_id=dept,position="Accountant",code="TEST-001")==record
    assert req(root,"/accounts",200)==before
    assert read(source,"staff",viewer)[0]["parent_name"]=="Accounting"
    read(source,"staff",editor,403)
    write(source,"staff","create","dir-viewer",403,client=viewer,name="Denied")
    building=write(source,"location","create","dir-building",name="Office")["id"]
    room=write(source,"location","create","dir-room",name="101",parent_id=building)["id"]
    write(source,"location","update","dir-cycle",409,id=building,name="Office",parent_id=room,version=1)
    write(source,"location","archive","dir-parent-archive",409,id=building,version=1)
    write(source,"department","archive","dir-dept-archive",409,id=dept,version=1)
    write(dest,"staff","create","dir-cross-tenant",409,name="Invalid",parent_id=dept)
    write(source,"staff","update","dir-stale",409,id=record["id"],name="Old",version=2)
    write(source,"staff","archive","dir-staff-archive",id=record["id"],version=1)
    assert not read(source,"staff") and read(source,"staff",archived=True)[0]["id"]==record["id"]
    write(source,"staff","restore","dir-staff-restore",id=record["id"],version=2)
    write(dest,"location","create","dir-existing",name="Existing room")
    # All mode filters memberships before global ordering/pagination.
    all_path="/directory?all=1&kind=location"
    rows=req(root,all_path,200)
    assert {source,dest} <= {r["org_id"] for r in rows}
    assert {r["org_id"] for r in req(viewer,all_path,200)}=={source}
    assert all(r["org_id"]!=source and r["org_id"]!=dest for r in req(editor,all_path,200))
    assert req(root,all_path+"&q=Existing%20room",200)[0]["org_id"]==dest
    assert not req(viewer,all_path+"&q=Existing%20room",200)
    req(root,"/directory?kind=location",400)
    req(root,all_path+"&org="+source,400)
    req(root,"/organizations/"+source+"/change",200,{"action":"archive"})
    read(source,"staff",status=403)
    assert all(r["org_id"]!=source for r in req(root,all_path,200))
    impact=req(root,"/runbooks/purge-impact?id="+source,200)
    assert [impact[k] for k in ("staff","departments","locations")]==[1,1,2]
    req(root,"/organizations/"+source+"/purge",409,{"mode":"detach","confirmation":source,"snapshot":"stale"})
    req(root,"/organizations/"+source+"/purge",200,{"mode":"detach","confirmation":source,"snapshot":impact["snapshot"]})
    group=next(x for x in req(root,"/directory/unassigned",200) if x["records"]==4)
    assert not req(viewer,"/directory/unassigned",200)
    req(viewer,"/directory?book="+group["id"]+"&kind=staff",403)
    assert req(root,"/directory?book="+group["id"]+"&kind=staff",200)[0]["id"]==record["id"]
    assert all(r["id"]!=record["id"] for r in req(root,"/directory?all=1&kind=staff",200))
    req(root,"/directory/assign",200,{"book_id":group["id"],"org_id":dest})
    assert read(dest,"staff")[0]["id"]==record["id"]
    assert read(dest,"staff")[0]["parent_id"]==dept
    assert len(read(dest,"location"))==3
    assert not any(x["id"]==group["id"] for x in req(root,"/directory/unassigned",200))
    req(root,"/organizations/"+dest+"/change",200,{"action":"archive"})
    impact=req(root,"/runbooks/purge-impact?id="+dest,200)
    assert [impact[k] for k in ("staff","departments","locations")]==[1,1,3]
    req(root,"/organizations/"+dest+"/purge",200,{"mode":"delete","confirmation":dest,"snapshot":impact["snapshot"]})
    assert req(root,"/accounts",200)==before
    print("PASS: independent employee records, hierarchy, ACL, archive, stale writes, detach/assign and purge")
