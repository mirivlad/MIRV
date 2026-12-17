"""Live HTTP regression for atomic component placement and disposition."""
def exercise_composition(req, root, editor, viewer):
    def org(name):
        return req(root,"/organizations",200,{"name":name,"request_key":"composition-"+name.replace(" ","-")})["id"]
    source=org("Composition source")
    dest=org("Composition target")
    req(root,"/organizations/"+source+"/members",200,{"username":"acl-editor","role":"editor","expected":"none"})
    req(root,"/organizations/"+source+"/members",200,{"username":"acl-viewer","role":"viewer","expected":"none"})
    req(root,"/organizations/"+dest+"/members",200,{"username":"acl-viewer","role":"viewer","expected":"none"})
    def create(o,key,kind="component",allocation="warehouse"):
        return req(root,"/inventory/write",200,{"org_id":o,"action":"create","version":0,"request_key":"comp-"+key,"fields":{"name":key,"kind":kind,"allocation":allocation,"condition":"working","accounting":"written_off","obsolescence":"obsolete"}})["id"]
    def detail(id,client=root,status=200):return req(client,"/inventory/assets/"+id,status)
    def history(id,client=root):return req(client,"/inventory/assets/"+id+"/history",200)
    def components(id,client=root,status=200):return req(client,"/inventory/assets/"+id+"/components",status)
    def operation(id,key,action,fields,client=editor,status=200,version=None):
        return req(client,"/inventory/lifecycle",status,{"org_id":source,"id":id,"version":detail(id)["version"] if version is None else version,"request_key":"comp-"+key,"action":action,"fields":fields})
    a=create(source,"server-a","server","service")
    b=create(source,"server-b","server","service")
    foreign=create(dest,"foreign-server","server","service")
    disk=create(source,"disk-1")
    ram=create(source,"ram-1")
    spares=create(source,"disk-2")
    fields={"target_id":a,"target_version":1}
    operation(disk,"viewer-install","move",fields,viewer,403)
    operation(disk,"foreign-install","move",{"target_id":foreign,"target_version":1},status=409)
    operation(disk,"not-host","move",{"target_id":ram,"target_version":1},status=409)
    first=operation(disk,"install","move",fields)
    assert first["version"]==2
    assert operation(disk,"install","move",fields,version=1)==first
    operation(disk,"install","move",{"target_id":b,"target_version":1},status=409,version=1)
    assert detail(a)["version"]==2 and detail(disk)["parent_id"]==a
    assert [x["id"] for x in components(a,viewer)]==[disk]
    assert history(a)[0]["action"]=="component_added"
    assert all(x["id"]!=disk for x in req(root,"/inventory/assets?org="+source+"&stock=1",200))
    targets=req(editor,"/inventory/assets/"+disk+"/targets?q=server",200)
    assert {x["id"] for x in targets}=={b}
    components(foreign,editor,404)
    operation(disk,"stale-source","move",{"source_version":1,"target_id":b,"target_version":1},status=409)
    operation(disk,"stale-target","move",{"source_version":2,"target_id":b,"target_version":2},status=409)
    assert detail(disk)["parent_id"]==a and detail(b)["version"]==1
    operation(disk,"direct","move",{"source_version":2,"target_id":b,"target_version":1})
    assert not components(a) and [x["id"] for x in components(b)]==[disk]
    assert detail(b)["version"]==2 and detail(a)["version"]==3
    evt=history(disk)[0]["snapshot"]["event"]
    assert evt["from_parent_id"]==a and evt["to_parent_id"]==b
    assert history(disk)[0]["snapshot"]["parent_version"]==detail(b)["version"]
    assert history(a)[0]["action"]=="component_removed" and history(b)[0]["action"]=="component_added"
    operation(disk,"repair","move",{"source_version":2,"allocation":"repair"})
    assert detail(disk)["parent_id"] is None and detail(disk)["allocation"]=="repair"
    operation(disk,"reinstall","move",{"target_id":b,"target_version":3})
    sale={"source_version":4,"disposition":"sold","date":"2026-12-17","recipient":"Synthetic buyer","price":"25.50","currency":"RUB","sanitization":"recorded","notes":"Recorded claim"}
    operation(disk,"bad-sale","dispose",{**sale,"price":"-1"},status=400)
    assert detail(disk)["parent_id"]==b
    operation(disk,"reject-document","dispose",{**sale,"document":"Unsupported reference"},status=400)
    assert detail(disk)["parent_id"]==b and detail(disk)["disposition"]=="retained" and detail(b)["version"]==4
    operation(disk,"sold","dispose",sale)
    assert detail(disk)["disposition"]=="sold" and detail(disk)["parent_id"] is None
    assert detail(disk)["disposition_on"]=="2026-12-17" and detail(b)["version"]==5
    assert detail(disk)["accounting"]=="written_off" and detail(disk)["condition"]=="working" and detail(disk)["obsolescence"]=="obsolete" and detail(disk)["archived_at"] is None
    assert history(disk)[0]["snapshot"]["event"]["price"]=="25.50"
    assert "document" not in history(disk)[0]["snapshot"]["event"]
    assert history(disk)[0]["snapshot"]["event"]["notes"]=="Recorded claim"
    operation(disk,"sold-reinstall","move",{"target_id":a,"target_version":3},status=409)
    operation(ram,"installed-ram","move",{"target_id":b,"target_version":5})
    operation(spares,"installed-spare","move",{"target_id":b,"target_version":6})
    assembly={"disposition":"sold","date":"2026-12-17","recipient":"Assembly buyer","price":"700","currency":"RUB","children":[{"id":ram,"version":2,"decision":"include"},{"id":spares,"version":2,"decision":"warehouse"}]}
    operation(b,"incomplete","dispose",{**assembly,"children":assembly["children"][:1]},status=409)
    operation(b,"stale-child","dispose",{**assembly,"children":[assembly["children"][0],{**assembly["children"][1],"version":1}]},status=409)
    assert detail(ram)["parent_id"]==b and detail(ram)["disposition"]=="retained" and detail(spares)["parent_id"]==b
    operation(b,"sell-assembly","dispose",assembly)
    assert detail(b)["disposition"]=="sold" and not components(b)
    assert detail(ram)["disposition"]=="sold" and detail(ram)["parent_id"] is None
    assert detail(spares)["disposition"]=="retained" and detail(spares)["allocation"]=="warehouse"
    assert "price" not in history(ram)[0]["snapshot"]["event"]
    assert "document" not in history(b)[0]["snapshot"]["event"] and "document" not in history(ram)[0]["snapshot"]["event"]
    assert spares in {x["id"] for x in req(root,"/inventory/assets?org="+source+"&stock=1",200)}
    assert disk not in {x["id"] for x in req(root,"/inventory/assets?org="+source+"&stock=1",200)}
    # Scope-wide purge preserves assembled assets, assignment is atomic for
    # the parent and its current children. Destination cannot read prior scope.
    operation(spares,"reinstall-spare","move",{"target_id":a,"target_version":3})
    extra=[]
    for exit_kind in ("transferred","recycled","lost"):
        x=create(source,"exit-"+exit_kind);extra.append(x)
        operation(x,"install-"+exit_kind,"move",{"target_id":a,"target_version":detail(a)["version"]})
        if exit_kind=="transferred":
            operation(x,"no-recipient","dispose",{"source_version":detail(a)["version"],"disposition":exit_kind,"date":"2026-12-17"},status=400)
        operation(x,"dispose-"+exit_kind,"dispose",{"source_version":detail(a)["version"],"disposition":exit_kind,"date":"2026-12-17","recipient":"Synthetic recipient"})
        assert detail(x)["disposition"]==exit_kind and detail(x)["parent_id"] is None and detail(x)["archived_at"] is None
    req(root,"/organizations/"+source+"/change",200,{"action":"archive"})
    impact=req(root,"/runbooks/purge-impact?id="+source,200)
    assert impact["assets"]==8
    req(root,"/organizations/"+source+"/purge",200,{"mode":"detach","confirmation":source,"snapshot":impact["snapshot"]})
    assert detail(spares)["parent_id"]==a and detail(a)["role"]=="custodian"
    assert [x["id"] for x in components(a)]==[spares]
    detail(spares,viewer,404)
    def assign(id,key,status=200,version=None):
        return req(root,"/inventory/write",status,{"org_id":dest,"id":id,"action":"assign","version":detail(id)["version"] if version is None else version,"request_key":"comp-"+key})
    assign(spares,"child-alone",409)
    va=detail(a)["version"]
    assembled=assign(a,"assign-host")
    assert assign(a,"assign-host",version=va)==assembled
    assert detail(spares,viewer)["org_id"]==dest and detail(spares,viewer)["parent_id"]==a
    assert len(history(spares,viewer))==1 and history(spares,viewer)[0]["action"]=="assign"
    for id in (b,ram,disk,*extra):assign(id,"assign-"+id)
    req(root,"/organizations/"+dest+"/change",200,{"action":"archive"})
    impact=req(root,"/runbooks/purge-impact?id="+dest,200)
    assert impact["assets"]==9
    req(root,"/organizations/"+dest+"/purge",200,{"mode":"delete","confirmation":dest,"snapshot":impact["snapshot"]})
    detail(a,root,404);detail(spares,root,404)
    print("PASS: atomic component install/direct swap/remove/repair/dispose, assembly sale decisions and rollback, version checks, replay, ACL, custody and purge")
