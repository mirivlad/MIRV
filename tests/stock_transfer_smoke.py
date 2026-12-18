"""Cross-organization transfer of quantitative stock materials."""
from decimal import Decimal
def exercise_stock_transfer(req,root,editor,viewer):
    def org(name):
        return req(root,"/organizations",200,{"name":name,"request_key":"stockx-"+name.replace(" ","-")})["id"]
    source=org("Stock transfer provenance");dest=org("Stock transfer destination")
    for user,role in [("acl-editor","editor"),("acl-viewer","viewer")]:
        req(root,"/organizations/"+source+"/members",200,{"username":user,"role":role,"expected":"none"})
    req(root,"/organizations/"+dest+"/members",200,{"username":"acl-viewer","role":"viewer","expected":"none"})
    def location(o,key,name):
        return req(root,"/directory/write",200,{"org_id":o,"kind":"location","action":"create","request_key":"stockx-"+key,"name":name})["id"]
    source_room=location(source,"source-room","Source room")
    dest_room=location(dest,"dest-room","Destination room")
    def create(o,key,name,unit,minimum=None,notes=None):
        fields={"name":name,"unit":unit}
        if minimum is not None:fields["minimum"]=str(minimum)
        if notes is not None:fields["notes"]=notes
        return req(root,"/inventory/stock/write",200,{"org_id":o,"action":"create","version":0,"request_key":"stockx-"+key,"fields":fields})["id"]
    def detail(id,client=root,status=200):return req(client,"/inventory/stock/"+id,status)
    def lots(id,client=root,status=200):return req(client,"/inventory/stock/"+id+"/lots",status)
    def history(id,client=root,status=200):return req(client,"/inventory/stock/"+id+"/history",status)
    def qty(id,n,client=root):assert Decimal(detail(id,client)["quantity"])==Decimal(str(n)),(id,detail(id,client))
    def fields(q,date="2026-12-17",**kw):return {"quantity":str(q),"date":date,**kw}
    def op(id,key,action,fields=None,client=root,status=200,o=source,version=None):
        return req(client,"/inventory/stock/write",status,{"org_id":o,"id":id,"version":detail(id)["version"] if version is None else version,"request_key":"stockx-"+key,"action":action,"fields":fields or {}})

    # FIFO transfer keeps original lot dates, suppliers and balances; the
    # automatic destination does not inherit the source minimum or notes.
    cable=create(source,"cable","Copper cable","meter","3",notes="Source-only note")
    op(cable,"cable-in-old","receive",fields("5.125","2026-11-01",supplier="Supplier A",location_id=source_room))
    op(cable,"cable-in-new","receive",fields("3.25","2026-12-01",supplier="Supplier B"))
    qty(cable,"8.375")
    moved=op(cable,"cable-move","move",fields("6.125","2026-12-15",target_org_id=dest,location_id=dest_room))
    assert moved["version"]==4
    qty(cable,"2.25");assert detail(cable)["low"] is True and detail(cable)["notes"]=="Source-only note"
    dest_cable=req(root,"/inventory/stock?org="+dest,200)[0]["id"]
    qty(dest_cable,"6.125")
    item=detail(dest_cable)
    assert item["name"]=="Copper cable" and item["unit"]=="meter" and item["minimum"] is None and item["notes"]=="" and item["low"] is False
    assert [Decimal(x["quantity"]) for x in lots(cable)]==[Decimal(0),Decimal("2.25")]
    destination_lots=lots(dest_cable)
    assert [(Decimal(x["quantity"]),x["received_on"],x["supplier"],x["location_name"]) for x in destination_lots]==[
        (Decimal("5.125"),"2026-11-01","Supplier A","Destination room"),
        (Decimal("1.000"),"2026-12-01","Supplier B","Destination room")]
    assert [Decimal(x["initial_quantity"]) for x in destination_lots]==[Decimal("5.125"),Decimal("1.000")]
    source_event=history(cable)[0]
    assert source_event["action"]=="move" and source_event["version"]==4
    assert source_event["data"]["destination_item_id"]==dest_cable and source_event["data"]["destination_location"]=="Destination room"
    assert [(Decimal(x["quantity"]),x["received_on"]) for x in source_event["data"]["allocations"]]==[
        (Decimal("5.125"),"2026-11-01"),(Decimal("1.000"),"2026-12-01")]
    incoming=history(dest_cable)[0]
    assert incoming["action"]=="move_in" and incoming["version"]==1 and incoming["data"]["created_item"] is True
    assert Decimal(incoming["data"]["quantity"])==Decimal("6.125") and incoming["data"]["date"]=="2026-12-15" and incoming["data"]["location"]=="Destination room"
    history(dest_cable,editor,404);lots(dest_cable,editor,404)
    assert [x["action"] for x in history(dest_cable,viewer)]==["move_in"]

    # Normalized names reuse an existing active destination item.
    cable_case=create(source,"cable-case","COPPER CABLE","meter")
    op(cable_case,"cable-case-in","receive",fields("2.5","2026-12-05",supplier="Supplier C",location_id=source_room))
    op(cable_case,"cable-case-move","move",fields("1.25","2026-12-16",target_org_id=dest,location_id=dest_room))
    qty(cable_case,"1.25");qty(dest_cable,"7.375")
    assert [x["id"] for x in req(root,"/inventory/stock?org="+dest+"&q=copper",200)]==[dest_cable]
    assert detail(dest_cable)["version"]==2 and history(dest_cable)[0]["version"]==2 and history(dest_cable)[0]["data"]["created_item"] is False

    # Matching is scoped by unit: a same-name item in another unit is neither
    # reused nor treated as an ambiguous destination.
    pack=create(dest,"rod-pack","Steel rod","pack")
    rod=create(source,"rod","Steel rod","meter")
    op(rod,"rod-in","receive",fields("3","2026-12-02",supplier="Steel supplier"))
    op(rod,"rod-move-1","move",fields("1","2026-12-15",target_org_id=dest,location_id=dest_room))
    rod_dest=next(x for x in req(root,"/inventory/stock?org="+dest,200) if x["name"]=="Steel rod" and x["unit"]=="meter")["id"]
    qty(rod_dest,"1")
    op(rod,"rod-move-2","move",fields("1","2026-12-16",target_org_id=dest,location_id=dest_room))
    qty(rod,"1");qty(rod_dest,"2");qty(pack,"0")
    assert detail(rod_dest)["version"]==2 and history(rod_dest)[0]["data"]["created_item"] is False and history(rod_dest)[1]["data"]["created_item"] is True
    assert len([x for x in req(root,"/inventory/stock?org="+dest,200) if x["name"]=="Steel rod"])==2

    # Archived destination items are ignored for automatic reuse and cannot be
    # selected explicitly; moving the remainder still leaves the source active.
    old_glass=create(dest,"glass-old","Glass pane","piece")
    op(old_glass,"glass-old-archive","archive",o=dest)
    glass=create(source,"glass","Glass pane","piece")
    op(glass,"glass-in","receive",fields("2","2026-12-03",supplier="Glass supplier"))
    op(glass,"glass-move-1","move",fields("1","2026-12-15",target_org_id=dest,location_id=dest_room))
    glass_dest=next(x for x in req(root,"/inventory/stock?org="+dest,200) if x["name"]=="Glass pane")["id"]
    assert glass_dest!=old_glass;qty(glass_dest,"1");qty(glass,"1")
    before=detail(glass)["version"]
    op(glass,"glass-archived-target","move",fields("1","2026-12-16",target_org_id=dest,target_item_id=old_glass,target_version=str(detail(old_glass)["version"]),location_id=dest_room),status=403)
    assert detail(glass)["version"]==before and Decimal(detail(old_glass)["quantity"])==0
    op(glass,"glass-move-2","move",fields("1","2026-12-17",target_org_id=dest,location_id=dest_room))
    qty(glass,"0");qty(glass_dest,"2")
    archived={x["id"] for x in req(root,"/inventory/stock?org="+dest+"&archived=1",200)}
    assert old_glass in archived and glass_dest not in archived

    # Explicit destinations validate organization, version, unit, name,
    # location and quantity before any lot or version change is kept.
    router=create(source,"router","Router module","piece")
    op(router,"router-in","receive",fields("3","2026-12-04",supplier="Router supplier"))
    router_pack=create(dest,"router-pack","Router module","pack")
    router_piece=create(dest,"router-piece","Router module","piece")
    router_switch=create(dest,"router-switch","Switch module","piece")
    before=detail(router)["version"]
    def bad(key,extra,status=409):
        f=fields(1,"2026-12-15",target_org_id=dest);f.update(extra)
        return op(router,key,"move",f,status=status)
    bad("router-unit",{"target_item_id":router_pack,"target_version":"1"})
    bad("router-name",{"target_item_id":router_switch,"target_version":"1"})
    bad("router-org",{"target_item_id":router_piece,"target_version":"1","target_org_id":source})
    bad("router-no-version",{"target_item_id":router_piece})
    bad("router-location",{"target_item_id":router_piece,"target_version":"1","location_id":source_room})
    bad("router-version-only",{"target_version":"1"},400)
    bad("router-zero",{"quantity":"0"},400)
    bad("router-fraction",{"quantity":"0.5"},400)
    bad("router-self",{"target_item_id":router,"target_version":str(before)},400)
    assert detail(router)["version"]==before and detail(router_piece)["version"]==1
    qty(router,"3");qty(router_pack,"0");qty(router_piece,"0");qty(router_switch,"0")
    op(router,"router-move","move",fields("1","2026-12-16",target_org_id=dest,target_item_id=router_piece,target_version="1",location_id=dest_room))
    qty(router,"2");qty(router_piece,"1")
    assert detail(router)["version"]==before+1 and detail(router_piece)["version"]==2
    incoming=history(router_piece)[0]
    assert incoming["action"]=="move_in" and incoming["version"]==2 and incoming["data"]["created_item"] is False

    # A selected lot is transferred even when it is not the oldest; selecting a
    # lot with insufficient quantity does not fall back to the other lots.
    selected=create(source,"selected","Selected lot","meter")
    op(selected,"selected-old","receive",fields("2","2026-01-01",supplier="Old supplier"))
    op(selected,"selected-new","receive",fields("2","2026-02-01",supplier="New supplier"))
    new_lot=next(x for x in lots(selected) if x["supplier"]=="New supplier")
    op(selected,"selected-overdraw","move",fields("3","2026-12-15",lot_id=new_lot["id"],target_org_id=dest,location_id=dest_room),status=409)
    qty(selected,"4")
    assert not [x for x in req(root,"/inventory/stock?org="+dest,200) if x["name"]=="Selected lot"]
    op(selected,"selected-move","move",fields("1","2026-12-16",lot_id=new_lot["id"],target_org_id=dest,location_id=dest_room))
    qty(selected,"3")
    assert [Decimal(x["quantity"]) for x in lots(selected)]==[Decimal(2),Decimal(1)]
    selected_dest=next(x for x in req(root,"/inventory/stock?org="+dest,200) if x["name"]=="Selected lot")["id"]
    qty(selected_dest,"1")
    assert [(Decimal(x["quantity"]),x["received_on"],x["supplier"]) for x in lots(selected_dest)]==[(Decimal(1),"2026-02-01","New supplier")]
    allocation=history(selected)[0]["data"]["allocations"][0]
    assert allocation["lot_id"]==new_lot["id"] and Decimal(allocation["quantity"])==1

    for o in (source,dest):
        req(root,"/organizations/"+o+"/change",200,{"action":"archive"})
        impact=req(root,"/runbooks/purge-impact?id="+o,200)
        req(root,"/organizations/"+o+"/purge",200,{"mode":"delete","confirmation":o,"snapshot":impact["snapshot"]})
    detail(cable,status=404);detail(dest_cable,status=404)
    print("PASS: cross-org stock FIFO provenance, normalized/unit-scoped reuse, archived destinations, explicit validation, selected lots, rollback and purge")
