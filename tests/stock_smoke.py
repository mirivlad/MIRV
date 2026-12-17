"""Transactional quantitative stock regression through the actual HTTP service."""
from decimal import Decimal
def exercise_stock(req, root, editor, viewer):
    def org(name):
        return req(root,"/organizations",200,{"name":name,"request_key":"stock-"+name.replace(" ","-")})["id"]
    source=org("Stock source")
    dest=org("Stock destination")
    for user,role in [("acl-editor","editor"),("acl-viewer","viewer")]:
        req(root,"/organizations/"+source+"/members",200,{"username":user,"role":role,"expected":"none"})
    req(root,"/organizations/"+dest+"/members",200,{"username":"acl-viewer","role":"viewer","expected":"none"})
    def detail(id,c=root,status=200):return req(c,"/inventory/stock/"+id,status)
    def lots(id):return req(root,"/inventory/stock/"+id+"/lots",200)
    def history(id,c=root):return req(c,"/inventory/stock/"+id+"/history",200)
    def qty(id,n):assert Decimal(detail(id)["quantity"])==Decimal(n),(id,detail(id))
    def create(o,key,name="RAM DDR4",unit="piece",minimum="20"):
        return req(root,"/inventory/stock/write",200,{"org_id":o,"action":"create","version":0,"request_key":"stock-"+key,"fields":{"name":name,"unit":unit,"minimum":minimum}})["id"]
    def op(id,key,action,fields=None,c=root,status=200,o=source,v=None):
        return req(c,"/inventory/stock/write",status,{"org_id":o,"id":id,"version":detail(id)["version"] if v is None else v,"request_key":"stock-"+key,"action":action,"fields":fields or {}})
    def fields(q,date="2026-12-17",**kw):return {"quantity":str(q),"date":date,**kw}
    a=create(source,"source");b=create(dest,"dest")
    loc=req(root,"/directory/write",200,{"org_id":source,"kind":"location","action":"create","request_key":"stock-loc","name":"Room A"})["id"]
    other=req(root,"/directory/write",200,{"org_id":dest,"kind":"location","action":"create","request_key":"stock-loc2","name":"Room B"})["id"]
    qty(a,0); assert detail(a)["low"]
    op(a,"viewer","receive",fields(10),viewer,403)
    op(a,"wrong-location","receive",fields(10,location_id=other),status=409)
    op(a,"fraction","receive",fields("1.5"),status=400)
    first=op(a,"first","receive",fields(100,"2026-11-15",supplier="Supplier A",location_id=loc),editor)
    assert op(a,"first","receive",fields(100,"2026-11-15",supplier="Supplier A",location_id=loc),editor,v=1)==first
    op(a,"first","receive",fields(101,"2026-11-15",supplier="Supplier A",location_id=loc),editor,409,v=1)
    op(a,"second","receive",fields(50,"2026-12-10",supplier="Supplier B"))
    qty(a,150); assert not detail(a)["low"]
    before=detail(a)["version"]
    op(a,"too-many","consume",fields(151),status=409); qty(a,150); assert detail(a)["version"]==before
    consumed=op(a,"consume","consume",fields(104,notes="Synthetic deployment"))
    qty(a,46); assert Decimal(lots(a)[-1]["quantity"])==46
    assert [Decimal(x["quantity"]) for x in history(a)[0]["data"]["allocations"]]==[100,4]
    op(a,"return","return",fields(4,return_event_id=consumed["event_id"],location_id=loc));qty(a,50)
    op(a,"over-return","return",fields(101,return_event_id=consumed["event_id"]),status=409)
    op(a,"archive-nonzero","archive",status=409)
    op(a,"move-local","move",fields(5,location_id=loc));qty(a,50)
    move=fields(7,target_item_id=b,target_version=str(detail(b)["version"]),location_id=other)
    op(a,"move-no-acl","move",move,editor,403)
    op(a,"move-stale","move",{**move,"target_version":"99"},status=409)
    op(a,"move-cross","move",move);qty(a,43);qty(b,7)
    assert history(b)[0]["action"]=="move_in" and "destination_item_id" not in history(b)[0]["data"]
    detail(b,editor,404)
    assert all(x["id"]!=b for x in req(editor,"/inventory/stock",200))
    host=req(root,"/inventory/write",200,{"org_id":source,"version":0,"action":"create","request_key":"stock-host","fields":{"name":"Stock host","kind":"server"}})["id"]
    op(a,"stale-host","extract",fields(1,host_id=host,host_version="99"),status=409);qty(a,43)
    extracted=op(a,"extract","extract",fields(1,host_id=host,host_version="1",serial_number="STOCK-SN"))
    asset=extracted["asset_id"];qty(a,42)
    assert req(root,"/inventory/assets/"+asset,200)["parent_id"]==host
    assert req(root,"/inventory/assets/"+asset,200)["serial_number"]=="STOCK-SN"
    assert req(root,"/inventory/assets/"+host+"/components",200)[0]["id"]==asset
    lot=next(x for x in lots(a) if Decimal(x["quantity"])>0)
    op(a,"adjust-no-reason","adjust",fields(1,lot_id=lot["id"]),status=400)
    old=Decimal(lot["quantity"])
    op(a,"adjust","adjust",fields(old+1,lot_id=lot["id"],notes="Recount"));qty(a,43)
    op(a,"dispose","dispose",fields(24,disposition="sold",recipient="Synthetic buyer"));qty(a,19)
    assert a in {x["id"] for x in req(root,"/inventory/stock?low=1",200)}
    cable=create(source,"cable","UTP cable","meter","0.125")
    op(cable,"cable-in","receive",fields("1.235"));op(cable,"cable-out","consume",fields("0.111"));qty(cable,"1.124")
    op(cable,"precision","consume",fields("0.0001"),status=400)
    op(cable,"cable-extract","extract",fields(1),status=400)
    op(cable,"cable-empty","consume",fields("1.124"));op(cable,"cable-archive","archive");assert detail(cable)["archived_at"]
    op(cable,"cable-restore","restore");assert not detail(cable)["archived_at"]
    zero=lots(cable)[0];assert Decimal(zero["quantity"])==0
    op(cable,"cable-recount","adjust",fields("0.125",lot_id=zero["id"],notes="Found remainder"));qty(cable,"0.125")
    req(root,"/organizations/"+source+"/change",200,{"action":"archive"})
    impact=req(root,"/runbooks/purge-impact?id="+source,200)
    assert impact["stock_items"]==2 and impact["stock_lots"]>=2
    req(root,"/organizations/"+source+"/purge",200,{"mode":"detach","confirmation":source,"snapshot":impact["snapshot"]})
    detail(a,viewer,404); assert detail(a)["role"]=="custodian";qty(a,19)
    op(a,"assign","assign",o=dest);op(cable,"assign-cable","assign",o=dest)
    req(root,"/inventory/write",200,{"org_id":dest,"id":host,"version":req(root,"/inventory/assets/"+host,200)["version"],"action":"assign","request_key":"stock-assign-host","fields":{}})
    assert len(history(a,viewer))==1 and history(a,viewer)[0]["action"]=="assign"
    req(root,"/organizations/"+dest+"/change",200,{"action":"archive"})
    impact=req(root,"/runbooks/purge-impact?id="+dest,200)
    req(root,"/organizations/"+dest+"/purge",200,{"mode":"delete","confirmation":dest,"snapshot":impact["snapshot"]})
    detail(a,status=404);detail(b,status=404)
    print("PASS: quantitative stock, FIFO, decimal precision, replay, ACL, stale writes, returns, local/cross-org transfers, extraction, adjustment, disposal, minimum, archive, detach/assign/purge")
    source=org("Auto stock source");dest=org("Auto stock target")
    req(root,"/organizations/"+source+"/members",200,{"username":"acl-editor","role":"editor","expected":"none"})
    a=create(source,"automatic","Automatic RAM")
    def move_auto(key,q,c=root,status=200,**extra):
        return op(a,key,"move",fields(q,target_org_id=dest,**extra),c,status,o=source)
    def targets():return req(root,"/inventory/stock?org="+dest,200)
    op(a,"auto-receive","receive",fields(15),o=source)
    move_auto("auto-denied",1,editor,403);assert not targets()
    move_auto("auto-overdraw",16,status=409);assert not targets();qty(a,15)
    move_auto("auto-create",5);b=targets()[0]["id"];qty(a,10);qty(b,5)
    assert detail(b)["minimum"] is None and history(b)[0]["version"]==1
    assert op(a,"auto-create","move",fields(5,target_org_id=dest),o=source,v=2)["version"]==3
    assert len(targets())==1;qty(b,5)
    move_auto("auto-reuse",3);assert len(targets())==1;qty(b,8)
    duplicate=create(dest,"duplicate","Automatic RAM")
    move_auto("auto-ambiguous",1,status=409);qty(a,7);qty(b,8);qty(duplicate,0)
    move_auto("auto-explicit",1,target_item_id=duplicate,target_version="1");qty(a,6);qty(duplicate,1)
    for o in (source,dest):
        req(root,"/organizations/"+o+"/change",200,{"action":"archive"})
        impact=req(root,"/runbooks/purge-impact?id="+o,200)
        req(root,"/organizations/"+o+"/purge",200,{"mode":"delete","confirmation":o,"snapshot":impact["snapshot"]})
    print("PASS: automatic destination creation and reuse, ACL, atomic rollback, exact replay, ambiguity and explicit resolution")
