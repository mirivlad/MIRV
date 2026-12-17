def exercise_links(req,root,editor,viewer):
    org=req(root,"/organizations",200,{"name":"Link fixtures","request_key":"link-org"})["id"]
    other=req(root,"/organizations",200,{"name":"Link foreign","request_key":"link-org-other"})["id"]
    for user,role in [("acl-editor","editor"),("acl-viewer","viewer")]:
        req(root,"/organizations/"+org+"/members",200,{"username":user,"role":role,"expected":"none"})
    def card(o,key,kind):return req(root,"/inventory/write",200,{"org_id":o,"action":"create","version":0,"request_key":key,"fields":{"name":key,"kind":kind}})["id"]
    host=card(org,"link-host","server");sw=card(org,"link-software","software");foreign=card(other,"link-foreign-asset","software")
    col=req(root,"/runbooks/write",200,{"action":"collection.create","org_id":org,"title":"Links","request_key":"link-col"})["id"]
    doc=req(root,"/runbooks/write",200,{"action":"document.create","collection_id":col,"title":"Private linked document","body":"Synthetic","request_key":"link-doc"})["id"]
    def links(id,c=root):return req(c,"/inventory/assets/"+id+"/links",200)
    def target(id,c=root):return req(c,"/inventory/assets/"+id+"/link-targets",200)
    def ver(id):return req(root,"/inventory/assets/"+id,200)["version"]
    def b(id,k,t,key,action="add",version=None,tv=None):
        return {"id":id,"version":ver(id) if version is None else version,"target_id":t,"kind":k,"action":action,"target_version":tv,"request_key":key}
    def send(payload,c=root,status=200):return req(c,"/inventory/link",status,payload)
    assert foreign not in [x["target_id"] for x in target(host)]
    send(b(host,"asset",foreign,"link-cross",tv=1),status=404)
    item=b(host,"asset",sw,"link-sw",tv=1)
    send(item,viewer,403);result=send(item,editor);assert send(item,editor)==result
    assert ver(host)==2 and ver(sw)==2
    assert links(host,viewer)[0]["target_id"]==sw and links(sw,viewer)[0]["target_id"]==host
    send(b(host,"asset",sw,"link-duplicate",tv=2),status=409)
    send(b(host,"runbook",doc,"link-doc-add"))
    assert {x["target_id"] for x in links(host,viewer)}=={sw,doc}
    req(root,"/runbooks/acl",200,{"kind":"document","id":doc,"users":[],"restricted":True,"version":1})
    assert {x["target_id"] for x in links(host,viewer)}=={sw}
    assert doc not in [x["target_id"] for x in target(host,editor)]
    h=req(viewer,"/inventory/assets/"+host+"/history",200)
    assert all("Private linked document" not in str(x) and doc not in str(x) for x in h)
    send(b(sw,"asset",host,"link-sw-remove",action="remove",tv=ver(host)),editor)
    assert not links(sw,viewer)
    assert [x["target_id"] for x in links(host)]==[doc]
    for o in (org,other):
        req(root,"/organizations/"+o+"/change",200,{"action":"archive"})
        impact=req(root,"/runbooks/purge-impact?id="+o,200)
        req(root,"/organizations/"+o+"/purge",200,{"mode":"delete","confirmation":o,"snapshot":impact["snapshot"]})
    print("PASS: typed asset and Runbook links, reverse relationship, version history, ACL revocation, replay, purge")
