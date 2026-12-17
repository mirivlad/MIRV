import os,base64,csv,io,urllib.error,zipfile
def exercise_exchange(req,root,editor,viewer):
    org=req(root,"/organizations",200,{"name":"Exchange org","request_key":"exchange-org"})["id"]
    req(root,"/organizations/"+org+"/members",200,{"username":"acl-viewer","role":"viewer","expected":"none"})
    def body(text,key="exchange-batch",preview=False,fmt="csv"):
        return {"org_id":org,"request_key":key,"format":fmt,"data":base64.b64encode(text if isinstance(text,bytes) else text.encode()).decode(),"preview":preview}
    def send(b,c=root,status=200):return req(c,"/inventory/import",status,b)
    def assets():return req(root,"/inventory/assets?org="+org,200)
    good="name,kind,software_version,license_seats\nPC Alpha,pc,,\nOffice,software,2024,10"
    send(body(good),viewer,403);send(body(good),editor,403)
    assert send(body(good,preview=True))["count"]==2 and assets()==[]
    failed=send(body(good+"\nBad,other,,",key="exchange-invalid"),status=400)
    assert failed["error"]=="invalid_import_row" and not assets()
    result=send(body(good));assert result["count"]==2 and send(body(good))==result
    assert len(assets())==2
    send(body(good+"\nAnother,pc,,"),status=409);assert len(assets())==2
    def export(c,fmt,status):
        url=os.environ["MIRV_TEST_BASE"]+"/api/v1/inventory/export?org="+org+"&format="+fmt
        try:r=c.open(url)
        except urllib.error.HTTPError as e:r=e
        with r:
            assert r.status==status,(r.status,status)
            return r.read()
    rows=list(csv.DictReader(io.StringIO(export(viewer,"csv",200).decode("utf-8-sig"))))
    assert {r["name"] for r in rows}=={"PC Alpha","Office"}
    export(editor,"csv",403)
    book=export(root,"xlsx",200)
    assert zipfile.is_zipfile(io.BytesIO(book))
    assert send(body(book,"exchange-xlsx",True,"xlsx"))["count"]==2
    assert len(assets())==2
    assert send(body(book,"exchange-xlsx",False,"xlsx"))["count"]==2
    assert len(assets())==4
    req(root,"/organizations/"+org+"/change",200,{"action":"archive"})
    impact=req(root,"/runbooks/purge-impact?id="+org,200)
    req(root,"/organizations/"+org+"/purge",200,{"mode":"delete","confirmation":org,"snapshot":impact["snapshot"]})
    print("PASS: CSV and XLSX import/export, preview rollback, invalid-row atomicity, ACL, replay, batch conflict, purge")
