CREATE FUNCTION mirv_kb.bundle_export(p_token bytea,p_id uuid) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; result jsonb;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 SELECT jsonb_build_object('title',d.title,'body',d.body,'attachments',
  coalesce((SELECT jsonb_agg(jsonb_build_object('id',a.id,'filename',a.filename,'data',encode(a.content,'base64')) ORDER BY a.id)
  FROM mirv_kb.attachments a WHERE a.document_id=d.id),'[]'::jsonb)) INTO result
 FROM mirv_kb.documents d WHERE d.id=p_id AND mirv_kb.document_role(actor,d.id) IS NOT NULL;
 IF result IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_kb.bundle_import(p_token bytea,p_collection uuid,p_title text,p_body text,p_files jsonb,p_key text,p_fingerprint text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; org uuid; col mirv_kb.collections%ROWTYPE; doc uuid; aid uuid; f jsonb; content bytea; total bigint:=0; result jsonb; prior text; old_id text;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 SELECT * INTO col FROM mirv_kb.collections WHERE id=p_collection FOR UPDATE;
 IF col.org_id IS NULL OR col.archived_at IS NOT NULL OR coalesce(mirv_kb.collection_role(actor,col.id),'') NOT IN ('owner','admin')
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_title IS NULL OR length(btrim(p_title)) NOT BETWEEN 1 AND 255 OR p_body IS NULL OR octet_length(p_body)>1048576
 OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' OR p_fingerprint IS NULL OR p_fingerprint !~ '^[a-f0-9]{64}$'
 OR p_files IS NULL OR jsonb_typeof(p_files)<>'array' OR jsonb_array_length(p_files)>100
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT r.fingerprint,r.result INTO prior,result FROM mirv_kb.requests r WHERE actor_id=actor AND request_key=p_key;
 IF FOUND THEN
 IF prior<>p_fingerprint THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
 IF coalesce(mirv_kb.document_role(actor,(result->>'id')::uuid),'') NOT IN ('owner','admin')
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 RETURN result;
 END IF;
 INSERT INTO mirv_kb.documents(collection_id,title,body,revision,restricted) VALUES(col.id,btrim(p_title),'',1,true) RETURNING id INTO doc;
 FOR f IN SELECT value FROM jsonb_array_elements(p_files) LOOP
 old_id:=f->>'id';
 IF old_id IS NULL OR old_id !~ '^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$' OR f->>'filename' IS NULL OR length(f->>'filename') NOT BETWEEN 1 AND 255
 OR f->>'mime' IS NULL OR f->>'data' IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 content:=decode(f->>'data','base64'); total:=total+octet_length(content);
 IF octet_length(content) NOT BETWEEN 1 AND 10485760 OR total>52428800 THEN RAISE EXCEPTION 'attachment quota' USING ERRCODE='M0013'; END IF;
 aid:=gen_random_uuid();
 INSERT INTO mirv_kb.attachments(id,document_id,filename,mime,content,actor_id,request_key)
 VALUES(aid,doc,f->>'filename',f->>'mime',content,actor,'bundle-'||aid::text);
 p_body:=replace(p_body,'attachments/'||old_id,'/api/v1/runbooks/attachment/'||aid::text);
 END LOOP;
 IF octet_length(p_body)>1048576 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 UPDATE mirv_kb.documents SET body=p_body WHERE id=doc;
 INSERT INTO mirv_kb.revisions(document_id,revision,title,body,actor_id) VALUES(doc,1,btrim(p_title),p_body,actor);
 INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id) VALUES(col.org_id,actor,'runbooks.bundle.import','document',doc);
 result:=jsonb_build_object('id',doc,'collection_id',col.id,'revision',1);
 INSERT INTO mirv_kb.requests(actor_id,request_key,fingerprint,result) VALUES(actor,p_key,p_fingerprint,result);
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_kb.bundle_export(bytea,uuid),mirv_kb.bundle_import(bytea,uuid,text,text,jsonb,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_kb.bundle_export(bytea,uuid),mirv_kb.bundle_import(bytea,uuid,text,text,jsonb,text,text) TO mirv_runtime;
