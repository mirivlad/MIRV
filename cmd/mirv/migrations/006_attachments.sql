CREATE TABLE mirv_kb.attachments (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 document_id uuid NOT NULL REFERENCES mirv_kb.documents(id) ON DELETE CASCADE,
 filename text NOT NULL CHECK(length(filename) BETWEEN 1 AND 255),
 mime text NOT NULL CHECK(mime IN ('application/octet-stream','image/png','image/jpeg','image/gif','image/webp')),
 content bytea NOT NULL CHECK(octet_length(content) BETWEEN 1 AND 10485760),
 size integer GENERATED ALWAYS AS (octet_length(content)) STORED,
 actor_id uuid NOT NULL REFERENCES mirv.users(id),
 request_key text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(actor_id,request_key)
);
CREATE INDEX kb_attachments_document ON mirv_kb.attachments(document_id);
CREATE FUNCTION mirv_kb.attachment_upload(p_token bytea,p_doc uuid,p_name text,p_mime text,p_content bytea,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; col uuid; org uuid; role_name text; a mirv_kb.attachments%ROWTYPE;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_name IS NULL OR length(p_name) NOT BETWEEN 1 AND 255 OR p_name ~ '[[:cntrl:]]'
 OR p_mime IS NULL OR p_mime NOT IN ('application/octet-stream','image/png','image/jpeg','image/gif','image/webp')
 OR p_content IS NULL OR octet_length(p_content) NOT BETWEEN 1 AND 10485760
 OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT d.collection_id,c.org_id INTO col,org FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id WHERE d.id=p_doc;
 role_name:=mirv_kb.collection_role(actor,col);
 IF org IS NULL OR role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT * INTO a FROM mirv_kb.attachments WHERE actor_id=actor AND request_key=p_key;
 IF FOUND THEN
 IF a.document_id<>p_doc OR a.filename<>p_name OR a.mime<>p_mime OR a.content<>p_content THEN RAISE EXCEPTION 'conflict' USING ERRCODE='23505'; END IF;
 ELSE
 IF (SELECT count(*) FROM mirv_kb.attachments WHERE document_id=p_doc)>=100 OR
 (SELECT coalesce(sum(size),0) FROM mirv_kb.attachments WHERE document_id=p_doc)+octet_length(p_content)>52428800
 THEN RAISE EXCEPTION 'attachment quota' USING ERRCODE='M0013'; END IF;
 INSERT INTO mirv_kb.attachments(document_id,filename,mime,content,actor_id,request_key)
 VALUES(p_doc,p_name,p_mime,p_content,actor,p_key) RETURNING * INTO a;
 INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id)
 VALUES(org,actor,'runbooks.attachment.upload','attachment',a.id);
 END IF;
 RETURN jsonb_build_object('id',a.id,'filename',a.filename,'mime',a.mime,'size',a.size);
 END
$$;
CREATE FUNCTION mirv_kb.attachment_list(p_token bytea,p_doc uuid) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; result jsonb;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF NOT EXISTS(SELECT 1 FROM mirv_kb.documents d WHERE d.id=p_doc AND mirv_kb.collection_role(actor,d.collection_id) IS NOT NULL)
 THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]'::jsonb) INTO result FROM (
 SELECT id,filename,mime,size,created_at FROM mirv_kb.attachments WHERE document_id=p_doc ORDER BY created_at,id
 ) x;
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_kb.attachment_get(p_token bytea,p_id uuid)
 RETURNS TABLE(filename text,mime text,content bytea) LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT a.filename,a.mime,a.content FROM mirv_kb.attachments a JOIN mirv_kb.documents d ON d.id=a.document_id
 CROSS JOIN mirv_auth.session_user(p_token) u
 WHERE a.id=p_id AND mirv_kb.collection_role(u.id,d.collection_id) IS NOT NULL
$$;
REVOKE ALL ON FUNCTION mirv_kb.attachment_upload(bytea,uuid,text,text,bytea,text),mirv_kb.attachment_list(bytea,uuid),mirv_kb.attachment_get(bytea,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_kb.attachment_upload(bytea,uuid,text,text,bytea,text),mirv_kb.attachment_list(bytea,uuid),mirv_kb.attachment_get(bytea,uuid) TO mirv_runtime;
-- Include immutable attachment IDs in the archived organization's impact.
CREATE OR REPLACE FUNCTION mirv_kb.purge_snapshot(p_org uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 WITH c AS (SELECT id FROM mirv_kb.collections WHERE org_id=p_org),
 d AS (SELECT x.id,x.revision FROM mirv_kb.documents x JOIN c ON x.collection_id=c.id),
 a AS (SELECT x.id FROM mirv_kb.attachments x JOIN d ON x.document_id=d.id)
 SELECT jsonb_build_object('collections',(SELECT count(*) FROM c),'documents',(SELECT count(*) FROM d),
 'attachments',(SELECT count(*) FROM a),
 'snapshot',encode(sha256(convert_to(
 coalesce((SELECT string_agg(id::text,',' ORDER BY id) FROM c),'')||'|'||
 coalesce((SELECT string_agg(id::text||':'||revision::text,',' ORDER BY id) FROM d),'')||'|'||
 coalesce((SELECT string_agg(id::text,',' ORDER BY id) FROM a),''),'UTF8')),'hex'))
$$;
