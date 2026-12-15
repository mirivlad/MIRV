-- A reusable template is an ordinary, versioned document in its collection.
ALTER TABLE mirv_kb.documents ADD COLUMN is_template boolean NOT NULL DEFAULT false;

CREATE FUNCTION mirv_kb.template_write(p_token bytea,p_action text,p_id uuid,p_title text,p_version integer,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; d mirv_kb.documents%ROWTYPE; c mirv_kb.collections%ROWTYPE;
 role_name text; result jsonb; prior text; fp text; new_id uuid;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_action IS NULL OR p_action NOT IN ('mark','unmark','instantiate') OR p_id IS NULL
 OR p_version IS NULL OR p_version<1 OR p_version>=2147483647
 OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
 OR p_title IS NULL OR length(p_title)>255
 OR (p_action='instantiate' AND length(btrim(p_title))<1)
 OR (p_action<>'instantiate' AND p_title<>'')
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO d FROM mirv_kb.documents WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 SELECT * INTO c FROM mirv_kb.collections WHERE id=d.collection_id FOR UPDATE;
 role_name:=mirv_kb.document_role(actor,d.id);
 IF c.org_id IS NULL OR role_name IS NULL OR role_name NOT IN ('owner','admin','editor')
 OR (p_action<>'instantiate' AND role_name NOT IN ('owner','admin'))
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 fp:=encode(sha256(convert_to(jsonb_build_array('template',p_action,p_id,p_title,p_version)::text,'UTF8')),'hex');
 SELECT r.fingerprint,r.result INTO prior,result FROM mirv_kb.requests r WHERE actor_id=actor AND request_key=p_key;
 IF FOUND THEN
 IF prior<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
 IF coalesce(mirv_kb.document_role(actor,(result->>'id')::uuid),'') NOT IN ('owner','admin','editor')
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 RETURN result;
 END IF;
 IF d.revision<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 IF d.archived_at IS NOT NULL OR c.archived_at IS NOT NULL THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 IF p_action IN ('mark','instantiate') AND (d.restricted OR EXISTS(SELECT 1 FROM mirv_kb.attachments WHERE document_id=d.id)
 OR strpos(lower(d.body),'/api/v1/runbooks/attachment/')>0)
 THEN RAISE EXCEPTION 'template must not have private ACL or attachments' USING ERRCODE='M0024'; END IF;
 IF p_action='instantiate' THEN
 IF NOT d.is_template THEN RAISE EXCEPTION 'not a template' USING ERRCODE='M0024'; END IF;
 INSERT INTO mirv_kb.documents(collection_id,title,body,revision) VALUES(c.id,btrim(p_title),d.body,1) RETURNING id INTO new_id;
 INSERT INTO mirv_kb.revisions(document_id,revision,title,body,actor_id) VALUES(new_id,1,btrim(p_title),d.body,actor);
 result:=jsonb_build_object('id',new_id,'collection_id',c.id,'revision',1);
 ELSE
 IF d.is_template IS DISTINCT FROM (p_action='mark') THEN
 UPDATE mirv_kb.documents SET is_template=(p_action='mark'),revision=revision+1,updated_at=clock_timestamp() WHERE id=d.id;
 INSERT INTO mirv_kb.revisions(document_id,revision,title,body,actor_id) VALUES(d.id,d.revision+1,d.title,d.body,actor);
 result:=jsonb_build_object('id',d.id,'collection_id',c.id,'revision',d.revision+1);
 ELSE result:=jsonb_build_object('id',d.id,'collection_id',c.id,'revision',d.revision);
 END IF;
 new_id:=d.id;
 END IF;
 INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id)
 VALUES(c.org_id,actor,'runbooks.template.'||p_action,'document',new_id);
 INSERT INTO mirv_kb.requests(actor_id,request_key,fingerprint,result) VALUES(actor,p_key,fp,result);
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_kb.template_write(bytea,text,uuid,text,integer,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_kb.template_write(bytea,text,uuid,text,integer,text) TO mirv_runtime;

CREATE OR REPLACE FUNCTION mirv_kb.read(p_token bytea,p_kind text,p_id uuid,p_query text,p_scope uuid,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; result jsonb;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_offset IS NULL OR p_offset<0 OR p_offset>100000 OR length(coalesce(p_query,''))>512 THEN
 RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_kind IN ('collections','archived-collections') THEN
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]'::jsonb) INTO result FROM (
 SELECT c.id,c.name,c.org_id,c.archived_at,c.lifecycle_version,c.restricted,mirv_kb.collection_role(actor,c.id) AS role
 FROM mirv_kb.collections c WHERE mirv_kb.collection_role(actor,c.id) IS NOT NULL
 AND (p_scope IS NULL OR c.org_id=p_scope) AND ((p_kind='archived-collections')=(c.archived_at IS NOT NULL)) ORDER BY c.name,c.id LIMIT 100 OFFSET p_offset
 ) x;
 ELSIF p_kind='templates' THEN
 IF p_id IS NULL THEN RAISE EXCEPTION 'collection required' USING ERRCODE='22023'; END IF;
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]'::jsonb) INTO result FROM (
 SELECT d.id,d.collection_id,d.title,d.revision FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id
 WHERE c.id=p_id AND c.org_id IS NOT NULL AND c.archived_at IS NULL AND d.archived_at IS NULL
 AND d.is_template AND NOT d.restricted AND mirv_kb.document_role(actor,d.id) IN ('owner','admin','editor')
 AND NOT EXISTS(SELECT 1 FROM mirv_kb.attachments a WHERE a.document_id=d.id)
 AND strpos(lower(d.body),'/api/v1/runbooks/attachment/')=0
 ORDER BY d.title,d.id LIMIT 100 OFFSET p_offset
 ) x;
 ELSIF p_kind IN ('documents','archived-documents') THEN
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]'::jsonb) INTO result FROM (
 SELECT d.id,d.collection_id,d.title,d.is_template,d.revision,d.updated_at,d.archived_at,d.restricted,c.restricted AS collection_restricted,c.archived_at AS collection_archived_at,c.name AS collection_name,c.org_id
 FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id
 WHERE mirv_kb.document_role(actor,d.id) IS NOT NULL
 AND ((p_kind='archived-documents')=(d.archived_at IS NOT NULL OR c.archived_at IS NOT NULL))
 AND (p_id IS NULL OR c.id=p_id) AND (p_scope IS NULL OR c.org_id=p_scope)
 AND (coalesce(p_query,'')='' OR d.search_vector @@ plainto_tsquery('simple'::regconfig,p_query))
 ORDER BY d.updated_at DESC,d.id LIMIT 100 OFFSET p_offset
 ) x;
 ELSIF p_kind='document' THEN
 SELECT to_jsonb(x) INTO result FROM (
 SELECT d.id,d.collection_id,d.title,d.body,d.is_template,d.revision,d.updated_at,d.archived_at,d.restricted,c.restricted AS collection_restricted,c.archived_at AS collection_archived_at,c.name AS collection_name,c.org_id,mirv_kb.document_role(actor,d.id) AS role
 FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id
 WHERE d.id=p_id AND mirv_kb.document_role(actor,d.id) IS NOT NULL
 ) x;
 ELSIF p_kind='revision' THEN
 SELECT to_jsonb(x) INTO result FROM (
 SELECT r.document_id AS id,r.revision,r.title,r.body,r.created_at
 FROM mirv_kb.revisions r JOIN mirv_kb.documents d ON d.id=r.document_id
 WHERE r.document_id=p_id AND r.revision=p_offset AND mirv_kb.document_role(actor,d.id) IS NOT NULL
 ) x;
 ELSIF p_kind='history' THEN
 IF NOT EXISTS(SELECT 1 FROM mirv_kb.documents d WHERE d.id=p_id AND mirv_kb.document_role(actor,d.id) IS NOT NULL)
 THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]'::jsonb) INTO result FROM (
 SELECT r.revision,r.title,r.actor_id,r.created_at
 FROM mirv_kb.revisions r WHERE r.document_id=p_id ORDER BY r.revision DESC LIMIT 100 OFFSET p_offset
 ) x;
 ELSE RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF result IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 RETURN result;
 END
$$;
