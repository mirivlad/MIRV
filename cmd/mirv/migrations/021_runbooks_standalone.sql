-- Explicit standalone visibility. Existing detached collections remain private
-- and read-only; no existing row is made shared by this migration.
ALTER TABLE mirv_kb.collections
 ADD COLUMN standalone_mode text CHECK (standalone_mode IN ('shared','restricted')),
 ADD COLUMN outside_editors uuid[] NOT NULL DEFAULT '{}',
 ADD COLUMN scope_type text GENERATED ALWAYS AS
  (CASE WHEN org_id IS NOT NULL THEN 'organization' ELSE coalesce(standalone_mode,'detached') END) STORED,
 ADD CHECK (org_id IS NULL OR standalone_mode IS NULL),
 ADD CHECK (standalone_mode IS NOT NULL OR cardinality(outside_editors)=0),
 ADD CHECK (standalone_mode IS DISTINCT FROM 'restricted' OR (restricted AND outside_editors <@ acl_users)),
 ADD CHECK (standalone_mode IS DISTINCT FROM 'shared' OR (NOT restricted AND cardinality(acl_users)=0));

-- Outside audit records have no real organization. Keep org audit intact.
CREATE TABLE mirv_kb.outside_events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 actor_id uuid NOT NULL REFERENCES mirv.users(id),
 action text NOT NULL,
 object_type text NOT NULL,
 object_id uuid NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON mirv_kb.outside_events FROM PUBLIC,mirv_runtime;
CREATE FUNCTION mirv_kb.record_event(p_org uuid,p_actor uuid,p_action text,p_type text,p_id uuid)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 IF p_org IS NULL THEN
 INSERT INTO mirv_kb.outside_events(actor_id,action,object_type,object_id) VALUES(p_actor,p_action,p_type,p_id);
 ELSE
 INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id) VALUES(p_org,p_actor,p_action,p_type,p_id);
 END IF;
 END
$$;
REVOKE ALL ON FUNCTION mirv_kb.record_event(uuid,uuid,text,text,uuid) FROM PUBLIC,mirv_runtime;

CREATE OR REPLACE FUNCTION mirv_kb.collection_role(p_actor uuid,p_collection uuid) RETURNS text
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT CASE WHEN c.org_id IS NULL AND c.custodian_id=p_actor THEN 'owner'
 WHEN c.org_id IS NULL THEN CASE
  WHEN c.standalone_mode='shared' OR (c.standalone_mode='restricted' AND p_actor=ANY(c.acl_users))
  THEN CASE WHEN p_actor=ANY(c.outside_editors) THEN 'editor' ELSE 'viewer' END
  ELSE NULL END
 WHEN o.archived_at IS NULL AND (m.role IN ('owner','admin') OR NOT c.restricted OR p_actor=ANY(c.acl_users)) THEN m.role ELSE NULL END
 FROM mirv_kb.collections c JOIN mirv.users u ON u.id=p_actor AND NOT u.disabled
 LEFT JOIN mirv.organizations o ON o.id=c.org_id
 LEFT JOIN mirv.memberships m ON m.org_id=c.org_id AND m.user_id=p_actor
 WHERE c.id=p_collection
$$;

CREATE OR REPLACE FUNCTION mirv_kb.read(p_token bytea,p_kind text,p_id uuid,p_query text,p_scope uuid,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; result jsonb;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_offset IS NULL OR p_offset<0 OR p_offset>100000 OR length(coalesce(p_query,''))>512 THEN
 RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_kind IN ('collections','archived-collections','outside-collections','outside-archived-collections') THEN
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]'::jsonb) INTO result FROM (
 SELECT c.id,c.name,c.org_id,c.scope_type,c.archived_at,c.lifecycle_version,c.restricted,mirv_kb.collection_role(actor,c.id) AS role
 FROM mirv_kb.collections c WHERE mirv_kb.collection_role(actor,c.id) IS NOT NULL
 AND (p_scope IS NULL OR c.org_id=p_scope) AND (p_kind NOT LIKE 'outside-%' OR c.org_id IS NULL) AND ((p_kind IN ('archived-collections','outside-archived-collections'))=(c.archived_at IS NOT NULL)) ORDER BY c.name,c.id LIMIT 100 OFFSET p_offset
 ) x;
 ELSIF p_kind='templates' THEN
 IF p_id IS NULL THEN RAISE EXCEPTION 'collection required' USING ERRCODE='22023'; END IF;
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]'::jsonb) INTO result FROM (
 SELECT d.id,d.collection_id,d.title,d.revision FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id
 WHERE c.id=p_id AND c.scope_type<>'detached' AND c.archived_at IS NULL AND d.archived_at IS NULL
 AND d.is_template AND NOT d.restricted AND mirv_kb.document_role(actor,d.id) IN ('owner','admin','editor')
 AND NOT EXISTS(SELECT 1 FROM mirv_kb.attachments a WHERE a.document_id=d.id)
 AND strpos(lower(d.body),'/api/v1/runbooks/attachment/')=0
 ORDER BY d.title,d.id LIMIT 100 OFFSET p_offset
 ) x;
 ELSIF p_kind IN ('documents','archived-documents','outside-documents','outside-archived-documents') THEN
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]'::jsonb) INTO result FROM (
 SELECT d.id,d.collection_id,d.title,d.is_template,d.revision,d.updated_at,d.archived_at,d.restricted,c.restricted AS collection_restricted,c.archived_at AS collection_archived_at,c.name AS collection_name,c.org_id,c.scope_type
 FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id
 WHERE mirv_kb.document_role(actor,d.id) IS NOT NULL
 AND ((p_kind IN ('archived-documents','outside-archived-documents'))=(d.archived_at IS NOT NULL OR c.archived_at IS NOT NULL))
 AND (p_id IS NULL OR c.id=p_id) AND (p_scope IS NULL OR c.org_id=p_scope) AND (p_kind NOT LIKE 'outside-%' OR c.org_id IS NULL)
 AND (coalesce(p_query,'')='' OR d.search_vector @@ plainto_tsquery('simple'::regconfig,p_query))
 ORDER BY d.updated_at DESC,d.id LIMIT 100 OFFSET p_offset
 ) x;
 ELSIF p_kind='document' THEN
 SELECT to_jsonb(x) INTO result FROM (
 SELECT d.id,d.collection_id,d.title,d.body,d.is_template,d.revision,d.updated_at,d.archived_at,d.restricted,c.restricted AS collection_restricted,c.archived_at AS collection_archived_at,c.name AS collection_name,c.org_id,c.scope_type,mirv_kb.document_role(actor,d.id) AS role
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

CREATE OR REPLACE FUNCTION mirv_kb.write(p_token bytea,p_action text,p_id uuid,p_collection uuid,p_org uuid,p_title text,p_body text,p_revision integer,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; org uuid; col uuid; role_name text; rev integer; result jsonb; prior text; fingerprint text; doc uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' OR p_title IS NULL OR length(btrim(p_title)) NOT BETWEEN 1 AND 255
 OR p_body IS NULL OR octet_length(p_body)>1048576 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 -- Use the same lifecycle lock as organization archive/purge. Keep request
 -- fingerprints, not copies of document contents.
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 fingerprint:=encode(sha256(convert_to(jsonb_build_array(p_action,p_id,p_collection,p_org,p_title,p_body,p_revision)::text,'UTF8')),'hex');
 SELECT r.fingerprint,r.result INTO prior,result FROM mirv_kb.requests r WHERE actor_id=actor AND request_key=p_key;
 IF FOUND THEN
  IF prior<>fingerprint THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  IF p_action LIKE 'document.%' THEN
   SELECT collection_id INTO col FROM mirv_kb.documents WHERE id=(result->>'id')::uuid;
  ELSE col:=(result->>'collection_id')::uuid; END IF;
  role_name:=CASE WHEN p_action LIKE 'document.%' THEN mirv_kb.document_role(actor,(result->>'id')::uuid) ELSE mirv_kb.collection_role(actor,col) END;
  IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') OR EXISTS(SELECT 1 FROM mirv_kb.collections WHERE id=col AND scope_type='detached')
  THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
  RETURN result;
 END IF;
 IF p_action='collection.create' THEN
  SELECT m.role INTO role_name FROM mirv.memberships m JOIN mirv.organizations o ON o.id=m.org_id
  WHERE m.user_id=actor AND m.org_id=p_org AND o.archived_at IS NULL;
  IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
  INSERT INTO mirv_kb.collections(org_id,name) VALUES(p_org,btrim(p_title)) RETURNING id INTO col;
  org:=p_org; doc:=col;
  result:=jsonb_build_object('id',col,'collection_id',col);
 ELSIF p_action IN ('collection.create_shared','collection.create_restricted') THEN
  IF p_org IS NOT NULL OR NOT EXISTS(SELECT 1 FROM mirv_auth.session_user(p_token) WHERE instance_admin)
  THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
  INSERT INTO mirv_kb.collections(custodian_id,name,standalone_mode,restricted)
  VALUES(actor,btrim(p_title),CASE WHEN p_action='collection.create_shared' THEN 'shared' ELSE 'restricted' END,p_action='collection.create_restricted')
  RETURNING id INTO col;
  doc:=col;
  result:=jsonb_build_object('id',col,'collection_id',col);
 ELSIF p_action='collection.assign' THEN
  SELECT m.role INTO role_name FROM mirv.memberships m JOIN mirv.organizations o ON o.id=m.org_id
  WHERE m.user_id=actor AND m.org_id=p_org AND o.archived_at IS NULL;
  IF role_name IS NULL OR role_name NOT IN ('owner','admin') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
  UPDATE mirv_kb.collections SET org_id=p_org,custodian_id=NULL,acl_users='{}',acl_version=acl_version+1
  WHERE id=p_collection AND org_id IS NULL AND standalone_mode IS NULL AND custodian_id=actor RETURNING id INTO col;
  IF NOT FOUND THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
  UPDATE mirv_kb.documents SET acl_users='{}',acl_version=acl_version+1 WHERE collection_id=col;
  org:=p_org; doc:=col;
  result:=jsonb_build_object('id',col,'collection_id',col);
 ELSIF p_action IN ('document.create','document.update') THEN
  IF p_action='document.create' THEN col:=p_collection;
  ELSE SELECT collection_id,revision INTO col,rev FROM mirv_kb.documents WHERE id=p_id FOR UPDATE; END IF;
  role_name:=CASE WHEN p_action='document.update' THEN mirv_kb.document_role(actor,p_id) ELSE mirv_kb.collection_role(actor,col) END;
  IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
  IF EXISTS(SELECT 1 FROM mirv_kb.collections WHERE id=col AND archived_at IS NOT NULL)
   OR (p_action='document.update' AND EXISTS(SELECT 1 FROM mirv_kb.documents WHERE id=p_id AND archived_at IS NOT NULL))
  THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
  SELECT org_id INTO org FROM mirv_kb.collections WHERE id=col;
  IF p_action='document.create' THEN
   rev:=1;
   INSERT INTO mirv_kb.documents(collection_id,title,body,revision) VALUES(col,btrim(p_title),p_body,rev) RETURNING id INTO doc;
  ELSE
   IF rev IS DISTINCT FROM p_revision THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
   rev:=rev+1; doc:=p_id;
   UPDATE mirv_kb.documents SET title=btrim(p_title),body=p_body,revision=rev,updated_at=clock_timestamp() WHERE id=doc;
  END IF;
  INSERT INTO mirv_kb.revisions(document_id,revision,title,body,actor_id) VALUES(doc,rev,btrim(p_title),p_body,actor);
  result:=jsonb_build_object('id',doc,'collection_id',col,'revision',rev);
 ELSE RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 -- Legacy detached collections remain read-only.
 IF org IS NULL AND NOT EXISTS(SELECT 1 FROM mirv_kb.collections WHERE id=col AND standalone_mode IS NOT NULL) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 PERFORM mirv_kb.record_event(org,actor,'runbooks.'||p_action,split_part(p_action,'.',1),doc);
 INSERT INTO mirv_kb.requests(actor_id,request_key,fingerprint,result) VALUES(actor,p_key,fingerprint,result);
 RETURN result;
 END
$$;

CREATE OR REPLACE FUNCTION mirv_kb.manage(p_token bytea,p_action text,p_id uuid,p_destination uuid,p_name text,p_version integer,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; src mirv_kb.collections%ROWTYPE; dst mirv_kb.collections%ROWTYPE;
 d mirv_kb.documents%ROWTYPE; src_role text; dst_role text; prior text; result jsonb; fp text; org uuid; col uuid; typ text;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_version IS NULL OR p_version<1 OR p_version>=2147483647 OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
 OR p_action IS NULL OR p_action NOT IN ('collection.rename','collection.archive','collection.restore','collection.move','document.archive','document.restore','document.move')
 OR p_name IS NULL OR length(p_name)>255
 OR (p_action='collection.rename' AND length(btrim(p_name))<1)
 OR (p_action<>'collection.rename' AND p_name<>'')
 OR ((p_action IN ('collection.move','document.move')) IS DISTINCT FROM (p_destination IS NOT NULL))
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 typ:=split_part(p_action,'.',1);
 IF typ='document' THEN
 SELECT * INTO d FROM mirv_kb.documents WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT * INTO src FROM mirv_kb.collections WHERE id=d.collection_id FOR UPDATE;
 ELSE SELECT * INTO src FROM mirv_kb.collections WHERE id=p_id FOR UPDATE; END IF;
 src_role:=CASE WHEN typ='document' THEN mirv_kb.document_role(actor,d.id) ELSE mirv_kb.collection_role(actor,src.id) END;
 IF src.scope_type='detached' OR src_role IS NULL OR (src.org_id IS NULL AND p_action IN ('collection.move','document.move')) OR src_role NOT IN ('owner','admin','editor')
 OR (typ='collection' AND src_role NOT IN ('owner','admin'))
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 fp:=encode(sha256(convert_to(jsonb_build_array('manage',p_action,p_id,p_destination,p_name,p_version)::text,'UTF8')),'hex');
 SELECT r.fingerprint,r.result INTO prior,result FROM mirv_kb.requests r WHERE actor_id=actor AND request_key=p_key;
 IF FOUND THEN
 IF prior<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
 RETURN result;
 END IF;
 org:=src.org_id; col:=src.id;
 IF typ='collection' THEN
 IF src.lifecycle_version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 IF p_action='collection.rename' AND src.archived_at IS NULL THEN
 UPDATE mirv_kb.collections SET name=btrim(p_name),lifecycle_version=lifecycle_version+1 WHERE id=src.id;
 ELSIF p_action='collection.archive' AND src.archived_at IS NULL THEN
 UPDATE mirv_kb.collections SET archived_at=clock_timestamp(),lifecycle_version=lifecycle_version+1 WHERE id=src.id;
 ELSIF p_action='collection.restore' AND src.archived_at IS NOT NULL THEN
 UPDATE mirv_kb.collections SET archived_at=NULL,lifecycle_version=lifecycle_version+1 WHERE id=src.id;
 ELSIF p_action='collection.move' AND src.archived_at IS NULL AND p_destination<>src.org_id THEN
 SELECT m.role INTO dst_role FROM mirv.memberships m JOIN mirv.organizations o ON o.id=m.org_id
 WHERE m.user_id=actor AND m.org_id=p_destination AND o.archived_at IS NULL;
 IF dst_role IS NULL OR dst_role NOT IN ('owner','admin') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 UPDATE mirv_kb.collections SET org_id=p_destination,lifecycle_version=lifecycle_version+1,acl_users='{}',acl_version=acl_version+1 WHERE id=src.id;
 UPDATE mirv_kb.documents SET acl_users='{}',acl_version=acl_version+1 WHERE collection_id=src.id;
 ELSE RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 result:=jsonb_build_object('id',p_id,'collection_id',col,'lifecycle_version',p_version+1);
 ELSE
 IF d.revision<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 IF src.archived_at IS NOT NULL THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 IF p_action='document.archive' AND d.archived_at IS NULL THEN
 UPDATE mirv_kb.documents SET archived_at=clock_timestamp(),revision=revision+1,updated_at=clock_timestamp() WHERE id=d.id;
 ELSIF p_action='document.restore' AND d.archived_at IS NOT NULL THEN
 UPDATE mirv_kb.documents SET archived_at=NULL,revision=revision+1,updated_at=clock_timestamp() WHERE id=d.id;
 ELSIF p_action='document.move' AND d.archived_at IS NULL AND p_destination<>src.id THEN
 SELECT * INTO dst FROM mirv_kb.collections WHERE id=p_destination FOR UPDATE;
 dst_role:=mirv_kb.collection_role(actor,dst.id);
 IF dst.org_id IS NULL OR dst.archived_at IS NOT NULL OR dst_role IS NULL OR dst_role NOT IN ('owner','admin','editor')
 OR ((dst.org_id<>src.org_id OR src.restricted OR dst.restricted OR d.restricted) AND (src_role NOT IN ('owner','admin') OR dst_role NOT IN ('owner','admin')))
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 col:=dst.id;
 UPDATE mirv_kb.documents SET collection_id=col,revision=revision+1,updated_at=clock_timestamp(),
 restricted=d.restricted OR src.restricted,acl_version=acl_version+1,
 acl_users=CASE WHEN dst.org_id<>src.org_id THEN '{}'::uuid[]
 WHEN src.restricted AND d.restricted THEN ARRAY(SELECT unnest(src.acl_users) INTERSECT SELECT unnest(d.acl_users) ORDER BY 1)
 WHEN src.restricted THEN src.acl_users ELSE d.acl_users END
 WHERE id=d.id;
 ELSE RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 INSERT INTO mirv_kb.revisions(document_id,revision,title,body,actor_id) VALUES(d.id,p_version+1,d.title,d.body,actor);
 result:=jsonb_build_object('id',p_id,'collection_id',col,'revision',p_version+1);
 END IF;
 PERFORM mirv_kb.record_event(org,actor,'runbooks.'||p_action,typ,p_id);
 IF p_action='collection.move' THEN
 PERFORM mirv_kb.record_event(p_destination,actor,'runbooks.collection.receive',typ,p_id);
 ELSIF p_action='document.move' AND dst.org_id<>org THEN
 PERFORM mirv_kb.record_event(dst.org_id,actor,'runbooks.document.receive',typ,p_id);
 END IF;
 INSERT INTO mirv_kb.requests(actor_id,request_key,fingerprint,result) VALUES(actor,p_key,fp,result);
 RETURN result;
 END
$$;

CREATE OR REPLACE FUNCTION mirv_kb.attachment_upload(p_token bytea,p_doc uuid,p_name text,p_mime text,p_content bytea,p_key text)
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
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT d.collection_id,c.org_id INTO col,org FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id WHERE d.id=p_doc;
 role_name:=mirv_kb.document_role(actor,p_doc);
 IF EXISTS(SELECT 1 FROM mirv_kb.collections WHERE id=col AND scope_type='detached') OR role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF EXISTS(SELECT 1 FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id WHERE d.id=p_doc AND (d.archived_at IS NOT NULL OR c.archived_at IS NOT NULL))
 THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 SELECT * INTO a FROM mirv_kb.attachments WHERE actor_id=actor AND request_key=p_key;
 IF FOUND THEN
 IF a.document_id<>p_doc OR a.filename<>p_name OR a.mime<>p_mime OR a.content<>p_content THEN RAISE EXCEPTION 'conflict' USING ERRCODE='23505'; END IF;
 ELSE
 IF (SELECT count(*) FROM mirv_kb.attachments WHERE document_id=p_doc)>=100 OR
 (SELECT coalesce(sum(size),0) FROM mirv_kb.attachments WHERE document_id=p_doc)+octet_length(p_content)>52428800
 THEN RAISE EXCEPTION 'attachment quota' USING ERRCODE='M0013'; END IF;
 INSERT INTO mirv_kb.attachments(document_id,filename,mime,content,actor_id,request_key)
 VALUES(p_doc,p_name,p_mime,p_content,actor,p_key) RETURNING * INTO a;
 PERFORM mirv_kb.record_event(org,actor,'runbooks.attachment.upload','attachment',a.id);
 END IF;
 RETURN jsonb_build_object('id',a.id,'filename',a.filename,'mime',a.mime,'size',a.size);
 END
$$;

CREATE OR REPLACE FUNCTION mirv_kb.template_write(p_token bytea,p_action text,p_id uuid,p_title text,p_version integer,p_key text)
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
 IF c.scope_type='detached' OR role_name IS NULL OR role_name NOT IN ('owner','admin','editor')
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
 PERFORM mirv_kb.record_event(c.org_id,actor,'runbooks.template.'||p_action,'document',new_id);
 INSERT INTO mirv_kb.requests(actor_id,request_key,fingerprint,result) VALUES(actor,p_key,fp,result);
 RETURN result;
 END
$$;

CREATE OR REPLACE FUNCTION mirv_kb.bundle_import(p_token bytea,p_collection uuid,p_title text,p_body text,p_files jsonb,p_key text,p_fingerprint text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; org uuid; col mirv_kb.collections%ROWTYPE; doc uuid; aid uuid; f jsonb; content bytea; total bigint:=0; result jsonb; prior text; old_id text;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 SELECT * INTO col FROM mirv_kb.collections WHERE id=p_collection FOR UPDATE;
 IF col.scope_type='detached' OR col.archived_at IS NOT NULL OR coalesce(mirv_kb.collection_role(actor,col.id),'') NOT IN ('owner','admin')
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
 PERFORM mirv_kb.record_event(col.org_id,actor,'runbooks.bundle.import','document',doc);
 result:=jsonb_build_object('id',doc,'collection_id',col.id,'revision',1);
 INSERT INTO mirv_kb.requests(actor_id,request_key,fingerprint,result) VALUES(actor,p_key,p_fingerprint,result);
 RETURN result;
 END
$$;

CREATE OR REPLACE FUNCTION mirv_kb.acl_read(p_token bytea,p_kind text,p_id uuid) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; col uuid; org uuid; mode text; result jsonb;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF p_kind='collection' THEN col:=p_id;
 ELSIF p_kind='document' THEN SELECT collection_id INTO col FROM mirv_kb.documents WHERE id=p_id;
 ELSE RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT org_id,standalone_mode INTO org,mode FROM mirv_kb.collections WHERE id=col;
 IF (org IS NULL AND mode IS NULL) OR coalesce(mirv_kb.collection_role(actor,col),'') NOT IN ('owner','admin') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_kind='collection' THEN
 SELECT jsonb_build_object('restricted',restricted,'users',acl_users,'version',acl_version,'org_id',org,'standalone_mode',mode,'editors',outside_editors) INTO result FROM mirv_kb.collections WHERE id=p_id;
 ELSE
 SELECT jsonb_build_object('restricted',restricted,'users',acl_users,'version',acl_version,'org_id',org,'standalone_mode',mode) INTO result FROM mirv_kb.documents WHERE id=p_id;
 END IF;
 RETURN result;
 END
$$;

CREATE OR REPLACE FUNCTION mirv_kb.acl_write(p_token bytea,p_kind text,p_id uuid,p_restricted boolean,p_users uuid[],p_version integer,p_editors uuid[]) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; col uuid; org uuid; current_acl jsonb; old_users uuid[]; new_users uuid[]; new_editors uuid[]; mode text;
 BEGIN
 IF p_editors IS NULL OR cardinality(p_editors)>1000 OR array_position(p_editors,NULL::uuid) IS NOT NULL OR p_restricted IS NULL OR p_users IS NULL OR cardinality(p_users)>1000 OR array_position(p_users,NULL::uuid) IS NOT NULL
 OR p_version IS NULL OR p_version<1 OR p_version>=2147483647 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 current_acl:=mirv_kb.acl_read(p_token,p_kind,p_id);
 org:=(current_acl->>'org_id')::uuid;
 mode:=current_acl->>'standalone_mode';
 SELECT coalesce(array_agg(DISTINCT x ORDER BY x),'{}'::uuid[]) INTO new_editors FROM unnest(p_editors) x;
 IF cardinality(new_editors)>0 AND (mode IS NULL OR p_kind<>'collection') THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF mode IS NOT NULL AND p_kind='collection' AND (p_restricted IS DISTINCT FROM (mode='restricted') OR (p_restricted AND NOT new_editors <@ p_users))
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT coalesce(array_agg(DISTINCT x ORDER BY x),'{}'::uuid[]) INTO new_users FROM unnest(p_users) x;
 IF NOT p_restricted AND cardinality(new_users)>0 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(new_users||new_editors) x WHERE NOT EXISTS(
 SELECT 1 FROM mirv.users u WHERE u.id=x AND NOT u.disabled AND
 (CASE WHEN org IS NOT NULL THEN EXISTS(SELECT 1 FROM mirv.memberships m WHERE m.org_id=org AND m.user_id=x)
 WHEN p_kind='document' THEN mirv_kb.collection_role(x,(SELECT collection_id FROM mirv_kb.documents WHERE id=p_id)) IS NOT NULL
 ELSE true END)))
 THEN RAISE EXCEPTION 'invalid member' USING ERRCODE='M0022'; END IF;
 IF (current_acl->>'restricted')::boolean=p_restricted AND current_acl->'users'=to_jsonb(new_users) AND coalesce(current_acl->'editors','[]'::jsonb)=to_jsonb(new_editors) THEN RETURN current_acl; END IF;
 IF (current_acl->>'version')::integer<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 IF p_kind='collection' THEN
 UPDATE mirv_kb.collections SET restricted=p_restricted,acl_users=new_users,outside_editors=new_editors,acl_version=acl_version+1 WHERE id=p_id AND archived_at IS NULL;
 ELSE
 UPDATE mirv_kb.documents d SET restricted=p_restricted,acl_users=new_users,acl_version=d.acl_version+1
 FROM mirv_kb.collections c WHERE d.id=p_id AND c.id=d.collection_id AND d.archived_at IS NULL AND c.archived_at IS NULL;
 END IF;
 IF NOT FOUND THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 PERFORM mirv_kb.record_event(org,actor,'runbooks.acl.change',p_kind,p_id);
 RETURN mirv_kb.acl_read(p_token,p_kind,p_id);
 END
$$;
REVOKE ALL ON FUNCTION mirv_kb.acl_write(bytea,text,uuid,boolean,uuid[],integer,uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_kb.acl_write(bytea,text,uuid,boolean,uuid[],integer,uuid[]) TO mirv_runtime;
CREATE OR REPLACE FUNCTION mirv_kb.acl_write(p_token bytea,p_kind text,p_id uuid,p_restricted boolean,p_users uuid[],p_version integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 IF mirv_kb.acl_read(p_token,p_kind,p_id)->>'standalone_mode' IS NOT NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 RETURN mirv_kb.acl_write(p_token,p_kind,p_id,p_restricted,p_users,p_version,'{}'::uuid[]);
 END
$$;
CREATE FUNCTION mirv_kb.acl_candidates(p_token bytea,p_kind text,p_id uuid,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE acl jsonb; col uuid; actor uuid;
 BEGIN
 acl:=mirv_kb.acl_read(p_token,p_kind,p_id);
 IF acl->>'standalone_mode' IS NULL OR p_offset IS NULL OR p_offset<0 OR p_offset>100000 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF p_kind='collection' THEN col:=p_id; ELSE SELECT collection_id INTO col FROM mirv_kb.documents WHERE id=p_id; END IF;
 RETURN (SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]'::jsonb) FROM (
 SELECT u.id,u.username,u.display_name,u.disabled,
 coalesce(mirv_kb.collection_role(u.id,col),'viewer') AS role FROM mirv.users u
 WHERE u.id<>actor AND (p_kind='collection' OR mirv_kb.collection_role(u.id,col) IS NOT NULL)
 ORDER BY u.username,u.id LIMIT 100 OFFSET p_offset
 ) x);
 END
$$;
REVOKE ALL ON FUNCTION mirv_kb.acl_candidates(bytea,text,uuid,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_kb.acl_candidates(bytea,text,uuid,integer) TO mirv_runtime;
