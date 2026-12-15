CREATE SCHEMA mirv_kb;
REVOKE ALL ON SCHEMA mirv_kb FROM PUBLIC;
CREATE TABLE mirv_kb.collections (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 org_id uuid REFERENCES mirv.organizations(id),
 custodian_id uuid REFERENCES mirv.users(id),
 name text NOT NULL CHECK(length(btrim(name)) BETWEEN 1 AND 255),
 created_at timestamptz NOT NULL DEFAULT now(),
 CHECK ((org_id IS NULL) = (custodian_id IS NOT NULL))
);
CREATE INDEX kb_collections_org ON mirv_kb.collections(org_id);
CREATE TABLE mirv_kb.documents (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 collection_id uuid NOT NULL REFERENCES mirv_kb.collections(id),
 title text NOT NULL CHECK(length(btrim(title)) BETWEEN 1 AND 255),
 body text NOT NULL CHECK(octet_length(body)<=1048576),
 revision integer NOT NULL CHECK(revision>0),
 updated_at timestamptz NOT NULL DEFAULT now(),
 created_at timestamptz NOT NULL DEFAULT now(),
 search_vector tsvector GENERATED ALWAYS AS (to_tsvector('simple'::regconfig,title||' '||body)) STORED
);
CREATE INDEX kb_documents_collection ON mirv_kb.documents(collection_id);
CREATE INDEX kb_documents_search ON mirv_kb.documents USING gin(search_vector);
CREATE TABLE mirv_kb.revisions (
 document_id uuid NOT NULL REFERENCES mirv_kb.documents(id),
 revision integer NOT NULL,
 title text NOT NULL,
 body text NOT NULL,
 actor_id uuid NOT NULL REFERENCES mirv.users(id),
 created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(document_id,revision)
);
CREATE TABLE mirv_kb.requests (
 actor_id uuid NOT NULL REFERENCES mirv.users(id),
 request_key text NOT NULL,
 fingerprint text NOT NULL,
 result jsonb NOT NULL,
 PRIMARY KEY(actor_id,request_key)
);
-- Runtime has no direct table grants. Only narrowly scoped authenticated
-- functions can reach this schema. Future direct access must not bypass ACL.
CREATE FUNCTION mirv_kb.collection_role(p_actor uuid,p_collection uuid) RETURNS text
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT CASE WHEN c.org_id IS NULL AND c.custodian_id=p_actor THEN 'owner'
 WHEN o.archived_at IS NULL THEN m.role ELSE NULL END
 FROM mirv_kb.collections c LEFT JOIN mirv.organizations o ON o.id=c.org_id
 LEFT JOIN mirv.memberships m ON m.org_id=c.org_id AND m.user_id=p_actor
 WHERE c.id=p_collection
$$;
CREATE FUNCTION mirv_kb.read(p_token bytea,p_kind text,p_id uuid,p_query text,p_scope uuid,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; result jsonb;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_offset IS NULL OR p_offset<0 OR p_offset>100000 OR length(coalesce(p_query,''))>512 THEN
 RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_kind='collections' THEN
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]'::jsonb) INTO result FROM (
 SELECT c.id,c.name,c.org_id,mirv_kb.collection_role(actor,c.id) AS role
 FROM mirv_kb.collections c WHERE mirv_kb.collection_role(actor,c.id) IS NOT NULL
 AND (p_scope IS NULL OR c.org_id=p_scope) ORDER BY c.name,c.id LIMIT 100 OFFSET p_offset
 ) x;
 ELSIF p_kind='documents' THEN
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]'::jsonb) INTO result FROM (
 SELECT d.id,d.collection_id,d.title,d.revision,d.updated_at,c.name AS collection_name,c.org_id
 FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id
 WHERE mirv_kb.collection_role(actor,c.id) IS NOT NULL
 AND (p_id IS NULL OR c.id=p_id) AND (p_scope IS NULL OR c.org_id=p_scope)
 AND (coalesce(p_query,'')='' OR d.search_vector @@ plainto_tsquery('simple'::regconfig,p_query))
 ORDER BY d.updated_at DESC,d.id LIMIT 100 OFFSET p_offset
 ) x;
 ELSIF p_kind='document' THEN
 SELECT to_jsonb(x) INTO result FROM (
 SELECT d.id,d.collection_id,d.title,d.body,d.revision,d.updated_at,c.name AS collection_name,c.org_id,mirv_kb.collection_role(actor,c.id) AS role
 FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id
 WHERE d.id=p_id AND mirv_kb.collection_role(actor,c.id) IS NOT NULL
 ) x;
 ELSIF p_kind='revision' THEN
 SELECT to_jsonb(x) INTO result FROM (
 SELECT r.document_id AS id,r.revision,r.title,r.body,r.created_at
 FROM mirv_kb.revisions r JOIN mirv_kb.documents d ON d.id=r.document_id
 WHERE r.document_id=p_id AND r.revision=p_offset AND mirv_kb.collection_role(actor,d.collection_id) IS NOT NULL
 ) x;
 ELSIF p_kind='history' THEN
 IF NOT EXISTS(SELECT 1 FROM mirv_kb.documents d WHERE d.id=p_id AND mirv_kb.collection_role(actor,d.collection_id) IS NOT NULL)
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

CREATE FUNCTION mirv_kb.write(p_token bytea,p_action text,p_id uuid,p_collection uuid,p_org uuid,p_title text,p_body text,p_revision integer,p_key text)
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
 fingerprint:=encode(sha256(convert_to(jsonb_build_array(p_action,p_id,p_collection,p_org,p_title,p_body,p_revision)::text,'UTF8')),'hex');
 SELECT r.fingerprint,r.result INTO prior,result FROM mirv_kb.requests r WHERE actor_id=actor AND request_key=p_key;
 IF FOUND THEN
  IF prior<>fingerprint THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  IF mirv_kb.collection_role(actor,(result->>'collection_id')::uuid) NOT IN ('owner','admin','editor')
  OR mirv_kb.collection_role(actor,(result->>'collection_id')::uuid) IS NULL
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
 ELSIF p_action='collection.assign' THEN
  SELECT m.role INTO role_name FROM mirv.memberships m JOIN mirv.organizations o ON o.id=m.org_id
  WHERE m.user_id=actor AND m.org_id=p_org AND o.archived_at IS NULL;
  IF role_name IS NULL OR role_name NOT IN ('owner','admin') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
  UPDATE mirv_kb.collections SET org_id=p_org,custodian_id=NULL
  WHERE id=p_collection AND org_id IS NULL AND custodian_id=actor RETURNING id INTO col;
  IF NOT FOUND THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
  org:=p_org; doc:=col;
  result:=jsonb_build_object('id',col,'collection_id',col);
 ELSIF p_action IN ('document.create','document.update') THEN
  IF p_action='document.create' THEN col:=p_collection;
  ELSE SELECT collection_id,revision INTO col,rev FROM mirv_kb.documents WHERE id=p_id FOR UPDATE; END IF;
  role_name:=mirv_kb.collection_role(actor,col);
  IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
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
 -- Unassigned writes are deferred until the custody/audit integration.
 IF org IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id)
 VALUES(org,actor,'runbooks.'||p_action,split_part(p_action,'.',1),doc);
 INSERT INTO mirv_kb.requests(actor_id,request_key,fingerprint,result) VALUES(actor,p_key,fingerprint,result);
 RETURN result;
 END
$$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA mirv_kb FROM PUBLIC;
GRANT USAGE ON SCHEMA mirv_kb TO mirv_runtime;
GRANT EXECUTE ON FUNCTION mirv_kb.read(bytea,text,uuid,text,uuid,integer),mirv_kb.write(bytea,text,uuid,uuid,uuid,text,text,integer,text) TO mirv_runtime;

-- Snapshot excludes document text; revisions and IDs detect changes.
CREATE FUNCTION mirv_kb.purge_snapshot(p_org uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT jsonb_build_object('collections',count(DISTINCT c.id),'documents',count(d.id),
 'snapshot',encode(sha256(convert_to(coalesce(string_agg(c.id::text||':'||coalesce(d.id::text,'')||':'||coalesce(d.revision::text,''),',' ORDER BY c.id,d.id),''),'UTF8')),'hex'))
 FROM mirv_kb.collections c LEFT JOIN mirv_kb.documents d ON d.collection_id=c.id WHERE c.org_id=p_org
$$;
CREATE FUNCTION mirv_kb.purge_impact(p_token bytea,p_org uuid) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF NOT EXISTS(SELECT 1 FROM mirv.memberships m JOIN mirv.organizations o ON o.id=m.org_id
 WHERE m.user_id=actor AND m.org_id=p_org AND m.role='owner' AND o.archived_at IS NOT NULL)
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 RETURN mirv_kb.purge_snapshot(p_org);
 END
$$;
REVOKE ALL ON FUNCTION mirv_kb.purge_snapshot(uuid),mirv_kb.purge_impact(bytea,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_kb.purge_impact(bytea,uuid) TO mirv_runtime;
DROP FUNCTION mirv_auth.purge_organization(bytea,uuid,text,text);
CREATE FUNCTION mirv_auth.purge_organization(p_token bytea,p_id uuid,p_mode text,p_confirmation text,p_snapshot text)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; archived timestamptz; prior_actor uuid; prior_mode text;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_mode IS NULL OR p_mode NOT IN ('detach','delete') OR p_confirmation IS DISTINCT FROM p_id::text
 THEN RAISE EXCEPTION 'invalid confirmation' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT actor_id,mode INTO prior_actor,prior_mode FROM mirv_auth.organization_purges WHERE org_id=p_id;
 IF FOUND THEN
  IF prior_actor<>actor THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
  IF prior_mode<>p_mode THEN RAISE EXCEPTION 'conflict' USING ERRCODE='23505'; END IF;
  RETURN;
 END IF;
 IF NOT EXISTS(SELECT 1 FROM mirv.memberships WHERE org_id=p_id AND user_id=actor AND role='owner')
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT archived_at INTO archived FROM mirv.organizations WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF archived IS NULL THEN RAISE EXCEPTION 'archive required' USING ERRCODE='M0002'; END IF;
 -- Fail closed as modules are added. Never implicitly cascade or detach
 -- business records; each new module must implement the lifecycle contract.
 IF EXISTS(SELECT 1 FROM pg_constraint c
 WHERE c.contype='f' AND c.confrelid='mirv.organizations'::regclass
 AND NOT(c.conrelid='mirv.memberships'::regclass AND c.conname='memberships_org_id_fkey')
 AND NOT(c.conrelid='mirv_kb.collections'::regclass AND c.conname='collections_org_id_fkey'))
 THEN RAISE EXCEPTION 'unhandled dependencies' USING ERRCODE='M0003'; END IF;
 IF EXISTS(SELECT 1 FROM mirv_kb.collections WHERE org_id=p_id) AND p_snapshot IS DISTINCT FROM (mirv_kb.purge_snapshot(p_id)->>'snapshot')
 THEN RAISE EXCEPTION 'impact changed' USING ERRCODE='M0012'; END IF;
 IF p_mode='detach' THEN
  UPDATE mirv_kb.collections SET org_id=NULL,custodian_id=actor WHERE org_id=p_id;
 ELSE
  DELETE FROM mirv_kb.revisions r USING mirv_kb.documents d,mirv_kb.collections c
  WHERE r.document_id=d.id AND d.collection_id=c.id AND c.org_id=p_id;
  DELETE FROM mirv_kb.documents d USING mirv_kb.collections c WHERE d.collection_id=c.id AND c.org_id=p_id;
  DELETE FROM mirv_kb.collections WHERE org_id=p_id;
 END IF;
 INSERT INTO mirv_auth.organization_purges(org_id,actor_id,mode) VALUES(p_id,actor,p_mode);
 INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id)
 VALUES(p_id,actor,'organization.purge.'||p_mode,'organization',p_id);
 -- Keep the request key as a tombstone; remove the organization name.
 UPDATE mirv_auth.org_requests SET name='' WHERE org_id=p_id;
 DELETE FROM mirv.memberships WHERE org_id=p_id;
 DELETE FROM mirv.organizations WHERE id=p_id;
 END
$$;

REVOKE ALL ON FUNCTION mirv_auth.purge_organization(bytea,uuid,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_auth.purge_organization(bytea,uuid,text,text,text) TO mirv_runtime;
