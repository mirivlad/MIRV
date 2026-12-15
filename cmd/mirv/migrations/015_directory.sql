-- Organization reference data is not identity or authentication data.
CREATE SCHEMA mirv_dir;
REVOKE ALL ON SCHEMA mirv_dir FROM PUBLIC;
GRANT USAGE ON SCHEMA mirv_dir TO mirv_runtime;
CREATE TABLE mirv_dir.books (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 org_id uuid UNIQUE REFERENCES mirv.organizations(id),
 custodian_id uuid REFERENCES mirv.users(id),
 CHECK ((org_id IS NULL) <> (custodian_id IS NULL))
);
CREATE TABLE mirv_dir.records (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 book_id uuid NOT NULL REFERENCES mirv_dir.books(id),
 kind text NOT NULL CHECK(kind IN ('staff','department','location')),
 name text NOT NULL CHECK(length(btrim(name)) BETWEEN 1 AND 255),
 code text NOT NULL DEFAULT '' CHECK(length(code)<=128),
 parent_id uuid,
 position text NOT NULL DEFAULT '' CHECK(length(position)<=255),
 contact text NOT NULL DEFAULT '' CHECK(length(contact)<=512),
 notes text NOT NULL DEFAULT '' CHECK(length(notes)<=4000),
 archived_at timestamptz,
 version integer NOT NULL DEFAULT 1 CHECK(version>0),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(book_id,id),
 FOREIGN KEY(book_id,parent_id) REFERENCES mirv_dir.records(book_id,id) DEFERRABLE INITIALLY DEFERRED,
 CHECK(parent_id IS DISTINCT FROM id),
 CHECK(kind='staff' OR (position='' AND contact=''))
);
CREATE INDEX dir_records_list ON mirv_dir.records(book_id,kind,archived_at,name,id);
CREATE INDEX dir_records_parent ON mirv_dir.records(book_id,parent_id);
CREATE TABLE mirv_dir.requests (
 actor_id uuid NOT NULL REFERENCES mirv.users(id),
 request_key text NOT NULL,
 fingerprint text NOT NULL,
 result jsonb NOT NULL,
 PRIMARY KEY(actor_id,request_key)
);
CREATE FUNCTION mirv_dir.org_role(p_actor uuid,p_org uuid) RETURNS text
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT m.role FROM mirv.memberships m JOIN mirv.organizations o ON o.id=m.org_id
 JOIN mirv.users u ON u.id=m.user_id WHERE m.user_id=p_actor AND m.org_id=p_org AND o.archived_at IS NULL AND NOT u.disabled
$$;
CREATE FUNCTION mirv_dir.read(p_token bytea,p_org uuid,p_book uuid,p_kind text,p_archived boolean,p_query text,p_offset integer) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; book uuid; result jsonb;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR ((p_org IS NULL)=(p_book IS NULL)) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_kind IS NULL OR p_kind NOT IN ('staff','department','location') OR p_archived IS NULL OR p_query IS NULL OR length(p_query)>255 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_org IS NOT NULL THEN
 IF mirv_dir.org_role(actor,p_org) IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT id INTO book FROM mirv_dir.books WHERE org_id=p_org;
 ELSE
 SELECT id INTO book FROM mirv_dir.books WHERE id=p_book AND org_id IS NULL AND custodian_id=actor;
 IF book IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 END IF;
 SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.name,x.id),'[]') INTO result FROM (
 SELECT r.id,r.kind,r.name,r.code,r.parent_id,p.name AS parent_name,r.position,r.contact,r.notes,r.archived_at,r.version,r.updated_at
 FROM mirv_dir.records r LEFT JOIN mirv_dir.records p ON p.book_id=r.book_id AND p.id=r.parent_id
 WHERE r.book_id=book AND r.kind=p_kind AND (r.archived_at IS NOT NULL)=p_archived
 AND (p_query='' OR strpos(lower(r.name||' '||r.code||' '||r.position),lower(p_query))>0)
 ORDER BY r.name,r.id LIMIT 100 OFFSET p_offset
 ) x;
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_dir.unassigned(p_token bytea) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.id),'[]') FROM (
 SELECT b.id,count(r.id) AS records FROM mirv_dir.books b JOIN mirv_dir.records r ON r.book_id=b.id
 WHERE b.org_id IS NULL AND b.custodian_id=actor GROUP BY b.id
 ) x);
 END
$$;
CREATE FUNCTION mirv_dir.write(p_token bytea,p_org uuid,p_action text,p_id uuid,p_kind text,p_name text,p_code text,p_parent uuid,p_position text,p_contact text,p_notes text,p_version integer,p_key text) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; role_name text; book uuid; r mirv_dir.records%ROWTYPE; prior text; result jsonb; fp text; target uuid;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 role_name:=mirv_dir.org_role(actor,p_org);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_action IS NULL OR p_action NOT IN ('create','update','archive','restore')
 OR p_kind IS NULL OR p_kind NOT IN ('staff','department','location')
 OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
 OR p_version IS NULL OR p_version<0 OR p_version>=2147483647
 OR (p_action='create' AND (p_id IS NOT NULL OR p_version<>0))
 OR (p_action<>'create' AND (p_id IS NULL OR p_version<1))
 OR p_name IS NULL OR length(p_name)>255 OR p_code IS NULL OR length(p_code)>128
 OR p_position IS NULL OR length(p_position)>255 OR p_contact IS NULL OR length(p_contact)>512 OR p_notes IS NULL OR length(p_notes)>4000
 OR (p_kind<>'staff' AND (p_position<>'' OR p_contact<>''))
 OR (p_action IN ('create','update') AND length(btrim(p_name))<1)
 OR (p_action IN ('archive','restore') AND (p_name<>'' OR p_code<>'' OR p_parent IS NOT NULL OR p_position<>'' OR p_contact<>'' OR p_notes<>''))
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT id INTO book FROM mirv_dir.books WHERE org_id=p_org;
 fp:=encode(sha256(convert_to(jsonb_build_array(p_org,p_action,p_id,p_kind,p_name,p_code,p_parent,p_position,p_contact,p_notes,p_version)::text,'UTF8')),'hex');
 SELECT q.fingerprint,q.result INTO prior,result FROM mirv_dir.requests q WHERE actor_id=actor AND request_key=p_key;
 IF FOUND THEN
 IF prior<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
 IF NOT EXISTS(SELECT 1 FROM mirv_dir.records WHERE id=(result->>'id')::uuid AND book_id=book) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 RETURN result;
 END IF;
 IF p_action='create' AND book IS NULL THEN INSERT INTO mirv_dir.books(org_id) VALUES(p_org) RETURNING id INTO book; END IF;
 IF p_action<>'create' THEN
 SELECT * INTO r FROM mirv_dir.records WHERE id=p_id AND book_id=book AND kind=p_kind FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF r.version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 END IF;
 IF p_action IN ('create','update') THEN
 IF p_action='update' AND r.archived_at IS NOT NULL THEN RAISE EXCEPTION 'archived' USING ERRCODE='M0014'; END IF;
 IF p_parent IS NOT NULL THEN
 IF NOT EXISTS(SELECT 1 FROM mirv_dir.records x WHERE x.id=p_parent AND x.book_id=book AND x.kind=CASE WHEN p_kind='staff' THEN 'department' ELSE p_kind END AND x.archived_at IS NULL)
 THEN RAISE EXCEPTION 'invalid parent' USING ERRCODE='M0025'; END IF;
 IF p_action='update' AND EXISTS(WITH RECURSIVE ancestors(id,parent_id) AS (
 SELECT x.id,x.parent_id FROM mirv_dir.records x WHERE x.id=p_parent AND x.book_id=book
 UNION SELECT x.id,x.parent_id FROM mirv_dir.records x JOIN ancestors a ON x.id=a.parent_id WHERE x.book_id=book
 ) SELECT 1 FROM ancestors WHERE id=p_id) THEN RAISE EXCEPTION 'cycle' USING ERRCODE='M0025'; END IF;
 END IF;
 IF p_action='create' THEN
 INSERT INTO mirv_dir.records(book_id,kind,name,code,parent_id,position,contact,notes) VALUES(book,p_kind,btrim(p_name),p_code,p_parent,p_position,p_contact,p_notes) RETURNING id INTO target;
 ELSE
 UPDATE mirv_dir.records SET name=btrim(p_name),code=p_code,parent_id=p_parent,position=p_position,contact=p_contact,notes=p_notes,version=version+1,updated_at=clock_timestamp() WHERE id=p_id;
 target:=p_id;
 END IF;
 ELSIF p_action='archive' AND r.archived_at IS NULL THEN
 IF EXISTS(SELECT 1 FROM mirv_dir.records WHERE book_id=book AND parent_id=r.id AND archived_at IS NULL) THEN RAISE EXCEPTION 'active children' USING ERRCODE='M0026'; END IF;
 UPDATE mirv_dir.records SET archived_at=clock_timestamp(),version=version+1,updated_at=clock_timestamp() WHERE id=r.id;target:=r.id;
 ELSIF p_action='restore' AND r.archived_at IS NOT NULL THEN
 IF EXISTS(SELECT 1 FROM mirv_dir.records WHERE id=r.parent_id AND book_id=book AND archived_at IS NOT NULL) THEN RAISE EXCEPTION 'archived parent' USING ERRCODE='M0025'; END IF;
 UPDATE mirv_dir.records SET archived_at=NULL,version=version+1,updated_at=clock_timestamp() WHERE id=r.id;target:=r.id;
 ELSE RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 SELECT jsonb_build_object('id',id,'version',version) INTO result FROM mirv_dir.records WHERE id=target;
 INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id) VALUES(p_org,actor,'directory.'||p_action,p_kind,target);
 INSERT INTO mirv_dir.requests VALUES(actor,p_key,fp,result);
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_dir.assign(p_token bytea,p_book uuid,p_org uuid) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; dst uuid; src mirv_dir.books%ROWTYPE;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF coalesce(mirv_dir.org_role(actor,p_org),'') NOT IN ('owner','admin') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT * INTO src FROM mirv_dir.books WHERE id=p_book AND org_id IS NULL AND custodian_id=actor FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT id INTO dst FROM mirv_dir.books WHERE org_id=p_org;
 IF dst IS NULL THEN UPDATE mirv_dir.books SET org_id=p_org,custodian_id=NULL WHERE id=p_book;
 ELSE
 UPDATE mirv_dir.records SET book_id=dst,version=version+1,updated_at=clock_timestamp() WHERE book_id=p_book;
 DELETE FROM mirv_dir.books WHERE id=p_book;
 END IF;
 INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id) VALUES(p_org,actor,'directory.assign','directory',p_book);
 END
$$;
REVOKE ALL ON ALL TABLES IN SCHEMA mirv_dir FROM PUBLIC,mirv_runtime;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA mirv_dir FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_dir.read(bytea,uuid,uuid,text,boolean,text,integer),mirv_dir.unassigned(bytea),mirv_dir.write(bytea,uuid,text,uuid,text,text,text,uuid,text,text,text,integer,text),mirv_dir.assign(bytea,uuid,uuid) TO mirv_runtime;

CREATE OR REPLACE FUNCTION mirv_kb.purge_snapshot(p_org uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 WITH c AS (SELECT id FROM mirv_kb.collections WHERE org_id=p_org),
 d AS (SELECT x.id,x.revision FROM mirv_kb.documents x JOIN c ON x.collection_id=c.id),
 a AS (SELECT x.id FROM mirv_kb.attachments x JOIN d ON x.document_id=d.id),
 records AS (SELECT r.id,r.kind,r.version FROM mirv_dir.records r JOIN mirv_dir.books b ON b.id=r.book_id WHERE b.org_id=p_org)
 SELECT jsonb_build_object('collections',(SELECT count(*) FROM c),'documents',(SELECT count(*) FROM d),
 'attachments',(SELECT count(*) FROM a),
 'staff',(SELECT count(*) FROM records WHERE kind='staff'),
 'departments',(SELECT count(*) FROM records WHERE kind='department'),
 'locations',(SELECT count(*) FROM records WHERE kind='location'),
 'snapshot',encode(sha256(convert_to(
 coalesce((SELECT string_agg(id::text,',' ORDER BY id) FROM c),'')||'|'||
 coalesce((SELECT string_agg(id::text||':'||revision::text,',' ORDER BY id) FROM d),'')||'|'||
 coalesce((SELECT string_agg(id::text,',' ORDER BY id) FROM a),'')||
 coalesce((SELECT '|'||string_agg(id::text||':'||version::text,',' ORDER BY id) FROM records),''),'UTF8')),'hex'))
$$;
CREATE OR REPLACE FUNCTION mirv_auth.purge_organization(p_token bytea,p_id uuid,p_mode text,p_confirmation text,p_snapshot text)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; archived timestamptz; prior_actor uuid; prior_mode text;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_mode IS NULL OR p_mode NOT IN ('detach','delete') OR p_confirmation IS DISTINCT FROM p_id::text
 THEN RAISE EXCEPTION 'invalid confirmation' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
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
 AND NOT(c.conrelid='mirv_kb.collections'::regclass AND c.conname='collections_org_id_fkey')
 AND NOT(c.conrelid='mirv_auth.integration_tokens'::regclass AND c.conname='integration_tokens_org_id_fkey')
 AND NOT(c.conrelid='mirv_dir.books'::regclass AND c.conname='books_org_id_fkey'))
 THEN RAISE EXCEPTION 'unhandled dependencies' USING ERRCODE='M0003'; END IF;
 IF (EXISTS(SELECT 1 FROM mirv_kb.collections WHERE org_id=p_id) OR EXISTS(SELECT 1 FROM mirv_dir.records r JOIN mirv_dir.books b ON b.id=r.book_id WHERE b.org_id=p_id)) AND p_snapshot IS DISTINCT FROM (mirv_kb.purge_snapshot(p_id)->>'snapshot')
 THEN RAISE EXCEPTION 'impact changed' USING ERRCODE='M0012'; END IF;
 IF p_mode='detach' THEN
  UPDATE mirv_dir.books SET org_id=NULL,custodian_id=actor WHERE org_id=p_id;
  UPDATE mirv_kb.documents d SET acl_users='{}',acl_version=d.acl_version+1 FROM mirv_kb.collections c WHERE d.collection_id=c.id AND c.org_id=p_id;
  UPDATE mirv_kb.collections SET org_id=NULL,custodian_id=actor,acl_users='{}',acl_version=acl_version+1 WHERE org_id=p_id;
 ELSE
  DELETE FROM mirv_dir.records r USING mirv_dir.books b WHERE r.book_id=b.id AND b.org_id=p_id;
  DELETE FROM mirv_dir.books WHERE org_id=p_id;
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
 DELETE FROM mirv_auth.integration_tokens WHERE org_id=p_id;
 DELETE FROM mirv.memberships WHERE org_id=p_id;
 DELETE FROM mirv.organizations WHERE id=p_id;
 END
$$;
CREATE OR REPLACE FUNCTION mirv_auth.account_change(p_token bytea,p_user uuid,p_action text,p_display text)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; target mirv.users%ROWTYPE; protected boolean;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token) WHERE instance_admin;
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT u.* INTO target FROM mirv.users u JOIN mirv_auth.credentials c ON c.user_id=u.id WHERE u.id=p_user FOR UPDATE OF u;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 SELECT instance_admin INTO protected FROM mirv_auth.credentials WHERE user_id=p_user;
 IF p_action='rename' THEN
 IF p_display IS NULL OR length(btrim(p_display)) NOT BETWEEN 1 AND 255 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF target.display_name=btrim(p_display) THEN RETURN; END IF;
 UPDATE mirv.users SET display_name=btrim(p_display) WHERE id=p_user;
 ELSIF p_action='disable' THEN
 IF protected OR actor=p_user THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF target.disabled THEN RETURN; END IF;
 IF EXISTS(SELECT 1 FROM mirv.memberships m WHERE m.user_id=p_user AND m.role='owner'
 AND NOT EXISTS(SELECT 1 FROM mirv.memberships n JOIN mirv.users u ON u.id=n.user_id JOIN mirv_auth.credentials c ON c.user_id=u.id
 WHERE n.org_id=m.org_id AND n.role='owner' AND n.user_id<>p_user AND NOT u.disabled))
 OR EXISTS(SELECT 1 FROM mirv_kb.collections WHERE custodian_id=p_user)
 OR EXISTS(SELECT 1 FROM mirv_dir.books WHERE custodian_id=p_user)
 THEN RAISE EXCEPTION 'last owner or custodian' USING ERRCODE='M0020'; END IF;
 UPDATE mirv.users SET disabled=true WHERE id=p_user;
 DELETE FROM mirv_auth.sessions WHERE user_id=p_user;
 ELSIF p_action='enable' THEN
 IF NOT target.disabled THEN RETURN; END IF;
 UPDATE mirv.users SET disabled=false WHERE id=p_user;
 ELSE RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 INSERT INTO mirv_auth.account_audit(actor_id,user_id,action) VALUES(actor,p_user,'account.'||p_action);
 END
$$;
