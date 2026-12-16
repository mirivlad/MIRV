-- Existing credentials keep exactly their legacy singleton organization and
-- expiry. New multi-domain grants intersect current membership at every call.
ALTER TABLE mirv_auth.integration_tokens ALTER COLUMN org_id DROP NOT NULL, ALTER COLUMN expires_at DROP NOT NULL,
 ADD COLUMN scope_mode text NOT NULL DEFAULT 'include', ADD COLUMN scope_orgs uuid[] NOT NULL DEFAULT '{}', ADD COLUMN scope_outside boolean NOT NULL DEFAULT false;
ALTER TABLE mirv_auth.oauth_codes ALTER COLUMN org_id DROP NOT NULL,
 ADD COLUMN scope_mode text NOT NULL DEFAULT 'include', ADD COLUMN scope_orgs uuid[] NOT NULL DEFAULT '{}', ADD COLUMN scope_outside boolean NOT NULL DEFAULT false;
UPDATE mirv_auth.integration_tokens SET scope_orgs=ARRAY[org_id];
UPDATE mirv_auth.oauth_codes SET scope_orgs=ARRAY[org_id];
ALTER TABLE mirv_auth.integration_tokens ADD CHECK(scope_mode IN ('all','include','exclude','none')),
 ADD CHECK(kind='personal' OR expires_at IS NOT NULL),
 ADD CHECK(org_id IS NULL OR (scope_mode='include' AND scope_orgs=ARRAY[org_id] AND NOT scope_outside));
ALTER TABLE mirv_auth.oauth_codes ADD CHECK(scope_mode IN ('all','include','exclude','none')),
 ADD CHECK(org_id IS NULL OR (scope_mode='include' AND scope_orgs=ARRAY[org_id] AND NOT scope_outside));
ALTER TABLE mirv_auth.integration_audit ALTER COLUMN org_id DROP NOT NULL;
CREATE FUNCTION mirv_auth.validate_scope(p_actor uuid,p_mode text,p_orgs uuid[],p_outside boolean) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 IF p_actor IS NULL OR p_mode IS NULL OR p_mode NOT IN ('all','include','exclude','none') OR p_orgs IS NULL OR p_outside IS NULL
 OR cardinality(p_orgs)>1000 OR array_position(p_orgs,NULL::uuid) IS NOT NULL
 OR (p_mode IN ('all','none') AND cardinality(p_orgs)>0) OR (p_mode='include' AND cardinality(p_orgs)=0)
 THEN RAISE EXCEPTION 'invalid scope' USING ERRCODE='22023'; END IF;
 IF EXISTS (SELECT 1 FROM unnest(p_orgs) id WHERE NOT EXISTS(SELECT 1 FROM mirv.memberships m JOIN mirv.organizations o ON o.id=m.org_id
 WHERE m.user_id=p_actor AND m.org_id=id AND o.archived_at IS NULL))
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 END
$$;
CREATE FUNCTION mirv_auth.scope_allows(p_hash bytea,p_org uuid,p_write boolean) RETURNS boolean
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT EXISTS(SELECT 1 FROM mirv_auth.integration_tokens t JOIN mirv.users u ON u.id=t.user_id
 WHERE t.token_hash=p_hash AND NOT u.disabled AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at>now())
 AND (NOT p_write OR t.can_write)
 AND (CASE WHEN p_org IS NULL THEN t.scope_outside ELSE
  (t.scope_mode='all' OR (t.scope_mode='include' AND p_org=ANY(t.scope_orgs)) OR (t.scope_mode='exclude' AND NOT p_org=ANY(t.scope_orgs)))
  AND EXISTS(SELECT 1 FROM mirv.memberships m JOIN mirv.organizations o ON o.id=m.org_id WHERE m.user_id=t.user_id AND m.org_id=p_org AND o.archived_at IS NULL AND (NOT p_write OR m.role IN ('owner','admin','editor')))
  END))
$$;
CREATE FUNCTION mirv_auth.integration_create(p_session bytea,p_hash bytea,p_legacy uuid,p_mode text,p_orgs uuid[],p_outside boolean,p_label text,p_write boolean,p_days bigint)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; rec mirv_auth.integration_tokens%ROWTYPE; ids uuid[];
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_session);
 PERFORM mirv_auth.validate_scope(actor,p_mode,p_orgs,p_outside);
 SELECT coalesce(array_agg(DISTINCT x ORDER BY x),'{}'::uuid[]) INTO ids FROM unnest(p_orgs) x;
 IF p_legacy IS NOT NULL AND (p_mode<>'include' OR ids<>ARRAY[p_legacy] OR p_outside) THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_hash IS NULL OR octet_length(p_hash)<>32 OR p_label IS NULL OR length(btrim(p_label)) NOT BETWEEN 1 AND 100
 OR p_days IS NULL OR p_days<0 OR p_days>date '9999-12-31'-current_date OR p_write IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF (SELECT count(*) FROM mirv_auth.integration_tokens t LEFT JOIN mirv_auth.oauth_grants g ON g.token_id=t.id WHERE t.user_id=actor AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR coalesce(g.expires_at,t.expires_at)>now()))>=50 THEN RAISE EXCEPTION 'token limit' USING ERRCODE='M0013'; END IF;
 INSERT INTO mirv_auth.integration_tokens(token_hash,user_id,org_id,scope_mode,scope_orgs,scope_outside,label,can_write,expires_at)
 VALUES(p_hash,actor,p_legacy,p_mode,ids,p_outside,btrim(p_label),p_write,CASE WHEN p_days=0 THEN NULL ELSE now()+make_interval(days=>p_days::integer) END) RETURNING * INTO rec;
 INSERT INTO mirv_auth.integration_audit(token_id,user_id,org_id,action) VALUES(rec.id,actor,p_legacy,'token.create');
 RETURN jsonb_build_object('id',rec.id,'label',rec.label,'org_id',rec.org_id,'scope_mode',rec.scope_mode,'org_ids',rec.scope_orgs,'outside',rec.scope_outside,'can_write',rec.can_write,'expires_at',rec.expires_at);
 END
$$;
CREATE OR REPLACE FUNCTION mirv_auth.integration_create(p_session bytea,p_hash bytea,p_org uuid,p_label text,p_write boolean,p_days integer)
 RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT mirv_auth.integration_create(p_session,p_hash,p_org,'include',ARRAY[p_org],false,p_label,p_write,p_days::bigint)
$$;
CREATE OR REPLACE FUNCTION mirv_auth.integration_principal(p_hash bytea) RETURNS TABLE(user_id uuid,org_id uuid,can_write boolean)
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT t.user_id,t.org_id,t.can_write AND (t.org_id IS NULL OR mirv_auth.scope_allows(p_hash,t.org_id,true))
 FROM mirv_auth.integration_tokens t JOIN mirv.users u ON u.id=t.user_id
 WHERE t.token_hash=p_hash AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at>now()) AND NOT u.disabled
 AND (t.org_id IS NULL OR mirv_auth.scope_allows(p_hash,t.org_id,false))
$$;
CREATE OR REPLACE FUNCTION mirv_auth.integration_list(p_session bytea) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_session);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]') FROM (
 SELECT t.id,t.org_id,t.scope_mode,t.scope_orgs AS org_ids,t.scope_outside AS outside,t.label,t.kind,t.can_write,t.created_at,t.expires_at,t.revoked_at,t.last_used_at,
 coalesce(g.expires_at,t.expires_at) AS grant_expires_at
 FROM mirv_auth.integration_tokens t LEFT JOIN mirv_auth.oauth_grants g ON g.token_id=t.id WHERE t.user_id=actor ORDER BY t.created_at DESC LIMIT 200) x);
 END
$$;
CREATE OR REPLACE FUNCTION mirv_auth.oauth_choices(p_session bytea,p_write boolean) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]') FROM (
 SELECT o.id,o.name FROM mirv_auth.session_user(p_session) u JOIN mirv.memberships m ON m.user_id=u.id
 JOIN mirv.organizations o ON o.id=m.org_id WHERE o.archived_at IS NULL ORDER BY o.name,o.id
 ) x
$$;
CREATE FUNCTION mirv_auth.oauth_authorize(p_session bytea,p_hash bytea,p_client uuid,p_legacy uuid,p_mode text,p_orgs uuid[],p_outside boolean,p_redirect text,p_resource text,p_challenge text,p_write boolean)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; ids uuid[];
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_session);
 PERFORM mirv_auth.validate_scope(actor,p_mode,p_orgs,p_outside);
 SELECT coalesce(array_agg(DISTINCT x ORDER BY x),'{}'::uuid[]) INTO ids FROM unnest(p_orgs) x;
 IF (p_legacy IS NOT NULL AND (p_mode<>'include' OR ids<>ARRAY[p_legacy] OR p_outside)) OR mirv_auth.oauth_client(p_client,p_redirect) IS NULL
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 DELETE FROM mirv_auth.oauth_codes WHERE expires_at<=now();
 IF (SELECT count(*) FROM mirv_auth.oauth_codes WHERE user_id=actor)>=20 THEN RAISE EXCEPTION 'limit' USING ERRCODE='M0013'; END IF;
 INSERT INTO mirv_auth.oauth_codes(hash,client_id,user_id,org_id,redirect_uri,resource,challenge,can_write,expires_at,scope_mode,scope_orgs,scope_outside)
 VALUES(p_hash,p_client,actor,p_legacy,p_redirect,p_resource,p_challenge,p_write,now()+interval '5 minutes',p_mode,ids,p_outside);
 END
$$;
CREATE OR REPLACE FUNCTION mirv_auth.oauth_authorize(p_session bytea,p_hash bytea,p_client uuid,p_org uuid,p_redirect text,p_resource text,p_challenge text,p_write boolean) RETURNS void
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT mirv_auth.oauth_authorize(p_session,p_hash,p_client,p_org,'include',ARRAY[p_org],false,p_redirect,p_resource,p_challenge,p_write)
$$;

CREATE OR REPLACE FUNCTION mirv_auth.oauth_exchange(p_code bytea,p_client uuid,p_redirect text,p_resource text,p_challenge text,p_access bytea,p_refresh bytea)
 RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE c mirv_auth.oauth_codes%ROWTYPE; tid uuid; client_name text;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT * INTO c FROM mirv_auth.oauth_codes WHERE hash=p_code FOR UPDATE;
 IF NOT FOUND OR c.client_id<>p_client OR c.redirect_uri<>p_redirect OR c.resource<>p_resource OR c.challenge<>p_challenge OR c.expires_at<=now() THEN RETURN NULL; END IF;
 DELETE FROM mirv_auth.oauth_codes WHERE hash=p_code;
 IF NOT EXISTS(SELECT 1 FROM mirv.users u WHERE u.id=c.user_id AND NOT u.disabled) OR (c.org_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM mirv.memberships m JOIN mirv.organizations o ON o.id=m.org_id WHERE m.user_id=c.user_id AND m.org_id=c.org_id AND o.archived_at IS NULL)) THEN RETURN NULL; END IF;
 IF (SELECT count(*) FROM mirv_auth.integration_tokens t LEFT JOIN mirv_auth.oauth_grants g ON g.token_id=t.id
 WHERE t.user_id=c.user_id AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR coalesce(g.expires_at,t.expires_at)>now()))>=50 THEN RETURN NULL; END IF;
 SELECT name INTO client_name FROM mirv_auth.oauth_clients WHERE id=c.client_id;
 INSERT INTO mirv_auth.integration_tokens(token_hash,user_id,org_id,scope_mode,scope_orgs,scope_outside,label,kind,can_write,expires_at)
 VALUES(p_access,c.user_id,c.org_id,c.scope_mode,c.scope_orgs,c.scope_outside,client_name,'oauth',c.can_write,now()+interval '1 hour') RETURNING id INTO tid;
 INSERT INTO mirv_auth.oauth_grants VALUES(tid,c.client_id,c.resource,p_refresh,now()+interval '30 days');
 INSERT INTO mirv_auth.integration_audit(token_id,user_id,org_id,action) VALUES(tid,c.user_id,c.org_id,'oauth.authorize');
 RETURN CASE WHEN c.can_write THEN 'runbooks:read runbooks:write' ELSE 'runbooks:read' END;
 END
$$;
CREATE OR REPLACE FUNCTION mirv_auth.oauth_refresh(p_old bytea,p_client uuid,p_resource text,p_scope text,p_access bytea,p_refresh bytea)
 RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE g mirv_auth.oauth_grants%ROWTYPE; t mirv_auth.integration_tokens%ROWTYPE; writable boolean;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT * INTO g FROM mirv_auth.oauth_grants WHERE refresh_hash=p_old;
 IF NOT FOUND THEN
  SELECT x.* INTO g FROM mirv_auth.oauth_used_refresh r JOIN mirv_auth.oauth_grants x ON x.token_id=r.token_id WHERE r.hash=p_old;
  IF FOUND AND g.client_id=p_client AND g.resource=p_resource THEN
   UPDATE mirv_auth.integration_tokens SET revoked_at=clock_timestamp() WHERE id=g.token_id AND revoked_at IS NULL;
  END IF;
  RETURN NULL;
 END IF;
 SELECT * INTO t FROM mirv_auth.integration_tokens WHERE id=g.token_id;
 IF g.client_id<>p_client OR g.resource<>p_resource OR g.expires_at<=now() OR t.revoked_at IS NOT NULL THEN RETURN NULL; END IF;
 SELECT t.can_write AND (t.org_id IS NULL OR EXISTS(SELECT 1 FROM mirv.memberships m WHERE m.user_id=u.id AND m.org_id=t.org_id AND m.role IN ('owner','admin','editor'))) INTO writable FROM mirv.users u WHERE u.id=t.user_id AND NOT u.disabled AND (t.org_id IS NULL OR EXISTS(SELECT 1 FROM mirv.memberships m JOIN mirv.organizations o ON o.id=m.org_id WHERE m.user_id=u.id AND m.org_id=t.org_id AND o.archived_at IS NULL));
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF p_scope='runbooks:read' THEN writable:=false;
 ELSIF p_scope='runbooks:read runbooks:write' AND NOT writable THEN RETURN NULL;
 ELSIF p_scope NOT IN ('','runbooks:read runbooks:write') THEN RETURN NULL; END IF;
 INSERT INTO mirv_auth.oauth_used_refresh VALUES(g.refresh_hash,g.token_id);
 UPDATE mirv_auth.oauth_grants SET refresh_hash=p_refresh WHERE token_id=g.token_id;
 UPDATE mirv_auth.integration_tokens SET token_hash=p_access,can_write=writable,expires_at=least(now()+interval '1 hour',g.expires_at) WHERE id=g.token_id;
 INSERT INTO mirv_auth.integration_audit(token_id,user_id,org_id,action) VALUES(t.id,t.user_id,t.org_id,'oauth.refresh');
 RETURN CASE WHEN writable THEN 'runbooks:read runbooks:write' ELSE 'runbooks:read' END;
 END
$$;
REVOKE ALL ON FUNCTION mirv_auth.validate_scope(uuid,text,uuid[],boolean),mirv_auth.scope_allows(bytea,uuid,boolean),mirv_auth.integration_create(bytea,bytea,uuid,text,uuid[],boolean,text,boolean,bigint),mirv_auth.oauth_authorize(bytea,bytea,uuid,uuid,text,uuid[],boolean,text,text,text,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_auth.integration_create(bytea,bytea,uuid,text,uuid[],boolean,text,boolean,bigint),mirv_auth.oauth_authorize(bytea,bytea,uuid,uuid,text,uuid[],boolean,text,text,text,boolean) TO mirv_runtime;
-- Scope filtering happens in the query, BEFORE pagination, not in the caller.
CREATE OR REPLACE FUNCTION mirv_kb.integration_call(p_hash bytea,p_action text,p_args jsonb)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; org uuid; legacy uuid; writable boolean; need_write boolean; tid uuid; temporary bytea; result jsonb;
 target_id uuid; target_col uuid; offset_value integer; query_value text; mode text; filter_kind text; item_org uuid; fp text; prior text;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT p.user_id,p.org_id,p.can_write INTO actor,legacy,writable FROM mirv_auth.integration_principal(p_hash) p;
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT t.id,t.scope_mode INTO tid,mode FROM mirv_auth.integration_tokens t WHERE t.token_hash=p_hash;
 IF p_action IS NULL OR p_action NOT IN ('collections','documents','document','history','revision','collection.create','document.create','document.update','org.list','org.create','org.rename','directory.list','directory.create','directory.update')
 OR p_args IS NULL OR jsonb_typeof(p_args)<>'object' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 need_write:=p_action IN ('collection.create','document.create','document.update','org.create','org.rename','directory.create','directory.update');
 IF need_write AND NOT writable THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 target_id:=nullif(p_args->>'id','')::uuid; target_col:=nullif(p_args->>'collection_id','')::uuid;
 org:=nullif(p_args->>'org_id','')::uuid;
 offset_value:=coalesce((p_args->>'offset')::integer,0);query_value:=coalesce(p_args->>'q','');filter_kind:=p_args->>'kind';
 IF offset_value NOT BETWEEN 0 AND 100000 OR length(query_value)>512 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_action IN ('document','history','revision','document.update') THEN
 SELECT c.org_id,c.scope_type INTO org,filter_kind FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id WHERE d.id=target_id;
 IF NOT FOUND OR filter_kind='detached' OR NOT mirv_auth.scope_allows(p_hash,org,need_write) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='document.create' OR (p_action='documents' AND target_col IS NOT NULL) THEN
 SELECT c.org_id,c.scope_type INTO org,filter_kind FROM mirv_kb.collections c WHERE c.id=target_col;
 IF NOT FOUND OR filter_kind='detached' OR NOT mirv_auth.scope_allows(p_hash,org,need_write) THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='collection.create' THEN
 filter_kind:=coalesce(nullif(p_args->>'scope_type',''),'organization');
 IF filter_kind NOT IN ('organization','shared','restricted') THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF filter_kind='organization' THEN org:=coalesce(org,legacy);IF org IS NULL THEN RAISE EXCEPTION 'organization required' USING ERRCODE='22023'; END IF;
 ELSIF org IS NOT NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF NOT mirv_auth.scope_allows(p_hash,org,true) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 ELSIF p_action IN ('directory.create','directory.update','org.rename') THEN
 IF org IS NULL AND p_action='org.rename' THEN org:=target_id; END IF;
 IF org IS NULL OR NOT mirv_auth.scope_allows(p_hash,org,true) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 ELSIF p_action='org.create' THEN
 IF mode NOT IN ('all','exclude') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 ELSIF org IS NOT NULL AND NOT mirv_auth.scope_allows(p_hash,org,false) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501';
 END IF;
 temporary:=sha256(convert_to(gen_random_uuid()::text||gen_random_uuid()::text,'UTF8'));
 INSERT INTO mirv_auth.sessions(token_hash,user_id,expires_at) VALUES(temporary,actor,clock_timestamp()+interval '1 minute');
 IF p_action='collections' THEN
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]') INTO result FROM (
 SELECT c.id,c.name,c.org_id,c.scope_type,c.archived_at,c.lifecycle_version,c.restricted,mirv_kb.collection_role(actor,c.id) AS role
 FROM mirv_kb.collections c WHERE c.scope_type<>'detached' AND c.archived_at IS NULL AND mirv_auth.scope_allows(p_hash,c.org_id,false)
 AND mirv_kb.collection_role(actor,c.id) IS NOT NULL AND (org IS NULL OR c.org_id=org)
 ORDER BY c.name,c.id LIMIT 100 OFFSET offset_value) x;
 ELSIF p_action='documents' THEN
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]') INTO result FROM (
 SELECT d.id,d.collection_id,d.title,d.is_template,d.revision,d.updated_at,d.archived_at,d.restricted,c.restricted AS collection_restricted,c.archived_at AS collection_archived_at,c.name AS collection_name,c.org_id,c.scope_type
 FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id
 WHERE c.scope_type<>'detached' AND d.archived_at IS NULL AND c.archived_at IS NULL AND mirv_auth.scope_allows(p_hash,c.org_id,false) AND mirv_kb.document_role(actor,d.id) IS NOT NULL
 AND (target_col IS NULL OR c.id=target_col) AND (org IS NULL OR c.org_id=org)
 AND (query_value='' OR d.search_vector @@ plainto_tsquery('simple'::regconfig,query_value)) ORDER BY d.updated_at DESC,d.id LIMIT 100 OFFSET offset_value) x;
 ELSIF p_action IN ('collection.create','document.create','document.update') THEN
 result:=mirv_kb.write(temporary,CASE WHEN p_action='collection.create' AND filter_kind<>'organization' THEN 'collection.create_'||filter_kind ELSE p_action END,target_id,target_col,CASE WHEN p_action='collection.create' THEN org ELSE NULL END,
 p_args->>'title',coalesce(p_args->>'body',''),coalesce((p_args->>'revision')::integer,0),p_args->>'request_key');
 -- Replay can refer to an object that moved after the original mutation.
 IF p_action='collection.create' THEN SELECT c.org_id,c.scope_type INTO item_org,filter_kind FROM mirv_kb.collections c WHERE c.id=(result->>'id')::uuid;
 ELSE SELECT c.org_id,c.scope_type INTO item_org,filter_kind FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id WHERE d.id=(result->>'id')::uuid; END IF;
 IF NOT FOUND OR filter_kind='detached' OR NOT mirv_auth.scope_allows(p_hash,item_org,true) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 org:=item_org;
 ELSIF p_action='org.list' THEN
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]') INTO result FROM (
 SELECT o.id,o.id AS org_id,o.name,m.role,o.created_at FROM mirv.organizations o JOIN mirv.memberships m ON m.org_id=o.id AND m.user_id=actor
 WHERE mirv_auth.scope_allows(p_hash,o.id,false) AND (query_value='' OR strpos(lower(o.name),lower(query_value))>0)
 ORDER BY o.name,o.id LIMIT 100 OFFSET offset_value) x;
 ELSIF p_action='org.create' THEN
 org:=mirv_auth.create_organization(temporary,p_args->>'name',p_args->>'request_key');
 IF NOT mirv_auth.scope_allows(p_hash,org,true) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 result:=jsonb_build_object('id',org,'org_id',org);
 ELSIF p_action='org.rename' THEN
 IF target_id IS DISTINCT FROM org OR p_args->>'request_key' IS NULL OR (p_args->>'request_key') !~ '^[A-Za-z0-9_.:-]{1,128}$' OR p_args->>'expected_name' IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 fp:=encode(sha256(convert_to(jsonb_build_array('org.rename',org,p_args->>'name',p_args->>'expected_name')::text,'UTF8')),'hex');
 SELECT r.fingerprint,r.result INTO prior,result FROM mirv_kb.requests r WHERE actor_id=actor AND request_key=p_args->>'request_key';
 IF FOUND THEN IF prior<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
 IF NOT EXISTS(SELECT 1 FROM mirv.memberships m WHERE m.org_id=org AND m.user_id=actor AND m.role IN ('owner','admin')) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 ELSE
 IF NOT EXISTS(SELECT 1 FROM mirv.organizations o WHERE o.id=org AND o.name=p_args->>'expected_name') THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 PERFORM mirv_auth.change_organization(temporary,org,'rename',p_args->>'name');
 result:=jsonb_build_object('id',org,'org_id',org,'name',btrim(p_args->>'name'));
 INSERT INTO mirv_kb.requests(actor_id,request_key,fingerprint,result) VALUES(actor,p_args->>'request_key',fp,result);
 END IF;
 ELSIF p_action='directory.list' THEN
 IF filter_kind IS NULL OR filter_kind NOT IN ('staff','department','location') THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]') INTO result FROM (
 SELECT r.id,b.org_id,r.kind,r.name,r.code,r.parent_id,p.name AS parent_name,r.position,r.contact,r.notes,r.archived_at,r.version,r.updated_at
 FROM mirv_dir.records r JOIN mirv_dir.books b ON b.id=r.book_id LEFT JOIN mirv_dir.records p ON p.book_id=r.book_id AND p.id=r.parent_id
 WHERE b.org_id IS NOT NULL AND mirv_auth.scope_allows(p_hash,b.org_id,false) AND (org IS NULL OR b.org_id=org) AND r.kind=filter_kind AND r.archived_at IS NULL
 AND (query_value='' OR strpos(lower(r.name||' '||r.code||' '||r.position),lower(query_value))>0)
 ORDER BY r.name,r.id LIMIT 100 OFFSET offset_value) x;
 ELSIF p_action IN ('directory.create','directory.update') THEN
 result:=mirv_dir.write(temporary,org,split_part(p_action,'.',2),target_id,filter_kind,p_args->>'name',coalesce(p_args->>'code',''),nullif(p_args->>'parent_id','')::uuid,coalesce(p_args->>'position',''),coalesce(p_args->>'contact',''),coalesce(p_args->>'notes',''),coalesce((p_args->>'version')::integer,0),p_args->>'request_key');
 ELSE
 result:=mirv_kb.read(temporary,p_action,target_id,query_value,org,offset_value);
 END IF;
 DELETE FROM mirv_auth.sessions WHERE token_hash=temporary;
 UPDATE mirv_auth.integration_tokens SET last_used_at=clock_timestamp() WHERE token_hash=p_hash;
 IF jsonb_typeof(result)='array' AND p_action IN ('collections','documents','org.list','directory.list') AND jsonb_array_length(result)>0 THEN
 INSERT INTO mirv_auth.integration_audit(token_id,user_id,org_id,action)
 SELECT DISTINCT tid,actor,(x->>'org_id')::uuid,'mcp.'||p_action FROM jsonb_array_elements(result) x;
 ELSE INSERT INTO mirv_auth.integration_audit(token_id,user_id,org_id,action) VALUES(tid,actor,org,'mcp.'||p_action); END IF;
 RETURN result;
 END
$$;
