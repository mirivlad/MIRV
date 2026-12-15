-- Integration credentials are deliberately separate from browser sessions.
CREATE TABLE mirv_auth.integration_tokens (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 token_hash bytea UNIQUE NOT NULL CHECK(octet_length(token_hash)=32),
 user_id uuid NOT NULL REFERENCES mirv.users(id),
 org_id uuid NOT NULL REFERENCES mirv.organizations(id) ON DELETE CASCADE,
 label text NOT NULL CHECK(length(btrim(label)) BETWEEN 1 AND 100),
 kind text NOT NULL DEFAULT 'personal' CHECK(kind IN ('personal','oauth')),
 can_write boolean NOT NULL DEFAULT false,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 expires_at timestamptz NOT NULL,
 revoked_at timestamptz,
 last_used_at timestamptz
);
CREATE INDEX integration_tokens_user ON mirv_auth.integration_tokens(user_id);
CREATE TABLE mirv_auth.integration_audit (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 token_id uuid NOT NULL, user_id uuid NOT NULL, org_id uuid NOT NULL,
 action text NOT NULL, occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE FUNCTION mirv_auth.integration_create(p_session bytea,p_hash bytea,p_org uuid,p_label text,p_write boolean,p_days integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; rec mirv_auth.integration_tokens%ROWTYPE; role_name text;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_session);
 SELECT m.role INTO role_name FROM mirv.memberships m JOIN mirv.organizations o ON o.id=m.org_id
 WHERE m.user_id=actor AND m.org_id=p_org AND o.archived_at IS NULL;
 IF role_name IS NULL OR (p_write AND role_name NOT IN ('owner','admin','editor')) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_hash IS NULL OR octet_length(p_hash)<>32 OR p_label IS NULL OR length(btrim(p_label)) NOT BETWEEN 1 AND 100
 OR p_days IS NULL OR p_days NOT BETWEEN 1 AND 90 OR p_write IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF (SELECT count(*) FROM mirv_auth.integration_tokens WHERE user_id=actor AND revoked_at IS NULL AND expires_at>now())>=50
 THEN RAISE EXCEPTION 'token limit' USING ERRCODE='M0013'; END IF;
 INSERT INTO mirv_auth.integration_tokens(token_hash,user_id,org_id,label,can_write,expires_at)
 VALUES(p_hash,actor,p_org,btrim(p_label),p_write,now()+make_interval(days=>p_days)) RETURNING * INTO rec;
 INSERT INTO mirv_auth.integration_audit(token_id,user_id,org_id,action) VALUES(rec.id,actor,p_org,'token.create');
 RETURN jsonb_build_object('id',rec.id,'label',rec.label,'org_id',rec.org_id,'can_write',rec.can_write,'expires_at',rec.expires_at);
 END
$$;
CREATE FUNCTION mirv_auth.integration_list(p_session bytea) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_session);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]') FROM (
 SELECT id,org_id,label,kind,can_write,created_at,expires_at,revoked_at,last_used_at
 FROM mirv_auth.integration_tokens WHERE user_id=actor ORDER BY created_at DESC LIMIT 200
 ) x);
 END
$$;
CREATE FUNCTION mirv_auth.integration_revoke(p_session bytea,p_id uuid) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; rec mirv_auth.integration_tokens%ROWTYPE;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_session);
 UPDATE mirv_auth.integration_tokens SET revoked_at=clock_timestamp()
 WHERE id=p_id AND user_id=actor AND revoked_at IS NULL RETURNING * INTO rec;
 IF FOUND THEN INSERT INTO mirv_auth.integration_audit(token_id,user_id,org_id,action) VALUES(rec.id,actor,rec.org_id,'token.revoke');
 ELSIF NOT EXISTS(SELECT 1 FROM mirv_auth.integration_tokens WHERE id=p_id AND user_id=actor)
 THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 END
$$;
CREATE FUNCTION mirv_auth.integration_principal(p_hash bytea) RETURNS TABLE(user_id uuid,org_id uuid,can_write boolean)
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT t.user_id,t.org_id,t.can_write AND m.role IN ('owner','admin','editor')
 FROM mirv_auth.integration_tokens t JOIN mirv.users u ON u.id=t.user_id
 JOIN mirv.memberships m ON m.user_id=t.user_id AND m.org_id=t.org_id
 JOIN mirv.organizations o ON o.id=t.org_id
 WHERE t.token_hash=p_hash AND t.revoked_at IS NULL AND t.expires_at>now() AND NOT u.disabled AND o.archived_at IS NULL
$$;
-- This adapter is the only integration entry point to existing session-based
-- Runbooks functions. A synthetic session exists inside ONE transaction only;
-- the external credential cannot be used as a browser session.
CREATE FUNCTION mirv_kb.integration_call(p_hash bytea,p_action text,p_args jsonb)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; org uuid; writable boolean; tid uuid; temporary bytea; result jsonb;
 target_id uuid; target_col uuid; offset_value integer; query_value text; role_name text;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT p.user_id,p.org_id,p.can_write INTO actor,org,writable FROM mirv_auth.integration_principal(p_hash) p;
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT t.id INTO tid FROM mirv_auth.integration_tokens t WHERE t.token_hash=p_hash;
 IF p_action IS NULL OR p_action NOT IN ('collections','documents','document','history','revision','collection.create','document.create','document.update')
 OR p_args IS NULL OR jsonb_typeof(p_args)<>'object' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_action IN ('collection.create','document.create','document.update') AND NOT writable THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 target_id:=nullif(p_args->>'id','')::uuid; target_col:=nullif(p_args->>'collection_id','')::uuid;
 offset_value:=coalesce((p_args->>'offset')::integer,0);query_value:=coalesce(p_args->>'q','');
 IF p_action IN ('document','history','revision','document.update') THEN
 IF NOT EXISTS(SELECT 1 FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id WHERE d.id=target_id AND c.org_id=org)
 THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 ELSIF p_action='document.create' OR (p_action='documents' AND target_col IS NOT NULL) THEN
 IF NOT EXISTS(SELECT 1 FROM mirv_kb.collections c WHERE c.id=target_col AND c.org_id=org)
 THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 END IF;
 temporary:=sha256(convert_to(gen_random_uuid()::text||gen_random_uuid()::text,'UTF8'));
 INSERT INTO mirv_auth.sessions(token_hash,user_id,expires_at) VALUES(temporary,actor,clock_timestamp()+interval '1 minute');
 IF p_action IN ('collection.create','document.create','document.update') THEN
 result:=mirv_kb.write(temporary,p_action,target_id,target_col,CASE WHEN p_action='collection.create' THEN org ELSE NULL END,
 p_args->>'title',coalesce(p_args->>'body',''),coalesce((p_args->>'revision')::integer,0),p_args->>'request_key');
 IF p_action='collection.create' AND NOT EXISTS(SELECT 1 FROM mirv_kb.collections c WHERE c.id=(result->>'id')::uuid AND c.org_id=org) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_action='document.create' AND NOT EXISTS(SELECT 1 FROM mirv_kb.documents d JOIN mirv_kb.collections c ON c.id=d.collection_id WHERE d.id=(result->>'id')::uuid AND c.org_id=org)
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 ELSE
 result:=mirv_kb.read(temporary,p_action,CASE WHEN p_action='documents' THEN target_col ELSE target_id END,query_value,org,offset_value);
 END IF;
 DELETE FROM mirv_auth.sessions WHERE token_hash=temporary;
 UPDATE mirv_auth.integration_tokens SET last_used_at=clock_timestamp() WHERE token_hash=p_hash;
 INSERT INTO mirv_auth.integration_audit(token_id,user_id,org_id,action) VALUES(tid,actor,org,'mcp.'||p_action);
 RETURN result;
 END
$$;
-- A removed membership cannot silently reactivate an old credential.
CREATE FUNCTION mirv_auth.integration_membership_removed() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 UPDATE mirv_auth.integration_tokens SET revoked_at=clock_timestamp() WHERE user_id=OLD.user_id AND org_id=OLD.org_id AND revoked_at IS NULL;
 RETURN OLD;
 END
$$;
CREATE TRIGGER integration_membership_removed AFTER DELETE ON mirv.memberships FOR EACH ROW EXECUTE FUNCTION mirv_auth.integration_membership_removed();
CREATE FUNCTION mirv_auth.integration_user_disabled() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 IF NEW.disabled AND NOT OLD.disabled THEN UPDATE mirv_auth.integration_tokens SET revoked_at=clock_timestamp() WHERE user_id=NEW.id AND revoked_at IS NULL; END IF;
 RETURN NEW;
 END
$$;
CREATE TRIGGER integration_user_disabled AFTER UPDATE OF disabled ON mirv.users FOR EACH ROW EXECUTE FUNCTION mirv_auth.integration_user_disabled();
CREATE FUNCTION mirv_auth.integration_org_archived() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 IF NEW.archived_at IS NOT NULL AND OLD.archived_at IS NULL THEN UPDATE mirv_auth.integration_tokens SET revoked_at=clock_timestamp() WHERE org_id=NEW.id AND revoked_at IS NULL; END IF;
 RETURN NEW;
 END
$$;
CREATE TRIGGER integration_org_archived AFTER UPDATE OF archived_at ON mirv.organizations FOR EACH ROW EXECUTE FUNCTION mirv_auth.integration_org_archived();
REVOKE ALL ON FUNCTION mirv_auth.integration_create(bytea,bytea,uuid,text,boolean,integer),mirv_auth.integration_list(bytea),mirv_auth.integration_revoke(bytea,uuid),mirv_auth.integration_principal(bytea),mirv_kb.integration_call(bytea,text,jsonb),mirv_auth.integration_membership_removed(),mirv_auth.integration_user_disabled(),mirv_auth.integration_org_archived() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_auth.integration_create(bytea,bytea,uuid,text,boolean,integer),mirv_auth.integration_list(bytea),mirv_auth.integration_revoke(bytea,uuid),mirv_auth.integration_principal(bytea),mirv_kb.integration_call(bytea,text,jsonb) TO mirv_runtime;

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
 AND NOT(c.conrelid='mirv_auth.integration_tokens'::regclass AND c.conname='integration_tokens_org_id_fkey'))
 THEN RAISE EXCEPTION 'unhandled dependencies' USING ERRCODE='M0003'; END IF;
 IF EXISTS(SELECT 1 FROM mirv_kb.collections WHERE org_id=p_id) AND p_snapshot IS DISTINCT FROM (mirv_kb.purge_snapshot(p_id)->>'snapshot')
 THEN RAISE EXCEPTION 'impact changed' USING ERRCODE='M0012'; END IF;
 IF p_mode='detach' THEN
  UPDATE mirv_kb.documents d SET acl_users='{}',acl_version=d.acl_version+1 FROM mirv_kb.collections c WHERE d.collection_id=c.id AND c.org_id=p_id;
  UPDATE mirv_kb.collections SET org_id=NULL,custodian_id=actor,acl_users='{}',acl_version=acl_version+1 WHERE org_id=p_id;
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
 DELETE FROM mirv_auth.integration_tokens WHERE org_id=p_id;
 DELETE FROM mirv.memberships WHERE org_id=p_id;
 DELETE FROM mirv.organizations WHERE id=p_id;
 END
$$;

CREATE FUNCTION mirv_auth.integration_password_changed() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 IF NEW.password_hash IS DISTINCT FROM OLD.password_hash THEN
 UPDATE mirv_auth.integration_tokens SET revoked_at=clock_timestamp() WHERE user_id=NEW.user_id AND revoked_at IS NULL;
 END IF;
 RETURN NEW;
 END
$$;
CREATE TRIGGER integration_password_changed AFTER UPDATE OF password_hash ON mirv_auth.credentials FOR EACH ROW EXECUTE FUNCTION mirv_auth.integration_password_changed();
REVOKE ALL ON FUNCTION mirv_auth.integration_password_changed() FROM PUBLIC;
