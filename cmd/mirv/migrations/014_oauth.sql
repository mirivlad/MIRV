-- Public OAuth clients; no shared client secrets.
CREATE TABLE mirv_auth.oauth_clients (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 name text NOT NULL,
 redirects text[] NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE mirv_auth.oauth_codes (
 hash bytea PRIMARY KEY CHECK(octet_length(hash)=32),
 client_id uuid NOT NULL REFERENCES mirv_auth.oauth_clients(id),
 user_id uuid NOT NULL REFERENCES mirv.users(id),
 org_id uuid NOT NULL,
 redirect_uri text NOT NULL, resource text NOT NULL,
 challenge text NOT NULL, can_write boolean NOT NULL,
 expires_at timestamptz NOT NULL
);
CREATE TABLE mirv_auth.oauth_grants (
 token_id uuid PRIMARY KEY REFERENCES mirv_auth.integration_tokens(id) ON DELETE CASCADE,
 client_id uuid NOT NULL REFERENCES mirv_auth.oauth_clients(id),
 resource text NOT NULL,
 refresh_hash bytea UNIQUE NOT NULL CHECK(octet_length(refresh_hash)=32),
 expires_at timestamptz NOT NULL
);
CREATE TABLE mirv_auth.oauth_used_refresh (
 hash bytea PRIMARY KEY CHECK(octet_length(hash)=32),
 token_id uuid NOT NULL REFERENCES mirv_auth.oauth_grants(token_id) ON DELETE CASCADE
);
CREATE FUNCTION mirv_auth.oauth_register(p_name text,p_redirects text[]) RETURNS uuid
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE result uuid;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420112);
 IF length(p_name) NOT BETWEEN 1 AND 100 OR cardinality(p_redirects) NOT BETWEEN 1 AND 5
 THEN RAISE EXCEPTION 'invalid client' USING ERRCODE='22023'; END IF;
 IF (SELECT count(*) FROM mirv_auth.oauth_clients)>=1000 OR
 (SELECT count(*) FROM mirv_auth.oauth_clients WHERE created_at>now()-interval '1 minute')>=30
 THEN RAISE EXCEPTION 'registration limit' USING ERRCODE='M0013'; END IF;
 INSERT INTO mirv_auth.oauth_clients(name,redirects) VALUES(p_name,p_redirects) RETURNING id INTO result;
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_auth.oauth_client(p_client uuid,p_redirect text) RETURNS text
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT name FROM mirv_auth.oauth_clients WHERE id=p_client AND p_redirect=ANY(redirects)
$$;
CREATE FUNCTION mirv_auth.oauth_choices(p_session bytea,p_write boolean) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]') FROM (
 SELECT o.id,o.name FROM mirv_auth.session_user(p_session) u JOIN mirv.memberships m ON m.user_id=u.id
 JOIN mirv.organizations o ON o.id=m.org_id WHERE o.archived_at IS NULL
 AND (NOT p_write OR m.role IN ('owner','admin','editor')) ORDER BY o.name,o.id
 ) x
$$;
CREATE FUNCTION mirv_auth.oauth_authorize(p_session bytea,p_hash bytea,p_client uuid,p_org uuid,p_redirect text,p_resource text,p_challenge text,p_write boolean) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_session);
 IF actor IS NULL OR NOT EXISTS(SELECT 1 FROM mirv.memberships m JOIN mirv.organizations o ON o.id=m.org_id
 WHERE m.user_id=actor AND m.org_id=p_org AND o.archived_at IS NULL AND (NOT p_write OR m.role IN ('owner','admin','editor')))
 OR mirv_auth.oauth_client(p_client,p_redirect) IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 DELETE FROM mirv_auth.oauth_codes WHERE expires_at<=now();
 IF (SELECT count(*) FROM mirv_auth.oauth_codes WHERE user_id=actor)>=20 THEN RAISE EXCEPTION 'limit' USING ERRCODE='M0013'; END IF;
 INSERT INTO mirv_auth.oauth_codes VALUES(p_hash,p_client,actor,p_org,p_redirect,p_resource,p_challenge,p_write,now()+interval '5 minutes');
 END
$$;
CREATE FUNCTION mirv_auth.oauth_exchange(p_code bytea,p_client uuid,p_redirect text,p_resource text,p_challenge text,p_access bytea,p_refresh bytea)
 RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE c mirv_auth.oauth_codes%ROWTYPE; tid uuid; client_name text;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT * INTO c FROM mirv_auth.oauth_codes WHERE hash=p_code FOR UPDATE;
 IF NOT FOUND OR c.client_id<>p_client OR c.redirect_uri<>p_redirect OR c.resource<>p_resource OR c.challenge<>p_challenge OR c.expires_at<=now() THEN RETURN NULL; END IF;
 DELETE FROM mirv_auth.oauth_codes WHERE hash=p_code;
 IF NOT EXISTS(SELECT 1 FROM mirv.users u JOIN mirv.memberships m ON m.user_id=u.id JOIN mirv.organizations o ON o.id=m.org_id
 WHERE u.id=c.user_id AND NOT u.disabled AND m.org_id=c.org_id AND o.archived_at IS NULL AND (NOT c.can_write OR m.role IN ('owner','admin','editor'))) THEN RETURN NULL; END IF;
 IF (SELECT count(*) FROM mirv_auth.integration_tokens t LEFT JOIN mirv_auth.oauth_grants g ON g.token_id=t.id
 WHERE t.user_id=c.user_id AND t.revoked_at IS NULL AND coalesce(g.expires_at,t.expires_at)>now())>=50 THEN RETURN NULL; END IF;
 SELECT name INTO client_name FROM mirv_auth.oauth_clients WHERE id=c.client_id;
 INSERT INTO mirv_auth.integration_tokens(token_hash,user_id,org_id,label,kind,can_write,expires_at)
 VALUES(p_access,c.user_id,c.org_id,client_name,'oauth',c.can_write,now()+interval '1 hour') RETURNING id INTO tid;
 INSERT INTO mirv_auth.oauth_grants VALUES(tid,c.client_id,c.resource,p_refresh,now()+interval '30 days');
 INSERT INTO mirv_auth.integration_audit(token_id,user_id,org_id,action) VALUES(tid,c.user_id,c.org_id,'oauth.authorize');
 RETURN CASE WHEN c.can_write THEN 'runbooks:read runbooks:write' ELSE 'runbooks:read' END;
 END
$$;
CREATE FUNCTION mirv_auth.oauth_refresh(p_old bytea,p_client uuid,p_resource text,p_scope text,p_access bytea,p_refresh bytea)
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
 SELECT t.can_write AND m.role IN ('owner','admin','editor') INTO writable FROM mirv.users u JOIN mirv.memberships m ON m.user_id=u.id
 JOIN mirv.organizations o ON o.id=m.org_id WHERE u.id=t.user_id AND NOT u.disabled AND m.org_id=t.org_id AND o.archived_at IS NULL;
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
CREATE FUNCTION mirv_auth.oauth_revoke(p_hash bytea,p_client uuid,p_resource text) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 UPDATE mirv_auth.integration_tokens t SET revoked_at=clock_timestamp()
 FROM mirv_auth.oauth_grants g WHERE g.token_id=t.id AND g.client_id=p_client AND g.resource=p_resource
 AND (t.token_hash=p_hash OR g.refresh_hash=p_hash OR EXISTS(SELECT 1 FROM mirv_auth.oauth_used_refresh r WHERE r.hash=p_hash AND r.token_id=g.token_id)) AND t.revoked_at IS NULL;
 END
$$;
CREATE FUNCTION mirv_auth.integration_resource(p_hash bytea,p_resource text) RETURNS boolean
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT EXISTS(SELECT 1 FROM mirv_auth.integration_tokens t LEFT JOIN mirv_auth.oauth_grants g ON g.token_id=t.id
 WHERE t.token_hash=p_hash AND (t.kind='personal' OR (g.resource=p_resource AND g.expires_at>now())))
$$;
CREATE OR REPLACE FUNCTION mirv_auth.integration_list(p_session bytea) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_session);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]') FROM (
 SELECT t.id,t.org_id,t.label,t.kind,t.can_write,t.created_at,t.expires_at,t.revoked_at,t.last_used_at,
 coalesce(g.expires_at,t.expires_at) AS grant_expires_at
 FROM mirv_auth.integration_tokens t LEFT JOIN mirv_auth.oauth_grants g ON g.token_id=t.id
 WHERE t.user_id=actor ORDER BY t.created_at DESC LIMIT 200
 ) x);
 END
$$;
-- Pending codes must not survive credential or organization revocation.
CREATE FUNCTION mirv_auth.oauth_invalidate() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 IF TG_TABLE_NAME='memberships' THEN DELETE FROM mirv_auth.oauth_codes WHERE user_id=OLD.user_id AND org_id=OLD.org_id;
 ELSIF TG_TABLE_NAME='users' THEN IF NEW.disabled THEN DELETE FROM mirv_auth.oauth_codes WHERE user_id=NEW.id; END IF;
 ELSIF TG_TABLE_NAME='credentials' THEN IF NEW.password_hash IS DISTINCT FROM OLD.password_hash THEN DELETE FROM mirv_auth.oauth_codes WHERE user_id=NEW.user_id; END IF;
 ELSIF TG_TABLE_NAME='organizations' THEN IF NEW.archived_at IS NOT NULL THEN DELETE FROM mirv_auth.oauth_codes WHERE org_id=NEW.id; END IF;
 END IF;
 RETURN NULL;
 END
$$;
CREATE TRIGGER oauth_member_removed AFTER DELETE ON mirv.memberships FOR EACH ROW EXECUTE FUNCTION mirv_auth.oauth_invalidate();
CREATE TRIGGER oauth_user_disabled AFTER UPDATE OF disabled ON mirv.users FOR EACH ROW EXECUTE FUNCTION mirv_auth.oauth_invalidate();
CREATE TRIGGER oauth_password_changed AFTER UPDATE OF password_hash ON mirv_auth.credentials FOR EACH ROW EXECUTE FUNCTION mirv_auth.oauth_invalidate();
CREATE TRIGGER oauth_org_archived AFTER UPDATE OF archived_at ON mirv.organizations FOR EACH ROW EXECUTE FUNCTION mirv_auth.oauth_invalidate();
REVOKE ALL ON FUNCTION mirv_auth.oauth_register(text,text[]),mirv_auth.oauth_client(uuid,text),mirv_auth.oauth_choices(bytea,boolean),mirv_auth.oauth_authorize(bytea,bytea,uuid,uuid,text,text,text,boolean),mirv_auth.oauth_exchange(bytea,uuid,text,text,text,bytea,bytea),mirv_auth.oauth_refresh(bytea,uuid,text,text,bytea,bytea),mirv_auth.oauth_revoke(bytea,uuid,text),mirv_auth.integration_resource(bytea,text),mirv_auth.oauth_invalidate() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_auth.oauth_register(text,text[]),mirv_auth.oauth_client(uuid,text),mirv_auth.oauth_choices(bytea,boolean),mirv_auth.oauth_authorize(bytea,bytea,uuid,uuid,text,text,text,boolean),mirv_auth.oauth_exchange(bytea,uuid,text,text,text,bytea,bytea),mirv_auth.oauth_refresh(bytea,uuid,text,text,bytea,bytea),mirv_auth.oauth_revoke(bytea,uuid,text),mirv_auth.integration_resource(bytea,text) TO mirv_runtime;
