CREATE SCHEMA mirv_auth;
REVOKE ALL ON SCHEMA mirv_auth FROM PUBLIC;
CREATE TABLE mirv_auth.credentials (
 user_id uuid PRIMARY KEY REFERENCES mirv.users(id),
 password_hash text NOT NULL,
 instance_admin boolean NOT NULL DEFAULT false
);
CREATE TABLE mirv_auth.sessions (
 token_hash bytea PRIMARY KEY CHECK(octet_length(token_hash)=32),
 user_id uuid NOT NULL REFERENCES mirv.users(id),
 expires_at timestamptz NOT NULL
);
CREATE INDEX sessions_expiry ON mirv_auth.sessions(expires_at);
CREATE TABLE mirv_auth.login_budget (
 singleton boolean PRIMARY KEY CHECK(singleton),
 window_start timestamptz NOT NULL,
 attempts integer NOT NULL
);
CREATE TABLE mirv_auth.org_requests (
 actor_id uuid NOT NULL REFERENCES mirv.users(id),
 request_key text NOT NULL,
 name text NOT NULL,
 org_id uuid NOT NULL REFERENCES mirv.organizations(id),
 PRIMARY KEY(actor_id,request_key)
);

-- All functions use a fixed search path, qualified objects, and no dynamic SQL.
-- The runtime role has no direct grants on these tables.
CREATE FUNCTION mirv_auth.consume_login_budget() RETURNS boolean
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 INSERT INTO mirv_auth.login_budget(singleton,window_start,attempts)
 VALUES(true,clock_timestamp(),1)
 ON CONFLICT(singleton) DO UPDATE SET
 window_start=CASE WHEN mirv_auth.login_budget.window_start <= clock_timestamp()-interval '1 minute'
 THEN clock_timestamp() ELSE mirv_auth.login_budget.window_start END,
 attempts=CASE WHEN mirv_auth.login_budget.window_start <= clock_timestamp()-interval '1 minute'
 THEN 1 ELSE least(mirv_auth.login_budget.attempts+1,31) END
 RETURNING attempts<=30
$$;
CREATE FUNCTION mirv_auth.lookup_login(p_username text)
 RETURNS TABLE(user_id uuid,password_hash text)
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT u.id,c.password_hash FROM mirv.users u JOIN mirv_auth.credentials c ON c.user_id=u.id
 WHERE u.username=p_username AND NOT u.disabled
$$;
CREATE FUNCTION mirv_auth.create_session(p_user uuid,p_token bytea)
 RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 DELETE FROM mirv_auth.sessions WHERE expires_at<=now();
 INSERT INTO mirv_auth.sessions(token_hash,user_id,expires_at)
 SELECT p_token,u.id,now()+interval '12 hours' FROM mirv.users u
 JOIN mirv_auth.credentials c ON c.user_id=u.id WHERE u.id=p_user AND NOT u.disabled;
 RETURN FOUND;
 END
$$;
CREATE FUNCTION mirv_auth.session_user(p_token bytea)
 RETURNS TABLE(id uuid,username text,display_name text,instance_admin boolean)
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT u.id,u.username,u.display_name,c.instance_admin FROM mirv_auth.sessions s
 JOIN mirv.users u ON u.id=s.user_id JOIN mirv_auth.credentials c ON c.user_id=u.id
 WHERE s.token_hash=p_token AND s.expires_at>now() AND NOT u.disabled
$$;
CREATE FUNCTION mirv_auth.revoke_session(p_token bytea) RETURNS void
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DELETE FROM mirv_auth.sessions WHERE token_hash=p_token
$$;
CREATE FUNCTION mirv_auth.create_organization(p_token bytea,p_name text,p_key text)
 RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; result uuid; old_name text;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token) WHERE instance_admin;
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_name IS NULL OR length(btrim(p_name)) NOT BETWEEN 1 AND 255 OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT org_id,name INTO result,old_name FROM mirv_auth.org_requests WHERE actor_id=actor AND request_key=p_key;
 IF FOUND THEN
  IF old_name<>p_name THEN RAISE EXCEPTION 'request key conflict' USING ERRCODE='23505'; END IF;
  IF NOT EXISTS(SELECT 1 FROM mirv.memberships WHERE org_id=result AND user_id=actor) THEN
   RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
  RETURN result;
 END IF;
 INSERT INTO mirv.organizations(name) VALUES(p_name) RETURNING id INTO result;
 INSERT INTO mirv.memberships(org_id,user_id,role) VALUES(result,actor,'owner');
 INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id)
 VALUES(result,actor,'organization.create','organization',result);
 INSERT INTO mirv_auth.org_requests(actor_id,request_key,name,org_id) VALUES(actor,p_key,p_name,result);
 RETURN result;
 END
$$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA mirv_auth FROM PUBLIC;
GRANT USAGE ON SCHEMA mirv_auth TO mirv_runtime;
GRANT EXECUTE ON FUNCTION mirv_auth.consume_login_budget(),mirv_auth.lookup_login(text),
 mirv_auth.create_session(uuid,bytea),mirv_auth.session_user(bytea),
 mirv_auth.revoke_session(bytea),mirv_auth.create_organization(bytea,text,text) TO mirv_runtime;
