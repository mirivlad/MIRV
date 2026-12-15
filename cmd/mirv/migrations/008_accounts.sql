-- Account directory and organization membership management.
CREATE TABLE mirv_auth.account_requests (
 actor_id uuid NOT NULL REFERENCES mirv.users(id),
 request_key text NOT NULL,
 username text NOT NULL,
 display_name text NOT NULL,
 user_id uuid NOT NULL REFERENCES mirv.users(id),
 PRIMARY KEY(actor_id,request_key)
);
CREATE TABLE mirv_auth.account_audit (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 actor_id uuid NOT NULL REFERENCES mirv.users(id),
 user_id uuid NOT NULL REFERENCES mirv.users(id),
 action text NOT NULL,
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE FUNCTION mirv_auth.directory(p_token bytea,p_query text,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE result jsonb;
 BEGIN
 IF NOT EXISTS(SELECT 1 FROM mirv_auth.session_user(p_token) WHERE instance_admin)
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_offset IS NULL OR p_offset<0 OR p_offset>100000 OR length(coalesce(p_query,''))>255
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]'::jsonb) INTO result FROM (
 SELECT u.id,u.username,u.display_name,u.disabled,c.instance_admin
 FROM mirv.users u JOIN mirv_auth.credentials c ON c.user_id=u.id
 WHERE strpos(lower(u.username||' '||u.display_name),lower(coalesce(p_query,'')))>0 OR coalesce(p_query,'')=''
 ORDER BY u.username,u.id LIMIT 100 OFFSET p_offset
 ) x;
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_auth.account_create(p_token bytea,p_username text,p_display text,p_hash text,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; target uuid; previous mirv_auth.account_requests%ROWTYPE;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token) WHERE instance_admin;
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_username IS NULL OR p_username !~ '^[a-z0-9][a-z0-9_.-]{0,127}$'
 OR p_display IS NULL OR length(btrim(p_display)) NOT BETWEEN 1 AND 255
 OR p_hash IS NULL OR p_hash !~ '^\$argon2id\$v=19\$m=65536,t=3,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$'
 OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO previous FROM mirv_auth.account_requests WHERE actor_id=actor AND request_key=p_key;
 IF FOUND THEN
 IF previous.username<>p_username OR previous.display_name<>p_display THEN RAISE EXCEPTION 'conflict' USING ERRCODE='23505'; END IF;
 RETURN jsonb_build_object('id',previous.user_id);
 END IF;
 INSERT INTO mirv.users(username,display_name) VALUES(p_username,btrim(p_display)) RETURNING id INTO target;
 INSERT INTO mirv_auth.credentials(user_id,password_hash) VALUES(target,p_hash);
 INSERT INTO mirv_auth.account_requests VALUES(actor,p_key,p_username,p_display,target);
 INSERT INTO mirv_auth.account_audit(actor_id,user_id,action) VALUES(actor,target,'account.create');
 RETURN jsonb_build_object('id',target);
 END
$$;
CREATE FUNCTION mirv_auth.account_change(p_token bytea,p_user uuid,p_action text,p_display text)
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
CREATE FUNCTION mirv_auth.members(p_token bytea,p_org uuid,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; result jsonb;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF NOT EXISTS(SELECT 1 FROM mirv.memberships m JOIN mirv.organizations o ON o.id=m.org_id
 WHERE m.user_id=actor AND m.org_id=p_org AND m.role IN ('owner','admin') AND o.archived_at IS NULL)
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_offset IS NULL OR p_offset<0 OR p_offset>100000 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT coalesce(jsonb_agg(to_jsonb(x)),'[]'::jsonb) INTO result FROM (
 SELECT u.id,u.username,u.display_name,u.disabled,m.role
 FROM mirv.memberships m JOIN mirv.users u ON u.id=m.user_id WHERE m.org_id=p_org
 ORDER BY u.username,u.id LIMIT 100 OFFSET p_offset
 ) x;
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_auth.member_change(p_token bytea,p_org uuid,p_username text,p_role text,p_expected text)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; target uuid; actor_role text; old_role text; target_disabled boolean;
 BEGIN
 IF p_username IS NULL OR p_username !~ '^[a-z0-9][a-z0-9_.-]{0,127}$'
 OR p_role IS NULL OR p_role NOT IN ('owner','admin','editor','viewer','none')
 OR p_expected IS NULL OR p_expected NOT IN ('owner','admin','editor','viewer','none')
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 SELECT m.role INTO actor_role FROM mirv.memberships m JOIN mirv.organizations o ON o.id=m.org_id
 WHERE m.user_id=actor AND m.org_id=p_org AND o.archived_at IS NULL;
 IF actor_role IS NULL OR actor_role NOT IN ('owner','admin') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT u.id,u.disabled INTO target,target_disabled FROM mirv.users u JOIN mirv_auth.credentials c ON c.user_id=u.id WHERE u.username=p_username;
 IF target IS NULL THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 SELECT role INTO old_role FROM mirv.memberships WHERE org_id=p_org AND user_id=target;
 old_role:=coalesce(old_role,'none');
 IF actor_role='admin' AND (old_role IN ('owner','admin') OR p_role IN ('owner','admin'))
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF target=actor THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF old_role=p_role THEN RETURN; END IF;
 IF old_role<>p_expected THEN RAISE EXCEPTION 'state conflict' USING ERRCODE='M0014'; END IF;
 IF p_role<>'none' AND target_disabled THEN RAISE EXCEPTION 'disabled account' USING ERRCODE='M0021'; END IF;
 IF old_role='owner' AND p_role<>'owner' AND NOT EXISTS(
 SELECT 1 FROM mirv.memberships m JOIN mirv.users u ON u.id=m.user_id JOIN mirv_auth.credentials c ON c.user_id=u.id
 WHERE m.org_id=p_org AND m.role='owner' AND m.user_id<>target AND NOT u.disabled)
 THEN RAISE EXCEPTION 'last owner' USING ERRCODE='M0020'; END IF;
 IF p_role='none' THEN DELETE FROM mirv.memberships WHERE org_id=p_org AND user_id=target;
 ELSE INSERT INTO mirv.memberships(org_id,user_id,role) VALUES(p_org,target,p_role)
 ON CONFLICT(org_id,user_id) DO UPDATE SET role=excluded.role;
 END IF;
 INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id)
 VALUES(p_org,actor,'organization.membership.'||p_role,'user',target);
 END
$$;
REVOKE ALL ON FUNCTION mirv_auth.directory(bytea,text,integer),mirv_auth.account_create(bytea,text,text,text,text),mirv_auth.account_change(bytea,uuid,text,text),mirv_auth.members(bytea,uuid,integer),mirv_auth.member_change(bytea,uuid,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_auth.directory(bytea,text,integer),mirv_auth.account_create(bytea,text,text,text,text),mirv_auth.account_change(bytea,uuid,text,text),mirv_auth.members(bytea,uuid,integer),mirv_auth.member_change(bytea,uuid,text,text,text) TO mirv_runtime;

CREATE OR REPLACE FUNCTION mirv_auth.create_session(p_user uuid,p_token bytea)
 RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 PERFORM 1 FROM mirv.users WHERE id=p_user AND NOT disabled FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 DELETE FROM mirv_auth.sessions WHERE expires_at<=now();
 INSERT INTO mirv_auth.sessions(token_hash,user_id,expires_at)
 SELECT p_token,u.id,now()+interval '12 hours' FROM mirv.users u
 JOIN mirv_auth.credentials c ON c.user_id=u.id WHERE u.id=p_user AND NOT u.disabled;
 RETURN FOUND;
 END
$$;
