ALTER TABLE mirv.organizations ADD COLUMN archived_at timestamptz;
CREATE INDEX organizations_active_name ON mirv.organizations(lower(btrim(name))) WHERE archived_at IS NULL;

CREATE FUNCTION mirv_auth.change_organization(p_token bytea,p_id uuid,p_action text,p_name text)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; member_role text; old_name text; archived timestamptz;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT role INTO member_role FROM mirv.memberships WHERE org_id=p_id AND user_id=actor;
 IF member_role IS NULL OR member_role NOT IN ('owner','admin') OR (p_action<>'rename' AND member_role<>'owner')
 THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT name,archived_at INTO old_name,archived FROM mirv.organizations WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_action='rename' THEN
  IF p_name IS NULL OR length(btrim(p_name)) NOT BETWEEN 1 AND 255 OR archived IS NOT NULL
  THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  p_name:=btrim(p_name);
  IF old_name=p_name THEN RETURN; END IF;
  IF EXISTS(SELECT 1 FROM mirv.organizations WHERE id<>p_id AND archived_at IS NULL AND lower(btrim(name))=lower(p_name))
  THEN RAISE EXCEPTION 'name unavailable' USING ERRCODE='M0001'; END IF;
  UPDATE mirv.organizations SET name=p_name WHERE id=p_id;
 ELSIF p_action='archive' THEN
  IF archived IS NOT NULL THEN RETURN; END IF;
  UPDATE mirv.organizations SET archived_at=clock_timestamp() WHERE id=p_id;
 ELSIF p_action='restore' THEN
  IF archived IS NULL THEN RETURN; END IF;
  IF EXISTS(SELECT 1 FROM mirv.organizations WHERE id<>p_id AND archived_at IS NULL AND lower(btrim(name))=lower(btrim(old_name)))
  THEN RAISE EXCEPTION 'name unavailable' USING ERRCODE='M0001'; END IF;
  UPDATE mirv.organizations SET archived_at=NULL WHERE id=p_id;
 ELSE RAISE EXCEPTION 'invalid input' USING ERRCODE='22023';
 END IF;
 INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id)
 VALUES(p_id,actor,'organization.'||p_action,'organization',p_id);
 END
$$;
REVOKE ALL ON FUNCTION mirv_auth.change_organization(bytea,uuid,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_auth.change_organization(bytea,uuid,text,text) TO mirv_runtime;

CREATE OR REPLACE FUNCTION mirv_auth.create_organization(p_token bytea,p_name text,p_key text)
 RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; result uuid; old_name text;
 BEGIN
 SELECT id INTO actor FROM mirv_auth.session_user(p_token) WHERE instance_admin;
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_name IS NULL OR length(btrim(p_name)) NOT BETWEEN 1 AND 255 OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 p_name:=btrim(p_name);
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT org_id,name INTO result,old_name FROM mirv_auth.org_requests WHERE actor_id=actor AND request_key=p_key;
 IF FOUND THEN
  IF old_name<>p_name THEN RAISE EXCEPTION 'request key conflict' USING ERRCODE='23505'; END IF;
  IF NOT EXISTS(SELECT 1 FROM mirv.memberships WHERE org_id=result AND user_id=actor) THEN
   RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
  RETURN result;
 END IF;
 IF EXISTS(SELECT 1 FROM mirv.organizations WHERE archived_at IS NULL AND lower(btrim(name))=lower(p_name))
 THEN RAISE EXCEPTION 'name unavailable' USING ERRCODE='M0001'; END IF;
 INSERT INTO mirv.organizations(name) VALUES(p_name) RETURNING id INTO result;
 INSERT INTO mirv.memberships(org_id,user_id,role) VALUES(result,actor,'owner');
 INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id)
 VALUES(result,actor,'organization.create','organization',result);
 INSERT INTO mirv_auth.org_requests(actor_id,request_key,name,org_id) VALUES(actor,p_key,p_name,result);
 RETURN result;
 END
$$;
