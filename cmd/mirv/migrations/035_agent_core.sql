-- MIRV Agent stage 2 foundation: private schema, registration keys, agents,
-- individual hashed credentials, append-only history/audit, request replay
-- protection and rate limits. Runtime has schema USAGE only; all operations
-- go through SECURITY DEFINER functions with a fixed search_path.
CREATE SCHEMA mirv_agent;
REVOKE ALL ON SCHEMA mirv_agent FROM PUBLIC;
GRANT USAGE ON SCHEMA mirv_agent TO mirv_runtime;

CREATE TABLE mirv_agent.agent_rate_limits (
 bucket text PRIMARY KEY CHECK(length(bucket) BETWEEN 1 AND 256),
 window_start timestamptz NOT NULL,
 attempts integer NOT NULL CHECK(attempts>=0)
);
CREATE TABLE mirv_agent.registration_keys (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 key_kind text NOT NULL CHECK(key_kind IN ('instance','org')),
 org_id uuid REFERENCES mirv.organizations(id),
 label text NOT NULL CHECK(length(btrim(label)) BETWEEN 1 AND 100),
 digest bytea NOT NULL UNIQUE CHECK(octet_length(digest)=32),
 binding_department_id uuid REFERENCES mirv_dir.records(id),
 binding_location_id uuid REFERENCES mirv_dir.records(id),
 expires_at timestamptz,
 max_uses integer CHECK(max_uses IS NULL OR max_uses BETWEEN 1 AND 100000),
 used_count integer NOT NULL DEFAULT 0 CHECK(used_count>=0),
 revoked_at timestamptz,
 created_by uuid NOT NULL REFERENCES mirv.users(id),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 last_used_at timestamptz,
 CHECK(key_kind='instance' OR org_id IS NOT NULL),
 CHECK(org_id IS NOT NULL OR (binding_department_id IS NULL AND binding_location_id IS NULL)),
 CHECK(max_uses IS NULL OR used_count<=max_uses)
);
CREATE INDEX agent_keys_org ON mirv_agent.registration_keys(org_id,created_at DESC,id);
CREATE TABLE mirv_agent.agents (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 org_id uuid NOT NULL REFERENCES mirv.organizations(id),
 created_by_key_id uuid REFERENCES mirv_agent.registration_keys(id),
 hostname text NOT NULL CHECK(length(btrim(hostname)) BETWEEN 1 AND 255),
 os text NOT NULL CHECK(length(btrim(os)) BETWEEN 1 AND 128),
 arch text NOT NULL CHECK(arch ~ '^[a-z0-9_.-]{1,64}$'),
 agent_version text NOT NULL CHECK(length(agent_version) BETWEEN 1 AND 64),
 collector_version text NOT NULL DEFAULT '' CHECK(length(collector_version)<=64),
 capabilities jsonb NOT NULL DEFAULT '[]'::jsonb CHECK(jsonb_typeof(capabilities)='array' AND jsonb_array_length(capabilities)<=32),
 config_revision integer NOT NULL DEFAULT 1 CHECK(config_revision>0),
 last_seen_at timestamptz,
 enrolled_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 archived_at timestamptz,
 revoked_at timestamptz,
 version integer NOT NULL DEFAULT 1 CHECK(version>0),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(org_id,id)
);
CREATE INDEX agent_agents_org ON mirv_agent.agents(org_id,archived_at,hostname,id);
CREATE TABLE mirv_agent.agent_credentials (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 org_id uuid NOT NULL,
 agent_id uuid NOT NULL,
 digest bytea NOT NULL UNIQUE CHECK(octet_length(digest)=32),
 state text NOT NULL DEFAULT 'active' CHECK(state IN ('active','rotating','revoked')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 rotated_at timestamptz,
 revoked_at timestamptz,
 last_used_at timestamptz,
 overlap_until timestamptz,
 UNIQUE(org_id,id),
 FOREIGN KEY(org_id,agent_id) REFERENCES mirv_agent.agents(org_id,id)
);
CREATE INDEX agent_credentials_agent ON mirv_agent.agent_credentials(org_id,agent_id,state);
CREATE TABLE mirv_agent.agent_events (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 org_id uuid NOT NULL REFERENCES mirv.organizations(id),
 agent_id uuid,
 actor_type text NOT NULL CHECK(actor_type IN ('user','agent','system','mcp')),
 actor_id uuid,
 action text NOT NULL CHECK(length(action) BETWEEN 1 AND 128),
 object_type text NOT NULL CHECK(length(object_type) BETWEEN 1 AND 128),
 object_id uuid,
 details jsonb NOT NULL DEFAULT '{}'::jsonb CHECK(jsonb_typeof(details)='object'),
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX agent_events_agent ON mirv_agent.agent_events(org_id,agent_id,occurred_at DESC,id);
CREATE TABLE mirv_agent.agent_audit_events (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 org_id uuid,
 actor_type text NOT NULL CHECK(actor_type IN ('user','agent','system','mcp')),
 actor_id uuid,
 action text NOT NULL CHECK(length(action) BETWEEN 1 AND 128),
 object_type text NOT NULL CHECK(length(object_type) BETWEEN 1 AND 128),
 object_id uuid,
 details jsonb NOT NULL DEFAULT '{}'::jsonb CHECK(jsonb_typeof(details)='object'),
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX agent_audit_org ON mirv_agent.agent_audit_events(org_id,occurred_at DESC,id);
CREATE TABLE mirv_agent.agent_requests (
 actor_type text NOT NULL CHECK(actor_type IN ('user','mcp')),
 actor_id uuid NOT NULL,
 org_id uuid,
 operation text NOT NULL CHECK(length(operation) BETWEEN 1 AND 128),
 request_key text NOT NULL CHECK(request_key ~ '^[A-Za-z0-9_.:-]{1,128}$'),
 fingerprint bytea NOT NULL CHECK(octet_length(fingerprint)=32),
 result jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(actor_type,actor_id,request_key)
);

ALTER TABLE mirv_agent.agent_rate_limits ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.agent_rate_limits FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_rate_limits_deny ON mirv_agent.agent_rate_limits USING(false) WITH CHECK(false);
ALTER TABLE mirv_agent.registration_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.registration_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_registration_keys_deny ON mirv_agent.registration_keys USING(false) WITH CHECK(false);
ALTER TABLE mirv_agent.agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.agents FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_agents_deny ON mirv_agent.agents USING(false) WITH CHECK(false);
ALTER TABLE mirv_agent.agent_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.agent_credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_credentials_deny ON mirv_agent.agent_credentials USING(false) WITH CHECK(false);
ALTER TABLE mirv_agent.agent_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.agent_events FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_events_deny ON mirv_agent.agent_events USING(false) WITH CHECK(false);
ALTER TABLE mirv_agent.agent_audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.agent_audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_audit_events_deny ON mirv_agent.agent_audit_events USING(false) WITH CHECK(false);
ALTER TABLE mirv_agent.agent_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE mirv_agent.agent_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_requests_deny ON mirv_agent.agent_requests USING(false) WITH CHECK(false);
REVOKE ALL ON ALL TABLES IN SCHEMA mirv_agent FROM PUBLIC,mirv_runtime;

CREATE FUNCTION mirv_agent.touch_limit(p_bucket text,p_limit integer,p_seconds integer) RETURNS boolean
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE n integer;
 BEGIN
 IF p_bucket IS NULL OR length(p_bucket) NOT BETWEEN 1 AND 256 OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100000 OR p_seconds IS NULL OR p_seconds NOT BETWEEN 1 AND 86400
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 INSERT INTO mirv_agent.agent_rate_limits(bucket,window_start,attempts) VALUES(p_bucket,clock_timestamp(),1)
 ON CONFLICT(bucket) DO UPDATE SET
  window_start=CASE WHEN mirv_agent.agent_rate_limits.window_start<=clock_timestamp()-make_interval(secs=>p_seconds) THEN clock_timestamp() ELSE mirv_agent.agent_rate_limits.window_start END,
  attempts=CASE WHEN mirv_agent.agent_rate_limits.window_start<=clock_timestamp()-make_interval(secs=>p_seconds) THEN 1 ELSE least(mirv_agent.agent_rate_limits.attempts+1,100001) END
 RETURNING attempts INTO n;
 RETURN n<=p_limit;
 END
$$;
CREATE FUNCTION mirv_agent.agent_auth(p_digest bytea)
 RETURNS TABLE(credential_id uuid,agent_id uuid,org_id uuid,org_archived boolean,config_revision integer,capabilities jsonb,hostname text,os text,arch text,agent_version text)
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT c.id,a.id,a.org_id,o.archived_at IS NOT NULL,a.config_revision,a.capabilities,a.hostname,a.os,a.arch,a.agent_version
 FROM mirv_agent.agent_credentials c
 JOIN mirv_agent.agents a ON a.id=c.agent_id AND a.org_id=c.org_id
 JOIN mirv.organizations o ON o.id=a.org_id
 WHERE p_digest IS NOT NULL AND octet_length(p_digest)=32 AND c.digest=p_digest
 AND c.state IN ('active','rotating') AND c.revoked_at IS NULL
 AND (c.state='active' OR c.overlap_until IS NULL OR c.overlap_until>clock_timestamp())
 AND a.archived_at IS NULL AND a.revoked_at IS NULL
$$;
CREATE FUNCTION mirv_agent.agent_touch(p_digest bytea) RETURNS void
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 UPDATE mirv_agent.agent_credentials c SET last_used_at=clock_timestamp()
 FROM mirv_agent.agents a
 WHERE c.digest=p_digest AND a.id=c.agent_id AND a.org_id=c.org_id;
 UPDATE mirv_agent.agents a SET last_seen_at=clock_timestamp()
 FROM mirv_agent.agent_credentials c
 WHERE c.digest=p_digest AND a.id=c.agent_id AND a.org_id=c.org_id AND a.archived_at IS NULL AND a.revoked_at IS NULL;
$$;
REVOKE ALL ON FUNCTION mirv_agent.touch_limit(text,integer,integer),mirv_agent.agent_auth(bytea),mirv_agent.agent_touch(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.agent_auth(bytea) TO mirv_runtime;
CREATE FUNCTION mirv_agent.record_audit(p_org uuid,p_actor_type text,p_actor_id uuid,p_action text,p_object_type text,p_object_id uuid,p_details jsonb)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 IF p_action IS NULL OR length(p_action) NOT BETWEEN 1 AND 128 OR p_object_type IS NULL OR length(p_object_type) NOT BETWEEN 1 AND 128
 THEN RAISE EXCEPTION 'invalid audit' USING ERRCODE='22023'; END IF;
 INSERT INTO mirv_agent.agent_audit_events(org_id,actor_type,actor_id,action,object_type,object_id,details)
 VALUES(p_org,p_actor_type,p_actor_id,p_action,p_object_type,p_object_id,coalesce(p_details,'{}'::jsonb));
 IF p_org IS NOT NULL AND p_actor_type='user' AND p_actor_id IS NOT NULL THEN
  INSERT INTO mirv.audit_events(org_id,actor_id,action,object_type,object_id)
  VALUES(p_org,p_actor_id,p_action,p_object_type,p_object_id);
 END IF;
 END
$$;
CREATE FUNCTION mirv_agent.record_event(p_org uuid,p_agent uuid,p_actor_type text,p_actor_id uuid,p_action text,p_object_type text,p_object_id uuid,p_details jsonb)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 BEGIN
 INSERT INTO mirv_agent.agent_events(org_id,agent_id,actor_type,actor_id,action,object_type,object_id,details)
 VALUES(p_org,p_agent,p_actor_type,p_actor_id,p_action,p_object_type,p_object_id,coalesce(p_details,'{}'::jsonb));
 END
$$;
CREATE FUNCTION mirv_agent.key_json(p_id uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT jsonb_build_object('id',k.id,'scope',k.key_kind,'key_kind',k.key_kind,'org_id',k.org_id,'label',k.label,
  'binding_department_id',k.binding_department_id,'binding_department_name',d.name,
  'binding_location_id',k.binding_location_id,'binding_location_name',l.name,
  'expires_at',k.expires_at,'max_uses',k.max_uses,'used_count',k.used_count,'last_used_at',k.last_used_at,
  'revoked_at',k.revoked_at,'created_by',k.created_by,'created_at',k.created_at)
 FROM mirv_agent.registration_keys k
 LEFT JOIN mirv_dir.records d ON d.id=k.binding_department_id
 LEFT JOIN mirv_dir.records l ON l.id=k.binding_location_id
 WHERE k.id=p_id
$$;
CREATE FUNCTION mirv_agent.registration_key_create(p_token bytea,p_kind text,p_org uuid,p_label text,p_dept uuid,p_loc uuid,p_expires timestamptz,p_max integer,p_digest bytea,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; inst boolean; role_name text; kid uuid; result jsonb; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; book uuid;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id,instance_admin INTO actor,inst FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_kind IS NULL OR p_kind NOT IN ('instance','org') OR p_label IS NULL OR length(btrim(p_label)) NOT BETWEEN 1 AND 100
 OR p_digest IS NULL OR octet_length(p_digest)<>32 OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
 OR (p_max IS NOT NULL AND (p_max<1 OR p_max>100000)) OR (p_org IS NULL AND (p_dept IS NOT NULL OR p_loc IS NOT NULL))
 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_kind='org' THEN
  IF p_org IS NULL THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
  role_name:=mirv_dir.org_role(actor,p_org);
  IF role_name IS NULL OR role_name NOT IN ('owner','admin') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 ELSE
  IF NOT coalesce(inst,false) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
  IF p_org IS NOT NULL AND NOT EXISTS(SELECT 1 FROM mirv.organizations o WHERE o.id=p_org AND o.archived_at IS NULL)
  THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 END IF;
 IF p_org IS NOT NULL AND (p_dept IS NOT NULL OR p_loc IS NOT NULL) THEN
  SELECT id INTO book FROM mirv_dir.books WHERE org_id=p_org;
  IF p_dept IS NOT NULL AND NOT EXISTS(SELECT 1 FROM mirv_dir.records r WHERE r.id=p_dept AND r.book_id=book AND r.kind='department' AND r.archived_at IS NULL)
  THEN RAISE EXCEPTION 'invalid binding' USING ERRCODE='22023'; END IF;
  IF p_loc IS NOT NULL AND NOT EXISTS(SELECT 1 FROM mirv_dir.records r WHERE r.id=p_loc AND r.book_id=book AND r.kind='location' AND r.archived_at IS NULL)
  THEN RAISE EXCEPTION 'invalid binding' USING ERRCODE='22023'; END IF;
 END IF;
 fp:=sha256(convert_to(jsonb_build_array('registration_key.create',p_kind,p_org,btrim(p_label),p_dept,p_loc,p_expires,p_max)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'registration_key.create' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result||jsonb_build_object('created',false);
 END IF;
 INSERT INTO mirv_agent.registration_keys(key_kind,org_id,label,digest,binding_department_id,binding_location_id,expires_at,max_uses,created_by)
 VALUES(p_kind,p_org,btrim(p_label),p_digest,p_dept,p_loc,p_expires,p_max,actor) RETURNING id INTO kid;
 result:=mirv_agent.key_json(kid);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,p_org,'registration_key.create',p_key,fp,result);
 PERFORM mirv_agent.record_audit(p_org,'user',actor,'agent.registration_key.create','agent_registration_key',kid,jsonb_build_object('scope',p_kind));
 RETURN result||jsonb_build_object('created',true);
 END
$$;
CREATE FUNCTION mirv_agent.registration_keys_list(p_token bytea,p_org uuid,p_scope text,p_state text,p_offset integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; inst boolean;
 BEGIN
 SELECT id,instance_admin INTO actor,inst FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_scope IS NULL OR p_scope NOT IN ('','instance','org') OR p_state IS NULL OR p_state NOT IN ('','active','revoked','expired','exhausted')
 OR p_offset IS NULL OR p_offset NOT BETWEEN 0 AND 100000 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 IF p_org IS NOT NULL AND mirv_dir.org_role(actor,p_org) IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_scope='instance' AND NOT coalesce(inst,false) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 RETURN (SELECT coalesce(jsonb_agg(mirv_agent.key_json(x.id) ORDER BY x.created_at DESC,x.id),'[]'::jsonb) FROM (
  SELECT k.id,k.created_at FROM mirv_agent.registration_keys k
  WHERE (p_scope='' OR k.key_kind=p_scope)
  AND ((k.key_kind='instance' AND coalesce(inst,false)) OR (k.org_id IS NOT NULL AND mirv_dir.org_role(actor,k.org_id) IS NOT NULL))
  AND (p_org IS NULL OR k.org_id=p_org)
  AND (p_state='' OR (p_state='revoked' AND k.revoked_at IS NOT NULL)
   OR (p_state='active' AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at>clock_timestamp()) AND (k.max_uses IS NULL OR k.used_count<k.max_uses))
   OR (p_state='expired' AND k.expires_at IS NOT NULL AND k.expires_at<=clock_timestamp())
   OR (p_state='exhausted' AND k.max_uses IS NOT NULL AND k.used_count>=k.max_uses))
  ORDER BY k.created_at DESC,k.id LIMIT 100 OFFSET p_offset
 ) x);
 END
$$;
CREATE FUNCTION mirv_agent.registration_key_get(p_token bytea,p_id uuid) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; inst boolean; k mirv_agent.registration_keys%ROWTYPE;
 BEGIN
 SELECT id,instance_admin INTO actor,inst FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR p_id IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 SELECT * INTO k FROM mirv_agent.registration_keys WHERE id=p_id;
 IF NOT FOUND OR (k.key_kind='instance' AND NOT coalesce(inst,false)) OR (k.org_id IS NOT NULL AND mirv_dir.org_role(actor,k.org_id) IS NULL)
 THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 RETURN mirv_agent.key_json(p_id);
 END
$$;
CREATE FUNCTION mirv_agent.registration_key_revoke(p_token bytea,p_id uuid,p_key text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; inst boolean; k mirv_agent.registration_keys%ROWTYPE; role_name text; result jsonb; fp bytea; prior mirv_agent.agent_requests%ROWTYPE;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id,instance_admin INTO actor,inst FROM mirv_auth.session_user(p_token);
 IF actor IS NULL OR p_id IS NULL OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO k FROM mirv_agent.registration_keys WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 IF k.key_kind='instance' THEN
  IF NOT coalesce(inst,false) THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 ELSE
  role_name:=mirv_dir.org_role(actor,k.org_id);
  IF role_name IS NULL OR role_name NOT IN ('owner','admin') THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 END IF;
 fp:=sha256(convert_to(jsonb_build_array('registration_key.revoke',p_id)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'registration_key.revoke' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 UPDATE mirv_agent.registration_keys SET revoked_at=coalesce(revoked_at,clock_timestamp()) WHERE id=p_id;
 result:=mirv_agent.key_json(p_id);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,k.org_id,'registration_key.revoke',p_key,fp,result);
 PERFORM mirv_agent.record_audit(k.org_id,'user',actor,'agent.registration_key.revoke','agent_registration_key',p_id,'{}');
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.record_audit(uuid,text,uuid,text,text,uuid,jsonb),mirv_agent.record_event(uuid,uuid,text,uuid,text,text,uuid,jsonb),mirv_agent.key_json(uuid),mirv_agent.registration_key_create(bytea,text,uuid,text,uuid,uuid,timestamptz,integer,bytea,text),mirv_agent.registration_keys_list(bytea,uuid,text,text,integer),mirv_agent.registration_key_get(bytea,uuid),mirv_agent.registration_key_revoke(bytea,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.registration_key_create(bytea,text,uuid,text,uuid,uuid,timestamptz,integer,bytea,text),mirv_agent.registration_keys_list(bytea,uuid,text,text,integer),mirv_agent.registration_key_get(bytea,uuid),mirv_agent.registration_key_revoke(bytea,uuid,text) TO mirv_runtime;
CREATE FUNCTION mirv_agent.core_json(p_id uuid) RETURNS jsonb
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT jsonb_build_object('id',a.id,'org_id',a.org_id,'org_name',o.name,'hostname',a.hostname,'os',a.os,'arch',a.arch,
  'agent_version',a.agent_version,'collector_version',a.collector_version,'capabilities',a.capabilities,
  'config_revision',a.config_revision,'last_seen_at',a.last_seen_at,'enrolled_at',a.enrolled_at,
  'archived_at',a.archived_at,'revoked_at',a.revoked_at,'version',a.version,'created_at',a.created_at,'updated_at',a.updated_at,
  'status',CASE WHEN a.last_seen_at IS NULL THEN 'never_seen'
   WHEN a.last_seen_at>=clock_timestamp()-interval '120 seconds' THEN 'online'
   WHEN a.last_seen_at>=clock_timestamp()-interval '600 seconds' THEN 'degraded' ELSE 'offline' END)
 FROM mirv_agent.agents a JOIN mirv.organizations o ON o.id=a.org_id WHERE a.id=p_id
$$;
CREATE FUNCTION mirv_agent.agent_revoke(p_token bytea,p_id uuid,p_key text) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; a mirv_agent.agents%ROWTYPE; role_name text; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO a FROM mirv_agent.agents WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_dir.org_role(actor,a.org_id);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.revoke',p_id)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.revoke' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 IF a.revoked_at IS NULL THEN
  UPDATE mirv_agent.agents SET revoked_at=clock_timestamp(),version=version+1,config_revision=config_revision+1,updated_at=clock_timestamp() WHERE id=p_id;
  UPDATE mirv_agent.agent_credentials SET state='revoked',revoked_at=coalesce(revoked_at,clock_timestamp()) WHERE org_id=a.org_id AND agent_id=p_id AND state<>'revoked';
 END IF;
 result:=mirv_agent.core_json(p_id);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,a.org_id,'agent.revoke',p_key,fp,result);
 PERFORM mirv_agent.record_event(a.org_id,p_id,'user',actor,'agent.revoke','agent',p_id,'{}');
 PERFORM mirv_agent.record_audit(a.org_id,'user',actor,'agent.revoke','agent',p_id,'{}');
 RETURN result;
 END
$$;
CREATE FUNCTION mirv_agent.agent_rotate_credential(p_token bytea,p_id uuid,p_key text,p_overlap integer,p_new_digest bytea) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; a mirv_agent.agents%ROWTYPE; role_name text; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; cid uuid;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$' OR p_overlap IS NULL OR p_overlap NOT BETWEEN 0 AND 86400
 OR p_new_digest IS NULL OR octet_length(p_new_digest)<>32 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO a FROM mirv_agent.agents WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_dir.org_role(actor,a.org_id);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.rotate_credential',p_id,p_overlap)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.rotate_credential' OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result||jsonb_build_object('created',false);
 END IF;
 IF a.archived_at IS NOT NULL OR a.revoked_at IS NOT NULL THEN RAISE EXCEPTION 'invalid lifecycle state' USING ERRCODE='M0014'; END IF;
 UPDATE mirv_agent.agent_credentials SET state=CASE WHEN p_overlap=0 THEN 'revoked' ELSE 'rotating' END,
  rotated_at=clock_timestamp(),overlap_until=CASE WHEN p_overlap=0 THEN NULL ELSE clock_timestamp()+make_interval(secs=>p_overlap) END,
  revoked_at=CASE WHEN p_overlap=0 THEN coalesce(revoked_at,clock_timestamp()) ELSE revoked_at END
 WHERE org_id=a.org_id AND agent_id=p_id AND state IN ('active','rotating');
 INSERT INTO mirv_agent.agent_credentials(org_id,agent_id,digest,state) VALUES(a.org_id,p_id,p_new_digest,'active') RETURNING id INTO cid;
 UPDATE mirv_agent.agents SET version=version+1,config_revision=config_revision+1,updated_at=clock_timestamp() WHERE id=p_id;
 result:=jsonb_build_object('credential_id',cid,'agent_id',p_id,'org_id',a.org_id,'state','active','overlap_seconds',p_overlap,'created_at',clock_timestamp());
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,a.org_id,'agent.rotate_credential',p_key,fp,result);
 PERFORM mirv_agent.record_event(a.org_id,p_id,'user',actor,'agent.credential.rotate','agent_credential',cid,jsonb_build_object('overlap_seconds',p_overlap));
 PERFORM mirv_agent.record_audit(a.org_id,'user',actor,'agent.credential.rotate','agent_credential',cid,jsonb_build_object('overlap_seconds',p_overlap));
 RETURN result||jsonb_build_object('created',true);
 END
$$;
CREATE FUNCTION mirv_agent.agent_set_archived(p_token bytea,p_id uuid,p_action text,p_key text,p_version integer)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
 DECLARE actor uuid; a mirv_agent.agents%ROWTYPE; role_name text; fp bytea; prior mirv_agent.agent_requests%ROWTYPE; result jsonb; c record;
 BEGIN
 PERFORM pg_advisory_xact_lock(736420111);
 SELECT id INTO actor FROM mirv_auth.session_user(p_token);
 IF actor IS NULL THEN RAISE EXCEPTION 'forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_action IS NULL OR p_action NOT IN ('archive','restore') OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_.:-]{1,128}$'
 OR p_version IS NULL OR p_version NOT BETWEEN 0 AND 2147483646 THEN RAISE EXCEPTION 'invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO a FROM mirv_agent.agents WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 role_name:=mirv_dir.org_role(actor,a.org_id);
 IF role_name IS NULL OR role_name NOT IN ('owner','admin','editor') THEN RAISE EXCEPTION 'not found' USING ERRCODE='M0010'; END IF;
 fp:=sha256(convert_to(jsonb_build_array('agent.'||p_action,p_id,p_version)::text,'UTF8'));
 SELECT * INTO prior FROM mirv_agent.agent_requests q WHERE q.actor_type='user' AND q.actor_id=actor AND q.request_key=p_key;
 IF FOUND THEN
  IF prior.operation<>'agent.'||p_action OR prior.fingerprint<>fp THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23505'; END IF;
  RETURN prior.result;
 END IF;
 IF p_version>0 AND a.version<>p_version THEN RAISE EXCEPTION 'revision conflict' USING ERRCODE='M0011'; END IF;
 IF p_action='archive' AND a.archived_at IS NULL THEN
  UPDATE mirv_agent.agents SET archived_at=clock_timestamp(),version=version+1,config_revision=config_revision+1,updated_at=clock_timestamp() WHERE id=p_id;
  FOR c IN SELECT id,state FROM mirv_agent.commands WHERE org_id=a.org_id AND agent_id=p_id AND state IN ('queued','delivered','accepted','running') FOR UPDATE LOOP
   INSERT INTO mirv_agent.command_events(org_id,agent_id,command_id,from_state,to_state,actor_type,actor_id)
   VALUES(a.org_id,p_id,c.id,c.state,'canceled','user',actor);
   UPDATE mirv_agent.commands SET state='canceled',cancel_requested=true,version=version+1,updated_at=clock_timestamp() WHERE id=c.id;
  END LOOP;
  PERFORM mirv_agent.record_event(a.org_id,p_id,'user',actor,'agent.archive','agent',p_id,'{}');
  PERFORM mirv_agent.record_audit(a.org_id,'user',actor,'agent.archive','agent',p_id,'{}');
 ELSIF p_action='restore' AND a.archived_at IS NOT NULL THEN
  UPDATE mirv_agent.agents SET archived_at=NULL,version=version+1,config_revision=config_revision+1,updated_at=clock_timestamp() WHERE id=p_id;
  PERFORM mirv_agent.record_event(a.org_id,p_id,'user',actor,'agent.restore','agent',p_id,'{}');
  PERFORM mirv_agent.record_audit(a.org_id,'user',actor,'agent.restore','agent',p_id,'{}');
 END IF;
 result:=mirv_agent.core_json(p_id);
 INSERT INTO mirv_agent.agent_requests(actor_type,actor_id,org_id,operation,request_key,fingerprint,result)
 VALUES('user',actor,a.org_id,'agent.'||p_action,p_key,fp,result);
 RETURN result;
 END
$$;
REVOKE ALL ON FUNCTION mirv_agent.core_json(uuid),mirv_agent.agent_revoke(bytea,uuid,text),mirv_agent.agent_rotate_credential(bytea,uuid,text,integer,bytea),mirv_agent.agent_set_archived(bytea,uuid,text,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mirv_agent.agent_revoke(bytea,uuid,text),mirv_agent.agent_rotate_credential(bytea,uuid,text,integer,bytea),mirv_agent.agent_set_archived(bytea,uuid,text,text,integer) TO mirv_runtime;
